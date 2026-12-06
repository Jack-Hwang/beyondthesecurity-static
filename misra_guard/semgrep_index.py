"""Semgrep community rules INDEX (STEP 4) - a read-only data transform over
an EXTERNAL semgrep-rules checkout, plus the query/CLI surface the T0 tier
engine in common/devsecops.py is built on.

What this module is:
    Walk <SEMGREP_RULES_ROOT>/**/*.yaml|yml, parse every rule entry, and keep
    the METADATA only for rules whose `languages[]` intersects
    {"c", "java", "python"}: id, languages, severity, short message,
    metadata (cwe / category / confidence / technology / references) and a
    normalized pattern-kind fingerprint (top-level `pattern*` clause kinds
    and their COUNTS - e.g. {"patterns": 3, "pattern-inside": 1}).

What this module is NOT (clean-room rule, ADR-0018):
    The external rules tree is a READ-ONLY reference checkout. Indexing its
    rule metadata is data transformation and allowed; COPYING pattern logic
    into any platform DSL is FORBIDDEN. Rows carry counts and kinds, never
    pattern bodies. The rules are likewise never copied into this repo: the
    T0 engine points semgrep at the external tree through SEMGREP_RULES_ROOT.

Honesty contract:
    * Unparseable files are COUNTED with reasons (decode/yaml/malformed
      rules); parseable-but-non-rule YAML documents are counted separately.
      Nothing is silently dropped.
    * Severity mapping is exactly one documented map:
      ERROR -> high, WARNING -> medium, INFO -> low (the same vocabulary the
      gate uses via common/devsecops.normalize_severity pass-through). Any
      other severity string (the community tree also ships LOW/MEDIUM and a
      few missing values) is kept raw-lowercase and never guessed upward.
    * An index row is NOT an executed check. Without the semgrep binary the
      T0 lane reports "N rules indexed, matching by index metadata only -
      pattern execution requires semgrep" and fabricates NO findings.
    * CWE codes are extracted from metadata.cwe (string or list) as bare
      "CWE-<n>" codes so the histogram is countable. Binding them into
      standards_bindings (ADR-0010 family) is explicit follow-up work.

Schema "bts-semgrep-index-1" (misra_guard/data/semgrep_index.json):
    schema, rules_root, generated_at, indexed_languages, severity_mapping,
    summary {files_walked, files_parsed, files_unparseable,
             unparseable_reasons, non_rule_documents, entries_skipped,
             rules_seen, rules_other_language, rules_indexed, rows,
             duplicate_rule_lang_rows, per_language, source_dirs_per_language,
             severity_histogram, cwe_histogram, cwe_rows_covered,
             cwe_rows_total, pattern_kinds_totals},
    rows [{rule_id, lang, severity, cwe[], category, confidence, message,
           technology[], references[], source: "semgrep-community",
           source_path_rel, pattern_kinds{kind: count}}]

CLI:
    python -m misra_guard.semgrep_index build [--root R] [--out P]
    python -m misra_guard.semgrep_index stats [--index P] [--cwe] [--top N]

Console output is ASCII-only.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

try:
    import yaml  # PyYAML, already a platform dependency
except ImportError as _exc:  # pragma: no cover - dependency guard
    yaml = None  # type: ignore[assignment]
    _YAML_IMPORT_ERROR = _exc
else:
    _YAML_IMPORT_ERROR = None

SCHEMA = "bts-semgrep-index-1"
RULES_ROOT_ENV = "SEMGREP_RULES_ROOT"
PACKAGE_DIR = Path(__file__).resolve().parent
DEFAULT_INDEX_PATH = PACKAGE_DIR / "data" / "semgrep_index.json"

#: Only these rule languages are indexed (platform scope: the C/C++/Java/
#: Python T0 surface). Everything else is counted, not parsed into rows.
INDEXED_LANGUAGES: Tuple[str, ...] = ("c", "java", "python")

#: The one documented severity mapping (see module docstring).
SEVERITY_MAP: Dict[str, str] = {"ERROR": "high", "WARNING": "medium", "INFO": "low"}

SOURCE_TAG = "semgrep-community"

RULE_YAML_SUFFIXES = frozenset({".yaml", ".yml"})

_CWE_CODE_RE = re.compile(r"CWE-\d+")

_MESSAGE_MAX = 240          # short message per row
_LIST_MEMBER_MAX = 8        # technology / references entries kept per row

# Unparseable-file reason codes (honest counting, never silent drops)
REASON_DECODE = "decode"          # file bytes not valid UTF-8
REASON_IO = "io"                  # unreadable file
REASON_YAML = "yaml"              # PyYAML parse error
REASON_MALFORMED = "malformed_rules"  # `rules:` present but not a list


# --------------------------------------------------------------- helpers
def map_severity(raw: Any) -> str:
    """One documented mapping ERROR->high / WARNING->medium / INFO->low;
    anything else (LOW, MEDIUM, missing, EXPERIMENT, ...) is kept raw
    lowercase - never guessed upward."""
    text = str(raw or "").strip()
    if not text:
        return ""
    mapped = SEVERITY_MAP.get(text.upper())
    if mapped:
        return mapped
    return text.lower()


def _short_message(raw: Any) -> str:
    return " ".join(str(raw or "").split())[:_MESSAGE_MAX]


def extract_cwe_codes(raw: Any) -> List[str]:
    """metadata.cwe (string, list, or missing) -> bare 'CWE-<n>' codes in
    first-appearance order, deduplicated. Descriptive text is dropped so the
    histogram and future standards_bindings join stay countable."""
    codes: List[str] = []
    if isinstance(raw, str):
        chunks: List[Any] = [raw]
    elif isinstance(raw, list):
        chunks = raw
    else:
        return codes
    for chunk in chunks:
        for code in _CWE_CODE_RE.findall(str(chunk)):
            if code not in codes:
                codes.append(code)
    return codes


def pattern_fingerprint(entry: Dict[str, Any]) -> Dict[str, int]:
    """Normalized structural fingerprint of a rule's top-level `pattern*`
    clauses: kind -> count. List-valued kinds count their elements, scalar
    kinds count 1. NO pattern text is recorded (clean-room rule)."""
    kinds: Dict[str, int] = {}
    for key, value in entry.items():
        if isinstance(key, str) and key.startswith("pattern"):
            if isinstance(value, list):
                kinds[key] = len(value)
            else:
                kinds[key] = 1
    return {k: kinds[k] for k in sorted(kinds)}


def iter_rule_files(root: Path) -> List[Path]:
    """Every *.yaml|*.yml under root, sorted for deterministic output."""
    files = [
        p for p in root.rglob("*")
        if p.is_file() and p.suffix.lower() in RULE_YAML_SUFFIXES
    ]
    files.sort(key=lambda p: str(p).lower())
    return files


def _as_str_list(raw: Any) -> List[str]:
    if isinstance(raw, str):
        return [raw]
    if isinstance(raw, list):
        return [str(item) for item in raw if isinstance(item, (str, int, float))]
    return []


# ----------------------------------------------------------------- parse
def _rule_rows(entry: Any, rel_path: str) -> Tuple[List[Dict[str, Any]], bool]:
    """One rule entry -> [(one row per indexed language)], and whether the
    entry was a well-formed rule object at all."""
    if not isinstance(entry, dict):
        return [], False
    rule_id = entry.get("id")
    langs_raw = entry.get("languages")
    if not isinstance(rule_id, str) or not rule_id.strip():
        return [], False
    if not isinstance(langs_raw, list):
        return [], False
    langs = [str(lang).strip().lower() for lang in langs_raw
             if isinstance(lang, str)]
    matched = [lang for lang in INDEXED_LANGUAGES if lang in langs]
    if not matched:
        return [], True  # well-formed rule, not in scope

    metadata = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
    severity = map_severity(entry.get("severity"))
    row_base = {
        "rule_id": rule_id.strip(),
        "severity": severity,
        "cwe": extract_cwe_codes(metadata.get("cwe")),
        "category": str(metadata.get("category") or ""),
        "confidence": str(metadata.get("confidence") or ""),
        "message": _short_message(entry.get("message")),
        "technology": _as_str_list(metadata.get("technology"))[:_LIST_MEMBER_MAX],
        "references": _as_str_list(metadata.get("references"))[:_LIST_MEMBER_MAX],
        "source": SOURCE_TAG,
        "source_path_rel": rel_path,
        "pattern_kinds": pattern_fingerprint(entry),
    }
    return [dict(row_base, lang=lang) for lang in matched], True


def parse_rules_tree(
    root: Path, max_files: Optional[int] = None
) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    """Walk the external rules tree and return (rows, summary).

    Tolerant YAML: multi-document files are read with safe_load_all; a bad
    file is counted under unparseable_reasons with a reason code, and the
    walk continues. Parsing never executes anything from the data.
    """
    if yaml is None:  # pragma: no cover - dependency guard
        raise RuntimeError(f"PyYAML unavailable ({_YAML_IMPORT_ERROR})")

    files = iter_rule_files(root)
    if max_files is not None:
        files = files[:max_files]

    rows: List[Dict[str, Any]] = []
    summary: Dict[str, Any] = {
        "files_walked": len(files),
        "files_parsed": 0,
        "files_unparseable": 0,
        "unparseable_reasons": {},
        "non_rule_documents": 0,
        "entries_skipped": 0,
        "rules_seen": 0,
        "rules_other_language": 0,
        "rules_indexed": 0,
        "rows": 0,
        "duplicate_rule_lang_rows": 0,
        "per_language": {lang: 0 for lang in INDEXED_LANGUAGES},
        "source_dirs_per_language": {lang: {} for lang in INDEXED_LANGUAGES},
        "severity_histogram": {},
        "cwe_histogram": {},
        "cwe_rows_covered": 0,
        "cwe_rows_total": 0,
        "pattern_kinds_totals": {},
    }
    indexed_rule_ids: set = set()

    def _count_reason(reason: str) -> None:
        summary["files_unparseable"] += 1
        summary["unparseable_reasons"][reason] = (
            summary["unparseable_reasons"].get(reason, 0) + 1)

    for path in files:
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            _count_reason(REASON_DECODE)
            continue
        except OSError:
            _count_reason(REASON_IO)
            continue
        try:
            documents = list(yaml.safe_load_all(text))
        except Exception:  # yaml.YAMLError and exotic constructors
            _count_reason(REASON_YAML)
            continue

        summary["files_parsed"] += 1
        rel_path = path.relative_to(root).as_posix()
        source_dir = path.relative_to(root).parts[0] if len(
            path.relative_to(root).parts) > 1 else "."
        file_rows: List[Dict[str, Any]] = []
        for doc in documents:
            if not isinstance(doc, dict):
                summary["non_rule_documents"] += 1
                continue
            rules = doc.get("rules")
            if rules is None and isinstance(doc.get("id"), str) \
                    and isinstance(doc.get("languages"), list):
                rules = [doc]                     # single-rule document
            if rules is None:
                summary["non_rule_documents"] += 1
                continue
            if not isinstance(rules, list):
                _count_reason(REASON_MALFORMED)
                break
            for entry in rules:
                if not isinstance(entry, dict):
                    summary["entries_skipped"] += 1
                    continue
                summary["rules_seen"] += 1
                new_rows, well_formed = _rule_rows(entry, rel_path)
                if not well_formed:
                    summary["entries_skipped"] += 1
                    continue
                if not new_rows:
                    summary["rules_other_language"] += 1
                    continue
                summary["rules_indexed"] += 1
                for rid_lang in {(r["rule_id"], r["lang"]) for r in new_rows}:
                    indexed_rule_ids.add(rid_lang)
                for row in new_rows:
                    summary["per_language"][row["lang"]] += 1
                    dirs = summary["source_dirs_per_language"][row["lang"]]
                    dirs[source_dir] = dirs.get(source_dir, 0) + 1
                    sev_bucket = row["severity"] or "missing"
                    summary["severity_histogram"][sev_bucket] = (
                        summary["severity_histogram"].get(sev_bucket, 0) + 1)
                    for code in row["cwe"]:
                        summary["cwe_histogram"][code] = (
                            summary["cwe_histogram"].get(code, 0) + 1)
                    for kind, count in row["pattern_kinds"].items():
                        summary["pattern_kinds_totals"][kind] = (
                            summary["pattern_kinds_totals"].get(kind, 0) + count)
                file_rows.extend(new_rows)
        rows.extend(file_rows)

    rows.sort(key=lambda r: (r["lang"], r["rule_id"], r["source_path_rel"]))
    summary["rows"] = len(rows)
    summary["duplicate_rule_lang_rows"] = len(rows) - len(indexed_rule_ids)
    summary["cwe_rows_total"] = len(rows)
    summary["cwe_rows_covered"] = sum(1 for r in rows if r["cwe"])
    summary["cwe_histogram"] = dict(
        sorted(summary["cwe_histogram"].items(), key=lambda kv: (-kv[1], kv[0])))
    summary["severity_histogram"] = dict(
        sorted(summary["severity_histogram"].items(), key=lambda kv: (-kv[1], kv[0])))
    summary["pattern_kinds_totals"] = dict(
        sorted(summary["pattern_kinds_totals"].items(), key=lambda kv: (-kv[1], kv[0])))
    for lang in INDEXED_LANGUAGES:
        dirs = summary["source_dirs_per_language"][lang]
        summary["source_dirs_per_language"][lang] = dict(
            sorted(dirs.items(), key=lambda kv: (-kv[1], kv[0])))
    return rows, summary


# ----------------------------------------------------------------- build
def build_document(root: Path, max_files: Optional[int] = None) -> Dict[str, Any]:
    rows, summary = parse_rules_tree(root, max_files=max_files)
    return {
        "schema": SCHEMA,
        "rules_root": str(root),
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "indexed_languages": list(INDEXED_LANGUAGES),
        "severity_mapping": dict(SEVERITY_MAP),
        "summary": summary,
        "rows": rows,
    }


def atomic_write_json(path: Path, payload: Any) -> None:
    """tmp + os.replace write (same durability shape as common/gate_policy)."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(payload, indent=1), encoding="utf-8")
    os.replace(tmp, path)


def build(root: Path, out_path: Path, max_files: Optional[int] = None) -> Dict[str, Any]:
    doc = build_document(root, max_files=max_files)
    atomic_write_json(out_path, doc)
    return doc


def load_index(path: Path) -> Dict[str, Any]:
    """Load + validate the minimal invariants of an index document. Raises
    ValueError with an honest message when the file is unusable."""
    raw = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw, dict) or raw.get("schema") != SCHEMA:
        raise ValueError(
            f"not a {SCHEMA} index document: {path}")
    if not isinstance(raw.get("rows"), list) or \
            not isinstance(raw.get("summary"), dict):
        raise ValueError(f"index document missing rows/summary: {path}")
    return raw


# ------------------------------------------------------- semgrep runner
def find_semgrep_binary() -> Optional[str]:
    """Path of the semgrep executable on PATH, or None (honest absence)."""
    return shutil.which("semgrep")


def semgrep_command(rules_root: Path, target: Path,
                    binary: Optional[str] = None) -> List[str]:
    """Command line that runs semgrep over `target` with --config pointed AT
    THE EXTERNAL rules tree (never a copy inside the repo), filtered to the
    indexed language directories (c/java/python). Empty when there is
    nothing to point at."""
    binary = binary or find_semgrep_binary()
    if binary is None:
        return []
    root = Path(rules_root)
    lang_dirs = [lang for lang in INDEXED_LANGUAGES if (root / lang).is_dir()]
    if not lang_dirs:
        return []
    cmd = [binary]
    for lang in lang_dirs:
        cmd += ["--config", str(root / lang)]
    cmd += ["--json", "--quiet", "--metrics=off", str(target)]
    return cmd


def convert_semgrep_json(payload: Any) -> Tuple[List[Dict[str, Any]], List[str]]:
    """semgrep --json payload -> (gate-shaped findings, error messages).

    Pure function: no execution, no fabrication. Findings carry the gate's
    {rule_id, severity, file, message} keys plus cwe/line extras; severity
    goes through the one documented map (ERROR->high / WARNING->medium /
    INFO->low, other strings raw)."""
    findings: List[Dict[str, Any]] = []
    errors: List[str] = []
    if not isinstance(payload, dict):
        return findings, ["semgrep output was not a JSON object"]
    for err in payload.get("errors") or []:
        if isinstance(err, dict):
            message = str(err.get("message") or "").strip()
            if message:
                errors.append(message[:300])
        elif isinstance(err, str) and err.strip():
            errors.append(err.strip()[:300])
    for res in payload.get("results") or []:
        if not isinstance(res, dict):
            continue
        extra = res.get("extra") if isinstance(res.get("extra"), dict) else {}
        metadata = extra.get("metadata") if isinstance(extra.get("metadata"), dict) else {}
        start = res.get("start") if isinstance(res.get("start"), dict) else {}
        line = start.get("line")
        cwe_codes = extract_cwe_codes(metadata.get("cwe"))
        findings.append({
            "rule_id": str(res.get("check_id") or "semgrep-rule"),
            "severity": map_severity(extra.get("severity")),
            "file": str(res.get("path") or ""),
            "message": _short_message(extra.get("message"))[:300],
            "cwe": cwe_codes[0] if cwe_codes else "",
            "line": line if isinstance(line, int) and not isinstance(line, bool)
                    and line > 0 else None,
        })
    return findings, errors


# ------------------------------------------------- CWE binding view (0010)
BINDINGS_SCHEMA = "bts-semgrep-bindings-1"


def bindings_view(index: Dict[str, Any]) -> Dict[str, Any]:
    """ADR-0010-style binding view over the semgrep index: rule_id -> CWE
    codes, 1:N. Separate artifact ON PURPOSE — ``standards_bindings.json``
    validates checker ids against platform-native checkers, and these are
    external community rules; merging them there would break that loader.
    Consumers (profile gating over semgrep findings) read this document's
    checker_id namespace directly.

    Pure function over the index — no pattern text is copied (the binding
    rows carry rule_id/lang/CWE only; the clean-room rule from ADR-0018).
    """
    rows = index.get("rows") or []
    checkers: List[Dict[str, Any]] = []
    distinct_cwes: set = set()
    dup_ids = 0
    seen: set = set()
    for r in rows:
        if not isinstance(r, dict):
            continue
        rid = str(r.get("rule_id") or "")
        lang = str(r.get("lang") or "")
        if not rid:
            continue
        key = (rid, lang)
        if key in seen:
            dup_ids += 1
        seen.add(key)
        cwes = sorted({c.strip().upper() for c in (r.get("cwe") or [])
                       if str(c).strip()})
        if not cwes:
            continue
        distinct_cwes.update(cwes)
        checkers.append({
            "checker_id": rid,
            "lang": lang,
            "standards": [{"std": "CWE", "rules": cwes}],
        })
    return {
        "schema": BINDINGS_SCHEMA,
        "generated_from_schema": index.get("schema", SCHEMA),
        "source": "semgrep-community",
        "license": "LGPL-2.1 (rule metadata only; no pattern text copied)",
        "bindings": checkers,
        "summary": {
            "rows_seen": len(rows),
            "bindings": len(checkers),
            "distinct_cwes": len(distinct_cwes),
            "duplicate_rule_lang_rows": dup_ids,
            "rows_without_cwe": len(rows) - len(checkers),
        },
        "honesty": ("CWE codes come from the upstream rules' own metadata; "
                    "the absence of a CWE is recorded as an absent binding, "
                    "never inferred from the rule message."),
    }


# ------------------------------------------------------------------ CLI
def _fmt_int(n: int) -> str:
    return f"{n:,}"


def print_stats(doc: Dict[str, Any], cwe: bool = False, top: int = 20) -> str:
    """ASCII stats block for the stats subcommand (and evidence files)."""
    s = doc.get("summary", {})
    per_lang = s.get("per_language", {})
    root = doc.get("rules_root", "")
    lines = [
        "semgrep rules index - " + str(doc.get("schema", "?")),
        f"  rules root    : {root}",
        f"  files         : {_fmt_int(s.get('files_walked', 0))} walked, "
        f"{_fmt_int(s.get('files_parsed', 0))} parsed, "
        f"{_fmt_int(s.get('files_unparseable', 0))} unparseable",
        f"  rules         : {_fmt_int(s.get('rules_seen', 0))} seen, "
        f"{_fmt_int(s.get('rules_indexed', 0))} indexed, "
        f"{_fmt_int(s.get('rules_other_language', 0))} other-language",
        f"  rows          : {_fmt_int(s.get('rows', 0))} "
        "(" + " / ".join(f"{lang} {_fmt_int(per_lang.get(lang, 0))}"
                         for lang in doc.get("indexed_languages", [])) + ")",
        f"  cwe coverage  : {_fmt_int(s.get('cwe_rows_covered', 0))}/"
        f"{_fmt_int(s.get('cwe_rows_total', 0))} rows carry CWE codes",
    ]
    sev = s.get("severity_histogram", {})
    if sev:
        lines.append("  severity      : " + ", ".join(
            f"{k} {v}" for k, v in list(sev.items())[:8]))
    kinds = s.get("pattern_kinds_totals", {})
    if kinds:
        lines.append("  pattern kinds : " + ", ".join(
            f"{k} {v}" for k, v in list(kinds.items())[:8]))
    if s.get("files_unparseable"):
        lines.append("  unparseable   : " + ", ".join(
            f"{k} {v}" for k, v in (s.get("unparseable_reasons") or {}).items()))
    if cwe:
        hist = s.get("cwe_histogram", {}) or {}
        lines.append(f"  cwe histogram (top {min(top, len(hist))} of {len(hist)}):")
        for code, count in list(hist.items())[:top]:
            lines.append(f"    {code:<10} {_fmt_int(count)}")
        if not hist:
            lines.append("    (no CWE metadata in this index)")
    return "\n".join(lines)


def _resolve_root(explicit: Optional[str]) -> Optional[Path]:
    raw = (explicit or os.environ.get(RULES_ROOT_ENV, "") or "").strip()
    if not raw:
        return None
    return Path(raw)


def main(argv: Optional[List[str]] = None) -> int:
    if yaml is None:  # pragma: no cover - dependency guard
        print(f"semgrep_index error: PyYAML unavailable ({_YAML_IMPORT_ERROR})")
        return 2
    parser = argparse.ArgumentParser(
        prog="python -m misra_guard.semgrep_index",
        description="Build and inspect the semgrep community rules index "
                    "(metadata only; ADR-0018)")
    sub = parser.add_subparsers(dest="cmd", required=True)

    build_p = sub.add_parser(
        "build", help="walk SEMGREP_RULES_ROOT (or --root) and write the index")
    build_p.add_argument("--root", default=None,
                         help=f"external rules tree (default: ${RULES_ROOT_ENV})")
    build_p.add_argument("--out", default=None,
                         help=f"output JSON (default: {DEFAULT_INDEX_PATH})")
    build_p.add_argument("--max-files", type=int, default=None,
                         help="cap files walked (build smoke tests only)")

    stats_p = sub.add_parser(
        "stats", help="print summary counts from a built index")
    stats_p.add_argument("--index", default=None,
                         help=f"index JSON (default: {DEFAULT_INDEX_PATH})")
    stats_p.add_argument("--cwe", action="store_true",
                         help="print the CWE coverage histogram")
    stats_p.add_argument("--top", type=int, default=20,
                         help="histogram rows to show with --cwe (default 20)")

    bind_p = sub.add_parser(
        "bindings", help="derive the ADR-0010-style rule_id -> CWE binding "
                         "view from a built index (separate artifact; the "
                         "platform standards_bindings loader is untouched)")
    bind_p.add_argument("--index", default=None,
                        help=f"index JSON (default: {DEFAULT_INDEX_PATH})")
    bind_p.add_argument("--out", default=None,
                        help="output JSON (default: "
                             "misra_guard/data/semgrep_bindings.json)")

    args = parser.parse_args(argv)
    if args.cmd == "build":
        root = _resolve_root(args.root)
        if root is None:
            print(f"semgrep_index build error: no rules root "
                  f"(pass --root or set {RULES_ROOT_ENV})")
            return 2
        if not root.is_dir():
            print(f"semgrep_index build error: rules root not found: {root}")
            return 2
        out_path = Path(args.out) if args.out else DEFAULT_INDEX_PATH
        doc = build(root, out_path)
        print(print_stats(doc))
        print(f"  index written : {out_path}")
        return 0

    if args.cmd == "bindings":
        index_path = Path(args.index) if args.index else DEFAULT_INDEX_PATH
        try:
            doc = load_index(index_path)
        except (OSError, ValueError) as exc:
            print(f"semgrep_index bindings error: {exc}")
            return 2
        view = bindings_view(doc)
        out_path = Path(args.out) if args.out else \
            DEFAULT_INDEX_PATH.parent / "semgrep_bindings.json"
        atomic_write_json(out_path, view)
        s = view["summary"]
        print(f"semgrep bindings: {s['bindings']} bindings "
              f"({s['distinct_cwes']} distinct CWEs, "
              f"{s['rows_without_cwe']} rows without CWE kept honest, "
              f"{s['duplicate_rule_lang_rows']} duplicate rule-lang rows)")
        print(f"  bindings written: {out_path}")
        return 0

    index_path = Path(args.index) if args.index else DEFAULT_INDEX_PATH
    if not index_path.is_file():
        print(f"semgrep_index stats error: index not found at {index_path} "
              "- run: python -m misra_guard.semgrep_index build")
        return 2
    try:
        doc = load_index(index_path)
    except (OSError, ValueError) as exc:
        print(f"semgrep_index stats error: {exc}")
        return 2
    print(print_stats(doc, cwe=args.cwe, top=args.top))
    return 0


if __name__ == "__main__":
    sys.exit(main())


__all__ = [
    "SCHEMA",
    "RULES_ROOT_ENV",
    "DEFAULT_INDEX_PATH",
    "INDEXED_LANGUAGES",
    "SEVERITY_MAP",
    "SOURCE_TAG",
    "build",
    "build_document",
    "load_index",
    "parse_rules_tree",
    "map_severity",
    "extract_cwe_codes",
    "pattern_fingerprint",
    "iter_rule_files",
    "find_semgrep_binary",
    "semgrep_command",
    "convert_semgrep_json",
    "print_stats",
    "main",
]
