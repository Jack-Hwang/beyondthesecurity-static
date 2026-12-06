"""SARIF 2.1.0 output for prover_guard verdicts (PX-AC-1, round 16).

Structural conventions follow the platform's house pattern
(dataflow_guard/sarif.py): same schema URI, same driver shape, sorted JSON on
write.  Mapping rules (PX-AC-1):

  red    -> result, level "error"   (violation proven reachable on every path)
  orange -> result, level "warning" (violation possible on some path, i.e.
            "not excluded"; orange is never a confirmed bug)
  green  -> NO result (proven impossible = not a finding); the count is
            reported in runs[0].properties only
  gray   -> NO result -- dead code is not a finding: an unreachable check site
            has nothing to judge, so it is recorded only as the gray-count run
            property (documented per PX-AC-1).

Every red/orange result carries an evidence snapshot REFERENCE (function +
sha256 digest of the stored domain-state snapshot) via ``partialFingerprints``
(stable fingerprint for result dedup) and ``attachments`` (pointer to the
evidence JSON that holds the full snapshot).  The full snapshot payload itself
stays in evidence/prover_latest.json -- SARIF carries the reference, not the
state.

Determinism contract (PX-AC-1): identical verdicts + evidence produce
byte-identical SARIF.  Keys are sorted, results and rules are emitted in
sorted order, and NO timestamp is written inside the document; a timestamp can
only enter via the explicitly injectable ``generated_utc`` parameter (callers
that want one pass it, nobody else does).

``verdicts`` is a dict keyed by ``"function|check_id"`` (CheckVerdict.key).
Values are verdict JSON dicts (CheckVerdict.to_json()); an optional extra
``"site"`` entry ({"uri": fixture path, "block": block id}) makes the result
location resolvable to the CFG site -- without it the result falls back to the
logical name only.  Plain color strings are also tolerated (message is then
built from the key + color alone).
"""
from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

SARIF_VERSION: str = "2.1.0"
SARIF_SCHEMA_URI: str = (
    "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/"
    "Schemata/sarif-schema-2.1.0.json"
)

TOOL_NAME: str = "BTS prover_guard"
TOOL_URI: str = "https://bts-security.local/tools/prover-guard"

RULE_PREFIX: str = "BTS-PROVER-"

#: Conventional location of the full evidence JSON a result's attachment
#: points at (ADR-0006 "latest" convention); callers may override.
DEFAULT_EVIDENCE_URI: str = "evidence/prover_latest.json"

LEVEL_BY_COLOR: Dict[str, str] = {"red": "error", "orange": "warning"}

#: Colors that NEVER become SARIF results (with the reasons): green is a
#: proven-impossible verdict (a safety proof, not a finding) and gray is an
#: unreachable check site (dead code is not a finding).
NON_RESULT_COLORS: Tuple[str, ...] = ("green", "gray")


# --------------------------------------------------------------------------
# CFG site resolution (fixture -> SARIF location)
# --------------------------------------------------------------------------

def resolve_sites(program: Any) -> Dict[str, Dict[str, str]]:
    """Map ``"function|check_id"`` -> CFG site for every check op in a loaded
    prover-cfg-v1 program (engine.parse_program / load_program result).

    The site is {"uri": <fixture path>, "block": <block id>}: fixtures carry
    no line/column info, so the SARIF location is the fixture artifact plus a
    logicalLocations entry naming function.block -- and results without a
    resolved site fall back to the logical name only.
    """
    sites: Dict[str, Dict[str, str]] = {}
    for fname in sorted(getattr(program, "functions", {})):
        fcfg = program.functions[fname]
        for bid, block in fcfg.blocks.items():
            for op in block.ops:
                if op.get("op") == "check":
                    sites[f"{fname}|{op.get('id')}"] = {
                        "uri": str(getattr(program, "path", "")),
                        "block": bid,
                    }
    return sites


# --------------------------------------------------------------------------
# SARIF document construction
# --------------------------------------------------------------------------

def _parts(key: str, value: Any) -> Dict[str, Any]:
    """Normalize one verdict entry into its flat parts."""
    if isinstance(value, str):  # tolerated bare-color form
        fname, _, cid = key.partition("|")
        return {"function": fname, "check_id": cid, "color": value,
                "kind": "", "reason": "", "evidence": {}, "site": None}
    fname, _, cid = key.partition("|")
    return {
        "function": str(value.get("function", fname)),
        "check_id": str(value.get("check_id", cid)),
        "color": str(value.get("color", "")),
        "kind": str(value.get("kind", "")),
        "reason": str(value.get("reason", "")),
        "evidence": value.get("evidence") if isinstance(value.get("evidence"), dict) else {},
        "site": value.get("site") if isinstance(value.get("site"), dict) else None,
    }


def _state_digest(evidence: Dict[str, Any]) -> Optional[str]:
    """sha256 over the canonical JSON of the stored state snapshot; None when
    the verdict carries no snapshot (then no fingerprint/attachment is emit)."""
    if "state" not in evidence:
        return None
    payload = json.dumps(evidence["state"], ensure_ascii=True,
                         sort_keys=True, separators=(",", ":"))
    return "sha256:" + hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _location(function: str, check_id: str, site: Optional[Dict[str, str]]) -> Dict[str, Any]:
    """CFG site from the fixture when resolvable; logical name only otherwise."""
    logical = {"name": check_id, "fullyQualifiedName": f"{function}.{check_id}"}
    if site and site.get("uri"):
        block = str(site.get("block", ""))
        fq = f"{function}.{block}.{check_id}" if block else f"{function}.{check_id}"
        logical = {"name": block or check_id, "fullyQualifiedName": fq}
        return {
            "physicalLocation": {"artifactLocation": {"uri": site["uri"]}},
            "logicalLocations": [logical],
        }
    return {"logicalLocations": [logical]}


def build_sarif_document(verdicts: Dict[str, Any],
                         evidence_report: Optional[Dict[str, Any]] = None, *,
                         generated_utc: Optional[str] = None,
                         tool_version: str = "0.1.0",
                         evidence_uri: str = DEFAULT_EVIDENCE_URI) -> Dict[str, Any]:
    """Render prover verdicts as a deterministic SARIF 2.1.0 document.

    ``generated_utc`` is the ONLY timestamp inlet (injectable; default None ->
    no timestamp anywhere in the document).
    """
    results: List[Dict[str, Any]] = []
    rules: Dict[str, Dict[str, Any]] = {}
    counts: Dict[str, int] = {c: 0 for c in ("green", "orange", "red", "gray")}

    for key in sorted(verdicts):
        parts = _parts(key, verdicts[key])
        color = parts["color"]
        if color in counts:
            counts[color] += 1
        if color in NON_RESULT_COLORS:
            # green (proven safe) and gray (dead code is not a finding) are
            # never results; they surface via the run properties counts only.
            continue
        level = LEVEL_BY_COLOR.get(color)
        if level is None:
            continue  # unknown color: never invent a SARIF level
        rule_id = RULE_PREFIX + (parts["kind"].upper() or parts["check_id"].upper())
        digest = _state_digest(parts["evidence"])
        result: Dict[str, Any] = {
            "ruleId": rule_id,
            "level": level,
            "message": {
                "text": (f"[{color.upper()}] {parts['kind']} check "
                         f"'{parts['check_id']}' in function '{parts['function']}': "
                         f"{parts['reason']}").rstrip(": "),
            },
            "locations": [_location(parts["function"], parts["check_id"], parts["site"])],
            "properties": {
                "color": color,
                "check-kind": parts["kind"],
                "function": parts["function"],
            },
        }
        if digest:
            fingerprint = f"{parts['function']}@{digest}"
            result["partialFingerprints"] = {"btsProverEvidence": fingerprint}
            result["attachments"] = [{
                "artifactLocation": {"uri": evidence_uri},
                "description": {"text": (
                    f"evidence snapshot: function={parts['function']} state={digest}"
                )},
            }]
            result["properties"]["evidence-state-digest"] = digest
        results.append(result)
        if rule_id not in rules:
            rules[rule_id] = {
                "id": rule_id,
                "name": parts["kind"].lower() or parts["check_id"].lower(),
                "shortDescription": {"text": (
                    f"{parts['kind']} check: red = violation proven reachable on every "
                    f"path (error); orange = violation possible on some path, i.e. not "
                    f"excluded (warning). Green/gray checks are never results."
                )},
                "properties": {"check-kind": parts["kind"]},
            }

    run: Dict[str, Any] = {
        "tool": {
            "driver": {
                "name": TOOL_NAME,
                "version": tool_version,
                "informationUri": TOOL_URI,
                "rules": [rules[rid] for rid in sorted(rules)],
            },
        },
        "results": results,
        "properties": {
            "schema": "bts-prover-sarif-v1",
            "evidence-schema": (evidence_report or {}).get(
                "schema", "bts-prover-evidence-v1"),
            "counts": counts,
            "green-count": counts["green"],
            "gray-count": counts["gray"],
            "result-count": len(results),
        },
    }
    if generated_utc:
        run["invocations"] = [{"executionSuccessful": True, "endTimeUtc": generated_utc}]
    return {
        "$schema": SARIF_SCHEMA_URI,
        "version": SARIF_VERSION,
        "runs": [run],
    }


def write_sarif_document(verdicts: Dict[str, Any], path: str, *,
                         evidence_report: Optional[Dict[str, Any]] = None,
                         **opts: Any) -> str:
    """Write the SARIF document to ``path`` (sorted keys, ASCII-safe); return
    the path as text.  Same bytes for the same inputs, always."""
    doc = build_sarif_document(verdicts, evidence_report, **opts)
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(doc, ensure_ascii=True, indent=2, sort_keys=True),
                 encoding="utf-8")
    return str(p)


__all__ = [
    "DEFAULT_EVIDENCE_URI",
    "LEVEL_BY_COLOR",
    "NON_RESULT_COLORS",
    "RULE_PREFIX",
    "SARIF_SCHEMA_URI",
    "SARIF_VERSION",
    "TOOL_NAME",
    "build_sarif_document",
    "resolve_sites",
    "write_sarif_document",
]
