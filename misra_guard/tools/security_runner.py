"""
Security / CWE runner — adds vulnerability-class coverage on top of MISRA style.

MISRA is a coding-standard view; commercial SAST also reports security weaknesses
(CWE). This runner shells out to whichever of these is available:

  - Flawfinder : fast C/C++ source scanner mapping risky API use to CWE
                 (CWE-120 strcpy, CWE-134 format string, CWE-78 system, ...).
  - Semgrep    : pattern engine with `p/c` and `p/cwe-top-25` rulesets and rich
                 CWE metadata in its JSON output.

Both are commonly installed via pip and may live in WSL on Windows. Each finding
is normalized to the same dict shape as the MISRA runners, with engine + CWE so
the aggregator and Claude verification layer can treat them uniformly.

No tool present → returns [] (graceful).
"""
import os
import json
import re
import logging
from typing import List, Dict, Any, Optional

from config import settings
from common.file_utils import run_command
from common.tool_probe_cache import cached_probe
from misra_guard.tools.taint_scanner import TaintScanner

logger = logging.getLogger("SecurityRunner")


def _norm_path(p: str) -> str:
    """Case/slash-insensitive absolute path key (semgrep echoes targets back verbatim)."""
    return os.path.normcase(os.path.abspath(str(p or "")))


class SecurityRunner:
    def __init__(self):
        self._semgrep_batch: Optional[Dict[str, List[Dict[str, Any]]]] = None
        self.flawfinder = settings.FLAWFINDER_PATH
        self.semgrep = settings.SEMGREP_PATH
        self.taint = TaintScanner()

    def _available(self, exe: str) -> bool:
        if os.path.exists(exe):
            return True
        # Short timeout: availability probes must never stall the pipeline when
        # a tool is broken or the PATH entry hangs at startup.  Cached briefly:
        # ``semgrep --version`` alone costs ~5 s and is asked once per file.
        def _probe() -> bool:
            code, _out, _err = run_command([exe, "--version"], timeout=10)
            return code == 0
        return bool(cached_probe(("security_runner", exe, run_command), _probe))

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        if not settings.ENABLE_SECURITY_SCAN:
            return []
        findings: List[Dict[str, Any]] = []
        if self._available(self.flawfinder):
            findings.extend(self._run_flawfinder(filepath))
        if self._available(self.semgrep):
            findings.extend(self._run_semgrep(filepath))
        # Built-in curated scan ALWAYS runs: catches high-confidence dangerous
        # functions that flawfinder's ruleset misses (e.g. rand/srand in 2.0.20)
        # and provides baseline CWE coverage even when no external tool is present.
        findings.extend(self._builtin_scan(filepath, dedup=findings))
        # Interprocedural taint (source→sink across functions): catches the hard
        # cases pattern/single-function tools miss, with no external binary.
        if settings.ENABLE_TAINT_SCAN:
            try:
                taint_findings = self.taint.run(filepath)
                by_key = {(d.get("line"), d.get("cwe")): d for d in findings}
                for t in taint_findings:
                    key = (t.get("line"), t.get("cwe"))
                    if key not in by_key:
                        findings.append(t)
                        by_key[key] = t
                    elif t.get("flow_text") and not by_key[key].get("flow_text"):
                        # A pattern engine already flagged this line/CWE, but the
                        # taint engine has the interprocedural flow trace — enrich
                        # the existing finding rather than drop the richer evidence.
                        by_key[key]["flow_text"] = t["flow_text"]
                        by_key[key]["flow"] = t.get("flow")
                # Taint-informed gating (opt-in): drop pattern scanners' coarse
                # CWE-78 command-injection notes on exec/system calls the taint
                # engine proved take a constant (untainted) argument.
                if settings.ENABLE_TAINT_GATING and self.taint.clean_exec_lines:
                    findings = self._gate_command_injection(
                        findings, self.taint.clean_exec_lines)
            except Exception as e:
                logger.error(f"taint scan failed on {os.path.basename(filepath)}: {e}")
        return findings

    def _gate_command_injection(self, findings: List[Dict[str, Any]],
                                clean_lines) -> List[Dict[str, Any]]:
        """Suppress CWE-78 findings from PATTERN engines on lines the taint engine
        proved untainted. The taint engine's own findings are never gated."""
        kept: List[Dict[str, Any]] = []
        for f in findings:
            is_pattern_cwe78 = (
                f.get("cwe") == "CWE-78"
                and f.get("engine") in ("flawfinder", "builtin", "semgrep")
                and f.get("line") in clean_lines
            )
            if is_pattern_cwe78:
                logger.info(
                    f"taint-gating: suppressed pattern CWE-78 note at "
                    f"line {f.get('line')} (argument proven constant)."
                )
                continue
            kept.append(f)
        return kept

    # ---------------------------------------------------- built-in curated scan
    # ── CWE-120 FP guard: a preceding `strlen(src) <= strlen(dst)` guard ──────
    # Real-codebase finding (cJSON.c cJSON_SetValuestring): this scanner's
    # "strcpy" entry below is a bare word-boundary pattern with no guard
    # awareness, so it (mis)flags `strcpy(dst, src)` even when the two
    # preceding lines are `if (strlen(src) <= strlen(dst))`, which provably
    # bounds the copy. Mirrors the Round-12 branch-guard (pending_guard)
    # approach in misra_guard/dataflow/memory_safety.py: only an IMMEDIATELY
    # preceding `if (cond)` is trusted as this statement's guard (the common
    # `if (cond)\n{\n    stmt;` shape, skipping a lone brace line) — never an
    # arbitrary earlier conditional in the function — so this stays a narrow,
    # sound suppression and does not hide a genuinely unguarded strcpy.
    _GUARD_IF_RE = re.compile(r"^\s*(?:\}\s*)?if\s*\((.*)\)\s*\{?\s*$")

    @staticmethod
    def _strip_comments_strings(raw: str) -> str:
        code = re.sub(r"/\*.*?\*/", "", raw)
        code = code.split("//", 1)[0]
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
        code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
        return code

    @staticmethod
    def _call_args(clean_line: str, fn: str) -> Optional[List[str]]:
        m = re.search(r"(?<![\w])" + re.escape(fn) + r"\s*\(", clean_line)
        if not m:
            return None
        start = clean_line.index("(", m.start())
        depth = 0
        for k in range(start, len(clean_line)):
            ch = clean_line[k]
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    inner = clean_line[start + 1:k]
                    parts, d, cur = [], 0, []
                    for c in inner:
                        if c in "([{":
                            d += 1
                        elif c in ")]}":
                            d -= 1
                        if c == "," and d == 0:
                            parts.append("".join(cur).strip())
                            cur = []
                        else:
                            cur.append(c)
                    parts.append("".join(cur).strip())
                    return parts
        return None

    @classmethod
    def _preceding_guard_cond(cls, lines: List[str], idx0: int) -> Optional[str]:
        """Condition text of the `if (...)` immediately preceding lines[idx0]
        (0-based), skipping blank lines and a lone opening brace."""
        j = idx0 - 1
        while j >= 0:
            cl = cls._strip_comments_strings(lines[j]).strip()
            if not cl or cl == "{":
                j -= 1
                continue
            m = cls._GUARD_IF_RE.match(cl)
            return m.group(1) if m else None
        return None

    @staticmethod
    def _strlen_guard_proves_safe(cond: str, dst: str, src: str) -> bool:
        d, s = re.escape(dst), re.escape(src)
        patterns = (
            r"strlen\s*\(\s*" + s + r"\s*\)\s*<=\s*strlen\s*\(\s*" + d + r"\s*\)",
            r"strlen\s*\(\s*" + d + r"\s*\)\s*>=\s*strlen\s*\(\s*" + s + r"\s*\)",
            r"strlen\s*\(\s*" + s + r"\s*\)\s*<\s*strlen\s*\(\s*" + d + r"\s*\)",
            r"strlen\s*\(\s*" + d + r"\s*\)\s*>\s*strlen\s*\(\s*" + s + r"\s*\)",
        )
        return any(re.search(p, cond) for p in patterns)

    @classmethod
    def _strcpy_guarded_safe(cls, clean_line: str, lines: List[str], idx0: int) -> bool:
        """True if the `strcpy(dst, src)` call on lines[idx0] (already
        comment/string-stripped as `clean_line`) is protected by an
        immediately preceding `if (strlen(src) <= strlen(dst))`-shaped guard."""
        args = cls._call_args(clean_line, "strcpy")
        if not args or len(args) != 2:
            return False
        dst, src = args[0].strip(), args[1].strip()
        if not dst or not src:
            return False
        cond = cls._preceding_guard_cond(lines, idx0)
        if cond is None:
            return False
        return cls._strlen_guard_proves_safe(cond, dst, src)

    # function -> (CWE, message). Curated to near-zero false positives: these
    # functions are security-relevant essentially whenever they appear.
    _DANGEROUS = {
        "gets":    ("CWE-242", "Use of inherently unsafe gets(); use fgets()."),
        "rand":    ("CWE-330", "Predictable PRNG rand(); use a CSPRNG for security."),
        "srand":   ("CWE-330", "Seeding predictable PRNG; use a CSPRNG for security."),
        "mktemp":  ("CWE-377", "Insecure temp file mktemp(); use mkstemp()."),
        "tmpnam":  ("CWE-377", "Insecure temp name tmpnam(); use mkstemp()."),
        "tempnam": ("CWE-377", "Insecure temp name tempnam(); use mkstemp()."),
        "getpass": ("CWE-477", "Obsolete getpass(); use a maintained alternative."),
        "strcpy":  ("CWE-120", "Unbounded strcpy(); use strncpy()/snprintf()."),
        "strcat":  ("CWE-120", "Unbounded strcat(); use strncat()/snprintf()."),
        "sprintf": ("CWE-120", "Unbounded sprintf(); use snprintf()."),
        "system":  ("CWE-78",  "Shell command via system(); avoid or sanitize input."),
    }

    def _builtin_scan(self, filepath: str, dedup: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return []
        # Avoid duplicating a (line, cwe) another engine already reported.
        seen = {(d.get("line"), d.get("cwe")) for d in dedup}
        out: List[Dict[str, Any]] = []
        in_block_comment = False
        for idx, raw in enumerate(lines, 1):
            code = raw
            # Drop content inside an open /* ... */ block spanning lines.
            if in_block_comment:
                end = code.find("*/")
                if end == -1:
                    continue
                code = code[end + 2:]
                in_block_comment = False
            # Strip same-line block comments, then detect an unterminated one.
            code = re.sub(r'/\*.*?\*/', '', code)
            if "/*" in code:
                code = code[:code.find("/*")]
                in_block_comment = True
            # Strip // line comments and string literals (a "system(" inside a
            # string/comment is not a call — this was a real FP source).
            code = code.split("//", 1)[0]
            code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
            for fn, (cwe, msg) in self._DANGEROUS.items():
                # word-boundary call: fn immediately followed by '('
                if re.search(r'(?<![\w])' + re.escape(fn) + r'\s*\(', code):
                    if fn == "strcpy" and self._strcpy_guarded_safe(code, lines, idx - 1):
                        continue   # strlen(src) <= strlen(dst) guard proves this copy is bounded
                    if (idx, cwe) in seen:
                        continue
                    seen.add((idx, cwe))
                    out.append({
                        "file": filepath, "line": idx,
                        "rule_id": f"builtin:{fn}",
                        "description": msg,
                        "severity": "Mandatory" if cwe in ("CWE-120", "CWE-78", "CWE-242") else "Required",
                        "engine": "builtin",
                        "cwe": cwe,
                        "security_category": fn,
                    })

            # Allocation-size integer overflow (CWE-190/131): a multiplication inside
            # malloc/realloc/alloca size can wrap. calloc is the safe form (excluded).
            if re.search(r'(?<![\w])(malloc|realloc|alloca)\s*\([^;]*\*', code):
                if (idx, "CWE-190") not in seen:
                    seen.add((idx, "CWE-190"))
                    out.append({
                        "file": filepath, "line": idx,
                        "rule_id": "builtin:alloc-size-overflow",
                        "description": "Multiplication in allocation size may integer-overflow; "
                                       "validate the factors or use calloc().",
                        "severity": "Required",
                        "engine": "builtin",
                        "cwe": "CWE-190",
                        "security_category": "alloc-size-overflow",
                    })
        if out:
            logger.info(f"builtin scan: {len(out)} dangerous-function finding(s) in {os.path.basename(filepath)}.")
        return out

    # -------------------------------------------------------------- flawfinder
    def _run_flawfinder(self, filepath: str) -> List[Dict[str, Any]]:
        # CSV output is the most stable to parse across versions.
        # Measured tuning: default flawfinder flags benign fixed-size char[] decls
        # (FP). --falsepositive suppresses those; --minlevel drops low-confidence
        # hits, raising precision with negligible recall loss on real defects.
        cmd = [self.flawfinder, "--csv", "--quiet",
               f"--minlevel={settings.FLAWFINDER_MIN_LEVEL}"]
        if settings.FLAWFINDER_FALSEPOSITIVE:
            cmd.append("--falsepositive")
        cmd.append(filepath)
        code, stdout, stderr = run_command(cmd)
        out = stdout or ""
        findings: List[Dict[str, Any]] = []
        if not out.strip():
            return findings
        import csv
        import io
        try:
            reader = csv.DictReader(io.StringIO(out))
            for row in reader:
                line = int(row.get("Line", 0) or 0)
                cwes = row.get("CWEs", "") or ""
                cwe = ""
                m = re.search(r'CWE-\d+', cwes)
                if m:
                    cwe = m.group(0)
                level = int(row.get("Level", 0) or 0)
                severity = "Mandatory" if level >= 4 else "Required" if level >= 2 else "Advisory"
                findings.append({
                    "file": filepath,
                    "line": line,
                    "rule_id": (row.get("Category", "") or "flawfinder") + ":" + (row.get("Name", "") or ""),
                    "description": row.get("Warning", "") or "Security-sensitive API usage.",
                    "severity": severity,
                    "engine": "flawfinder",
                    "cwe": cwe,
                    "security_category": row.get("Name", "") or "Security",
                })
        except Exception as e:
            logger.error(f"Failed to parse flawfinder CSV: {e}")
        if findings:
            logger.info(f"flawfinder: {len(findings)} CWE finding(s) in {os.path.basename(filepath)}.")
        return findings

    # ----------------------------------------------------------------- semgrep
    def _semgrep_cmd(self, targets: List[str]) -> List[str]:
        # Multiple rulesets incl. security-audit/cwe-top-25 enable taint (source->sink)
        # detection for injection, format-string and similar dataflow weaknesses.
        cmd = [self.semgrep]
        for rs in settings.SEMGREP_RULESETS:
            rs = rs.strip()
            if rs:
                cmd += ["--config", rs]
        cmd += ["--json", "--quiet"] + list(targets)
        return cmd

    def prefetch_semgrep(self, filepaths: List[str], chunk: int = 20) -> int:
        """Run semgrep ONCE per chunk of files instead of once per file.

        Every semgrep start costs ~10-14 s of rule loading; per file that made a scan
        of N files spend ~N x 14 s here (measured: 4 of the 5 minutes-per-hundred-files
        of a two-file folder scan). Results are grouped by the path semgrep echoes back.
        Safety: a chunk whose output is unusable, or in which ANY result cannot be
        matched to a requested file, is NOT cached - those files fall back to the
        per-file run, so findings are never silently dropped. Returns files covered.
        """
        self._semgrep_batch = {}
        if not settings.ENABLE_SECURITY_SCAN or not self._available(self.semgrep):
            return 0
        files, seen = [], set()
        for p in filepaths or []:
            n = _norm_path(p)
            if n not in seen and os.path.isfile(p):
                seen.add(n)
                files.append(p)
        if len(files) < 2:
            return 0                       # a single file is already a single process
        covered = 0
        for i in range(0, len(files), chunk):
            part = files[i:i + chunk]
            code, stdout, _err = run_command(self._semgrep_cmd(part),
                                             timeout=max(300, 30 * len(part)))
            if not (stdout or "").strip():
                continue
            try:
                data = json.loads(stdout)
            except json.JSONDecodeError:
                continue
            by_path: Dict[str, List[Dict[str, Any]]] = {_norm_path(p): [] for p in part}
            unmatched = 0
            for res in data.get("results", []):
                n = _norm_path(res.get("path", ""))
                if n in by_path:
                    by_path[n].append(res)
                else:
                    unmatched += 1
            if unmatched:
                logger.warning("semgrep batch: %d result(s) not matched to a requested "
                               "file - falling back to per-file runs for this chunk", unmatched)
                continue
            self._semgrep_batch.update(by_path)
            covered += len(part)
        return covered

    def _run_semgrep(self, filepath: str) -> List[Dict[str, Any]]:
        batch = self._semgrep_batch
        if batch is not None:
            hit = batch.get(_norm_path(filepath))
            if hit is not None:
                return self._semgrep_findings(hit, filepath)
        code, stdout, stderr = run_command(self._semgrep_cmd([filepath]))
        findings: List[Dict[str, Any]] = []
        if not (stdout or "").strip():
            return findings
        try:
            data = json.loads(stdout)
        except json.JSONDecodeError:
            logger.warning("semgrep output was not valid JSON; skipping.")
            return findings
        return self._semgrep_findings(data.get("results", []), filepath)

    def _semgrep_findings(self, results: List[Dict[str, Any]], filepath: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        for res in results:
            extra = res.get("extra", {})
            meta = extra.get("metadata", {})
            cwe_field = meta.get("cwe", "")
            if isinstance(cwe_field, list):
                cwe_field = cwe_field[0] if cwe_field else ""
            m = re.search(r'CWE-\d+', str(cwe_field))
            cwe = m.group(0) if m else ""
            sev_map = {"ERROR": "Mandatory", "WARNING": "Required", "INFO": "Advisory"}
            # Taint-mode rules carry a dataflow trace; flag them for the report.
            is_taint = extra.get("dataflow_trace") is not None or meta.get("vulnerability_class")
            findings.append({
                "file": filepath,
                "line": int(res.get("start", {}).get("line", 0) or 0),
                "rule_id": res.get("check_id", "semgrep"),
                "description": extra.get("message", "") or "Security pattern matched.",
                "severity": sev_map.get(str(extra.get("severity", "WARNING")).upper(), "Required"),
                "engine": "semgrep-taint" if is_taint else "semgrep",
                "cwe": cwe,
                "security_category": str(cwe_field) or "Security",
            })
        if findings:
            logger.info(f"semgrep: {len(findings)} CWE finding(s) in {os.path.basename(filepath)}.")
        return findings
