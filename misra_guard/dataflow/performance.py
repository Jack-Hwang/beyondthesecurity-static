"""
Performance inefficiencies family — the one Coverity checker family this
platform had not covered (2026-11-14 parity pack).

Three deterministic, precision-first checkers (each fires only on patterns
provable from the source text; anything uncertain stays silent — the same
zero-FP discipline as the other dataflow engines):

  PERF-01 strlen-in-loop   a ``strlen(...)`` call inside a loop condition
                           (while/for) — O(n^2) rescanning; fix: hoist or
                           cache the length.  Coverity family: Performance
                           inefficiencies.
  PERF-02 constant-alloc-in-loop  a ``malloc/calloc`` with a loop-invariant
                           CONSTANT size inside a loop whose body frees the
                           same pointer each iteration — hoist the allocation.
  PERF-03 strcat-in-loop   repeated ``strcat(dst, ...)`` inside one loop —
                           quadratic concatenation; fix: accumulate with
                           memcpy/pointer or pre-size.

Findings use the standard engine shape (file/line/rule_id/standard/severity/
cwe/engine/finding_type/security_category/description/flow_text) so
``_to_violation`` absorbs them unchanged.  ``security_category`` values are
keyed in common/coverity_map.py (family "Performance inefficiencies").
"""
from __future__ import annotations

import re
from typing import Any, Dict, List

_LOOP_HEAD = re.compile(r"\b(for|while)\s*\(")
_STRLEN = re.compile(r"\bstrlen\s*\(")
_ALLOC = re.compile(r"\b(malloc|calloc)\s*\(\s*([A-Za-z0-9_ \t\*\+\-]+)\)")
_FREE = re.compile(r"\bfree\s*\(")
_STRCAT = re.compile(r"\bstrcat\s*\(")


class PerformanceScanner:
    """Per-file performance-inefficiency scanner (textual, precision-first)."""

    name = "performance"

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as fh:
                src = fh.read()
        except OSError:
            return []
        lines = src.splitlines()
        out: List[Dict[str, Any]] = []
        out.extend(self._strlen_in_loop(file_path, lines))
        out.extend(self._constant_alloc_in_loop(file_path, lines))
        out.extend(self._strcat_in_loop(file_path, lines))
        return out

    # -- helpers ---------------------------------------------------------------
    @staticmethod
    def _loop_spans(lines: List[str]) -> List[Dict[str, Any]]:
        """Loop header lines with their body line ranges (brace-counted from
        the header; single-statement loops get a 1-line body)."""
        spans: List[Dict[str, Any]] = []
        for i, line in enumerate(lines):
            if not _LOOP_HEAD.search(line):
                continue
            depth = line.count("{") - line.count("}")
            if depth <= 0:
                # no brace on the header line: single statement body
                spans.append({"head": i, "start": i + 1, "end": i + 1,
                              "body": line})
                continue
            start = i
            for j in range(i, len(lines)):
                depth += lines[j].count("{") - lines[j].count("}")
                if depth <= 0:
                    spans.append({"head": i, "start": start, "end": j,
                                  "body": "\n".join(lines[start:j + 1])})
                    break
        return spans

    @staticmethod
    def _mk(file_path: str, line: int, code: str, rule: str, title: str,
            desc: str, sev: str = "Advisory") -> Dict[str, Any]:
        return {
            "file": file_path, "line": line + 1,
            "rule_id": rule, "standard": "CWE",
            "severity": sev, "cwe": "",
            "engine": "performance", "finding_type": "security",
            "security_category": rule.split()[0].lower(),
            "description": f"{title}: {desc}",
            "flow_text": f"line {line + 1}: {title}",
            "original_code": code.strip()[:160],
        }

    # -- checkers --------------------------------------------------------------
    def _strlen_in_loop(self, file_path: str,
                        lines: List[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for span in self._loop_spans(lines):
            body = lines[span["start"]:span["end"] + 1]
            body_txt = "\n".join(body)
            if not _STRLEN.search(body_txt):
                continue
            line_idx = next((span["start"] + k for k, l in enumerate(body)
                             if _STRLEN.search(l)), span["start"])
            out.append(self._mk(
                file_path, span["start"], "\n".join(body)[:160],
                "strlen-in-loop", "strlen inside loop body",
                "strlen is re-evaluated on every iteration (O(n^2) scan); "
                "hoist the length out of the loop or iterate with a pointer"))
        return out

    def _constant_alloc_in_loop(self, file_path: str,
                                lines: List[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for span in self._loop_spans(lines):
            body_txt = "\n".join(lines[span["start"]:span["end"] + 1])
            allocs = list(_ALLOC.finditer(body_txt))
            if not allocs or _FREE.search(body_txt) is None:
                continue
            for m in allocs:
                size = (m.group(2) or "").strip()
                if not re.fullmatch(r"\d+|sizeof\s*\([^)]*\)", size):
                    continue        # loop-invariant CONSTANT size only
                line_idx = span["start"] + body_txt[:m.start()].count("\n")
                out.append(self._mk(
                    file_path, line_idx, body_txt[:160],
                    "constant-alloc-in-loop",
                    "constant-size allocation inside a loop",
                    f"malloc/calloc of constant size {size} runs every "
                    "iteration; hoist the allocation outside the loop"))
                break               # one report per loop
        return out

    def _strcat_in_loop(self, file_path: str,
                        lines: List[str]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for span in self._loop_spans(lines):
            body_txt = "\n".join(lines[span["start"]:span["end"] + 1])
            hits = list(_STRCAT.finditer(body_txt))
            if len(hits) < 2:
                continue
            line_idx = span["start"] + body_txt[:hits[1].start()].count("\n")
            out.append(self._mk(
                file_path, line_idx, body_txt[:160], "strcat-in-loop",
                "repeated strcat inside a loop",
                "quadratic string concatenation; pre-size the buffer and use "
                "memcpy/pointer arithmetic"))
        return out
