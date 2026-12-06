"""
Resource-leak dataflow — the Coverity RESOURCE_LEAK family for OS handles that the
lock engine's sibling logic covers for mutexes: a file/socket/directory handle
acquired and then NOT released on some exit path.

  CWE-772  Missing release of resource after effective lifetime  (FILE*, DIR*)
  CWE-775  Missing release of file descriptor or handle          (fd from open/socket)

    f = fopen(path, "r");
    if (err) return -1;        // <- f leaks on this path
    ...
    fclose(f);

Precision (mirrors the lock engine, which ships 0-FP): a leak is reported ONLY when
  * the handle is released SOMEWHERE in the same function (intent-to-release), and
  * the handle does NOT ESCAPE — it is not returned, not stored into another lvalue,
    and not passed to any non-releaser call (all of which may transfer ownership).
So a factory that returns the handle, or hands it to a helper that closes it, is
never flagged; only a purely-local handle closed on the main path but leaked on an
early return / fall-through is.

Intra-procedural, offline, no toolchain; findings carry a flow trace.
"""
import os
import re
import logging
from typing import List, Dict, Any, Tuple

from misra_guard.dataflow.concurrency import (
    _clean_lines, _pieces, _call_arg, _norm, _parse_functions, _ID)

logger = logging.getLogger("ResourceLeak")

# acquirer -> (releaser, cwe, kind-label). The acquired handle is the LHS of the
# assignment `h = acquirer(...)`.
_ACQUIRERS = {
    "fopen":    ("fclose",  "CWE-772", "FILE*"),
    "fdopen":   ("fclose",  "CWE-772", "FILE*"),
    "freopen":  ("fclose",  "CWE-772", "FILE*"),
    "popen":    ("pclose",  "CWE-772", "pipe stream"),
    "opendir":  ("closedir","CWE-772", "DIR*"),
    "open":     ("close",   "CWE-775", "file descriptor"),
    "openat":   ("close",   "CWE-775", "file descriptor"),
    "socket":   ("close",   "CWE-775", "socket"),
    "accept":   ("close",   "CWE-775", "socket"),
    "creat":    ("close",   "CWE-775", "file descriptor"),
}
_RELEASERS = {"fclose", "pclose", "closedir", "close"}


def _assigned_lhs(code: str):
    """`h = rhs` → 'h' (not ==, <=, …); else None."""
    m = re.match(r"^\s*(?:[A-Za-z_][\w\s\*]*?[\s\*])?(" + _ID +
                 r")\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(.*)$", code)
    return (m.group(1), m.group(2)) if m else (None, None)


class ResourceLeakScanner:
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        clean = _clean_lines(raw)
        findings: List[Dict[str, Any]] = []
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            self._scan_fn(filepath, _pieces(fn.body), findings)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: x["line"]):
            k = (f["line"], f["cwe"], f["_key"])
            if k not in seen:
                seen.add(k)
                f.pop("_key", None)
                out.append(f)
        if out:
            logger.info("resource-leak: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    def _scan_fn(self, filepath, stmts, findings):
        # Pass 1: released-anywhere set + escaped set (ownership may transfer).
        released_ever, escaped = set(), set()
        acq_vars = set()
        for _ln, code in stmts:
            lhs, rhs = _assigned_lhs(code)
            if lhs and rhs and any(re.search(r"(?<![\w])" + a + r"\s*\(", rhs) for a in _ACQUIRERS):
                acq_vars.add(lhs)
        for _ln, code in stmts:
            for r in _RELEASERS:
                a = _call_arg(code, r, 0)
                if a is not None:
                    released_ever.add(_norm(a))
            # escape: `return ...h...`
            mret = re.match(r"^return\b(.*)$", code.strip())
            if mret:
                for v in acq_vars:
                    if re.search(r"\b" + re.escape(v) + r"\b", mret.group(1)):
                        escaped.add(v)
            # escape: `other = ...h...` (stored into a different lvalue)
            lhs, rhs = _assigned_lhs(code)
            if lhs and rhs:
                for v in acq_vars:
                    if v != lhs and re.search(r"\b" + re.escape(v) + r"\b", rhs):
                        escaped.add(v)
            # escape: passed to a NON-releaser call
            for v in acq_vars:
                if re.search(r"(?<![\w])(" + _ID + r")\s*\([^)]*\b" + re.escape(v) + r"\b", code):
                    for mcall in re.finditer(r"(?<![\w])(" + _ID + r")\s*\(([^)]*)\)", code):
                        fnname, args = mcall.group(1), mcall.group(2)
                        if fnname in _ACQUIRERS or fnname in _RELEASERS:
                            continue
                        if re.search(r"\b" + re.escape(v) + r"\b", args):
                            escaped.add(v)

        # Pass 2: track held handles; flag leak on a bare return and at fall-through.
        held: Dict[str, Tuple[int, str, str, str]] = {}   # var -> (line, releaser, cwe, kind)
        for lineno, code in stmts:
            # a release clears the handle
            for r in _RELEASERS:
                a = _call_arg(code, r, 0)
                if a is not None:
                    held.pop(_norm(a), None)
            # an acquisition assignment
            lhs, rhs = _assigned_lhs(code)
            if lhs and rhs:
                for acq, (rel, cwe, kind) in _ACQUIRERS.items():
                    if re.match(r"(?:\([^)]*\)\s*)?(?<![\w])" + acq + r"\s*\(", rhs):
                        v = _norm(lhs)
                        if v in released_ever and v not in escaped:
                            # Re-acquisition without prior release: the old handle is
                            # silently overwritten and permanently lost.
                            if v in held:
                                old_aline, old_rel, old_cwe, old_kind = held[v]
                                findings.append(self._mk(
                                    filepath, lineno, old_cwe, "Required",
                                    "resource-leak-on-reassign",
                                    f"Resource leak: the {old_kind} acquired at line "
                                    f"{old_aline} is overwritten at line {lineno} without "
                                    f"calling {old_rel}() first — the original handle is "
                                    f"permanently lost.",
                                    [{"line": old_aline,
                                      "desc": f"{old_kind} acquired"},
                                     {"line": lineno,
                                      "desc": f"handle overwritten without {old_rel}() "
                                              f"→ original {old_kind} leaks"}],
                                    key=f"{v}@{old_aline}"))
                            held[v] = (lineno, rel, cwe, kind)
                        break
                else:
                    # reassignment of a tracked var to a non-acquirer clears it
                    if _norm(lhs) in held:
                        held.pop(_norm(lhs), None)
            # a bare return while a handle is held → leak on this path
            if re.match(r"^return\b", code.strip()):
                for v, (aline, rel, cwe, kind) in list(held.items()):
                    findings.append(self._mk(filepath, lineno, cwe, "Required",
                        "resource-leak-on-return",
                        f"Resource leak: the {kind} acquired at line {aline} is not "
                        f"released with {rel}() before the return at line {lineno} — it "
                        f"leaks on this path. Release it on every exit (or use RAII/goto-cleanup).",
                        [{"line": aline, "desc": f"{kind} acquired"},
                         {"line": lineno, "desc": f"return without {rel}() → leak"}], key=v))
        # fall-through exit: any still-held handle leaks
        for v, (aline, rel, cwe, kind) in held.items():
            findings.append(self._mk(filepath, aline, cwe, "Required",
                "resource-leak-at-exit",
                f"Resource leak: the {kind} acquired at line {aline} is never released "
                f"with {rel}() on the function's fall-through exit — it leaks. Ensure a "
                f"{rel}() on every path.",
                [{"line": aline, "desc": f"{kind} acquired"},
                 {"line": aline, "desc": f"no {rel}() on the fall-through path → leak"}], key=v))

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, flow, key=""):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "resource-leak",
                "finding_type": "security", "security_category": cat, "description": desc,
                "flow": flow, "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow),
                "_key": key}
