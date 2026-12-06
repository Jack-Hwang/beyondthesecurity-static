"""
clang Static Analyzer runner — interprocedural, path-sensitive analysis.

This is the engine that closes the biggest gap vs. Coverity/Polyspace: instead of
line/AST pattern matching, clang-sa symbolically explores execution paths *across*
function calls to find NULL dereferences, use-after-free, double-free, leaks,
uninitialized reads, and dead stores.

Invocation: `clang --analyze -Xclang -analyzer-output=text <file>` and parse the
emitted `warning: ... [core.NullDereference]` lines (with checker name in brackets).
Each finding carries a CWE mapping so it can merge with the security scanner.

Absent clang → returns [] (the pipeline still runs cppcheck/clang-tidy + Claude).
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional

from config import settings
from common.file_utils import run_command
from common.tool_health import tool_is_runnable

logger = logging.getLogger("ClangSARunner")

# ── CWE-120 FP guard: a preceding `strlen(src) <= strlen(dst)` length guard ──
# Real-codebase finding (cJSON.c cJSON_SetValuestring): clang's own
# `security.insecureAPI.strcpy` checker is a purely syntactic "don't use
# strcpy" warning — it fires on EVERY strcpy call regardless of whether the
# call site proves the copy is bounded. Two lines above the flagged call, the
# real source has `if (strlen(src) <= strlen(dst)) { strcpy(dst, src); ... }`,
# which provably bounds the copy to dst's existing capacity. Since we cannot
# change clang's own analyzer, this applies the same FP guard the
# string-safety and builtin engines apply, post-hoc on clang's diagnostic, by
# reading the flagged line (and its immediate predecessor) back out of the
# source file. Mirrors the Round-12 branch-guard (pending_guard) approach in
# misra_guard/dataflow/memory_safety.py: only an IMMEDIATELY preceding
# `if (cond)` is trusted as this statement's guard (the common
# `if (cond)\n{\n    stmt;` shape, skipping a lone brace line) — never an
# arbitrary earlier conditional in the function — so this stays a narrow,
# sound suppression and does not hide a genuinely unguarded strcpy.
_GUARD_IF_RE = re.compile(r"^\s*(?:\}\s*)?if\s*\((.*)\)\s*\{?\s*$")


def _clean_src_line(raw: str) -> str:
    """Strip comments and blank out string/char literal contents."""
    code = re.sub(r"/\*.*?\*/", "", raw)
    code = code.split("//", 1)[0]
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
    code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
    return code


def _call_args(clean_line: str, fn: str) -> Optional[List[str]]:
    """Top-level argument strings of the first `fn(...)` call on this
    (already-cleaned) line, or None if the call or its closing paren absent."""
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


def _preceding_guard_cond(lines: List[str], idx: int) -> Optional[str]:
    """Condition text of the `if (...)` immediately preceding lines[idx]
    (0-based), skipping blank lines and a lone opening brace. None if the
    nearest non-blank predecessor is not an `if`."""
    j = idx - 1
    while j >= 0:
        cl = _clean_src_line(lines[j]).strip()
        if not cl or cl == "{":
            j -= 1
            continue
        m = _GUARD_IF_RE.match(cl)
        return m.group(1) if m else None
    return None


def _strlen_guard_proves_safe(cond: str, dst: str, src: str) -> bool:
    """True if `cond` contains a `strlen(src) <= strlen(dst)` comparison (or
    an equivalent ordering / strict form) — the exact shape that makes
    `strcpy(dst, src)` provably bounded by dst's current contents."""
    d, s = re.escape(dst), re.escape(src)
    patterns = (
        r"strlen\s*\(\s*" + s + r"\s*\)\s*<=\s*strlen\s*\(\s*" + d + r"\s*\)",
        r"strlen\s*\(\s*" + d + r"\s*\)\s*>=\s*strlen\s*\(\s*" + s + r"\s*\)",
        r"strlen\s*\(\s*" + s + r"\s*\)\s*<\s*strlen\s*\(\s*" + d + r"\s*\)",
        r"strlen\s*\(\s*" + d + r"\s*\)\s*>\s*strlen\s*\(\s*" + s + r"\s*\)",
    )
    return any(re.search(p, cond) for p in patterns)


def _strcpy_guarded_safe(filepath: str, lineno_1based: int) -> bool:
    """True if the `strcpy(dst, src)` call reported at this 1-based source
    line is protected by an immediately preceding
    `if (strlen(src) <= strlen(dst))`-shaped guard."""
    try:
        with open(filepath, encoding="utf-8", errors="ignore") as fh:
            lines = fh.readlines()
    except OSError:
        return False
    idx = lineno_1based - 1
    if not (0 <= idx < len(lines)):
        return False
    cl = _clean_src_line(lines[idx])
    args = _call_args(cl, "strcpy")
    if not args or len(args) != 2:
        return False
    dst, src = args[0].strip(), args[1].strip()
    if not dst or not src:
        return False
    cond = _preceding_guard_cond(lines, idx)
    if cond is None:
        return False
    return _strlen_guard_proves_safe(cond, dst, src)


# clang-sa checker (bracketed name) -> (CWE, human category)
CHECKER_CWE = {
    "core.NullDereference": ("CWE-476", "NULL Pointer Dereference"),
    "core.DivideZero": ("CWE-369", "Divide By Zero"),
    "core.uninitialized.Assign": ("CWE-457", "Use of Uninitialized Variable"),
    "core.uninitialized.Branch": ("CWE-457", "Use of Uninitialized Variable"),
    "core.UndefinedBinaryOperatorResult": ("CWE-758", "Undefined Behavior"),
    "unix.Malloc": ("CWE-401", "Memory Leak"),
    "cplusplus.NewDelete": ("CWE-416", "Use After Free"),
    "cplusplus.NewDeleteLeaks": ("CWE-401", "Memory Leak"),
    "unix.MallocSizeof": ("CWE-131", "Incorrect Buffer Size"),
    "security.insecureAPI.strcpy": ("CWE-120", "Buffer Overflow (strcpy)"),
    "deadcode.DeadStores": ("CWE-563", "Dead Store / Unused Assignment"),
}


class ClangSARunner:
    def __init__(self):
        self.executable = settings.CLANG_PATH

    def check_installed(self) -> bool:
        # Health = the binary actually RUNS (exit 0 on --version), NOT merely
        # exists on disk. The old os.path.exists short-circuit let a present-but-
        # broken clang count as coverage, so an empty analyzer result was misread
        # as "checked, no violation" (CLAUDE.md 2.1). A bare command on PATH still
        # works: run_command resolves it and a broken/absent tool returns non-zero.
        return tool_is_runnable(self.executable)

    @staticmethod
    def _find_unit(filepath: str, compile_units: Optional[List[Dict[str, Any]]]
                   ) -> Optional[Dict[str, Any]]:
        """Match a build_capture.py compile unit to this file by normalized path."""
        if not compile_units:
            return None
        target = os.path.normcase(os.path.realpath(os.path.abspath(filepath)))
        for unit in compile_units:
            uf = unit.get("file")
            if not uf:
                continue
            if os.path.normcase(os.path.realpath(os.path.abspath(uf))) == target:
                return unit
        return None

    def run(self, filepath: str,
            compile_units: Optional[List[Dict[str, Any]]] = None) -> List[Dict[str, Any]]:
        if not settings.ENABLE_CLANG_SA:
            return []
        if not self.check_installed():
            logger.info("clang not found; skipping interprocedural static analysis.")
            return []

        ext = os.path.splitext(filepath)[1].lower()
        unit = self._find_unit(filepath, compile_units)
        # Prefer the file's REAL per-translation-unit defines/includes/standard captured
        # from compile_commands.json (build_capture.py) over the generic fallback — without
        # this, clang-sa ran blind to the project's actual macros/headers (CLAUDE_OBC gap
        # analysis 2026-10-27) and silently missed anything hidden behind a macro.
        if unit:
            lang_args = ["-x", "c++"] if (ext in (".cpp", ".cc", ".hpp") or
                                          "c++" in (unit.get("language") or "")) else []
            real_incs = []
            for d in unit.get("include_dirs") or []:
                real_incs += ["-I", d]
            for d in unit.get("system_include_dirs") or []:
                real_incs += ["-isystem", d]
            for inc in unit.get("forced_includes") or []:
                real_incs += ["-include", inc]
            for d in unit.get("defines") or []:
                real_incs += ["-D" + d]
            for u in unit.get("undefines") or []:
                real_incs += ["-U" + u]
            std = unit.get("standard")
            std_args = ["-std=" + std] if std else []
            # Still include the file's own directory (headers often sit beside the .c/.cpp
            # with no -I for it) and any operator-configured extras, after the real flags.
            incdir = os.path.dirname(os.path.abspath(filepath))
            extra_incs = []
            for d in settings.CLANG_EXTRA_INCLUDES:
                d = d.strip()
                if d:
                    extra_incs += ["-I", d]
            cmd = [
                self.executable, "--analyze",
                "-Xclang", "-analyzer-output=text",
                "-Xclang", "-analyzer-checker=core,unix,cplusplus,deadcode,security",
                "-ferror-limit=0", "-Wno-everything",
                *std_args, *real_incs, "-I", incdir, *extra_incs, *lang_args, filepath,
            ]
        else:
            lang_args = ["-x", "c++"] if ext in (".cpp", ".cc", ".hpp") else []
            # No captured compile command for this file — fall back to the file's own
            # directory so sibling headers resolve; -ferror-limit=0 and -Wno-everything
            # keep the analyzer running even when some headers are missing (real-world
            # code rarely compiles cleanly out of its build system).
            incdir = os.path.dirname(os.path.abspath(filepath))
            extra_incs = []
            for d in settings.CLANG_EXTRA_INCLUDES:
                d = d.strip()
                if d:
                    extra_incs += ["-I", d]
            cmd = [
                self.executable, "--analyze",
                "-Xclang", "-analyzer-output=text",
                "-Xclang", "-analyzer-checker=core,unix,cplusplus,deadcode,security",
                "-ferror-limit=0", "-Wno-everything", "-I", incdir,
                *extra_incs, *lang_args, filepath,
            ]
        code, stdout, stderr = run_command(cmd)
        # clang-sa emits diagnostics on stderr
        return self._parse(stderr or stdout, filepath)

    def _parse(self, output: str, filepath: str) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        if not output:
            return findings
        # path:line:col: warning: message [checker.Name]
        pattern = re.compile(
            r'^(.*?):(\d+):(\d+):\s+warning:\s+(.*?)(?:\s+\[([^\]]+)\])?$',
            re.MULTILINE,
        )
        for fpath, line_s, _col, msg, checker in pattern.findall(output):
            # Exact match: `not in` (substring) was wrong — "foo.c" is a substring
            # of "foobar.c", so warnings from foo.c would leak into foobar.c results.
            if os.path.basename(fpath).lower() != os.path.basename(filepath).lower():
                continue
            if checker == "security.insecureAPI.strcpy" and _strcpy_guarded_safe(filepath, int(line_s)):
                # clang's checker is purely syntactic (fires on every strcpy);
                # a preceding strlen(src) <= strlen(dst) guard proves this one
                # is bounded — see _strcpy_guarded_safe for the exact shape.
                continue
            cwe, category = CHECKER_CWE.get(checker, ("", "Static Analysis Finding"))
            findings.append({
                "file": filepath,
                "line": int(line_s),
                "rule_id": checker or "clang-analyzer",
                "description": msg.strip(),
                "severity": "Mandatory",
                "engine": "clang-sa",
                "cwe": cwe,
                "security_category": category,
            })
        if findings:
            logger.info(f"clang-sa: {len(findings)} interprocedural finding(s) in {os.path.basename(filepath)}.")
        return findings
