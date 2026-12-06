"""
Interprocedural taint scanner — the gap our own benchmark (RESULTS.md) called out.

flawfinder is pattern-only (it flags `system(x)` regardless of whether `x` is a
literal or attacker-controlled). cppcheck's dataflow is strong but largely
single-function. The genuinely hard, high-value case for security is a *tainted
source flowing across function boundaries into a dangerous sink*:

    char *p = getenv("CMD");     // source (attacker-controlled)
    run(p);                      // p handed to another function ...
    void run(char *s){ system(s); }   // ... which reaches a sink → CWE-78

This module does a small, conservative taint analysis:
  1. split the file into functions,
  2. seed taint from sources (getenv/argv/fgets/scanf/recv/read/fread),
  3. propagate along assignments and copy-like calls within a function,
  4. propagate ACROSS calls (a tainted argument taints the callee's parameter),
     iterating to a fixpoint so multi-hop chains resolve,
  5. report when tainted data reaches a sink argument that matters
     (command exec, format string, unbounded copy, path open, memcpy length).

It is deliberately conservative (literals and sanitized values are not tainted;
only specific sink argument positions are checked) to keep precision high — a
security tool that cries wolf gets turned off. No external binary required, so it
runs everywhere, including air-gapped/embedded builds.
"""
import os
import re
import logging
from typing import List, Dict, Any, Tuple, Set, Optional

logger = logging.getLogger("TaintScanner")

# ------------------------------------------------------------------ sources
# Calls whose RETURN value is attacker-controlled: `p = getenv(...)`.
_SOURCE_RETURNS = {"getenv", "getlogin", "readline"}
# Calls that taint an OUTPUT buffer argument (name -> arg index that gets filled).
_SOURCE_OUTPARAMS = {
    "fgets": 0, "gets": 0, "read": 1, "recv": 1, "fread": 0, "recvfrom": 1,
}
# scanf-family taint every &var / var pointer argument after the format string.
_SOURCE_SCANF = {"scanf": 1, "fscanf": 2, "sscanf": 2}

# Sanitizers — a value produced by one of these is treated as NEUTRALIZED, so
# `clean = escape(tainted)` un-taints `clean`. Deliberately a small, explicit list
# (no name-guessing) so we never silently suppress a real flow; extend per project.
_SANITIZERS = {
    "escape", "shell_escape", "shell_quote", "quote_arg", "sanitize", "sanitize_path",
    "validate_input", "sqlite3_mprintf", "sqlite3_snprintf", "realpath_checked",
}

# ------------------------------------------------------------------- sinks
# name -> list of (arg_index_to_check, cwe, message). If ANY listed argument is
# tainted, it is a finding. Index is 0-based within the call's argument list.
_SINKS: Dict[str, List[Tuple[int, str, str]]] = {
    # OS command injection — the whole command / program path is attacker-set.
    "system":  [(0, "CWE-78", "Tainted data reaches system(); OS command injection.")],
    "popen":   [(0, "CWE-78", "Tainted data reaches popen(); OS command injection.")],
    # exec-family: a tainted PATH *or* any tainted argument (the command string
    # passed to `sh -c`) is command injection → check every argument (index -1).
    "execl":   [(-1, "CWE-78", "Tainted argument reaches execl(); command injection.")],
    "execlp":  [(-1, "CWE-78", "Tainted argument reaches execlp(); command injection.")],
    "execv":   [(-1, "CWE-78", "Tainted argument reaches execv(); command injection.")],
    "execvp":  [(-1, "CWE-78", "Tainted argument reaches execvp(); command injection.")],
    "execle":  [(-1, "CWE-78", "Tainted argument reaches execle(); command injection.")],
    "_execl":  [(-1, "CWE-78", "Tainted argument reaches _execl(); command injection.")],
    "_execlp": [(-1, "CWE-78", "Tainted argument reaches _execlp(); command injection.")],
    "_execv":  [(-1, "CWE-78", "Tainted argument reaches _execv(); command injection.")],
    "_execvp": [(-1, "CWE-78", "Tainted argument reaches _execvp(); command injection.")],
    "_spawnl": [(-1, "CWE-78", "Tainted argument reaches _spawnl(); command injection.")],
    "_spawnlp":[(-1, "CWE-78", "Tainted argument reaches _spawnlp(); command injection.")],
    "_spawnv": [(-1, "CWE-78", "Tainted argument reaches _spawnv(); command injection.")],
    "_spawnvp":[(-1, "CWE-78", "Tainted argument reaches _spawnvp(); command injection.")],
    "CreateProcessA": [(-1, "CWE-78", "Tainted argument reaches CreateProcess(); command injection.")],
    "CreateProcessW": [(-1, "CWE-78", "Tainted argument reaches CreateProcess(); command injection.")],
    # Format string — a tainted value used AS the format string (CWE-134).
    "printf":   [(0, "CWE-134", "Tainted value used as printf format string.")],
    "fprintf":  [(1, "CWE-134", "Tainted value used as fprintf format string.")],
    "sprintf":  [(1, "CWE-134", "Tainted value used as sprintf format string.")],
    "snprintf": [(2, "CWE-134", "Tainted value used as snprintf format string.")],
    "syslog":   [(1, "CWE-134", "Tainted value used as syslog format string.")],
    # vprintf/vfprintf — arg 0 is the format string (vprintf) or arg 1 after FILE*
    "vprintf":  [(0, "CWE-134", "Tainted format string reaches vprintf().")],
    "vfprintf": [(1, "CWE-134", "Tainted format string reaches vfprintf().")],
    # Unbounded copy of tainted source into a buffer (CWE-120).
    "strcpy":  [(1, "CWE-120", "Tainted source copied unbounded via strcpy().")],
    "strcat":  [(1, "CWE-120", "Tainted source concatenated unbounded via strcat().")],
    # memcpy/strncpy with a tainted LENGTH → over-read/over-write (CWE-120).
    "memcpy":  [(2, "CWE-120", "Tainted length argument in memcpy().")],
    "strncpy": [(2, "CWE-120", "Tainted length argument in strncpy().")],
    # Path traversal — tainted path handed to a file open (CWE-22).
    "fopen":   [(0, "CWE-22", "Tainted path in fopen(); possible path traversal.")],
    "open":    [(0, "CWE-22", "Tainted path in open(); possible path traversal.")],
    # SQL — tainted string in a query call (CWE-89).
    "sqlite3_exec": [(1, "CWE-89", "Tainted string in sqlite3_exec(); SQL injection.")],
    "mysql_query":  [(1, "CWE-89", "Tainted string in mysql_query(); SQL injection.")],
    # Uncontrolled memory allocation size (CWE-789) — a tainted value drives the
    # allocation size (attacker-controlled huge/zero allocation → DoS / grooming).
    "malloc":  [(0, "CWE-789", "Tainted allocation size in malloc(); uncontrolled allocation.")],
    "alloca":  [(0, "CWE-789", "Tainted allocation size in alloca(); uncontrolled stack allocation.")],
    "calloc":  [(0, "CWE-789", "Tainted element count in calloc(); uncontrolled allocation."),
                (1, "CWE-789", "Tainted element size in calloc(); uncontrolled allocation.")],
    "realloc": [(1, "CWE-789", "Tainted allocation size in realloc(); uncontrolled allocation.")],
}

# Copy-like functions that PROPAGATE taint from a source argument to the
# destination buffer (dst is arg 0). Kept in one place so alias-expansion and the
# propagation loop agree.
_COPY_FUNCS = ("strcpy", "strncpy", "strcat", "strncat", "memcpy", "memmove",
               "sprintf", "snprintf", "stpcpy", "strlcpy", "strlcat",
               "vsprintf", "vsnprintf")

# Every call name the taint model understands. Used to expand object-like macro
# aliases (`#define SYSTEM system`) to the real function they wrap — so a platform
# abstraction wrapper (common in portable C, and pervasive in test corpora) does
# not blind the source/sink matcher.
_KNOWN_CALLS = (set(_SOURCE_RETURNS) | set(_SOURCE_OUTPARAMS) | set(_SOURCE_SCANF)
                | set(_SINKS) | set(_COPY_FUNCS) | set(_SANITIZERS))

# Identifier regex (C identifiers).
_ID = r"[A-Za-z_]\w*"


class _Function:
    __slots__ = ("name", "params", "start", "end", "body")

    def __init__(self, name: str, params: List[str], start: int, end: int,
                 body: List[Tuple[int, str]]):
        self.name = name
        self.params = params            # ordered parameter identifiers
        self.start = start
        self.end = end
        self.body = body                # list of (lineno, cleaned_code)


def _clean_lines(raw_lines: List[str]) -> List[str]:
    """Strip //, /* */ comments and blank out string-literal CONTENT (keep the
    quotes so a literal is still recognizable as a non-variable argument)."""
    out: List[str] = []
    in_block = False
    for raw in raw_lines:
        code = raw.rstrip("\n")
        if in_block:
            end = code.find("*/")
            if end == -1:
                out.append("")
                continue
            code = code[end + 2:]
            in_block = False
        code = re.sub(r"/\*.*?\*/", "", code)
        if "/*" in code:
            code = code[:code.find("/*")]
            in_block = True
        code = code.split("//", 1)[0]
        # Blank string/char literal contents but keep the delimiters.
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
        code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
        out.append(code)
    return out


def _expand_call_aliases(raw_lines: List[str], clean_lines: List[str]) -> List[str]:
    """Resolve object-like macro aliases (`#define SYSTEM system`, `#define GETENV
    getenv`, `#define COMMAND_ARG3 data`) by substituting each alias with its target
    throughout the cleaned source. Two safe cases are expanded:
      * NAME → a function the taint model already knows (sees through a portable
        platform-abstraction wrapper — cannot invent a new source/sink); and
      * an ALL-CAPS NAME → any single identifier (the standard macro-naming
        convention; lets a value indirection like `#define ARG data` resolve so a
        tainted variable passed via the macro is still tracked).
    Only identifier→identifier defines qualify — string/number/expression macros are
    left alone. General C-preprocessor awareness, not corpus-specific."""
    aliases: Dict[str, str] = {}
    for line in raw_lines:
        m = re.match(r"\s*#\s*define\s+(" + _ID + r")\s+(" + _ID + r")\s*$",
                     line.split("/*")[0].split("//")[0])
        if m and m.group(1) != m.group(2):
            aliases[m.group(1)] = m.group(2)
    if not aliases:
        return clean_lines

    def resolve(name: str, seen=()):
        if name in aliases and name not in seen and len(seen) < 8:
            return resolve(aliases[name], seen + (name,))
        return name

    active = {}
    for n in aliases:
        t = resolve(n)
        if n in _KNOWN_CALLS:
            continue                                   # don't rewrite a real call name
        if t in _KNOWN_CALLS or re.fullmatch(r"[A-Z_][A-Z0-9_]*", n):
            active[n] = t
    if not active:
        return clean_lines
    pat = re.compile(r"\b(" + "|".join(map(re.escape, sorted(active))) + r")\b")
    return [pat.sub(lambda mo: active[mo.group(1)], ln) for ln in clean_lines]


def _parse_functions(clean: List[str]) -> List[_Function]:
    """Heuristic C function splitter over cleaned source (1-based line numbers)."""
    funcs: List[_Function] = []
    # A definition header: <ret> name(params) {  — no trailing ';' (that's a decl).
    header_re = re.compile(
        r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*\{?\s*$"
    )
    i = 0
    n = len(clean)
    while i < n:
        line = clean[i]
        m = header_re.match(line)
        # Require the opening brace on this or the next non-empty line.
        if m and ("{" in line or (i + 1 < n and clean[i + 1].strip().startswith("{"))):
            name = m.group(1)
            if name in _control_kw:
                i += 1
                continue
            params = _parse_params(m.group(2))
            # Find the body via brace matching.
            depth = 0
            started = False
            body: List[Tuple[int, str]] = []
            j = i
            while j < n:
                cj = clean[j]
                depth += cj.count("{") - cj.count("}")
                if "{" in cj:
                    started = True
                if started and j > i:
                    body.append((j + 1, cj))
                elif started and j == i:
                    after = cj[cj.find("{") + 1:]
                    if after.strip():
                        body.append((j + 1, after))
                if started and depth <= 0:
                    break
                j += 1
            funcs.append(_Function(name, params, i + 1, j + 1, body))
            i = j + 1
            continue
        i += 1
    return funcs


_control_kw = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}


def _parse_params(param_str: str) -> List[str]:
    """Extract parameter identifier names from a C parameter list."""
    param_str = param_str.strip()
    if not param_str or param_str == "void":
        return []
    names: List[str] = []
    for part in _split_top_level(param_str, ","):
        part = part.strip()
        if not part:
            continue
        # Last identifier token is the parameter name (strip [] and *).
        part = re.sub(r"\[[^\]]*\]", "", part)
        ids = re.findall(_ID, part)
        # Drop type keywords so we keep the actual name.
        ids = [t for t in ids if t not in _type_kw]
        if ids:
            names.append(ids[-1])
    return names


_type_kw = {
    "const", "unsigned", "signed", "struct", "union", "enum", "void", "char",
    "int", "long", "short", "float", "double", "size_t", "ssize_t", "FILE",
    "static", "volatile", "register", "restrict",
}


def _split_top_level(text: str, sep: str) -> List[str]:
    """Split on `sep` at paren/bracket depth 0."""
    parts: List[str] = []
    depth = 0
    cur = []
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == sep and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return parts


def _find_call_args(code: str, fn: str) -> Optional[List[str]]:
    """Return the top-level argument strings of the first `fn(...)` call on the
    line, or None if not present. Handles nested parentheses."""
    m = re.search(r"(?<![\w])" + re.escape(fn) + r"\s*\(", code)
    if not m:
        return None
    start = code.index("(", m.start())
    depth = 0
    for k in range(start, len(code)):
        ch = code[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = code[start + 1:k]
                return [a.strip() for a in _split_top_level(inner, ",")]
    return None  # unterminated (call spans lines) — skip conservatively


def _tainted_ids_in(expr: str, tainted: Set[str]) -> bool:
    """True if the expression references a tainted variable (or argv)."""
    ids = set(re.findall(_ID, expr))
    if "argv" in ids:
        return True
    return bool(ids & tainted)


def _lhs_name(code: str) -> Optional[str]:
    """Identifier being assigned in `... lhs = rhs;` (not ==, <=, >=, !=)."""
    m = re.search(r"(" + _ID + r")\s*(?<![=!<>])=(?!=)", code)
    return m.group(1) if m else None


def _format_flow(flow: List[Dict[str, Any]]) -> str:
    """Render a taint flow chain as a compact, human-readable trace for reports:
        line 21: tainted source ... → line 15: passed to run() → line 9: reaches sink."""
    return "  →  ".join(f"line {e['line']}: {e['desc']}" for e in flow)


class TaintScanner:
    """Interprocedural source→sink taint analysis for a single C/C++ file."""

    MAX_FIXPOINT_PASSES = 8

    # Sinks where a compile-time-constant argument is genuinely NOT exploitable,
    # so proving the argument untainted lets us gate a pattern scanner's coarse
    # note (dataflow-gates-syntax, as commercial tools do).
    _GATEABLE = {"system", "popen", "execl", "execlp", "execv", "execvp"}

    def __init__(self, assume_entry_taint: bool = True):
        self._filepath = ""
        # Attack-surface assumption: a function that is never called anywhere in
        # this translation unit (and isn't main) is treated as a public entry
        # point, so its parameters are attacker-controlled (tainted). This catches
        # source→sink flows whose taint enters via an unanalyzed caller. Trade-off
        # in multi-file builds: a helper called only from ANOTHER file looks like
        # an entry point here; disable for whole-program (call-graph) analysis.
        self.assume_entry_taint = assume_entry_taint
        # Line numbers of gateable exec/system calls the analysis proved to have
        # an UNtainted argument on the final pass (safe to suppress pattern notes).
        self.clean_exec_lines: Set[int] = set()

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        self._filepath = filepath
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        clean = _clean_lines(raw)
        clean = _expand_call_aliases(raw, clean)   # see-through platform macro wrappers

        # Try SSA Taint Scanner first
        try:
            from misra_guard.dataflow.taint import SSATaintScanner
            ssa_scanner = SSATaintScanner()
            ssa_findings = ssa_scanner.run(filepath)
            if ssa_findings:
                # Populate clean exec lines for gating command injection
                tainted_lines = {f["line"] for f in ssa_findings}
                all_exec_lines = set()
                for idx, line in enumerate(clean):
                    for sink in self._GATEABLE:
                        if _find_call_args(line, sink) is not None:
                            all_exec_lines.add(idx + 1)
                self.clean_exec_lines = all_exec_lines - tainted_lines
                return ssa_findings
        except Exception as e:
            logger.error(f"SSA taint analysis failed, falling back to legacy: {e}")

        funcs = _parse_functions(clean)
        if not funcs:
            return []
        by_name = {fn.name: fn for fn in funcs}

        # Interprocedural seed: param index -> event-chain that tainted it, per
        # function. The chain is the flow trace we surface in findings.
        seed: Dict[str, Dict[int, List[Dict[str, Any]]]] = {fn.name: {} for fn in funcs}

        # Entry-point seeding: taint params of functions never called in this TU.
        if self.assume_entry_taint:
            called: Set[str] = set()
            for fn in funcs:
                for _ln, code in fn.body:
                    for name in re.findall(r"(" + _ID + r")\s*\(", code):
                        called.add(name)
            for fn in funcs:
                if fn.name != "main" and fn.name not in called and fn.params:
                    seed[fn.name] = {
                        i: [{"line": fn.start,
                             "desc": f"entry point: parameter '{fn.params[i]}' of "
                                     f"{fn.name}() is attacker-controlled input"}]
                        for i in range(len(fn.params))
                    }

        findings: Dict[Tuple[int, str], Dict[str, Any]] = {}
        clean_exec: Set[int] = set()
        # Interprocedural RETURN taint: functions proven to return attacker-
        # controlled data, with the flow chain that made the return value tainted.
        # A caller's `lhs = callee(...)` then taints lhs — the taint flowing BACK
        # out of a callee, the mirror of param-in propagation above.
        ret_taint: Dict[str, List[Dict[str, Any]]] = {}
        for _ in range(self.MAX_FIXPOINT_PASSES):
            changed = False
            findings.clear()
            clean_exec = set()
            for fn in funcs:
                hits, out_taint, fn_clean, ret_chain = self._analyze_fn(
                    fn, seed[fn.name], by_name, ret_taint)
                for h in hits:
                    findings[(h["line"], h["cwe"])] = h
                clean_exec |= fn_clean
                # Propagate taint (with its flow chain) into callees' parameters.
                for callee, idxmap in out_taint.items():
                    if callee in seed:
                        for i, chain in idxmap.items():
                            if i not in seed[callee]:
                                seed[callee][i] = chain
                                changed = True
                # Record that this function returns tainted data (once).
                if ret_chain is not None and fn.name not in ret_taint:
                    ret_taint[fn.name] = ret_chain
                    changed = True
            if not changed:
                break
        # An exec line that ended up with a real tainted finding is NOT clean.
        tainted_lines = {ln for (ln, _cwe) in findings}
        self.clean_exec_lines = clean_exec - tainted_lines

        results = list(findings.values())
        if results:
            logger.info(
                f"taint: {len(results)} interprocedural source→sink flow(s) in "
                f"{os.path.basename(filepath)}."
            )
        return results

    def _analyze_fn(self, fn: _Function,
                    seed_params: Dict[int, List[Dict[str, Any]]],
                    by_name: Dict[str, _Function],
                    ret_taint: Dict[str, List[Dict[str, Any]]]
                    ) -> Tuple[List[Dict[str, Any]],
                               Dict[str, Dict[int, List[Dict[str, Any]]]], Set[int],
                               Optional[List[Dict[str, Any]]]]:
        """Compute sink hits inside `fn`, which callee params it taints (each with
        the flow chain that tainted it), the line numbers of gateable exec calls
        proven to have an untainted arg, and — new — the flow chain if `fn` RETURNS
        tainted data (so callers can propagate it). `ret_taint` maps already-known
        taint-returning functions to their chain. `tainted` maps a live tainted
        variable to the event chain (flow trace) that made it tainted."""
        tainted: Dict[str, List[Dict[str, Any]]] = {}
        for idx, chain in seed_params.items():
            if idx < len(fn.params):
                name = fn.params[idx]
                tainted[name] = list(chain)

        hits: List[Dict[str, Any]] = []
        out_taint: Dict[str, Dict[int, List[Dict[str, Any]]]] = {}
        clean_exec: Set[int] = set()
        ret_chain: Optional[List[Dict[str, Any]]] = None
        # Vars relationally range-checked on this path. A range check neutralizes an
        # allocation-SIZE (CWE-789) or arithmetic-overflow concern, but NOT injection
        # (a bounded value can still be malicious content) — so this is consulted
        # ONLY for the size/overflow sinks, never for command/format/path/SQL sinks.
        bounded: Set[str] = set()

        for lineno, code in fn.body:
            if not code.strip():
                continue

            # --- 0. Range-check tracking (size/overflow sanitizer) ------
            # Only an UPPER bound neutralizes an uncontrolled-allocation: `len < MAX`,
            # `len <= MAX`, `MAX > len`. A lower bound (`len > MIN`) does NOT (the
            # value can still be huge) — this is the Juliet bad-vs-good discriminator.
            for mub in re.finditer(r"\b(" + _ID + r")\s*<(?!<)=?", code):     # len < / <=
                bounded.add(mub.group(1))
            for mub in re.finditer(r"(?<![->])>=?\s*(" + _ID + r")\b", code):  # MAX > len
                bounded.add(mub.group(1))

            # --- 1. Taint sources ---------------------------------------
            # Return-value sources: lhs = getenv(...)
            for src in _SOURCE_RETURNS:
                if _find_call_args(code, src) is not None:
                    lhs = _lhs_name(code)
                    if lhs:
                        tainted[lhs] = [{"line": lineno,
                                         "desc": f"tainted source: {lhs} = {src}(...)"}]
            # Output-buffer sources: fgets(buf, ...), read(fd, buf, ...)
            for src, out_idx in _SOURCE_OUTPARAMS.items():
                args = _find_call_args(code, src)
                if args and out_idx < len(args):
                    for nm in re.findall(_ID, args[out_idx]):
                        if nm not in _type_kw:
                            tainted[nm] = [{"line": lineno,
                                            "desc": f"tainted source: {nm} filled by {src}()"}]
                            break
            # scanf-family: taint every pointer arg after the format string.
            for src, first in _SOURCE_SCANF.items():
                args = _find_call_args(code, src)
                if args:
                    for a in args[first:]:
                        for nm in re.findall(_ID, a.replace("&", " ")):
                            if nm not in _type_kw:
                                tainted[nm] = [{"line": lineno,
                                                "desc": f"tainted source: {nm} read by {src}()"}]

            # --- 2. Taint propagation via assignment --------------------
            # copy-like sinks also PROPAGATE: strcpy(dst, src) taints dst.
            for cp in _COPY_FUNCS:
                args = _find_call_args(code, cp)
                if args and len(args) >= 2:
                    _src, chain = self._first_tainted(" ".join(args[1:]), tainted, lineno)
                    if chain is not None:
                        dst = re.findall(_ID, args[0])
                        if dst:
                            tainted[dst[0]] = chain + [
                                {"line": lineno,
                                 "desc": f"tainted data flows into {dst[0]} via {cp}()"}]
            # plain assignment lhs = <expr with tainted var>
            if "=" in code:
                lhs = _lhs_name(code)
                if lhs:
                    rhs = code.split("=", 1)[1]
                    # Sanitizer: `lhs = escape(tainted)` NEUTRALIZES — lhs is clean
                    # and any prior taint on lhs is cleared. Checked first so it wins.
                    sanitized = any(_find_call_args(rhs, s) is not None for s in _SANITIZERS)
                    if sanitized:
                        tainted.pop(lhs, None)
                    else:
                        _src, chain = self._first_tainted(rhs, tainted, lineno)
                        # Interprocedural RETURN taint: lhs = callee(...) where callee
                        # was proven to return attacker-controlled data.
                        if chain is None:
                            for callee, rchain in ret_taint.items():
                                if callee != fn.name and _find_call_args(rhs, callee) is not None:
                                    chain = rchain + [
                                        {"line": lineno,
                                         "desc": f"tainted return value of {callee}() assigned to {lhs}"}]
                                    break
                        if chain is not None:
                            tainted[lhs] = chain + [
                                {"line": lineno, "desc": f"assigned to {lhs}"}]

            # --- 2b. Return taint: `return <expr with tainted var>` -----
            mret = re.match(r"^\s*return\b(.*)$", code)
            if mret and ret_chain is None:
                _src, rc = self._first_tainted(mret.group(1), tainted, lineno)
                if rc is not None:
                    ret_chain = rc + [{"line": lineno,
                                       "desc": f"{fn.name}() returns tainted data"}]

            # --- 3. Sinks -----------------------------------------------
            for sink, checks in _SINKS.items():
                args = _find_call_args(code, sink)
                if args is None:
                    continue
                tainted_here = False
                for arg_idx, cwe, msg in checks:
                    # arg_idx == -1 means "any argument" (exec-family command inject).
                    cand = range(len(args)) if arg_idx == -1 else (
                        [arg_idx] if arg_idx < len(args) else [])
                    hit_idx = next((i for i in cand if self._arg_is_tainted(
                        sink, cwe, args[i], set(tainted))), None)
                    if hit_idx is not None:
                        # A range-checked size neutralizes an uncontrolled-allocation
                        # finding (but never an injection/format/path sink).
                        if cwe == "CWE-789" and any(
                                v in bounded for v in re.findall(_ID, args[hit_idx])):
                            hit_idx = None
                        else:
                            # A finding whose taint is justified SOLELY by the
                            # entry-point assumption (an uncalled function's parameter,
                            # no concrete in-TU source) is speculative: the real caller
                            # may live in another TU and pass safe data. Whole-program
                            # linking (ProjectTaintLinker) is what confirms these.
                            _s, ch = self._first_tainted(args[hit_idx], tainted, lineno)
                            if ch and "entry point:" in ch[0].get("desc", ""):
                                hit_idx = None
                    if hit_idx is not None:
                        tainted_here = True
                        _src, chain = self._first_tainted(
                            args[hit_idx], tainted, lineno)
                        flow = (chain or []) + [
                            {"line": lineno,
                             "desc": f"reaches sink {sink}() → {cwe}"}]
                        hits.append({
                            "file": self._filepath, "line": lineno,
                            "rule_id": f"taint:{sink}",
                            "description": msg + " (interprocedural taint)",
                            "severity": "Mandatory",
                            "engine": "taint",
                            "finding_type": "security",
                            "cwe": cwe,
                            "security_category": f"taint-{cwe.lower()}",
                            "flow": flow,
                            "flow_text": _format_flow(flow),
                        })
                        break
                # A gateable exec/system call whose argument is provably untainted:
                # record it so pattern-scanner CWE-78 notes here can be gated.
                if sink in self._GATEABLE and not tainted_here:
                    clean_exec.add(lineno)

            # --- 4. Interprocedural: tainted args → callee params -------
            for callee, cfn in by_name.items():
                if callee == fn.name:
                    continue
                args = _find_call_args(code, callee)
                if not args:
                    continue
                for i, a in enumerate(args):
                    _src, chain = self._first_tainted(a, tainted, lineno)
                    if chain is not None:
                        out_taint.setdefault(callee, {})[i] = chain + [
                            {"line": lineno,
                             "desc": f"passed as argument {i + 1} to {callee}()"}]

        return hits, out_taint, clean_exec, ret_chain

    @staticmethod
    def _first_tainted(expr: str, tainted: Dict[str, List[Dict[str, Any]]],
                       lineno: int):
        """Return (var, flow_chain) for the first tainted identifier referenced in
        `expr`, or (None, None). argv[] is a synthetic command-line source."""
        ids = re.findall(_ID, expr)
        for nm in ids:
            if nm in tainted:
                return nm, list(tainted[nm])
        if "argv" in ids:
            return "argv", [{"line": lineno,
                             "desc": "tainted source: command-line argument argv[]"}]
        return None, None

    def _arg_is_tainted(self, sink: str, cwe: str, arg: str, tainted: Set[str]) -> bool:
        # A pure string literal ("") is never tainted.
        if arg.strip() in ('""', "''", ""):
            return False
        # For format-string sinks, only a BARE tainted variable as the format is
        # a CWE-134 (a literal "%s" format with a tainted value is fine).
        if cwe == "CWE-134":
            token = arg.strip()
            return bool(re.fullmatch(_ID, token)) and token in tainted
        return _tainted_ids_in(arg, tainted)
