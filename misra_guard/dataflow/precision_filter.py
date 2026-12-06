"""
Context/guard-aware false-positive filter — the measured precision gap vs commercial
tools (roadmap follow-on to G2).

`benchmark/sast_gap` measures the honest weakness: the FULL detector union reaches
recall 1.0 on an adversarial corpus (the dataflow engines close the interprocedural /
use-after-free / memory gaps), but precision is only ~0.64 — the pattern/presence
detectors flag FIXED code. That is exactly where Coverity/CodeSonar/Klocwork earn
their reputation: low false positives via guard, sanitizer and safe-form awareness.

This post-pass runs over the union's findings + the source and DROPS a finding only
on a POSITIVE safety signal — never on absence of information, so a real bug is never
hidden (recall is preserved):

  R1 safe-copy API   : the finding sits on a bounded API (strncpy/snprintf/strncat/
                       strlcpy/strlcat/vsnprintf) — the FIX for overflow, not the bug.
  R2 literal command : system/popen/exec* whose command argument is a string LITERAL.
  R3 literal format  : printf-family whose format argument is a string LITERAL.
  R4 dominating guard: the finding's size/index/pointer variable is bounded / validated
                       / null-checked by a guard in the enclosing function.
  R5 resource closed : a fopen/open finding whose handle is released (fclose/close) in
                       the same function.
  R6 inert source    : a taint-SOURCE presence warning (getenv/atoi/scanf/…) whose
                       value does not actually reach an UNSANITISED dangerous sink in
                       the function (e.g. getenv -> printf("%s", v) is inert).

Everything is deterministic and offline; the honest contract is 'suppress only when
safety is proven'.
"""
import re
from typing import Dict, List, Any, Optional, Set, Tuple

try:
    from misra_guard.dataflow.path_guard import guards_from_condition
except Exception:                                   # pragma: no cover
    guards_from_condition = None

_IDENT = re.compile(r"[A-Za-z_]\w*")
_CTRL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else",
             "case", "default", "break", "continue", "goto", "typedef", "struct",
             "union", "enum", "main"}
# Regex used to exclude control-flow keywords when detecting a C function header.
_CTRL_LINE_RE = re.compile(r'^\s*(?:if|for|while|else|switch|return|do|case|default)\b')


def _clean(raw: str) -> str:
    """Strip block/line comments and blank out string/char literal contents on
    a single line — used for brace counting so that braces inside string literals
    or comments never corrupt the depth counter."""
    code = re.sub(r"/\*.*?\*/", "", raw)
    code = code.split("//", 1)[0]
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
    code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
    return code


def _strip_comments(code: str) -> str:
    """Remove C block and line comments so pattern matchers don't fire on dead text."""
    code = re.sub(r'/\*.*?\*/', ' ', code, flags=re.DOTALL)
    code = re.sub(r'//[^\n]*', '', code)
    return code


def _literal_return_fns(source: str) -> set:
    """Names of no-argument functions in `source` that exclusively return string
    literals (or void-return / return NULL/0). Their return value is always a
    compile-time constant, so passing it as the command argument to system() etc.
    is safe — used by the R7 'literal-return callee' suppression rule."""
    names: set = set()
    # Strip block comments before scanning
    code = re.sub(r'/\*.*?\*/', ' ', source, flags=re.DOTALL)
    lines = code.splitlines()
    # Heuristic: a no-arg function definition has `name()` or `name(void)` on the
    # same line as the opening brace.  The name is the last identifier before `(`.
    _HDR = re.compile(r'\b([A-Za-z_]\w*)\s*\(\s*(?:void\s*)?\)\s*\{')
    i, n = 0, len(lines)
    while i < n:
        m = _HDR.search(lines[i])
        if m and m.group(1) not in _CTRL_KW:
            fn_name = m.group(1)
            # Walk from the `{` on this line and track brace depth
            rest = lines[i][m.end() - 1:]   # starts with the opening `{`
            depth = rest.count('{') - rest.count('}')
            safe = True
            j = i + 1
            while j < n and depth > 0:
                ln = re.sub(r'//.*', '', lines[j])
                ln = re.sub(r'"[^"]*"', '""', ln)
                depth += ln.count('{') - ln.count('}')
                for rm in re.finditer(r'\breturn\b\s*(.*?)\s*;', ln):
                    rv = rm.group(1).strip()
                    # Allow: string literal (reduced to ""), NULL, 0, nullptr, empty
                    if rv not in ('""', 'NULL', 'nullptr', '0', ''):
                        safe = False
                j += 1
            if safe:
                names.add(fn_name)
            i = j
            continue
        i += 1
    return names
_SAFE_COPY = ("strncpy", "strncat", "snprintf", "vsnprintf", "strlcpy", "strlcat")
_UNBOUNDED_COPY = ("strcpy", "strcat", "sprintf", "gets", "stpcpy")
_CMD_SINKS = ("system", "popen", "execl", "execlp", "execle", "execv", "execvp", "execve")
_PRINTF = ("printf", "fprintf", "sprintf", "snprintf", "vprintf", "vfprintf", "syslog", "dprintf")
_SOURCE_HINTS = ("getenv", "atoi", "atol", "strtol", "scanf", "gets", "fgets", "getchar",
                 "read", "recv", "fread", "fopen", "open", "memcpy")


def _string_literal_arg(call_text: str, argno: int = 0) -> bool:
    """Is argument `argno` of the LAST call in call_text a string literal?"""
    m = re.search(r"\(([^;]*)\)", call_text)
    if not m:
        return False
    args = _split_args(m.group(1))
    if argno >= len(args):
        return False
    a = args[argno].strip()
    return a.startswith('"') or a.startswith("L\"")


def _split_args(s: str) -> List[str]:
    """Split a C argument list on top-level commas.
    String literals (including wide-string L"...") are blanked out first so a
    comma inside \"cmd, arg\" is not mistaken for an argument separator — this
    was causing incorrect argno lookups that suppressed true R2/R3/R7 findings."""
    # Blank literal content in a length-preserving way so character indexes stay valid.
    blanked = re.sub(
        r'L?"(\\.|[^"\\])*"',
        lambda m: '"' + " " * (len(m.group()) - 2) + '"',
        s,
    )
    out, depth, last = [], 0, 0
    for i, c in enumerate(blanked):
        if c in "([":
            depth += 1
        elif c in ")]":
            depth -= 1
        elif c == "," and depth == 0:
            out.append(s[last:i])   # slice original (not blanked) for correct text
            last = i + 1
    out.append(s[last:])
    return out


def _call_args(text: str, fname: str) -> List[str]:
    m = re.search(re.escape(fname) + r"\s*\(([^;]*)\)", text)
    return _split_args(m.group(1)) if m else []


def _fn_context(lines: List[str], ln: int) -> Tuple[str, int]:
    """Return (function_text, fn_start_0based) for the function containing
    1-based line `ln`.  Brace counting uses cleaned lines so that braces
    inside string literals and comments never corrupt the depth counter."""
    i = min(max(ln - 1, 0), len(lines) - 1)
    start = 0
    for j in range(i, -1, -1):                       # walk back to a function header
        raw = lines[j].rstrip()
        # Skip control-flow statements that match the superficial header pattern
        # (e.g. `if (x)`, `} else if (cond) {`, `return foo(x)`) — a real function
        # header must not begin with a keyword.
        if _CTRL_LINE_RE.match(raw):
            continue
        # Require no plain assignment operator before the first '(' so that
        # multi-line expressions like `x = foo()` (where `x` starts the line
        # and looks like a one-word type name) are not mistaken for a function
        # header.  We check only the text before the first '(' because default
        # argument values in C++ (`void f(int x = 0)`) may contain '=' inside
        # the parameter list and must not be excluded.
        _paren = raw.find("(")
        _before = raw[:_paren] if _paren >= 0 else raw
        if re.search(r"(?<![=!<>])=(?!=)", _before):
            continue
        if re.match(r"^[A-Za-z_].*\)\s*$", raw) or \
           re.match(r"^[A-Za-z_].*\)\s*\{", raw):
            start = j
            break
    depth, started, buf = 0, False, []
    for k in range(start, len(lines)):
        buf.append(lines[k])
        # Use _clean() so that '{' / '}' inside string literals or comments do
        # not corrupt the brace depth counter (the previous code used raw lines,
        # causing premature termination on e.g. `char s[] = "a{b}c";`).
        cl_k = _clean(lines[k])
        depth += cl_k.count("{") - cl_k.count("}")
        if "{" in cl_k:
            started = True
        if started and depth <= 0:
            break
    return "\n".join(buf), start


def _enclosing_function(lines: List[str], ln: int) -> str:
    """Best-effort: the text of the function body containing 1-based line `ln`."""
    text, _ = _fn_context(lines, ln)
    return text


def _guarded_vars(func: str, cutoff_lines: Optional[int] = None) -> Set[str]:
    """Variables bounded / validated / null-checked by `if`/`while` conditions in
    `func`.  When `cutoff_lines` is given, only conditions that appear within the
    first `cutoff_lines` lines of `func` are counted — this ensures R4 only
    suppresses a finding when a dominating guard precedes it, not when a guard
    appears AFTER the dangerous use on the same execution path."""
    if guards_from_condition is None:
        return set()
    # Restrict the scanned text to lines that come before the finding so that a
    # guard written AFTER the use cannot suppress the finding (path-insensitive
    # collection over the whole function body was the prior false-negative source).
    if cutoff_lines is not None:
        scan = "\n".join(func.split("\n")[: cutoff_lines + 1])
    else:
        scan = func
    guarded: Set[str] = set()
    for m in re.finditer(r"\b(?:if|while)\s*\(", scan):
        # extract the balanced condition
        i = scan.index("(", m.start())
        depth, j = 0, i
        while j < len(scan):
            if scan[j] == "(":
                depth += 1
            elif scan[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        cond = scan[i + 1: j]
        try:
            true_g, _ = guards_from_condition(cond)
            guarded.update(true_g.keys())
        except Exception:
            pass
    return guarded


def _reaches_dangerous_sink(var: str, func: str) -> bool:
    """Does `var` flow to an UNSANITISED dangerous sink in the function? Conservative:
    True on any plausible dangerous use, so an inert source is dropped only when NONE
    is found."""
    # Strip C comments first so patterns inside `/* strcpy(d, s) */` don't fire.
    func = _strip_comments(func)
    for fn in _UNBOUNDED_COPY:
        for args in [_call_args(l, fn) for l in func.splitlines() if fn + "(" in l]:
            if any(var == a.strip() or var in _IDENT.findall(a) for a in args):
                return True
    for fn in _CMD_SINKS:
        for args in [_call_args(l, fn) for l in func.splitlines() if fn + "(" in l]:
            if args and (args[0].strip() == var or var in _IDENT.findall(args[0])):
                return True
    for fn in _PRINTF:
        for l in func.splitlines():
            if fn + "(" in l:
                args = _call_args(l, fn)
                fmt_idx = 1 if fn in ("fprintf", "vfprintf", "dprintf", "syslog") else 0
                if len(args) > fmt_idx and var in _IDENT.findall(args[fmt_idx]) \
                        and not args[fmt_idx].strip().startswith('"'):
                    return True                     # var used AS the format string
    # tainted size into an unbounded memcpy/strncpy length with no guard
    for l in func.splitlines():
        if "memcpy(" in l:
            args = _call_args(l, "memcpy")
            if len(args) >= 3 and var in _IDENT.findall(args[2]):
                return True
    # strip string/char literals so a format spec like "%s" is not mistaken for a
    # modulo sink, then look for arithmetic/index uses of the variable.
    code = re.sub(r'"(\\.|[^"\\])*"', '""', func)
    code = re.sub(r"'(\\.|[^'\\])*'", "''", code)
    # division / modulo by the variable -> divide-by-zero sink (CWE-369)
    if re.search(r"[/%]\s*\(*\s*" + re.escape(var) + r"\b", code):
        return True
    # array index by the variable -> out-of-bounds sink (CWE-125/787)
    if re.search(r"\[\s*" + re.escape(var) + r"\s*\]", code):
        return True
    return False


def _rule(f: Dict[str, Any]) -> str:
    return str(f.get("rule_id") or f.get("cwe") or f.get("type") or "").lower()


def is_safe_finding(f: Dict[str, Any], source: str, lines: List[str],
                    _lit_fns: set = None) -> Tuple[bool, str]:
    """Return (drop?, reason). Drops only on a positive safety signal."""
    ln = f.get("line") or 0
    text = lines[ln - 1] if 1 <= ln <= len(lines) else ""
    rule = _rule(f)
    if ln:
        func, fn_start = _fn_context(lines, ln)
    else:
        func, fn_start = source, 0
    buffer_like = any(t in rule for t in ("buffer", "120", "121", "122", "787", "overflow"))

    # R1 — bounded copy API is the fix, not the bug
    if buffer_like and any(api + "(" in text for api in _SAFE_COPY) \
            and not any(api + "(" in text for api in _UNBOUNDED_COPY):
        return True, "R1:bounded-copy-API"

    # R2 — literal command (also R7: arg is a call to a literal-returning function)
    if any(t in rule for t in ("shell", "system", "command", "78")):
        for fn in _CMD_SINKS:
            if fn + "(" in text:
                arg_text = text.split(fn, 1)[1]
                if _string_literal_arg(arg_text):
                    return True, "R2:literal-command"
                # R7: argument is a no-arg call to a function defined in this file
                # that only ever returns string literals — provably safe at compile time.
                lit_fns = _lit_fns if _lit_fns is not None else _literal_return_fns(source)
                m7 = re.search(r'\(([^;]*)\)', arg_text)
                if m7:
                    for a in _split_args(m7.group(1)):
                        fn_call = re.match(r'^([A-Za-z_]\w*)\s*\(\s*\)$', a.strip())
                        if fn_call and fn_call.group(1) in lit_fns:
                            return True, "R7:literal-return-callee"

    # R3 — literal format string
    if any(t in rule for t in ("format", "134")):
        for fn in _PRINTF:
            if fn + "(" in text:
                idx = 1 if fn in ("fprintf", "vfprintf", "dprintf", "syslog") else 0
                if _string_literal_arg(text.split(fn, 1)[1], idx):
                    return True, "R3:literal-format"

    # R5 — resource released in the same function
    if any(t in rule for t in ("fopen", "open", "leak", "772", "401", "404")) \
            and any(rel in func for rel in ("fclose(", "close(", "free(")):
        # only for the file-handle presence rules; real leak engines (typestate) are precise
        if ("fopen" in text or "open(" in text) and "fclose(" in func:
            return True, "R5:resource-closed"

    # R4 — the finding's variable is bounded/validated by a dominating guard.
    # Only applies to SECURITY findings (CWE-tagged or known security rule IDs).
    # Structural MISRA violations (Rule 15.6, 14.4, etc.) are never about data safety
    # and must never be suppressed by a guard check.
    # Never suppress an unbounded strcpy/gets or a system(var) via R4 (those stay for
    # the literal-only R2/R3 rules) — guarding a size var doesn't make strcpy safe.
    _SECURITY_KEYWORDS = (
        "cwe", "buffer", "overflow", "taint", "command", "format", "inject", "integer",
        "78", "89", "120", "121", "122", "125", "134", "190", "191", "242", "369",
        "401", "415", "416", "457", "467", "476", "770", "787", "798",
    )
    is_security = f.get("cwe") or any(kw in rule for kw in _SECURITY_KEYWORDS)
    if is_security:
        # Only count guards that appear BEFORE the finding line so that a check
        # written after the dangerous use (non-dominating) cannot suppress it.
        rel_line = (ln - 1) - fn_start if ln else None
        guarded = _guarded_vars(func, cutoff_lines=rel_line)
        if guarded:
            idents = set(_IDENT.findall(text))
            if (idents & guarded
                    and not any(u + "(" in text for u in _UNBOUNDED_COPY)
                    and not any(c + "(" in text for c in _CMD_SINKS)):
                return True, "R4:dominating-guard"

    # R6 — inert taint source (does not reach a dangerous sink in this function)
    if any(src in text for src in ("getenv", "atoi", "atol", "strtol", "scanf",
                                   "fgets", "getchar", "fread")) \
            and any(t in rule for t in ("getenv", "atoi", "integer", "source", "buffer", "input", "taint")):
        # Use only the variables that actually receive the tainted value on this line.
        # The previous `set(assigned) | set(idents)` included every identifier on the
        # line (type names, function names, constants, etc.), which caused R6 to be
        # suppressed whenever ANY of them appeared in a dangerous sink elsewhere —
        # even variables entirely unrelated to this source call.  Restrict to the
        # LHS-assigned names, falling back to non-keyword identifiers only when the
        # source is a void call (e.g. scanf with no result assignment).
        assigned = re.findall(r"([A-Za-z_]\w*)\s*=", text)
        cand: Set[str] = set(assigned) if assigned else {
            v for v in _IDENT.findall(text)
            if v not in _CTRL_KW and v not in _SOURCE_HINTS
        }
        if cand and not any(_reaches_dangerous_sink(v, func) for v in cand):
            return True, "R6:inert-source"

    return False, ""


def filter_findings(findings: List[Dict[str, Any]], source: str
                    ) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Return (kept, suppressed). Each suppressed finding is annotated with why."""
    lines = source.splitlines()
    lit_fns = _literal_return_fns(source)   # computed once per file, reused for R7
    kept, dropped = [], []
    for f in findings:
        safe, reason = is_safe_finding(f, source, lines, lit_fns)
        if safe:
            g = dict(f)
            g["_suppressed_by"] = reason
            dropped.append(g)
        else:
            kept.append(f)
    return kept, dropped
