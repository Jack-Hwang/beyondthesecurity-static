"""
Memory-safety dataflow analyzer — the Coverity-class defect checkers that taint
analysis does NOT cover.

`taint_scanner` finds attacker-controlled data reaching a dangerous sink (injection
classes). Commercial static analyzers (Coverity, CodeSonar, clang-sa) are equally
known for the *memory / resource* defect families, which are about a variable's
STATE along an execution path, not about taint:

    RESOURCE_LEAK   p = malloc(n);  if (err) return;   // p leaks on the error path
    USE_AFTER_FREE  free(p);        use(p);
    DOUBLE_FREE     free(p);        free(p);
    FORWARD_NULL    p = malloc(n);  p->x = 1;           // deref before NULL check
    UNINIT          int x;          y = x + 1;          // read before write

Each function's statements are modeled as a linear path; per-pointer state
(allocated / freed / null-checked / escaped / owned) is tracked, respecting the
guards and reassignments that make a path SAFE — so a defect is reported only when
a concrete path reaches it. It is deliberately conservative (a NULL check, a
reassignment, or an escape clears the state) to keep precision high: a memory
checker that cries wolf gets turned off. Findings carry a flow trace for triage.

No external toolchain required — runs everywhere, including air-gapped builds. It is
intra-procedural and path-approximate (a single linear walk with guard awareness),
a complement to clang-sa / CodeChecker CTU cross-TU analysis when those are present.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple

from misra_guard.frontend import cst_ir

logger = logging.getLogger("MemorySafety")

_ID = r"[A-Za-z_]\w*"

# Allocators whose result is an OWNED resource that must be released: fn -> release fn.
_ALLOCATORS = {
    "malloc": "free", "calloc": "free", "realloc": "free", "strdup": "free",
    "strndup": "free", "aligned_alloc": "free",
    "fopen": "fclose", "fdopen": "fclose", "freopen": "fclose",
    "opendir": "closedir",
}
_NULLABLE = set(_ALLOCATORS)              # all of the above can return NULL
_RELEASERS = {"free", "fclose", "closedir"}
_NON_ESCAPING_CALLS = _RELEASERS | set(_ALLOCATORS) | {
    "sizeof", "if", "while", "for", "switch", "return"}


def _clean_lines(raw_lines: List[str]) -> List[str]:
    """Strip comments; blank string/char literal contents (keep delimiters)."""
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
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
        code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
        out.append(code)
    return out


_CONTROL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
# Pattern to recognise a local (stack) fixed-size array declaration so we can flag
# free() on it as CWE-590.  Matches `[const] [unsigned|signed] type name[N];`.
_STACK_ARRAY_RE = re.compile(
    r"^\s*(?:const\s+|static\s+|volatile\s+|unsigned\s+|signed\s+)*"
    r"(?:char|int|short|long|float|double|size_t|ssize_t|uint\w+|int\w+)\s+"
    r"(" + _ID + r")\s*\[")
# A function definition header: `<ret> name(params)` with the opening brace on this
# line (optionally followed by a same-line body) or on the next line.
_HEADER_RE = re.compile(r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")
_FUNC_MACRO_RE = re.compile(
    r"^\s*#\s*define\s+(" + _ID + r")\s*\(([^)]*)\)\s*(.*)$"
)


def _release_macros(raw_lines: List[str]) -> Dict[str, Dict[str, Any]]:
    """Extract narrowly-shaped function macros which wrap a releaser.

    Only direct release of a named macro parameter is accepted.  Wrappers
    which also assign that parameter to NULL are marked as nulling, preserving
    the clean semantics of repeated SAFE_FREE-style calls.

    Round-12 (handoff 2026-10-08 §9 P1): multi-line macros (backslash
    continuations) are joined before matching, so a wrapper split across
    lines is recognized like its single-line twin.
    """
    wrappers: Dict[str, Dict[str, Any]] = {}
    joined: List[str] = []
    pending = ""
    for raw in raw_lines:
        line = raw.rstrip("\n")
        if pending:
            line = pending + " " + line.strip()
            pending = ""
        if line.rstrip().endswith("\\"):
            pending = line.rstrip()[:-1]
            continue
        joined.append(line)
    if pending:
        joined.append(pending)
    for raw in joined:
        m = _FUNC_MACRO_RE.match(raw.rstrip("\n"))
        if not m:
            continue
        name, params_text, body = m.groups()
        params = [p.strip() for p in params_text.split(",") if p.strip()]
        for rel in _RELEASERS:
            call = re.search(r"\b" + re.escape(rel) + r"\s*\(\s*(" + _ID + r")\s*\)", body)
            if not call or call.group(1) not in params:
                continue
            param = call.group(1)
            nulls = bool(re.search(
                r"\(?\s*" + re.escape(param) +
                r"\s*\)?\s*=\s*(?:NULL|0|nullptr)\b", body
            ))
            wrappers[name] = {"release": rel, "param": param, "nulls": nulls}
            break
    return wrappers


# Round-12: a release WRAPPER FUNCTION recognized only in a deliberately narrow
# shape — its whole (single-line) body is one release call on a parameter,
# optionally followed by the pointer-to-pointer NULL assignment.  Anything
# more complex is NOT registered (no interprocedural analysis is claimed).
_WRAPPER_FUNC_RE = re.compile(
    r"^\s*(?:static\s+)?void\s+(" + _ID + r")\s*\([^)]*?" + _ID +
    r"\s*\*+\s*(" + _ID + r")\s*\)\s*\{\s*"
    r"(?:free|fclose|closedir)\s*\(\s*(?:\*\s*)?(" + _ID + r")\s*\)\s*;"
    r"(?:\s*(?:\*\s*)?(" + _ID + r")\s*=\s*(?:NULL|nullptr|0)\s*;)?\s*\}\s*$"
)


def _wrapper_functions(clean: List[str]) -> Dict[str, Dict[str, Any]]:
    """Single-release-statement wrapper FUNCTIONS -> the same record shape as
    _release_macros, so the release path treats calls to them identically.
    The wrapper's parameter must be the released name; a nulling wrapper
    (double-pointer + *p = NULL) keeps repeated-call clean semantics."""
    wrappers: Dict[str, Dict[str, Any]] = {}
    for line in clean:
        m = _WRAPPER_FUNC_RE.match(line)
        if not m:
            continue
        name, param, released, null_param = m.groups()
        nulls = bool(null_param) and null_param == param and released == param
        wrappers[name] = {"release": "free", "param": param,
                          "nulls": nulls, "kind": "function-wrapper"}
    return wrappers


def _member_paths(text: str) -> List[str]:
    """Full member-path lvalues/arguments in `text`: `p`, `s->buf`, `cfg.net.b`
    (identifier plus ->/. member chain). Round-12: allocation, aliasing and
    release track FIELD/CONTAINER paths as their own owners instead of
    collapsing to the base identifier."""
    return re.findall(r"\b[A-Za-z_]\w*(?:(?:->|\.)(?:[A-Za-z_]\w*))*", text)


def _lvalue_path(code: str) -> Optional[str]:
    """The assigned lvalue as a member PATH (`buf`, `s->buf`, `c.data`), or
    None. Round-12: the alloc/alias trackers read the LHS through this so
    field allocations get their own owner keys."""
    m = re.search(r"(?:^|[;{])\s*(?:[A-Za-z_][\w\s\*]*?[\s\*])?"
                  r"((?:[A-Za-z_]\w*)(?:(?:->|\.)(?:[A-Za-z_]\w*))*)"
                  r"\s*(?<![=!<>+\-*/%&|^])=(?!=)", code)
    if not m:
        return None
    path = m.group(1)
    if re.match(r"^(?:if|while|for|switch|return)$", path.split("->")[0].split(".")[0]):
        return None
    return path


class _Func:
    __slots__ = ("name", "start", "body")

    def __init__(self, name: str, start: int, body: List[Tuple[int, str]]):
        self.name = name
        self.start = start
        self.body = body   # [(lineno, cleaned_code)] of the function body


def _parse_functions(clean: List[str]) -> List[_Func]:
    funcs: List[_Func] = []
    i, n = 0, len(clean)
    while i < n:
        line = clean[i]
        m = _HEADER_RE.match(line)
        if m and ("{" in line or (i + 1 < n and clean[i + 1].strip().startswith("{"))):
            name = m.group(1)
            if name in _CONTROL_KW:
                i += 1
                continue
            depth, started, body, j = 0, False, [], i
            while j < n:
                cj = clean[j]
                depth += cj.count("{") - cj.count("}")
                if "{" in cj:
                    started = True
                if started:
                    seg = cj[cj.find("{") + 1:] if (j == i and "{" in cj) else cj
                    body.append((j + 1, seg))
                if started and depth <= 0:
                    break
                j += 1
            funcs.append(_Func(name, i + 1, body))
            i = j + 1
            continue
        i += 1
    return funcs


def _split_stmts(code: str) -> List[str]:
    """Split a line into statements on ';' at brace/paren depth 0, so the engine is
    robust to multiple statements per line (`free(p); p = NULL;`) and one-line
    function bodies — not just the one-statement-per-line ideal."""
    out, depth, cur = [], 0, []
    for ch in code:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == ";" and depth == 0:
            s = "".join(cur).strip()
            if s:
                out.append(s)
            cur = []
        else:
            cur.append(ch)
    s = "".join(cur).strip()
    if s:
        out.append(s)
    return out


def _find_call_args(code: str, fn: str) -> Optional[List[str]]:
    """Top-level argument strings of the first `fn(...)` call, or None if absent."""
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
                if not inner.strip():
                    return []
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


def _assigned_lhs(code: str) -> Optional[str]:
    """Identifier assigned in `... lhs = rhs;` (not ==,!=,<=,>=,+=,...)."""
    m = re.search(r"(?:^|[;{])\s*(?:[A-Za-z_][\w\s\*]*?[\s\*])?(" + _ID +
                  r")\s*(?<![=!<>+\-*/%&|^])=(?!=)", code)
    return m.group(1) if m else None


def _reassigns_rhs(code: str, var: str) -> Optional[str]:
    """If `code` assigns to `var`, return the RHS text, else None."""
    m = re.search(r"(?:^|[;{])\s*(?:[A-Za-z_][\w\s\*]*?[\s\*])?" + re.escape(var) +
                  r"\s*(?<![=!<>+\-*/%&|^])=(?!=)\s*(.*)$", code)
    return m.group(1).strip() if m else None


def _derefs(code: str, var: str) -> bool:
    """True if `code` dereferences `var` (`var->`, `var[`, unary `*var`)."""
    if re.search(r"\b" + re.escape(var) + r"\s*(?:->|\[)", code):
        return True
    for m in re.finditer(r"\*\s*" + re.escape(var) + r"\b", code):
        pre = code[:m.start()].rstrip()
        if not pre or pre[-1] in "=(,&|!;{}?:+-":   # unary '*', not multiply
            return True
    return False


def _mentions(code: str, var: str) -> bool:
    return re.search(r"\b" + re.escape(var) + r"\b", code) is not None


def _tests_nullness(code: str, var: str) -> bool:
    """Guard that establishes knowledge of `var`'s null-ness (clears 'unchecked')."""
    v = re.escape(var)
    is_cond = bool(re.match(r"\s*(?:if|while)\b", code)) or "?" in code \
        or "&&" in code or "||" in code or re.search(r"\bassert\s*\(", code)
    if not is_cond:
        return False
    pats = [r"\bif\s*\(\s*!?\s*" + v + r"\s*\)", r"\b" + v + r"\s*(?:==|!=)\s*(?:NULL|0|nullptr)",
            r"(?:NULL|0|nullptr)\s*(?:==|!=)\s*\b" + v + r"\b", r"\bif\s*\(\s*" + v + r"\b",
            r"\bwhile\s*\(\s*!?\s*" + v + r"\b", r"\b" + v + r"\s*\?",
            r"\bassert\s*\(\s*!?\s*" + v + r"\b", r"\b" + v + r"\s*(?:&&|\|\|)",
            r"(?:&&|\|\|)\s*!?\s*" + v + r"\b"]
    return any(re.search(p, code) for p in pats)


def _passed_as_arg(code: str, var: str, exclude: Optional[set] = None) -> bool:
    """True if `var` is an argument to some call (optionally excluding fn names)."""
    exclude = exclude or set()
    for m in re.finditer(r"(" + _ID + r")\s*\(", code):
        fn = m.group(1)
        if fn in exclude:
            continue
        args = _find_call_args(code, fn)
        if args and any(re.search(r"\b" + re.escape(var) + r"\b", a) for a in args):
            return True
    return False


def _stored_into_lvalue(code: str, var: str) -> bool:
    """`other = var;` / `s->f = var;` / `a[i] = var;` — var escapes into an lvalue.
    Trailing ';' is optional (statements are split on ';' before this runs)."""
    m = re.search(r"(?<![=!<>+\-*/%&|^])=\s*&?\s*" + re.escape(var) + r"\s*;?\s*$", code)
    if not m:
        return False
    lhs = code[:m.start()].strip()
    return bool(lhs) and lhs != var


def _for_init_clause_from_source(clean_lines: Optional[List[str]], lineno: int) -> Optional[str]:
    """Return the raw text of a `for (<init>; <cond>; <incr>)` header's <init>
    clause, read directly from the ORIGINAL (comment/string-cleaned) source
    lines by absolute line number.

    Why this is needed instead of just regexing the statement text this
    scanner already has in hand: when the CST/IR frontend is available
    (`misra_guard/frontend/cst_ir.py`, `_header_text`), a for-header is
    deliberately emitted into the statement stream as only `for (<condition>)`
    — the initializer/update clauses are dropped from the text (only the
    function CALLS inside them survive, attached elsewhere) — so `i = 0` in
    `for (i = 0; i < n; i++)` never reaches this file's regexes no matter how
    they are written. Without the CST/IR frontend, the physical-line fallback
    DOES carry the full header text, but then the literal `for (` prefix
    breaks the existing `_assigned_lhs`/`_reassigns_rhs` regexes, which anchor
    the assigned identifier on `^`/`;`/`{` immediately preceding it. Both
    cases are solved the same way here: re-read the true init-clause straight
    from the source lines this scanner already holds (by line number) and run
    the EXISTING isolated-assignment regex against just that clause — once
    isolated, `_assigned_lhs("i = 0")` and `_assigned_lhs("size_t i = 0")`
    (the C99 declare-in-init form) both already work unchanged.
    """
    if not clean_lines or lineno < 1 or lineno > len(clean_lines):
        return None
    # A for-header spans at most a handful of physical lines in practice; join a
    # bounded lookahead window so a multi-line header is still read whole.
    joined = " ".join(l.strip() for l in clean_lines[lineno - 1: lineno + 10])
    m = re.match(r"^\s*for\s*\(", joined)
    if not m:
        return None
    depth, buf = 0, []
    for ch in joined[m.end():]:
        if ch in "([{":
            depth += 1
            buf.append(ch)
        elif ch in ")]}":
            if depth == 0:
                return None   # closed the for(...) before any top-level ';' (for(;;)-like)
            depth -= 1
            buf.append(ch)
        elif ch == ";" and depth == 0:
            clause = "".join(buf).strip()
            return clause or None
        else:
            buf.append(ch)
    return None


class MemorySafetyScanner:
    """Intra-procedural memory/resource defect detection for a C/C++ file."""

    def __init__(self, use_ir: Optional[bool] = None):
        # use_ir: None -> auto (CST/IR statement stream when tree-sitter is present);
        # True/False -> force. False reproduces the exact regex fallback.
        self.use_ir = use_ir
        self._ir_index = None

    def _ir_on(self) -> bool:
        if self.use_ir is None:
            try:
                return cst_ir.available()
            except Exception:
                return False
        return bool(self.use_ir)

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception:
            return []
        return self.analyze_text(content, filepath)

    def analyze_text(self, content: str, filepath: str = "<source>") -> List[Dict[str, Any]]:
        raw = content.splitlines(keepends=True)
        clean = _clean_lines(raw)
        # Round-13 (real-codebase cjson CWE-457 @ cJSON.c:1769/1833): kept so
        # `_track_uninit` can re-read a `for(...)` header's true init-clause
        # text by absolute line number — see its use there for why.
        self._clean_lines = clean
        self._release_macros = _release_macros(raw)
        # Round-12: single-release-statement wrapper FUNCTIONS join the same
        # registry (narrow shape only; no interprocedural claim).
        self._release_macros.update(_wrapper_functions(clean))
        # IR statement stream: multi-line statements joined so a `free(\n p\n)` or a
        # multi-line `p = malloc(\n n\n)` is seen as one event. memory-safety uses a
        # LINEAR guard-aware model (not barrier-reset), so it consumes the joined leaf
        # stream WITH headers (for null-check detection) and NO temp decomposition.
        self._ir_index = None
        if self._ir_on():
            try:
                self._ir_index = cst_ir.index_by_name(content, "c")
            except Exception:
                self._ir_index = None
        findings: List[Dict[str, Any]] = []
        for fn in _parse_functions(clean):
            findings.extend(self._analyze_fn(filepath, fn))
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: x["line"]):
            k = (f["line"], f["cwe"])
            if k not in seen:
                seen.add(k)
                out.append(f)
        if out:
            logger.info("memory-safety: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    @staticmethod
    def _mk(filepath, line, cwe, sev, desc, flow) -> Dict[str, Any]:
        return {
            "file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
            "severity": sev, "description": desc, "cwe": cwe,
            "engine": "memory-safety", "finding_type": "security",
            "security_category": f"memory-{cwe.lower()}",
            "flow": flow,
            "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow),
        }

    def _analyze_fn(self, filepath: str, fn: _Func) -> List[Dict[str, Any]]:
        hits: List[Dict[str, Any]] = []
        st: Dict[str, Dict[str, Any]] = {}   # pointer -> state
        aliases: Dict[str, Any] = {}         # alias -> owner (str) | guarded {owner, guard, depth}
        uninit: Dict[str, int] = {}          # scalar -> decl line (no initializer)
        stack_vars: set = set()              # local array names (stack-allocated)
        # Round-12: branch-guard context. The IR stream flattens braces, so a
        # release's guard is taken from an IMMEDIATELY PRECEDING `if (cond)`
        # statement — the common `if (c) { ... free(x); }` shape. Soundness:
        # a guard-aliased pointer released under a different/no guard is
        # skipped (uninitialized use, a different class, is not reported).
        pending_guard: Optional[str] = None
        prev_was_if = False

        def alloc_flow(v):
            return [{"line": st[v]["alloc_line"], "desc": f"'{v}' allocated by {st[v]['alloc_fn']}()"}]

        def canonical(v: str) -> str:
            seen = set()
            while v in aliases and v not in seen:
                seen.add(v)
                rec = aliases[v]
                # Round-12: guarded aliases store {owner, guard} records;
                # unguarded ones remain plain owner strings.
                v = rec["owner"] if isinstance(rec, dict) else rec
            return v

        # Expand each body line into depth-0 statements so multiple statements per
        # line (and one-line function bodies) are handled the same as one-per-line.
        # Prefer the IR statement stream (multi-line joined) when available so a
        # statement split across physical lines is analysed as one; else fall back to
        # the exact physical-line split (regression-free).
        ir_fn = self._ir_index.get(fn.name) if getattr(self, "_ir_index", None) else None
        if ir_fn is not None:
            stmts = [(lineno, s) for lineno, text in ir_fn.statement_lines()
                     for s in _split_stmts(text)]
        else:
            stmts = [(lineno, s) for lineno, rawcode in fn.body for s in _split_stmts(rawcode)]
        # A pointer is treated as NULLABLE only if the function null-tests it
        # somewhere — that test is the evidence of nullability (Coverity FORWARD_NULL
        # keys off exactly this). A deref that dominates the check is the defect; a
        # pointer never null-tested is NOT flagged, which removes the noisy
        # "unchecked-malloc-deref" class and matches real-tool / Juliet semantics.
        null_tested = {v for _ln, c in stmts for v in re.findall(_ID, c)
                       if _tests_nullness(c, v)}
        release_macros = getattr(self, "_release_macros", {})
        release_like = set(_RELEASERS) | set(release_macros)
        for sidx, (lineno, code) in enumerate(stmts):
            code = code.strip()
            if not code:
                continue

            # Round-12 guard state: the previous statement's `if (cond)`
            # guards THIS statement; this statement's own if-condition becomes
            # the guard of the NEXT one. Computed at the top so every tracker
            # (and every early-continue) sees a consistent state.
            active_guard = pending_guard
            _if_only = re.match(r"^\s*(?:}\s*)?if\s*\(([^)]*)\)\s*\{?\s*$", code)
            pending_guard = _if_only.group(1).strip() if _if_only else None

            # ---- track local stack arrays (for CWE-590) ----------------------
            _sm = _STACK_ARRAY_RE.match(code)
            if _sm:
                stack_vars.add(_sm.group(1))

            # ---- allocation: lhs = malloc(...) / fopen(...) -------------------
            did_alloc = False
            for alloc, release in _ALLOCATORS.items():
                if _find_call_args(code, alloc) is not None and "=" in code:
                    # Round-12: the LHS may be a member path (s->buf, c.data) —
                    # field allocations get their own owner keys.
                    lhs = _lvalue_path(code) or _assigned_lhs(code)
                    if lhs:
                        prev = st.get(lhs)
                        # BUG-001 fix: for realloc detect in-place pattern p = realloc(p, n).
                        # realloc takes ownership of the old pointer internally so this is NOT
                        # an overwrite-before-release false positive.  Compute the first argument
                        # of realloc and compare to lhs.
                        realloc_first_arg = ""
                        if alloc == "realloc":
                            _rargs = _find_call_args(code, "realloc") or [""]
                            realloc_first_arg = _rargs[0].strip() if _rargs else ""
                        is_inplace_realloc = (
                            alloc == "realloc"
                            and bool(realloc_first_arg)
                            and re.fullmatch(re.escape(lhs), realloc_first_arg) is not None
                        )
                        if prev and prev.get("owned") and not prev.get("freed_line"):
                            if not is_inplace_realloc:
                                # genuine overwrite-before-release (different lhs and first arg)
                                hits.append(self._mk(filepath, lineno, "CWE-401", "Required",
                                    f"Resource leak: '{lhs}' from {prev['alloc_fn']}() (line "
                                    f"{prev['alloc_line']}) is overwritten before release.",
                                    [{"line": prev["alloc_line"], "desc": f"'{lhs}' allocated by {prev['alloc_fn']}()"},
                                     {"line": lineno, "desc": f"'{lhs}' reassigned — previous resource leaked"}]))
                        # IMP-004: p = realloc(p, n) — if realloc returns NULL, p is overwritten
                        # with NULL and the original allocation is irrecoverably lost (CWE-401).
                        if is_inplace_realloc:
                            hits.append(self._mk(filepath, lineno, "CWE-401", "Required",
                                f"realloc-without-save: '{lhs} = realloc({lhs}, ...)' — if realloc "
                                f"returns NULL the original allocation is lost (CWE-401). "
                                f"Use a temp: tmp = realloc({lhs}, n); if (tmp) {lhs} = tmp;",
                                [{"line": lineno, "desc": f"'{lhs}' passed as both source and destination "
                                  f"of realloc — NULL return leaks original"}]))
                        st[lhs] = {"alloc_line": lineno, "alloc_sidx": sidx, "alloc_fn": alloc,
                                   "release": release, "checked": False, "freed_line": None, "owned": True}
                        uninit.pop(lhs, None)
                        did_alloc = True
                    break
            if did_alloc:
                continue

            # ---- direct intra-procedural pointer aliases --------------------
            # Round-12: the alias LHS may be a member path (s->alias = p) and
            # the RHS an owner field (q = s->buf). Conditional (branch-guarded)
            # aliases are recorded with their guard and only trusted when a
            # later release repeats the same guard.
            alias_m = re.match(
                r"^\s*(?:[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*\*+\s*)?"
                r"((?:[A-Za-z_]\w*)(?:(?:->|\.)(?:[A-Za-z_]\w*))*)"
                r"\s*=\s*(&?\s*(?:[A-Za-z_]\w*)(?:(?:->|\.)(?:[A-Za-z_]\w*))*)\s*$", code
            )
            if alias_m:
                lhs = alias_m.group(1)
                rhs = alias_m.group(2).lstrip("&").strip()
                root = canonical(rhs)
                if lhs != rhs and root in st:
                    if active_guard:
                        aliases[lhs] = {"owner": root, "guard": active_guard}
                    else:
                        aliases[lhs] = root

            # ---- release: free(p) / fclose(p) --------------------------------
            did_release = False
            for call_name in release_like:
                args = _find_call_args(code, call_name)
                if not args:
                    continue
                macro = release_macros.get(call_name)
                rel = macro["release"] if macro else call_name
                for a in args:
                    paths = [p for p in _member_paths(a)]
                    if not paths:
                        continue
                    # the release target is the FULL member path (s->buf), not
                    # the base identifier — round-12 field/container handling
                    used_v = max(paths, key=len)
                    v = canonical(used_v)
                    alias_rec = aliases.get(used_v)
                    if alias_rec is not None and isinstance(alias_rec, dict):
                        # a branch-GUARDED alias stands only under its own
                        # guard: released outside it (or under a different
                        # guard) the aliasing is unproven — skipping is the
                        # sound direction (an unguarded/guard-mismatched free
                        # of such a pointer is uninitialized use, a different
                        # class, and is not reported here)
                        if active_guard != alias_rec.get("guard"):
                            continue
                    s = st.get(v)
                    if s is None:
                        # CWE-590: free() of a known stack-allocated array
                        if rel == "free" and v in stack_vars:
                            hits.append(self._mk(filepath, lineno, "CWE-590", "Mandatory",
                                f"Free of non-heap memory: '{v}' is a local stack-allocated "
                                f"array, not a heap pointer. Calling free() on a stack "
                                f"variable is undefined behavior (CWE-590).",
                                [{"line": lineno, "desc": f"free({v}) — '{v}' is a stack array, not heap"}]))
                        continue
                    if s.get("freed_line"):
                        hits.append(self._mk(filepath, lineno, "CWE-415", "Mandatory",
                            f"Double free: '{v}' was already released at line {s['freed_line']}.",
                            alloc_flow(v) + [
                                {"line": s["freed_line"], "desc": f"'{v}' released"},
                                {"line": lineno, "desc": f"'{v}' released again → double free"}]))
                    s["freed_line"] = lineno
                    s["owned"] = False
                    if macro and macro.get("nulls"):
                        # SAFE_FREE-style wrappers update the caller lvalue to
                        # NULL, so a repeated call is not a second release.
                        s["freed_line"] = None
                        aliases.pop(used_v, None)
                    did_release = True
            if did_release:
                continue

            # ---- guards clear 'unchecked' ------------------------------------
            for v, s in st.items():
                if not s["checked"] and _tests_nullness(code, v):
                    s["checked"] = True

            # ---- reassignment clears freed/owned (p = NULL; p = other) -------
            for v, s in st.items():
                rhs = _reassigns_rhs(code, v)
                if rhs is not None and not any(_find_call_args(code, a) is not None for a in _ALLOCATORS):
                    s["freed_line"] = None
                    s["owned"] = False
                    s["checked"] = True

            # ---- use-after-free ----------------------------------------------
            for v, s in list(st.items()):
                if s.get("freed_line") and _mentions(code, v) and _reassigns_rhs(code, v) is None:
                    if _derefs(code, v) or _passed_as_arg(code, v, exclude=_NON_ESCAPING_CALLS):
                        hits.append(self._mk(filepath, lineno, "CWE-416", "Mandatory",
                            f"Use after free: '{v}' is used after being released at line {s['freed_line']}.",
                            alloc_flow(v) + [
                                {"line": s["freed_line"], "desc": f"'{v}' released"},
                                {"line": lineno, "desc": f"'{v}' used after free"}]))
                        s["freed_line"] = None   # report once

            # ---- NULL dereference (deref of nullable alloc before check) -----
            for v, s in list(st.items()):
                if s["owned"] and not s["checked"] and not s.get("freed_line") \
                        and s["alloc_fn"] in _NULLABLE and s.get("alloc_sidx") != sidx \
                        and v in null_tested and _derefs(code, v):
                    hits.append(self._mk(filepath, lineno, "CWE-476", "Mandatory",
                        f"Possible NULL dereference: '{v}' from {s['alloc_fn']}() (line "
                        f"{s['alloc_line']}) is dereferenced on a path that dominates the "
                        f"NULL check of '{v}' — the pointer is proven nullable elsewhere.",
                        alloc_flow(v) + [{"line": lineno, "desc": f"'{v}' dereferenced without a NULL check"}]))
                    s["checked"] = True          # report once

            # ---- ownership escape (return / pass / store) --------------------
            for v, s in list(st.items()):
                if not s.get("owned"):
                    continue
                if re.search(r"\breturn\b[^;]*\b" + re.escape(v) + r"\b", code) \
                        or _passed_as_arg(code, v, exclude=_NON_ESCAPING_CALLS) \
                        or _stored_into_lvalue(code, v):
                    s["owned"] = False

            # ---- uninitialized scalar read -----------------------------------
            self._track_uninit(filepath, code, lineno, uninit, hits)

        # ---- end of function: still-owned, unreleased alloc leaks ------------
        for v, s in st.items():
            if s.get("owned") and not s.get("freed_line"):
                hits.append(self._mk(filepath, s["alloc_line"], "CWE-401", "Required",
                    f"Resource leak: '{v}' from {s['alloc_fn']}() is never released "
                    f"via {s['release']}() and does not escape the function.",
                    alloc_flow(v) + [{"line": s["alloc_line"],
                                      "desc": f"no {s['release']}() on any path → leak"}]))
        return hits

    def _track_uninit(self, filepath, code, lineno, uninit, hits):
        decl = re.match(r"^\s*(?:const\s+|static\s+|volatile\s+|unsigned\s+|signed\s+)*"
                        r"(?:int|char|short|long|float|double|size_t|ssize_t|uint\w+|int\w+)\s+"
                        r"([A-Za-z_]\w*(?:\s*,\s*[A-Za-z_]\w*)*)\s*;?\s*$", code)
        if decl and "=" not in code:
            for nm in re.findall(_ID, decl.group(1)):
                uninit[nm] = lineno
            return

        # Round-13 (real-codebase cjson CWE-457 @ cJSON.c:1769/1833): a
        # `for (VAR = EXPR; ...)` / `for (TYPE VAR = EXPR; ...)` header's
        # init-clause assigns VAR before the condition/body are evaluated.
        # `code` here cannot be regexed directly for this (see
        # `_for_init_clause_from_source`'s docstring for why); isolate the
        # true init-clause text and reuse the SAME `_assigned_lhs` /
        # `_reassigns_rhs` regexes a plain `VAR = EXPR;` / C99
        # `TYPE VAR = EXPR;` statement already goes through below — once the
        # clause is isolated from its "for (" prefix, both forms already work
        # unchanged.
        if re.match(r"^\s*for\s*\(", code):
            init_clause = _for_init_clause_from_source(
                getattr(self, "_clean_lines", None), lineno)
            if init_clause:
                assigned_var = _assigned_lhs(init_clause)
                if assigned_var and assigned_var in uninit:
                    rhs = _reassigns_rhs(init_clause, assigned_var)
                    rhs_nosizeof = re.sub(r"\bsizeof\s*\([^()]*\)", "", rhs or "")
                    if rhs is not None and _mentions(rhs_nosizeof, assigned_var):
                        hits.append(self._mk(filepath, lineno, "CWE-457", "Required",
                            f"Uninitialized read: '{assigned_var}' is used in its own "
                            f"right-hand side before it is assigned (declared at line "
                            f"{uninit[assigned_var]}), in a for-loop init-clause. "
                            f"A self-assignment like '{assigned_var} = {assigned_var} + 1' "
                            f"reads an uninit value.",
                            [{"line": uninit[assigned_var],
                              "desc": f"'{assigned_var}' declared without initializer"},
                             {"line": lineno,
                              "desc": f"'{assigned_var}' appears in its own RHS before "
                                      f"assignment, in a for-loop init-clause"}]))
                    uninit.pop(assigned_var, None)

        for v in list(uninit.keys()):
            rhs = _reassigns_rhs(code, v)
            if rhs is not None:
                # If v appears in its own RHS (e.g. `v = v + 1`), flag the read
                # before clearing the uninit entry.  Strip sizeof(v) occurrences
                # since sizeof does not evaluate its argument and is not a real read.
                rhs_nosizeof = re.sub(r"\bsizeof\s*\([^()]*\)", "", rhs)
                if _mentions(rhs_nosizeof, v):
                    hits.append(self._mk(filepath, lineno, "CWE-457", "Required",
                        f"Uninitialized read: '{v}' is used in its own right-hand side "
                        f"before it is assigned (declared at line {uninit[v]}). "
                        f"A self-assignment like '{v} = {v} + 1' reads an uninit value.",
                        [{"line": uninit[v], "desc": f"'{v}' declared without initializer"},
                         {"line": lineno, "desc": f"'{v}' appears in its own RHS before assignment"}]))
                uninit.pop(v, None)
                continue
            if re.search(r"&\s*" + re.escape(v) + r"\b", code):
                uninit.pop(v, None)
                continue
            if not _mentions(code, v):
                continue
            is_lhs = _assigned_lhs(code) == v
            on_rhs = ("=" in code and not is_lhs) or _passed_as_arg(code, v, exclude={"sizeof"}) \
                or bool(re.match(r"\s*(?:if|while|switch|return)\b", code))
            if on_rhs:
                hits.append(self._mk(filepath, lineno, "CWE-457", "Required",
                    f"Uninitialized read: '{v}' is used before it is assigned "
                    f"(declared at line {uninit[v]}).",
                    [{"line": uninit[v], "desc": f"'{v}' declared without initializer"},
                     {"line": lineno, "desc": f"'{v}' read before assignment"}]))
                uninit.pop(v, None)
