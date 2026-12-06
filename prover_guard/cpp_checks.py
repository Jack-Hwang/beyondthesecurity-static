"""prover_guard.cpp_checks -- round-12 lightweight token-scan approximations
for the five C++-front RTE checks (EXCP, EXC, OOP, CPP, NNT).

Honesty contract
----------------
Every judge here is a **경량 스캐너 근사 — 전체 C++ 프론트 아님** (lightweight
token scanner approximation, NOT a full C++ front).  There is no C++ grammar,
no type system, no template instantiation and no overload resolution; each
checker judges documented textual shapes and hands the same caveats back to
the caller in the ``limits`` field of every result (the identical trade-off
spec_source.py documents for its clang-free C scanners).  A finding is a
scanner-level candidate, never a compiler-proven fact.

Common pipeline
---------------
``_clean`` (verbatim reuse of the spec_source.py pattern) blanks out (1)
block/line comments, (2) string and character literal contents, (3)
preprocessor ``#`` directive lines including backslash continuations,
replacing every removed character with a space while keeping every newline.
Character positions -- and therefore reported line numbers -- map 1:1 onto
the original source; text inside a literal can never produce a finding and a
``'{'`` inside a comment cannot corrupt brace matching.  On the cleaned text
a shared shape parser recovers:

  * class bodies: ``class|struct X ... { ... }`` (forward declarations
    ending in ``;`` are ignored; ``enum class`` is excluded), each carrying
    its ``virtual`` method-name set;
  * function definitions: the ``name ( params ) [qualifiers] { body }``
    shape.  A candidate whose ``)`` is followed by ``;`` before any ``{`` is
    a declaration and is dropped; constructor member-initializer lists
    (``X::X(int v) : base(v) { ... }``) and trailing qualifiers
    (``const``/``noexcept``/``override``/``throw(...)``/``-> T``) are
    tolerated between ``)`` and ``{``.

Scanner rules and honest limits
-------------------------------
check_nnt (scan "new_delete_pairing")
  * ``= new`` assignments are collected by the variable name immediately
    left of ``=``; array-ness is decided by a ``[`` appearing before any
    ``(``/``{``/``;`` after ``new``; placement new (``new (buf) T``) and
    ``operator new`` declarations are skipped and counted;
  * ``delete`` / ``delete[]`` statements are collected by the deleted simple
    name; a deleted expression that is not a plain name (``delete p->q``,
    ``delete arr[i]``, ``delete this``) is counted unmodeled;
  * per name, counts are paired by array-ness: a ``new[]`` left only with a
    plain ``delete`` is rule (b), an allocation with no delete at all is a
    leak (rule a), and a ``delete[]`` on a name with no recorded ``new[]``
    is rule (c); a plain ``delete`` on a name never seen with ``= new`` is
    NOT reported (it may be a parameter);
  * not modeled: pointer aliasing, ownership transfer, interprocedural
    passing, smart pointers (``unique_ptr``/``shared_ptr``/``make_unique``
    never take the ``= new`` path, so they are invisible: no leak credit and
    no pairing), containers, placement-new targets.

check_exc (scan "exception_handling")
  * per function body: a ``throw`` with no ``try`` in the same body is
    reported ("throw without local try" -- local-handle absence
    approximation); a ``throw`` inside a function whose ``)``...``{``
    region contains ``noexcept`` is a definite standard violation ("throw
    in noexcept function") and takes precedence;
  * throw/try inside lambdas counts as belonging to the enclosing function;
    conditional ``noexcept(...)`` is treated as noexcept.

check_excp (scan "exception_propagation")
  * the throws-without-try set per simple function name plus a simple-name
    call graph (``Name(`` occurrences only; qualified ``ns::f()``, member
    ``obj.f()``/``p->f()`` and virtual/pointer calls are not edges; same
    named functions are merged) drive a 2-hop BFS: a caller of a throwing
    function without its own ``try`` is a propagation candidate, and so is
    its caller, up to depth 2;
  * not modeled: virtual dispatch, function pointers, noexcept termination
    semantics (a noexcept thrower is still treated as a propagation source),
    cross-translation-unit edges.

check_oop (scan "oop_virtual_in_ctor")
  * virtual methods are collected per class body from ``virtual ... Name(``
    declarations; a constructor or destructor body (``X::X`` / ``X::~X`` /
    in-class ``X()`` / ``~X()``) that calls one of its own class's virtual
    methods by name is the classic ctor/dtor virtual-call violation;
  * qualified calls (``Class::method()``) are excluded -- they are
    statically bound, not virtual dispatch; plain ``method()`` and
    ``this->method()`` count;
  * only virtuals declared in the SAME class body are collected: base-class
    virtuals and inherited overrides are not resolved.

check_cpp (scan "removed_cpp_constructs")
  * literal tokens from REMOVED_CPP_TOKENS are located on the cleaned text
    (``std::auto_ptr``, ``auto_ptr<``, ``std::random_shuffle``,
    ``std::bind1st``, ``std::bind2nd``, ``std::unary_function``,
    ``std::binary_function``); overlapping matches are deduplicated
    (``std::auto_ptr`` absorbs the overlapping ``auto_ptr<``);
  * the dynamic exception specification is matched in signature position by
    ``) [const] throw (`` -- a ``throw (expr)`` statement inside a function
    body (e.g. ``if (x) throw (err);``) is NOT a signature and is excluded
    via the parsed function-body spans; all these constructs were removed
    in C++17 (deprecated in C++11);
  * macro-generated occurrences are invisible; raw string literals
    ``R"(...)"`` are not specially modeled.
"""
from __future__ import annotations

import re
from bisect import bisect_left
from typing import Dict, List, Tuple

__all__ = [
    "CHECK_CPP",
    "CHECK_EXC",
    "CHECK_EXCP",
    "CHECK_NNT",
    "CHECK_OOP",
    "REMOVED_CPP_TOKENS",
    "check_cpp",
    "check_exc",
    "check_excp",
    "check_nnt",
    "check_oop",
]

# rte_matrix._SCOPE_NOTES ids (the five checks once classified out_of_scope)
CHECK_EXC = "EXC"
CHECK_EXCP = "EXCP"
CHECK_OOP = "OOP"
CHECK_CPP = "CPP"
CHECK_NNT = "NNT"

# --------------------------------------------------------------------------
# honesty records (surfaced in every result's ``limits`` field)
# --------------------------------------------------------------------------

_LIMITS_SHARED: Tuple[str, ...] = (
    "경량 스캐너 근사 — 전체 C++ 프론트 아님 (lightweight token-scan "
    "approximation, not a full C++ front): comments, string/char literals "
    "and preprocessor '#' lines are blanked 1:1 with newlines preserved, so "
    "line numbers stay exact but no C++ grammar, types or overload "
    "resolution are modeled",
    "macro-generated code is invisible: '#define' bodies and directive "
    "lines are blanked, so macros expanding to new/delete/throw/calls are "
    "never seen",
    "templates are not instantiated and lambdas are not separated from "
    "their enclosing function body",
    "raw string literals R\"(...)\" are not specially modeled; a quote "
    "character inside one can confuse literal blanking",
)

_LIMITS_NNT: Tuple[str, ...] = (
    "pairing is per simple variable name, count-based and order-"
    "insensitive: pointer aliasing, ownership transfer between variables "
    "and function-boundary passing are not modeled",
    "only '= new' assignments are paired; a new expression passed as an "
    "argument/return/member-initializer (including the smart-pointer "
    "constructor form) is counted untracked, and smart pointers "
    "(unique_ptr/shared_ptr/make_unique) never take the '= new' path, so "
    "they are invisible to this check",
    "placement new and 'operator new' declarations are skipped and counted "
    "(placement_new_skipped / operator_new_sites), never paired",
    "a plain delete on a name never seen with '= new' is not reported (it "
    "may be a parameter); a delete[] on such a name IS reported per rule "
    "(c); 'delete p->q' / 'delete arr[i]' / 'delete this' are counted "
    "unmodeled",
)

_LIMITS_EXC: Tuple[str, ...] = (
    "function bodies are approximated by the name '(' params ')' "
    "[qualifiers] '{' shape; trailing-return, member-initializer and "
    "function-try-block forms can be misparsed",
    "throw/try inside a lambda counts as belonging to the enclosing "
    "function body",
    "noexcept detection is textual ('noexcept' between ')' and '{'); "
    "conditional noexcept(...) is treated as noexcept",
)

_LIMITS_EXCP: Tuple[str, ...] = (
    "the call graph is simple-name based: qualified (ns::f()), member "
    "(obj.f(), p->f()) and virtual/pointer-to-function calls are not "
    "edges; same-named functions (overloads) are merged",
    "propagation is bounded at 2 hops from a throwing function; deeper "
    "chains are never reported",
    "a noexcept function that throws is still treated as a propagation "
    "source (std::terminate semantics are not modeled)",
    "cross-translation-unit callers are invisible (single-file scan)",
)

_LIMITS_OOP: Tuple[str, ...] = (
    "only virtual methods declared inside the same class body are "
    "collected; base-class virtuals and inherited overrides are not "
    "resolved, so a ctor calling an inherited virtual is not reported",
    "qualified calls (Class::method()) are excluded because they are "
    "statically bound; plain method() and this->method() count as "
    "virtual dispatch sites",
    "constructor/destructor bodies are recognized by name == enclosing "
    "class ('X::f' headers or in-class definitions); a macro-defined "
    "ctor/dtor is invisible",
)

_LIMITS_CPP: Tuple[str, ...] = (
    "REMOVED_CPP_TOKENS is a literal substring list matched on cleaned "
    "text; overlapping tokens are deduplicated (std::auto_ptr absorbs the "
    "overlapping auto_ptr< occurrence)",
    "the dynamic exception specification is approximated by ') [const] "
    "throw (' in signature position only: the same text inside a function "
    "body is a throw statement and is excluded via parsed body spans, so "
    "macro-hidden declarations may be missed",
    "all reported constructs were removed in C++17 (deprecated in C++11); "
    "deprecation-only library names (e.g. std::iterator) are out of this "
    "token list",
)

# --------------------------------------------------------------------------
# source cleaning (verbatim reuse of the spec_source.py pipeline)
# --------------------------------------------------------------------------

def _clean(source: str) -> str:
    """Blank comments, string/char literal contents and preprocessor
    directives, preserving every newline and all other positions 1:1."""
    out: List[str] = []
    i, n = 0, len(source)
    state = "code"
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "*":
                out.append("  ")
                i += 2
                state = "block"
            elif ch == "/" and nxt == "/":
                out.append("  ")
                i += 2
                state = "line"
            elif ch == '"':
                out.append('"')
                i += 1
                state = "dstr"
            elif ch == "'":
                out.append("'")
                i += 1
                state = "cstr"
            else:
                out.append(ch)
                i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                out.append("  ")
                i += 2
                state = "code"
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "line":
            if ch == "\n":
                out.append("\n")
                i += 1
                state = "code"
            else:
                out.append(" ")
                i += 1
        else:  # dstr / cstr
            quote = '"' if state == "dstr" else "'"
            if ch == "\\" and nxt:
                if nxt == "\n":
                    out.append("\\\n")  # keep a spliced newline 1:1
                else:
                    out.append("  ")
                i += 2
            elif ch == quote:
                out.append(quote)
                i += 1
                state = "code"
            elif ch == "\n":
                out.append("\n")  # unterminated literal: recover honestly
                i += 1
                state = "code"
            else:
                out.append(" ")
                i += 1
    cleaned = "".join(out)
    # blank preprocessor directive lines (including \-continuations)
    lines = cleaned.split("\n")
    in_directive = False
    for idx, line in enumerate(lines):
        is_directive = in_directive or line.lstrip().startswith("#")
        if is_directive:
            lines[idx] = " " * len(line)
        in_directive = is_directive and line.rstrip().endswith("\\")
    return "\n".join(lines)


def _newline_positions(text: str) -> List[int]:
    return [m.start() for m in re.finditer("\n", text)]


def _line_of(newlines: List[int], pos: int) -> int:
    """1-based line number of ``pos`` (newlines strictly before it, +1)."""
    return bisect_left(newlines, pos) + 1


# --------------------------------------------------------------------------
# shared C++ shape parsing (classes + function bodies)
# --------------------------------------------------------------------------

_FUNC_KEYWORDS = frozenset({
    "if", "else", "for", "while", "do", "switch", "case", "default",
    "return", "goto", "break", "continue", "sizeof", "alignof", "typeid",
    "decltype", "new", "delete", "throw", "try", "catch", "noexcept",
    "static_assert", "operator", "this", "true", "false", "nullptr",
    "using", "template",
})
_TYPE_LIKE_WORDS = frozenset({
    "int", "char", "bool", "void", "auto", "long", "short", "float",
    "double", "unsigned", "signed",
})

_CAND_PAREN_RE = re.compile(r"([A-Za-z_]\w*)\s*\(")
_QUALIFIED_TAIL_RE = re.compile(r"([A-Za-z_~][\w:~]*)\s*\($")
_CLASS_HEAD_RE = re.compile(r"\b(class|struct)\s+([A-Za-z_]\w*)")
_VIRTUAL_DECL_RE = re.compile(r"\bvirtual\b[^;{}]*?\b([A-Za-z_]\w*)\s*\(")
_THROW_RE = re.compile(r"\bthrow\b")
_TRY_RE = re.compile(r"\btry\b")
_NOEXCEPT_RE = re.compile(r"\bnoexcept\b")


def _delim_matches(clean: str, open_ch: str, close_ch: str) -> Dict[int, int]:
    """Open-delimiter index -> matching close index (unmatched ignored)."""
    match: Dict[int, int] = {}
    stack: List[int] = []
    for i, ch in enumerate(clean):
        if ch == open_ch:
            stack.append(i)
        elif ch == close_ch:
            if stack:
                match[stack.pop()] = i
    return match


def _class_spans(clean: str, braces: Dict[int, int],
                 newlines: List[int]) -> List[dict]:
    """[{name, open, close, line}] for every class/struct body (a forward
    declaration ``class X;`` has no body; ``enum class`` is excluded)."""
    spans: List[dict] = []
    for m in _CLASS_HEAD_RE.finditer(clean):
        if clean[max(0, m.start() - 5):m.start()] == "enum ":
            continue
        brace = clean.find("{", m.end())
        semi = clean.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # forward declaration
        close = braces.get(brace)
        if close is None:
            continue
        spans.append({"name": m.group(2), "open": brace, "close": close,
                      "line": _line_of(newlines, m.start())})
    return spans


def _enclosing_class(spans: List[dict], pos: int):
    """Innermost class whose body span contains ``pos``, or None."""
    best = None
    for s in spans:
        if s["open"] < pos < s["close"]:
            if best is None or s["open"] > best["open"]:
                best = s
    return best["name"] if best else None


def _functions(clean: str, braces: Dict[int, int], parens: Dict[int, int],
               newlines: List[int]) -> List[dict]:
    """Function definitions recognized by the name(params)[qual]{body}
    shape.  Declarations ending in ';' before any '{' are dropped; the
    ')'..'}' region may carry qualifiers, a trailing return or a ctor
    member-initializer list (balanced parens, no braces)."""
    funcs: List[dict] = []
    spans = _class_spans(clean, braces, newlines)
    for m in _CAND_PAREN_RE.finditer(clean):
        name = m.group(1)
        if name in _FUNC_KEYWORDS:
            continue
        open_paren = m.end() - 1
        close_paren = parens.get(open_paren)
        if close_paren is None:
            continue
        tail_m = _QUALIFIED_TAIL_RE.search(clean[:open_paren + 1])
        tail = tail_m.group(1) if tail_m else name
        segments = tail.split("::")
        last = segments[-1]
        is_dtor = last.startswith("~")
        simple = last.lstrip("~")
        cls = segments[-2] if len(segments) >= 2 else None
        if cls is None:
            cls = _enclosing_class(spans, m.start())
        semi = clean.find(";", close_paren)
        brace = clean.find("{", close_paren)
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # declaration or prototype, not a definition
        between = clean[close_paren + 1:brace]
        if len(between) > 400 or "}" in between:
            continue
        if between.count("(") != between.count(")"):
            continue  # e.g. ') {' from a nested control expression
        body_end = braces.get(brace)
        if body_end is None:
            continue
        funcs.append({
            "name": simple,
            "qualified": tail,
            "cls": cls,
            "is_ctor": bool(cls) and simple == cls and not is_dtor,
            "is_dtor": is_dtor,
            "is_noexcept": _NOEXCEPT_RE.search(between) is not None,
            "line": _line_of(newlines, m.start()),
            "body_start": brace,
            "body_end": body_end,
            "body": clean[brace:body_end + 1],
        })
    return funcs


def _call_sites(text: str, allow_member: bool) -> List[Tuple[str, int, int]]:
    """(name, name_offset, paren_offset) for call-shaped occurrences in
    ``text``.  ``ns::name(`` is always excluded (qualified, statically
    bound); with ``allow_member=False`` ``obj.name()``/``p->name()`` are
    excluded too (simple names only, per the EXCP graph contract)."""
    out: List[Tuple[str, int, int]] = []
    for m in _CAND_PAREN_RE.finditer(text):
        name = m.group(1)
        if name in _FUNC_KEYWORDS:
            continue
        prev = text[:m.start()].rstrip()
        if prev.endswith("::"):
            continue
        if not allow_member and (prev.endswith(".") or prev.endswith("->")):
            continue
        out.append((name, m.start(), m.end() - 1))
    return out


def _virtual_methods(class_body: str) -> set:
    """Names declared ``virtual ... Name(...)`` inside one class body."""
    return {m.group(1) for m in _VIRTUAL_DECL_RE.finditer(class_body)}


# --------------------------------------------------------------------------
# check NNT: new/delete pairing
# --------------------------------------------------------------------------

_NEW_RE = re.compile(r"\bnew\b")
_DELETE_RE = re.compile(r"\bdelete\b\s*(\[\s*\])?\s*([A-Za-z_]\w*)")
_ASSIGN_TAIL_EQ_RE = re.compile(r"(?<![=!<>+\-*/%&|^])=(?!=)\s*$")
_IDENT_TAIL_RE = re.compile(r"([A-Za-z_]\w*)\s*$")


def _new_is_array(tail: str) -> bool:
    """True when a '[' appears after 'new' before any '('/'{'/';'."""
    for ch in tail:
        if ch == "[":
            return True
        if ch in "({;":
            return False
    return False


def _pair_new_delete(allocations: List[dict],
                     deletes: List[dict]) -> List[dict]:
    """Count-based, array-ness-aware pairing per variable name (rules
    a/b/c of the check contract; order within one name is not modeled)."""
    by_name: Dict[str, dict] = {}
    for a in allocations:
        by_name.setdefault(a["name"],
                           {"allocs": [], "deletes": []})["allocs"].append(a)
    for d in deletes:
        by_name.setdefault(d["name"],
                           {"allocs": [], "deletes": []})["deletes"].append(d)
    violations: List[dict] = []
    for name in sorted(by_name):
        rec = by_name[name]
        arr_a = [a for a in rec["allocs"] if a["is_array"]]
        pl_a = [a for a in rec["allocs"] if not a["is_array"]]
        arr_d = [d for d in rec["deletes"] if d["is_array"]]
        pl_d = [d for d in rec["deletes"] if not d["is_array"]]
        matched_arr = min(len(arr_a), len(arr_d))
        matched_pl = min(len(pl_a), len(pl_d))
        leftover_arr_a = arr_a[matched_arr:]
        leftover_pl_a = pl_a[matched_pl:]
        leftover_arr_d = arr_d[matched_arr:]
        # (b) new[] freed with a plain delete
        mismatched = leftover_arr_a[:min(len(leftover_arr_a), len(pl_d))]
        for a in mismatched:
            violations.append({
                "line": a["line"], "name": name,
                "kind": "array_new_plain_delete",
                "detail": "'%s': allocated with new[] but freed with a "
                          "non-array delete" % name,
            })
        # (a) allocations with no matching delete at all
        for a in leftover_arr_a[len(mismatched):] + leftover_pl_a:
            violations.append({
                "line": a["line"], "name": name, "kind": "leak",
                "detail": "'%s': allocated with new but never deleted"
                          % name,
            })
        # (c) delete[] on a name with no recorded new[] allocation
        for d in leftover_arr_d:
            violations.append({
                "line": d["line"], "name": name,
                "kind": "delete_array_without_new_array",
                "detail": "'%s': delete[] on a variable with no recorded "
                          "new[] allocation" % name,
            })
    violations.sort(key=lambda v: (v["line"], v["name"], v["kind"]))
    return violations


def check_nnt(source: str) -> dict:
    """new/delete pairing by simple variable name (approximate).

    Returns ``{check_id, scan: "new_delete_pairing", allocations, deletes,
    new_expressions_untracked, placement_new_skipped, operator_new_sites,
    unmodeled_deletes, violations, verdict, limits}``."""
    clean = _clean(source)
    newlines = _newline_positions(clean)
    allocations: List[dict] = []
    deletes: List[dict] = []
    untracked_new = 0
    placement_new = 0
    operator_new = 0
    unmodeled_deletes = 0
    for m in _NEW_RE.finditer(clean):
        prefix = clean[:m.start()]
        if prefix.rstrip().endswith("operator"):
            operator_new += 1
            continue
        after = clean[m.end():]
        j = 0
        while j < len(after) and after[j].isspace():
            j += 1
        if j < len(after) and after[j] == "(":
            placement_new += 1  # placement new: never paired here
            continue
        eq = _ASSIGN_TAIL_EQ_RE.search(prefix)
        if eq is None:
            untracked_new += 1  # return new / argument / member-init new
            continue
        nm = _IDENT_TAIL_RE.search(prefix[:eq.start()])
        if nm is None or nm.group(1) in _TYPE_LIKE_WORDS:
            untracked_new += 1
            continue
        allocations.append({
            "name": nm.group(1),
            "line": _line_of(newlines, m.start()),
            "is_array": _new_is_array(after[j:]),
        })
    for m in _DELETE_RE.finditer(clean):
        if clean[:m.start()].rstrip().endswith("operator"):
            continue
        name = m.group(2)
        if name in _FUNC_KEYWORDS or name in _TYPE_LIKE_WORDS:
            unmodeled_deletes += 1
            continue
        rest = clean[m.end():].lstrip()
        if not rest or rest[0] not in ";)},]":
            unmodeled_deletes += 1  # delete p->q / delete arr[i] / delete this
            continue
        deletes.append({"name": name,
                        "line": _line_of(newlines, m.start()),
                        "is_array": m.group(1) is not None})
    violations = _pair_new_delete(allocations, deletes)
    return {
        "check_id": CHECK_NNT,
        "scan": "new_delete_pairing",
        "allocations": allocations,
        "deletes": deletes,
        "new_expressions_untracked": untracked_new,
        "placement_new_skipped": placement_new,
        "operator_new_sites": operator_new,
        "unmodeled_deletes": unmodeled_deletes,
        "violations": violations,
        "verdict": "violations" if violations else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_NNT),
    }


# --------------------------------------------------------------------------
# check EXC: local exception handling
# --------------------------------------------------------------------------

def check_exc(source: str) -> dict:
    """Local exception-handling judgment per function body.

    A body-level ``throw`` with no ``try`` in the same body is a violation
    (local-handle absence approximation); a ``throw`` in a ``noexcept``
    function is a definite standard violation and takes precedence.

    Returns ``{check_id, scan: "exception_handling", functions_scanned,
    throwing_functions, functions_with_try, violations, verdict, limits}``.
    Violations carry ``{line, function, detail}``."""
    clean = _clean(source)
    newlines = _newline_positions(clean)
    braces = _delim_matches(clean, "{", "}")
    parens = _delim_matches(clean, "(", ")")
    funcs = _functions(clean, braces, parens, newlines)
    violations: List[dict] = []
    throwing = 0
    with_try = 0
    for f in funcs:
        has_try = _TRY_RE.search(f["body"]) is not None
        if has_try:
            with_try += 1
        tm = _THROW_RE.search(f["body"])
        if tm is None:
            continue
        throwing += 1
        tline = _line_of(newlines, f["body_start"] + tm.start())
        if f["is_noexcept"]:
            violations.append({"line": tline, "function": f["qualified"],
                               "detail": "throw in noexcept function"})
        elif not has_try:
            violations.append({"line": tline, "function": f["qualified"],
                               "detail": "throw without local try"})
    violations.sort(key=lambda v: (v["line"], v["function"]))
    return {
        "check_id": CHECK_EXC,
        "scan": "exception_handling",
        "functions_scanned": len(funcs),
        "throwing_functions": throwing,
        "functions_with_try": with_try,
        "violations": violations,
        "verdict": "violations" if violations else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_EXC),
    }


# --------------------------------------------------------------------------
# check EXCP: exception propagation (2-hop caller BFS)
# --------------------------------------------------------------------------

_EXCP_DETAIL = "exception propagates through caller (approximation)"


def check_excp(source: str) -> dict:
    """Propagation candidates through try-less callers (approximate).

    Sources = functions whose body throws without a local try.  A caller of
    a source without its own try is flagged (depth 1), and so is its caller
    (depth 2); the BFS never goes deeper.

    Returns ``{check_id, scan: "exception_propagation", throwing_functions,
    call_edges, propagation_depth_limit, violations, verdict, limits}``.
    Violations carry ``{line, caller, callee, depth, detail}``."""
    clean = _clean(source)
    newlines = _newline_positions(clean)
    braces = _delim_matches(clean, "{", "}")
    parens = _delim_matches(clean, "(", ")")
    funcs = _functions(clean, braces, parens, newlines)

    has_try_by_name: Dict[str, bool] = {}
    throwers = set()
    edges = 0
    caller_map: Dict[str, List[Tuple[str, int]]] = {}
    for f in funcs:
        has_try = _TRY_RE.search(f["body"]) is not None
        has_throw = _THROW_RE.search(f["body"]) is not None
        has_try_by_name[f["name"]] = has_try_by_name.get(f["name"], False) \
            or has_try
        if has_throw and not has_try:
            throwers.add(f["name"])
        for callee, name_pos, _paren in _call_sites(f["body"],
                                                    allow_member=False):
            line = _line_of(newlines, f["body_start"] + name_pos)
            caller_map.setdefault(callee, []).append((f["name"], line))
            edges += 1

    violations: List[dict] = []
    seen = set()
    flagged1 = set()
    for t in sorted(throwers):
        for caller, line in sorted(caller_map.get(t, [])):
            if caller == t or has_try_by_name.get(caller, False):
                continue  # self-recursion / locally handled: not a hop
            key = (caller, t, line)
            if key in seen:
                continue
            seen.add(key)
            flagged1.add(caller)
            violations.append({"caller": caller, "callee": t, "line": line,
                               "depth": 1, "detail": _EXCP_DETAIL})
    for c1 in sorted(flagged1):
        for caller, line in sorted(caller_map.get(c1, [])):
            if caller == c1 or has_try_by_name.get(caller, False):
                continue
            key = (caller, c1, line)
            if key in seen:
                continue
            seen.add(key)
            violations.append({"caller": caller, "callee": c1, "line": line,
                               "depth": 2, "detail": _EXCP_DETAIL})
    violations.sort(key=lambda v: (v["line"], v["caller"], v["callee"]))
    return {
        "check_id": CHECK_EXCP,
        "scan": "exception_propagation",
        "throwing_functions": sorted(throwers),
        "call_edges": edges,
        "propagation_depth_limit": 2,
        "violations": violations,
        "verdict": "violations" if violations else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_EXCP),
    }


# --------------------------------------------------------------------------
# check OOP: virtual calls in constructor/destructor bodies
# --------------------------------------------------------------------------

def check_oop(source: str) -> dict:
    """Classic ctor/dtor virtual-call violation (Polyspace OOP family).

    A constructor or destructor body that calls one of its own class's
    ``virtual`` methods by name is reported; qualified ``Class::method()``
    calls are statically bound and excluded.

    Returns ``{check_id, scan: "oop_virtual_in_ctor", classes_scanned,
    virtual_methods_total, ctor_dtor_bodies_scanned, violations, verdict,
    limits}``.  Violations carry ``{line, class, method, detail}``."""
    clean = _clean(source)
    newlines = _newline_positions(clean)
    braces = _delim_matches(clean, "{", "}")
    parens = _delim_matches(clean, "(", ")")
    spans = _class_spans(clean, braces, newlines)
    virtuals_by_class: Dict[str, set] = {}
    for s in spans:
        vset = _virtual_methods(clean[s["open"] + 1:s["close"]])
        virtuals_by_class.setdefault(s["name"], vset)
    funcs = _functions(clean, braces, parens, newlines)

    violations: List[dict] = []
    ctor_dtor = 0
    for f in funcs:
        if not (f["is_ctor"] or f["is_dtor"]):
            continue
        cls = f["cls"]
        vset = virtuals_by_class.get(cls or "", set())
        if not cls or not vset:
            continue
        ctor_dtor += 1
        for meth, name_pos, _paren in _call_sites(f["body"],
                                                  allow_member=True):
            if meth in vset:
                violations.append({
                    "line": _line_of(newlines, f["body_start"] + name_pos),
                    "class": cls, "method": meth,
                    "detail": "virtual method '%s' called in "
                              "constructor/destructor body" % meth,
                })
    violations.sort(key=lambda v: (v["line"], v["class"], v["method"]))
    return {
        "check_id": CHECK_OOP,
        "scan": "oop_virtual_in_ctor",
        "classes_scanned": len(spans),
        "virtual_methods_total": sum(len(v) for v in
                                     virtuals_by_class.values()),
        "ctor_dtor_bodies_scanned": ctor_dtor,
        "violations": violations,
        "verdict": "violations" if violations else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_OOP),
    }


# --------------------------------------------------------------------------
# check CPP: removed/deprecated C++ standard components
# --------------------------------------------------------------------------

# literal detection tokens; the dynamic exception specification "throw("
# is NOT here because its signature position is decided by
# _DYNAMIC_EXC_SPEC_RE (a ') throw(' shape outside any function body)
REMOVED_CPP_TOKENS: Tuple[str, ...] = (
    "std::auto_ptr",
    "auto_ptr<",
    "std::random_shuffle",
    "std::bind1st",
    "std::bind2nd",
    "std::unary_function",
    "std::binary_function",
)

_DYNAMIC_EXC_SPEC_RE = re.compile(r"\)\s*(?:const\s+)?throw\s*\(")
_CPP_DETAIL = "C++17에서 제거/폐기된 구성요소"


def check_cpp(source: str) -> dict:
    """Removed/deprecated C++ standard components (removed in C++17).

    Literal tokens (REMOVED_CPP_TOKENS) anywhere in the cleaned source, plus
    the dynamic exception specification in signature position (') throw('
    outside every parsed function body).

    Returns ``{check_id, scan: "removed_cpp_constructs", removed_cpp_tokens,
    dynamic_exception_specs, violations, verdict, limits}``.  Violations
    carry ``{line, token, detail}``."""
    clean = _clean(source)
    newlines = _newline_positions(clean)
    braces = _delim_matches(clean, "{", "}")
    parens = _delim_matches(clean, "(", ")")
    funcs = _functions(clean, braces, parens, newlines)

    matches: List[Tuple[int, int, str]] = []
    for token in REMOVED_CPP_TOKENS:
        start = clean.find(token)
        while start != -1:
            matches.append((start, start + len(token), token))
            start = clean.find(token, start + 1)
    matches.sort(key=lambda t: (t[0], -(t[1] - t[0])))
    kept: List[Tuple[int, int, str]] = []
    for s, e, tok in matches:
        if any(s < ke and e > ks for ks, ke, _k in kept):
            continue  # overlap: the longer token already covers this text
        kept.append((s, e, tok))

    violations: List[dict] = []
    token_hits = 0
    for s, _e, tok in kept:
        token_hits += 1
        violations.append({"line": _line_of(newlines, s), "token": tok,
                           "detail": _CPP_DETAIL})
    dyn_specs = 0
    body_spans = [(f["body_start"], f["body_end"]) for f in funcs]
    for m in _DYNAMIC_EXC_SPEC_RE.finditer(clean):
        if any(bs <= m.start() <= be for bs, be in body_spans):
            continue  # a throw statement inside a body, not a signature
        dyn_specs += 1
        violations.append({"line": _line_of(newlines, m.start()),
                           "token": "throw(", "detail": _CPP_DETAIL})
    violations.sort(key=lambda v: (v["line"], v["token"]))
    return {
        "check_id": CHECK_CPP,
        "scan": "removed_cpp_constructs",
        "removed_cpp_tokens": list(REMOVED_CPP_TOKENS),
        "dynamic_exception_specs": dyn_specs,
        "violations": violations,
        "verdict": "violations" if violations else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_CPP),
    }
