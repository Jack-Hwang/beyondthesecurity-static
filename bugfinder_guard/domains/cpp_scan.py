"""bugfinder_guard.domains.cpp_scan -- Bug Finder style C++ / throw family scanner.

Defects-catalog coverage (21 ids, all verified present in
``verifier.rules.catalogs`` ``defects_catalog`` and attributed in
``verifier.rules.defects_mapping``):

  * cpp domain (11, ledger ``_DOMAIN_PREFIX`` "cpp"):
    BAD_DELETE, VIRTUAL_FUNC_HIDING, THROW_ARGUMENT_EXPRESSION_THROWS,
    THROW_EXPRESSION_CALLS_NEW, CRITICAL_DATA_MEMBER_DECLARED_PUBLIC,
    CATCH_FOR_GENERIC_EXCEPTION, THROW_FOR_GENERIC_EXCEPTION, CLONE,
    CONST_RETURN_VALUE, CONST_PARAMETER_VALUE, CONST_RVALUE_REFERENCE_PARAMETER
  * planned_value (2, judged honestly by static pattern here):
    BITWISE_ARITH_MIX, EMPTY_DESTRUCTOR_DEFINED
  * throw / cppx family (8, ``bugfinder_domain_split.json`` "cppx" group):
    NOEXCEPT_FUNCTION_THROWS, DTOR_MAY_THROW, RETHROW_OUT_OF_CATCH,
    MOVE_OPERATION_MAY_THROW, DESTRUCTOR_MAY_THROW, SWAP_MAY_THROW,
    MISSING_BASE_ASSIGN_OP_CALL, ENUM_BASE_TYPE_TOO_LARGE

Honesty contract
----------------
Every judge here is a **경량 스캐너 근사 — 전체 C++ 프론트 아님** (lightweight
token-scan approximation, NOT a full C++ front).  There is no C++ grammar, no
type system, no template instantiation and no overload resolution.  The
shared source-cleaning and shape parsing (comment/string/preprocessor
blanking, class spans, ``name(params)[qualifiers]{body}`` function shapes,
simple-name call sites) is imported from ``prover_guard.cpp_checks``; the
extended parsers below only add the fields this family needs (parameter
text, class base lists, catch-block spans, throw-site arguments).  A finding
is a scanner-level candidate, never a compiler-proven fact.

Per-rule approximations (also baked into each finding's message):

  BAD_DELETE              reuses ``prover_guard.cpp_checks.check_nnt``;
                          ONLY the delete-side violations are mapped
                          (``new[]`` freed by plain ``delete``, ``delete[]``
                          with no recorded ``new[]``).  The leak side
                          ("new without delete") is the ``BAD_NEW`` defect
                          family and ``BAD_NEW`` is NOT in the defects
                          catalog (verified), so leak violations are
                          deliberately NOT emitted under another id.
  VIRTUAL_FUNC_HIDING     single-file simple inheritance; fires when a
                          derived class redeclares a base method name with a
                          DIFFERENT normalized parameter signature; identical
                          signatures (overrides) do not fire; ``using B::M``
                          un-hides; templates/namespaces are not resolved.
  THROW_ARGUMENT_EXPRESSION_THROWS
                          throw argument is call-shaped ``name(...)``; the
                          callee may throw before the throw executes.  A
                          skipped ``new`` (THROW_EXPRESSION_CALLS_NEW takes
                          precedence) and qualified names (``std::X(...)``)
                          are excluded; unqualified constructor calls are
                          unavoidable false-positive candidates.
  THROW_EXPRESSION_CALLS_NEW
                          ``\\bnew\\b`` anywhere in the throw argument text.
  RETHROW_OUT_OF_CATCH    bare ``throw;`` whose position is outside every
                          parsed catch-block body.
  CATCH_FOR_GENERIC_EXCEPTION
                          a ``catch (...)`` clause (exception declaration is
                          exactly ``...``).
  THROW_FOR_GENERIC_EXCEPTION
                          bare ``throw;`` INSIDE a catch body, a builtin
                          scalar literal (``throw 42;`` ``throw "x";``), or a
                          builtin-type construction (``throw int();``).
  NOEXCEPT_FUNCTION_THROWS
                          textual ``noexcept`` between ``)`` and ``{`` (same
                          shape rule as cpp_checks; out-of-line declarations
                          whose definition carries no specifier are missed).
  DESTRUCTOR_MAY_THROW    destructor body contains a direct ``throw``.
  DTOR_MAY_THROW          destructor body (without a direct throw) calls a
                          simple-named function that throws elsewhere in the
                          same file ("may throw" propagation, depth 0 hops
                          only, same-name overloads merged).
  SWAP_MAY_THROW          a function named ``swap`` whose body throws or
                          calls a same-file thrower.
  MOVE_OPERATION_MAY_THROW
                          a move constructor (ctor with ``&&`` parameter) or
                          move-assignment (``operator=`` with ``&&``) whose
                          body throws or calls a same-file thrower.
  MISSING_BASE_ASSIGN_OP_CALL
                          derived class defines ``operator=`` (params mention
                          the class name) but the body never references
                          ``Base::operator=``; base class must be defined in
                          the same file.
  ENUM_BASE_TYPE_TOO_LARGE
                          ``enum [class] X : <8-byte base>``; the base table
                          is an explicit constant (64-bit/odd bases only).
  EMPTY_DESTRUCTOR_DEFINED
                          ``~X() { }`` with a whitespace/``;``-only body
                          (implementation-stub approximation; an intentional
                          empty dtor may be fine).
  BITWISE_ARITH_MIX       segment-stack scan of the cleaned text: within one
                          unparenthesized expression segment (paren/bracket
                          nesting starts a fresh segment; ``,`` ``;`` ``=``
                          comparisons and logical operators end a segment),
                          a bitwise operator (``&`` ``|`` ``^`` and compound
                          forms) and a binary arithmetic operator (``+ - * /
                          %`` and compound forms) co-occur -> precedence trap.
                          Shifts (``<<`` ``>>``) are deliberately NOT in the
                          bitwise family because stream context (``cout <<``)
                          is indistinguishable without types.
  CRITICAL_DATA_MEMBER_DECLARED_PUBLIC
                          ``class`` (NOT struct) ``public:`` section member
                          whose name matches the sensitive-word heuristic
                          {key, password, passwd, pwd, secret, token,
                          credential, apikey, session, auth} (word-boundary
                          substring on the lowercased member name).  Pure
                          name heuristic -- no data-flow.
  CLONE                   two function bodies with identical
                          whitespace/identifier-normalized token sequences
                          (shape clone, >= 8 tokens); the later occurrence is
                          reported.  Constant-renamed copies are NOT clones
                          under this rule (numbers stay literal).
  CONST_RETURN_VALUE      ``const <builtin-or-user type> f(...)`` return with
                          no ``*``/``&`` before the name (top-level const
                          value return); out-of-line qualified definitions
                          are not recognized.
  CONST_PARAMETER_VALUE   ``const <builtin scalar type> name`` parameter (no
                          ``*``/``&``); non-scalar by-value const parameters
                          (``const std::string s``) are not modeled.
  CONST_RVALUE_REFERENCE_PARAMETER
                          ``const T&&`` parameter.
"""
from __future__ import annotations

import re
from typing import Dict, List, Tuple

from prover_guard.cpp_checks import (
    _CAND_PAREN_RE,
    _FUNC_KEYWORDS,
    _NOEXCEPT_RE,
    _QUALIFIED_TAIL_RE,
    _THROW_RE,
    _TYPE_LIKE_WORDS,
    _call_sites,
    _class_spans,
    _clean,
    _delim_matches,
    _enclosing_class,
    _line_of,
    _newline_positions,
    check_nnt,
)

__all__ = ["CATALOG_IDS", "RULE_MAP", "SEVERITY", "scan"]


# --------------------------------------------------------------------------
# rule registry (id -> judging rule).  Every id was verified present in the
# defects_catalog via verifier.rules.catalogs.entries() and attributed by
# verifier.rules.defects_mapping.defects_detection_ledger().
# --------------------------------------------------------------------------

CATALOG_IDS: Tuple[str, ...] = (
    # cpp domain (defects_detection_ledger domain == "cpp")
    "BAD_DELETE",
    "VIRTUAL_FUNC_HIDING",
    "THROW_ARGUMENT_EXPRESSION_THROWS",
    "THROW_EXPRESSION_CALLS_NEW",
    "CRITICAL_DATA_MEMBER_DECLARED_PUBLIC",
    "CATCH_FOR_GENERIC_EXCEPTION",
    "THROW_FOR_GENERIC_EXCEPTION",
    "CLONE",
    "CONST_RETURN_VALUE",
    "CONST_PARAMETER_VALUE",
    "CONST_RVALUE_REFERENCE_PARAMETER",
    # planned_value (defects_detection_ledger status == "planned_value")
    "BITWISE_ARITH_MIX",
    "EMPTY_DESTRUCTOR_DEFINED",
    # throw / cppx family (bugfinder_domain_split.json "cppx" group)
    "NOEXCEPT_FUNCTION_THROWS",
    "DTOR_MAY_THROW",
    "RETHROW_OUT_OF_CATCH",
    "MOVE_OPERATION_MAY_THROW",
    "DESTRUCTOR_MAY_THROW",
    "SWAP_MAY_THROW",
    "MISSING_BASE_ASSIGN_OP_CALL",
    "ENUM_BASE_TYPE_TOO_LARGE",
)

RULE_MAP: Dict[str, str] = {
    "BAD_DELETE":
        "new/delete pairing (check_nnt delete side): new[] freed by plain "
        "delete, or delete[] with no recorded new[] allocation (BAD_NEW is "
        "absent from the defects catalog, so leak-side violations are not "
        "emitted)",
    "VIRTUAL_FUNC_HIDING":
        "derived class redeclares a base-class method name with a different "
        "normalized parameter signature (simple single-file inheritance)",
    "THROW_ARGUMENT_EXPRESSION_THROWS":
        "throw argument is a call expression name(...): the callee may "
        "itself throw before this throw executes",
    "THROW_EXPRESSION_CALLS_NEW":
        "throw argument contains a new expression (allocation may throw "
        "inside a throw expression)",
    "CRITICAL_DATA_MEMBER_DECLARED_PUBLIC":
        "class public: section declares a data member whose name matches "
        "the sensitive-word heuristic (key/password/token/secret/...)",
    "CATCH_FOR_GENERIC_EXCEPTION":
        "catch (...) clause used instead of specific exception types",
    "THROW_FOR_GENERIC_EXCEPTION":
        "bare throw; inside catch, builtin scalar literal throw, or "
        "builtin-type construction throw instead of a dedicated exception",
    "NOEXCEPT_FUNCTION_THROWS":
        "noexcept function body contains a throw statement (std::terminate)",
    "DTOR_MAY_THROW":
        "destructor body calls a simple-named function that throws elsewhere "
        "in the same file (indirect may-throw)",
    "RETHROW_OUT_OF_CATCH":
        "bare throw; outside every catch block body",
    "MOVE_OPERATION_MAY_THROW":
        "move constructor / move assignment (&& parameter) body contains "
        "throw or calls a same-file throwing function",
    "DESTRUCTOR_MAY_THROW":
        "destructor body contains a direct throw statement",
    "SWAP_MAY_THROW":
        "function named swap contains throw or calls a same-file throwing "
        "function; swap must not throw",
    "MISSING_BASE_ASSIGN_OP_CALL":
        "derived class copy assignment operator= does not reference "
        "Base::operator= in its body",
    "ENUM_BASE_TYPE_TOO_LARGE":
        "enum declared with an 8-byte underlying type "
        "(unsigned long long / uint64_t / double / ... explicit table)",
    "EMPTY_DESTRUCTOR_DEFINED":
        "destructor defined with an empty body (implementation-stub "
        "approximation)",
    "BITWISE_ARITH_MIX":
        "bitwise operator (& | ^) mixed with binary arithmetic operator "
        "(+ - * / %) in one unparenthesized expression segment (C "
        "precedence trap, e.g. a & b + c parses as a & (b + c))",
    "CLONE":
        "two function bodies with identical identifier-normalized token "
        "sequences (shape clone, >= 8 tokens)",
    "CONST_RETURN_VALUE":
        "function returns a top-level const value type (const int f(...))",
    "CONST_PARAMETER_VALUE":
        "by-value const builtin scalar parameter (const int x) is meaningless",
    "CONST_RVALUE_REFERENCE_PARAMETER":
        "const rvalue reference parameter (const T&& x) cannot bind movable "
        "temporaries",
}

SEVERITY: Dict[str, str] = {rid: "low" for rid in CATALOG_IDS}
SEVERITY.update({
    "BAD_DELETE": "high",
    "CRITICAL_DATA_MEMBER_DECLARED_PUBLIC": "high",
    "NOEXCEPT_FUNCTION_THROWS": "high",
    "DTOR_MAY_THROW": "high",
    "DESTRUCTOR_MAY_THROW": "high",
    "SWAP_MAY_THROW": "high",
    "MOVE_OPERATION_MAY_THROW": "high",
    "VIRTUAL_FUNC_HIDING": "medium",
    "THROW_ARGUMENT_EXPRESSION_THROWS": "medium",
    "THROW_EXPRESSION_CALLS_NEW": "medium",
    "BITWISE_ARITH_MIX": "medium",
    "RETHROW_OUT_OF_CATCH": "medium",
    "MISSING_BASE_ASSIGN_OP_CALL": "medium",
})


# --------------------------------------------------------------------------
# extended shape parsing (cpp_checks primitives + the extra fields this
# family needs: parameter text, bases, catch spans, throw arguments)
# --------------------------------------------------------------------------

def _norm_params(params: str) -> str:
    """Whitespace-free parameter signature, top-level defaults removed."""
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in params:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    out: List[str] = []
    for p in parts:
        d = 0
        cut = -1
        for i, ch in enumerate(p):
            if ch in "([{":
                d += 1
            elif ch in ")]}":
                d -= 1
            elif ch == "=" and d == 0 and cut == -1:
                if i > 0 and p[i - 1] in "<>=!":
                    continue  # ==, <=, >=, !=
                if i + 1 < len(p) and p[i + 1] == "=":
                    continue
                cut = i
        if cut >= 0:
            p = p[:cut]
        out.append("".join(p.split()))
    return "|".join(out)


def _functions_ext(clean: str, braces: Dict[int, int],
                   parens: Dict[int, int],
                   newlines: List[int]) -> List[dict]:
    """cpp_checks._functions shape rule + params text / name position."""
    spans = _class_spans(clean, braces, newlines)
    funcs: List[dict] = []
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
            continue  # declaration or prototype
        between = clean[close_paren + 1:brace]
        if len(between) > 400 or "}" in between:
            continue
        if between.count("(") != between.count(")"):
            continue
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
            "name_start": m.start(),
            "params": clean[open_paren + 1:close_paren],
            "body_start": brace,
            "body_end": body_end,
            "body": clean[brace:body_end + 1],
        })
    return funcs


_ASSIGN_OP_RE = re.compile(r"\boperator\s*=\s*\(")


def _assign_ops(clean: str, braces: Dict[int, int], parens: Dict[int, int],
                newlines: List[int], spans: List[dict]) -> List[dict]:
    """operator= definitions (invisible to _CAND_PAREN_RE because of '=')."""
    out: List[dict] = []
    for m in _ASSIGN_OP_RE.finditer(clean):
        open_paren = m.end() - 1
        close_paren = parens.get(open_paren)
        if close_paren is None:
            continue
        semi = clean.find(";", close_paren)
        brace = clean.find("{", close_paren)
        if brace == -1 or (semi != -1 and semi < brace):
            continue
        between = clean[close_paren + 1:brace]
        if len(between) > 400 or "}" in between:
            continue
        if between.count("(") != between.count(")"):
            continue
        body_end = braces.get(brace)
        if body_end is None:
            continue
        window = clean[max(0, m.start() - 200):m.start()]
        qm = re.search(r"([A-Za-z_]\w*)\s*::\s*operator\s*=$", window)
        cls = qm.group(1) if qm else _enclosing_class(spans, m.start())
        out.append({
            "cls": cls,
            "params": clean[open_paren + 1:close_paren],
            "line": _line_of(newlines, m.start()),
            "body_start": brace,
            "body": clean[brace:body_end + 1],
        })
    return out


_CLASS_HEAD_BASES_RE = re.compile(r"\b(class|struct)\s+([A-Za-z_]\w*)\b")
_VIS_INHERIT_RE = re.compile(r"\b(?:public|protected|private|virtual|final)\b")


def _classes_ext(clean: str, braces: Dict[int, int],
                 newlines: List[int]) -> List[dict]:
    """Class/struct bodies with kind and simple-name base list."""
    out: List[dict] = []
    for m in _CLASS_HEAD_BASES_RE.finditer(clean):
        prefix = clean[:m.start()].rstrip()
        if prefix.endswith("<") or prefix.endswith(","):
            continue  # template parameter list (template<class T>)
        if prefix.endswith("enum"):
            continue  # enum class
        brace = clean.find("{", m.end())
        semi = clean.find(";", m.end())
        if brace == -1 or (semi != -1 and semi < brace):
            continue  # forward declaration
        close = braces.get(brace)
        if close is None:
            continue
        region = clean[m.end():brace]
        bases: List[str] = []
        if ":" in region:
            after = re.sub(r"<[^<>]*>", "", region.split(":", 1)[1])
            for clause in after.split(","):
                idents = re.findall(r"[A-Za-z_]\w*",
                                    _VIS_INHERIT_RE.sub(" ", clause))
                if idents:
                    bases.append(idents[-1])
        out.append({
            "kind": m.group(1),
            "name": m.group(2),
            "open": brace,
            "close": close,
            "line": _line_of(newlines, m.start()),
            "bases": bases,
        })
    return out


def _class_methods(clean: str, span: dict, parens: Dict[int, int],
                   newlines: List[int]) -> Dict[str, List[dict]]:
    """name -> declarations, at relative brace depth 0 of one class body."""
    body_lo, body_hi = span["open"] + 1, span["close"]
    methods: Dict[str, List[dict]] = {}
    for m in _CAND_PAREN_RE.finditer(clean, body_lo, body_hi):
        name = m.group(1)
        if name in _FUNC_KEYWORDS:
            continue
        pre = clean[body_lo:m.start()]
        if pre.count("{") != pre.count("}"):
            continue  # inside an inline method body
        open_paren = m.end() - 1
        close_paren = parens.get(open_paren)
        if close_paren is None or close_paren > body_hi:
            continue
        tail_m = _QUALIFIED_TAIL_RE.search(clean[:open_paren + 1])
        tail = tail_m.group(1) if tail_m else name
        simple = tail.split("::")[-1]
        if simple.startswith("~") or simple == span["name"]:
            continue  # ctor / destructor
        stmt_head = re.split(r"[;{}]", pre)[-1]
        if "=" in stmt_head:
            continue  # NSDMI initializer expression (int x = make(1);)
        methods.setdefault(simple, []).append({
            "params": _norm_params(clean[open_paren + 1:close_paren]),
            "line": _line_of(newlines, m.start()),
        })
    return methods


_CATCH_RE = re.compile(r"\bcatch\b")


def _catch_blocks(clean: str, parens: Dict[int, int], braces: Dict[int, int],
                  newlines: List[int]) -> List[dict]:
    out: List[dict] = []
    for m in _CATCH_RE.finditer(clean):
        po = clean.find("(", m.end())
        if po == -1 or clean[m.end():po].strip():
            continue  # 'catch' must be followed directly by '('
        pc = parens.get(po)
        if pc is None:
            continue
        bo = clean.find("{", pc)
        sc = clean.find(";", pc)
        if bo == -1 or (sc != -1 and sc < bo):
            continue
        bc = braces.get(bo)
        if bc is None:
            continue
        out.append({
            "decl": clean[po + 1:pc].strip(),
            "start": bo,
            "end": bc,
            "line": _line_of(newlines, m.start()),
        })
    return out


def _throw_sites(clean: str, funcs: List[dict], catches: List[dict],
                 newlines: List[int]) -> List[dict]:
    """Throw statements inside parsed function bodies, with argument text."""
    sites: List[dict] = []
    for m in _THROW_RE.finditer(clean):
        pos = m.start()
        host = None
        for f in funcs:
            if f["body_start"] <= pos <= f["body_end"]:
                host = f
                break
        if host is None:
            continue  # signature position: dynamic exception specification
        after = clean[m.end():]
        k = 0
        while k < len(after) and after[k].isspace():
            k += 1
        bare = k < len(after) and after[k] == ";"
        arg = ""
        if not bare:
            depth = 0
            j = k
            end = min(len(after), k + 500)
            while j < end:
                ch = after[j]
                if ch in "([{":
                    depth += 1
                elif ch in ")]}":
                    if depth == 0:
                        break
                    depth -= 1
                elif ch == ";" and depth == 0:
                    break
                j += 1
            arg = after[k:j]
        sites.append({
            "pos": pos,
            "line": _line_of(newlines, pos),
            "bare": bare,
            "arg": arg.strip(),
            "in_catch": any(c["start"] <= pos <= c["end"] for c in catches),
        })
    return sites


# --------------------------------------------------------------------------
# BITWISE_ARITH_MIX: C precedence-table segment scanner
# --------------------------------------------------------------------------

_BITWISE_TOKENS = frozenset({"&", "|", "^", "&=", "|=", "^="})
_ARITH_TOKENS = frozenset({"+", "-", "*", "/", "%",
                           "+=", "-=", "*=", "/=", "%="})
_BREAK_TOKENS = frozenset({"&&", "||", "==", "!=", "<=", ">=", "=",
                           "?", ":", ",", ";", "{", "}"})
_TWO_CHAR = ("&&", "||", "==", "!=", "<=", ">=", "<<", ">>", "->", "::",
             "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=", "++", "--",
             "<<=", ">>=")


def _bitwise_arith_findings(clean: str, newlines: List[int]) -> List[int]:
    """Lines where one unparenthesized expression segment mixes a bitwise
    operator with a binary arithmetic operator (paren/bracket nesting starts
    a fresh segment; assignment/comparison/logical/`,`/`;`/braces end one)."""
    lines: List[int] = []
    seen: set = set()
    # segment stack: [{tokens: [(kind, pos)], operand: last-token-is-operand}]
    stack: List[dict] = [{"tokens": [], "operand": False}]

    def seg_record(kind: str, pos: int) -> None:
        stack[-1]["tokens"].append((kind, pos))

    def seg_flush() -> None:
        top = stack[-1]["tokens"]
        bits = [p for k, p in top if k == "bit"]
        ariths = [p for k, p in top if k == "arith"]
        if bits and ariths:
            line = _line_of(newlines, bits[0])
            if line not in seen:
                seen.add(line)
                lines.append(line)
        stack[-1]["tokens"] = []
        stack[-1]["operand"] = False

    i, n = 0, len(clean)
    while i < n:
        ch = clean[i]
        if ch.isspace():
            i += 1
            continue
        if ch.isalnum() or ch == "_":
            j = i
            while j < n and (clean[j].isalnum() or clean[j] == "_"):
                j += 1
            seg_record("operand", i)
            stack[-1]["operand"] = True
            i = j
            continue
        if ch == '"':
            j = clean.find('"', i + 1)
            i = (j + 1) if j != -1 else i + 1
            seg_record("operand", i)
            stack[-1]["operand"] = True
            continue
        if ch == "'":
            j = clean.find("'", i + 1)
            i = (j + 1) if j != -1 else i + 1
            seg_record("operand", i)
            stack[-1]["operand"] = True
            continue
        two = clean[i:i + 2]
        if two in _TWO_CHAR:
            if two in ("<<", ">>", "->", "::", "++", "--", "<<=", ">>="):
                # shifts: stream context is indistinguishable (documented);
                # ->, ::, ++, -- are not expression operators here
                stack[-1]["operand"] = False
                i += len(two)
                continue
            if two in _BREAK_TOKENS:
                seg_flush()
                i += 2
                continue
            kind = "bit" if two in _BITWISE_TOKENS else "arith"
            seg_record(kind, i)
            stack[-1]["operand"] = False
            i += 2
            continue
        if ch in "([":
            stack.append({"tokens": [], "operand": False})  # fresh segment
            i += 1
            continue
        if ch in ")]":
            if len(stack) > 1:
                top = stack.pop()
                bits = [p for k, p in top["tokens"] if k == "bit"]
                ariths = [p for k, p in top["tokens"] if k == "arith"]
                if bits and ariths:
                    line = _line_of(newlines, bits[0])
                    if line not in seen:
                        seen.add(line)
                        lines.append(line)
            stack[-1]["operand"] = True  # a closed group ends like an operand
            i += 1
            continue
        if ch in _BREAK_TOKENS:
            seg_flush()
            i += 1
            continue
        if ch in _BITWISE_TOKENS:
            if ch != "&" or stack[-1]["operand"]:
                seg_record("bit", i)  # '&' unary (address-of) when no operand
            stack[-1]["operand"] = False
            i += 1
            continue
        if ch in _ARITH_TOKENS:
            if ch in "+-*" and not stack[-1]["operand"]:
                pass  # unary sign / deref: not a binary arithmetic operator
            else:
                seg_record("arith", i)
            stack[-1]["operand"] = False
            i += 1
            continue
        if ch in "<>":  # template / comparison angle: ambiguous, skipped
            stack[-1]["operand"] = False
            i += 1
            continue
        # any other punctuation (! ~ . @ ...) does not affect the segment
        stack[-1]["operand"] = False
        i += 1
    seg_flush()
    return lines


# --------------------------------------------------------------------------
# small helpers for the remaining rules
# --------------------------------------------------------------------------

_ENUM_BIG_BASES = frozenset({
    "unsigned long long", "long long", "unsigned long", "long",
    "unsigned long int", "long int",
    "uint64_t", "int64_t", "uint_least64_t", "int_least64_t",
    "uint_fast64_t", "int_fast64_t", "uintmax_t", "intmax_t",
    "intptr_t", "uintptr_t", "ptrdiff_t", "size_t", "ssize_t",
    "std::uint64_t", "std::int64_t", "std::uintmax_t", "std::intmax_t",
    "double", "float", "long double", "wchar_t", "char16_t", "char32_t",
})
_ENUM_RE = re.compile(
    r"\benum\s+(?:class\s+|struct\s+)?([A-Za-z_]\w*)\s*:\s*"
    r"([^;{}]+?)\s*(?=[;{])")

_SCALAR_TYPES = ("bool", "char", "wchar_t", "char16_t", "char32_t", "short",
                 "int", "long", "float", "double", "size_t", "ssize_t",
                 "ptrdiff_t", "int8_t", "uint8_t", "int16_t", "uint16_t",
                 "int32_t", "uint32_t", "int64_t", "uint64_t")
_SIGN_PREFIX = r"(?:(?:unsigned|signed|long|short)\s+)*"
_CONST_SCALAR_PARAM_RE = re.compile(
    r"\bconst\s+" + _SIGN_PREFIX +
    r"(?:bool|char|wchar_t|char16_t|char32_t|short|int|long|float|double|"
    r"size_t|ssize_t|ptrdiff_t|int8_t|uint8_t|int16_t|uint16_t|int32_t|"
    r"uint32_t|int64_t|uint64_t)\b")
_CONST_RVALUE_PARAM_RE = re.compile(
    r"\bconst\s+[A-Za-z_][\w:]*(?:\s+[A-Za-z_]\w*)*\s*&&")
_CONST_RETURN_RE = re.compile(
    r"\bconst\s+[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s*$")
_GENERIC_CTOR_RE = re.compile(
    r"^(?:" + _SIGN_PREFIX + r")(?:bool|char|wchar_t|char16_t|char32_t|"
    r"short|int|long|float|double|size_t|ssize_t|ptrdiff_t)\s*\(")
_NUMERIC_RE = re.compile(r"^-?(?:\d|\.\d)")
_BUILTIN_GENERIC_TYPES = frozenset(_SCALAR_TYPES) | {"unsigned", "signed"}

_CRITICAL_WORDS = ("key", "password", "passwd", "pwd", "secret", "token",
                   "credential", "apikey", "session", "auth")
_MEMBER_DECL_RE = re.compile(
    r"([A-Za-z_]\w*)\s*(?:=[^;]*|\{[^{}]*\})?\s*;")
_ACCESS_LABEL_RE = re.compile(r"\b(public|private|protected)\s*:")

_BODY_TOKEN_RE = re.compile(r"[A-Za-z_]\w*|\d+|.")


def _body_signature(body: str) -> str:
    """Whitespace/identifier-normalized token sequence for CLONE."""
    toks = []
    for t in _BODY_TOKEN_RE.findall(body):
        if t[0].isalpha() or t[0] == "_":
            toks.append("kw" if t in _FUNC_KEYWORDS else "id")
        else:
            toks.append(t)
    return " ".join(toks)


def _mk(rid: str, file: str, line: int, message: str) -> dict:
    return {"id": rid, "severity": SEVERITY[rid], "file": file,
            "line": line, "message": message}


# --------------------------------------------------------------------------
# per-rule finders (each returns findings for its ids only)
# --------------------------------------------------------------------------

def _f_bad_delete(source: str, file: str) -> List[dict]:
    out: List[dict] = []
    nnt = check_nnt(source)
    for v in nnt.get("violations", []):
        if v.get("kind") == "array_new_plain_delete":
            out.append(_mk(
                "BAD_DELETE", file, v["line"],
                "%s (count-based name pairing; aliasing and ownership "
                "transfer are not modeled)" % v["detail"]))
        elif v.get("kind") == "delete_array_without_new_array":
            out.append(_mk(
                "BAD_DELETE", file, v["line"],
                "%s (count-based name pairing; aliasing and ownership "
                "transfer are not modeled)" % v["detail"]))
    return out


def _f_hiding(clean: str, classes: List[dict],
              methods_by_class: Dict[str, Dict[str, List[dict]]],
              file: str) -> List[dict]:
    out: List[dict] = []
    by_name = {c["name"]: c for c in classes}
    for c in classes:
        dm = methods_by_class.get(c["name"], {})
        for base in c["bases"]:
            if base not in by_name:
                continue
            bm = methods_by_class.get(base, {})
            for mname, decls in dm.items():
                if mname not in bm:
                    continue
                using_re = re.compile(
                    r"\busing\s+(?:\w+\s*::\s*)?%s\s*(?:;|[(<])"
                    % re.escape(mname))
                if using_re.search(clean[c["open"] + 1:c["close"]]):
                    continue  # using-declaration un-hides the name
                for d in decls:
                    if any(d["params"] == b["params"] for b in bm[mname]):
                        continue  # same signature: override, not hiding
                    out.append(_mk(
                        "VIRTUAL_FUNC_HIDING", file, d["line"],
                        "%s::%s hides %s::%s (same name, different parameter "
                        "signature)" % (c["name"], mname, base, mname)))
    return out


def _f_throw_site_rules(sites: List[dict], file: str) -> List[dict]:
    out: List[dict] = []
    for s in sites:
        arg = s["arg"]
        if not s["bare"]:
            if re.search(r"\bnew\b", arg):
                out.append(_mk(
                    "THROW_EXPRESSION_CALLS_NEW", file, s["line"],
                    "throw argument contains 'new': the allocation or its "
                    "constructor may throw during the throw expression "
                    "('%s')" % arg[:80]))
                continue  # calls_new takes precedence over the call shape
            m2 = re.match(r"([A-Za-z_]\w*)\s*\(", arg)
            if m2 and m2.group(1) not in _FUNC_KEYWORDS \
                    and m2.group(1) not in _TYPE_LIKE_WORDS:
                out.append(_mk(
                    "THROW_ARGUMENT_EXPRESSION_THROWS", file, s["line"],
                    "throw argument is a call expression '%s(...)': the "
                    "callee may itself throw before this throw executes"
                    % m2.group(1)))
            if _NUMERIC_RE.match(arg) or re.match(r'''^['"]\s*['"]$''', arg) \
                    or _GENERIC_CTOR_RE.match(arg):
                out.append(_mk(
                    "THROW_FOR_GENERIC_EXCEPTION", file, s["line"],
                    "throwing a generic builtin value ('%s') instead of a "
                    "dedicated exception type" % arg[:60]))
        else:
            if s["in_catch"]:
                out.append(_mk(
                    "THROW_FOR_GENERIC_EXCEPTION", file, s["line"],
                    "bare 'throw;' rethrow loses the original exception "
                    "type context"))
            else:
                out.append(_mk(
                    "RETHROW_OUT_OF_CATCH", file, s["line"],
                    "bare 'throw;' outside every catch block (std::terminate "
                    "when no exception is being handled)"))
    return out


def _f_catch_generic(catches: List[dict], file: str) -> List[dict]:
    return [
        _mk("CATCH_FOR_GENERIC_EXCEPTION", file, c["line"],
            "catch (...) catches every exception type; catch specific "
            "exception types instead")
        for c in catches if c["decl"] == "..."
    ]


def _f_noexcept_throws(funcs: List[dict], newlines: List[int],
                       file: str) -> List[dict]:
    out: List[dict] = []
    for f in funcs:
        if f["is_noexcept"] and _THROW_RE.search(f["body"]):
            tm = _THROW_RE.search(f["body"])
            out.append(_mk(
                "NOEXCEPT_FUNCTION_THROWS", file,
                _line_of(newlines, f["body_start"] + tm.start()),
                "'%s': noexcept function body contains a throw "
                "(std::terminate)" % f["qualified"]))
    return out


def _throwers(funcs: List[dict]) -> set:
    return {f["name"] for f in funcs if _THROW_RE.search(f["body"])}


def _thrower_call(body: str, throwers: set, self_name: str):
    for callee, off, _paren in _call_sites(body, allow_member=True):
        if callee in throwers and callee != self_name:
            return callee, off
    return None


def _f_dtor_throw(funcs: List[dict], throwers: set, newlines: List[int],
                  file: str) -> List[dict]:
    out: List[dict] = []
    for f in funcs:
        if not f["is_dtor"]:
            continue
        tm = _THROW_RE.search(f["body"])
        if tm is not None:
            out.append(_mk(
                "DESTRUCTOR_MAY_THROW", file,
                _line_of(newlines, f["body_start"] + tm.start()),
                "'%s': destructor body contains a throw statement"
                % f["qualified"]))
            continue
        hit = _thrower_call(f["body"], throwers, f["name"])
        if hit is not None:
            callee, off = hit
            out.append(_mk(
                "DTOR_MAY_THROW", file,
                _line_of(newlines, f["body_start"] + off),
                "'%s': destructor calls '%s()' which throws elsewhere in "
                "this file" % (f["qualified"], callee)))
    return out


def _f_swap_move_throw(funcs: List[dict], assigns: List[dict],
                       throwers: set, newlines: List[int],
                       file: str) -> List[dict]:
    out: List[dict] = []

    def check(body: str, line_of_body: int, self_name: str, rid: str,
              what: str) -> None:
        tm = _THROW_RE.search(body)
        if tm is not None:
            out.append(_mk(
                rid, file, _line_of(newlines, line_of_body + tm.start()),
                "%s contains a throw statement; it must not throw"
                % what))
            return
        hit = _thrower_call(body, throwers, self_name)
        if hit is not None:
            callee, off = hit
            out.append(_mk(
                rid, file, _line_of(newlines, line_of_body + off),
                "%s calls '%s()' which throws elsewhere in this file; "
                "it must not throw" % (what, callee)))

    for f in funcs:
        if f["name"] == "swap":
            check(f["body"], f["body_start"], f["name"], "SWAP_MAY_THROW",
                  "'%s': swap body" % f["qualified"])
        if f["is_ctor"] and "&&" in f["params"]:
            check(f["body"], f["body_start"], f["name"],
                  "MOVE_OPERATION_MAY_THROW",
                  "'%s': move constructor body" % f["qualified"])
    for a in assigns:
        if "&&" in a["params"]:
            what = "'%s': move assignment operator= body" % (
                a["cls"] or "<anonymous>")
            check(a["body"], a["body_start"], a["cls"] or "",
                  "MOVE_OPERATION_MAY_THROW", what)
    return out


def _f_missing_base_assign(clean: str, assigns: List[dict],
                           classes: List[dict], file: str) -> List[dict]:
    out: List[dict] = []
    by_name = {c["name"]: c for c in classes}
    for a in assigns:
        cls = a["cls"]
        cinfo = by_name.get(cls) if cls else None
        if cinfo is None:
            continue
        defined_bases = [b for b in cinfo["bases"] if b in by_name]
        if not defined_bases:
            continue
        if not re.search(r"\b%s\b" % re.escape(cls), a["params"]):
            continue  # not a copy/move assignment of this class
        called = any(
            re.search(r"\b%s\s*::\s*operator\b" % re.escape(b), a["body"])
            for b in defined_bases)
        if not called:
            out.append(_mk(
                "MISSING_BASE_ASSIGN_OP_CALL", file, a["line"],
                "'%s::operator=' does not call '%s::operator='; base-class "
                "state is not assigned" % (cls, defined_bases[0])))
    return out


def _f_enum_base(clean: str, newlines: List[int], file: str) -> List[dict]:
    out: List[dict] = []
    for m in _ENUM_RE.finditer(clean):
        base = " ".join(m.group(2).split())
        if base in _ENUM_BIG_BASES:
            out.append(_mk(
                "ENUM_BASE_TYPE_TOO_LARGE", file, _line_of(newlines, m.start()),
                "enum '%s' has an 8-byte underlying type '%s'"
                % (m.group(1), base)))
    return out


def _f_empty_dtor(funcs: List[dict], file: str) -> List[dict]:
    out: List[dict] = []
    for f in funcs:
        if not f["is_dtor"]:
            continue
        inner = f["body"][1:-1].strip()
        if inner in ("", ";"):
            out.append(_mk(
                "EMPTY_DESTRUCTOR_DEFINED", file, f["line"],
                "'%s': destructor body is empty (intentional stub or missed "
                "cleanup)" % f["qualified"]))
    return out


def _f_bitwise(clean: str, newlines: List[int], file: str) -> List[dict]:
    return [
        _mk("BITWISE_ARITH_MIX", file, line,
            "bitwise and arithmetic operators mixed in one unparenthesized "
            "expression segment ('a & b + c' parses as 'a & (b + c)') "
            "(C precedence table)")
        for line in _bitwise_arith_findings(clean, newlines)
    ]


def _f_critical_public(clean: str, classes: List[dict], newlines: List[int],
                       file: str) -> List[dict]:
    out: List[dict] = []
    for c in classes:
        if c["kind"] != "class":
            continue  # heuristic applies to 'class' only (struct note)
        body_lo = c["open"] + 1
        body = clean[body_lo:c["close"]]
        labels = [(mm.start(), mm.group(1))
                  for mm in _ACCESS_LABEL_RE.finditer(body)]
        regions = []
        for idx, (s, lab) in enumerate(labels):
            if lab != "public":
                continue
            e = labels[idx + 1][0] if idx + 1 < len(labels) else len(body)
            regions.append((s, e))
        for s, e in regions:
            region = body[s:e]
            for mm in _MEMBER_DECL_RE.finditer(region):
                name = mm.group(1)
                if name in _FUNC_KEYWORDS or name in _TYPE_LIKE_WORDS:
                    continue
                before = region[:mm.start()]
                if before.rstrip().endswith("::"):
                    continue
                if before.count("{") != before.count("}"):
                    continue  # inside an inline method body
                low = name.lower()
                if any(re.search(r"(?<![A-Za-z0-9])%s(?![A-Za-z0-9])" % k, low)
                       for k in _CRITICAL_WORDS):
                    out.append(_mk(
                        "CRITICAL_DATA_MEMBER_DECLARED_PUBLIC", file,
                        _line_of(newlines, body_lo + s + mm.start(1)),
                        "class '%s' declares public data member '%s' "
                        "(sensitive-name heuristic: key/password/token/"
                        "secret/...)" % (c["name"], name)))
    return out


def _f_clone(funcs: List[dict], file: str) -> List[dict]:
    out: List[dict] = []
    sigs = []
    seen_spans: set = set()
    for f in funcs:
        # member-initializer phantoms share the ctor's body span; one real
        # function per body span only (first candidate wins)
        span = (f["body_start"], f["body_end"])
        if span in seen_spans:
            continue
        seen_spans.add(span)
        sig = _body_signature(f["body"])
        if sig.count(" ") + 1 >= 8:
            sigs.append((sig, f))
    reported: set = set()
    for i in range(len(sigs)):
        sig_i, f_i = sigs[i]
        if f_i["qualified"] in reported:
            continue
        for j in range(i):
            sig_j, f_j = sigs[j]
            if sig_j == sig_i:
                reported.add(f_i["qualified"])
                out.append(_mk(
                    "CLONE", file, f_i["line"],
                    "'%s' (line %d) duplicates the token sequence of '%s' "
                    "(line %d); identifier-normalized shape clone"
                    % (f_i["qualified"], f_i["line"], f_j["qualified"],
                       f_j["line"])))
                break
    return out


def _f_const_return(funcs: List[dict], clean: str,
                    file: str) -> List[dict]:
    out: List[dict] = []
    for f in funcs:
        pre = clean[:f["name_start"]]
        boundary = max(pre.rfind(";"), pre.rfind("{"), pre.rfind("}"))
        window = pre[boundary + 1:]
        m = _CONST_RETURN_RE.search(window)
        if m:
            out.append(_mk(
                "CONST_RETURN_VALUE", file, f["line"],
                "'%s' returns '%s' by value: top-level const on a value "
                "return type is meaningless"
                % (f["qualified"], m.group(0).strip())))
    return out


def _f_const_params(funcs: List[dict], file: str) -> List[dict]:
    out: List[dict] = []
    for f in funcs:
        params = f["params"]
        for m in _CONST_SCALAR_PARAM_RE.finditer(params):
            tail = params[m.end():].lstrip()
            if tail[:1] in ("*", "&"):
                continue  # const pointer/reference: const is meaningful
            name = ""
            nm = re.match(r"([A-Za-z_]\w*)", tail)
            if nm:
                name = nm.group(1)
            out.append(_mk(
                "CONST_PARAMETER_VALUE", file, f["line"],
                "'%s': by-value const scalar parameter '%s' ('%s'): the "
                "top-level const is meaningless (copy)"
                % (f["qualified"], name or "?", m.group(0).strip())))
        for m in _CONST_RVALUE_PARAM_RE.finditer(params):
            out.append(_mk(
                "CONST_RVALUE_REFERENCE_PARAMETER", file, f["line"],
                "'%s': parameter declared as '%s': a const rvalue reference "
                "cannot bind movable temporaries"
                % (f["qualified"], m.group(0).strip())))
    return out


# --------------------------------------------------------------------------
# scan entry point
# --------------------------------------------------------------------------

def scan(source: str, file: str = "<source>") -> List[dict]:
    """Run every C++ / throw family judge over ``source``.

    Returns findings sorted by (line, id); each item carries exactly
    ``{id, severity, file, line, message}``.  Ids whose judging evidence the
    scanner cannot produce never appear (BAD_NEW is not in the defects
    catalog; leak-side check_nnt violations are therefore not emitted).
    """
    clean = _clean(source)
    newlines = _newline_positions(clean)
    braces = _delim_matches(clean, "{", "}")
    parens = _delim_matches(clean, "(", ")")
    spans = _class_spans(clean, braces, newlines)
    classes = _classes_ext(clean, braces, newlines)
    funcs = _functions_ext(clean, braces, parens, newlines)
    assigns = _assign_ops(clean, braces, parens, newlines, spans)
    methods_by_class: Dict[str, Dict[str, List[dict]]] = {}
    for c in classes:
        methods_by_class[c["name"]] = _class_methods(clean, c, parens,
                                                     newlines)
    catches = _catch_blocks(clean, parens, braces, newlines)
    sites = _throw_sites(clean, funcs, catches, newlines)
    throwers = _throwers(funcs)

    findings: List[dict] = []
    findings += _f_bad_delete(source, file)
    findings += _f_hiding(clean, classes, methods_by_class, file)
    findings += _f_throw_site_rules(sites, file)
    findings += _f_catch_generic(catches, file)
    findings += _f_noexcept_throws(funcs, newlines, file)
    findings += _f_dtor_throw(funcs, throwers, newlines, file)
    findings += _f_swap_move_throw(funcs, assigns, throwers, newlines, file)
    findings += _f_missing_base_assign(clean, assigns, classes, file)
    findings += _f_enum_base(clean, newlines, file)
    findings += _f_empty_dtor(funcs, file)
    findings += _f_bitwise(clean, newlines, file)
    findings += _f_critical_public(clean, classes, newlines, file)
    findings += _f_clone(funcs, file)
    findings += _f_const_return(funcs, clean, file)
    findings += _f_const_params(funcs, file)

    seen: set = set()
    unique: List[dict] = []
    for f in findings:
        key = (f["id"], f["line"], f["message"])
        if key in seen:
            continue
        seen.add(key)
        unique.append(f)
    unique.sort(key=lambda f: (f["line"], f["id"]))
    return unique
