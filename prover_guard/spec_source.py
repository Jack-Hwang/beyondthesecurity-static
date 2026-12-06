"""prover_guard.spec_source -- round-9 C-source static scans for the three
spec-compliance RTE checks (Polyspace public semantics, technique-only port).

Scope: GLOBAL_SET_AT_INITIALIZATION (CWE-457 family), SIMULINK_DESIGN_MINMAX
and I2C_SMBUS_COMPLIANCE are judged directly on the C source text with a
lightweight line/brace scanner.  clang is NOT a dependency of this package,
so there is no full C grammar here; every limitation is reported both in the
module docstring and in the ``limits`` field of each result (honesty
contract: the caller sees the same caveats the code was built under).

Common pipeline
---------------
``_clean`` blanks out (1) block/line comments, (2) string and character
literal contents, (3) preprocessor ``#`` directives (including backslash
continuations), replacing each removed character with a space while keeping
every newline.  All scanners therefore see a text whose character positions
map 1:1 onto the original source lines, and whose brace/paren structure
cannot be corrupted by a ``'{'`` inside a literal or comment.  Text inside
literals can never produce a finding (no false positives from strings that
merely mention an API name).

Scanner rules and honest limits
-------------------------------
check_global_set_at_initialization
  * statements at brace depth 0 terminated by ``;`` are candidate
    declarations; a ``{`` (function/struct body) resets the candidate
    buffer, so only file-scope declarations are seen;
  * a statement is skipped when it contains ``(`` (prototype / function
    pointer), starts with ``typedef``, is a bare forward declaration
    (``struct X;``), or its declarator carries ``extern`` (not a
    definition) or ``const`` (read-only data; per check contract these are
    not counted);
  * the variable name is the identifier before the first ``[`` (arrays) or
    the last identifier of the declarator; comma-separated declarators are
    split at bracket depth 0 and qualifiers of the leading declarator
    propagate to the trailing ones;
  * a considered global with no ``=`` in its declarator is reported
    uninitialized.  Static-storage zero initialization is NOT credited
    (the check is a coding policy: globals must be set at initialization);
  * not modeled: typedef-aware typing, ``#ifdef``-guarded duplicate or
    alternative declarations (directive bodies are blanked but guarded code
    remains), ``extern "C"`` blocks, tentative definitions initialized
    later, function-pointer globals.

check_simulink_design_minmax
  * ``extern`` data declarations are collected with the same statement
    rules as above;
  * an annotation comment (same line as, or within ``lookback_lines``
    above, the declaration) must match one of the configurable patterns
    (``patterns`` parameter; default ``DEFAULT_MINMAX_PATTERNS``):
    ``@design min=... max=...``, ``Design requirement ... min ... max``,
    ``minmax: lo..hi`` -- matched case-insensitively;
  * a comment is attributed to the NEAREST following extern declaration
    inside the window, so one annotation never silences a neighboring
    declaration;
  * an in-house annotation dialect is not recognized unless supplied via
    ``patterns`` -- that is a limit, not a bug.  An empty ``extern_data``
    list (nothing to check) is reported as ``pass``.

check_i2c_smbus_compliance
  * call occurrences ``i2c_(smbus|write|read)<suffix>(`` and
    ``Wire.<method>(`` are located in the cleaned text; known-void Arduino
    Wire methods (``WIRE_VOID_METHODS``) are excluded;
  * the enclosing statement (from the previous ``;``/``{``/``}`` to the
    next ``;``) decides ``return_used``: an assignment ``=`` preceding the
    call, an ``if``/``while``/``switch``/``for``/``do``/``return``/``case``
    statement head, or an unmatched ``(``/``[`` before the call
    (argument / index position) count as usage; a bare call statement does
    not;
  * an explicit ``(void)`` discard counts as UNCHECKED (the usage contract
    is assignment / condition / argument only);
  * a statement whose prefix ends in an identifier with balanced brackets
    is treated as a declaration/prototype site and skipped (counted in
    ``declaration_sites_skipped``); a call in a ``for``-header condition is
    sliced like a bare statement and may be over-reported (documented
    heuristic).
"""
from __future__ import annotations

import re
from bisect import bisect_left
from typing import List, Optional, Sequence, Tuple

__all__ = [
    "CHECK_GLOBAL_INIT",
    "CHECK_DESIGN_MINMAX",
    "CHECK_I2C_SMBUS",
    "DEFAULT_MINMAX_PATTERNS",
    "WIRE_VOID_METHODS",
    "check_global_set_at_initialization",
    "check_simulink_design_minmax",
    "check_i2c_smbus_compliance",
]

CHECK_GLOBAL_INIT = "GLOBAL_SET_AT_INITIALIZATION"
CHECK_DESIGN_MINMAX = "SIMULINK_DESIGN_MINMAX"
CHECK_I2C_SMBUS = "I2C_SMBUS_COMPLIANCE"

# --------------------------------------------------------------------------
# honesty records (surfaced in every result's ``limits`` field)
# --------------------------------------------------------------------------

_LIMITS_SHARED: Tuple[str, ...] = (
    "clang-free lightweight scanner: comments, string/char literals and "
    "preprocessor '#' lines are blanked 1:1 (newlines preserved) before "
    "scanning, so line numbers stay exact but no C grammar is parsed",
    "macro-generated declarations/calls are invisible: '#define' bodies are "
    "removed with the directive lines",
    "typedef names are not resolved; declarations are recognized by token "
    "shape, so exotic declarators (e.g. function pointers) are skipped",
)

_LIMITS_GLOBAL_INIT: Tuple[str, ...] = (
    "only brace-depth-0 declarations are scanned; 'extern \"C\"' blocks and "
    "anything inside function/struct bodies are not seen",
    "extern (not a definition) and const (read-only data) declarators are "
    "excluded per check contract; file-static definitions count as globals",
    "static-storage zero initialization is not credited: an array or scalar "
    "without an explicit '=' counts as uninitialized (coding-policy reading)",
    "'#ifdef' alternative declarations are not modeled; a variable declared "
    "in more than one guarded branch is counted once per declaration text",
)

_LIMITS_MINMAX: Tuple[str, ...] = (
    "annotation window is same line or lookback_lines lines above the "
    "declaration, attributed to the nearest following extern declaration; "
    "an annotation placed below its declaration is not seen",
    "only the configured annotation dialects are recognized; supply "
    "custom in-house patterns via the 'patterns' parameter",
    "empty extern_data means nothing to check and is reported as 'pass'",
)

_LIMITS_I2C: Tuple[str, ...] = (
    "statement slicing treats for-header ';' as boundaries: a call in a "
    "for-header condition may be over-reported as unchecked (heuristic)",
    "an explicit '(void)' discard counts as unchecked; usage means "
    "assignment, condition or argument position only",
    "known-void Arduino Wire methods are excluded via WIRE_VOID_METHODS; "
    "other Wire.<method> calls are judged as if the return is meaningful",
    "declaration/prototype sites whose prefix ends in an identifier are "
    "skipped and counted in declaration_sites_skipped",
)

# --------------------------------------------------------------------------
# source cleaning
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


def _line_of(newlines: Sequence[int], pos: int) -> int:
    """1-based line number of ``pos`` (newlines strictly before it, +1)."""
    return bisect_left(newlines, pos) + 1


# --------------------------------------------------------------------------
# file-scope declaration scanning
# --------------------------------------------------------------------------

_TYPE_KEYWORDS = frozenset({
    "int", "char", "float", "double", "long", "short", "unsigned", "signed",
    "void", "struct", "union", "enum", "static", "extern", "const",
    "volatile", "register", "auto", "inline", "typedef", "_Bool", "bool",
    "_Atomic", "restrict", "_Noreturn", "_Complex",
})
_QUAL_TOKENS = frozenset({"extern", "const", "static", "volatile", "register"})
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


def _top_level_statements(clean: str) -> List[Tuple[int, str]]:
    """(start_line, text) for every brace-depth-0 statement ended by ``;``.

    A ``{`` that opens a function or struct/union/enum body (pending buffer
    without ``=``) discards the pending buffer; a ``}`` returning to depth 0
    starts fresh.  An initializer brace (pending buffer contains ``=``,
    e.g. ``int t[2] = {1, 2};``) is kept inside the statement -- only
    declarations written entirely at file scope are produced."""
    stmts: List[Tuple[int, str]] = []
    newlines = _newline_positions(clean)
    buf: List[str] = []
    buf_pos = 0
    depth = 0          # function/struct body nesting
    stmt_braces = 0    # initializer braces inside the current statement
    for i, ch in enumerate(clean):
        if ch == "{":
            if depth == 0 and stmt_braces == 0:
                if "=" in "".join(buf):
                    stmt_braces = 1  # initializer: keep the statement alive
                else:
                    depth = 1        # body: discard the pending head
                    buf = []
                    continue
            elif depth == 0:
                stmt_braces += 1     # nested initializer brace
            else:
                depth += 1
            buf.append(ch)
            continue
        if ch == "}":
            if depth == 0 and stmt_braces:
                stmt_braces -= 1
                buf.append(ch)
            elif depth:
                depth -= 1
                if depth == 0:
                    buf = []         # end of a body: start fresh
            else:
                buf = []             # stray closing brace
            continue
        if depth:
            continue
        if stmt_braces == 0 and ch == ";":
            text = "".join(buf).strip()
            if text:
                stmts.append((_line_of(newlines, buf_pos), text))
            buf = []
            continue
        if not buf:
            if ch.isspace():
                continue
            buf_pos = i
        buf.append(ch)
    return stmts


def _split_declarators(text: str) -> List[str]:
    """Split a declaration on commas at bracket depth 0 (``{1, 2}``
    initializers and ``[N]`` dimensions stay inside one declarator)."""
    parts: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in text:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth = max(0, depth - 1)
        if ch == "," and depth == 0:
            parts.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    parts.append("".join(cur))
    return [p.strip() for p in parts if p.strip()]


def _decl_name(piece: str, first: bool = True) -> Optional[str]:
    """Variable name of one declarator piece, or None when the piece does
    not look like a plain data declarator (function pointer, stray macro,
    type keywords only)."""
    if "(" in piece:
        return None
    bracket = piece.find("[")
    head = piece[:bracket] if bracket != -1 else piece
    idents = _IDENT_RE.findall(head)
    if not idents:
        return None
    name = idents[-1]
    if name in _TYPE_KEYWORDS:
        return None
    if first and len(idents) < 2:
        return None  # a first declarator needs at least a type token + name
    return name


def _declarators(text: str, line: int) -> List[dict]:
    """Classify every declarator of one file-scope statement."""
    out: List[dict] = []
    pieces = _split_declarators(text)
    if not pieces:
        return out
    first_toks = set(pieces[0].split())
    for i, piece in enumerate(pieces):
        toks = set(piece.split())
        if i:
            toks |= first_toks & _QUAL_TOKENS  # qualifiers propagate
        toklist = piece.split()
        out.append({
            "name": _decl_name(piece, first=(i == 0)),
            "line": line,
            "is_extern": "extern" in toks,
            "is_const": "const" in toks,
            "is_static": "static" in toks,
            "is_forward": (len(toklist) == 2
                           and toklist[0] in ("struct", "union", "enum")),
            "has_init": "=" in piece,
        })
    return out


# --------------------------------------------------------------------------
# check 1: GLOBAL_SET_AT_INITIALIZATION
# --------------------------------------------------------------------------

def check_global_set_at_initialization(source: str) -> dict:
    """Globals must be initialized at their point of definition.

    Returns ``{check_id, scan: "global_init", total_globals, initialized,
    uninitialized: [{name, line}], excluded_counts, verdict, limits}``."""
    clean = _clean(source)
    excluded = {"extern": 0, "const": 0, "forward_decl": 0,
                "function_or_prototype": 0, "typedef": 0, "unrecognized": 0}
    considered: List[dict] = []
    uninitialized: List[dict] = []
    for line, text in _top_level_statements(clean):
        if "(" in text:
            excluded["function_or_prototype"] += 1
            continue
        head = text.split()
        if head and head[0] == "typedef":
            excluded["typedef"] += 1
            continue
        for d in _declarators(text, line):
            if d["name"] is None:
                excluded["unrecognized"] += 1
                continue
            if d["is_extern"]:
                excluded["extern"] += 1
                continue
            if d["is_const"]:
                excluded["const"] += 1
                continue
            if d["is_forward"]:
                excluded["forward_decl"] += 1
                continue
            considered.append(d)
            if not d["has_init"]:
                uninitialized.append({"name": d["name"], "line": d["line"]})
    return {
        "check_id": CHECK_GLOBAL_INIT,
        "scan": "global_init",
        "total_globals": len(considered),
        "initialized": len(considered) - len(uninitialized),
        "uninitialized": uninitialized,
        "excluded_counts": excluded,
        "verdict": "violations" if uninitialized else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_GLOBAL_INIT),
    }


# --------------------------------------------------------------------------
# check 2: SIMULINK_DESIGN_MINMAX
# --------------------------------------------------------------------------

# default annotation dialect (configurable via the ``patterns`` parameter)
DEFAULT_MINMAX_PATTERNS: Tuple[str, ...] = (
    r"@design\b.*\bmin\s*=.*\bmax\s*=",
    r"\bdesign\s+requirement\b.*\bmin\b.*\bmax\b",
    r"\bminmax\s*:\s*[-+0-9.eE]+\s*\.\.\s*[-+0-9.eE]+",
)

_COMMENT_RE = re.compile(r"/\*.*?\*/|//[^\n]*", re.DOTALL)


def check_simulink_design_minmax(source: str, *,
                                 patterns: Optional[Sequence[str]] = None,
                                 lookback_lines: int = 3) -> dict:
    """Every extern data declaration needs a design min/max annotation.

    Returns ``{check_id, scan: "design_minmax", extern_data: [{name, line,
    has_minmax}], annotated, verdict, limits}``."""
    pats = tuple(DEFAULT_MINMAX_PATTERNS) if patterns is None else tuple(patterns)
    clean = _clean(source)
    newlines = _newline_positions(clean)

    comments: List[Tuple[int, str]] = []
    for m in _COMMENT_RE.finditer(source):
        comments.append((_line_of(newlines, m.start()), m.group()))

    extern_data: List[dict] = []
    for line, text in _top_level_statements(clean):
        if "(" in text:  # extern function prototypes are not data
            continue
        head = text.split()
        if head and head[0] == "typedef":
            continue
        for d in _declarators(text, line):
            if d["name"] is None or d["is_forward"] or not d["is_extern"]:
                continue
            extern_data.append({"name": d["name"], "line": d["line"],
                                "has_minmax": False})

    # attribute each matching comment to the nearest following extern
    # declaration inside the lookback window (same line counts as attached)
    decl_lines = [d["line"] for d in extern_data]
    for cline, ctext in sorted(comments):
        if not any(re.search(p, ctext, re.IGNORECASE) for p in pats):
            continue
        for d in extern_data:
            if cline <= d["line"] <= cline + lookback_lines:
                d["has_minmax"] = True
                break
    del decl_lines

    annotated = sum(1 for d in extern_data if d["has_minmax"])
    missing = [d for d in extern_data if not d["has_minmax"]]
    return {
        "check_id": CHECK_DESIGN_MINMAX,
        "scan": "design_minmax",
        "extern_data": extern_data,
        "annotated": annotated,
        "verdict": "violations" if missing else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_MINMAX),
    }


# --------------------------------------------------------------------------
# check 3: I2C_SMBUS_COMPLIANCE
# --------------------------------------------------------------------------

_I2C_CALL_RE = re.compile(r"\b(i2c_(?:smbus|write|read)\w*)\s*\(")
_WIRE_CALL_RE = re.compile(r"\bWire\s*\.\s*(\w+)\s*\(")
_ASSIGN_RE = re.compile(r"(?<![=!<>+\-*/%&|^])=(?!=)")
_CTRL_HEAD_RE = re.compile(r"^\s*(?:if|while|switch|for|do|return|case)\b")
_DECL_PREFIX_RE = re.compile(r"[A-Za-z_]\w*\s*$")

# Arduino Wire methods declared void in the public API: an unchecked result
# carries no information, so they are not judged (documented, configurable)
WIRE_VOID_METHODS = frozenset({
    "begin", "beginTransmission", "setClock", "onReceive", "onRequest",
})

_STATEMENT_START_CHARS = (";", "{", "}")


def _enclosing_statement(clean: str, pos: int) -> Tuple[int, str]:
    """(statement_start, statement_text) for the statement containing
    ``pos``: from the previous ``;``/``{``/``}`` to the next ``;``."""
    start = max(clean.rfind(c, 0, pos) for c in _STATEMENT_START_CHARS) + 1
    end = clean.find(";", pos)
    if end == -1:
        end = len(clean)
    return start, clean[start:end]


def check_i2c_smbus_compliance(source: str) -> dict:
    """I2C/SMBus call results must be assigned, tested or passed on.

    Returns ``{check_id, scan: "i2c_smbus", calls: [{line, api,
    return_used}], unchecked, declaration_sites_skipped, verdict, limits}``."""
    clean = _clean(source)
    newlines = _newline_positions(clean)
    matches: List[Tuple[str, int]] = []
    for m in _I2C_CALL_RE.finditer(clean):
        matches.append((m.group(1), m.start()))
    for m in _WIRE_CALL_RE.finditer(clean):
        if m.group(1) not in WIRE_VOID_METHODS:
            matches.append(("Wire." + m.group(1), m.start()))
    matches.sort(key=lambda t: t[1])

    calls: List[dict] = []
    skipped_decls = 0
    for api, pos in matches:
        line = _line_of(newlines, pos)
        start, stmt = _enclosing_statement(clean, pos)
        prefix = stmt[:pos - start]
        used = False
        if _ASSIGN_RE.search(prefix):
            used = True  # return value assigned
        elif _CTRL_HEAD_RE.match(stmt):
            used = True  # return value tested in a condition / returned
        elif (prefix.count("(") + prefix.count("[")
              > prefix.count(")") + prefix.count("]")):
            used = True  # argument / index position of an outer expression
        elif _DECL_PREFIX_RE.search(prefix):
            skipped_decls += 1  # prototype or definition site, not a call
            continue
        calls.append({"line": line, "api": api, "return_used": used})

    unchecked = sum(1 for c in calls if not c["return_used"])
    return {
        "check_id": CHECK_I2C_SMBUS,
        "scan": "i2c_smbus",
        "calls": calls,
        "unchecked": unchecked,
        "declaration_sites_skipped": skipped_decls,
        "verdict": "violations" if unchecked else "pass",
        "limits": list(_LIMITS_SHARED) + list(_LIMITS_I2C),
    }
