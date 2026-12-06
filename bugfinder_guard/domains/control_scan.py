"""Bug-Finder style static scanner: string/buffer + control defects (16 rules).

Token/line-level half of the defects_catalog ledger split (see
``bugfinder_domain_split.json``): the 8 ``strb`` string/buffer defects and
the 8 ``ctrl`` control-flow defects.  Sibling domains (mem/res/conc/...)
belong to other scanners; this module owns exactly ``CATALOG_IDS`` (16).

Finding contract (shared with the other bugfinder_guard scanners)::

    scan(source: str, file: str = "<source>") -> list[dict]
    # [{"id", "severity", "file", "line", "message"}]

Source cleaning reuses the proven pattern of ``prover_guard.spec_source._clean``:
block/line comments, string/char literal CONTENTS and preprocessor directive
lines are blanked 1:1 (every newline kept) before scanning, so patterns never
match literal text while line numbers stay exact.  The original source is kept
alongside with identical offsets to measure literal contents (a cleaned
literal is one space per original character) for the ``%s``-count and
literal-length checks.

Honesty: this is NOT a C front end.  See ``LIMITS`` for what is knowingly
approximate: regex/token-level declarations, no macro expansion, no type
resolution beyond the declaration shape, flow-insensitive per-function
statement order (no path sensitivity), and guard detection that only sees
the same function body.
"""

from __future__ import annotations

import re
from bisect import bisect_left
from typing import Dict, List, Optional, Sequence, Set, Tuple

from prover_guard.spec_source import _clean  # reuse: 1:1 comment/literal/directive blanking

__all__ = ["CATALOG_IDS", "SEVERITY", "LIMITS", "scan"]

# --------------------------------------------------------------------------
# catalog ownership (verified against verifier.rules.catalogs entries())
# --------------------------------------------------------------------------

CATALOG_IDS: Tuple[str, ...] = (
    "BAD_PLAIN_CHAR_USE",
    "FUNC_CAST",
    "LOCAL_ADDR_ESCAPE",
    "LOCAL_ADDR_ESCAPE_THREAD",
    "MISSING_RETURN",
    "NON_INIT_PTR",
    "NON_INIT_VAR",
    "PATH_BUFFER_OVERFLOW",
    "PTR_CAST",
    "PUTENV_AUTO_VAR",
    "STRLIB_BUFFER_OVERFLOW",
    "STRLIB_BUFFER_OVERFLOW_USING_SOURCE_SIZE",
    "STRLIB_BUFFER_UNDERFLOW",
    "STR_FORMAT_BUFFER_OVERFLOW",
    "USELESS_WRITE",
    "VAR_SHADOWING",
)

# severity per id, mirroring the defects_catalog 'impact' field
# (High -> high, Medium -> medium, Low -> low); pinned by tests.
SEVERITY: Dict[str, str] = {
    "BAD_PLAIN_CHAR_USE": "medium",
    "FUNC_CAST": "medium",
    "LOCAL_ADDR_ESCAPE": "high",
    "LOCAL_ADDR_ESCAPE_THREAD": "medium",
    "MISSING_RETURN": "low",
    "NON_INIT_PTR": "high",
    "NON_INIT_VAR": "high",
    "PATH_BUFFER_OVERFLOW": "high",
    "PTR_CAST": "medium",
    "PUTENV_AUTO_VAR": "high",
    "STRLIB_BUFFER_OVERFLOW": "high",
    "STRLIB_BUFFER_OVERFLOW_USING_SOURCE_SIZE": "medium",
    "STRLIB_BUFFER_UNDERFLOW": "high",
    "STR_FORMAT_BUFFER_OVERFLOW": "high",
    "USELESS_WRITE": "low",
    "VAR_SHADOWING": "low",
}

LIMITS: Tuple[str, ...] = (
    "token/line scanner, not a C front end: declarations are recognized by "
    "token shape; typedef names, macro-declared array sizes and K&R/"
    "__attribute__-decorated headers are not resolved and their declarations "
    "or functions may be missed",
    "no macro expansion, and preprocessor '#' lines are blanked before "
    "scanning, so macro-hidden calls (e.g. a #define'd strcpy) are invisible",
    "flow-insensitive per-function statement order: NON_INIT_* and "
    "USELESS_WRITE approximate read/write classification per statement with "
    "no path sensitivity; brace initializers are split and not credited",
    "capacity guards are only recognized inside the SAME function body "
    "(a strlen/sizeof comparison naming the buffer, or a bounded strncpy/"
    "strncat/snprintf on it); guards in other functions are not seen",
    "STRLIB size reasoning needs an integer literal array size; char* "
    "parameters and pointers have unknown capacity and are never judged",
    "pointer/function-pointer casts are flagged by declarator shape "
    "'(T *)' / '(T (*)(...))'; anonymous pointer parameters in prototypes "
    "and sizeof operands are filtered out, exotic spellings may be missed",
)

# --------------------------------------------------------------------------
# shared token-level helpers
# --------------------------------------------------------------------------

_TYPE_SEQ = (
    r"(?:(?:const|static|volatile|register|unsigned|signed|extern)\s+)*"
    r"(?:void|char|short|int|long|float|double|_Bool|bool|size_t|ssize_t|"
    r"wchar_t|FILE|u?int(?:8|16|32|64)_t|(?:struct|union|enum)\s+[A-Za-z_]\w*)"
    r"(?:(?:unsigned|signed|long|short|const)\s+)*"
)

# one full declaration statement segment ("int x = 1", "char buf[8]", ...).
# Segments are pre-split on [;{}], so no ';' can appear; the paren exclusion
# in the tail rejects prototypes, calls and function-pointer declarators.
_DECL_STMT_RE = re.compile(
    r"^\s*(?P<ctype>" + _TYPE_SEQ + r")\s*(?P<stars>\*+\s*)?(?P<name>[A-Za-z_]\w*)"
    r"(?P<tail>[^;()]*)$"
)
_ARRAY_RE = re.compile(r"\[\s*(?:(\d+)|[A-Za-z_]\w*)?\s*\]")
_FUNC_HEADER_RE = re.compile(
    r"(?P<ret>[A-Za-z_][\w\s\*]*?)\b(?P<name>[A-Za-z_]\w*)\s*\((?P<params>[^()]*)\)\s*$"
)
_FUNC_NAME_BLOCK = frozenset(
    {"if", "for", "while", "switch", "do", "else", "return", "sizeof", "typedef"}
)
_CONTROL_WORD_RE = re.compile(
    r"\b(?:if|else|for|while|switch|do|return|goto|break|continue|case|default)\b"
)
_RETURN_RE = re.compile(r"^\s*return\b\s*(.*)$")
_CMP_RE = re.compile(r"==|!=|<=|>=|<|>")
_QUOTED_RE = re.compile(r'"([^"]*)"')
_COMPOUND_OPS = frozenset({"+=", "-=", "*=", "/=", "%=", "&=", "|=", "^="})


class _Decl:
    """One declarator harvested from a declaration statement."""

    __slots__ = (
        "name", "line", "depth", "is_ptr", "is_array", "size", "has_init",
        "is_char", "is_static", "is_unsigned", "is_plain_char",
    )

    def __init__(self, name: str, line: int, depth: int, is_ptr: bool,
                 is_array: bool, size: Optional[int], has_init: bool,
                 is_char: bool, is_static: bool, is_unsigned: bool) -> None:
        self.name = name
        self.line = line
        self.depth = depth
        self.is_ptr = is_ptr
        self.is_array = is_array
        self.size = size
        self.has_init = has_init
        self.is_char = is_char
        self.is_static = is_static
        self.is_unsigned = is_unsigned
        # classic getchar trap needs PLAIN char (signedness unspecified);
        # unsigned/signed char can hold EOF, arrays are compared element-wise.
        self.is_plain_char = is_char and not is_ptr and not is_array \
            and not is_unsigned


class _Func:
    __slots__ = ("name", "line", "ret_text", "params", "body_start", "body_end")

    def __init__(self, name: str, line: int, ret_text: str, params: Sequence[str],
                 body_start: int, body_end: int) -> None:
        self.name = name
        self.line = line
        self.ret_text = ret_text
        self.params = list(params)
        self.body_start = body_start  # offset of '{'
        self.body_end = body_end      # offset of matching '}'


class _Seg:
    """One statement segment inside a function body."""

    __slots__ = ("pos", "text", "line", "depth")

    def __init__(self, pos: int, text: str, line: int, depth: int) -> None:
        self.pos = pos
        self.text = text
        self.line = line
        self.depth = depth


def _newline_positions(text: str) -> List[int]:
    return [m.start() for m in re.finditer("\n", text)]


def _line_of(newlines: Sequence[int], pos: int) -> int:
    return bisect_left(newlines, pos) + 1


def _content_line(pos: int, text: str, nl: Sequence[int]) -> int:
    """Line of the first non-whitespace char of a segment that may start
    with the previous line's trailing newline/indent."""
    off = len(text) - len(text.lstrip())
    return _line_of(nl, pos + off)


def _char_before(text: str, idx: int) -> Tuple[str, int]:
    """(char, pos) of the last non-whitespace char strictly before idx."""
    j = idx - 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    return (text[j], j) if j >= 0 else ("", -1)


def _char_after(text: str, idx: int) -> Tuple[str, int]:
    """(char, pos) of the first non-whitespace char at/after idx."""
    j = idx
    while j < len(text) and text[j] in " \t\r\n":
        j += 1
    return (text[j], j) if j < len(text) else ("", -1)


def _skip_brackets(text: str, j: int) -> int:
    """Given text[j] == '[', return index just past the matching ']'."""
    depth = 0
    while j < len(text):
        if text[j] == "[":
            depth += 1
        elif text[j] == "]":
            depth -= 1
            if depth == 0:
                return j + 1
        j += 1
    return len(text)


def _preceding_word(text: str, idx: int) -> str:
    """Identifier immediately before idx, skipping whitespace and parens."""
    j = idx - 1
    while j >= 0 and (text[j] in " \t\r\n" or text[j] == "("):
        j -= 1
    end = j + 1
    while j >= 0 and (text[j].isalnum() or text[j] == "_"):
        j -= 1
    return text[j + 1:end]


# --------------------------------------------------------------------------
# identifier classification (read / write / addr / ref)
# --------------------------------------------------------------------------

def _classify_ids(text: str, ids: Set[str]) -> Dict[str, Set[str]]:
    """Approximate per-identifier access categories in one statement text.

    Categories: 'read' (value used), 'write' (assigned), 'addr' ('&id'
    taken), 'ref' (member base / sizeof operand -- value not touched).
    Member designations (the field name in ``p->field`` / ``s.field``) are
    skipped: they are not references to an identifier of the same name.
    """
    cats: Dict[str, Set[str]] = {i: set() for i in ids}
    for ident in ids:
        pat = re.compile(r"(?<![\w.>])" + re.escape(ident) + r"\b")
        for m in pat.finditer(text):
            s0, e0 = m.span()
            prev_ch, prev_pos = _char_before(text, s0)
            if prev_ch and prev_ch in ".>":
                continue  # member designation, not this identifier
            if prev_ch == "&":
                pp, _ = _char_before(text, prev_pos)
                if pp not in "&|=<>!+" and not (pp.isalnum() or pp == "_"):
                    cats[ident].add("addr")
                    continue
            if _preceding_word(text, s0) == "sizeof":
                cats[ident].add("ref")
                continue
            if prev_ch and prev_ch in "+-" and prev_pos > 0 \
                    and text[prev_pos - 1] == prev_ch:
                cats[ident].update(("read", "write"))  # prefix ++/--
                continue
            if prev_ch == "*":
                cats[ident].add("read")  # '*id' reads the pointer's value
            nxt_ch, nxt_pos = _char_after(text, e0)
            if nxt_ch == "":
                continue
            if nxt_ch == "." or (nxt_ch == "-" and nxt_pos + 1 < len(text)
                                 and text[nxt_pos + 1] == ">"):
                cats[ident].add("ref")  # member base: value not (yet) read
                continue
            j = e0
            while j < len(text) and text[j] in " \t\r\n":
                j += 1
            if j < len(text) and text[j] == "[":
                j = _skip_brackets(text, j)
                while j < len(text) and text[j] in " \t\r\n":
                    j += 1
            if j < len(text) and text[j] == "=":
                if j + 1 < len(text) and text[j + 1] == "=":
                    cats[ident].add("read")  # '==' comparison
                else:
                    cats[ident].add("write")
                continue
            if j < len(text) and text[j] in "+-*/%|&^<>":
                two = text[j:j + 2]
                three = text[j:j + 3]
                if two in ("++", "--"):
                    cats[ident].update(("read", "write"))
                elif two in ("<<", ">>") and three.endswith("="):
                    cats[ident].update(("read", "write"))
                elif len(two) == 2 and two[1] == "=" and two[0] in "+-*/%|&^":
                    cats[ident].update(("read", "write"))  # compound assign
                else:
                    cats[ident].add("read")
                continue
            if nxt_ch and nxt_ch in "+-" and nxt_pos + 1 < len(text) \
                    and text[nxt_pos + 1] == nxt_ch:
                cats[ident].update(("read", "write"))  # postfix ++/--
                continue
            cats[ident].add("read")
    return cats


# --------------------------------------------------------------------------
# structural extraction: functions, segments, declarations
# --------------------------------------------------------------------------

def _functions(clean: str, nl: Sequence[int]) -> List[_Func]:
    """Top-level function definitions via depth-0 brace scanning."""
    funcs: List[_Func] = []
    depth = 0
    header_start = 0
    body_start: Optional[int] = None
    pending: Optional[Tuple[str, str, List[str], int]] = None
    i, n = 0, len(clean)
    while i < n:
        ch = clean[i]
        if ch == "{":
            if depth == 0:
                header = clean[header_start:i]
                m = _FUNC_HEADER_RE.search(header)
                if m and m.group("name") not in _FUNC_NAME_BLOCK \
                        and "=" not in header and "typedef" not in header:
                    params = [p.strip().split()[-1]
                              for p in m.group("params").split(",")
                              if p.strip() and p.strip() != "void"]
                    pending = (m.group("ret"), m.group("name"), params,
                               _content_line(header_start, header, nl))
                    body_start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and body_start is not None and pending is not None:
                ret, name, params, line = pending
                funcs.append(_Func(name, line, ret, params, body_start, i))
                pending = None
                body_start = None
                header_start = i + 1
        elif ch == ";" and depth == 0 and body_start is None:
            header_start = i + 1
        i += 1
    return funcs


def _segments(clean: str, start: int, end: int, nl: Sequence[int]) -> List[_Seg]:
    """Statement segments of clean[start+1:end] (a function body interior),
    each with its absolute offset, line and body-relative brace depth."""
    segs: List[_Seg] = []
    body = clean[start + 1:end]
    depth = 0
    seg_start = 0
    for m in re.finditer(r"[;{}]", body):
        text = body[seg_start:m.start()]
        if text.strip():
            segs.append(_Seg(start + 1 + seg_start, text,
                             _content_line(start + 1 + seg_start, text, nl),
                             depth))
        sep = m.group(0)
        if sep == "{":
            depth += 1
        elif sep == "}":
            depth -= 1
        seg_start = m.end()
    tail = body[seg_start:]
    if tail.strip():
        segs.append(_Seg(start + 1 + seg_start, tail,
                         _content_line(start + 1 + seg_start, tail, nl),
                         depth))
    return segs


def _declarators(tail: str, first_name: str) -> List[Tuple[str, str]]:
    """(piece, name|'') pairs of a declarator tail; '' marks a continuation
    piece belonging to the previous declarator (initializer / dimensions)."""
    pieces: List[str] = []
    buf: List[str] = []
    depth = 0
    for chx in tail:
        if chx == "[":
            depth += 1
        elif chx == "]":
            depth -= 1
        if chx == "," and depth == 0:
            pieces.append("".join(buf))
            buf = []
        else:
            buf.append(chx)
    pieces.append("".join(buf))
    out: List[Tuple[str, str]] = []
    for idx, piece in enumerate(pieces):
        stripped = piece.strip()
        if idx > 0:
            m = re.match(r"([A-Za-z_]\w*)\s*(.*)$", stripped, re.S)
            if m:
                out.append((piece, m.group(1)))
                continue
        out.append((piece, "" if idx > 0 else first_name))
    return out


def _decls_from_segment(seg: _Seg, ctype: str, stars: str, name: str,
                        tail: str) -> List[_Decl]:
    is_char = re.search(r"\bchar\b", ctype) is not None
    is_unsigned = re.search(r"\bunsigned\b", ctype) is not None
    is_static = re.search(r"\bstatic\b", ctype) is not None
    is_ptr = bool(stars.strip())
    decls: List[_Decl] = []
    info: Dict[str, Dict] = {}
    order: List[str] = []
    cur = name
    for piece, who in _declarators(tail, name):
        if who:
            cur = who
        if cur not in info:
            info[cur] = {"init": False, "size": None, "array": False}
            order.append(cur)
        if "=" in piece:
            info[cur]["init"] = True
        am = _ARRAY_RE.search(piece)
        if am:
            info[cur]["array"] = True
            if am.group(1):
                info[cur]["size"] = int(am.group(1))
            # identifier/empty dimension (macro size, char buf[] = ...):
            # array yes, capacity unknown (None)
    for nm in order:
        inf = info[nm]
        decls.append(_Decl(nm, seg.line, seg.depth, is_ptr, inf["array"],
                           inf["size"], inf["init"], is_char, is_static,
                           is_unsigned))
    return decls


def _harvest_decls(segs: Sequence[_Seg]) -> List[_Decl]:
    """All declarations found in a segment list (function body or globals)."""
    decls: List[_Decl] = []
    for s in segs:
        dm = _DECL_STMT_RE.match(s.text)
        if dm:
            decls.extend(_decls_from_segment(s, dm.group("ctype"),
                                             dm.group("stars") or "",
                                             dm.group("name"), dm.group("tail")))
    return decls


def _toplevel_segments(clean: str, nl: Sequence[int]) -> List[_Seg]:
    """Depth-0 statement segments (file scope), for global declarations."""
    segs: List[_Seg] = []
    depth = 0
    seg_start = 0
    for m in re.finditer(r"[;{}]", clean):
        if depth == 0:
            text = clean[seg_start:m.start()]
            if text.strip():
                segs.append(_Seg(seg_start, text,
                                 _content_line(seg_start, text, nl), 0))
        sep = m.group(0)
        depth += 1 if sep == "{" else (-1 if sep == "}" else 0)
        seg_start = m.end()
    return segs


# --------------------------------------------------------------------------
# call argument helper
# --------------------------------------------------------------------------

def _call_args(stmt: str, fname: str) -> Optional[List[str]]:
    """Split argument texts of the FIRST fname( ... ) call in stmt."""
    m = re.search(r"(?<![\w.])" + re.escape(fname) + r"\s*\(", stmt)
    if not m:
        return None
    j = m.end()  # past '('
    args: List[str] = []
    buf: List[str] = []
    depth = 1
    while j < len(stmt) and depth > 0:
        ch = stmt[j]
        if ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append("".join(buf))
                break
            buf.append(ch)
        elif ch == "," and depth == 1:
            args.append("".join(buf))
            buf = []
        else:
            buf.append(ch)
        j += 1
    if depth != 0:
        return None
    return [a.strip() for a in args]


def _literal_span(text: str) -> Optional[Tuple[int, int]]:
    m = _QUOTED_RE.search(text)
    return (m.start(), m.end()) if m else None


def _literal_content(source: str, seg: _Seg, arg: str) -> Optional[str]:
    """Original (unblanked) content of the first literal inside arg."""
    lit = _literal_span(arg)
    base = seg.text.find(arg)
    if lit is None or base < 0:
        return None
    a0 = seg.pos + base + lit[0] + 1
    a1 = seg.pos + base + lit[1] - 1
    return source[a0:a1]


# --------------------------------------------------------------------------
# rule helpers
# --------------------------------------------------------------------------

def _has_capacity_guard(segs: Sequence[_Seg], buf: str) -> bool:
    """True when some statement in the function compares strlen/sizeof while
    naming buf, or uses a bounded string call on buf (approximate guard)."""
    for s in segs:
        t = s.text
        if re.search(rf"\b{buf}\b", t) and _CMP_RE.search(t) \
                and re.search(r"\b(?:strlen|sizeof)\s*\(", t):
            return True
        if re.search(rf"\b(?:strncpy|strncat|snprintf)\s*\(\s*{buf}\b", t):
            return True
    return False


def _env_source(arg_text: str) -> bool:
    return re.search(r"\bgetenv\s*\(", arg_text) is not None


def _char_arrays(decls: Sequence[_Decl], global_decls: Sequence[_Decl],
                 local_only: bool = False) -> Dict[str, Optional[int]]:
    out: Dict[str, Optional[int]] = {}
    for d in decls:
        if d.is_char and d.is_array:
            out[d.name] = d.size
    if not local_only:
        for d in global_decls:
            if d.is_char and d.is_array and d.name not in out:
                out[d.name] = d.size
    return out


# --------------------------------------------------------------------------
# the scanner
# --------------------------------------------------------------------------

def scan(source: str, file: str = "<source>") -> List[dict]:
    """Scan C source for the 16 string/buffer + control defects.

    Returns findings [{"id", "severity", "file", "line", "message"}]
    sorted by (line, id); every rule is an honest approximation -- see
    ``LIMITS``.
    """
    clean = _clean(source)
    nl = _newline_positions(clean)
    funcs = _functions(clean, nl)
    global_decls = _harvest_decls(_toplevel_segments(clean, nl))
    global_names = {d.name for d in global_decls}

    findings: List[dict] = []

    def emit(fid: str, line: int, message: str) -> None:
        findings.append({"id": fid, "severity": SEVERITY[fid],
                         "file": file, "line": int(line), "message": message})

    for fn in funcs:
        segs = _segments(clean, fn.body_start, fn.body_end, nl)
        decls = _harvest_decls(segs)
        scalar_ids = {d.name for d in decls if not d.is_array}
        ptr_ids = {d.name for d in decls if d.is_ptr}
        plain_chars = {d.name for d in decls if d.is_plain_char}

        _rule_strib_overflow(source, fn, segs, decls, global_decls, emit)
        _rule_src_size_bound(segs, decls, global_decls, emit)
        _rule_underflow(segs, decls, global_decls, emit)
        _rule_format_overflow(source, segs, decls, global_decls, emit)
        _rule_path_overflow(segs, decls, global_decls, emit)
        _rule_putenv_auto(segs, decls, emit)
        _rule_local_addr_escape(segs, decls, fn, emit)
        _rule_thread_escape(segs, decls, emit)
        _rule_missing_return(fn, segs, emit)
        _rule_shadowing(fn, decls, global_names, emit)
        _rule_non_init(fn, segs, decls, scalar_ids, ptr_ids, emit)
        _rule_casts(segs, emit)
        _rule_useless_write(segs, decls, fn, scalar_ids, emit)
        _rule_plain_char(segs, plain_chars, emit)

    seen: Set[Tuple] = set()
    out: List[dict] = []
    for f in sorted(findings, key=lambda x: (x["line"], x["id"], x["message"])):
        key = (f["id"], f["line"], f["message"])
        if key not in seen:
            seen.add(key)
            out.append(f)
    return out


# --------------------------------------------------------------------------
# rule implementations
# --------------------------------------------------------------------------

_STRLIB_CALLS = ("strcpy", "strcat", "sprintf")


def _rule_strib_overflow(source: str, fn: _Func, segs: List[_Seg],
                         decls: List[_Decl], global_decls: List[_Decl],
                         emit) -> None:
    """STRLIB_BUFFER_OVERFLOW: unchecked strcpy/strcat/sprintf into a fixed
    char array; the capacity N comes from the declaration."""
    fixed = {k: v for k, v in _char_arrays(decls, global_decls).items()
             if v is not None}
    guards: Dict[str, bool] = {}
    for s in segs:
        for call in _STRLIB_CALLS:
            args = _call_args(s.text, call)
            if not args or not args[0]:
                continue
            m = re.match(r"[A-Za-z_]\w*", args[0])
            if not m or m.group(0) not in fixed:
                continue
            dst = m.group(0)
            size = fixed[dst]
            src = args[1] if len(args) > 1 else ""
            if _env_source(src):
                continue  # PATH_BUFFER_OVERFLOW owns getenv-fed copies
            if call == "sprintf" and _literal_span(src):
                continue  # literal-format sprintf -> STR_FORMAT_BUFFER_OVERFLOW
            if call in ("strcpy", "strcat") and src:
                content = _literal_content(source, s, src)
                if content is not None:
                    if len(content) + 1 > size:
                        emit("STRLIB_BUFFER_OVERFLOW", s.line,
                             f"{call}() source literal of {len(content)} chars "
                             f"exceeds '{dst}' capacity {size} (incl. NUL)")
                    continue  # fitting literals are provably safe
            if dst not in guards:
                guards[dst] = _has_capacity_guard(segs, dst)
            if guards[dst]:
                continue
            emit("STRLIB_BUFFER_OVERFLOW", s.line,
                 f"unchecked {call}() into fixed buffer '{dst}' of capacity "
                 f"{size}; no size guard in '{fn.name}()'")


def _rule_src_size_bound(segs: List[_Seg], decls: List[_Decl],
                         global_decls: List[_Decl], emit) -> None:
    """STRLIB_BUFFER_OVERFLOW_USING_SOURCE_SIZE: a bounded copy whose size
    argument is taken from the SOURCE (strlen/sizeof of src)."""
    arrays = _char_arrays(decls, global_decls)
    for s in segs:
        for call in ("strncpy", "memcpy", "memmove"):
            args = _call_args(s.text, call)
            if not args or len(args) < 3 or args[0] not in arrays:
                continue
            dst, src, size_arg = args[0], args[1], args[2]
            if not src:
                continue
            m = re.search(r"\b(?:strlen|sizeof)\s*\(\s*([A-Za-z_]\w*)\s*\)",
                          size_arg)
            if not m or m.group(1) != src:
                continue
            emit("STRLIB_BUFFER_OVERFLOW_USING_SOURCE_SIZE", s.line,
                 f"{call}() into '{dst}' is bounded by {m.group(0)}: the "
                 f"size comes from the source '{src}', not from the "
                 "destination capacity")


def _rule_underflow(segs: List[_Seg], decls: List[_Decl],
                    global_decls: List[_Decl], emit) -> None:
    """STRLIB_BUFFER_UNDERFLOW: (a) a direct negative index into a known
    array; (b) 'for (i = strlen(b); i >= 0; i--)' loops whose body indexes
    'b[i - k]' (k >= 1 reaches b[-1] at i == 0)."""
    arrays = set(_char_arrays(decls, global_decls))
    arrays |= {d.name for d in decls if d.is_array}
    arrays |= {d.name for d in global_decls if d.is_array}
    for s in segs:
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s*\[\s*-\s*(\d+)\s*\]", s.text):
            if m.group(1) in arrays:
                emit("STRLIB_BUFFER_UNDERFLOW", s.line,
                     f"negative index '-{m.group(2)}' into array "
                     f"'{m.group(1)}' (buffer underflow)")
    for idx, s in enumerate(segs):
        fm = re.search(
            r"\bfor\s*\(\s*([A-Za-z_]\w*)\s*=\s*strlen\s*\(\s*([A-Za-z_]\w*)\s*\)"
            r"(?:\s*-\s*\d+)?\s*$", s.text)
        if not fm or idx + 2 >= len(segs):
            continue
        loop_var, buf = fm.group(1), fm.group(2)
        cond = segs[idx + 1].text
        upd = segs[idx + 2].text
        if not re.search(rf"\b{loop_var}\s*>=\s*0\b", cond) \
                and not re.search(rf"\b{loop_var}\s*>\s*-\s*1\b", cond):
            continue
        if not re.search(rf"(?:\b{loop_var}\s*--|--\s*{loop_var}\b|"
                         rf"\b{loop_var}\s*-=\s*1\b)", upd):
            continue
        close = upd.rfind(")")
        parts = [upd[close + 1:] if close >= 0 else ""]
        if idx + 3 < len(segs) and segs[idx + 3].depth > s.depth:
            j = idx + 3
            while j < len(segs) and segs[j].depth > s.depth:
                parts.append(segs[j].text)
                j += 1
        body = "\n".join(parts)
        if re.search(rf"\b{buf}\s*\[[^][]*\b{loop_var}\s*-\s*[1-9]\d*", body):
            emit("STRLIB_BUFFER_UNDERFLOW", s.line,
                 f"loop 'for ({loop_var} = strlen({buf}); {loop_var} >= 0; "
                 f"{loop_var}--)' indexes '{buf}[{loop_var} - k]' which "
                 f"reaches {buf}[-1] at {loop_var} == 0")


def _rule_format_overflow(source: str, segs: List[_Seg], decls: List[_Decl],
                          global_decls: List[_Decl], emit) -> None:
    """STR_FORMAT_BUFFER_OVERFLOW: sprintf() into a fixed array whose format
    literal carries unbounded '%s' conversions (or too much literal text)."""
    fixed = {k: v for k, v in _char_arrays(decls, global_decls).items()
             if v is not None}
    guards: Dict[str, bool] = {}
    for s in segs:
        args = _call_args(s.text, "sprintf")
        if not args or len(args) < 2:
            continue
        m = re.match(r"[A-Za-z_]\w*", args[0])
        if not m or m.group(0) not in fixed:
            continue
        dst, size = m.group(0), fixed[m.group(0)]
        content = _literal_content(source, s, args[1])
        if content is None:
            continue  # dynamic format -> judged by STRLIB_BUFFER_OVERFLOW
        n_s = len(re.findall(r"(?<!%)%s", content))
        if n_s == 0:
            if len(content) + 1 > size:
                emit("STR_FORMAT_BUFFER_OVERFLOW", s.line,
                     f"sprintf() writes {len(content) + 1} bytes (incl. NUL) "
                     f"into '{dst}' of capacity {size}")
            continue
        if dst not in guards:
            guards[dst] = _has_capacity_guard(segs, dst)
        if guards[dst]:
            continue
        emit("STR_FORMAT_BUFFER_OVERFLOW", s.line,
             f"sprintf() into fixed buffer '{dst}' of capacity {size} with "
             f"{n_s} unbounded '%s' conversion(s)")


def _rule_path_overflow(segs: List[_Seg], decls: List[_Decl],
                        global_decls: List[_Decl], emit) -> None:
    """PATH_BUFFER_OVERFLOW: a path buffer assembled from getenv() sources
    via strcpy/strcat with no PATH_MAX bound reasoning."""
    arrays = _char_arrays(decls, global_decls)
    for s in segs:
        for call in ("strcpy", "strcat"):
            args = _call_args(s.text, call)
            if not args or len(args) < 2 or args[0] not in arrays:
                continue
            if not any(_env_source(a) for a in args[1:]):
                continue
            emit("PATH_BUFFER_OVERFLOW", s.line,
                 f"unchecked {call}() on '{args[0]}' from getenv() source: "
                 "PATH_MAX is not checked")


def _rule_putenv_auto(segs: List[_Seg], decls: List[_Decl], emit) -> None:
    """PUTENV_AUTO_VAR: putenv()/setenv() receiving an automatic (local,
    non-static) array -- the environment keeps the pointer beyond the frame."""
    auto_arrays = {d.name for d in decls if d.is_array and not d.is_static}
    for s in segs:
        args = _call_args(s.text, "putenv")
        if args and args and args[0] in auto_arrays:
            emit("PUTENV_AUTO_VAR", s.line,
                 f"putenv() receives automatic array '{args[0]}': the "
                 "environment keeps the pointer after this frame dies")
            continue
        args = _call_args(s.text, "setenv")
        if args and len(args) >= 2 and args[1] in auto_arrays:
            emit("PUTENV_AUTO_VAR", s.line,
                 f"setenv() value is automatic array '{args[1]}': the "
                 "environment keeps the pointer after this frame dies")


def _rule_local_addr_escape(segs: List[_Seg], decls: List[_Decl],
                            fn: _Func, emit) -> None:
    """LOCAL_ADDR_ESCAPE: a return exposes the address (or the decayed name)
    of a local, or of a local pointer that was pointed at a local."""
    locals_all = {d.name for d in decls if not d.is_static}
    local_arrays = {d.name for d in decls if d.is_array and not d.is_static}
    escape_ptrs: Set[str] = set()
    for s in segs:
        for m in re.finditer(r"\b([A-Za-z_]\w*)\s*=\s*&\s*([A-Za-z_]\w*)",
                             s.text):
            if m.group(2) in locals_all:
                escape_ptrs.add(m.group(1))
        m = re.search(r"\b([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*$", s.text.strip())
        if m and m.group(2) in local_arrays:
            escape_ptrs.add(m.group(1))
    for s in segs:
        rm = _RETURN_RE.match(s.text.strip())
        if not rm:
            continue
        expr = rm.group(1).strip()
        for m in re.finditer(r"&\s*([A-Za-z_]\w*)", expr):
            v = m.group(1)
            if v in locals_all:
                emit("LOCAL_ADDR_ESCAPE", s.line,
                     f"address of local '{v}' escapes via return from "
                     f"'{fn.name}()'")
        bare = re.fullmatch(r"\(?([A-Za-z_]\w*)\)?", expr)
        if bare:
            v = bare.group(1)
            if v in local_arrays:
                emit("LOCAL_ADDR_ESCAPE", s.line,
                     f"local array '{v}' decays to a pointer that escapes "
                     f"via return from '{fn.name}()'")
            elif v in escape_ptrs:
                emit("LOCAL_ADDR_ESCAPE", s.line,
                     f"pointer '{v}' targets a local of '{fn.name}()' and "
                     "escapes via return")


def _rule_thread_escape(segs: List[_Seg], decls: List[_Decl], emit) -> None:
    """LOCAL_ADDR_ESCAPE_THREAD: a local's address handed to
    pthread_create() as the thread start-routine argument."""
    locals_all = {d.name for d in decls if not d.is_static}
    local_arrays = {d.name for d in decls if d.is_array and not d.is_static}
    for s in segs:
        args = _call_args(s.text, "pthread_create")
        if not args or len(args) < 4:
            continue
        arg = args[3]
        m = re.match(r"&\s*([A-Za-z_]\w*)", arg)
        bare = re.fullmatch(r"([A-Za-z_]\w*)", arg)
        if m and m.group(1) in locals_all:
            emit("LOCAL_ADDR_ESCAPE_THREAD", s.line,
                 f"address of local '{m.group(1)}' passed to "
                 "pthread_create(): the thread may outlive this frame")
        elif bare and bare.group(1) in local_arrays:
            emit("LOCAL_ADDR_ESCAPE_THREAD", s.line,
                 f"local array '{bare.group(1)}' passed to pthread_create(): "
                 "the thread may outlive this frame")


def _rule_missing_return(fn: _Func, segs: List[_Seg], emit) -> None:
    """MISSING_RETURN: non-void function body without 'return <expr>;'."""
    if re.search(r"\bvoid\b", fn.ret_text):
        return
    for s in segs:
        m = _RETURN_RE.match(s.text.strip())
        if m and m.group(1).strip():
            return
    emit("MISSING_RETURN", fn.line,
         f"non-void function '{fn.name}()' has no 'return <expression>;' "
         "in its body")


def _rule_shadowing(fn: _Func, decls: List[_Decl], global_names: Set[str],
                    emit) -> None:
    """VAR_SHADOWING: a declaration hides an outer declaration of the same
    name (an outer block, a function parameter, or a file-scope global)."""
    params = set(fn.params)
    seen: Dict[str, int] = {}
    reported: Set[Tuple[str, int]] = set()
    for d in decls:
        if d.name in global_names:
            emit("VAR_SHADOWING", d.line,
                 f"'{d.name}' in '{fn.name}()' shadows a file-scope "
                 "declaration of the same name")
            reported.add((d.name, d.line))
            continue
        if d.name in params and (d.name, d.line) not in reported:
            emit("VAR_SHADOWING", d.line,
                 f"'{d.name}' in '{fn.name}()' shadows the function "
                 "parameter of the same name")
            reported.add((d.name, d.line))
            continue
        outer = seen.get(d.name)
        if outer is not None and d.depth > outer \
                and (d.name, d.line) not in reported:
            emit("VAR_SHADOWING", d.line,
                 f"'{d.name}' in '{fn.name}()' shadows an outer block "
                 f"declaration (line {outer})")
            reported.add((d.name, d.line))
            continue
        if outer is None or d.depth < outer:
            seen[d.name] = d.depth


def _rule_non_init(fn: _Func, segs: List[_Seg], decls: List[_Decl],
                   scalar_ids: Set[str], ptr_ids: Set[str], emit) -> None:
    """NON_INIT_VAR / NON_INIT_PTR: a local scalar or pointer read before
    any assignment (statement-order approximation, no path sensitivity)."""
    assigned: Set[str] = set(fn.params)
    for d in decls:
        if d.has_init or d.is_static or d.is_array:
            assigned.add(d.name)
    reported: Set[str] = set()
    for s in segs:
        dm = _DECL_STMT_RE.match(s.text)
        if dm:
            decl_names = {dm.group("name")}
            decl_names |= {w for _, w in _declarators(dm.group("tail"),
                                                      dm.group("name")) if w}
            decl_names -= {""}
        else:
            decl_names = set()
        interesting = (scalar_ids | ptr_ids) - assigned - reported - decl_names
        text = dm.group("tail") if dm else s.text
        cats = _classify_ids(text + ";", interesting)
        for ident, cs in cats.items():
            if "read" in cs and ident not in assigned:
                rid = "NON_INIT_PTR" if ident in ptr_ids else "NON_INIT_VAR"
                emit(rid, s.line,
                     f"local '{ident}' is read in '{fn.name}()' before any "
                     "assignment")
                reported.add(ident)
            if cs & {"write", "addr"}:
                assigned.add(ident)


def _rule_casts(segs: List[_Seg], emit) -> None:
    """FUNC_CAST / PTR_CAST: C casts changing function-pointer or pointer
    type, filtered away from prototype parameter / sizeof positions."""
    for s in segs:
        # function-pointer casts:  (ret (*)(args))
        for m in re.finditer(r"(?<![\w.])\(\s*[A-Za-z_][^()]*\(\s*\*\s*\)\s*"
                             r"\([^()]*\)\s*\)", s.text):
            nxt, _ = _char_after(s.text, m.end())
            prv, _ = _char_before(s.text, m.start())
            if nxt in {")", ","} and prv in {"(", ","}:
                continue  # prototype parameter, e.g. f(int (*)(int))
            emit("FUNC_CAST", s.line,
                 "function pointer cast changes the callable's type "
                 f"representation: '{m.group(0)}'")
        # pointer casts: (T *...) with at least one '*'
        for m in re.finditer(r"(?<![\w.])\(\s*(?:const\s+|volatile\s+|"
                             r"unsigned\s+|signed\s+)*(?:struct\s+|union\s+|"
                             r"enum\s+)?[A-Za-z_][\w\s\*]*?\*\s*\)", s.text):
            nxt, _ = _char_after(s.text, m.end())
            prv, _ = _char_before(s.text, m.start())
            if nxt in {")", ","} and prv in {"(", ","}:
                continue  # anonymous pointer parameter / sizeof operand
            emit("PTR_CAST", s.line,
                 f"pointer cast changes pointee type/alignment: "
                 f"'{m.group(0)}'")


def _rule_useless_write(segs: List[_Seg], decls: List[_Decl], fn: _Func,
                        scalar_ids: Set[str], emit) -> None:
    """USELESS_WRITE: consecutive writes to the same scalar with no read in
    between, at the same block depth, with no control-flow statement
    between them (last-write approximation)."""
    trackable = {d.name for d in decls if not d.is_array} | set(fn.params)
    last_write: Dict[str, Tuple[int, int, int]] = {}  # id -> (idx, line, depth)
    for idx, s in enumerate(segs):
        if _CONTROL_WORD_RE.search(s.text):
            last_write.clear()  # conservative: control flow breaks chains
            continue
        ids = {i for i in trackable
               if re.search(r"(?<![\w.])" + re.escape(i) + r"\b", s.text)}
        cats = _classify_ids(s.text + ";", ids)
        for ident, cs in cats.items():
            if cs & {"read", "addr", "ref"}:
                last_write.pop(ident, None)
        for ident, cs in cats.items():
            if "write" in cs:
                prev = last_write.get(ident)
                if prev is not None and prev[2] == s.depth:
                    emit("USELESS_WRITE", prev[1],
                         f"value written to '{ident}' here is overwritten "
                         f"before any read (next write at line {s.line})")
                last_write[ident] = (idx, s.line, s.depth)


def _rule_plain_char(segs: List[_Seg], plain_chars: Set[str], emit) -> None:
    """BAD_PLAIN_CHAR_USE: a plain 'char' variable compared against EOF
    (getchar()/fgetc() return int; plain char may not hold EOF)."""
    if not plain_chars:
        return
    for s in segs:
        if not re.search(r"\bEOF\b", s.text) or not _CMP_RE.search(s.text):
            continue
        for c in sorted(plain_chars):
            if re.search(r"(?<![\w.])" + re.escape(c) + r"\b", s.text):
                emit("BAD_PLAIN_CHAR_USE", s.line,
                     f"plain 'char' variable '{c}' is compared against EOF "
                     "(getchar()/fgetc() return int; store them in an int)")
                break
