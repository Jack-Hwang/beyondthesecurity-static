"""
Semantic index — the shared declaration / type / scope / preprocessor model
underneath the MISRA C:2025 and MISRA C++:2023 semantic engines.

Design contract (honesty first):
  * Pure Python, zero third-party dependencies. tree-sitter grammars are NOT
    assumed: when they are absent the index still parses C/C++ with the same
    lexical + brace-matching layer every existing native engine uses.
  * Offset-preserving scrub: comments and string/char literals are blanked
    with spaces so every character offset in `text` maps 1:1 to the original
    file and findings point at real lines/columns.
  * Every extracted fact records the line it came from; detectors never
    invent positions.
  * "Unknown" is a first-class result: essential-type queries return None
    when the model cannot decide, and callers must treat None as "cannot
    classify" — never as "compliant" or "violating".

Parse order (single source of truth for every consumer):
  1. preprocessor directives (macros / conditionals / includes)
  2. struct/union/enum/class tag definitions (+ enum constants,
     typedef-of-tag) — regions then blanked in a working mask
  3. function definitions (head must be brace-free; ctor init-lists
     allowed in C++) — head+body blanked in the mask
  4. file-scope statements over the masked remainder (prototypes,
     variable declarations, plain typedefs)
  5. per-function block declarations via the depth-aware statement stream
  6. casts, labels/gotos, switches, C++ classes
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Dict, Iterable, List, Optional, Set, Tuple

# --------------------------------------------------------------------------
# Essential type categories (MISRA C:2012 Appendix D style)
# --------------------------------------------------------------------------
ET_BOOLEAN = "boolean"
ET_CHAR = "character"
ET_SIGNED = "signed"
ET_UNSIGNED = "unsigned"
ET_FLOAT = "floating"
ET_ENUM = "enum"
ET_POINTER = "pointer"
ET_STRUCT = "struct"
ET_VOID = "void"
ET_UNKNOWN = None  # cannot decide

_ESSENTIAL_SIGNED = {
    "signed", "signed char", "signed short", "short", "signed short int",
    "short int", "signed int", "int", "signed long", "long", "long int",
    "signed long int", "signed long long", "long long", "long long int",
    "signed long long int", "int8_t", "int16_t", "int32_t", "int64_t",
    "intptr_t", "ptrdiff_t", "ssize_t", "intmax_t",
}
_ESSENTIAL_UNSIGNED = {
    "unsigned char", "unsigned short", "unsigned short int", "unsigned",
    "unsigned int", "unsigned long", "unsigned long int", "unsigned long long",
    "unsigned long long int", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "size_t", "uintptr_t", "uintmax_t", "wchar_t", "char16_t", "char32_t",
}
_ESSENTIAL_CHAR = {"char"}
_ESSENTIAL_FLOAT = {"float", "double", "long double"}
_ESSENTIAL_BOOL = {"_Bool", "bool"}

CPP_INT_TYPES = {
    "int", "unsigned int", "signed int", "short", "unsigned short",
    "signed short", "long", "unsigned long", "signed long",
    "long long", "unsigned long long", "signed long long",
}

_KEYWORDS = {
    "if", "else", "for", "while", "do", "switch", "case", "default", "break",
    "continue", "return", "goto", "sizeof", "typedef", "struct", "union",
    "enum", "static", "extern", "register", "auto", "const", "volatile",
    "inline", "restrict", "_Bool", "_Atomic", "_Noreturn", "_Alignas",
    "_Generic", "_Static_assert", "_Thread_local", "_Complex", "_Imaginary",
    "alignas", "alignof", "asm", "bool", "true", "false", "NULL", "void",
    "char", "short", "int", "long", "float", "double", "signed", "unsigned",
    "class", "template", "typename", "namespace", "using", "public",
    "private", "protected", "virtual", "override", "final", "new", "delete",
    "this", "operator", "try", "catch", "throw", "constexpr", "consteval",
    "constinit", "const_cast", "static_cast", "dynamic_cast",
    "reinterpret_cast", "noexcept", "nullptr", "explicit", "friend",
    "mutable", "thread_local", "typeid", "decltype", "requires", "concept",
    "co_await", "co_yield", "co_return", "module", "import", "export",
}

_STORAGE_SPECS = {"static", "extern", "register", "auto", "typedef"}
_TYPE_QUALS = {"const", "volatile", "restrict", "_Atomic", "mutable",
               "constexpr", "constinit"}
_FN_SPECS = {"inline", "_Noreturn", "virtual", "explicit", "friend", "static"}

_CPP_SOURCE_EXTS = {".cpp", ".cc", ".cxx", ".c++"}
_CPP_EXTS = _CPP_SOURCE_EXTS | {".hpp", ".hh", ".hxx", ".h++", ".inl"}
_C_EXTS = {".c", ".h"}
_HEADER_EXTS = {".h", ".hh", ".hpp", ".hxx", ".h++", ".inl"}

_STMT_HEAD_KEYWORDS = (
    "return", "if", "while", "for", "switch", "case", "default", "goto",
    "break", "continue", "else", "do", "using", "try", "throw", "delete",
    "new", "co_return", "co_await", "static_assert",
)


# --------------------------------------------------------------------------
# Scrubbing: blank comments and string/char literals, preserving offsets
# --------------------------------------------------------------------------
def scrub_source(raw: str) -> str:
    """Return `raw` with comment bodies and string/char literal *contents*
    replaced by spaces (quotes kept so later token scans still see them as
    literals). Newlines are preserved."""
    out = list(raw)
    n = len(raw)
    i = 0
    while i < n:
        c = raw[i]
        nxt = raw[i + 1] if i + 1 < n else ""
        if c == "/" and nxt == "/":
            j = i
            while j < n and raw[j] != "\n":
                out[j] = " "
                j += 1
            i = j
        elif c == "/" and nxt == "*":
            j = i + 2
            out[i] = " "
            out[i + 1] = " "
            while j < n:
                if raw[j] == "*" and j + 1 < n and raw[j + 1] == "/":
                    out[j] = " "
                    out[j + 1] = " "
                    j += 2
                    break
                if raw[j] != "\n":
                    out[j] = " "
                j += 1
            i = j
        elif c == '"' or c == "'":
            quote = c
            j = i + 1
            while j < n:
                if raw[j] == "\\":
                    if j + 1 < n and raw[j + 1] != "\n":
                        out[j] = " "
                        out[j + 1] = " "
                        j += 2
                        continue
                    j += 1
                    continue
                if raw[j] == quote or raw[j] == "\n":
                    break
                out[j] = " "
                j += 1
            i = j + 1 if j < n and raw[j] == quote else j
        else:
            i += 1
    return "".join(out)


# --------------------------------------------------------------------------
# Data model
# --------------------------------------------------------------------------
@dataclass
class MacroDef:
    name: str
    params: Optional[List[str]]      # None => object-like macro
    body: str
    line: int


@dataclass
class PPConditional:
    kind: str                        # if/ifdef/ifndef/elif/else/endif
    line: int
    expr: str
    used_ids: List[str]


@dataclass
class Param:
    type_text: str
    name: str
    line: int
    pointer_depth: int = 0
    is_array: bool = False


@dataclass
class Function:
    name: str
    ret_type: str
    params: List[Param]
    line: int
    body_start: int                  # line of '{'
    body_end: int                    # line of '}' (inclusive)
    storage: Set[str] = field(default_factory=set)
    is_definition: bool = True
    is_variadic: bool = False
    body_offsets: Tuple[int, int] = (0, 0)
    paren_offsets: Tuple[int, int] = (0, 0)
    qualifiers: Set[str] = field(default_factory=set)   # const/noexcept/...


@dataclass
class Decl:
    name: str
    kind: str                        # var/typedef/tag/enum_const/param/member
    type_text: str
    line: int
    scope: str = "file"
    storage: Set[str] = field(default_factory=set)
    init: str = ""
    pointer_depth: int = 0
    is_array: bool = False
    array_size: str = ""             # "" if unsized
    parent_func: Optional[str] = None
    parent_tag: Optional[str] = None
    bitfield_width: str = ""
    qualifiers: Set[str] = field(default_factory=set)
    alignment: str = ""
    offset: int = 0


@dataclass
class TagDecl:
    name: str
    kind: str                        # struct/union/enum/class
    line: int
    is_definition: bool = False
    members: List[Decl] = field(default_factory=list)
    has_flexible_member: bool = False
    body_offsets: Tuple[int, int] = (0, 0)


@dataclass
class Cast:
    target_type: str
    offset: int
    line: int
    paren_end: int


@dataclass
class Label:
    name: str
    line: int
    func_name: str


@dataclass
class Goto:
    label: str
    line: int
    func_name: str


@dataclass
class SwitchInfo:
    line: int
    body_start: int
    body_end: int
    controlling: str
    case_labels: List[Tuple[int, str]]   # (line, 'case X'/'default')
    breaks: List[int]                     # lines of break statements
    body_offsets: Tuple[int, int] = (0, 0)

    def clause_terminated(self, idx: int) -> bool:
        """Does case-clause `idx` end with a break before the next label?"""
        start_line = self.case_labels[idx][0]
        end_line = (self.case_labels[idx + 1][0] if idx + 1 < len(self.case_labels)
                    else self.body_end)
        return any(start_line < b < end_line for b in self.breaks)

    def has_default(self) -> bool:
        return any(lbl.startswith("default") for _, lbl in self.case_labels)


@dataclass
class Statement:
    text: str
    line: int
    offset: int
    kind: str = "expr"


@dataclass
class ClassMember:
    name: str
    kind: str                        # "function" / "data"
    line: int
    access: str = "private"          # public/protected/private
    is_virtual: bool = False
    is_explicit: bool = False
    is_pure: bool = False
    is_override: bool = False
    type_text: str = ""


@dataclass
class ClassInfo:
    name: str
    kind: str                        # class/struct
    line: int
    members: List[ClassMember] = field(default_factory=list)
    bases: List[str] = field(default_factory=list)
    body_offsets: Tuple[int, int] = (0, 0)

    def has_virtual_function(self) -> bool:
        return any(m.is_virtual for m in self.members)


_IDENT_RE = re.compile(r"[A-Za-z_]\w*")


# --------------------------------------------------------------------------
# The index
# --------------------------------------------------------------------------
class SourceIndex:
    """One translation unit (or header), parsed into queryable facts."""

    def __init__(self, file_path: str, language: Optional[str] = None):
        self.path = file_path
        ext = os.path.splitext(file_path)[1].lower()
        self.is_header = ext in _HEADER_EXTS
        if language is None:
            language = "cpp" if ext in _CPP_EXTS else "c"
        self.language = language
        try:
            with open(file_path, encoding="utf-8", errors="replace") as f:
                self.raw = f.read()
        except Exception:
            self.raw = ""
        self.text = scrub_source(self.raw)
        self._build_line_map()
        self.macros: Dict[str, MacroDef] = {}
        self.pp_conditionals: List[PPConditional] = []
        self.includes: List[Tuple[int, str]] = []
        self.undefs: List[Tuple[str, int]] = []
        self.functions: List[Function] = []
        self.file_decls: List[Decl] = []
        self.block_decls: List[Decl] = []
        self.typedefs: Dict[str, Decl] = {}
        self.tags: Dict[str, TagDecl] = {}
        self.enum_consts: Dict[str, Decl] = {}
        self.labels: List[Label] = []
        self.gotos: List[Goto] = []
        self.casts: List[Cast] = []
        self.switches: List[SwitchInfo] = []
        self.classes: List[ClassInfo] = []
        self._parse_preprocessor()
        self._parse_declarations()
        self._extract_casts()
        self._extract_labels_gotos()
        self._extract_switches()
        if self.language == "cpp":
            self._extract_classes()

    # ---------------- line map ----------------
    def _build_line_map(self):
        starts = [0]
        for m in re.finditer(r"\n", self.text):
            starts.append(m.end())
        self._line_starts = starts

    def line_of_offset(self, off: int) -> int:
        lo, hi = 0, len(self._line_starts) - 1
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if self._line_starts[mid] <= off:
                lo = mid
            else:
                hi = mid - 1
        return lo + 1

    def offset_of_line(self, line: int) -> int:
        if 1 <= line <= len(self._line_starts):
            return self._line_starts[line - 1]
        return len(self.text)

    def line_text(self, line: int, scrubbed: bool = True) -> str:
        src = self.text if scrubbed else self.raw
        a = self.offset_of_line(line)
        b = self.offset_of_line(line + 1) if line < len(self._line_starts) else len(src)
        return src[a:b].rstrip("\n")

    @property
    def n_lines(self) -> int:
        return len(self._line_starts)

    # ---------------- brace utilities ----------------
    @staticmethod
    def match_brace(text: str, open_off: int) -> int:
        depth = 0
        for i in range(open_off, len(text)):
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
                if depth == 0:
                    return i
        return -1

    @staticmethod
    def match_paren(text: str, open_off: int) -> int:
        depth = 0
        for i in range(open_off, len(text)):
            c = text[i]
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0:
                    return i
        return -1

    # ---------------- preprocessor ----------------
    _PP_RE = re.compile(r"^[ \t]*#[ \t]*([A-Za-z_]\w*)[ \t]*(.*?)(?://|$)", re.M)

    def _parse_preprocessor(self):
        for m in self._PP_RE.finditer(self.text):
            d, rest = m.group(1), m.group(2).strip()
            line = self.line_of_offset(m.start())
            if d == "define":
                dm = re.match(r"([A-Za-z_]\w*)(\([^)]*\))?[ \t]*(.*)$", rest)
                if dm:
                    name, pl, body = dm.group(1), dm.group(2), dm.group(3)
                    params = None
                    if pl:
                        inner = pl.strip()[1:-1].strip()
                        params = [p.strip() for p in inner.split(",")] if inner else []
                    self.macros[name] = MacroDef(name, params, body, line)
            elif d == "undef":
                um = re.match(r"([A-Za-z_]\w*)", rest)
                if um:
                    self.undefs.append((um.group(1), line))
            elif d in ("if", "elif"):
                used = [u for u in _IDENT_RE.findall(rest) if u != "defined"]
                self.pp_conditionals.append(PPConditional(d, line, rest, used))
            elif d in ("ifdef", "ifndef"):
                self.pp_conditionals.append(
                    PPConditional(d, line, rest, _IDENT_RE.findall(rest)))
            elif d == "else" or d == "endif":
                self.pp_conditionals.append(PPConditional(d, line, "", []))
            elif d == "include":
                im = re.search(r'[<"]([^>"]+)[>"]', rest)
                if im:
                    self.includes.append((line, im.group(1)))

    def macro_defined_at(self, name: str, line: int) -> bool:
        md = self.macros.get(name)
        if md is None or md.line > line:
            return False
        for u_name, u_line in self.undefs:
            if u_name == name and md.line <= u_line <= line:
                return False
        return True

    # ---------------- declaration parsing ----------------
    _FUNC_TAIL_RE = re.compile(
        r"([A-Za-z_]\w*)[ \t]*(\((?:[^()]|\([^()]*\))*\))[ \t\r\n]*$")
    _CTOR_INIT_RE = re.compile(
        r"^[ \t\r\n]*:[^;{}]*(?:\([^()]*\)[^;{}]*)*[ \t\r\n]*$")
    _FN_AFTER_RE = re.compile(
        r"^[ \t\r\n]*(const|volatile|noexcept|override|final)[ \t\r\n]*$")
    _TRAILING_RET_RE = re.compile(r"^[ \t\r\n]*->[^;{]*$")

    def _parse_declarations(self):
        text = self.text
        masked = list(text)

        def blank(a: int, b: int):
            for i in range(max(0, a), min(len(masked), b + 1)):
                if masked[i] != "\n":
                    masked[i] = " "

        # ---- pass 1: struct/union/enum/class tag definitions ----
        for tm in re.finditer(
                r"\b(struct|union|enum|class)[ \t]+([A-Za-z_]\w*)?[ \t]*\{", text):
            kind, tag = tm.group(1), (tm.group(2) or "")
            brace = tm.end() - 1
            end = self.match_brace(text, brace)
            if end < 0:
                continue
            line = self.line_of_offset(tm.start())
            key = tag if tag else f"<anon-{kind}@{line}>"
            td = self.tags.setdefault(key, TagDecl(key, kind, line))
            td.is_definition = True
            td.line = line
            td.body_offsets = (brace, end)
            if kind == "enum":
                self._parse_enum_body(text[brace + 1:end], line)
            else:
                self._parse_members(td, text, brace, end)
            # typedef struct { ... } NAME;
            am = re.match(r"[ \t\r\n]*([A-Za-z_]\w*)[ \t]*(\[[^\]]*\])?[ \t]*;",
                          text[end + 1:])
            if am and re.search(r"\btypedef\b",
                                text[max(0, tm.start() - 24):tm.start()]):
                self.typedefs[am.group(1)] = Decl(
                    name=am.group(1), kind="typedef",
                    type_text=f"{kind}-def", line=line, offset=end + 1,
                    is_array=bool(am.group(2)))
            blank(tm.start(), end)

        # ---- pass 2: function definitions (over the pass-1 mask so blanked
        # tag/class bodies cannot leak braces into heads) ----
        cur = "".join(masked)
        pos = 0
        n = len(text)
        while pos < n:
            b = cur.find("{", pos)
            if b < 0:
                break
            seg = max(cur.rfind(";", pos, b), cur.rfind("}", pos, b),
                      cur.rfind("{", pos, b))
            seg_start = seg + 1 if seg >= 0 else pos
            head = cur[seg_start:b]
            if "{" in head or "}" in head:
                pos = b + 1
                continue
            pm = self._FUNC_TAIL_RE.search(head)
            if not pm or pm.group(2) is None:
                pos = b + 1
                continue
            name = pm.group(1)
            if name in _KEYWORDS:
                pos = b + 1
                continue
            open_paren = seg_start + pm.start(2)
            close_off = open_paren + len(pm.group(2)) - 1
            after = cur[close_off + 1:b]
            ok_after = (after.strip() == "" or bool(self._FN_AFTER_RE.match(after))
                        or bool(self._TRAILING_RET_RE.match(after)))
            if self.language == "cpp" and self._CTOR_INIT_RE.match(after):
                ok_after = True
            if not ok_after:
                pos = b + 1
                continue
            end = self.match_brace(cur, b)
            if end < 0:
                break
            before = head[:pm.start(1)]
            self._record_function(name, before, pm.group(2), open_paren,
                                  close_off, b, end)
            blank(seg_start, end)
            # keep a statement boundary so the NEXT head scan cannot fall
            # back to offset 0 and swallow the file prefix
            for i in range(seg_start, min(end + 1, len(masked))):
                if masked[i] != "\n":
                    masked[i] = ";"
                    break
            cur = "".join(masked)
            pos = end + 1

        # ---- pass 3: file-scope statements over the remainder ----
        for m in self._PP_RE.finditer(text):
            blank(m.start(), m.end())
        remainder = "".join(masked)
        for stmt_m in re.finditer(r"[^;]+;", remainder):
            chunk = stmt_m.group(0)
            s = chunk.strip().lstrip("{").rstrip(";").strip("}").strip()
            if not s or not re.match(r"^[A-Za-z_#]", s):
                continue
            if s.startswith("#"):
                continue
            off = stmt_m.start() + (len(stmt_m.group(0)) - len(stmt_m.group(0).lstrip()))
            line = self.line_of_offset(off)
            if s.startswith("typedef"):
                self._parse_typedef(s, off, line)
                continue
            self._parse_var_decl(s, off, line, scope="file", parent=None)

        # ---- pass 4/5: params and block-scope declarations ----
        for fn in self.functions:
            if fn.is_definition:
                self._parse_params(fn)
                self._parse_block_decls(fn)

    def _record_function(self, name: str, before: str, paren_group: str,
                         open_paren: int, close_off: int, brace: int, end: int):
        param_src = paren_group[1:-1]
        line = self.line_of_offset(open_paren - (len(name) + 1)
                                   if open_paren > len(name) else open_paren)
        params = self._parse_param_list(param_src, line)
        specs, rtype = self._split_specifiers(before.strip())
        quals: Set[str] = set()
        tail = self.text[close_off + 1:brace]
        for q in ("const", "noexcept", "override", "final"):
            if re.search(r"\b%s\b" % q, tail):
                quals.add(q)
        self.functions.append(Function(
            name=name, ret_type=rtype, params=params,
            line=self.line_of_offset(open_paren),
            body_start=self.line_of_offset(brace),
            body_end=self.line_of_offset(end),
            storage=specs, is_definition=True,
            is_variadic="..." in param_src,
            body_offsets=(brace, end),
            paren_offsets=(open_paren, close_off),
            qualifiers=quals,
        ))

    def _parse_param_list(self, src: str, line: int) -> List[Param]:
        parts: List[str] = []
        depth = 0
        cur = ""
        for ch in src:
            if ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append(cur)
                cur = ""
            else:
                cur += ch
        if cur.strip():
            parts.append(cur)
        out: List[Param] = []
        for p in parts:
            p = p.strip()
            if not p or p in ("void", "...", "void ..."):
                continue
            arr = re.search(r"\[[^\]]*\]\s*$", p)
            ids = _IDENT_RE.findall(p)
            t, nm = p, ""
            if arr:
                pre = p[:arr.start()]
                pm2 = re.match(r"^(.+?)[ \t*]([A-Za-z_]\w*)[ \t]*$", pre)
                if pm2:
                    t, nm = pm2.group(1), pm2.group(2)
            else:
                pm2 = re.match(r"^(.+?)(?:[ \t]+|[ \t]*[*&][ \t]*)([A-Za-z_]\w*)[ \t]*$",
                               p)
                if pm2 and pm2.group(2) not in _KEYWORDS:
                    t, nm = pm2.group(1), pm2.group(2)
                elif p.rstrip().endswith("*") or p.rstrip().endswith("&"):
                    t = p
            pd = t.count("*") + t.count("&")
            out.append(Param(type_text=t.strip(), name=nm, line=line,
                             pointer_depth=pd, is_array=bool(arr)))
        return out

    @staticmethod
    def _split_specifiers(before: str) -> Tuple[Set[str], str]:
        toks = before.replace("*", " * ").replace("&", " & ").split()
        specs: Set[str] = set()
        type_toks: List[str] = []
        for t in toks:
            if t in _STORAGE_SPECS or t in _TYPE_QUALS or t in _FN_SPECS or \
                    t in ("*", "&"):
                specs.add(t)
            else:
                type_toks.append(t)
        return specs, " ".join(type_toks)

    def _parse_members(self, tag: TagDecl, text: str, brace: int, end: int):
        body = text[brace + 1:end]
        for raw_m in body.split(";"):
            m = raw_m.strip()
            if not m:
                continue
            if m == "..." or m.endswith("..."):
                tag.has_flexible_member = True
                continue
            # skip access specifiers / function members (handled elsewhere)
            if m in ("public", "private", "protected"):
                continue
            mm = re.match(
                r"^(?P<t>(?:(?:const|volatile|signed|unsigned|struct|union|enum|"
                r"static|mutable|constexpr)[ \t]+)*"
                r"(?:[A-Za-z_][\w:]*[ \t]+)*[A-Za-z_][\w:]*)"
                r"(?P<ptr>[ \t]*[*&]+[ \t]*|[ \t]+)?"
                r"(?P<n>[A-Za-z_]\w*)"
                r"(?P<bf>[ \t]*:[ \t]*\d+)?"
                r"(?P<arr>\[[^\]]*\])?[ \t]*$", m)
            if mm and mm.group("n") not in _KEYWORDS and "(" not in m:
                t = (mm.group("t") or "").strip()
                ptr = mm.group("ptr") or ""
                bf = (mm.group("bf") or "").strip()
                d = Decl(
                    name=mm.group("n"), kind="member",
                    type_text=(t + ptr).strip(), line=tag.line, scope="member",
                    pointer_depth=ptr.count("*"),
                    parent_tag=tag.name,
                    bitfield_width=bf.replace(":", "").strip(),
                    is_array=bool(mm.group("arr")),
                    array_size=(mm.group("arr") or "").strip().strip("[] "),
                )
                if bf:
                    d.kind = "bitfield"
                tag.members.append(d)

    def _parse_enum_body(self, body: str, line: int):
        for item in body.split(","):
            item = item.strip()
            if not item:
                continue
            im = re.match(r"^([A-Za-z_]\w*)(?:[ \t]*=[ \t]*(.+))?$", item)
            if im and im.group(1) not in _KEYWORDS:
                self.enum_consts[im.group(1)] = Decl(
                    name=im.group(1), kind="enum_const", type_text="",
                    line=line, init=im.group(2) or "")

    def _parse_typedef(self, s: str, off: int, line: int):
        body = s[len("typedef"):].strip()
        if not body:
            return
        fm = re.search(r"\([ \t]*\*[ \t]*([A-Za-z_]\w*)[ \t]*\)", body)
        if fm:  # typedef RET (*NAME)(params);
            self.typedefs[fm.group(1)] = Decl(
                name=fm.group(1), kind="typedef", type_text="function-ptr",
                line=line, offset=off + max(0, s.find(fm.group(1))))
            return
        if "{" in body:
            em = re.search(r"\}[ \t]*([A-Za-z_]\w*)", body)
            if em:
                self.typedefs[em.group(1)] = Decl(
                    name=em.group(1), kind="typedef", type_text="struct-def",
                    line=line, offset=off + s.find(em.group(1)))
            return
        sm = re.match(r"^(.+?)[ \t]+([A-Za-z_]\w*)[ \t]*(\[[^\]]*\])?[ \t]*$", body)
        if sm and sm.group(2) not in _KEYWORDS:
            self.typedefs[sm.group(2)] = Decl(
                name=sm.group(2), kind="typedef",
                type_text=sm.group(1).strip(), line=line,
                offset=off + max(0, s.find(sm.group(2))),
                is_array=bool(sm.group(3)))

    _PROTOTYPE_RE = re.compile(
        r"^(?P<pre>.+?)(?P<name>[A-Za-z_]\w*)[ \t]*\((?P<params>[^;()]*)\)[ \t]*$")

    def _parse_var_decl(self, s: str, off: int, line: int, scope: str,
                        parent: Optional[str]):
        """Parse one declaration statement (var declarators or a prototype)."""
        if not s:
            return
        head = s.split("=")[0]
        if "(" in head and not re.search(r"[ \t*]\*[ \t(]|_?Generic|sizeof|"
                                         r"static_cast|dynamic_cast|"
                                         r"reinterpret_cast|const_cast", head):
            pm = self._PROTOTYPE_RE.match(s)
            if pm and pm.group("name") not in _KEYWORDS and scope == "file":
                pre = (pm.group("pre") or "").strip()
                if not pre or pre[0].isalpha() or pre[0] == "_":
                    specs, rtype = self._split_specifiers(pre)
                    params = self._parse_param_list(pm.group("params"), line)
                    self.functions.append(Function(
                        name=pm.group("name"), ret_type=rtype, params=params,
                        line=line, body_start=0, body_end=0, storage=specs,
                        is_definition=False,
                        is_variadic="..." in pm.group("params")))
            return
        vm = re.match(
            r"^(?P<base>(?:(?:static|extern|register|auto|const|volatile|"
            r"inline|_Thread_local|_Atomic|constexpr|mutable|thread_local|"
            r"unsigned|signed|struct|union|enum)[ \t]+)*"
            r"(?:[A-Za-z_][\w:]*(?:[ \t]+[A-Za-z_][\w:]*)*?))"
            r"(?=[ \t]*[*&]|[ \t]+[A-Za-z_])", s)
        if not vm:
            return
        base = vm.group("base").strip()
        specs, base_type = self._split_specifiers(base)
        if not base_type and "auto" in specs:
            base_type = "auto"          # auto-deduced: keep it visible
        if not base_type and not specs:
            return
        rest = s[vm.end():].rstrip(";").strip()
        if not rest:
            return
        parts: List[str] = []
        depth = 0
        cur = ""
        for ch in rest:
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            if ch == "," and depth == 0:
                parts.append(cur)
                cur = ""
            else:
                cur += ch
        parts.append(cur)
        al = re.search(r"_?Alignas[ \t]*\(([^)]*)\)", s)
        for part in parts:
            p = part.strip()
            dm = re.match(
                r"^(?P<ptr>[*&]*)[ \t]*(?P<name>[A-Za-z_]\w*)"
                r"(?P<bf>[ \t]*:[ \t]*\d+)?"
                r"(?P<arr>\[[^\]]*\])?"
                r"[ \t]*(?:=[ \t]*(?P<init>.*))?$", p, re.S)
            if not dm or dm.group("name") in _KEYWORDS:
                continue
            d = Decl(
                name=dm.group("name"), kind="var",
                type_text=(base_type + " " + (dm.group("ptr") or "")).strip(),
                line=line, scope=scope, storage=set(specs),
                init=(dm.group("init") or "").strip(),
                pointer_depth=(dm.group("ptr") or "").count("*"),
                is_array=bool(dm.group("arr")),
                array_size=(dm.group("arr") or "").strip().strip("[] "),
                parent_func=parent,
                bitfield_width=(dm.group("bf") or "").replace(":", "").strip(),
                alignment=(al.group(1).strip() if al else ""),
                offset=off + max(0, s.find(dm.group("name"))),
                qualifiers={q for q in specs if q in _TYPE_QUALS},
            )
            if scope == "file":
                self.file_decls.append(d)
            else:
                self.block_decls.append(d)

    def _parse_params(self, fn: Function):
        for p in fn.params:
            if p.name:
                self.block_decls.append(Decl(
                    name=p.name, kind="param", type_text=p.type_text,
                    line=p.line, scope="param", parent_func=fn.name,
                    pointer_depth=p.pointer_depth, is_array=p.is_array))

    def _parse_block_decls(self, fn: Function):
        for st in self.statements(fn):
            s = st.text.strip().rstrip(";").strip()
            if not s:
                continue
            # strip a leading goto-target label ("done: g_counter = total")
            s = re.sub(r"^[A-Za-z_]\w*:(?!:)[ \t\r\n]*", "", s).strip()
            if not s:
                continue
            first = s.split()[0] if s.split() else ""
            if first in _STMT_HEAD_KEYWORDS or s.startswith(("#", "}", "{")):
                continue
            head = s.split("=")[0]
            if "(" in head and re.search(r"[A-Za-z_]\w*[ \t]*\(", head):
                continue  # call / control expression, not a declaration
            self._parse_var_decl(s, st.offset, st.line, scope="block",
                                 parent=fn.name)

    # ---------------- casts ----------------
    _CAST_TYPE_RE = re.compile(
        r"[ \t]*(?P<typespec>(?:(?:const|volatile|struct|union|enum|signed|"
        r"unsigned)[ \t]+)*[A-Za-z_]\w*(?:[ \t]+[A-Za-z_]\w*)*?[ \t]*[*&]*?)"
        r"[ \t]*\)")
    _CAST_FOLLOW_CHARS = set("_(\"'{+-*!&~0123456789")

    def _extract_casts(self):
        text = self.text
        for m in re.finditer(r"\(", text):
            open_off = m.start()
            prev = text[:open_off].rstrip()
            if prev:
                last = prev[-1]
                if last.isalnum() or last in "_.":
                    # an identifier/call precedes — only statement keywords
                    # legitimately put '(' right after a word
                    if not prev.endswith(("return", "sizeof", "defined", "case",
                                          "while", "if", "for", "switch", "goto",
                                          "alignof", "offsetof", "_Alignof",
                                          "decltype", "static_assert",
                                          "_Static_assert")):
                        continue
                elif last in ">~":
                    # 'a > (b)' comparison / template close / destructor —
                    # never the start of a cast
                    continue
            cm = self._CAST_TYPE_RE.match(text, open_off + 1)
            if not cm:
                continue
            after = text[cm.end():cm.end() + 2]
            if not after or not (after[0].isalnum() or after[0] == "_" or
                                 after[0] in self._CAST_FOLLOW_CHARS):
                continue
            typespec = cm.group("typespec").strip()
            toks = typespec.replace("*", " * ").split()
            if not toks:
                continue
            if toks[0] in ("if", "while", "for", "switch", "return", "sizeof",
                           "case", "do", "else", "defined"):
                continue
            self.casts.append(Cast(
                target_type=typespec, offset=open_off,
                line=self.line_of_offset(open_off),
                paren_end=cm.end()))

    # ---------------- labels / gotos ----------------
    def _extract_labels_gotos(self):
        for fn in self.functions:
            if not fn.is_definition:
                continue
            body = self.text[fn.body_offsets[0] + 1:fn.body_offsets[1]]
            base = fn.body_offsets[0] + 1
            for gm in re.finditer(r"\bgoto[ \t]+([A-Za-z_]\w*)[ \t]*;", body):
                self.gotos.append(Goto(gm.group(1),
                                       self.line_of_offset(base + gm.start()),
                                       fn.name))
            for lm in re.finditer(
                    r"(?:^|[;{}])[ \t\r\n]*([A-Za-z_]\w*)[ \t]*:(?!:)", body):
                name = lm.group(1)
                if name in ("case", "default", "public", "private",
                            "protected", "access"):
                    continue
                self.labels.append(Label(
                    name, self.line_of_offset(base + lm.start(1)), fn.name))

    # ---------------- switches ----------------
    def _extract_switches(self):
        text = self.text
        for m in re.finditer(r"\bswitch[ \t]*\(", text):
            open_paren = m.end() - 1
            close_paren = self.match_paren(text, open_paren)
            if close_paren < 0:
                continue
            brace = text.find("{", close_paren)
            if brace < 0:
                continue
            if text[close_paren + 1:brace].strip():
                continue
            end = self.match_brace(text, brace)
            if end < 0:
                continue
            body = text[brace + 1:end]
            base = brace + 1
            cases: List[Tuple[int, str]] = []
            for cm in re.finditer(r"\bcase\b[^:{}]*:|\bdefault[ \t]*:", body):
                cases.append((self.line_of_offset(base + cm.start()),
                              " ".join(cm.group(0).split())))
            breaks = [self.line_of_offset(base + bm.start())
                      for bm in re.finditer(r"\bbreak[ \t]*;", body)]
            self.switches.append(SwitchInfo(
                line=self.line_of_offset(m.start()),
                body_start=self.line_of_offset(brace),
                body_end=self.line_of_offset(end),
                controlling=text[open_paren + 1:close_paren],
                case_labels=cases, breaks=breaks,
                body_offsets=(brace, end)))

    # ---------------- C++ classes ----------------
    _ACCESS_RE = re.compile(r"\b(public|protected|private)[ \t]*:")
    _MEMBER_FN_RE = re.compile(
        r"(?P<virt>virtual[ \t]+)?(?P<expl>explicit[ \t]+)?"
        r"(?P<ret>(?:[A-Za-z_][\w:]*(?:[ \t]+[*&]*)?)[ \t]+)?"
        r"(?P<name>[A-Za-z_]\w*)[ \t]*\("
        r"(?P<params>[^;{}]*)\)"
        r"(?P<tail>[^;{}]*?)(?P<end>\{|;|[ \t]*=[ \t]*(?:0|delete|default))")

    def _extract_classes(self):
        text = self.text
        for cm in re.finditer(r"\b(class|struct)[ \t]+([A-Za-z_]\w*)"
                              r"([^{;]*)\{", text):
            kind, name = cm.group(1), cm.group(2)
            if "{" in cm.group(3):
                continue
            brace = cm.end() - 1
            end = self.match_brace(text, brace)
            if end < 0:
                continue
            body = text[brace + 1:end]
            info = ClassInfo(name=name, kind=kind,
                             line=self.line_of_offset(cm.start()),
                             body_offsets=(brace, end))
            for bm in re.finditer(r"\b([A-Za-z_]\w*)", cm.group(3)):
                if bm.group(1) not in ("public", "private", "protected",
                                       "virtual", "final"):
                    info.bases.append(bm.group(1))
            access = "private" if kind == "class" else "public"
            # track access-specifier regions
            marks = [(m.start(), m.group(1))
                     for m in self._ACCESS_RE.finditer(body)]
            # data members (access tracked by specifier position in body)
            off = 0
            cur_acc = "private" if kind == "class" else "public"
            for raw in body.split(";"):
                cstart, cend = off, off + len(raw)
                off = cend + 1
                for mpos, macc in marks:
                    if cstart <= mpos < cend:
                        cur_acc = macc
                sm = raw.strip()
                sm = re.sub(r"^[{}]+[ \t\r\n]*", "", sm).strip()
                sm = re.sub(r"^(?:public|private|protected)\s*:\s*",
                            "", sm).strip()
                if not sm or "(" in sm or "{" in sm or sm.endswith(":"):
                    continue
                dm2 = re.match(
                    r"^(?:[A-Za-z_][\w:]*[ \t*&]+)+?([A-Za-z_]\w*)"
                    r"(?:[ \t]*:[ \t]*\d+)?[ \t]*$", sm)
                if not dm2 or dm2.group(1) in _KEYWORDS:
                    continue
                info.members.append(ClassMember(
                    name=dm2.group(1), kind="data",
                    line=self.line_of_offset(brace + 1 + cstart),
                    access=cur_acc))
            # member functions
            for fm in self._MEMBER_FN_RE.finditer(body):
                fname = fm.group("name")
                if fname in _KEYWORDS:
                    continue
                if "(" not in fm.group(0).split("(")[0]:
                    pass
                acc = access
                for mpos, macc in marks:
                    if mpos < fm.start():
                        acc = macc
                tail = fm.group("tail") or ""
                m = ClassMember(
                    name=fname, kind="function", access=acc,
                    line=self.line_of_offset(brace + 1 + fm.start()),
                    is_virtual=bool(fm.group("virt")),
                    is_explicit=bool(fm.group("expl")),
                    is_pure=("= 0" in (fm.group("end") or "") or
                             re.search(r"=[ \t]*0\b", fm.group(0)) is not None),
                    is_override="override" in tail,
                    type_text=(fm.group("ret") or "").strip(),
                )
                info.members.append(m)
            self.classes.append(info)

    # ---------------- statement stream ----------------
    def statements(self, fn: Function) -> List[Statement]:
        if not fn.body_offsets[1]:
            return []
        body = self.text[fn.body_offsets[0] + 1:fn.body_offsets[1]]
        base = fn.body_offsets[0] + 1
        out: List[Statement] = []
        depth = 0
        start = 0
        for i, ch in enumerate(body):
            if ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            elif ch == ";" and depth == 0:
                seg = body[start:i].strip()
                if seg:
                    out.append(self._classify_statement(
                        seg, self.line_of_offset(base + start), base + start))
                start = i + 1
        tail = body[start:].strip()
        if tail:
            out.append(self._classify_statement(
                tail, self.line_of_offset(base + start), base + start))
        return out

    @staticmethod
    def _classify_statement(text: str, line: int, offset: int) -> Statement:
        first = text.split()[0] if text.split() else ""
        kinds = {"if": "if", "while": "while", "for": "for", "switch": "switch",
                 "return": "return", "goto": "goto", "break": "break",
                 "continue": "continue", "do": "do", "else": "else",
                 "case": "case", "default": "default", "typedef": "typedef"}
        return Statement(text, line, offset, kinds.get(first, "expr"))

    # ---------------- essential types ----------------
    def essential_type(self, expr: str) -> Optional[str]:
        e = expr.strip()
        if not e:
            return None
        if re.fullmatch(r"true|false", e):
            return ET_BOOLEAN
        if re.fullmatch(r"'(\\.|[^\\'])'", e):
            return ET_CHAR
        if re.fullmatch(r'"(?:[^"\\]|\\.)*"', e):
            return ET_POINTER
        nm = re.fullmatch(r"[A-Za-z_]\w*", e)
        if nm:
            name = nm.group(0)
            if name in self.enum_consts:
                return ET_ENUM
            d = self._lookup_decl(name)
            if d is not None:
                return self.essential_type_of_decl(d)
            return None
        lm = re.fullmatch(
            r"(?P<val>(?:0[xX][0-9a-fA-F]+|(?:\d+)?\.\d+(?:[eE][+-]?\d+)?|\d+))"
            r"(?P<suf>[uUlLfF]*)", e)
        if lm:
            val, suf = lm.group("val"), lm.group("suf").lower()
            if "." in val or "f" in suf or ("e" in val.lower() and "0x" not in val):
                return ET_FLOAT
            if "u" in suf:
                return ET_UNSIGNED
            return ET_SIGNED
        if e.startswith("&"):
            return ET_POINTER
        return None

    def _lookup_decl(self, name: str) -> Optional[Decl]:
        for d in self.block_decls:
            if d.name == name:
                return d
        for d in self.file_decls:
            if d.name == name:
                return d
        return None

    _QUAL_STRIP_RE = re.compile(
        r"\b(?:const|volatile|register|auto|inline|mutable|constexpr|"
        r"constinit|_Atomic|static|extern|thread_local|_Thread_local)\b")

    def essential_type_of_decl(self, d: Decl) -> Optional[str]:
        t = " ".join(d.type_text.replace("*", " * ").split())
        if "*" in t or "&" in t:
            return ET_POINTER
        if d.is_array:
            return ET_POINTER
        core = self._QUAL_STRIP_RE.sub(" ", t).strip()
        # resolve typedefs up to 3 levels
        seen = 0
        while core and seen < 3:
            if core.startswith(("struct", "union")):
                return ET_STRUCT
            if core.startswith("enum"):
                return ET_ENUM
            if core in _ESSENTIAL_BOOL:
                return ET_BOOLEAN
            if core in _ESSENTIAL_CHAR:
                return ET_CHAR
            if core in _ESSENTIAL_SIGNED:
                return ET_SIGNED
            if core in _ESSENTIAL_UNSIGNED:
                return ET_UNSIGNED
            if core in _ESSENTIAL_FLOAT:
                return ET_FLOAT
            if core == "void":
                return ET_VOID
            td = self.typedefs.get(core.split()[0])
            if td is None or not td.type_text or "-" in td.type_text:
                # "struct-def"/"enum-def"/"function-ptr" markers
                if td is not None:
                    if td.type_text == "function-ptr":
                        return ET_POINTER
                    if td.type_text.startswith("enum"):
                        return ET_ENUM
                    if td.type_text.startswith(("struct", "union")):
                        return ET_STRUCT
                return None
            core = " ".join(td.type_text.replace("*", " * ").split())
            if "*" in core or "&" in core:
                return ET_POINTER
            core = self._QUAL_STRIP_RE.sub(" ", core).strip()
            seen += 1
        return None

    # ---------------- identifier utilities ----------------
    def identifier_uses(self, name: str,
                        exclude_lines: Optional[Iterable[int]] = None) -> List[int]:
        out: List[int] = []
        decl_lines = {d.line for d in self.file_decls + self.block_decls
                      if d.name == name}
        decl_lines |= {t.line for t in self.typedefs.values() if t.name == name}
        decl_lines |= {t.line for t in self.tags.values() if t.name == name}
        decl_lines |= {m.line for m in self.macros.values() if m.name == name}
        if exclude_lines:
            decl_lines |= set(exclude_lines)
        pat = re.compile(r"\b%s\b" % re.escape(name))
        for off in (m.start() for m in pat.finditer(self.text)):
            ln = self.line_of_offset(off)
            if ln not in decl_lines:
                out.append(ln)
        return out

    def function_by_name(self, name: str) -> Optional[Function]:
        for f in self.functions:
            if f.name == name and f.is_definition:
                return f
        return None

    def enum_of_const(self, name: str) -> Optional[str]:
        """Enum tag owning constant `name`, if determinable."""
        for key, td in self.tags.items():
            if td.kind == "enum" and td.is_definition:
                if name in self.enum_consts:
                    return key
        return None


# --------------------------------------------------------------------------
# Project view — System-scope rule support (multi-TU aggregation)
# --------------------------------------------------------------------------
class ProjectIndex:
    """Aggregate of SourceIndex objects across the files of one analysis run.
    System-scope MISRA rules (5.1, 5.6..5.9, 8.3..8.7, 8.15) are decided
    here, honestly: only over the files actually provided."""

    def __init__(self, paths: Iterable[str]):
        self.files: List[SourceIndex] = []
        for p in paths:
            try:
                self.files.append(SourceIndex(p))
            except Exception:
                continue

    def _fn_decl(self, idx: SourceIndex, f: Function) -> Decl:
        return Decl(name=f.name, kind="func", type_text=f.ret_type,
                    line=f.line, storage=f.storage, qualifiers=f.qualifiers)

    def external_definitions(self) -> List[Tuple[SourceIndex, Decl]]:
        out = []
        for idx in self.files:
            for d in idx.file_decls:
                if "extern" not in d.storage and "static" not in d.storage:
                    out.append((idx, d))
            for f in idx.functions:
                if f.is_definition and "static" not in f.storage:
                    out.append((idx, self._fn_decl(idx, f)))
        return out

    def internal_definitions(self) -> List[Tuple[SourceIndex, Decl]]:
        out = []
        for idx in self.files:
            for d in idx.file_decls:
                if "static" in d.storage:
                    out.append((idx, d))
            for f in idx.functions:
                if f.is_definition and "static" in f.storage:
                    out.append((idx, self._fn_decl(idx, f)))
        return out
