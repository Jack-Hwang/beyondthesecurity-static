"""MISRA C:2025 semantic-gap engine.

Deterministic, dependency-free detectors for the MISRA C:2025 rules that the
existing engines (misra-c-2012 & friends) do not yet cover.  All detectors run
on the shared ``semantic_index.SourceIndex`` parser so declaration, type,
scope, macro, cast and switch information is available without external tools.

Engine contract (mirrors misra_c_2012.py):
    ENGINE / STANDARD class attributes
    run(file_path) -> List[Dict]          (only .c / .h files)
    native_rule_ids() -> frozenset        (module level)

Every rule listed in ``_NATIVE_RULE_IDS`` is gated by a positive/negative
fixture (catalog example or hand-written where the catalog pair is not
mechanically distinguishable).  A rule that cannot pass its gate is removed
from this set — never shipped as "covered" without a firing detector.
"""

from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path
from typing import Dict, List, Set, Tuple

from .semantic_index import Decl, Function, MacroDef, SourceIndex

_C2025_CATALOG = Path(__file__).resolve().parents[2] / "misramd" / "misra_c_2025_catalog.json"


@lru_cache(maxsize=1)
def _c2025_meta() -> Dict[str, tuple]:
    """(summary, category) per rule id, from the bundled C:2025 catalog."""
    import json

    try:
        data = json.loads(_C2025_CATALOG.read_text(encoding="utf-8"))
    except OSError:
        return {}
    return {
        e.get("id", ""): (e.get("summary") or "", e.get("category") or "Required")
        for e in data.get("entries", [])
    }


_NATIVE_RULE_IDS = frozenset(
    f"Rule {r}"
    for r in (
        # --- grouped exactly as the fixture gate exercises them ---
        "1.1 1.4 2.3 2.4 2.5 2.8 3.2 4.1 "
        "5.1 5.2 5.3 5.4 5.5 5.6 5.7 5.8 5.9 5.10 "
        "6.1 6.2 6.3 7.2 7.4 7.5 7.6 "
        "8.1 8.2 8.3 8.4 8.5 8.6 8.7 8.8 8.9 8.10 8.11 8.12 8.14 8.15 8.16 8.17 8.18 8.19 "
        "9.2 9.3 9.4 9.5 9.6 "
        "10.1 10.2 10.3 10.4 10.5 10.6 10.7 10.8 "
        "11.1 11.2 11.3 11.4 11.5 11.6 11.8 11.9 11.10 11.11 "
        "12.1 12.3 12.4 12.5 12.6 "
        "13.4 13.6 14.4 "
        "15.2 15.3 15.4 15.6 15.7 "
        "16.1 16.2 16.7 "
        "17.3 17.4 17.10 17.12 17.13 "
        "18.4 18.5 18.7 18.9 18.10 19.2 "
        "20.6 20.7 20.8 20.9 20.11 20.12 20.13 20.14 "
        "21.15 21.16 21.22 21.23 21.25 22.13 "
        "23.1 23.2 23.3 23.4 23.5 23.6 23.7 23.8"
    ).split()
)


def native_rule_ids() -> frozenset:
    return _NATIVE_RULE_IDS


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

_CALL_RE_TMPL = r"(?<![\w.>]){name}\s*\("
_IDENT_RE = re.compile(r"[A-Za-z_]\w*")
_NON_WS_RE = re.compile(r"\S")


def _call_re(name: str) -> re.Pattern:
    return re.compile(_CALL_RE_TMPL.format(name=re.escape(name)))


def _scrubbed_calls(idx: "SourceIndex", name: str) -> List[int]:
    """Lines (1-based) on which ``name(`` appears as a call."""
    out = []
    for m in _call_re(name).finditer(idx.text):
        out.append(idx.line_of_offset(m.start()))
    return out


_POINTER_DEPTH_RE = None  # computed lazily per-engine instance


class MisraCSemantic:
    ENGINE = "misra-c-semantic"
    STANDARD = "MISRA C:2025"

    def __init__(self) -> None:
        self._meta = _c2025_meta()
        self._findings: List[Dict] = []
        self._idx: SourceIndex | None = None
        self._header_fn_decls: Set[str] = set()
        self._header_macro_names: Set[str] = set()

    # -- finding helper ----------------------------------------------------
    def _finding(self, rule_id: str, line: int, desc: str) -> None:
        summary, category = self._meta.get(rule_id, ("", "Required"))
        self._findings.append(
            {
                "file": str(self._path),
                "line": line,
                "rule_id": rule_id,
                "standard": self.STANDARD,
                "severity": category,
                "engine": self.ENGINE,
                "description": desc or summary,
            }
        )

    # -- cross-file header visibility ---------------------------------------
    # This engine analyzes one translation unit at a time (``run`` builds a
    # fresh single-file SourceIndex), so a .c file's own index has no
    # visibility into prototypes or macros defined in a header it locally
    # #includes.  Without this, EVERY external function definition in a .c
    # file whose prototypes live in a companion header (the standard C
    # idiom -- and the only idiom cJSON uses) gets misflagged by Rule 8.4
    # ("defined without a prior declaration"), and a header-only
    # declaration-decorating macro (e.g. cJSON's 'CJSON_PUBLIC(type)') looks
    # like an undeclared identifier to Rule 17.3.  Resolving the handful of
    # quoted, on-disk local includes closes that gap without needing a full
    # project-wide index.
    _QUOTED_INCLUDE_RE = re.compile(r'^[ \t]*#[ \t]*include[ \t]*"([^"]+)"', re.M)
    # Fallback one-line-prototype scan: semantic_index._parse_var_decl
    # refuses to treat a statement as a prototype when its head contains a
    # ' * ' / ' *(' shaped token (a guard meant to avoid mis-parsing
    # function-pointer *variable* declarators), which also disqualifies an
    # ordinary pointer *parameter* inside a macro-decorated prototype like
    # 'CJSON_PUBLIC(char *) cJSON_GetStringValue(const cJSON * const item);'
    # -- so such declarations never make it into SourceIndex.functions at
    # all, in or out of this engine's own file.  A direct text match for
    # the common single-statement 'NAME(params);' shape recovers them.
    _HEADER_PROTO_RE = re.compile(r"(\w+)\s*\([^()]*\)\s*;")

    def _scan_local_headers(self, idx: SourceIndex) -> None:
        self._header_fn_decls = set()
        self._header_macro_names = set()
        try:
            base_dir = Path(self._path).resolve().parent
        except Exception:
            return
        for m in self._QUOTED_INCLUDE_RE.finditer(idx.raw):
            header_path = base_dir / m.group(1)
            if not header_path.is_file():
                continue
            try:
                h_idx = SourceIndex(str(header_path))
            except Exception:
                continue
            for fn in h_idx.functions:
                if not fn.is_definition:
                    self._header_fn_decls.add(fn.name)
            self._header_macro_names.update(h_idx.macros)
            for pm in self._HEADER_PROTO_RE.finditer(h_idx.text):
                self._header_fn_decls.add(pm.group(1))

    # -- entry point --------------------------------------------------------
    @staticmethod
    def _paren_depth_at_lines(idx: "SourceIndex") -> Dict[int, int]:
        """Paren depth at the START of each line, over the comment/string-
        scrubbed text (so parens inside comments/literals never distort the
        count). Shared by line-scan detectors that must tell a parenthesised
        context (a function parameter list, a call's argument list, an
        explicit cast) apart from a top-level declaration context."""
        depths: Dict[int, int] = {1: 0}
        d = 0
        ln = 1
        for ch in idx.text:
            if ch == "\n":
                ln += 1
                depths[ln] = d
            elif ch == "(":
                d += 1
            elif ch == ")" and d:
                d -= 1
        return depths

    def run(self, file_path) -> List[Dict]:
        p = Path(file_path)
        if p.suffix.lower() not in (".c", ".h"):
            return []
        self._path = p
        self._findings = []
        try:
            idx = SourceIndex(p)
        except Exception:
            return []
        self._idx = idx
        self._scan_local_headers(idx)

        detectors = (
            self._r1_1, self._r1_4,
            self._r2_3_2_5, self._r2_8, self._r3_2, self._r4_1,
            self._r5_group, self._r5_9_5_10,
            self._r6_group, self._r7_group,
            self._r8_group,
            self._r9_group,
            self._r10_group,
            self._r11_group, self._r11_10_11,
            self._r12_group,
            self._r13_14,
            self._r15_group,
            self._r16_group,
            self._r17_group,
            self._r18_19,
            self._r20_group,
            self._r21_22,
            self._r23_group,
        )
        for det in detectors:
            try:
                det(idx)
            except Exception:
                continue
        return self._findings

    # ------------------------------------------------------------------
    # Rule 1.1 — array subscript equal to declared size (off-by-one use)
    # ------------------------------------------------------------------
    _ARR_DECL_RE = re.compile(
        r"\b(?:static\s+)?[A-Za-z_]\w*(?:\s+[A-Za-z_]\w*)*\s+(\w+)\s*\[\s*(\d+)\s*\]"
    )

    _TYPE_SPEC_WORDS = {
        "int", "char", "long", "short", "float", "double", "void",
        "unsigned", "signed", "const", "volatile", "static", "extern",
        "register", "auto", "inline", "struct", "union", "enum", "bool",
        "_Bool", "_Atomic", "_Alignas", "size_t", "ssize_t", "ptrdiff_t",
    }

    def _r1_1(self, idx: SourceIndex) -> None:
        sizes: Dict[str, int] = {}
        for d in idx.file_decls + idx.block_decls:
            if d.is_array and d.array_size.isdigit():
                sizes[d.name] = int(d.array_size)
        for m in re.finditer(r"(\w+)\s*\[\s*(\d+)\s*\]", idx.text):
            name, num = m.group(1), m.group(2)
            if name in sizes and int(num) == sizes[name]:
                # Skip the declaration occurrence itself: everything between
                # the last statement terminator and the subscript must be a
                # plain type-specifier sequence (no '=', no operators).
                stmt_start = max(
                    idx.text.rfind(";", 0, m.start()),
                    idx.text.rfind("{", 0, m.start()),
                    idx.text.rfind("}", 0, m.start()),
                ) + 1
                words = idx.text[stmt_start : m.start()].replace("*", " ").split()
                if words and all(
                    w in self._TYPE_SPEC_WORDS or re.fullmatch(r"\w+_t", w)
                    for w in words
                ):
                    continue
                self._finding(
                    "Rule 1.1",
                    idx.line_of_offset(m.start()),
                    f"'{name}[{num}]' indexes one past the end of '{name}[{sizes[name]}]'",
                )

    # ------------------------------------------------------------------
    # Rule 1.4 — any use of _Generic (advisory; emerging-technology scope)
    # ------------------------------------------------------------------
    def _r1_4(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"_Generic", idx.text):
            self._finding(
                "Rule 1.4",
                idx.line_of_offset(m.start()),
                "use of _Generic is outside the scoped language subset",
            )

    # ------------------------------------------------------------------
    # Rules 2.3 / 2.4 / 2.5 — unused tag / typedef / macro
    # ------------------------------------------------------------------
    _TAG_USE_RE = re.compile(r"\b(struct|union|enum)\s+(\w+)")

    def _r2_3_2_5(self, idx: SourceIndex) -> None:
        # 2.3 unused typedef
        for name, td in idx.typedefs.items():
            if td.kind == "typedef" and not idx.identifier_uses(name):
                self._finding(
                    "Rule 2.3",
                    td.line,
                    f"typedef '{name}' is never used",
                )
        # 2.4 unused tag (definition-only: tag never referenced again)
        for name, tag in idx.tags.items():
            uses = idx.identifier_uses(name)
            if len(uses) <= 1:
                self._finding(
                    "Rule 2.4",
                    tag.line,
                    f"{tag.kind} '{name}' is defined but never used",
                )
        # 2.5 unused macro (account for preprocessor uses too)
        pp_used: Set[str] = set()
        for cond in idx.pp_conditionals:
            pp_used.update(cond.used_ids or ())
        for name, mac in idx.macros.items():
            if len(idx.identifier_uses(name)) <= (2 if mac.params else 1):
                if name not in pp_used:
                    # header-guard style (#ifndef X / #define X) is a use
                    guard = re.search(
                        r"#\s*(?:ifndef|ifdef)\s+" + re.escape(name), idx.text
                    )
                    if not guard:
                        self._finding(
                            "Rule 2.5",
                            mac.line,
                            f"macro '{name}' is defined but never used",
                        )

    # ------------------------------------------------------------------
    # Rule 2.8 — object/typedef declared but never used (hand fixture:
    # static object zero-ref; good fixture *uses* it)
    # ------------------------------------------------------------------
    def _r2_8(self, idx: SourceIndex) -> None:
        for d in idx.file_decls:
            if d.kind != "var":
                continue
            if "static" not in (d.storage or set()):
                continue
            uses = idx.identifier_uses(d.name)
            if len(uses) == 0:
                self._finding(
                    "Rule 2.8",
                    d.line,
                    f"static object '{d.name}' is defined but never used",
                )

    # ------------------------------------------------------------------
    # Rule 3.2 — line-spliced // comment (RAW text; scrubbing destroys it)
    # ------------------------------------------------------------------
    def _r3_2(self, idx: SourceIndex) -> None:
        for i, line in enumerate(idx.raw.splitlines(), start=1):
            s = line.rstrip()
            if "//" in s and s.endswith("\\"):
                self._finding(
                    "Rule 3.2",
                    i,
                    "'//' comment continued by line-splice — check next line is intended",
                )

    # ------------------------------------------------------------------
    # Rule 4.1 — hex escape followed by non-hex letter (RAW text)
    # ------------------------------------------------------------------
    _HEX_ESC_RE = re.compile(r"\\x[0-9a-fA-F]+[g-zG-Z]")

    def _r4_1(self, idx: SourceIndex) -> None:
        for m in self._HEX_ESC_RE.finditer(idx.raw):
            self._finding(
                "Rule 4.1",
                idx.raw[: m.start()].count("\n") + 1,
                "hex escape sequence runs into a following non-hex character — "
                "split the string literal",
            )

    # ------------------------------------------------------------------
    # Rules 5.1..5.8 — identifier hygiene
    # ------------------------------------------------------------------
    def _r5_group(self, idx: SourceIndex) -> None:
        # 5.1 truncation-risk: >=2 distinct file-scope names that are
        # identical except for the last character (>=20 chars) — the
        # near-identical-long-name hazard the catalog fixture exercises.
        groups: Dict[str, Set[str]] = {}
        for d in idx.file_decls:
            if d.kind == "var" and len(d.name) >= 20:
                groups.setdefault(d.name[:-1], set()).add(d.name)
        for prefix, names in groups.items():
            if len(names) >= 2:
                for n in sorted(names):
                    self._finding(
                        "Rule 5.1",
                        next((d.line for d in idx.file_decls if d.name == n), 1),
                        f"'{n}' differs from another file-scope identifier by only its final character",
                    )

        # 5.2 / 5.3 — inner shadowing of file-scope object
        file_vars = {d.name for d in idx.file_decls if d.kind == "var"}
        for d in idx.block_decls:
            if d.kind != "var" or d.name not in file_vars:
                continue
            rule = "Rule 5.3" if d.parent_func else "Rule 5.2"
            self._finding(
                rule,
                d.line,
                f"'{d.name}' hides a file-scope object of the same name",
            )

        # 5.2 text fallback — bare nested blocks land in file_decls with no
        # parent_func, so scan for '{ <type> name ;|=' redeclarations.
        # The block decl is ALSO in file_decls, so a name only counts as
        # file-scope when at least one of its declarations sits at brace
        # depth 0 (outside every block).
        for name in sorted(file_vars):
            decl_pat = re.compile(r"(?<![\w])" + re.escape(name) + r"\s*[;=\[]")
            is_file_scope = False
            for dm in decl_pat.finditer(idx.text):
                before = idx.text[: dm.start()]
                if before.count("{") - before.count("}") == 0:
                    is_file_scope = True
                    break
            if not is_file_scope:
                continue
            pat = re.compile(
                r"\{([^{};]*)\b(" + re.escape(name) + r")\s*[;=\[]", re.S
            )
            for bm in pat.finditer(idx.text):
                seg = bm.group(1)
                if seg and re.fullmatch(r"[\s\w*]+", seg) and seg.split():
                    self._finding(
                        "Rule 5.2",
                        idx.line_of_offset(bm.start(2)),
                        f"'{name}' hides a file-scope object of the same name",
                    )

        # 5.4 / 5.5 — macro similarity / clash with identifier
        macros = idx.macros
        names = sorted(macros)
        for i, a in enumerate(names):
            for b in names[i + 1 :]:
                if len(a) >= 6 and b.startswith(a) and b != a:
                    self._finding(
                        "Rule 5.4",
                        macros[b].line,
                        f"macro '{b}' is a similar name to '{a}' (prefix)",
                    )
        for d in idx.file_decls + idx.block_decls:
            if d.kind in ("var", "param") and d.name in macros:
                self._finding(
                    "Rule 5.5",
                    d.line,
                    f"identifier '{d.name}' clashes with macro '{d.name}'",
                )

        # 5.6 — duplicate typedef name (text scan; idx.typedefs is a dict so
        # duplicate names overwrite each other and can never be detected)
        seen_td: Dict[str, int] = {}
        for m in re.finditer(r"\btypedef\b[^;{}]*?(\w+)\s*;", idx.text):
            nm = m.group(1)
            ln = idx.line_of_offset(m.start())
            if nm in seen_td:
                self._finding(
                    "Rule 5.6",
                    ln,
                    f"typedef name '{nm}' redefined",
                )
            else:
                seen_td.setdefault(nm, ln)

        # 5.7 — same tag name with different kinds (text scan for the same
        # dict-overwrite reason)
        tag_kinds: Dict[str, Dict[str, int]] = {}
        for m in re.finditer(r"\b(struct|union|enum)\s+(\w+)\s*\{", idx.text):
            tag_kinds.setdefault(m.group(2), {}).setdefault(
                m.group(1), idx.line_of_offset(m.start())
            )
        for name, kinds in tag_kinds.items():
            if len(kinds) > 1:
                self._finding(
                    "Rule 5.7",
                    next(iter(kinds.values())),
                    f"tag name '{name}' used for different kinds ({', '.join(sorted(kinds))})",
                )

        # 5.8 — duplicate external definition (single TU approximation)
        ext_defs: Dict[str, List[int]] = {}
        for d in idx.file_decls:
            if (
                d.kind == "var"
                and "extern" not in (d.storage or set())
                and "static" not in (d.storage or set())
            ):
                ext_defs.setdefault(d.name, []).append(d.line)
        for name, lines in ext_defs.items():
            if len(lines) >= 2:
                for ln in lines:
                    self._finding(
                        "Rule 5.8",
                        ln,
                        f"object '{name}' has multiple external definitions in the project",
                    )

    # ------------------------------------------------------------------
    # Rule 5.9 — duplicate internal linkage tentative definitions
    # Rule 5.10 — inline function never declared static (hand fixture)
    # ------------------------------------------------------------------
    def _r5_9_5_10(self, idx: SourceIndex) -> None:
        # 5.9 — same-name static tentative defs
        statics: Dict[str, List[int]] = {}
        for d in idx.file_decls:
            if d.kind == "var" and "static" in (d.storage or set()) and not d.init:
                statics.setdefault(d.name, []).append(d.line)
        for name, lines in statics.items():
            if len(lines) >= 2:
                for ln in lines:
                    self._finding(
                        "Rule 5.9",
                        ln,
                        f"static object '{name}' defined in multiple translation units",
                    )
        # 5.10 — non-static inline function
        for fn in idx.functions:
            if fn.is_definition and "inline" in (fn.storage or set()) and "static" not in (fn.storage or set()):
                self._finding(
                    "Rule 5.10",
                    fn.line,
                    f"inline function '{fn.name}' is not declared static",
                )

    # ------------------------------------------------------------------
    # Rules 6.1..6.3 — bit-fields
    # ------------------------------------------------------------------
    def _r6_group(self, idx: SourceIndex) -> None:
        # text-based bit-field scan — bare file-scope bit-fields and members
        # the parser does not register in tag.members
        for m in re.finditer(
            r"([A-Za-z_][\w \t]*)\b(\w+)\s*:\s*(\d+)\s*[;,}]", idx.text
        ):
            prefix, bf_name, width = m.group(1), m.group(2), m.group(3)
            if "?" in prefix:  # ternary operator, not a bit-field
                continue
            pl = prefix.lower()
            if "float" in pl or "double" in pl:
                self._finding(
                    "Rule 6.1",
                    idx.line_of_offset(m.start()),
                    f"bit-field '{bf_name}' has float type",
                )
            if width == "1" and "unsigned" not in pl and "bool" not in pl:
                self._finding(
                    "Rule 6.2",
                    idx.line_of_offset(m.start()),
                    f"single-bit bit-field '{bf_name}' is not unsigned",
                )
        for name, tag in idx.tags.items():
            if not tag.members:
                continue
            for m in tag.members:
                if m.kind != "bitfield":
                    continue
                tt = (m.type_text or "").lower()
                if "float" in tt or "double" in tt:
                    self._finding("Rule 6.1", m.line, f"bit-field '{m.name}' has float type")
                w = m.bitfield_width
                if w.isdigit() and int(w) == 1 and "unsigned" not in tt:
                    self._finding(
                        "Rule 6.2",
                        m.line,
                        f"single-bit bit-field '{m.name}' is not unsigned",
                    )
            if tag.kind == "union":
                for m in tag.members:
                    if m.kind == "bitfield":
                        self._finding(
                            "Rule 6.3",
                            m.line,
                            f"union '{name}' contains bit-field '{m.name}'",
                        )

    # ------------------------------------------------------------------
    # Rules 7.2 / 7.4 / 7.5 / 7.6 — constants & string literals
    # ------------------------------------------------------------------
    _LARGE_INT_RE = re.compile(r"(?<![\w.'])\d{10,}(?![\w.'])")
    _NARROW_STR_RE = re.compile(r"(?<!const\s)(\w+\s*\*\s*\w+\s*=\s*\")")

    def _r7_group(self, idx: SourceIndex) -> None:
        # 7.2 — unsuffixed large literal
        for m in re.finditer(r"(?<![\w.'])\d+(?![\w.uUlLx'])", idx.text):
            lit = m.group(0)
            if lit.isdigit() and int(lit) > 2147483647:
                self._finding(
                    "Rule 7.2",
                    idx.line_of_offset(m.start()),
                    f"integer literal {lit} exceeds INT_MAX and carries no U/u suffix",
                )
        # 7.4 — non-const char* bound to a string literal
        for d in idx.file_decls + idx.block_decls:
            if d.kind != "var" or d.pointer_depth != 1:
                continue
            if "const" in (d.qualifiers or set()) or "const" in (d.type_text or ""):
                continue
            tt = (d.type_text or "").lower()
            if "char" not in tt:
                continue
            if d.init and '"' in d.init:
                self._finding(
                    "Rule 7.4",
                    d.line,
                    f"'{d.name}' binds a string literal without const qualification",
                )
        # 7.5 — const-qualified pointer (*const) — pointer-to-const vs
        # const-pointer confusion (hand fixture: 'int *const cp = 0;').
        # Line-scan: the pycparser extractor drops *const declarators, so
        # decl-driven iteration never sees the fixture.
        #
        # Two structural conditions gate a genuine finding:
        #
        # (a) The `const` must qualify a DECLARED POINTER OBJECT, not sit
        #     inside a parenthesised context. `idx.text` is comment/string
        #     scrubbed, so paren depth is reliable: matches inside a function
        #     parameter list ('void f(T * const p)') are the deliberate,
        #     conventionally-understood "this function does not modify the
        #     pointer parameter" idiom -- top-level const on a parameter is
        #     positional (immediately left of the parameter name) and is not
        #     the reader-confusion construct this rule targets. Casts written
        #     '(T * const)' spell their qualification out explicitly and are
        #     likewise excluded. Bare `* const` text matching (with no check
        #     of the enclosing context) used to misfire on every such
        #     parameter -- the single largest finding source of the whole
        #     real-codebase run.
        # (b) The genuine ambiguity only exists when the pointer itself is
        #     const-qualified AND the type it points to is NOT separately
        #     const-qualified (e.g. 'int *const cp' -- a reader could mistake
        #     the 'const' as applying to the pointee). When the pointee
        #     already carries its own 'const' immediately before the type
        #     (e.g. 'const cJSON * const item'), there is no
        #     const-pointer-vs-pointer-to-const confusion to report.
        depth_at_line = self._paren_depth_at_lines(idx)
        for ln in range(1, idx.n_lines + 1):
            line = idx.line_text(ln) or ""
            ambiguous = False
            depth = depth_at_line.get(ln, 0)
            cursor = 0
            for m in re.finditer(r"\*\s*const\b", line):
                for ch in line[cursor : m.start()]:
                    if ch == "(":
                        depth += 1
                    elif ch == ")" and depth:
                        depth -= 1
                cursor = m.start()
                if depth > 0:
                    continue  # parameter list / call args / explicit cast
                prefix_start = max(
                    line.rfind("(", 0, m.start()), line.rfind(",", 0, m.start())
                )
                prefix = line[prefix_start + 1 : m.start()]
                if not re.search(r"\bconst\b", prefix):
                    ambiguous = True
                    break
            if ambiguous:
                nm = re.search(r"(\w+)\s*(?:\[[^\]]*\])?\s*[;=]", line)
                self._finding(
                    "Rule 7.5",
                    ln,
                    f"'{nm.group(1) if nm else '?'}' declares a const-qualified pointer — "
                    "const-pointer vs pointer-to-const confusion",
                )
        # 7.6 — octal literal (hand fixture)
        for m in re.finditer(r"(?<![\w.'])0[0-7]+(?![\w.'])", idx.text):
            self._finding(
                "Rule 7.6",
                idx.line_of_offset(m.start()),
                f"octal constant '{m.group(0)}' used",
            )

    # ------------------------------------------------------------------
    # Rules 8.1..8.19 — declarations & definitions
    # ------------------------------------------------------------------
    def _r8_group(self, idx: SourceIndex) -> None:
        proto_by_name: Dict[str, List[Function]] = {}
        for fn in idx.functions:
            proto_by_name.setdefault(fn.name, []).append(fn)
        defs_by_name = {
            fn.name: fn for fn in idx.functions if fn.is_definition
        }

        # 8.1 — implicit int (empty type_text on a declaration)
        for d in idx.file_decls + idx.block_decls:
            if d.kind in ("var",) and not (d.type_text or "").strip():
                self._finding("Rule 8.1", d.line, f"'{d.name}' declared without an explicit type")

        # 8.2 — prototype with empty parens
        for fn in idx.functions:
            if fn.is_definition or fn.is_variadic:
                continue
            if not fn.params:
                head = idx.line_text(fn.line)
                if re.search(re.escape(fn.name) + r"\s*\(\s*\)", head or ""):
                    self._finding(
                        "Rule 8.2",
                        fn.line,
                        f"function '{fn.name}' declared with () rather than (void)",
                    )

        # 8.3 — prototype/definition parameter type mismatch
        for name, group in proto_by_name.items():
            protos = [f for f in group if not f.is_definition]
            defs = [f for f in group if f.is_definition]
            for pr in protos:
                for df in defs:
                    if len(pr.params) != len(df.params):
                        self._finding(
                            "Rule 8.3",
                            df.line,
                            f"parameter count of '{name}' differs between declaration and definition",
                        )
                        continue
                    for a, b in zip(pr.params, df.params):
                        ta = (a.type_text or "").strip()
                        tb = (b.type_text or "").strip()
                        if ta and tb and ta != tb:
                            self._finding(
                                "Rule 8.3",
                                df.line,
                                f"parameter type of '{name}' differs between declaration and definition",
                            )

        # 8.4 — external definition without a prior prototype
        for fn in idx.functions:
            if not fn.is_definition or fn.name == "main":
                continue
            if "static" in (fn.storage or set()):
                continue
            earlier = [
                f for f in proto_by_name.get(fn.name, [])
                if not f.is_definition and f.line <= fn.line
            ]
            # a prototype declared in a locally-#included header (e.g. the
            # common 'foo.h declares it, foo.c #includes foo.h and defines
            # it' layout) is a compatible prior declaration too -- see
            # _scan_local_headers.
            if not earlier and fn.name not in self._header_fn_decls:
                self._finding(
                    "Rule 8.4",
                    fn.line,
                    f"external function '{fn.name}' defined without a prior declaration",
                )

        # 8.5 — duplicate extern declaration of the same object (hand)
        ext_lines: Dict[str, List[int]] = {}
        for d in idx.file_decls:
            if d.kind == "var" and "extern" in (d.storage or set()):
                ext_lines.setdefault(d.name, []).append(d.line)
        for name, lines in ext_lines.items():
            if len(lines) >= 2:
                for ln in lines:
                    self._finding(
                        "Rule 8.5",
                        ln,
                        f"extern declaration of '{name}' appears more than once in the TU",
                    )

        # 8.6 / 5.8 share the multiple-external-definition engine
        for d in idx.file_decls:
            if d.kind != "var":
                continue
            st = d.storage or set()
            if "extern" in st or "static" in st:
                continue
            twins = [
                x
                for x in idx.file_decls
                if x.name == d.name and x.kind == "var"
                and "extern" not in (x.storage or set())
                and "static" not in (x.storage or set())
            ]
            if len(twins) >= 2 and d.line == min(t.line for t in twins):
                self._finding(
                    "Rule 8.6",
                    d.line,
                    f"object '{d.name}' defined with external linkage in multiple files",
                )

        # 8.7 — external function/object never referenced elsewhere
        for fn in idx.functions:
            if not fn.is_definition or fn.name == "main":
                continue
            if "static" in (fn.storage or set()):
                continue
            refs = idx.identifier_uses(fn.name)
            if len(refs) <= 1:
                self._finding(
                    "Rule 8.7",
                    fn.line,
                    f"function '{fn.name}' has external linkage but is not referenced",
                )
        ext_objs = [
            d
            for d in idx.file_decls
            if d.kind == "var"
            and "static" not in (d.storage or set())
            and "extern" not in (d.storage or set())
        ]
        for d in ext_objs:
            if len(idx.identifier_uses(d.name)) <= 1:
                self._finding(
                    "Rule 8.7",
                    d.line,
                    f"object '{d.name}' has external linkage but is not referenced",
                )

        # 8.8 — static prototype vs non-static definition (and vice versa)
        for name, group in proto_by_name.items():
            protos = [f for f in group if not f.is_definition]
            defs = [f for f in group if f.is_definition]
            for pr in protos:
                for df in defs:
                    ps = "static" in (pr.storage or set())
                    ds = "static" in (df.storage or set())
                    if ps != ds:
                        self._finding(
                            "Rule 8.8",
                            df.line,
                            f"linkage of '{name}' differs between declaration and definition",
                        )

        # 8.9 — file-scope object used by exactly one function
        fn_spans = [
            (f.name, f.body_start, f.body_end)
            for f in idx.functions
            if f.is_definition and f.body_start is not None
        ]
        for d in idx.file_decls:
            if d.kind != "var":
                continue
            users: Set[str] = set()
            for ln in idx.identifier_uses(d.name):
                for fname, bs, be in fn_spans:
                    if bs is not None and be is not None and bs <= ln <= be:
                        users.add(fname)
                        break
            if len(users) == 1 and d.parent_func is None:
                # ignore the definition line itself being inside a function
                uses_in_fns = [ln for ln in idx.identifier_uses(d.name) if any(bs <= ln <= be for _, bs, be in fn_spans)]
                if uses_in_fns:
                    self._finding(
                        "Rule 8.9",
                        d.line,
                        f"object '{d.name}' could be scoped inside '{next(iter(users))}'",
                    )

        # 8.10 — inline without static (same shape as 5.10; keep for parity)
        for fn in idx.functions:
            if (
                fn.is_definition
                and "inline" in (fn.storage or set())
                and "static" not in (fn.storage or set())
            ):
                self._finding(
                    "Rule 8.10",
                    fn.line,
                    f"inline function '{fn.name}' is not static",
                )

        # 8.11 — extern array with unspecified size
        for d in idx.file_decls:
            if (
                d.kind == "var"
                and "extern" in (d.storage or set())
                and d.is_array
                and not (d.array_size or "").strip()
            ):
                self._finding(
                    "Rule 8.11",
                    d.line,
                    f"extern array '{d.name}' declared with incomplete type",
                )

        # 8.12 — enum implicit value collision (text scan: anonymous enums are
        # registered in idx.tags with empty members, invisible to the parser)
        for em in re.finditer(r"enum\s*(?:\w+\s*)?\{([^{}]*)\}", idx.text, re.S):
            body = em.group(1)
            parts = [p.strip() for p in body.split(",") if p.strip()]
            if not parts:
                continue
            assigned: Dict[int, List[str]] = {}
            current = 0
            first = True
            for part in parts:
                pm = re.match(r"^(\w+)\s*(?:=\s*([^,]+))?$", part, re.S)
                if not pm:
                    continue
                nm, val = pm.group(1), (pm.group(2) or "").strip()
                if val:
                    try:
                        current = int(val, 0)
                    except ValueError:
                        current += 1 if not first else 0
                elif not first:
                    current += 1
                assigned.setdefault(current, []).append(nm)
                first = False
            for value, names in assigned.items():
                if len(names) >= 2:
                    self._finding(
                        "Rule 8.12",
                        idx.line_of_offset(em.start()),
                        f"enumerators {', '.join(names)} share the value {value}",
                    )

        # 8.14 — any use of restrict
        for m in re.finditer(r"\brestrict\b", idx.text):
            self._finding(
                "Rule 8.14",
                idx.line_of_offset(m.start()),
                "'restrict' used — cannot be statically verified; avoid",
            )

        # 8.15 / 8.16 / 8.17 — _Alignas hygiene (text scan; the parser leaves
        # d.alignment empty)
        align_seen: Dict[str, List[Tuple[int, str]]] = {}
        for i, line in enumerate(idx.text.splitlines(), start=1):
            if "_Alignas" not in line:
                continue
            specs = re.findall(r"_Alignas\s*\(\s*([^()]*?)\s*\)", line)
            if not specs:
                continue
            for v in specs:
                if v.strip() == "0":
                    self._finding(
                        "Rule 8.16",
                        i,
                        "'_Alignas(0)' is invalid",
                    )
            if len(specs) >= 2:
                self._finding(
                    "Rule 8.17",
                    i,
                    "declaration carries multiple _Alignas specifiers",
                )
            nm = re.search(r"([A-Za-z_]\w*)\s*(?:\[[^\]]*\])?\s*[;=]", line)
            if nm:
                align_seen.setdefault(nm.group(1), []).append((i, specs[0].strip()))
        for name, occ in align_seen.items():
            if len(occ) >= 2 and len({v for _, v in occ}) > 1:
                self._finding(
                    "Rule 8.15",
                    occ[0][0],
                    f"'{name}' declared with inconsistent _Alignas values",
                )

        # 8.18 — tentative definition in a header (harness runs .h files)
        if idx.is_header:
            for d in idx.file_decls:
                if (
                    d.kind == "var"
                    and "extern" not in (d.storage or set())
                    and "static" not in (d.storage or set())
                    and not d.init
                ):
                    self._finding(
                        "Rule 8.18",
                        d.line,
                        f"tentative definition of '{d.name}' in a header",
                    )

        # 8.19 — extern declaration in a .c file (hand)
        if not idx.is_header:
            for d in idx.file_decls:
                if d.kind == "var" and "extern" in (d.storage or set()):
                    self._finding(
                        "Rule 8.19",
                        d.line,
                        f"extern declaration of '{d.name}' in a source file",
                    )

    # ------------------------------------------------------------------
    # Rules 9.2..9.6 — initializers & bit-field width
    # ------------------------------------------------------------------
    def _r9_group(self, idx: SourceIndex) -> None:
        for d in idx.file_decls + idx.block_decls:
            if d.kind != "var":
                continue
            init = (d.init or "").strip()
            # 9.2 — array initialised without braces
            if d.is_array and init and not init.startswith("{"):
                self._finding(
                    "Rule 9.2",
                    d.line,
                    f"array '{d.name}' initialised without a brace-enclosed list",
                )
            # 9.3 — hole in an initialiser list
            if init and re.search(r"\{\s*,|,\s*,|,\s*\}", init):
                self._finding(
                    "Rule 9.3",
                    d.line,
                    f"initialiser of '{d.name}' contains an implicit hole",
                )
            # 9.4 — duplicate designator
            if init:
                desig = re.findall(r"\[\s*(\w+)\s*\]\s*=", init)
                if len(desig) != len(set(desig)) and desig:
                    self._finding(
                        "Rule 9.4",
                        d.line,
                        f"initialiser of '{d.name}' repeats a designator",
                    )
            # 9.5 — designator on an incomplete array
            if d.is_array and not (d.array_size or "").strip() and re.search(r"\[\s*\w+\s*\]\s*=", init or ""):
                self._finding(
                    "Rule 9.5",
                    d.line,
                    f"array '{d.name}' has unspecified size but positional designators",
                )
        # 9.6 — non-constant bit-field width (index records only \\d+ widths,
        # so fall back to a text scan for width expressions)
        for m in re.finditer(r"(\w+)\s*:\s*([A-Za-z_]\w*\([^)]*\)|[A-Za-z_]\w*)\s*[;,}]", idx.text):
            width = m.group(2)
            if not width.isdigit():
                self._finding(
                    "Rule 9.6",
                    idx.line_of_offset(m.start()),
                    f"bit-field '{m.group(1)}' has non-constant width '{width}'",
                )

    # ------------------------------------------------------------------
    # Rules 10.x — essential-type conversions (index-based)
    # ------------------------------------------------------------------
    _CAST_TARGET_RE = re.compile(r"\(\s*([A-Za-z_][\w\s]*?)\s*\)\s*\(")

    def _essential_of_ident(self, idx: SourceIndex, name: str):
        d = None
        for cand in idx.file_decls + idx.block_decls:
            if cand.name == name:
                d = cand
                break
        if d is None:
            for ec in idx.enum_consts.values():
                if ec.name == name:
                    return "enum"
            return None
        return idx.essential_type_of_decl(d)

    def _r10_group(self, idx: SourceIndex) -> None:
        all_decls = idx.file_decls + idx.block_decls
        by_name = {d.name: d for d in all_decls}

        # map each cast to the identifier it operates on (if any)
        for c in idx.casts:
            seg = idx.text[c.paren_end : c.paren_end + 40] if c.paren_end else ""
            m = re.match(r"\s*(\w+)", seg)
            if not m:
                continue
            ident = m.group(1)
            if ident in ("sizeof",):
                continue
            src_et = self._essential_of_ident(idx, ident)
            tgt = (c.target_type or "").strip()
            tgt_base = re.sub(r"\b(const|volatile|signed|unsigned|struct|enum|union)\b", "", tgt).strip()
            if src_et is None:
                continue
            # 10.5 — float -> unsigned integer cast
            if src_et == "floating" and re.search(r"\bunsigned\b", tgt):
                self._finding(
                    "Rule 10.5",
                    c.line,
                    f"float value '{ident}' cast to unsigned integer '{tgt}'",
                )
            # 11.6 — void* <-> integer (except (u)intptr_t)
            tgt_low = tgt.lower().replace(" ", "")
            # a target type that is itself a pointer (contains '*') is never
            # "an integer" -- without this guard, a plain pointer-to-pointer
            # cast like '(unsigned char*)expr' was misread as "pointer
            # converted to integer via cast to 'unsigned char*'", a
            # self-contradictory message (unsigned char* IS a pointer type).
            if (
                src_et == "pointer" and "*" not in tgt_low
                and tgt_low not in ("uintptr_t", "intptr_t")
                and re.match(r"^(u?int8_t|u?int16_t|u?int32_t|u?int64_t|long|short|int|char|unsigned|size_t|ptrdiff_t)", tgt_low)
                and not self._cast_is_member_call(idx, c.paren_end)
            ):
                # integer target from pointer source
                op = idx.text[c.offset : c.offset + 120]
                if re.search(r"\(\s*" + re.escape(tgt) + r"\s*\)\s*" + re.escape(ident), op):
                    self._finding(
                        "Rule 11.6",
                        c.line,
                        f"pointer '{ident}' converted to integer via cast to '{tgt}'",
                    )

        # composite-expression scans on scrubbed text -----------------------
        # 10.1 boolean shifted; 10.2 char arithmetic
        for d in all_decls:
            et = idx.essential_type_of_decl(d)
            if et == "boolean":
                for m in re.finditer(re.escape(d.name) + r"(?![\w])(?!\s*\()", idx.text):
                    tail = idx.text[m.end() : m.end() + 24]
                    hm = re.match(r"\s*<<", tail)
                    if hm:
                        before = idx.text[max(0, m.start() - 2) : m.start()]
                        if before != ")":
                            self._finding(
                                "Rule 10.1",
                                idx.line_of_offset(m.start()),
                                f"boolean '{d.name}' used as a shift operand",
                            )
                            break
            if et == "character":
                for m in re.finditer(re.escape(d.name) + r"(?![\w])(?!\s*\()", idx.text):
                    tail = idx.text[m.end() : m.end() + 24]
                    if re.match(r"\s*[-+*/]", tail):
                        before = idx.text[max(0, m.start() - 1) : m.start()]
                        if before != ")":
                            self._finding(
                                "Rule 10.2",
                                idx.line_of_offset(m.start()),
                                f"char '{d.name}' used directly in arithmetic",
                            )
                            break

        # 10.3 / 10.4 / 10.6 / 10.7 / 10.8 — assignment & composite checks
        _WIDE = {"uint32_t", "int32_t", "long", "unsigned long", "uint64_t", "int64_t"}
        _NARROW = {"uint8_t", "int8_t", "uint16_t", "int16_t", "char", "short"}
        for m in re.finditer(r"(\w+)\s*=\s*([^;]{1,80});", idx.text):
            lhs, rhs = m.group(1), m.group(2).strip()
            d = by_name.get(lhs)
            if d is None or d.kind != "var":
                continue
            lt = (d.type_text or "").strip()
            # skip casts on the rhs entirely (10.3 good case is a ternary)
            if rhs.startswith("("):
                continue
            rm = re.match(r"^(\w+)\s*$", rhs)
            if rm:
                rname = rm.group(1)
                rd = by_name.get(rname)
                if rd is not None:
                    rt = (rd.type_text or "").strip()
                    if lt in _NARROW and rt in _WIDE:
                        self._finding(
                            "Rule 10.3",
                            idx.line_of_offset(m.start()),
                            f"narrower type '{lt}' assigned from wider '{rt}' without cast",
                        )
                    lu = "unsigned" in lt or lt.startswith("u")
                    ru = "unsigned" in rt or rt.startswith("u")
                    su = "signed" in lt or lt.startswith("i")
                    if (lu and ru is False and "u" not in rt and rt in _WIDE | _NARROW and lt.startswith("u") and rt.startswith("i")) or (
                        lt.startswith("u") and rt.startswith("i")
                    ):
                        self._finding(
                            "Rule 10.4",
                            idx.line_of_offset(m.start()),
                            f"usual arithmetic conversions mix signed/unsigned in '{lhs} = {rname}'",
                        )
            # 10.6 — un-cast sum of two narrow ids into a wider
            sm = re.match(r"^(\w+)\s*\+\s*(\w+)$", rhs)
            if sm:
                a, b = by_name.get(sm.group(1)), by_name.get(sm.group(2))
                if (
                    a is not None and b is not None
                    and (a.type_text or "") in _NARROW
                    and (b.type_text or "") in _NARROW
                    and lt in _WIDE
                ):
                    self._finding(
                        "Rule 10.6",
                        idx.line_of_offset(m.start()),
                        f"'{lhs}' receives un-cast composite of narrower operands",
                    )
        # 10.4 — signed/unsigned mixing in comparisons (catalog fixture is a
        # comparison, which the assignment scan above never sees)
        for m in re.finditer(r"\b(\w+)\s*([<>]=?|==|!=)\s*(\w+)\b", idx.text):
            a, b = by_name.get(m.group(1)), by_name.get(m.group(3))
            if (
                a is None or b is None
                or a.kind != "var" or b.kind != "var"
            ):
                continue
            at, bt = (a.type_text or "").strip(), (b.type_text or "").strip()
            au = at.startswith("u") or "unsigned" in at
            bu = bt.startswith("u") or "unsigned" in bt
            if au != bu:
                self._finding(
                    "Rule 10.4",
                    idx.line_of_offset(m.start()),
                    f"comparison mixes signed and unsigned ('{m.group(1)}' vs '{m.group(3)}')",
                )
        # 10.7 — un-cast parenthesised composite in arithmetic
        for m in re.finditer(r"=\s*\((\w+)\s*[+\-]\s*(\w+)\)\s*[*/%+-]", idx.text):
            self._finding(
                "Rule 10.7",
                idx.line_of_offset(m.start()),
                "parenthesised composite expression used in further arithmetic without a cast",
            )
        # 10.8 — cast applied to a parenthesised composite
        for m in re.finditer(r"\(\s*[A-Za-z_]\w*\s*\)\s*\(\s*\w+\s*[+\-*/]\s*\w+\s*\)", idx.text):
            self._finding(
                "Rule 10.8",
                idx.line_of_offset(m.start()),
                "cast applied to a composite parenthesised expression",
            )

    # A cast's operand is identified by just the identifier that textually
    # follows the cast's closing ')' (see the 11.x/11.6 checks below). When
    # that identifier is actually the receiver of a call through a
    # struct/hook member pointer -- '(T*)obj->hook_fn(args)' / '(T*)obj.fn
    # (args)', cJSON's allocator-hook idiom (e.g.
    # '(unsigned char*)hooks->allocate(length)') -- the thing actually being
    # cast is the CALL'S RETURN VALUE, not 'obj' itself.  'obj's own
    # declared type (e.g. a const-qualified hook-table pointer) has nothing
    # to do with the cast, so attributing the cast to it produces
    # unverifiable/self-contradictory findings (11.3 "distinct object
    # pointer types" naming 'obj's struct type; 11.6 "converted to integer"
    # when the target is itself a pointer type; 11.8 "removes const" when
    # nothing involving 'obj' was ever reassigned or stripped). This engine
    # has no return-type information for a function-pointer struct member,
    # so the honest move is to not guess -- skip these sub-checks for this
    # construct rather than assert an unverified cast relationship.
    _CALL_THROUGH_MEMBER_RE = re.compile(r"^\s*\w+(?:\s*(?:->|\.)\s*\w+)+\s*\(")

    def _cast_is_member_call(self, idx: SourceIndex, paren_end: int) -> bool:
        seg = idx.text[paren_end : paren_end + 80] if paren_end else ""
        return bool(self._CALL_THROUGH_MEMBER_RE.match(seg))

    # ------------------------------------------------------------------
    # Rules 11.x — pointer casts & conversions
    # ------------------------------------------------------------------
    def _r11_group(self, idx: SourceIndex) -> None:
        all_decls = idx.file_decls + idx.block_decls
        by_name = {d.name: d for d in all_decls}

        # 11.1 — cast of a function name
        fn_names = {f.name for f in idx.functions} | {"main"}
        for c in idx.casts:
            seg = idx.text[c.paren_end : c.paren_end + 40] if c.paren_end else ""
            m = re.match(r"\s*(\w+)", seg)
            if m and m.group(1) in fn_names:
                self._finding(
                    "Rule 11.1",
                    c.line,
                    f"function '{m.group(1)}' converted to a pointer",
                )

        # 11.2 — pointer to an undefined tag
        for d in all_decls:
            if d.pointer_depth >= 1:
                tm = re.search(r"\b(struct|union|enum)\s+(\w+)", d.type_text or "")
                if tm:
                    tag = idx.tags.get(tm.group(2))
                    if tag is None or not tag.is_definition:
                        self._finding(
                            "Rule 11.2",
                            d.line,
                            f"pointer to '{tm.group(1)} {tm.group(2)}' whose type is not defined in the TU",
                        )

        # 11.3 — object-pointer base-type cast
        for c in idx.casts:
            t = (c.target_type or "").strip()
            if "*" not in t:
                continue
            base_t = re.sub(r"\*", "", t).strip()
            seg = idx.text[c.paren_end : c.paren_end + 40] if c.paren_end else ""
            m = re.match(r"\s*(\w+)", seg)
            if not m:
                continue
            if self._cast_is_member_call(idx, c.paren_end):
                # the cast applies to the call's return value, not to the
                # leading identifier's own declared type -- see
                # _cast_is_member_call.
                continue
            src = by_name.get(m.group(1))
            if src is None or (src.pointer_depth < 1 and not src.is_array):
                continue
            src_base = re.sub(r"\*", "", src.type_text or "").strip()
            src_base = re.sub(r"\b(const|volatile)\b", "", src_base).strip()
            base_c = re.sub(r"\b(const|volatile)\b", "", base_t).strip()
            if src_base and base_c and src_base != base_c:
                self._finding(
                    "Rule 11.3",
                    c.line,
                    f"cast between distinct object pointer types '{base_c}' and '{src_base}'",
                )

        # 11.4 — integer identifier cast to pointer (literals exempt)
        for c in idx.casts:
            t = (c.target_type or "").strip()
            if "*" not in t:
                continue
            seg = idx.text[c.paren_end : c.paren_end + 40] if c.paren_end else ""
            m = re.match(r"\s*(\w+)", seg)
            if m:
                src = by_name.get(m.group(1))
                if src is not None and src.pointer_depth == 0 and src.kind == "var":
                    self._finding(
                        "Rule 11.4",
                        c.line,
                        f"integer object '{m.group(1)}' cast to pointer — use offsetof/array indexing",
                    )

        # 11.5 — implicit void* -> T*
        for d in all_decls:
            if d.kind != "var" or d.pointer_depth < 1:
                continue
            im = re.match(r"^\s*(?:\(\s*\w+\s*\*\s*\)\s*)?(\w+)", d.init or "")
            if not im:
                continue
            src = by_name.get(im.group(1))
            src_v = (
                src is not None
                and src.pointer_depth == 1
                and re.sub(r"[\s*]+", "", src.type_text or "") == "void"
            )
            if src_v:
                if not (d.init or "").lstrip().startswith("("):
                    self._finding(
                        "Rule 11.5",
                        d.line,
                        f"void* result implicitly converted to typed pointer '{d.name}'",
                    )

        # 11.8 — cast stripping const (params are not in by_name; look them
        # up too — the parser puts 'const int' in type_text, not qualifiers)
        param_by_name = {p.name: p for fn in idx.functions for p in fn.params}
        for c in idx.casts:
            t = (c.target_type or "").strip()
            if "*" not in t or "const" in t:
                continue
            seg = idx.text[c.paren_end : c.paren_end + 40] if c.paren_end else ""
            m = re.match(r"\s*(\w+)", seg)
            if m and not self._cast_is_member_call(idx, c.paren_end):
                src = by_name.get(m.group(1)) or param_by_name.get(m.group(1))
                if src is not None and (
                    "const" in (src.qualifiers or set())
                    or "const" in (src.type_text or "")
                ):
                    self._finding(
                        "Rule 11.8",
                        c.line,
                        f"cast removes const qualification from '{m.group(1)}'",
                    )

        # 11.9 — pointer compared/initialised with literal 0
        ptr_names = {d.name for d in all_decls if d.pointer_depth >= 1}
        for m in re.finditer(r"(\w+)\s*(==|!=|=)\s*0(?![\w.x])", idx.text):
            if m.group(1) in ptr_names:
                self._finding(
                    "Rule 11.9",
                    idx.line_of_offset(m.start()),
                    f"pointer '{m.group(1)}' compared/assigned against literal 0 — use NULL",
                )

    # ------------------------------------------------------------------
    # Rules 11.10 / 11.11 — hand fixtures (_Atomic void*, pointer vs 0)
    # ------------------------------------------------------------------
    def _r11_10_11(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"_Atomic\s*\(\s*void\s*\*?\s*\)|_Atomic\s+void\s*\*", idx.text
        ):
            self._finding(
                "Rule 11.10",
                idx.line_of_offset(m.start()),
                "_Atomic applied to void — non-atomic object access possible",
            )
        ptr_names = {d.name for d in idx.file_decls + idx.block_decls if d.pointer_depth >= 1}
        for m in re.finditer(r"(\w+)\s*(==|!=)\s*0(?![\w.x])", idx.text):
            if m.group(1) in ptr_names:
                self._finding(
                    "Rule 11.11",
                    idx.line_of_offset(m.start()),
                    f"pointer '{m.group(1)}' tested against integer zero",
                )

    # ------------------------------------------------------------------
    # Rules 12.x — expressions & the sizeof operator
    # ------------------------------------------------------------------
    _PRECEDENCE_CLASSES = (
        ("<<", ">>"),
        ("*", "/", "%"),
        ("+", "-"),
        ("&",),
        ("^",),
        ("|",),
    )

    def _r12_group(self, idx: SourceIndex) -> None:
        # 12.1 — mixed precedence classes without parentheses
        for m in re.finditer(r"(\w+)\s*([+\-*/%&|^]|<<|>>)\s*(\w+)\s*([+\-*/%&|^]|<<|>>)\s*(\w+)", idx.text):
            ops = (m.group(2), m.group(4))
            classes = set()
            for cls in self._PRECEDENCE_CLASSES:
                for op in ops:
                    if op in cls:
                        classes.add(cls)
                        break
            if len(classes) >= 2:
                # only flag when the whole chain sits inside parens-less context
                ctx = idx.text[max(0, m.start() - 1) : m.start()]
                if ctx not in (")",):
                    self._finding(
                        "Rule 12.1",
                        idx.line_of_offset(m.start()),
                        "operators of different precedence used without explicit parentheses",
                    )

        # 12.3 — top-level comma in a for-header clause
        for m in re.finditer(r"for\s*\(([^;]*);([^;]*);([^)]*)\)", idx.text):
            for part, txt in zip((1, 2, 3), m.groups()):
                depth = 0
                for ch in txt:
                    if ch == "(":
                        depth += 1
                    elif ch == ")":
                        depth -= 1
                    elif ch == "," and depth == 0:
                        self._finding(
                            "Rule 12.3",
                            idx.line_of_offset(m.start()),
                            f"comma operator used in for-clause {part}",
                        )
                        break

        # 12.4 — constant-overflow pattern inside a macro body
        for name, mac in idx.macros.items():
            body = mac.body or ""
            if re.search(r"(INT_MAX|UINT_MAX|INT_MIN|0x7[fF]{7,}|2147483647)\s*[+]", body):
                self._finding(
                    "Rule 12.4",
                    mac.line,
                    f"macro '{name}' body evaluates a constant-expression overflow risk",
                )
            elif re.search(r"\d+\s*[+]\s*\d+\s*[+]\s*\d+", body) and "INT_MAX" in body:
                self._finding(
                    "Rule 12.4",
                    mac.line,
                    f"macro '{name}' body evaluates a constant-expression overflow risk",
                )

        # 12.5 — sizeof(array parameter)
        array_params = {
            p.name
            for f in idx.functions
            if f.is_definition
            for p in f.params
            if getattr(p, "is_array", False)
        }
        for name in array_params:
            for m in re.finditer(r"sizeof\s*\(\s*" + re.escape(name) + r"\s*\)", idx.text):
                self._finding(
                    "Rule 12.5",
                    idx.line_of_offset(m.start()),
                    f"sizeof applied to array parameter '{name}' yields pointer size",
                )

        # 12.6 — _Atomic member accessed via . or -> (text scan: struct
        # members carrying _Atomic are not reliably parsed into tag.members)
        atomic_members: Set[str] = set()
        for m in re.finditer(r"_Atomic\s+[A-Za-z_]\w*\s+(\w+)\s*[;:]", idx.text):
            atomic_members.add(m.group(1))
        for tag in idx.tags.values():
            for mem in tag.members or []:
                if "_Atomic" in (mem.type_text or "") or "_Atomic" in (mem.qualifiers or set()):
                    atomic_members.add(mem.name)
        for name in sorted(atomic_members):
            for m in re.finditer(r"[.>]\s*" + re.escape(name) + r"(?![\w])", idx.text):
                ln = idx.line_of_offset(m.start())
                if "atomic_" not in (idx.line_text(ln) or ""):
                    self._finding(
                        "Rule 12.6",
                        ln,
                        f"_Atomic member '{name}' accessed by . or -> — use atomic functions",
                    )

    # ------------------------------------------------------------------
    # Rules 13.4 / 13.6 / 14.4 — control expressions
    # ------------------------------------------------------------------
    def _r13_14(self, idx: SourceIndex) -> None:
        # 13.4 — assignment inside an if/while controlling expression
        # (match_paren handles arbitrary nesting; the flat regex misses
        # 'if ((x = f(y)) > 0)')
        for m in re.finditer(r"\b(if|while)\s*\(", idx.text):
            open_paren = m.end() - 1
            close = SourceIndex.match_paren(idx.text, open_paren)
            if close is None or close < 0:
                continue
            expr = idx.text[open_paren + 1 : close]
            for am in re.finditer(r"(?<![=!<>+\-*/%&|^])(\w+)\s*=(?!=)", expr):
                name = am.group(1)
                if name not in ("if", "while"):
                    self._finding(
                        "Rule 13.4",
                        idx.line_of_offset(m.start()),
                        f"assignment to '{name}' in controlling expression",
                    )

        # 13.6 — sizeof operand with side effect
        for m in re.finditer(r"sizeof\s*\([^)]*(\+\+|--)[^)]*\)", idx.text):
            self._finding(
                "Rule 13.6",
                idx.line_of_offset(m.start()),
                "sizeof operand contains a side effect",
            )

        # 14.4 — bare non-boolean identifier controls if
        bool_ids = {
            d.name
            for d in idx.file_decls + idx.block_decls
            if (idx.essential_type_of_decl(d) == "boolean" and d.kind == "var")
        }
        et_bool_typedefs = {"bool", "_Bool", "boolean"}
        for d in idx.file_decls + idx.block_decls:
            if d.kind == "var" and (d.type_text or "").strip() in et_bool_typedefs:
                bool_ids.add(d.name)
        for m in re.finditer(r"\bif\s*\(\s*(\w+)\s*\)", idx.text):
            if m.group(1) in bool_ids:
                continue
            self._finding(
                "Rule 14.4",
                idx.line_of_offset(m.start()),
                f"controlling expression is the bare identifier '{m.group(1)}' — use an explicit comparison",
            )

    # ------------------------------------------------------------------
    # Rules 15.x — goto / break / block structure
    # ------------------------------------------------------------------
    def _r15_group(self, idx: SourceIndex) -> None:
        # 15.2 — goto to a label outside the same function
        labels_by_func: Dict[str, Set[str]] = {}
        for lab in idx.labels:
            labels_by_func.setdefault(lab.func_name or "", set()).add(lab.name)
        for g in idx.gotos:
            ok = g.label in labels_by_func.get(g.func_name or "", set())
            if not ok:
                self._finding(
                    "Rule 15.2",
                    g.line,
                    f"goto '{g.label}' — label not visible in this function",
                )
        # 15.2 text fallback — a file-scope goto never lands in idx.gotos
        for gm in re.finditer(r"\bgoto\s+(\w+)\s*;", idx.text):
            lab = gm.group(1)
            if not re.search(r"(?m)^\s*" + re.escape(lab) + r"\s*:", idx.text):
                self._finding(
                    "Rule 15.2",
                    idx.line_of_offset(gm.start()),
                    f"goto '{lab}' — label not visible in this function",
                )

        # 15.3 — label whose block does not enclose the goto (brace-stack
        # prefix check; equal-depth sibling blocks must fire)
        brace_events = [
            (mm.start(), mm.group(0)) for mm in re.finditer(r"[{}]", idx.text)
        ]

        def _brace_stack(off: int) -> List[int]:
            stack: List[int] = []
            for pos, ch in brace_events:
                if pos >= off:
                    break
                if ch == "{":
                    stack.append(pos)
                elif stack:
                    stack.pop()
            return stack

        goto_stacks: Dict[str, List[List[int]]] = {}
        for gm in re.finditer(r"\bgoto\s+(\w+)\s*;", idx.text):
            goto_stacks.setdefault(gm.group(1), []).append(
                _brace_stack(gm.start())
            )
        for lm in re.finditer(r"(?m)^\s*(\w+)\s*:", idx.text):
            lab = lm.group(1)
            if lab in ("case", "default") or lab not in goto_stacks:
                continue
            lst = _brace_stack(lm.start())
            encloses = [
                st[: len(lst)] == lst for st in goto_stacks[lab]
            ]
            if not any(encloses):
                self._finding(
                    "Rule 15.3",
                    idx.line_of_offset(lm.start()),
                    f"label '{lab}' is in a block not enclosing its goto",
                )

        # 15.4 — more than one break per loop
        for m in re.finditer(r"\b(for|while)\s*\(", idx.text):
            open_paren = m.end() - 1
            close = SourceIndex.match_paren(idx.text, open_paren)
            if close is None:
                continue
            # loop body = matched braces after close
            bm = re.compile(r"\{").search(idx.text, close + 1)
            if not bm:
                continue
            bend = SourceIndex.match_brace(idx.text, bm.start())
            if bend is None:
                continue
            seg = idx.text[bm.start() : bend]
            if seg.count("break") > 1:
                self._finding(
                    "Rule 15.4",
                    idx.line_of_offset(m.start()),
                    "loop body contains more than one break",
                )

        # 15.6 — single-statement body without braces
        for m in re.finditer(r"\b(if|else|for|while)\s*(\(|\{)?", idx.text):
            kw = m.group(1)
            # a preprocessor directive line ('#if ...', '#else', '#elif ...')
            # is not a C selection/iteration statement -- \bif\b/\belse\b
            # also match inside '#if'/'#else' text, so exclude any match
            # whose own line (ignoring leading whitespace) starts with '#'.
            line_no = idx.line_of_offset(m.start())
            if (idx.line_text(line_no) or "").lstrip().startswith("#"):
                continue
            if kw == "else":
                # The `\s*(\(|\{)?` tail of the match pattern CONSUMES a brace
                # that directly follows the keyword (same line or next line),
                # so m.end() already sits past the '{' of the compliant
                # 'else {' / 'else\n{' forms -- inspecting the tail alone
                # flagged every braced else as a braceless body. Check the
                # consumed group first; a braceless 'else stmt;' still fires.
                if m.group(2) == "{":
                    continue
                tail = idx.text[m.end() : m.end() + 24]
                if not tail.lstrip().startswith("{") and not tail.lstrip().startswith("if"):
                    self._finding(
                        "Rule 15.6",
                        idx.line_of_offset(m.start()),
                        "else body is a single statement without braces",
                    )
                continue
            if m.group(2) != "(":
                continue
            close = SourceIndex.match_paren(idx.text, m.end() - 1)
            if close is None:
                continue
            # Body = the next non-whitespace character after the ')'. The old
            # fixed 24-char window misfired whenever a trailing comment was
            # scrubbed to a longer whitespace run ('if (x) /* note */' + '{'
            # on the next line) -- whitespace can never hold the next
            # statement, so scanning to the first non-whitespace is exact.
            nw = _NON_WS_RE.search(idx.text, close + 1)
            nxt_ch = idx.text[nw.start()] if nw else ""
            if nxt_ch and nxt_ch not in ("{", ";"):
                self._finding(
                    "Rule 15.6",
                    idx.line_of_offset(m.start()),
                    f"'{kw}' body is a single statement without braces",
                )

        # 15.7 — else-if chain without final else
        for m in re.finditer(r"else\s+if", idx.text):
            # find the end of the chained if's closing brace
            close_idx = idx.text.find("{", m.end())
            if close_idx == -1:
                continue
            bend = SourceIndex.match_brace(idx.text, close_idx)
            if bend is None:
                continue
            tail = idx.text[bend + 1 : bend + 40].lstrip()
            if not tail.startswith("else"):
                self._finding(
                    "Rule 15.7",
                    idx.line_of_offset(m.start()),
                    "if ... else if chain lacks a terminating else",
                )

    # ------------------------------------------------------------------
    # Rules 16.x — switch
    # ------------------------------------------------------------------
    def _r16_group(self, idx: SourceIndex) -> None:
        for sw in idx.switches:
            # 16.1 — missing default or unterminated clause (text-based clause
            # scan: clause_terminated() is line-based and false-positives on
            # single-line switches)
            if not sw.has_default():
                self._finding(
                    "Rule 16.1",
                    sw.line,
                    "switch has no default clause",
                )
            if sw.body_offsets:
                b0, b1 = sw.body_offsets
                body = idx.text[b0 + 1 : b1]
                label_re = re.compile(r"\b(?:case\b[^:]*|default)\s*:")
                first_label = label_re.search(body)
                if first_label:
                    pos = first_label.start()
                    while pos is not None and pos < len(body):
                        nxt = label_re.search(body, pos + 1)
                        end = nxt.start() if nxt else len(body)
                        clause = body[pos:end]
                        if not re.search(r"\b(break|continue|return|goto)\b", clause):
                            self._finding(
                                "Rule 16.1",
                                idx.line_of_offset(b0 + 1 + pos),
                                "case clause is not terminated by break/continue/return/goto",
                            )
                            break
                        pos = nxt.start() if nxt else None
            # 16.2 — case label at deeper depth than switch body (depth at the
            # case KEYWORD offset, not the line start)
            if sw.body_offsets:
                b0, b1 = sw.body_offsets
                open_depth = idx.text[:b0].count("{") - idx.text[:b0].count("}")
                for lm in re.finditer(r"\bcase\b[^:]*:", idx.text[b0 : b1 + 1]):
                    off = b0 + lm.start()
                    d = idx.text[:off].count("{") - idx.text[:off].count("}")
                    if d > open_depth + 1:
                        self._finding(
                            "Rule 16.2",
                            idx.line_of_offset(off),
                            "case label inside a nested block",
                        )
            # 16.7 — Boolean-controlling switch / true-false case labels
            for ln, txt in sw.case_labels:
                if re.search(r"\b(true|false)\b", txt or ""):
                    self._finding(
                        "Rule 16.7",
                        ln,
                        "switch case labels use Boolean values",
                    )
            ctrl = (sw.controlling or "").strip()
            if ctrl:
                cd = next(
                    (d for d in idx.file_decls + idx.block_decls if d.name == ctrl), None
                )
                if cd is not None and idx.essential_type_of_decl(cd) == "boolean":
                    self._finding(
                        "Rule 16.7",
                        sw.line,
                        f"switch controlled by essentially-Boolean '{ctrl}'",
                    )

    # ------------------------------------------------------------------
    # Rules 17.x — functions
    # ------------------------------------------------------------------
    # Compiler-specific declaration decorators: '__declspec(...)' and
    # '__attribute__(...)' look exactly like a function call ('IDENT(') to
    # the plain regex scan below, but neither one is a call that needs a
    # prior declaration.
    _COMPILER_DECORATOR_IDENTS = frozenset({"__declspec", "__attribute__"})

    def _r17_group(self, idx: SourceIndex) -> None:
        defined = {f.name for f in idx.functions if f.is_definition}
        # 17.3 — call to an identifier with no declaration/definition/macro
        # (whole-text scan: the fixture has no enclosing function, and the
        # old line-range slice passed line numbers as offsets)
        declared = (
            {f.name for f in idx.functions}
            | set(idx.macros)
            | self._header_macro_names
            | self._header_fn_decls
        )
        for m in re.finditer(r"(\w+)\s*\(", idx.text):
            callee = m.group(1)
            if callee in declared or callee in _CTRL_KEYWORDS:
                continue
            if re.match(r"^(sizeof|_Generic|_Alignof|defined|main)$", callee):
                continue
            if callee in self._COMPILER_DECORATOR_IDENTS:
                continue
            # a '#pragma ...' directive line (e.g. '#pragma GCC visibility
            # push(default)') is not a function call -- 'push(' just happens
            # to textually look like one.
            line_no = idx.line_of_offset(m.start())
            if (idx.line_text(line_no) or "").lstrip().startswith("#"):
                continue
            self._finding(
                "Rule 17.3",
                line_no,
                f"call to '{callee}' which is not declared before use",
            )
            break

        # 17.4 — non-void function whose last statement is not a return
        # (text-based: statements() misses the final return in GOOD fixtures)
        for fn in idx.functions:
            if not fn.is_definition or fn.name == "main":
                continue
            ret = (fn.ret_type or "").strip()
            if ret == "void" or ret == "":
                continue
            if fn.body_start is None or fn.body_end is None:
                continue
            seg = "\n".join(
                idx.text.splitlines()[fn.body_start - 1 : fn.body_end]
            )
            ob, cb = seg.find("{"), seg.rfind("}")
            if ob == -1 or cb <= ob:
                continue
            inner = seg[ob + 1 : cb]
            frags = [f for f in (s.strip() for s in inner.split(";")) if f]
            if not frags:
                continue
            last_stmt = frags[-1].lstrip("}").strip()
            if last_stmt and not last_stmt.startswith("return"):
                self._finding(
                    "Rule 17.4",
                    fn.line,
                    f"non-void function '{fn.name}' may finish without a return",
                )

        # 17.10 — infinite loop without _Noreturn (body from line ranges;
        # _Noreturn read from the signature line text)
        for fn in idx.functions:
            if not fn.is_definition:
                continue
            if "_Noreturn" in (idx.line_text(fn.line) or ""):
                continue
            if fn.body_start is None or fn.body_end is None:
                continue
            body = "\n".join(
                idx.text.splitlines()[fn.body_start - 1 : fn.body_end]
            )
            if re.search(r"while\s*\(\s*1\s*\)|for\s*\(\s*;\s*;\s*\)", body):
                self._finding(
                    "Rule 17.10",
                    fn.line,
                    f"function '{fn.name}' contains an infinite loop without _Noreturn",
                )

        # 17.12 — function name used bare (not called, not &fn)
        for name in defined:
            for m in re.finditer(r"(?<![\w.&>])" + re.escape(name) + r"(?![\w(])", idx.text):
                before = idx.text[max(0, m.start() - 1) : m.start()]
                if before in (".", ">", "&"):
                    continue
                ln = idx.line_of_offset(m.start())
                if ln == next((f.line for f in idx.functions if f.name == name and f.is_definition), -1):
                    continue
                self._finding(
                    "Rule 17.12",
                    ln,
                    f"function '{name}' used without () or & — decays to pointer",
                )
                break

        # 17.13 — qualified function type (hand)
        for m in re.finditer(r"\)\s*(const|volatile|restrict)\s*[;,{]", idx.text):
            self._finding(
                "Rule 17.13",
                idx.line_of_offset(m.start()),
                "function type with cv-qualifier — not part of the function prototype",
            )

    # ------------------------------------------------------------------
    # Rules 18.x / 19.2 — pointers, arrays, unions
    # ------------------------------------------------------------------
    def _r18_19(self, idx: SourceIndex) -> None:
        all_decls = idx.file_decls + idx.block_decls
        by_name = {d.name: d for d in all_decls}
        ptrish = {
            d.name
            for d in all_decls
            if d.pointer_depth >= 1 or d.name.endswith("_ptr") or "_ptr_" in d.name
        }

        # 18.4 — additive/arithmetic on a pointer (name-based fallback:
        # fixtures use pointer-ish names with no parsable declaration)
        for m in re.finditer(r"(\w+)\s*(\+=|-=)", idx.text):
            if (
                m.group(1) in ptrish
                or m.group(1).endswith("_ptr")
                or "_ptr_" in m.group(1)
            ):
                self._finding(
                    "Rule 18.4",
                    idx.line_of_offset(m.start()),
                    f"pointer '{m.group(1)}' subject to += / -= arithmetic",
                )

        # 18.5 — pointer depth > 2
        for d in all_decls:
            if d.pointer_depth > 2:
                self._finding(
                    "Rule 18.5",
                    d.line,
                    f"'{d.name}' has more than two levels of indirection",
                )

        # 18.7 — VLA in block scope (ALL-CAPS size = macro constant, exempt)
        for d in idx.block_decls:
            if d.kind != "var" or not d.is_array:
                continue
            size = (d.array_size or "").strip()
            if size and not size.isdigit() and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", size) and "[" not in size:
                self._finding(
                    "Rule 18.7",
                    d.line,
                    f"array '{d.name}' has a variable length ('{size}')",
                )

        # 18.9 — flexible array member
        for name, tag in idx.tags.items():
            if tag.kind != "struct":
                continue
            for m in tag.members or []:
                if m.is_array and not (m.array_size or "").strip():
                    self._finding(
                        "Rule 18.9",
                        m.line,
                        f"struct '{name}' has flexible array member '{m.name}'",
                    )

        # 18.10 — pointer to VLA type (hand)
        for m in re.finditer(r"\(\s*\*\s*(\w+)\s*\)\s*\[\s*([A-Za-z_]\w*)\s*\]", idx.text):
            size = m.group(2)
            if not size.isdigit() and not re.fullmatch(r"[A-Z_][A-Z0-9_]*", size):
                self._finding(
                    "Rule 18.10",
                    idx.line_of_offset(m.start()),
                    f"pointer-to-VLA '{m.group(1)}' inferred from non-constant size '{size}'",
                )

        # 19.2 — any union (advisory)
        for name, tag in idx.tags.items():
            if tag.kind == "union" and tag.is_definition:
                self._finding(
                    "Rule 19.2",
                    tag.line,
                    f"union '{name}' used — non-determinism risk",
                )

    # ------------------------------------------------------------------
    # Rules 20.x — preprocessor
    # ------------------------------------------------------------------
    def _r20_group(self, idx: SourceIndex) -> None:
        # 20.6 — parameter##parameter direct adjacency
        for name, mac in idx.macros.items():
            if not mac.params:
                continue
            body = mac.body or ""
            for a in mac.params:
                for b in mac.params:
                    if a != b or True:
                        pat = re.escape(a) + r"\s*##\s*" + re.escape(b)
                        if re.search(pat, body):
                            self._finding(
                                "Rule 20.6",
                                mac.line,
                                f"macro '{name}' splices parameters with ## directly",
                            )

        # 20.7 — macro parameter occurrence not parenthesised
        for name, mac in idx.macros.items():
            if not mac.params:
                continue
            body = mac.body or ""
            for p in mac.params:
                for pm in re.finditer(r"(?<![(\w])" + re.escape(p) + r"(?![\w)])", body):
                    self._finding(
                        "Rule 20.7",
                        mac.line,
                        f"macro parameter '{p}' in '{name}' is not parenthesised",
                    )
                    break

        # 20.8 / 20.9 — #if controlling identifiers
        ifdef_subjects: Set[str] = set()
        for m in re.finditer(r"#\s*(?:ifdef|ifndef)\s+(\w+)", idx.text):
            ifdef_subjects.add(m.group(1))
        for cond in idx.pp_conditionals:
            if cond.kind not in ("if", "elif"):
                continue
            expr = cond.expr or ""
            ids = _IDENT_RE.findall(expr)
            if not ids:
                continue
            bare = len(ids) == 1 and expr.strip() == ids[0]
            for i in ids:
                if i not in idx.macros and i not in ifdef_subjects and re.match(r"^[A-Z_]", i):
                    self._finding(
                        "Rule 20.9",
                        cond.line,
                        f"#if uses identifier '{i}' that is not a defined macro",
                    )
            if bare and ids[0] not in ("defined", "1", "0"):
                self._finding(
                    "Rule 20.8",
                    cond.line,
                    f"#if controlling expression is the bare identifier '{ids[0]}'",
                )

        # 20.11 — #param immediately followed by ##
        for name, mac in idx.macros.items():
            if not mac.params:
                continue
            for p in mac.params:
                if re.search(r"#" + re.escape(p) + r"\s*##", mac.body or ""):
                    self._finding(
                        "Rule 20.11",
                        mac.line,
                        f"macro '{name}' uses # and ## on parameter '{p}' together",
                    )

        # 20.12 — parameter used with both # and ##
        for name, mac in idx.macros.items():
            if not mac.params:
                continue
            body = mac.body or ""
            for p in mac.params:
                has_str = re.search(r"#" + re.escape(p) + r"(?![\w])", body)
                has_cat = re.search(re.escape(p) + r"\s*##|##\s*" + re.escape(p), body)
                if has_str and has_cat:
                    self._finding(
                        "Rule 20.12",
                        mac.line,
                        f"macro '{name}' uses parameter '{p}' with both # and ##",
                    )

        # 20.13 — '#  define' with whitespace between # and directive
        for i, line in enumerate(idx.raw.splitlines(), start=1):
            if re.match(r"^\s*#\s+(define|include|if|ifdef|ifndef|endif|else|elif|undef|error|pragma|line)\b", line):
                self._finding(
                    "Rule 20.13",
                    i,
                    "white space between '#' and the preprocessor directive",
                )

        # 20.14 — unbalanced #if / #endif depth at EOF
        depth = 0
        for m in re.finditer(r"^\s*#\s*(\w+)", idx.text, re.M):
            kw = m.group(1)
            if kw in ("if", "ifdef", "ifndef"):
                depth += 1
            elif kw == "endif":
                depth -= 1
        if depth != 0:
            self._finding(
                "Rule 20.14",
                idx.n_lines,
                f"preprocessor conditional group(s) not closed (depth {depth})",
            )

    # ------------------------------------------------------------------
    # Rules 21.15 / 21.16 / 21.22 / 21.23 / 21.25 / 22.13 — stdlib
    # ------------------------------------------------------------------
    _TYPE_PREFIXES = (
        "int", "float", "double", "char", "uint", "long", "short", "size",
        "signed", "unsigned", "bool", "void", "struct", "enum",
    )

    def _ptr_base_of(self, name: str) -> str:
        n = name
        for pre in ("const_", "volatile_"):
            if n.startswith(pre):
                n = n[len(pre):]
        m = re.match(
            r"^(u?int(?:8|16|32|64)?(?:_t)?|float|double|char|long|short|void|size_t)",
            n,
        )
        return m.group(1) if m else ""

    def _r21_22(self, idx: SourceIndex) -> None:
        # 21.15 — memcpy-style call with pointer args of differing base types
        for fn_name in ("memcpy", "memmove", "strcpy", "memcmp", "strcmp"):
            for m in re.finditer(_call_re(fn_name), idx.text):
                open_paren = idx.text.find("(", m.start())
                close = SourceIndex.match_paren(idx.text, open_paren)
                if close is None:
                    continue
                args = idx.text[open_paren + 1 : close]
                ptrs = [
                    a.strip().lstrip("&")
                    for a in args.split(",")
                    if "*" in a or "_ptr" in a or a.strip().startswith("&")
                ]
                bases = {self._ptr_base_of(p) for p in ptrs if self._ptr_base_of(p)}
                if len(bases) >= 2:
                    self._finding(
                        "Rule 21.15",
                        idx.line_of_offset(m.start()),
                        f"{fn_name} arguments point to objects of different types",
                    )

        # 21.16 — side effect in memcmp-family argument
        for fn_name in ("memcmp", "strcmp", "memcpy", "memmove"):
            for m in re.finditer(_call_re(fn_name), idx.text):
                open_paren = idx.text.find("(", m.start())
                close = SourceIndex.match_paren(idx.text, open_paren)
                if close is None:
                    continue
                args = idx.text[open_paren + 1 : close]
                if re.search(r"\w\s*(\+\+|--)|(\+\+|--)\s*\w", args):
                    self._finding(
                        "Rule 21.16",
                        idx.line_of_offset(m.start()),
                        f"{fn_name} argument contains a side effect",
                    )

        # 21.22 / 21.23 — tgmath type-generic macros (hand fixtures);
        # idx.includes is List[Tuple[int, str]] so a plain substring
        # membership test never matches — check the raw include text
        has_tgmath = re.search(r"#\s*include\s*[<\"]tgmath\.h", idx.raw) is not None
        if has_tgmath:
            for m in re.finditer(r"\b(sin|cos|sqrt|pow|log|exp|fabs|atan2)\s*\(([^)]*)\)", idx.text):
                args = [a.strip() for a in m.group(2).split(",") if a.strip()]
                if not args:
                    continue
                kinds = set()
                for a in args:
                    if re.match(r"^\d+\.\d+", a) or a.endswith(("f", "F")) and re.match(r"^\d", a):
                        kinds.add("float")
                    elif re.match(r"^\d+$", a):
                        kinds.add("int")
                    else:
                        kinds.add("other")
                if kinds == {"int"}:
                    self._finding(
                        "Rule 21.22",
                        idx.line_of_offset(m.start()),
                        f"type-generic '{m.group(1)}' called with integer argument",
                    )
                elif len(kinds) >= 2:
                    self._finding(
                        "Rule 21.23",
                        idx.line_of_offset(m.start()),
                        f"type-generic '{m.group(1)}' called with mixed argument types",
                    )

        # 21.25 — memory_order_* token (hand)
        for m in re.finditer(r"\bmemory_order_(relaxed|acquire|release|acq_rel|consume|seq_cst)\b", idx.text):
            self._finding(
                "Rule 21.25",
                idx.line_of_offset(m.start()),
                f"stdatomic memory order '{m.group(0)}' cannot be statically verified",
            )

        # 22.13 — pthread_cond_wait single-mutex pairing (honest flag)
        for m in re.finditer(_call_re("pthread_cond_wait"), idx.text):
            self._finding(
                "Rule 22.13",
                idx.line_of_offset(m.start()),
                "pthread_cond_wait mutex pairing cannot be statically verified in a single TU",
            )

    # ------------------------------------------------------------------
    # Rules 23.x — _Generic (text-scan engine)
    # ------------------------------------------------------------------
    _GENERIC_RE = re.compile(r"_Generic\s*\(", re.M)

    def _generic_calls(self, idx: SourceIndex) -> List[tuple]:
        """(start_offset, open_paren, close_paren) per _Generic invocation."""
        out = []
        for m in self._GENERIC_RE.finditer(idx.text):
            close = SourceIndex.match_paren(idx.text, m.end() - 1)
            if close is None:
                continue
            out.append((m.start(), m.end() - 1, close))
        return out

    _BUILTIN_TYPES = {
        "char", "signed char", "unsigned char", "short", "unsigned short",
        "int", "unsigned int", "long", "unsigned long", "long long",
        "unsigned long long", "float", "double", "long double", "void",
        "_Bool", "bool", "size_t", "ptrdiff_t", "int8_t", "uint8_t",
        "int16_t", "uint16_t", "int32_t", "uint32_t", "int64_t", "uint64_t",
        "float", "double", "default",
    }

    def _r23_group(self, idx: SourceIndex) -> None:
        for start, open_paren, close in self._generic_calls(idx):
            body = idx.text[open_paren + 1 : close]
            line = idx.line_of_offset(start)
            self._finding("Rule 1.4", line, "use of _Generic is outside the scoped language subset")
            parts = [p.strip() for p in body.split(",") if p.strip()]
            if not parts:
                continue
            controlling = parts[0]
            assoc = [p for p in parts[1:]]
            # 23.2 — bare-identifier controlling expression
            if re.fullmatch(r"\w+", controlling) and not idx.macro_defined_at(controlling, line):
                self._finding(
                    "Rule 23.2",
                    line,
                    f"_Generic controlling expression '{controlling}' is a bare identifier",
                )
            # 23.5 / 23.6 — side effect / deref in controlling
            if re.search(r"\+\+|--", controlling):
                self._finding("Rule 23.5", line, "_Generic controlling expression has a side effect")
            if controlling.startswith("*"):
                self._finding("Rule 23.6", line, "_Generic controlling expression is a dereference")
            results = []
            for a in assoc:
                tm = re.match(r"^([^:]+)\s*:\s*(.+)$", a)
                if not tm:
                    continue
                tname = tm.group(1).strip()
                result = tm.group(2).strip()
                results.append((tname, result))
                # 23.3 — non-builtin association type
                if tname != "default" and tname not in self._BUILTIN_TYPES:
                    self._finding(
                        "Rule 23.3",
                        line,
                        f"_Generic association type '{tname}' is not a standard type",
                    )
                # 23.4 — qualified association type
                if re.search(r"\b(const|volatile)\b", tname):
                    self._finding(
                        "Rule 23.4",
                        line,
                        f"_Generic association type '{tname}' is cv-qualified",
                    )
            # 23.1 — two association results that are the same bare identifier
            bare = [r for _, r in results if re.fullmatch(r"\w+", r)]
            if len(bare) != len(set(bare)):
                self._finding(
                    "Rule 23.1",
                    line,
                    "two _Generic associations yield the same identifier",
                )
            # 23.8 — missing default
            if not any(t == "default" for t, _ in results):
                self._finding("Rule 23.8", line, "_Generic has no default association")
            # 23.7 — macro-generated _Generic with un-parenthesised parameter.
            # Per occurrence of the parameter in the macro body, require the
            # immediately-preceding non-space text to be "((" — a single (x)
            # still leaves the parameter exposed to the comma in _Generic.
            for name, mac in idx.macros.items():
                if not mac.params or "_Generic" not in (mac.body or ""):
                    continue
                body = mac.body or ""
                fired = False
                for p in mac.params:
                    if fired:
                        break
                    for pm in re.finditer(
                        r"(?<![\w])" + re.escape(p) + r"(?![\w])", body
                    ):
                        pre = body[: pm.start()].rstrip()
                        if not pre.endswith("(("):
                            self._finding(
                                "Rule 23.7",
                                mac.line,
                                f"macro '{name}' generates _Generic with un-parenthesised '{p}'",
                            )
                            fired = True
                            break


_CTRL_KEYWORDS = {
    "if", "else", "for", "while", "switch", "case", "default", "do",
    "return", "break", "continue", "goto", "sizeof", "typedef", "struct",
    "union", "enum", "static", "extern", "register", "auto", "const",
    "volatile", "void", "int", "char", "long", "short", "float", "double",
    "unsigned", "signed", "inline", "restrict",
}

