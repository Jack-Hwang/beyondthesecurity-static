"""MISRA C++:2023 semantic-gap engine.

Deterministic, dependency-free detectors for the MISRA C++:2023 rules that the
existing engines (cpp-standards & friends) do not yet cover.  Detectors run on
the shared ``semantic_index.SourceIndex`` parser (C++-aware: class extraction,
scrubbed text with offset parity) so code structure is available without
external tools.

Engine contract (mirrors misra_cpp_standards / misra_c_semantic):
    ENGINE / STANDARD class attributes
    run(file_path) -> List[Dict]          (only C++ source/header files)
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
from typing import Dict, Iterator, List, Set, Tuple

from .semantic_index import SourceIndex

_CPP2023_CATALOG = (
    Path(__file__).resolve().parents[2] / "misramd" / "part1" / "misra_cpp_2023_analyzer.json"
)


@lru_cache(maxsize=1)
def _cpp2023_meta() -> Dict[str, tuple]:
    """(title, category) per rule id, from the bundled C++:2023 catalog."""
    import json

    try:
        data = json.loads(_CPP2023_CATALOG.read_text(encoding="utf-8"))
    except OSError:
        return {}
    rules = data.get("rules") if isinstance(data, dict) else data
    if not rules:
        return {}
    return {
        str(e.get("id", "")): (e.get("title") or "", e.get("category") or "Required")
        for e in rules
    }


_NATIVE_RULE_IDS = frozenset(
    f"Rule {r}"
    for r in (
        # --- grouped exactly as the fixture gate exercises them ---
        "0.0.1 0.2.1 0.2.2 0.2.3 "
        "4.1.2 "
        "5.7.3 5.10.1 5.13.1 5.13.2 5.13.4 5.13.5 5.13.6 5.13.7 "
        "6.0.1 6.0.2 6.0.3 6.0.4 6.2.4 6.4.1 6.4.2 6.4.3 6.5.1 6.5.2 "
        "6.7.1 6.7.2 6.8.4 6.9.1 6.9.2 "
        "7.0.1 7.0.2 7.0.3 7.0.4 7.0.5 7.0.6 7.11.2 7.11.3 "
        "8.0.1 8.1.1 8.1.2 8.2.1 8.2.4 8.2.9 8.3.1 8.3.2 8.18.2 8.19.1 8.20.1 "
        "9.2.1 9.3.1 9.4.1 9.4.2 9.5.1 9.5.2 9.6.2 9.6.3 9.6.5 "
        "10.0.1 10.1.1 10.1.2 10.2.1 10.2.2 10.2.3 10.3.1 "
        "11.3.2 11.6.3 "
        "12.2.1 12.2.2 12.2.3 "
        "13.1.1 13.1.2 13.3.1 13.3.2 13.3.4 "
        "14.1.1 "
        "15.0.1 15.0.2 15.1.2 15.1.3 15.1.4 15.1.5 "
        "16.5.1 16.5.2 16.6.1 "
        "17.8.1 "
        "18.1.1 18.1.2 18.3.1 18.3.2 18.3.3 18.4.1 18.5.2 "
        "19.0.1 19.0.3 19.0.4 19.1.1 19.1.2 19.1.3 19.2.1 "
        "19.3.2 19.3.3 19.3.4 19.3.5 "
        "21.2.1 21.6.1 21.6.2 21.6.3 21.6.5 21.10.1 "
        "22.3.1 22.4.1 "
        "23.11.1 "
        "24.5.2 "
        "25.5.1 25.5.2 "
        "26.3.1 "
        "28.6.1 28.6.2 28.6.3 28.6.4"
    ).split()
)


def native_rule_ids() -> frozenset:
    return _NATIVE_RULE_IDS


# ---------------------------------------------------------------------------
# shared helpers
# ---------------------------------------------------------------------------

_CPP_EXTS = {".cpp", ".cc", ".cxx", ".c++", ".hpp", ".hh", ".hxx", ".h++", ".h", ".inl"}

_CTRL_KEYWORDS = {
    "if", "for", "while", "switch", "catch", "return", "sizeof", "decltype",
    "static_assert", "alignof", "noexcept", "defined", "throw", "new", "delete",
    "else", "do", "try", "goto", "break", "continue", "case", "default",
    "using", "namespace", "typedef", "template", "operator", "co_await",
    "co_return", "co_yield", "requires", "consteval", "constexpr", "concept",
}

_TYPE_KEYWORDS = {
    "void", "int", "char", "long", "short", "float", "double", "bool",
    "unsigned", "signed", "auto", "const", "static", "extern", "inline",
    "struct", "class", "enum", "union", "mutable", "virtual", "explicit",
    "typename", "friend", "register", "volatile", "thread_local", "typename",
}

_SIGNED_INT_TYPES = {
    "int", "signed", "int8_t", "int16_t", "int32_t", "int64_t",
    "signed char", "signed int", "short", "long",
}

_UNSIGNED_INT_TYPES = {
    "unsigned", "uint8_t", "uint16_t", "uint32_t", "uint64_t",
    "unsigned char", "unsigned int", "unsigned long",
}


def _fn_bodies(text: str) -> Iterator[Tuple[str, List[str], int, int, int]]:
    """Yield (name, param_names, header_start, body_start, body_end) for each
    function-shaped construct ``name ( params ) [const] { body }`` found in
    scrubbed text.  Offsets index into *text*."""
    fn_re = re.compile(
        r"\b([A-Za-z_]\w*)\s*\(([^;{}()]*)\)\s*(?:const\s*)?(?:noexcept\s*)?\{"
    )
    for m in fn_re.finditer(text):
        name = m.group(1)
        if name in _CTRL_KEYWORDS or name in _TYPE_KEYWORDS:
            continue
        params = []
        for part in m.group(2).split(","):
            part = part.strip()
            if not part or part == "...":
                continue
            words = re.findall(r"[A-Za-z_]\w*", part)
            if words:
                params.append(words[-1])
        body_open = text.rindex("{", m.start(), m.end() + 1)
        body_close = SourceIndex.match_brace(text, body_open)
        if body_close < 0:
            continue
        yield name, params, m.start(), body_open, body_close


def _brace_depth(text: str, off: int) -> int:
    """Net brace depth at *off* (occurrences before the offset)."""
    return text.count("{", 0, off) - text.count("}", 0, off)


def _class_bodies(text: str) -> Iterator[Tuple[str, str, List[str], int, int]]:
    """Yield (name, kind, bases, body_start, body_end) for each
    ``class|struct Name [: bases] { body }`` in scrubbed text."""
    cls_re = re.compile(r"\b(class|struct)\s+([A-Za-z_]\w*)\s*(?::\s*([^{;]*))?\{")
    for m in cls_re.finditer(text):
        bases = []
        if m.group(3):
            for part in m.group(3).split(","):
                # keep 'virtual' in the token — 13.1.2/15.1.2 key off it;
                # consumers that need the plain class name strip it themselves
                token = part.replace("public", " ").replace("protected", " ") \
                           .replace("private", " ").strip()
                if token:
                    bases.append(re.sub(r"<.*", "", token).strip())
        body_close = SourceIndex.match_brace(text, m.end() - 1)
        if body_close < 0:
            continue
        yield m.group(2), m.group(1), bases, m.end() - 1, body_close


def _decl_types(text: str) -> Dict[str, str]:
    """Approximate map of declared name -> declared type word, from simple
    single declarators ``Type name`` (pointer/array aware).  Basic type
    keywords (bool/int/unsigned/...) ARE recorded — the essential-type
    detectors (7.0.x, 8.3.1) key off them."""
    out: Dict[str, str] = {}
    decl_re = re.compile(
        r"\b([A-Za-z_][\w:]*)\s*(\*\s*)?(\w+)\s*(?:\[[^\]]*\])?\s*[;=,)]"
    )
    for m in decl_re.finditer(text):
        tname, star, var = m.group(1), m.group(2), m.group(3)
        if tname in _CTRL_KEYWORDS or var in _CTRL_KEYWORDS or var in _TYPE_KEYWORDS:
            continue
        out.setdefault(var, (tname + " *" if star else tname))
    return out


def _top_level_units(inner: str) -> List[str]:
    """Split a function body into top-level statement units (brace groups stay whole)."""
    units: List[str] = []
    cur: List[str] = []
    depth = 0
    for ch in inner:
        cur.append(ch)
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                units.append("".join(cur))
                cur = []
        elif ch == ";" and depth == 0:
            units.append("".join(cur))
            cur = []
    if cur and "".join(cur).strip():
        units.append("".join(cur))
    return units


def _returns_on_all_paths(inner: str) -> bool:
    """Rough control-flow check: does the last top-level unit guarantee exit?"""
    units = _top_level_units(inner)
    if not units:
        return False
    final = units[-1].strip()
    if final.startswith(("return", "throw")):
        return True
    if final.startswith("else"):
        return "return" in final or "throw" in final
    if final.startswith("if"):
        return "else" in final and ("return" in final or "throw" in final)
    if re.match(r"^\w+[^;]*\{", final) and final.endswith("}"):
        if re.match(r"^\bwhile\s*\(\s*(?:true|1)\s*\)", final) and "break" in final:
            return False
        return True
    return False


class MisraCppSemantic:
    ENGINE = "misra-cpp-semantic"
    STANDARD = "MISRA C++:2023"

    def __init__(self) -> None:
        self._meta = _cpp2023_meta()
        self._findings: List[Dict] = []
        self._idx: SourceIndex | None = None

    # -- finding helper ----------------------------------------------------
    def _finding(self, rule_id: str, line: int, desc: str) -> None:
        title, category = self._meta.get(rule_id, ("", "Required"))
        self._findings.append(
            {
                "file": str(self._path),
                "line": line,
                "rule_id": rule_id,
                "standard": self.STANDARD,
                "severity": category,
                "engine": self.ENGINE,
                "description": desc or title,
            }
        )

    # -- entry point --------------------------------------------------------
    def run(self, file_path) -> List[Dict]:
        p = Path(file_path)
        if p.suffix.lower() not in _CPP_EXTS:
            return []
        self._path = p
        self._findings = []
        try:
            idx = SourceIndex(p)
        except Exception:
            return []
        self._idx = idx

        detectors = (
            self._r0_group,
            self._r4_1_2,
            self._r5_literal_group,
            self._r6_group_a,
            self._r6_group_b,
            self._r7_group,
            self._r8_group_a,
            self._r8_group_b,
            self._r9_group,
            self._r10_group,
            self._r11_12_group,
            self._r13_14_group,
            self._r15_16_17_group,
            self._r18_group,
            self._r19_group_a,
            self._r19_group_b,
            self._r21_group,
            self._r22_23_24_25_26_group,
            self._r28_group,
        )
        for det in detectors:
            try:
                det(idx)
            except Exception:
                continue
        return self._findings

    # ------------------------------------------------------------------
    # Rule 0.0.1 — unreachable statements after return
    # ------------------------------------------------------------------
    def _r0_0_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\breturn\b", idx.text):
            semi = idx.text.find(";", m.end())
            if semi < 0:
                continue
            # return inside a braceless control body is not a statement start
            back = idx.text[: m.start()].rstrip()
            if back.endswith(")"):
                op = back.rfind("(")
                kw = re.search(r"([A-Za-z_]\w*)\s*$", idx.text[:op])
                if kw and kw.group(1) in ("if", "for", "while"):
                    continue
            if back.endswith(("else", "do", ":", ",")):
                continue
            depth = _brace_depth(idx.text, m.start())
            nxt = idx.text.find("}", semi)
            if nxt < 0:
                continue
            # the '}' closing the block that contains the return sits at the
            # SAME pre-depth (its own '{' is counted before it)
            if _brace_depth(idx.text, nxt) == depth:
                tail = idx.text[semi + 1 : nxt]
                if tail.strip():
                    self._finding(
                        "Rule 0.0.1",
                        idx.line_of_offset(semi + 1),
                        "statement follows 'return' in the same block — unreachable",
                    )

    # ------------------------------------------------------------------
    # Rules 0.2.1 / 0.2.2 — unused local variables / unused parameters
    # ------------------------------------------------------------------
    _LOCAL_DECL_RE = re.compile(
        r"\b(?:u?int(?:8|16|32|64)_t|bool|char|float|double|auto|size_t)\s+&?\s*"
        r"([A-Za-z_]\w*)\s*(?:=[^;,]*)?;"
    )

    def _r0_2_1(self, idx: SourceIndex) -> None:
        for name, _params, _h, bopen, bclose in _fn_bodies(idx.text):
            body = idx.text[bopen + 1 : bclose]
            for dm in self._LOCAL_DECL_RE.finditer(body):
                var = dm.group(1)
                if len(re.findall(rf"\b{re.escape(var)}\b", body)) <= 1:
                    self._finding(
                        "Rule 0.2.1",
                        idx.line_of_offset(bopen + 1 + dm.start()),
                        f"local variable '{var}' declared but never used",
                    )

    def _r0_2_2(self, idx: SourceIndex) -> None:
        for name, params, _h, bopen, bclose in _fn_bodies(idx.text):
            body = idx.text[bopen + 1 : bclose]
            for param in params:
                if param in ("void",):
                    continue
                if not re.search(rf"\b{re.escape(param)}\b", body):
                    self._finding(
                        "Rule 0.2.2",
                        idx.line_of_offset(_h if _h else bopen),
                        f"parameter '{param}' of '{name}' is never used",
                    )

    # ------------------------------------------------------------------
    # Rule 0.2.3 — types with limited visibility used at least once
    # ------------------------------------------------------------------
    def _r0_2_3(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"\bstatic\s+(?:union|struct|enum|typedef)\s+([A-Za-z_]\w*)", idx.text
        ):
            tag = m.group(1)
            if len(re.findall(rf"\b{re.escape(tag)}\b", idx.text)) <= 1:
                self._finding(
                    "Rule 0.2.3",
                    idx.line_of_offset(m.start()),
                    f"'{tag}' has limited visibility but is never used",
                )

    def _r0_group(self, idx: SourceIndex) -> None:
        self._r0_0_1(idx)
        self._r0_2_1(idx)
        self._r0_2_2(idx)
        self._r0_2_3(idx)

    # ------------------------------------------------------------------
    # Rule 4.1.2 — deprecated features
    # ------------------------------------------------------------------
    def _r4_1_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bregister\b|throw\s*\(\s*[A-Za-z_]|throw\s*\(\s*\)", idx.text):
            kind = "register storage class" if m.group(0).startswith("register") \
                else "dynamic exception specification"
            self._finding(
                "Rule 4.1.2",
                idx.line_of_offset(m.start()),
                f"use of deprecated feature: {kind}",
            )

    # ------------------------------------------------------------------
    # Rules 5.7.3 / 5.10.1 / 5.13.x — lexical rules (run on raw text)
    # ------------------------------------------------------------------
    _VALID_ESCAPES = set("'\"?\\abfnrtvxuU01234567")

    def _r5_7_3(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"//[^\n]*\\(?:\r?\n)", idx.raw):
            self._finding(
                "Rule 5.7.3",
                idx.line_of_offset(m.start()),
                "line-splice (backslash-newline) inside a // comment",
            )

    def _r5_10_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b__[A-Za-z_]\w*\b", idx.text):
            if not m.group(0).startswith("__"):
                continue
            self._finding(
                "Rule 5.10.1",
                idx.line_of_offset(m.start()),
                f"identifier '{m.group(0)}' uses a reserved leading underscore form",
            )

    _LITERAL_RE = re.compile(r"'(?:\\.|[^'\\\n])'|\"(?:\\.|[^\"\\\n])*\"")

    def _r5_13_1(self, idx: SourceIndex) -> None:
        for lit in self._LITERAL_RE.finditer(idx.raw):
            for esc in re.finditer(r"\\(.)", lit.group(0)):
                if esc.group(1) not in self._VALID_ESCAPES:
                    self._finding(
                        "Rule 5.13.1",
                        idx.line_of_offset(lit.start()),
                        f"invalid escape sequence '\\{esc.group(1)}' in literal",
                    )
                    break

    def _r5_13_2(self, idx: SourceIndex) -> None:
        for lit in self._LITERAL_RE.finditer(idx.raw):
            for m in re.finditer(r"\\x[0-9a-fA-F]+([g-zG-Z_])", lit.group(0)):
                self._finding(
                    "Rule 5.13.2",
                    idx.line_of_offset(lit.start()),
                    f"hex escape sequence absorbs following '{m.group(1)}' — "
                    "escape not correctly terminated",
                )
                break

    def _r5_13_4(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b0[xX]([0-9a-fA-F]{4,})(?![\wuUlL])", idx.text):
            if m.group(1)[0].lower() >= "8":
                self._finding(
                    "Rule 5.13.4",
                    idx.line_of_offset(m.start()),
                    f"'{m.group(0)}' sets the sign bit but has no 'u' suffix",
                )
        for m in re.finditer(r"\b(3276[89]|327[7-9]\d|[4-9]\d{4,})(?![\wuUlL.])", idx.text):
            self._finding(
                "Rule 5.13.4",
                idx.line_of_offset(m.start()),
                f"'{m.group(0)}' exceeds INT_MAX but has no 'u' suffix",
            )

    def _r5_13_5(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b\d+l[lLuU]?\b", idx.text):
            self._finding(
                "Rule 5.13.5",
                idx.line_of_offset(m.start()),
                f"'{m.group(0)}' uses lowercase 'l' as the first suffix character",
            )

    def _r5_13_6(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b\d{10,}[lL](?![lLuU])\b", idx.text):
            self._finding(
                "Rule 5.13.6",
                idx.line_of_offset(m.start()),
                f"'{m.group(0)}' has long long range but only a single 'L' suffix",
            )

    def _r5_13_7(self, idx: SourceIndex) -> None:
        pat = re.compile(
            r'\b(u8|u|U|L)?\s*"((?:\\.|[^"\\])*)"\s*(u8|u|U|L)?\s*"'
        )
        for m in pat.finditer(idx.raw):
            p1, p2 = m.group(1) or "", m.group(3) or ""
            if p1 != p2:
                self._finding(
                    "Rule 5.13.7",
                    idx.line_of_offset(m.start()),
                    f"string literals with different encoding prefixes "
                    f"('{p1 or 'plain'}' and '{p2 or 'plain'}') are concatenated",
                )

    def _r5_literal_group(self, idx: SourceIndex) -> None:
        self._r5_7_3(idx)
        self._r5_10_1(idx)
        self._r5_13_1(idx)
        self._r5_13_2(idx)
        self._r5_13_4(idx)
        self._r5_13_5(idx)
        self._r5_13_6(idx)
        self._r5_13_7(idx)

    # ------------------------------------------------------------------
    # Chapter 6
    # ------------------------------------------------------------------

    _NS_OK_HEADS = frozenset(
        (
            "extern static inline constexpr consteval constinit const typedef "
            "namespace using class struct enum union template friend operator "
            "public private protected virtual explicit mutable thread_local "
            "return goto break continue throw new delete sizeof alignof typeid "
            "if else for while do switch case default try catch"
        ).split()
    )

    def _r6_0_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b(\w+)\s+(\w+)\s*\(\s*\)\s*;", idx.text):
            if m.group(1) in _TYPE_KEYWORDS or m.group(1) == "return":
                continue
            self._finding(
                "Rule 6.0.1",
                idx.line_of_offset(m.start()),
                f"'{m.group(1)} {m.group(2)}();' parses as a function "
                f"declaration, not a default-constructed object",
            )

    def _r6_0_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bextern\b[^;()]*\b\w+\s*\[\s*\]\s*;", idx.text):
            self._finding(
                "Rule 6.0.2",
                idx.line_of_offset(m.start()),
                "extern array declaration omits the array bound",
            )

    def _r6_0_3(self, idx: SourceIndex) -> None:
        text = idx.text
        for line in range(1, idx.n_lines + 1):
            off = idx.offset_of_line(line)
            body = idx.line_text(line, scrubbed=True).strip()
            if not body or "(" in body or not body.endswith(";"):
                continue
            if _brace_depth(text, off) != 0:
                continue
            head = body.split()[0]
            if head in self._NS_OK_HEADS or head.startswith("#"):
                continue
            if re.match(r"^[A-Za-z_][\w:<>]*\s+[A-Za-z_]\w*\s*(?:=[^;]*)?;$", body):
                self._finding(
                    "Rule 6.0.3",
                    line,
                    f"'{body}' declares a name in the global namespace",
                )

    def _r6_0_4(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bmain\s*\(", idx.text):
            if _brace_depth(idx.text, m.start()) >= 1:
                self._finding(
                    "Rule 6.0.4",
                    idx.line_of_offset(m.start()),
                    "'main' is only permitted as a global function",
                )

    def _r6_2_4(self, idx: SourceIndex) -> None:
        if not idx.is_header:
            return
        text = idx.text
        for m in re.finditer(r"\b\w+\s+(\w+)\s*(?:=[^;]*)?;", text):
            if _brace_depth(text, m.start()) != 0:
                continue
            head = m.group(0).split()[0]
            if head in ("extern", "static", "inline", "constexpr", "consteval"):
                continue
            if re.match(r"^[A-Za-z_][\w:<>]*$", head):
                self._finding(
                    "Rule 6.2.4",
                    idx.line_of_offset(m.start()),
                    f"'{m.group(0).rstrip(';')}' is defined (not declared) in a header",
                )

    def _r6_4_1(self, idx: SourceIndex) -> None:
        text = idx.text
        globals_: Dict[str, int] = {}
        for m in re.finditer(
            r"\b[A-Za-z_][\w:<>]*\s+(\w+)\s*(?:=[^;]*)?;", text
        ):
            if _brace_depth(text, m.start()) == 0:
                head = m.group(0).split()[0]
                if head not in self._NS_OK_HEADS:
                    globals_[m.group(1)] = m.start()
        for name, goff in globals_.items():
            for m in re.finditer(
                r"\{" + r"[^{};]*" + r"\b" + re.escape(name) + r"\s*[;=]", text
            ):
                # depth at the NAME (group offset), not at the '{' the match
                # starts from — the '{' itself sits one level shallower
                if m.start(0) < goff:
                    continue
                depth_at_name = _brace_depth(text, m.start() + m.group(0).rfind(name))
                if depth_at_name >= 1:
                    self._finding(
                        "Rule 6.4.1",
                        idx.line_of_offset(m.start()),
                        f"inner declaration hides outer variable '{name}'",
                    )
                    break

    def _r6_4_2(self, idx: SourceIndex) -> None:
        text = idx.text
        classes = list(_class_bodies(text))
        for name, _kind, bases, bstart, bend in classes:
            member_fns: set = set()
            for fm in re.finditer(r"\b(\w+)\s*\([^;{}()]*\)\s*(?:const\s*)?(?:override\s*)?\{", text[bstart:bend]):
                if fm.group(1) not in _CTRL_KEYWORDS:
                    member_fns.add(fm.group(1))
            if not member_fns or not bases:
                continue
            derived_inner = text[bstart:bend]
            for base in bases:
                base = base.replace("virtual", " ").strip()
                if not base:
                    continue
                for bname, _bk, _bb, bbs, bbe in classes:
                    if bname != base:
                        continue
                    base_fns = set()
                    for fm in re.finditer(r"\b(\w+)\s*\([^;{}()]*\)\s*(?:const\s*)?(?:override\s*)?\{", text[bbs:bbe]):
                        base_fns.add(fm.group(1))
                    shared = member_fns & base_fns
                    for fn in shared:
                        if not re.search(
                            r"\busing\s+" + re.escape(base) + r"\s*::\s*" + re.escape(fn) + r"\b",
                            derived_inner,
                        ) and not re.search(
                            r"\b" + re.escape(fn) + r"\s*\([^;{}()]*\)\s*(?:const\s*)?(?:override|final)\b",
                            derived_inner,
                        ):
                            self._finding(
                                "Rule 6.4.2",
                                idx.line_of_offset(bstart),
                                f"derived member '{fn}' conceals base class "
                                f"'{base}' function without 'using {base}::{fn}'",
                            )

    def _r6_4_3(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(
            r"\btemplate\s*<[^{}]*?\bclass\s+(\w+)\s*>\s*class\s+(\w+)\s*:\s*public\s+\1\b",
            text,
        ):
            tparam, cname = m.group(1), m.group(2)
            cm = None
            for name, _k, _b, bs, be in _class_bodies(text):
                if name == cname:
                    cm = (bs, be)
                    break
            if not cm:
                continue
            body = text[cm[0] : cm[1]]
            for call in re.finditer(r"(\w+)\s*\(", body):
                fn = call.group(1)
                if fn in _CTRL_KEYWORDS or fn == cname:
                    continue
                pre = body[: call.start()].rstrip()
                if pre.endswith(".") or pre.endswith("->") or pre.endswith("::"):
                    continue
                # a member-function DEFINITION header ('fn(...) {') is not a call
                copen = body.find("(", call.start())
                cclose = SourceIndex.match_paren(body, copen)
                if cclose >= 0 and body[cclose + 1 : cclose + 8].lstrip().startswith("{"):
                    continue
                self._finding(
                    "Rule 6.4.3",
                    idx.line_of_offset(cm[0] + call.start()),
                    f"unqualified '{fn}(...)' in a template deriving from a "
                    f"dependent base; use 'this->{fn}'",
                )
                break

    def _r6_group_a(self, idx: SourceIndex) -> None:
        self._r6_0_1(idx)
        self._r6_0_2(idx)
        self._r6_0_3(idx)
        self._r6_0_4(idx)
        self._r6_2_4(idx)
        self._r6_4_1(idx)
        self._r6_4_2(idx)
        self._r6_4_3(idx)

    def _r6_5_1(self, idx: SourceIndex) -> None:
        text = idx.text
        if idx.is_header:
            return
        for m in re.finditer(r"\b\w+\s+(\w+)\s*\([^;{}]*\)\s*\{", text):
            if _brace_depth(text, m.start()) != 0:
                continue
            head = m.group(0).split()[0]
            if head in ("static", "inline", "constexpr", "consteval", "extern",
                        "template"):
                continue
            if "template" in text[max(0, m.start() - 80): m.start() + 2]:
                continue
            fname = m.group(1)
            if fname == "main":
                continue
            self._finding(
                "Rule 6.5.1",
                idx.line_of_offset(m.start()),
                f"function '{fname}' has external linkage in a source file",
            )
        for m in re.finditer(r"\b\w+\s+(\w+)\s*(?:=[^;]*)?;", text):
            if _brace_depth(text, m.start()) != 0:
                continue
            frag = m.group(0)
            head = frag.split()[0]
            if head in ("extern", "static", "inline", "constexpr", "consteval", "const",
                        "template"):
                continue
            if "const" in frag:
                continue
            if "template" in text[max(0, m.start() - 80): m.start()]:
                continue
            self._finding(
                "Rule 6.5.1",
                idx.line_of_offset(m.start()),
                f"variable '{m.group(1)}' has external linkage in a source file",
            )

    def _r6_5_2(self, idx: SourceIndex) -> None:
        if not idx.is_header:
            return
        for m in re.finditer(r"\bstatic\b", idx.text):
            if _brace_depth(idx.text, m.start()) == 0:
                self._finding(
                    "Rule 6.5.2",
                    idx.line_of_offset(m.start()),
                    "'static' gives internal linkage to a header declaration",
                )
                return

    def _r6_7_1(self, idx: SourceIndex) -> None:
        text = idx.text
        class_ranges = [(bs, be) for _n, _k, _b, bs, be in _class_bodies(text)]
        for m in re.finditer(r"\bstatic\b(?!.*?\()", text):
            off = m.start()
            if _brace_depth(text, off) < 1:
                continue
            if any(bs <= off <= be for bs, be in class_ranges):
                continue
            self._finding(
                "Rule 6.7.1",
                idx.line_of_offset(off),
                "local static variable introduces hidden mutable state",
            )

    def _r6_7_2(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\b(?:\w+\s+)+(\w+)\s*(?:=[^;]*)?;", text):
            off = m.start()
            frag = m.group(0)
            if _brace_depth(text, off) != 0:
                if not self._in_namespace(text, off):
                    continue
            if "const" in frag or "constexpr" in frag:
                continue
            head = frag.split()[0]
            if head in self._NS_OK_HEADS:
                continue
            if "(" in frag:
                continue
            if re.match(r"^[A-Za-z_][\w:<>]*\s+[A-Za-z_]\w*\s*(?:=[^;]*)?;$", frag):
                self._finding(
                    "Rule 6.7.2",
                    idx.line_of_offset(off),
                    f"global variable '{m.group(1)}' — prefer a function-local "
                    f"static or encapsulation",
                )

    @staticmethod
    def _in_namespace(text: str, off: int) -> bool:
        depth = 0
        for i in range(off):
            c = text[i]
            if c == "{":
                depth += 1
            elif c == "}":
                depth -= 1
        if depth == 0:
            return False
        head = text.rfind("namespace", 0, off)
        if head == -1:
            return False
        between = text[head:off]
        return between.count("{") - between.count("}") == 1 and ";" not in between.split("{", 1)[0]

    def _r6_8_4(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\b\w+\s*&\s*\w+\s*\(", text):
            open_paren = m.end() - 1
            close_paren = SourceIndex.match_paren(text, open_paren)
            if close_paren < 0:
                continue
            tail = text[close_paren + 1 : close_paren + 40]
            if not re.match(r"^\s*(?:const\s*)?(?:&|&&)", tail):
                self._finding(
                    "Rule 6.8.4",
                    idx.line_of_offset(m.start()),
                    "reference-returning function lacks a ref-qualifier; "
                    "lvalue binding is uncontrolled",
                )

    def _r6_9_1(self, idx: SourceIndex) -> None:
        decls: Dict[str, str] = {}
        for m in re.finditer(r"\bextern\s+([^;{}]+?)\s+(\w+)\s*;", idx.text):
            decls.setdefault(m.group(2), m.group(1).strip())
        seen: set = set()
        for m in re.finditer(r"\bextern\s+([^;{}]+?)\s+(\w+)\s*;", idx.text):
            name, typ = m.group(2), m.group(1).strip()
            if name in decls and decls[name] != typ and (name, typ) not in seen:
                seen.add((name, typ))
                self._finding(
                    "Rule 6.9.1",
                    idx.line_of_offset(m.start()),
                    f"'{name}' declared extern with inconsistent types "
                    f"('{decls[name]}' and '{typ}')",
                )

    def _r6_9_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"\b(?:unsigned\s+|signed\s+)?(?:short\s|long\s|int\s)\s*\w+\s*(?:=[^;]*)?;",
            idx.text,
        ):
            frag = m.group(0)
            if re.search(r"\bint\s+main\b", frag):
                continue
            if re.search(r"\w+\s*\(", frag):
                continue
            self._finding(
                "Rule 6.9.2",
                idx.line_of_offset(m.start()),
                f"'{frag.strip().rstrip(';')}' uses a standard integer type "
                f"instead of a fixed-width type",
            )

    def _r6_group_b(self, idx: SourceIndex) -> None:
        self._r6_5_1(idx)
        self._r6_5_2(idx)
        self._r6_7_1(idx)
        self._r6_7_2(idx)
        self._r6_8_4(idx)
        self._r6_9_1(idx)
        self._r6_9_2(idx)

    # ------------------------------------------------------------------
    # Chapter 7 — conversions
    # ------------------------------------------------------------------

    def _r7_0_1(self, idx: SourceIndex) -> None:
        types = _decl_types(idx.text)
        for name, t in types.items():
            if t != "bool":
                continue
            n = re.escape(name)
            pat = re.compile(
                r"~\s*" + n + r"\b|\b" + n + r"\s*[*/%^]\s*\w|[^+\-\w]\s*[+\-*/%^]\s*" + n + r"\b"
            )
            m = pat.search(idx.text)
            if m:
                self._finding(
                    "Rule 7.0.1",
                    idx.line_of_offset(m.start()),
                    f"bool '{name}' used in arithmetic/bitwise context",
                )

    def _r7_0_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b(?:if|while)\s*\(\s*!?\s*\d+\s*\)", idx.text):
            self._finding(
                "Rule 7.0.2",
                idx.line_of_offset(m.start()),
                "integral constant used where a bool is required",
            )

    def _r7_0_3(self, idx: SourceIndex) -> None:
        types = _decl_types(idx.text)
        for m in re.finditer(r"\b(\w+)\s*=\s*'(?:\\.|[^'])'\s*;", idx.text):
            t = types.get(m.group(1), "")
            if t in _SIGNED_INT_TYPES or t in _UNSIGNED_INT_TYPES or t == "char":
                self._finding(
                    "Rule 7.0.3",
                    idx.line_of_offset(m.start()),
                    f"numeric value of a character literal assigned to '{m.group(1)}'",
                )

    def _r7_0_4(self, idx: SourceIndex) -> None:
        types = _decl_types(idx.text)
        for m in re.finditer(r"~\s*(\w+)\b", idx.text):
            if types.get(m.group(1), "") in _SIGNED_INT_TYPES:
                self._finding(
                    "Rule 7.0.4",
                    idx.line_of_offset(m.start()),
                    f"bitwise ~ applied to signed '{m.group(1)}'",
                )

    _NARROW_TYPES = frozenset(("int8_t", "int16_t", "uint8_t", "uint16_t"))
    _WIDE_TYPES = frozenset(("int32_t", "int64_t", "uint32_t", "uint64_t"))

    def _r7_0_5(self, idx: SourceIndex) -> None:
        types = _decl_types(idx.text)
        small = {"uint8_t", "uint16_t", "unsigned char"}
        for m in re.finditer(r"~\s*(\w+)\b", idx.text):
            if types.get(m.group(1), "") in small:
                self._finding(
                    "Rule 7.0.5",
                    idx.line_of_offset(m.start()),
                    f"~ on '{m.group(1)}' promotes to signed int and flips high bits",
                )

    def _r7_0_6(self, idx: SourceIndex) -> None:
        types = _decl_types(idx.text)
        for m in re.finditer(r"\b(\w+)\s*=\s*(\w+)\s*;", idx.text):
            lhs, rhs = m.group(1), m.group(2)
            if types.get(lhs, "") in self._NARROW_TYPES and types.get(rhs, "") in self._WIDE_TYPES:
                self._finding(
                    "Rule 7.0.6",
                    idx.line_of_offset(m.start()),
                    f"narrowing assignment '{lhs} = {rhs}' without static_cast",
                )

    def _r7_11_2(self, idx: SourceIndex) -> None:
        text = idx.text
        arrays: set = set()
        for m in re.finditer(r"\b\w+\s+(\w+)\s*\[\s*\d*\s*\]\s*[;=,]", text):
            arrays.add(m.group(1))
        for m in re.finditer(r"\b\w+\s*\(\s*([A-Za-z_]\w*)\s*[,)]", text):
            arg = m.group(1)
            if arg in arrays:
                nxt = text[m.end() - 1 : m.end()]
                if nxt in (")", ","):
                    self._finding(
                        "Rule 7.11.2",
                        idx.line_of_offset(m.start()),
                        f"array '{arg}' passed as a bare pointer (implicit decay)",
                    )

    def _r7_11_3(self, idx: SourceIndex) -> None:
        fn_names = {f[0] for f in _fn_bodies(idx.text)}
        for m in re.finditer(r"\b(?:if|while)\s*\(\s*([A-Za-z_]\w*)\s*\)", idx.text):
            if m.group(1) in fn_names:
                self._finding(
                    "Rule 7.11.3",
                    idx.line_of_offset(m.start()),
                    f"function name '{m.group(1)}' converted to a pointer outside a call",
                )

    def _r7_group(self, idx: SourceIndex) -> None:
        self._r7_0_1(idx)
        self._r7_0_2(idx)
        self._r7_0_3(idx)
        self._r7_0_4(idx)
        self._r7_0_5(idx)
        self._r7_0_6(idx)
        self._r7_11_2(idx)
        self._r7_11_3(idx)

    # ------------------------------------------------------------------
    # Chapter 8 — expressions
    # ------------------------------------------------------------------

    def _r8_0_1(self, idx: SourceIndex) -> None:
        pat = re.compile(r"(?:<<|>>)[^()\n;]*[+\-]\s*\w|\w\s*[+\-][^()\n;]*(?:<<|>>)")
        for m in pat.finditer(idx.text):
            self._finding(
                "Rule 8.0.1",
                idx.line_of_offset(m.start()),
                "shift mixed with additive operators without parentheses",
            )
            break

    def _r8_1_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\[\s*[=&]\s*\]\s*\(", idx.text):
            self._finding(
                "Rule 8.1.1",
                idx.line_of_offset(m.start()),
                "implicit by-reference capture captures 'this' implicitly",
            )

    def _r8_1_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\[\s*[=&](?!\w)\s*\]", idx.text):
            self._finding(
                "Rule 8.1.2",
                idx.line_of_offset(m.start()),
                "default capture ([=]/[&]); list each captured entity explicitly",
            )

    def _r8_2_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\breinterpret_cast\s*<[^>]*\*\s*>", idx.text):
            self._finding(
                "Rule 8.2.1",
                idx.line_of_offset(m.start()),
                "reinterpret_cast on a pointer into a virtual-base hierarchy",
            )

    def _r8_2_4(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\(\s*[A-Za-z_]\w*\s*\)\s*0x[0-9a-fA-F]+", idx.text):
            self._finding(
                "Rule 8.2.4",
                idx.line_of_offset(m.start()),
                "C-style cast of an integer to a function pointer",
            )

    def _r8_2_9(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\btypeid\s*\(\s*[A-Za-z_]\w*\s*\)", idx.text):
            self._finding(
                "Rule 8.2.9",
                idx.line_of_offset(m.start()),
                "typeid applied directly to a polymorphic operand — "
                "typeid(*ptr) gives the dynamic type",
            )

    def _r8_group_a(self, idx: SourceIndex) -> None:
        self._r8_0_1(idx)
        self._r8_1_1(idx)
        self._r8_1_2(idx)
        self._r8_2_1(idx)
        self._r8_2_4(idx)
        self._r8_2_9(idx)

    def _r8_3_1(self, idx: SourceIndex) -> None:
        types = _decl_types(idx.text)
        for m in re.finditer(r"(?<![-\w])-\s*(\w+)\b", idx.text):
            if types.get(m.group(1), "") in _UNSIGNED_INT_TYPES:
                self._finding(
                    "Rule 8.3.1",
                    idx.line_of_offset(m.start()),
                    f"unary minus applied to unsigned '{m.group(1)}'",
                )

    def _r8_3_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"(?:return|=|\(|,)\s*\+(?!\+)\s*[\w(]", idx.text):
            self._finding(
                "Rule 8.3.2",
                idx.line_of_offset(m.start()),
                "unary + has no defined benefit",
            )

    def _r8_18_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\[[^\][]*=(?!=)[^\][]*\]", idx.text):
            self._finding(
                "Rule 8.18.2",
                idx.line_of_offset(m.start()),
                "assignment result used as a subscript",
            )

    def _r8_19_1(self, idx: SourceIndex) -> None:
        pat = re.compile(r"(?<![\w'])\(\s*[^(){};=]*?,\s*[^(){};=]*?\s*\)")
        for m in pat.finditer(idx.text):
            inner = m.group(0)
            if inner.count(",") != 1:
                continue
            pre = idx.text[: m.start()].rstrip()
            if pre.endswith(("=", "return", "(", ",")):
                self._finding(
                    "Rule 8.19.1",
                    idx.line_of_offset(m.start()),
                    "comma operator used",
                )

    def _r8_20_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b(\d+)[uU]\s*-\s*(\d+)[uU]\b", idx.text):
            if int(m.group(2)) > int(m.group(1)):
                self._finding(
                    "Rule 8.20.1",
                    idx.line_of_offset(m.start()),
                    f"'{m.group(0)}' wraps below zero in unsigned arithmetic",
                )

    def _r8_group_b(self, idx: SourceIndex) -> None:
        self._r8_3_1(idx)
        self._r8_3_2(idx)
        self._r8_18_2(idx)
        self._r8_19_1(idx)
        self._r8_20_1(idx)

    # ------------------------------------------------------------------
    # Chapter 9 — statements
    # ------------------------------------------------------------------

    def _r9_2_1(self, idx: SourceIndex) -> None:
        pat = re.compile(r"^\s*[A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*\s*\{[^{}]*\}\s*;\s*$")
        for line in range(1, idx.n_lines + 1):
            if pat.match(idx.line_text(line, scrubbed=True)):
                self._finding(
                    "Rule 9.2.1",
                    line,
                    "cast written as a statement has no effect",
                )

    def _r9_3_1(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\b(?:if|for|while)\s*\(", text):
            close = SourceIndex.match_paren(text, m.end() - 1)
            if close < 0:
                continue
            nxt = text[close + 1 : close + 20].lstrip()
            if nxt and nxt[0] not in "{;":
                self._finding(
                    "Rule 9.3.1",
                    idx.line_of_offset(m.start()),
                    "control statement without a compound ({ ... }) body",
                )

    def _r9_4_1(self, idx: SourceIndex) -> None:
        text = idx.text
        n_else_if = len(re.findall(r"\belse\s+if\b", text))
        n_else = len(re.findall(r"\belse\b", text))
        if n_else_if >= 1 and n_else - n_else_if == 0:
            self._finding(
                "Rule 9.4.1",
                idx.line_of_offset(text.find("else if")),
                "if ... else-if chain lacks a final terminating else",
            )

    def _r9_4_2(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\bswitch\s*\(", text):
            close = SourceIndex.match_paren(text, m.end() - 1)
            if close < 0:
                continue
            body_open = text.find("{", close)
            if body_open < 0:
                continue
            body_close = SourceIndex.match_brace(text, body_open)
            if body_close < 0:
                continue
            body = text[body_open:body_close]
            if not re.search(r"\bdefault\b", body):
                self._finding(
                    "Rule 9.4.2",
                    idx.line_of_offset(m.start()),
                    "switch statement has no default clause",
                )
            dm = re.search(r"\bdefault\s*:", body)
            if dm and re.search(r"\bcase\b", body[dm.end():]):
                self._finding(
                    "Rule 9.4.2",
                    idx.line_of_offset(m.start()),
                    "case label appears after the default clause",
                )

    def _r9_5_1(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\bfor\s*\(", text):
            close = SourceIndex.match_paren(text, m.end() - 1)
            if close < 0:
                continue
            header = text[m.end():close]
            if ":" in header:
                continue
            dm = re.search(r"\b(?:\w+\s+)?(\w+)\s*=", header)
            if not dm:
                continue
            var = dm.group(1)
            body_open = text.find("{", close)
            if body_open < 0:
                continue
            body_close = SourceIndex.match_brace(text, body_open)
            if body_close < 0:
                continue
            body = text[body_open:body_close]
            if re.search(r"\[\s*" + re.escape(var) + r"\s*\]", body):
                self._finding(
                    "Rule 9.5.1",
                    idx.line_of_offset(m.start()),
                    f"index loop over '{var}' — a range-based for is applicable",
                )

    def _r9_5_2(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\bfor\s*\(", text):
            close = SourceIndex.match_paren(text, m.end() - 1)
            if close < 0:
                continue
            header = text[m.end():close]
            cm = re.search(r":\s*(.+)$", header, re.S)
            if not cm:
                continue
            rng = cm.group(1)
            calls = re.findall(r"\w\s*\(", rng)
            if len(calls) >= 2:
                self._finding(
                    "Rule 9.5.2",
                    idx.line_of_offset(m.start()),
                    "range expression of a range-based for contains multiple calls",
                )

    _LABEL_RE = re.compile(r"^\s*(\w+)\s*:", re.M)

    def _r9_6_2_3(self, idx: SourceIndex) -> None:
        text = idx.text
        labels: Dict[str, int] = {}
        for lm in self._LABEL_RE.finditer(text):
            name = lm.group(1)
            if name in _CTRL_KEYWORDS or name in ("case", "default", "public", "private", "protected"):
                continue
            labels.setdefault(name, lm.start(1))
        for gm in re.finditer(r"\bgoto\s+(\w+)\s*;", text):
            name = gm.group(1)
            if name not in labels:
                continue
            gdepth = _brace_depth(text, gm.start())
            ldepth = _brace_depth(text, labels[name])
            if ldepth > gdepth:
                self._finding(
                    "Rule 9.6.2",
                    idx.line_of_offset(gm.start()),
                    f"goto '{name}' jumps into a nested block",
                )
            if labels[name] < gm.start():
                self._finding(
                    "Rule 9.6.3",
                    idx.line_of_offset(gm.start()),
                    f"goto '{name}' is not a forward goto",
                )

    def _r9_6_5(self, idx: SourceIndex) -> None:
        text = idx.text
        class_names = {c[0] for c in _class_bodies(text)}
        for name, _params, hstart, bopen, bclose in _fn_bodies(text):
            pre = text[:hstart].rstrip()
            if pre and pre[-1] in "[<(,+":
                continue
            pre_tok = re.findall(r"[A-Za-z_~]\w*", pre[-40:] if pre else "")
            ret = pre_tok[-1] if pre_tok else ""
            if ret == "void" or ret.startswith("~") or ret in class_names:
                continue
            inner = text[bopen + 1 : bclose]
            if inner.strip() and not _returns_on_all_paths(inner):
                self._finding(
                    "Rule 9.6.5",
                    idx.line_of_offset(hstart),
                    f"function '{name}' may reach the end without a return",
                )

    def _r9_group(self, idx: SourceIndex) -> None:
        self._r9_2_1(idx)
        self._r9_3_1(idx)
        self._r9_4_1(idx)
        self._r9_4_2(idx)
        self._r9_5_1(idx)
        self._r9_5_2(idx)
        self._r9_6_2_3(idx)
        self._r9_6_5(idx)

    # ------------------------------------------------------------------
    # Chapter 10 — declarations / enums
    # ------------------------------------------------------------------

    def _r10_0_1(self, idx: SourceIndex) -> None:
        text = idx.text
        seg_start = 0
        for m in re.finditer(r"[;{}]", text):
            seg = text[seg_start : m.start()]
            seg_start = m.end()
            if "(" in seg or "{" in seg or "<" in seg or "operator" in seg:
                continue
            if seg.count(",") >= 1 and re.search(r"\b\w+\s+\w+", seg):
                head = seg.split()[0]
                if head in _TYPE_KEYWORDS or head in self._NS_OK_HEADS:
                    continue
                self._finding(
                    "Rule 10.0.1",
                    idx.line_of_offset(m.start()),
                    f"multiple declarators in '{seg.strip()[:50]}'",
                )

    def _r10_1_1(self, idx: SourceIndex) -> None:
        text = idx.text
        for name, _params, _hs, bopen, bclose in _fn_bodies(text):
            header = text[max(0, _hs - 200) : bopen]
            for pm in re.finditer(r"(\w+)\s*&\s*(\w+)\s*[,)]", header):
                start = pm.start()
                seg_start = max(header.rfind(",", 0, start), header.rfind("(", 0, start))
                if re.search(r"\bconst\b", header[seg_start : start + len(pm.group(0))]):
                    continue
                typ, pname = pm.group(1), pm.group(2)
                body = text[bopen + 1 : bclose]
                if re.search(r"\b" + re.escape(pname) + r"\s*(?:\[[^\]]*\]\s*)?=[^=]", body):
                    continue
                if re.search(r"(?:\+\+|--)\s*" + re.escape(pname) + r"\b|\b" + re.escape(pname) + r"\s*(?:\+\+|--)", body):
                    continue
                self._finding(
                    "Rule 10.1.1",
                    idx.line_of_offset(bopen),
                    f"parameter '{pname}' of type '{typ} &' should be 'const {typ} &'",
                )
                break

    def _r10_1_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bvolatile\s+[^;()=]*\w+\s*\(", idx.text):
            self._finding(
                "Rule 10.1.2",
                idx.line_of_offset(m.start()),
                "volatile return type is inappropriate",
            )

    def _r10_2_1_2_3(self, idx: SourceIndex) -> None:
        text = idx.text
        unscoped_enums: set = set()
        for m in re.finditer(r"\benum\s+(?:class\s+|struct\s+)?(\w+)?\s*(:[^{]*)?\{", text):
            name = m.group(1) or ""
            has_type = bool(m.group(2))
            is_class = bool(re.match(r"\benum\s+(?:class|struct)\b", m.group(0)))
            open_b = m.end() - 1
            close_b = SourceIndex.match_brace(text, open_b)
            if close_b < 0:
                continue
            body = text[open_b + 1 : close_b]
            if not is_class:
                self._finding(
                    "Rule 10.2.2",
                    idx.line_of_offset(m.start()),
                    f"unscoped enum '{name or '<unnamed>'}' — use 'enum class'",
                )
                if not has_type:
                    self._finding(
                        "Rule 10.2.1",
                        idx.line_of_offset(m.start()),
                        f"enum '{name or '<unnamed>'}' lacks an explicit underlying type",
                    )
                unscoped_enums.add(name)
            for em in re.finditer(r"(\w+)\s*(?:=[^,}]*)?\s*[,}]", body):
                unscoped_enums.add(em.group(1))
        for name in unscoped_enums:
            if not name:
                continue
            n = re.escape(name)
            for am in re.finditer(
                r"\b" + n + r"\s*[+\-*/%]|[+\-*/%]\s*" + n + r"\b", text
            ):
                pre = text[: am.start()].rstrip()
                if pre.endswith("=") or pre.endswith("(") or pre.endswith(","):
                    self._finding(
                        "Rule 10.2.3",
                        idx.line_of_offset(am.start()),
                        f"arithmetic on enumerator '{name}'",
                    )
                    break

    def _r10_3_1(self, idx: SourceIndex) -> None:
        if idx.is_header and re.search(r"\bnamespace\s*\{", idx.text):
            self._finding(
                "Rule 10.3.1",
                idx.line_of_offset(idx.text.find("namespace {")),
                "unnamed namespace in a header",
            )

    def _r10_group(self, idx: SourceIndex) -> None:
        self._r10_0_1(idx)
        self._r10_1_1(idx)
        self._r10_1_2(idx)
        self._r10_2_1_2_3(idx)
        self._r10_3_1(idx)

    # ------------------------------------------------------------------
    # Chapters 11–12 — pointers, bit-fields
    # ------------------------------------------------------------------

    def _r11_3_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\*\s*\*\s*\*", idx.text):
            self._finding(
                "Rule 11.3.2",
                idx.line_of_offset(m.start()),
                "pointer-to-pointer-to-pointer exceeds two levels of indirection",
            )

    def _r11_6_3(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\benum\s+(?:class\s+|struct\s+)?\w*\s*(:[^{]*)?\{", text):
            open_b = m.end() - 1
            close_b = SourceIndex.match_brace(text, open_b)
            if close_b < 0:
                continue
            body = text[open_b + 1 : close_b]
            implicit: set = set()
            for em in re.finditer(r"(?:^|,)\s*(\w+)\s*(?![=])", body):
                implicit.add(em.group(1))
            for em in re.finditer(r"(?:^|,)\s*(\w+)\s*=\s*([^,}]+)", body):
                val = em.group(2)
                for im in implicit:
                    if re.search(r"\b" + re.escape(im) + r"\b", val):
                        self._finding(
                            "Rule 11.6.3",
                            idx.line_of_offset(open_b),
                            f"explicit enumerator value depends on the implicit "
                            f"value of '{im}'",
                        )
                        break
                else:
                    continue
                break

    def _r12_2_1_2_3(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"(?:^|[;{}])\s*([A-Za-z_][\w:]*)\s+(\w+)\s*:\s*(\d+)\s*;", text, re.M):
            typ, name, width = m.group(1), m.group(2), int(m.group(3))
            self._finding(
                "Rule 12.2.1",
                idx.line_of_offset(m.start()),
                f"bit-field '{name}' — bit-fields are implementation-defined",
            )
            if typ.split()[-1] in ("char", "short", "long", "float", "double"):
                self._finding(
                    "Rule 12.2.2",
                    idx.line_of_offset(m.start()),
                    f"bit-field '{name}' has non-unsigned type '{typ}'",
                )
            if width == 1 and typ.split()[-1] not in ("bool",) and "unsigned" not in typ:
                self._finding(
                    "Rule 12.2.3",
                    idx.line_of_offset(m.start()),
                    f"1-bit bit-field '{name}' with signed type is not 0/1",
                )

    def _r11_12_group(self, idx: SourceIndex) -> None:
        self._r11_3_2(idx)
        self._r11_6_3(idx)
        self._r12_2_1_2_3(idx)

    # ------------------------------------------------------------------
    # Chapters 13–14 — classes / inheritance
    # ------------------------------------------------------------------

    def _r13_1_1_2(self, idx: SourceIndex) -> None:
        text = idx.text
        base_seen: Dict[str, bool] = {}
        for name, _kind, bases, bstart, _be in _class_bodies(text):
            for base in bases:
                b = base.replace("public", "").replace("protected", "") \
                        .replace("private", "").replace("virtual", "").strip()
                is_virt = "virtual" in base
                if b and b in base_seen and base_seen[b] != is_virt:
                    self._finding(
                        "Rule 13.1.2",
                        idx.line_of_offset(bstart),
                        f"base '{b}' is inherited both virtually and non-virtually",
                    )
                if b:
                    base_seen[b] = is_virt
        for m in re.finditer(r"\b(?:class|struct)\s+\w+\s*:[^{]*\bvirtual\b", text):
            self._finding(
                "Rule 13.1.1",
                idx.line_of_offset(m.start()),
                "virtual base class inheritance",
            )

    def _r13_3_1_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"\bvirtual\b[^;{}]*\boverride\b|[^;{}]*\boverride\b[^;{}]*\bvirtual\b", idx.text
        ):
            self._finding(
                "Rule 13.3.1",
                idx.line_of_offset(m.start()),
                "'override' already implies virtual; 'virtual' is redundant",
            )
        for m in re.finditer(r"\boverride\b", idx.text):
            line = idx.line_text(idx.line_of_offset(m.start()), scrubbed=True)
            if re.search(r"\([^()]*=[^=]", line):
                self._finding(
                    "Rule 13.3.2",
                    idx.line_of_offset(m.start()),
                    "overriding function declares default arguments",
                )

    def _r13_3_4(self, idx: SourceIndex) -> None:
        text = idx.text
        pat = re.compile(r"&\s*(\w+)\s*::\s*(\w+)\s*([!=])=\s*&\s*\1::(\w+)")
        for m in pat.finditer(text):
            cls = m.group(1)
            for cname, _k, _b, bs, be in _class_bodies(text):
                if cname != cls:
                    continue
                body = text[bs:be]
                if re.search(r"\bvirtual\b[^;{]*\b" + re.escape(m.group(2)) + r"\s*\(", body) or re.search(
                    r"\bvirtual\b[^;{]*\b" + re.escape(m.group(4)) + r"\s*\(", body
                ):
                    self._finding(
                        "Rule 13.3.4",
                        idx.line_of_offset(m.start()),
                        "comparing pointers to members of virtual functions "
                        "is not portable",
                    )

    def _r14_1_1(self, idx: SourceIndex) -> None:
        text = idx.text
        for name, kind, _bases, bs, be in _class_bodies(text):
            body = text[bs:be]
            cur_access = "private" if kind == "class" else "public"
            segs: List[Tuple[str, str]] = []
            pos = 0
            for lm in re.finditer(r"\b(public|private|protected)\s*:", body):
                segs.append((body[pos : lm.start()], cur_access))
                cur_access = lm.group(1)
                pos = lm.end()
            segs.append((body[pos:], cur_access))
            accesses: set = set()
            for seg, acc in segs:
                if re.search(r"\b\w+\s+\w+\s*(?:\[[^\]]*\])?\s*;", seg) and not re.search(
                    r"\w\s*\(", seg
                ):
                    accesses.add(acc)
            if len(accesses) > 1:
                self._finding(
                    "Rule 14.1.1",
                    idx.line_of_offset(bs),
                    f"data members of '{name}' have mixed access",
                )

    def _r13_14_group(self, idx: SourceIndex) -> None:
        self._r13_1_1_2(idx)
        self._r13_3_1_2(idx)
        self._r13_3_4(idx)
        self._r14_1_1(idx)

    # ------------------------------------------------------------------
    # Chapter 15 — special member functions
    # ------------------------------------------------------------------

    def _r15_0_1(self, idx: SourceIndex) -> None:
        text = idx.text
        for name, _kind, _bases, bs, be in _class_bodies(text):
            body = text[bs:be]
            has_dtor = re.search(r"~" + re.escape(name) + r"\s*\(", body)
            if not has_dtor:
                continue
            has_assign = re.search(r"operator\s*=", body)
            has_copy = re.search(re.escape(name) + r"\s*\(\s*const\s", body)
            has_move = re.search(r"&&", body)
            if not (has_assign and has_copy and has_move):
                missing = [
                    lbl
                    for lbl, ok in (
                        ("copy constructor", has_copy),
                        ("move constructor", has_move),
                        ("copy assignment", has_assign),
                    )
                    if not ok
                ]
                self._finding(
                    "Rule 15.0.1",
                    idx.line_of_offset(bs),
                    f"'{name}' declares a destructor but not: {', '.join(missing)}",
                )

    def _r15_0_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bvolatile\b", idx.text):
            line = idx.line_text(idx.line_of_offset(m.start()), scrubbed=True)
            if re.search(r"\b\w+\s*&?\s*\w*\s*\(.*\bvolatile\b.*\)", line):
                self._finding(
                    "Rule 15.0.2",
                    idx.line_of_offset(m.start()),
                    "copy/move special member takes a volatile parameter",
                )
                return

    def _r15_1_2(self, idx: SourceIndex) -> None:
        text = idx.text
        for name, _kind, bases, bs, be in _class_bodies(text):
            vbase = None
            for base in bases:
                if "virtual" in base:
                    b = base.replace("virtual", "").replace("public", "") \
                            .replace("protected", "").replace("private", "").strip()
                    if b:
                        vbase = b
                        break
            if not vbase:
                continue
            for cname, _k, _b, cbs, cbe in _class_bodies(text):
                if cname != name:
                    continue
                for fm in re.finditer(
                    r"\b" + re.escape(name) + r"\s*\([^;{}()]*\)\s*(:[^{]*)?\{", text[cbs:cbe]
                ):
                    init = fm.group(1) or ""
                    if not re.search(r"\b" + re.escape(vbase) + r"\s*[({]", init):
                        self._finding(
                            "Rule 15.1.2",
                            idx.line_of_offset(cbs + fm.start()),
                            f"constructor of '{name}' does not explicitly "
                            f"initialize virtual base '{vbase}'",
                        )

    def _r15_1_3(self, idx: SourceIndex) -> None:
        text = idx.text
        for name, _kind, _bases, bs, be in _class_bodies(text):
            body = text[bs:be]
            for m in re.finditer(r"(?:^|[;{}])\s*(explicit\s+)?\s*" + re.escape(name) + r"\s*\(([^;{}()]*)\)\s*(?::[^{]*)?\{", body):
                if m.group(1):
                    continue
                params = m.group(2).strip()
                if not params:
                    continue
                if params.count(",") != 0:
                    continue
                first = params.split()[0].rstrip("&*")
                if first == name:
                    continue
                self._finding(
                    "Rule 15.1.3",
                    idx.line_of_offset(bs + m.start()),
                    f"single-argument constructor of '{name}' is not explicit",
                )

    def _r15_1_4(self, idx: SourceIndex) -> None:
        text = idx.text
        for name, _kind, _bases, bs, be in _class_bodies(text):
            body = text[bs:be]
            members = set()
            for mm in re.finditer(r"\b\w+\s+(\w+)\s*(?:\[[^\]]*\])?\s*;", body):
                if not re.search(r"\w\s*\(", mm.group(0)):
                    members.add(mm.group(1))
            if not members:
                continue
            for cm in re.finditer(
                r"\b" + re.escape(name) + r"\s*\([^;{}()]*\)\s*(?::[^{]*)?\{", body
            ):
                init = cm.group(0)[: cm.group(0).find("{")]
                ctor_open = cm.end() - 1
                ctor_close = SourceIndex.match_brace(text, bs + ctor_open)
                if ctor_close < 0:
                    continue
                cbody = text[bs + ctor_open + 1 : ctor_close]
                for am in re.finditer(r"\b(" + "|".join(re.escape(x) for x in members) + r")\s*=[^=]", cbody):
                    if not re.search(r"\b" + re.escape(am.group(1)) + r"\s*[({]", init):
                        self._finding(
                            "Rule 15.1.4",
                            idx.line_of_offset(bs + cm.start()),
                            f"member '{am.group(1)}' assigned in constructor body "
                            f"but not in the member initializer list",
                        )
                        break

    def _r15_1_5(self, idx: SourceIndex) -> None:
        text = idx.text
        for name, _kind, _bases, bs, be in _class_bodies(text):
            body = text[bs:be]
            ctors = re.findall(r"\b" + re.escape(name) + r"\s*\(", body)
            if len(ctors) >= 2 and "initializer_list" in body:
                self._finding(
                    "Rule 15.1.5",
                    idx.line_of_offset(bs),
                    f"'{name}' has an initializer_list constructor alongside "
                    f"other constructors",
                )

    def _r15_16_17_group(self, idx: SourceIndex) -> None:
        self._r15_0_1(idx)
        self._r15_0_2(idx)
        self._r15_1_2(idx)
        self._r15_1_3(idx)
        self._r15_1_4(idx)
        self._r15_1_5(idx)
        self._r16_5_1(idx)
        self._r16_5_2(idx)
        self._r16_6_1(idx)
        self._r17_8_1(idx)

    # ------------------------------------------------------------------
    # Chapters 16–17 — operators / templates
    # ------------------------------------------------------------------

    def _r16_5_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\boperator\s*&&|\boperator\s*\|\|", idx.text):
            self._finding(
                "Rule 16.5.1",
                idx.line_of_offset(m.start()),
                "overloading && or || loses short-circuit evaluation",
            )

    def _r16_5_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\boperator\s*&\s*\(\s*\)", idx.text):
            self._finding(
                "Rule 16.5.2",
                idx.line_of_offset(m.start()),
                "unary operator& (address-of) overload loses the object address",
            )

    def _r16_6_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"\boperator\s*\S+\s*\(\s*[^()]*\)\s*(?:const\s*)?\{", idx.text
        ):
            params = m.group(0)[m.group(0).find("(") : m.group(0).rfind(")")]
            if params.count(",") == 0 and params.strip():
                self._finding(
                    "Rule 16.6.1",
                    idx.line_of_offset(m.start()),
                    "symmetric binary operator overloaded as a member function; "
                    "make it a non-member",
                )

    def _r17_8_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\btemplate\s*<\s*>\s*\w", idx.text):
            self._finding(
                "Rule 17.8.1",
                idx.line_of_offset(m.start()),
                "explicit template specialization",
            )

    # ------------------------------------------------------------------
    # Chapter 18 — exceptions
    # ------------------------------------------------------------------

    def _r18_1_1(self, idx: SourceIndex) -> None:
        text = idx.text
        ptr_types = {n for n, t in _decl_types(text).items() if t.endswith(" *")}
        for m in re.finditer(r"\bthrow\s+new\b", text):
            self._finding(
                "Rule 18.1.1",
                idx.line_of_offset(m.start()),
                "throwing a pointer to a new object leaks on uncaught paths",
            )
        for m in re.finditer(r"\bthrow\s+(\w+)\s*[;)]", text):
            if m.group(1) in ptr_types:
                self._finding(
                    "Rule 18.1.1",
                    idx.line_of_offset(m.start()),
                    f"throwing pointer '{m.group(1)}' instead of an exception object",
                )

    def _r18_1_2(self, idx: SourceIndex) -> None:
        text = idx.text
        catch_spans: List[Tuple[int, int]] = []
        for m in re.finditer(r"\bcatch\s*\(", text):
            close = SourceIndex.match_paren(text, m.end() - 1)
            open_b = text.find("{", close)
            if open_b < 0:
                continue
            close_b = SourceIndex.match_brace(text, open_b)
            if close_b > 0:
                catch_spans.append((open_b, close_b))
        for m in re.finditer(r"\bthrow\s*;", text):
            if not any(s <= m.start() <= e for s, e in catch_spans):
                self._finding(
                    "Rule 18.1.2",
                    idx.line_of_offset(m.start()),
                    "empty rethrow outside a catch handler",
                )

    def _r18_3_1(self, idx: SourceIndex) -> None:
        if re.search(r"\btry\b", idx.text) and not re.search(r"\bcatch\s*\(\s*\.\.\.\s*\)", idx.text):
            self._finding(
                "Rule 18.3.1",
                idx.line_of_offset(idx.text.find("try")),
                "try block has no catch-all handler",
            )

    def _r18_3_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bcatch\s*\(\s*([\w:]+)\s+(?:const\s+)?\w+\s*\)", idx.text):
            if "&" not in m.group(0):
                self._finding(
                    "Rule 18.3.2",
                    idx.line_of_offset(m.start()),
                    f"exception caught by value: '{m.group(0)}' — catch by const reference",
                )

    def _r18_3_3(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\b\w+\s*\(([^;{}()]*)\)\s*try\b", text):
            params = m.group(1)
            open_b = m.end() - 1
            close_b = SourceIndex.match_brace(text, open_b)
            if close_b < 0:
                continue
            body = text[open_b + 1 : close_b]
            for part in params.split(","):
                words = part.replace("&", " ").split()
                if len(words) >= 2 and words[-1] in body:
                    self._finding(
                        "Rule 18.3.3",
                        idx.line_of_offset(m.start()),
                        f"function-try-block references parameter '{words[-1]}'",
                    )
                    break

    def _r18_4_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bnoexcept\s*\(\s*false\s*\)", idx.text):
            self._finding(
                "Rule 18.4.1",
                idx.line_of_offset(m.start()),
                "noexcept(false) on a destructor can throw",
            )

    def _r18_5_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"\b(?:std\s*::\s*)?(?:abort|exit|quick_exit|_Exit|terminate)\s*\(", idx.text
        ):
            self._finding(
                "Rule 18.5.2",
                idx.line_of_offset(m.start()),
                "program-terminating function called",
            )

    def _r18_group(self, idx: SourceIndex) -> None:
        self._r18_1_1(idx)
        self._r18_1_2(idx)
        self._r18_3_1(idx)
        self._r18_3_2(idx)
        self._r18_3_3(idx)
        self._r18_4_1(idx)
        self._r18_5_2(idx)

    # ------------------------------------------------------------------
    # Chapter 19 — preprocessor
    # ------------------------------------------------------------------

    _PP_DIRECTIVES = frozenset(
        "define undef include if ifdef ifndef elif else endif line error pragma".split()
    )
    _PP_EXPR_WHITELIST = frozenset(
        "defined true false sizeof int char long short signed unsigned bool "
        "float double void if elif else and or not".split()
    )

    def _r19_0_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"^\s*#\s*(\w+)", idx.text, re.M):
            if m.group(1) not in self._PP_DIRECTIVES:
                self._finding(
                    "Rule 19.0.1",
                    idx.line_of_offset(m.start()),
                    f"'#{m.group(1)}' is not a standard preprocessing directive",
                )

    def _r19_0_3(self, idx: SourceIndex) -> None:
        inc = re.search(r"^\s*#\s*include\b", idx.raw, re.M)
        if not inc:
            return
        head = idx.raw[: inc.start()]
        for i, line in enumerate(head.splitlines(), 1):
            if line.strip() and not line.lstrip().startswith("#"):
                self._finding(
                    "Rule 19.0.3",
                    i,
                    "code precedes the first #include directive",
                )
                return

    def _r19_0_4(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"^\s*#\s*undef\s+(\w+)", text, re.M):
            name = m.group(1)
            dm = re.search(r"^\s*#\s*define\s+" + re.escape(name) + r"\b", text[: m.start()], re.M)
            if not dm:
                self._finding(
                    "Rule 19.0.4",
                    idx.line_of_offset(m.start()),
                    f"#{name}' was not defined in this translation unit",
                )

    def _r19_1_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"^\s*#\s*(?:if|elif)\b[^\n]*\bdefined\s+(\d|\))", idx.text, re.M):
            self._finding(
                "Rule 19.1.1",
                idx.line_of_offset(m.start()),
                "'defined' applied to a non-identifier",
            )

    def _r19_1_2(self, idx: SourceIndex) -> None:
        depth = 0
        for m in re.finditer(r"^\s*#\s*(\w+)", idx.text, re.M):
            tok = m.group(1)
            if tok in ("if", "ifdef", "ifndef"):
                depth += 1
            elif tok == "endif":
                if depth == 0:
                    self._finding(
                        "Rule 19.1.2",
                        idx.line_of_offset(m.start()),
                        "#endif without a matching #if in this file",
                    )
                else:
                    depth -= 1
            elif tok in ("else", "elif") and depth == 0:
                self._finding(
                    "Rule 19.1.2",
                    idx.line_of_offset(m.start()),
                    f"#{tok} without a matching #if in this file",
                )

    def _r19_1_3(self, idx: SourceIndex) -> None:
        text = idx.text
        defined_names = set(re.findall(r"^\s*#\s*define\s+(\w+)", text, re.M))
        for m in re.finditer(r"^\s*#\s*(?:if|elif)\b(.*)$", text, re.M):
            expr = m.group(1)
            expr = re.sub(r"defined\s*\(\s*\w+\s*\)|defined\s+\w+", " ", expr)
            for tok in re.findall(r"\b[A-Za-z_]\w*\b", expr):
                if tok not in defined_names and tok not in self._PP_EXPR_WHITELIST:
                    self._finding(
                        "Rule 19.1.3",
                        idx.line_of_offset(m.start()),
                        f"identifier '{tok}' used in #{m.group(0).strip()[1:].split()[0]} "
                        f"but not defined by a #define in this file",
                    )
                    break

    def _r19_2_1(self, idx: SourceIndex) -> None:
        if not idx.is_header:
            return
        raw_head = "\n".join(idx.raw.splitlines()[:10])
        if "#pragma once" in raw_head:
            return
        im = re.search(r"^\s*#\s*ifndef\s+(\w+)", raw_head, re.M)
        if im:
            dm = re.search(r"^\s*#\s*define\s+" + re.escape(im.group(1)) + r"\b", raw_head, re.M)
            if dm:
                return
        self._finding(
            "Rule 19.2.1",
            1,
            "header has neither #pragma once nor an include guard",
        )

    def _r19_group_a(self, idx: SourceIndex) -> None:
        self._r19_0_1(idx)
        self._r19_0_3(idx)
        self._r19_0_4(idx)
        self._r19_1_1(idx)
        self._r19_1_2(idx)
        self._r19_1_3(idx)
        self._r19_2_1(idx)

    @staticmethod
    def _parse_macros(text: str) -> Tuple[Dict[str, Tuple[List[str], str]], Dict[str, str]]:
        """(function-like macros name→(params,body), object-like name→body)."""
        fns: Dict[str, Tuple[List[str], str]] = {}
        objs: Dict[str, str] = {}
        for m in re.finditer(
            r"^[ \t]*#[ \t]*define[ \t]+(\w+)(\([ \t]*[^)]*\))?[ \t]*(.*)$", text, re.M
        ):
            name, paren, body = m.group(1), m.group(2), m.group(3)
            if paren is not None:
                params = [p.strip() for p in paren[1:-1].split(",") if p.strip()]
                fns[name] = (params, body)
            else:
                objs[name] = body
        return fns, objs

    def _r19_3_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"^\s*#\s*define\s+\w+\s*(\([^)]*\))?\s*(.*)$", idx.text, re.M):
            if re.search(r"#\s*\w+\s*##", m.group(2)):
                self._finding(
                    "Rule 19.3.2",
                    idx.line_of_offset(m.start()),
                    "# (stringize) result fed directly into ## (paste)",
                )

    def _r19_3_3(self, idx: SourceIndex) -> None:
        text = idx.text
        fns, objs = self._parse_macros(text)
        if not objs:
            return
        alt = "|".join(re.escape(n) for n in objs)
        for name, _params, _body in [(n, p, b) for n, (p, b) in fns.items()]:
            for cm in re.finditer(
                r"(?<!\w)" + re.escape(name) + r"\s*\(([^()]*)\)", text
            ):
                if text[: cm.start()].rstrip().endswith("define"):
                    continue
                args = cm.group(1)
                if not args:
                    continue
                for part in args.split(","):
                    tok = part.strip()
                    if re.fullmatch(alt, tok):
                        self._finding(
                            "Rule 19.3.3",
                            idx.line_of_offset(cm.start()),
                            f"macro argument '{tok}' is itself a macro",
                        )
                        break
                else:
                    continue
                break

    def _r19_3_4(self, idx: SourceIndex) -> None:
        text = idx.text
        fns, _objs = self._parse_macros(text)
        for name, (params, body) in fns.items():
            for p in params:
                naked = re.search(r"(?<![(\w])" + re.escape(p) + r"(?!\w)(?!\s*\))", body)
                if naked:
                    for cm in re.finditer(
                        r"(?<!\w)" + re.escape(name) + r"\s*\(([^()]*)\)", text
                    ):
                        if text[: cm.start()].rstrip().endswith("define"):
                            continue
                        args = cm.group(1).split(",")
                        if len(args) != len(params):
                            continue
                        for a in args:
                            if re.search(r"[+\-*/]", a.strip()):
                                self._finding(
                                    "Rule 19.3.4",
                                    idx.line_of_offset(cm.start()),
                                    f"macro argument '{a.strip()}' contains an operator; "
                                    f"'{p}' must be parenthesized in '{name}'",
                                )
                                break
                        else:
                            continue
                        break
                    else:
                        continue
                    break

    def _r19_3_5(self, idx: SourceIndex) -> None:
        raw = idx.raw
        fns, _objs = self._parse_macros(idx.text)
        for name in fns:
            for cm in re.finditer(r"(?<!\w)" + re.escape(name) + r"\s*\(", raw):
                if raw[: cm.start()].rstrip().endswith("define"):
                    continue
                close = SourceIndex.match_paren(raw, cm.end() - 1)
                if close < 0:
                    continue
                span = raw[cm.end() : close]
                dm = re.search(r"(?m)^\s*#", span)
                if dm:
                    self._finding(
                        "Rule 19.3.5",
                        idx.line_of_offset(cm.start()),
                        "preprocessing directive inside macro arguments",
                    )
                    break

    def _r19_group_b(self, idx: SourceIndex) -> None:
        self._r19_3_2(idx)
        self._r19_3_3(idx)
        self._r19_3_4(idx)
        self._r19_3_5(idx)

    # ------------------------------------------------------------------
    # Chapter 21 — standard library: memory / conversions
    # ------------------------------------------------------------------

    def _r21_2_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b(?:atof|atoi|atol|atoll)\s*\(", idx.text):
            self._finding(
                "Rule 21.2.1",
                idx.line_of_offset(m.start()),
                f"'{m.group(0).rstrip('(')}' cannot detect conversion errors",
            )

    def _r21_6_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"\bstd::(?:vector|string|deque|list|map|set|unordered_\w+)\b", idx.text
        ):
            self._finding(
                "Rule 21.6.1",
                idx.line_of_offset(m.start()),
                f"'{m.group(0)}' uses dynamic storage; forbidden in this project",
            )

    def _r21_6_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"=\s*new\s+\w", idx.text):
            self._finding(
                "Rule 21.6.2",
                idx.line_of_offset(m.start()),
                "raw new result assigned without an owner",
            )

    def _r21_6_3(self, idx: SourceIndex) -> None:
        pat = re.compile(
            r"\boperator\s+new\b|\boperator\s+delete\b|\balloca\b|"
            r"\bset_new_handler\b|\bnew\s*\(\s*(?!std\s*::\s*nothrow)"
        )
        for m in pat.finditer(idx.text):
            self._finding(
                "Rule 21.6.3",
                idx.line_of_offset(m.start()),
                "low-level dynamic-memory facility used",
            )

    def _r21_6_5(self, idx: SourceIndex) -> None:
        text = idx.text
        fwd_tags = set(re.findall(r"\b(?:class|struct)\s+(\w+)\s*;", text))
        types = _decl_types(text)
        for m in re.finditer(r"\bdelete\s+(\w+)\s*;", text):
            var = m.group(1)
            # pointer declarators record as 'Type *' — compare the base name
            base = types.get(var, "").replace(" *", "").strip()
            if base and base in fwd_tags:
                self._finding(
                    "Rule 21.6.5",
                    idx.line_of_offset(m.start()),
                    f"delete on '{var}' whose type is only forward-declared",
                )

    def _r21_10_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bva_(?:list|start|arg|end|copy)\b", idx.text):
            self._finding(
                "Rule 21.10.1",
                idx.line_of_offset(m.start()),
                "cstdarg varargs used — no type safety",
            )
            break
        inc = re.search(r"^\s*#\s*include\s*<(?:cstdarg|stdarg\.h)>", idx.text, re.M)
        if inc:
            self._finding(
                "Rule 21.10.1",
                idx.line_of_offset(inc.start()),
                "<cstdarg>/<stdarg.h> included — varargs are forbidden",
            )

    def _r21_group(self, idx: SourceIndex) -> None:
        self._r21_2_1(idx)
        self._r21_6_1(idx)
        self._r21_6_2(idx)
        self._r21_6_3(idx)
        self._r21_6_5(idx)
        self._r21_10_1(idx)

    # ------------------------------------------------------------------
    # Chapters 22–26 — assert / errno / smart ptr / C-lib / locale
    # ------------------------------------------------------------------

    _ASSERT_OK_IDS = frozenset(
        "sizeof int char long short signed unsigned bool true false NULL nullptr".split()
    )

    def _r22_3_1(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\bassert\s*\(", text):
            close = SourceIndex.match_paren(text, m.end() - 1)
            if close < 0:
                continue
            inner = text[m.end() : close]
            inner = re.sub(r'"(?:\\.|[^"\\])*"', " ", inner)
            ids = [
                t
                for t in re.findall(r"\b[A-Za-z_]\w*\b", inner)
                if t not in self._ASSERT_OK_IDS
            ]
            if not ids:
                self._finding(
                    "Rule 22.3.1",
                    idx.line_of_offset(m.start()),
                    "assert on a constant expression",
                )

    def _r22_4_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\berrno\s*=\s*(\d+)", idx.text):
            if m.group(1) != "0":
                self._finding(
                    "Rule 22.4.1",
                    idx.line_of_offset(m.start()),
                    "errno assigned a non-zero value",
                )

    def _r23_11_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(
            r"\b(?:std\s*::\s*)?(?:shared|unique)_ptr\s*<[^>]*>\s*\(\s*[A-Za-z_]\w*\s*[,)]",
            idx.text,
        ):
            self._finding(
                "Rule 23.11.1",
                idx.line_of_offset(m.start()),
                "smart pointer constructed from a raw pointer; use make_shared/make_unique",
            )

    def _r24_5_2(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\b(?:memcpy|memmove|memcmp)\s*\(", idx.text):
            self._finding(
                "Rule 24.5.2",
                idx.line_of_offset(m.start()),
                f"'{m.group(0).rstrip('(')}' on non-trivial types is unsafe",
            )

    def _r25_5_1_2(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\bsetlocale\s*\(|\bstd\s*::\s*locale\s*::\s*global", text):
            self._finding(
                "Rule 25.5.1",
                idx.line_of_offset(m.start()),
                "setlocale/locale::global changes global state",
            )
        risky: set = set()
        for m in re.finditer(
            r"\b(\w+)\s*=\s*(?:std\s*::\s*)?(?:localeconv|getenv)\s*\(", text
        ):
            risky.add(m.group(1))
        for name in risky:
            for am in re.finditer(
                r"\b" + re.escape(name) + r"\s*->\s*\w+(?:\s*\[[^\]]*\])?\s*=[^=]", text
            ):
                self._finding(
                    "Rule 25.5.2",
                    idx.line_of_offset(am.start()),
                    f"object returned to '{name}' is modified",
                )
                break

    def _r26_3_1(self, idx: SourceIndex) -> None:
        for m in re.finditer(r"\bstd\s*::\s*vector\s*<\s*bool\s*>", idx.text):
            self._finding(
                "Rule 26.3.1",
                idx.line_of_offset(m.start()),
                "std::vector<bool> is not a container of bools",
            )

    def _r22_23_24_25_26_group(self, idx: SourceIndex) -> None:
        self._r22_3_1(idx)
        self._r22_4_1(idx)
        self._r23_11_1(idx)
        self._r24_5_2(idx)
        self._r25_5_1_2(idx)
        self._r26_3_1(idx)

    # ------------------------------------------------------------------
    # Chapter 28 — move semantics
    # ------------------------------------------------------------------

    def _r28_6_1(self, idx: SourceIndex) -> None:
        types = _decl_types(idx.text)
        for m in re.finditer(r"\bstd\s*::\s*move\s*\(\s*(\w+)\s*\)", idx.text):
            if types.get(m.group(1), "") == "const" or re.search(
                r"\bconst\s+\w+\s+" + re.escape(m.group(1)) + r"\b", idx.text
            ):
                self._finding(
                    "Rule 28.6.1",
                    idx.line_of_offset(m.start()),
                    f"std::move on const lvalue '{m.group(1)}' performs a copy",
                )

    def _r28_6_2(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(
            r"\btemplate\s*<[^{}]*?\b(?:class|typename)\s+(\w+)\s*>\s*\n?\s*"
            r"(?:\w+\s+)*?(\w+)\s*\(\s*\1\s*&&\s+(\w+)\s*\)",
            text,
        ):
            tparam, fname, pname = m.group(1), m.group(2), m.group(3)
            open_b = text.find("{", m.end())
            if open_b < 0:
                continue
            close_b = SourceIndex.match_brace(text, open_b)
            if close_b < 0:
                continue
            body = text[open_b + 1 : close_b]
            if re.search(r"\b" + re.escape(pname) + r"\b", body) and "std::forward" not in body:
                self._finding(
                    "Rule 28.6.2",
                    idx.line_of_offset(m.start()),
                    f"forwarding reference '{pname}' used without std::forward "
                    f"in '{fname}'",
                )

    def _r28_6_3(self, idx: SourceIndex) -> None:
        text = idx.text
        for m in re.finditer(r"\bstd\s*::\s*move\s*\(\s*(\w+)\s*\)", text):
            name = m.group(1)
            # m.end()-1 is the CLOSING paren; match_paren wants the open one
            open_paren = text.rfind("(", m.start(), m.end())
            close = SourceIndex.match_paren(text, open_paren)
            if close < 0:
                continue
            tail = text[close + 1 :]
            um = re.search(r"\b" + re.escape(name) + r"\b", tail)
            if um:
                nxt = tail[um.end() : um.end() + 3]
                if not nxt.lstrip().startswith(("=", "[")):
                    self._finding(
                        "Rule 28.6.3",
                        idx.line_of_offset(close + 1 + um.start()),
                        f"'{name}' used after being moved from",
                    )

    def _r28_6_4(self, idx: SourceIndex) -> None:
        pat = re.compile(
            r"^[ \t]*(?:[\w:]+\s*\.\s*)?(?:remove|remove_if|unique|empty)\s*\([^;]*\)\s*;[ \t]*$",
            re.M,
        )
        for m in pat.finditer(idx.text):
            self._finding(
                "Rule 28.6.4",
                idx.line_of_offset(m.start()),
                "return value of a state-changing/query call discarded",
            )

    def _r28_group(self, idx: SourceIndex) -> None:
        self._r28_6_1(idx)
        self._r28_6_2(idx)
        self._r28_6_3(idx)
        self._r28_6_4(idx)
