"""
Control-flow defect analysis — Coverity DEADCODE / REVERSE_INULL families that the
data/taint/lock engines don't look for. Two intra-procedural, high-precision checks.

  CWE-561  Dead / unreachable code
    A statement that can never execute because it directly follows an unconditional
    control transfer (return / break / continue / goto) at the SAME block depth,
    before the block closes:
        return x;
        cleanup();      // <- unreachable
    Precision: a transfer that is the (brace-less) body of an if/else/for/while is
    CONDITIONAL and never starts a dead-code report; labels and switch cases end it
    (they are reachable jump targets).

  CWE-476  NULL check after dereference (REVERSE_INULL)
    A pointer dereferenced UNCONDITIONALLY at the function's top level and only
    NULL-checked afterwards — if it can be NULL the crash already happened, and the
    late check is misleading:
        p->len = 0;                 // unconditional deref
        if (p == NULL) return;      // <- too late
    Precision: only a top-level (depth-1) deref counts, the pointer must actually be
    NULL-checked later, and no reassignment may occur between the deref and the check.

Deliberately conservative — offline, no toolchain; findings carry a flow trace.
"""
import os
import re
import logging
from typing import List, Dict, Any, Tuple, Optional

logger = logging.getLogger("ControlFlow")

_ID = r"[A-Za-z_]\w*"
_CONTROL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
_HEADER_RE = re.compile(r"^\s*[A-Za-z_][\w\s\*\&]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")
_TRANSFER_RE = re.compile(r"^(return\b|break\s*$|continue\s*$|goto\s+\w+\s*$)")
_OPEN_CONTROL_RE = re.compile(r"^(if|for|while|switch)\s*\(|^else\b|^do\b")
_LABEL_RE = re.compile(r"^(case\b|default\s*:|" + _ID + r"\s*:(?!:))")
# a ++/-- applied to a variable (pre or post form) → the modified object.
_INCDEC_RE = re.compile(r"(?:\+\+|--)\s*(" + _ID + r")\b|\b(" + _ID + r")\s*(?:\+\+|--)")
# statements led by a control keyword are skipped for the sequence-point check: a
# for/while header legitimately separates its clauses with sequence points.
_STMT_LEADS_CTRL = re.compile(r"^(if|for|while|switch|else|do|return|case)\b")

# --- excessive stack use (CWE-770) ------------------------------------------
# byte size of the scalar element types we can size with certainty (unknown types
# and structs are skipped → no false positives from a type we can't measure).
_TYPE_SIZE = {
    "char": 1, "uchar": 1, "byte": 1, "bool": 1, "_Bool": 1,
    "int8_t": 1, "uint8_t": 1, "u8": 1, "s8": 1,
    "short": 2, "int16_t": 2, "uint16_t": 2, "wchar_t": 2, "u16": 2, "s16": 2,
    "int": 4, "unsigned": 4, "float": 4, "int32_t": 4, "uint32_t": 4, "u32": 4,
    "s32": 4, "long": 4,
    "double": 8, "int64_t": 8, "uint64_t": 8, "size_t": 8, "u64": 8, "s64": 8,
}
# a plain (non-static) local array declaration: [qualifiers] <type> name[dims...]
_ARRAY_DECL_RE = re.compile(
    r"^(?P<stat>static\s+|extern\s+)?(?:(?:const|volatile|register|auto)\s+)*"
    r"(?P<unsigned>unsigned\s+|signed\s+)?(?P<type>[A-Za-z_]\w*)\s+"
    r"(?P<name>[A-Za-z_]\w*)\s*(?P<dims>(?:\[\s*\d+\s*\])+)\s*(?:=|;|$)")
_DIM_RE = re.compile(r"\[\s*(\d+)\s*\]")
_SINGLE_OBJ_STACK_LIMIT = 65536      # a single local object bigger than 64 KB is excessive

# --- switch fall-through, goto, and __asm__ block analysis -------------------
# __asm__/__asm opaque-block detector (matches start of statement only)
_ASM_RE = re.compile(r'^\s*__?asm__?\s*[\(\[]')
# goto <label> as the full statement text
_GOTO_TARGET_RE = re.compile(r'^goto\s+([A-Za-z_]\w*)\s*$')
# case/default label prefix — [^:]+ stops at first colon so we don't over-consume
# when the case label is fused with the first body statement by _statements()
# e.g. "case 1:\n    printf(...);" →  text = "case 1:    printf(...)"
_CASE_START_RE = re.compile(r'^(case\s+[^:]+|default)\s*:')
# terminator that prevents switch fall-through
_FALL_TERM_RE = re.compile(r'^(break\b|return\b|goto\s+\w|throw\b|continue\b)')
# label-definition prefix: matches "label:" at the START of fused statement text
# (e.g. "loop:    if (i < n)" produced when _statements() buffers label+next-stmt)
_LABEL_PREFIX_RE = re.compile(r'^([A-Za-z_]\w*)\s*:(?!:)')
# keywords / pseudo-keywords that can legally appear before ':' but are not goto labels
_GOTO_LABEL_SKIP = _CONTROL_KW | {"case", "default", "public", "private", "protected"}


def _case_suffix(text: str) -> str:
    """Return the text AFTER 'case ...:' or 'default:' in a fused statement.

    _statements() often fuses a case label with the first statement in its body:
        "case 1:    printf(\"x\")"
    We need the suffix ("printf(\"x\")") to determine whether the case body ends
    with a terminator when the case label itself is the only stmt in its range."""
    m = _CASE_START_RE.match(text)
    if not m:
        return ""
    # Locate the literal colon that ends the case-label head
    colon_idx = text.index(':', m.start())
    return text[colon_idx + 1:].strip()


def _asm_brace(text: str) -> str:
    """Return 'asm' if *text* is an __asm__/__asm block (opaque, side-effecting),
    else return '' (a regular statement).  Downstream checks treat 'asm' like a
    structural brace — they skip it entirely rather than trying to parse assembly
    as C.  This preserves CFG continuity: the asm node exists in the sequence but
    contributes no data-flow, NULL-check, or transfer information."""
    return "asm" if _ASM_RE.match(text) else ""


def _stack_decl_bytes(stmt: str):
    """(bytes, type, name) for a plain local array declaration we can size, else None.
    `static`/`extern` arrays live in .bss/.data (not the stack) and are skipped; a
    non-constant dimension (VLA) or an unknown/struct element type is skipped too."""
    m = _ARRAY_DECL_RE.match(stmt)
    if not m or m.group("stat"):
        return None
    base = m.group("type")
    if base in _CONTROL_KW or base in ("return", "sizeof"):
        return None
    elem = _TYPE_SIZE.get(base)
    if elem is None:
        return None
    count = 1
    for d in _DIM_RE.findall(m.group("dims")):
        count *= int(d)
    if count == 0:
        return None
    return count * elem, base, m.group("name")


def _clean_lines(raw_lines: List[str]) -> List[str]:
    out, in_block = [], False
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


class _Func:
    __slots__ = ("name", "body")

    def __init__(self, name, body):
        self.name, self.body = name, body


def _parse_functions(clean: List[str], raw_text=None, language: str = "c") -> List[_Func]:
    # Prefer the real tree-sitter frontend when raw source is available (finds
    # multi-line signatures, trailing-return types, ctor init-lists, complex
    # declarators and C++ methods the regex header match below misses); else fall back.
    if raw_text is not None:
        try:
            from misra_guard import frontend
            _lang = "cpp" if language in ("cpp", "c++", "cxx", "cc", "hpp", "hh", "hxx") else "c"
            fr = frontend.functions(raw_text, clean, _lang)
            if fr is not None:
                return [_Func(name, body) for (name, _params, body) in fr]
        except Exception:
            pass
    funcs, i, n = [], 0, len(clean)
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
            funcs.append(_Func(name, body))
            i = j + 1
            continue
        i += 1
    return funcs


def _statements(body: List[Tuple[int, str]]):
    """Yield (lineno, text, depth, brace) for a function body, splitting on ';' and
    braces while tracking brace depth. brace is '{' , '}' or '' (a real statement).
    depth is the nesting depth the item sits at (depth AFTER a '}' , BEFORE a '{')."""
    out = []
    depth, pdepth = 0, 0
    buf, buf_line = "", None
    for lineno, code in body:
        for ch in code:
            if ch in "([":
                pdepth += 1
                buf += ch
            elif ch in ")]":
                pdepth -= 1
                buf += ch
            elif ch in "{}":
                if buf.strip():
                    _s = buf.strip()
                    out.append((buf_line or lineno, _s, depth, _asm_brace(_s)))
                buf, buf_line = "", None
                if ch == "{":
                    out.append((lineno, "{", depth, "{"))
                    depth += 1
                else:
                    depth -= 1
                    out.append((lineno, "}", depth, "}"))
            elif ch == ";" and pdepth == 0:
                if buf.strip():
                    _s = buf.strip()
                    out.append((buf_line or lineno, _s, depth, _asm_brace(_s)))
                buf, buf_line = "", None
            else:
                if buf_line is None and ch.strip():
                    buf_line = lineno
                buf += ch
    if buf.strip():
        _s = buf.strip()
        out.append((buf_line or 0, _s, depth, _asm_brace(_s)))
    return out


def _derefs(text: str, var: str) -> bool:
    if re.search(r"\b" + re.escape(var) + r"\s*(?:->|\[)", text):
        return True
    for m in re.finditer(r"\*\s*" + re.escape(var) + r"\b", text):
        pre = text[:m.start()].rstrip()
        if not pre or pre[-1] in "=(,&|!;{}?:+-":
            return True
    return False


def _null_checks(text: str, var: str) -> bool:
    v = re.escape(var)
    pats = [r"\bif\s*\(\s*!\s*" + v + r"\s*\)", r"\b" + v + r"\s*(?:==|!=)\s*(?:NULL|0|nullptr)",
            r"(?:NULL|0|nullptr)\s*(?:==|!=)\s*\b" + v + r"\b",
            r"\bif\s*\(\s*!?\s*" + v + r"\s*(?:\)|&&|\|\|)"]
    return any(re.search(p, text) for p in pats)


def _reassigns(text: str, var: str) -> bool:
    return bool(re.search(r"(?:^|[;{])\s*" + re.escape(var) +
                          r"\s*(?<![=!<>+\-*/%&|^])=(?!=)", text))


# --- TOCTOU race (CWE-362) -------------------------------------------------
_TOCTOU_CHECKS: Dict[str, int] = {
    "access": 0, "access64": 0, "faccessat": 1, "euidaccess": 0,
    "stat": 0, "stat64": 0, "lstat": 0, "lstat64": 0, "fstatat": 1,
}
_TOCTOU_USES: Dict[str, int] = {
    "open": 0, "open64": 0, "openat": 1,
    "fopen": 0, "fopen64": 0,
    "unlink": 0, "unlinkat": 1, "rename": 0, "renameat": 1,
    "rmdir": 0, "mkdir": 0, "mkdirat": 1,
    "chmod": 0, "fchmodat": 1, "chown": 0, "lchown": 0, "fchownat": 1,
    "creat": 0, "link": 0, "symlink": 1,
}
_TC_SKIP = frozenset({
    "NULL", "nullptr", "O_RDONLY", "O_WRONLY", "O_RDWR", "O_CREAT", "O_TRUNC",
    "O_EXCL", "O_APPEND", "F_OK", "R_OK", "W_OK", "X_OK", "AT_FDCWD",
    "S_IRUSR", "S_IWUSR", "S_IRGRP", "S_IROTH",
    "int", "char", "void", "const", "unsigned", "long", "short", "struct",
})


def _tc_call_arg(text: str, fn: str, arg_idx: int) -> Optional[str]:
    """Return the arg at arg_idx (0-based) for the first call to fn() in text,
    handling nested parentheses. Works whether fn() is a standalone statement or
    embedded in an if()/while() condition."""
    pat = re.compile(r'(?<![A-Za-z_\d])' + re.escape(fn) + r'\s*\(')
    m = pat.search(text)
    if not m:
        return None
    start = text.index('(', m.start())
    depth, j, n = 0, start, len(text)
    while j < n:
        if text[j] == '(':
            depth += 1
        elif text[j] == ')':
            depth -= 1
            if depth == 0:
                inner = text[start + 1:j]
                # Split on commas at depth 0
                parts, cur, d2 = [], [], 0
                for ch in inner:
                    if ch in '([': d2 += 1
                    elif ch in ')]': d2 -= 1
                    if ch == ',' and d2 == 0:
                        parts.append(''.join(cur).strip())
                        cur = []
                    else:
                        cur.append(ch)
                parts.append(''.join(cur).strip())
                if arg_idx < len(parts):
                    return parts[arg_idx]
                return None
        j += 1
    return None


def _first_path_var(expr: str) -> Optional[str]:
    """First bare identifier in expr that looks like a variable (not a flag/keyword)."""
    for tok in re.findall(r'[A-Za-z_]\w*', expr):
        if tok not in _TC_SKIP and not tok.startswith('O_') and not tok.startswith('S_'):
            return tok
    return None


class ControlFlowScanner:
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        clean = _clean_lines(raw)
        findings: List[Dict[str, Any]] = []
        for fn in _parse_functions(clean, "".join(raw), ext.lstrip(".")):
            stmts = _statements(fn.body)
            self._dead_code(filepath, stmts, findings)
            self._reverse_inull(filepath, stmts, findings)
            self._sequence_point(filepath, stmts, findings)
            self._stack_use(filepath, stmts, findings)
            self._toctou_race(filepath, stmts, findings)
            self._switch_fallthrough(filepath, stmts, findings)
            self._goto_flow(filepath, stmts, findings)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: x["line"]):
            k = (f["line"], f["cwe"])
            if k not in seen:
                seen.add(k)
                out.append(f)
        if out:
            logger.info("controlflow: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, flow):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "controlflow",
                "finding_type": "security", "security_category": cat, "description": desc,
                "flow": flow, "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow)}

    def _dead_code(self, filepath, stmts, findings):
        for i, (lineno, text, depth, brace) in enumerate(stmts):
            if brace or not _TRANSFER_RE.match(text):
                continue
            # The transfer must NOT be the braceless body of a control statement
            # (that would make it conditional). Find the previous real item.
            prev = None
            for k in range(i - 1, -1, -1):
                if stmts[k][3] == "":
                    prev = stmts[k]
                    break
                if stmts[k][3] == "{":       # start of this block → transfer is top-level
                    prev = None
                    break
            # prev is an "open control awaiting a braceless body" only if it is a
            # bare header ending at ')' (if/for/while/switch) or a lone else/do —
            # NOT a complete inline statement like `if(c) break`.
            if prev is not None and (
                (re.match(r"^(if|for|while|switch)\b", prev[1]) and prev[1].rstrip().endswith(")"))
                or re.match(r"^(else|do)\s*$", prev[1])):
                continue                     # conditional transfer — not unconditional
            # scan forward for the next executable statement at the same depth.
            for j in range(i + 1, len(stmts)):
                ln2, txt2, d2, br2 = stmts[j]
                if br2 == "}" and d2 < depth:
                    break                    # block closed → nothing unreachable here
                if br2:                      # a nested '{'/'}' — skip structural token
                    continue
                if d2 != depth:
                    continue
                if _LABEL_RE.match(txt2) or txt2.startswith("#"):
                    break                    # reachable jump target / preprocessor
                findings.append(self._mk(filepath, ln2, "CWE-561", "Required", "dead-code",
                    f"Unreachable code: this statement follows an unconditional "
                    f"'{text.split()[0]}' at line {lineno} in the same block and can never "
                    f"execute. Remove it or fix the control flow.",
                    [{"line": lineno, "desc": f"unconditional {text.split()[0]}"},
                     {"line": ln2, "desc": "code after it is unreachable"}]))
                break

    def _sequence_point(self, filepath, stmts, findings):
        """CWE-758 / MISRA C 13.2 — unsequenced modify-and-use of one object.

        Within a single full expression, a variable that is incremented/decremented
        (`++`/`--`) AND also read or written elsewhere in the SAME expression has an
        unspecified evaluation order → undefined behavior (`a[i] = i++;`, `i = i++;`,
        `f(i++, i);`). Conservative: control-keyword-led statements are skipped (a
        for/while header separates its clauses with sequence points), and a variable
        touched only once (`*p++ = *q++;`, `a[i++] = x;`) is well-defined and ignored."""
        for lineno, text, depth, brace in stmts:
            if brace or _STMT_LEADS_CTRL.match(text):
                continue
            modified = set()
            for m in _INCDEC_RE.finditer(text):
                modified.add(m.group(1) or m.group(2))
            for var in modified:
                if not var:
                    continue
                # standalone occurrences of `var`, excluding struct-field uses (.x/->x)
                occ = len(re.findall(r"(?<![\w.>])" + re.escape(var) + r"\b", text))
                if occ >= 2:
                    findings.append(self._mk(filepath, lineno, "CWE-758", "Required",
                        "sequence-point",
                        f"Unsequenced modification and use of '{var}': it is modified by "
                        f"'++'/'--' and also read or written elsewhere in the same expression, "
                        f"whose evaluation order is unspecified — undefined behavior "
                        f"(MISRA C:2012 Rule 13.2). Split the modification into its own statement.",
                        [{"line": lineno, "desc": f"'{var}' modified and used with no sequence point"}]))
                    break        # one report per statement
        return findings

    def _stack_use(self, filepath, stmts, findings):
        """CWE-770 — a single local object placed on the stack that is large enough to
        risk stack overflow on a constrained target. Only plain, statically-sized,
        known-element-type local arrays are measured; `static`/VLA/unknown-type decls
        are skipped, so a reported size is always a real lower bound (0 false positives
        from guessing)."""
        for lineno, text, depth, brace in stmts:
            if brace:
                continue
            info = _stack_decl_bytes(text)
            if not info:
                continue
            nbytes, _typ, name = info
            if nbytes >= _SINGLE_OBJ_STACK_LIMIT:
                findings.append(self._mk(filepath, lineno, "CWE-770", "Required", "stack-use",
                    f"Excessive stack allocation: local '{name}' occupies {nbytes:,} bytes on "
                    f"the stack in a single object. On a constrained target (an ECU often has "
                    f"only a few KB of stack) this risks a stack overflow. Allocate it "
                    f"statically or on the heap, or reduce its size.",
                    [{"line": lineno, "desc": f"'{name}' = {nbytes:,} bytes on the stack"}]))
        return findings

    def _reverse_inull(self, filepath, stmts, findings):
        deref_at: Dict[str, int] = {}       # var -> first top-level deref line
        reassigned_after: Dict[str, bool] = {}
        reported = set()
        for lineno, text, depth, brace in stmts:
            if brace:
                continue
            # record reassignments (invalidate a pending deref record)
            for v in list(deref_at):
                if _reassigns(text, v):
                    deref_at.pop(v, None)
            # top-level (function-body depth 0) unconditional deref seeds a record
            if depth == 0:
                for m in re.finditer(r"\b(" + _ID + r")\s*(?:->|\[)", text):
                    v = m.group(1)
                    if v not in deref_at and not _null_checks(text, v):
                        deref_at[v] = lineno
                for m in re.finditer(r"\*\s*(" + _ID + r")\b", text):
                    v = m.group(1)
                    pre = text[:m.start()].rstrip()
                    if (not pre or pre[-1] in "=(,&|!;{}?:+-") and v not in deref_at:
                        deref_at[v] = lineno
            # a later null-check of a previously-deref'd pointer → REVERSE_INULL
            for v, dline in list(deref_at.items()):
                if lineno > dline and v not in reported and _null_checks(text, v):
                    findings.append(self._mk(filepath, lineno, "CWE-476", "Required",
                        "null-check-after-deref",
                        f"NULL check after dereference: '{v}' is dereferenced at line "
                        f"{dline} but only NULL-checked at line {lineno}. If '{v}' can be "
                        f"NULL the dereference already caused undefined behavior — move the "
                        f"check before the first use.",
                        [{"line": dline, "desc": f"'{v}' dereferenced (unconditional)"},
                         {"line": lineno, "desc": f"'{v}' NULL-checked too late"}]))
                    reported.add(v)
                    deref_at.pop(v, None)

    def _toctou_race(self, filepath, stmts, findings):
        """CWE-362: Time-of-check Time-of-use (TOCTOU) race condition.

        A file-system CHECK call (access/stat/lstat) on a path variable followed —
        within the same function, without an intervening reassignment of that variable
        — by a USE call (open/fopen/unlink/rename/mkdir/…) on the same variable.
        Between check and use an attacker can swap what the path names (symlink
        substitution → privilege escalation / file-overwrite).

        Conservative FP guards:
        • The path must be a bare variable (not a string literal).
        • Only fires when CHECK variable == USE variable (exact name match).
        • An intervening assignment to the path variable clears the tracking.
        • open(O_CREAT|O_EXCL) is the safe race-free pattern — suppressed."""
        pending: Dict[str, Tuple[str, int]] = {}
        for lineno, text, _depth, brace in stmts:
            if brace:
                continue

            # 1. Detect CHECK calls (may be embedded in if()/while() conditions)
            for fn, arg_idx in _TOCTOU_CHECKS.items():
                if fn + '(' not in text:
                    continue
                arg = _tc_call_arg(text, fn, arg_idx)
                if arg is None or arg.strip().startswith('"'):
                    continue
                pvar = _first_path_var(arg)
                if pvar:
                    pending.setdefault(pvar, (fn, lineno))

            # 2. Detect USE calls — emit finding if path var was previously checked
            for fn, arg_idx in _TOCTOU_USES.items():
                if fn + '(' not in text:
                    continue
                arg = _tc_call_arg(text, fn, arg_idx)
                if arg is None:
                    continue
                pvar = _first_path_var(arg)
                if not pvar or pvar not in pending:
                    continue
                check_fn, check_ln = pending[pvar]
                # Suppress atomic race-free pattern: open(path, O_CREAT|O_EXCL, …)
                if fn.startswith("open") and "O_EXCL" in text:
                    pending.pop(pvar, None)
                    continue
                findings.append(self._mk(
                    filepath, lineno, "CWE-362", "Required", "toctou-race",
                    f"TOCTOU race: path '{pvar}' is checked by {check_fn}() "
                    f"at line {check_ln} and then used by {fn}() at line "
                    f"{lineno} — an attacker can replace the path between the "
                    f"check and the use (symlink substitution). "
                    f"Use open(O_CREAT|O_EXCL) or a single atomic file operation.",
                    [{"line": check_ln,
                      "desc": f"'{pvar}' state checked by {check_fn}()"},
                     {"line": lineno,
                      "desc": f"'{pvar}' used by {fn}() — race window"}]))
                pending.pop(pvar, None)

            # 3. Invalidate: reassignment of path variable clears the pending check
            for pvar in list(pending):
                if _reassigns(text, pvar):
                    pending.pop(pvar, None)

    def _switch_fallthrough(self, filepath, stmts, findings):
        """CWE-484 — implicit fall-through between switch cases.

        Each case/default label starts a new logical CFG node.  If its body does
        NOT end with break/return/goto/throw/continue, control silently flows into
        the next case — almost always a defect.

        Implementation note: _statements() fuses a case label with the first
        statement in its body because ':' is not a statement terminator:
            stmts text =  "case 1:    printf(\"x\")"
        _case_suffix() extracts the body part after the colon so the fused
        statement can be checked for terminators correctly.

        Empty cases (no content after the colon AND no subsequent statements
        before the next label) are the intentional "stacked-cases" idiom and
        are skipped."""
        # Collect (stmt_index, lineno, text) for all case/default labels
        case_locs = [
            (i, lineno, text)
            for i, (lineno, text, _depth, brace) in enumerate(stmts)
            if not brace and _CASE_START_RE.match(text)
        ]
        for ci, (idx, case_ln, case_text) in enumerate(case_locs):
            if ci + 1 >= len(case_locs):
                continue   # last case — no next label to fall into
            next_idx = case_locs[ci + 1][0]
            next_case_ln = case_locs[ci + 1][1]

            # Build the ordered list of (lineno, text) items that form this case body:
            # start with the suffix of the fused label+first-stmt, then add subsequent
            # real statements up to (but not including) the next case label.
            body_items: List[Tuple[int, str]] = []
            suffix = _case_suffix(case_text)
            if suffix:
                body_items.append((case_ln, suffix))
            for j in range(idx + 1, next_idx):
                ln, txt, _d, br = stmts[j]
                if not br and not _CASE_START_RE.match(txt):
                    body_items.append((ln, txt))

            if not body_items:
                continue   # truly empty case — intentional stacked-case idiom

            last_ln, last_txt = body_items[-1]
            if _FALL_TERM_RE.match(last_txt):
                continue   # properly terminated

            findings.append(self._mk(
                filepath, last_ln, "CWE-484", "Required", "switch-fallthrough",
                f"Implicit fall-through from case at line {case_ln} to next case at "
                f"line {next_case_ln}: the case body ends without break/return/goto/throw. "
                f"Add 'break;' or annotate with an explicit fall-through comment if "
                f"intentional (MISRA C:2012 Rule 16.3).",
                [{"line": case_ln,      "desc": f"case starts: {case_text.split(chr(10))[0]}"},
                 {"line": last_ln,      "desc": "last statement — no break/return/goto/throw"},
                 {"line": next_case_ln, "desc": "control falls into next case"}]))

    def _goto_flow(self, filepath, stmts, findings):
        """CWE-1119 — Excess complexity from goto / unresolved goto target.

        Two sub-checks within the same function body:
          a) Unresolved goto: target label absent from this function.  Conservative:
             cross-function gotos are undefined behavior; skip rather than mis-report.
          b) Backward goto: target line < goto line — implicit loop that bypasses
             loop-termination analysis; structured loop constructs are safer.

        __asm__-opaque nodes (brace == 'asm') are never treated as labels or targets.

        Implementation note: _statements() fuses a goto label with the NEXT statement
        (e.g. "loop:    if (i < n)") because ':' is not a statement terminator.
        _LABEL_PREFIX_RE matches this fused text so the label is still recorded."""
        # Build label-name → lineno map for this function
        labels: Dict[str, int] = {}
        for lineno, text, _depth, brace in stmts:
            if brace:
                continue
            lm = _LABEL_PREFIX_RE.match(text)
            if lm:
                label_name = lm.group(1)
                if label_name not in _GOTO_LABEL_SKIP:
                    labels.setdefault(label_name, lineno)
        # Check each goto statement
        for lineno, text, _depth, brace in stmts:
            if brace:
                continue
            gm = _GOTO_TARGET_RE.match(text)
            if not gm:
                continue
            target = gm.group(1)
            if target not in labels:
                findings.append(self._mk(
                    filepath, lineno, "CWE-1119", "Advisory", "unresolved-goto",
                    f"goto '{target}' at line {lineno}: target label not found in this "
                    f"function.  Cross-function gotos cause undefined behavior — "
                    f"restructure using structured control flow.",
                    [{"line": lineno,
                      "desc": f"goto {target} — label absent from function body"}]))
            elif labels[target] < lineno:
                target_ln = labels[target]
                findings.append(self._mk(
                    filepath, lineno, "CWE-1119", "Advisory", "backward-goto",
                    f"Backward goto at line {lineno} jumps to label '{target}' at line "
                    f"{target_ln}, creating an implicit loop that static analyzers cannot "
                    f"bound automatically.  Replace with an explicit for/while/do construct.",
                    [{"line": lineno,    "desc": f"goto {target} (backward jump)"},
                     {"line": target_ln, "desc": f"label '{target}' — jump destination"}]))
