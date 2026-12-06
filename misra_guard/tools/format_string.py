"""
Format-string defect analysis — CWE-134 (uncontrolled format string) and CWE-685
(format/argument-count mismatch). This is the classic `gcc -Wformat-security` /
`-Wformat` family, and it is INDEPENDENT of the taint engine: the taint scanner
only fires when a KNOWN source reaches the format argument, whereas these two
checks fire on the shape of the call itself, catching the very common cases the
taint engine can't reach (a variable format with no traceable source, and a
literal format whose specifiers don't match the supplied arguments).

  CWE-134  Uncontrolled format string
    A printf-family call whose FORMAT argument is a bare variable rather than a
    string literal:
        printf(msg);            // <- format is not a literal (use printf("%s", msg))
        syslog(pri, buf);       // <- ditto
    An attacker who controls `msg` can inject `%n`/`%s` conversions. Precision:
    only a *bare identifier* in the format position is flagged — a string literal,
    a concatenation of literals, or `"%s"`-style constant formats are all fine, and
    a `gettext`/`_()`-wrapped literal is treated as a literal.

  CWE-685  Function call with wrong number of arguments (format mismatch)
    A printf-family call whose format IS a literal but whose conversion count does
    not match the number of variadic arguments supplied:
        printf("%d %d\n", a);        // 2 specifiers, 1 arg   -> too few
        printf("%d\n", a, b);        // 1 specifier,  2 args  -> too many
    `%%` consumes nothing; `%*d` / `%.*f` consume an extra (width/precision) arg.
    Precision: only fired when the format is a single string literal on the call
    line and every argument is countable (no `...` forwarding, no va_list).

Offline, no toolchain; each finding carries a short flow/why trace.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple

logger = logging.getLogger("FormatString")

_ID = r"[A-Za-z_]\w*"

# printf-family sink -> zero-based index of the FORMAT argument.
_FORMAT_FUNCS = {
    "printf": 0, "fprintf": 1, "sprintf": 1, "snprintf": 2, "dprintf": 1,
    "vprintf": 0, "vfprintf": 1, "vsprintf": 1, "vsnprintf": 2,
    "syslog": 1, "err": 1, "errx": 1, "warn": 1, "warnx": 1,
    "asprintf": 1,
    # Wide-character variants — same format-index rules, same specifier grammar.
    "wprintf": 0, "fwprintf": 1, "swprintf": 2,
    "vwprintf": 0, "vfwprintf": 1, "vswprintf": 2,
}
# Functions that forward a va_list — we cannot count args, so CWE-685 skips them
# (CWE-134 still applies to their format position).
_VA_FUNCS = {"vprintf", "vfprintf", "vsprintf", "vsnprintf",
             "vwprintf", "vfwprintf", "vswprintf"}
# i18n wrappers whose single-literal argument is still a literal format.
_I18N = {"_", "gettext", "N_", "dgettext", "ngettext"}
# Conversion characters that terminate a printf specifier.
_CONV = set("diouxXeEfFgGaAcspn%")


def _strip_comments(code: str, in_block: bool) -> Tuple[str, bool]:
    if in_block:
        end = code.find("*/")
        if end == -1:
            return "", True
        code, in_block = code[end + 2:], False
    code = re.sub(r"/\*.*?\*/", "", code)
    if "/*" in code:
        code, in_block = code[:code.find("/*")], True
    code = code.split("//", 1)[0]
    return code, in_block


def _mask_strings(code: str) -> Tuple[str, List[str]]:
    """Replace each "..." literal with a sentinel token `\x00N\x00`, returning the
    masked line and the ordered list of literal CONTENTS (without the quotes)."""
    lits: List[str] = []

    def repl(m: "re.Match") -> str:
        body = m.group(0)[1:-1]
        lits.append(body)
        return f"\x00{len(lits) - 1}\x00"

    masked = re.sub(r'"(?:[^"\\]|\\.)*"', repl, code)
    masked = re.sub(r"'(?:[^'\\]|\\.)*'", "''", masked)
    return masked, lits


def _split_args(inner: str) -> List[str]:
    out, depth, cur = [], 0, []
    for ch in inner:
        if ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur).strip())
            cur = []
        else:
            cur.append(ch)
    tail = "".join(cur).strip()
    if tail or out:
        out.append(tail)
    return out


def _call_args(masked: str, fn: str) -> Optional[List[str]]:
    """Top-level argument strings of the first `fn(...)` on a masked line, or None
    if the call is absent or spans lines (unterminated)."""
    m = re.search(r"(?<![\w.>])" + re.escape(fn) + r"\s*\(", masked)
    if not m:
        return None
    start = masked.index("(", m.start())
    depth = 0
    for k in range(start, len(masked)):
        ch = masked[k]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return _split_args(masked[start + 1:k])
    return None


def _lit_index(token: str) -> Optional[int]:
    """If `token` is exactly one masked string sentinel, return its literal index."""
    m = re.fullmatch(r"\x00(\d+)\x00", token.strip())
    return int(m.group(1)) if m else None


def _all_literal(token: str, lits: List[str]) -> Optional[str]:
    """If `token` is a concatenation of ONLY string literals (`"a" "b"`), return the
    joined content; otherwise None (means it references a variable / expression)."""
    parts = token.split("\x00")
    # parts alternate: text, index, text, index, ...  every text piece must be blank.
    joined, i = [], 0
    toks = re.findall(r"\x00(\d+)\x00", token)
    residue = re.sub(r"\x00\d+\x00", "", token).strip()
    if residue:
        return None
    for t in toks:
        joined.append(lits[int(t)])
    return "".join(joined)


def _count_conversions(fmt: str) -> int:
    """Number of variadic arguments a printf format literal consumes."""
    n, i, L = 0, 0, len(fmt)
    while i < L:
        if fmt[i] != "%":
            i += 1
            continue
        j = i + 1
        if j < L and fmt[j] == "%":          # %% consumes nothing
            i = j + 1
            continue
        while j < L and fmt[j] not in _CONV:
            if fmt[j] == "*":                # width/precision from an argument
                n += 1
            j += 1
        if j < L:
            if fmt[j] != "%":
                n += 1
                i = j + 1
            else:
                # Non-standard specifier (e.g. glibc %m) whose conversion char is
                # not in _CONV; the inner while consumed chars until it hit the '%'
                # that opens the NEXT specifier — do NOT skip it.
                i = j
        else:
            break
    return n


class FormatStringScanner:
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        findings: List[Dict[str, Any]] = []
        in_block = False
        for lineno, line in enumerate(raw, 1):
            code, in_block = _strip_comments(line.rstrip("\n"), in_block)
            if "%" not in code and not any(fn in code for fn in _FORMAT_FUNCS):
                continue
            masked, lits = _mask_strings(code)
            for fn, fmt_idx in _FORMAT_FUNCS.items():
                # skip a definition of a same-named function on this line
                if re.match(r"^\s*[A-Za-z_][\w\s\*\&]*\b" + re.escape(fn) +
                            r"\s*\([^;]*\)\s*\{?\s*$", code):
                    continue
                args = _call_args(masked, fn)
                if args is None or fmt_idx >= len(args):
                    continue
                self._check_call(filepath, lineno, fn, fmt_idx, args, lits, findings)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: (x["line"], x["cwe"])):
            k = (f["line"], f["cwe"])
            if k not in seen:
                seen.add(k)
                out.append(f)
        if out:
            logger.info("format-string: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    def _check_call(self, filepath, lineno, fn, fmt_idx, args, lits, findings):
        fmt_tok = args[fmt_idx].strip()
        literal = self._resolve_literal(fmt_tok, lits)
        if literal is None:
            # Format is NOT a literal. If it is a bare identifier -> CWE-134.
            if re.fullmatch(_ID, fmt_tok):
                findings.append(self._mk(filepath, lineno, "CWE-134", "Mandatory",
                    "uncontrolled-format-string",
                    f"Uncontrolled format string: the format argument of {fn}() is "
                    f"the variable '{fmt_tok}', not a string literal. If it is "
                    f"attacker-influenced, '%n'/'%s' conversions corrupt memory. "
                    f"Use {fn}(\"%s\", {fmt_tok}) or a fixed literal format.",
                    [{"line": lineno, "desc": f"variable '{fmt_tok}' used as {fn}() format"}]))
            return
        # Format IS a literal -> we can count. Skip va_list forwarders.
        if fn in _VA_FUNCS:
            return
        # every supplied variadic arg must be countable (no '...' forwarding)
        supplied = args[fmt_idx + 1:]
        if any(a == "..." for a in supplied) or (len(supplied) == 1 and supplied[0] == ""):
            supplied = [] if (len(supplied) == 1 and supplied[0] == "") else supplied
        if any(a == "..." for a in supplied):
            return
        need = _count_conversions(literal)
        have = len([a for a in supplied if a != ""])
        if need != have:
            rel = "few" if have < need else "many"
            findings.append(self._mk(filepath, lineno, "CWE-685", "Required",
                "format-arg-mismatch",
                f"Format/argument mismatch: {fn}() format expects {need} argument(s) "
                f"but {have} were supplied (too {rel}). A mismatch reads uninitialized "
                f"stack (too few) or ignores data (too many) and is undefined behavior.",
                [{"line": lineno, "desc": f"{fn}() format needs {need}, got {have}"}]))

    @staticmethod
    def _resolve_literal(tok: str, lits: List[str]) -> Optional[str]:
        # Unwrap a single i18n wrapper: _("...") / gettext("...").
        m = re.match(r"^(" + _ID + r")\s*\((.*)\)$", tok)
        if m and m.group(1) in _I18N:
            tok = m.group(2).strip()
        return _all_literal(tok, lits)

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, flow):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "format-string",
                "finding_type": "security", "security_category": cat, "description": desc,
                "flow": flow, "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow)}
