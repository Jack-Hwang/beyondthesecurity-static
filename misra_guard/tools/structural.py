"""
Structural coding-rule detector — the multi-line MISRA rules that a line-by-line
regex engine (std-lexical, ast-lite) structurally cannot see.

The lexical and AST-lite tiers match one line at a time, so they miss rules whose
violation is defined by STRUCTURE spanning several lines / brace scopes:

    Rule 15.6  the body of an if/else/for/while/do shall be a compound statement {}
    Rule 16.4  every switch statement shall have a default label
    Rule 16.3  an unconditional break shall terminate every switch-clause (no fall-through)
    Rule 14.4  the controlling expression of if/while shall not be an assignment

This runner tokenizes comment/string-stripped source and walks a tiny brace/paren
state machine to detect these precisely, honoring the real exceptions (an
`else if` chain is compliant; stacked empty `case` labels may fall through). Rule
IDs are the canonical MISRA C:2012 IDs; where the loaded catalog has the rule the
official rationale/examples are attached, and (for C++) the equivalent rule ID is
cross-referenced by title. No Clang toolchain required.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional, Tuple

from config import settings
from common import standards_catalog

logger = logging.getLogger("Structural")

# Canonical MISRA C:2012 structural rules this engine emits.
_RULES = {
    "15.6": ("The body of an iteration-statement or selection-statement shall be a "
             "compound statement", "Required", [("compound statement",), ("enclosed in braces",)]),
    "16.4": ("Every switch statement shall have a default label", "Required",
             [("default label",), ("switch", "default")]),
    "16.3": ("An unconditional break statement shall terminate every switch-clause",
             "Required", [("break", "switch"), ("unconditional break",)]),
    "14.4": ("The controlling expression of an if/while statement shall not contain an "
             "assignment", "Required", [("controlling expression",), ("assignment operator",)]),
}

_TERMINATORS = {"break", "return", "continue", "goto", "throw"}
_TERM_CALLS = {"exit", "abort", "_exit", "longjmp"}


def _clean_lines(raw_lines: List[str]) -> List[str]:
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


_TOKEN_RE = re.compile(r"[A-Za-z_]\w*|==|!=|<=|>=|\+\+|--|&&|\|\||[(){}\[\];:,?=<>]")


def _tokenize(clean: List[str]) -> List[Tuple[str, int]]:
    """Flat token stream with 1-based line numbers. Multi-char ops kept where they
    matter (== vs =); other operators collapse to single chars we don't inspect.

    Preprocessor DIRECTIVE lines are dropped entirely (including backslash
    line-continuations): `#if defined(X)`, `#else`, `#pragma GCC visibility
    push(default)` and `__declspec(...)` declarations are not C statements —
    but tokenised naively, `#if`/`#else` yield bare `if`/`else` tokens (the `#`
    is not a token character) whose "body" text then trips Rule 15.6, and
    `push(`/`__declspec(` trips call-shaped rules. This engine analyses the C
    statement structure of the translation unit's ACTIVE text; a directive is
    not part of it."""
    toks: List[Tuple[str, int]] = []
    in_directive = False
    for lineno, line in enumerate(clean, 1):
        if not in_directive and line.lstrip().startswith("#"):
            in_directive = line.rstrip().endswith("\\")
            continue
        if in_directive:
            in_directive = line.rstrip().endswith("\\")
            continue
        for m in _TOKEN_RE.finditer(line):
            toks.append((m.group(0), lineno))
    return toks


class StructuralRunner:
    def __init__(self):
        self.registry = standards_catalog.get_registry(settings.STANDARDS_DIR)
        self._c_cat = self.registry.get("misra_c_2012") if self.registry else None

    # -- rule metadata / cross-standard resolution --------------------------------
    def _emit(self, filepath, line, rid, lang) -> Dict[str, Any]:
        title, sev, title_kw = _RULES[rid]
        standard = "MISRA C:2012"
        detail = None
        cross = None
        # Attach official text if the C:2012 catalog carries this exact rule.
        if self._c_cat is not None:
            cat_rule_id = f"Rule {rid}"
            if self._c_cat.rule(cat_rule_id):
                detail = self._c_cat.enrich_text(cat_rule_id)
                sev = self._c_cat.severity(cat_rule_id)
                title = (self._c_cat.rule(cat_rule_id) or {}).get("title", title)
        # For C++ sources, cross-reference the equivalent rule by title keywords.
        if lang == "cpp" and self.registry:
            for key in ("misra_cpp_2023", "autosar_cpp14"):
                cat = self.registry.get(key)
                if not cat:
                    continue
                for kws in title_kw:
                    ids = cat.find_by_title(*kws)
                    if ids:
                        cross = [{"standard": cat.display, "rule_id": ids[0]}]
                        break
                if cross:
                    break
        desc = title if not cross else f"{title}  [also: {cross[0]['standard']} {cross[0]['rule_id']}]"
        return {
            "file": filepath, "line": line, "rule_id": f"Rule {rid}",
            "standard": standard, "severity": sev, "description": desc,
            "engine": "structural", "finding_type": "misra", "cwe": None,
            "misra_cpp_detail": detail, "cross_standard": cross,
        }

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        clean = _clean_lines(raw)
        toks = _tokenize(clean)
        lang = standards_catalog.language_of(os.path.splitext(filepath)[1])
        if lang == "unknown":
            lang = "c"
        findings: List[Dict[str, Any]] = []
        self._scan_braces_and_conditions(toks, filepath, lang, findings)
        self._scan_switches(toks, filepath, lang, findings)
        # de-dup (line, rule)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: (x["line"], x["rule_id"])):
            k = (f["line"], f["rule_id"])
            if k not in seen:
                seen.add(k)
                out.append(f)
        if out:
            logger.info("structural: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    def _skip_parens(self, toks, j) -> Tuple[int, List[str]]:
        """Given toks[j] == '(', return (index after matching ')', inner tokens)."""
        depth, inner = 0, []
        n = len(toks)
        while j < n:
            t = toks[j][0]
            if t == "(":
                depth += 1
                if depth == 1:
                    j += 1
                    continue
            elif t == ")":
                depth -= 1
                if depth == 0:
                    return j + 1, inner
            inner.append(t)
            j += 1
        return j, inner

    def _scan_braces_and_conditions(self, toks, filepath, lang, findings):
        n = len(toks)
        i = 0
        brace_depth = 0
        # Brace depths of `do` statements whose closing `while (...)` has not
        # been reached yet. A `while` at the SAME brace depth as its `do` is
        # the do-while's condition clause, not an iteration-statement with a
        # body of its own — 'do { ... } while (cond);' used to be reported as
        # a Rule 15.6 violation because the clause's next token is `;`, not `{`.
        pending_do: List[int] = []
        while i < n:
            t, ln = toks[i]
            if t == "{":
                brace_depth += 1
            elif t == "}":
                if brace_depth:
                    brace_depth -= 1
            elif t == "do":
                pending_do.append(brace_depth)
                nxt = toks[i + 1][0] if i + 1 < n else None
                if nxt != "{":
                    findings.append(self._emit(filepath, ln, "15.6", lang))
                i += 1
                continue
            elif t in ("if", "while", "for", "switch"):
                do_condition = t == "while" and pending_do and pending_do[-1] == brace_depth
                if do_condition:
                    pending_do.pop()
                j = i + 1
                inner: List[str] = []
                if j < n and toks[j][0] == "(":
                    j, inner = self._skip_parens(toks, j)
                # 14.4 — assignment as the controlling expression of if/while
                # (the do-while's condition clause is still an iteration
                # statement's controlling expression).
                if t in ("if", "while") and self._is_assignment_condition(inner):
                    findings.append(self._emit(filepath, ln, "14.4", lang))
                # 15.6 — body must be a compound statement (switch body is always {}).
                # Reported at the control-statement line (aligns with cppcheck so a
                # cross-engine dedup merges the two into one corroborated finding).
                if t != "switch" and not do_condition:
                    nxt = toks[j][0] if j < n else None
                    if nxt != "{":
                        findings.append(self._emit(filepath, ln, "15.6", lang))
                i = j
                continue
            elif t == "else":
                nxt = toks[i + 1][0] if i + 1 < n else None
                if nxt not in ("{", "if"):     # `else if` is a compliant chain
                    findings.append(self._emit(filepath, ln, "15.6", lang))
                i += 1
                continue
            i += 1

    @staticmethod
    def _is_assignment_condition(inner: List[str]) -> bool:
        """True if the controlling expression contains a bare '=' at paren-depth 0
        (an assignment), not '==', '<=', etc. (those are separate tokens)."""
        depth = 0
        for t in inner:
            if t == "(":
                depth += 1
            elif t == ")":
                depth -= 1
            elif t == "=" and depth == 0:
                return True
        return False

    def _scan_switches(self, toks, filepath, lang, findings):
        n = len(toks)
        i = 0
        while i < n:
            if toks[i][0] != "switch":
                i += 1
                continue
            # find the '{' that opens the switch body
            j = i + 1
            if j < n and toks[j][0] == "(":
                j, _ = self._skip_parens(toks, j)
            if j >= n or toks[j][0] != "{":
                i = j
                continue
            open_line = toks[j][1]
            # collect body tokens until matching '}'
            depth = 0
            body: List[Tuple[str, int]] = []
            k = j
            while k < n:
                t = toks[k][0]
                if t == "{":
                    depth += 1
                elif t == "}":
                    depth -= 1
                    if depth == 0:
                        break
                if depth >= 1 and k > j:
                    body.append(toks[k])
                k += 1
            self._analyze_switch_body(body, filepath, lang, open_line, findings)
            i = k + 1

    def _analyze_switch_body(self, body, filepath, lang, open_line, findings):
        # Only consider labels at the switch's own brace depth (not nested blocks).
        has_default = False
        # Build clause boundaries: indices of case/default labels at depth 0.
        depth = 0
        labels: List[int] = []
        for idx, (t, ln) in enumerate(body):
            if t == "{":
                depth += 1
            elif t == "}":
                depth -= 1
            elif depth == 0 and t in ("case", "default"):
                labels.append(idx)
                if t == "default":
                    has_default = True
        if not has_default:
            findings.append(self._emit(filepath, open_line, "16.4", lang))
        # 16.3 — each non-empty clause must end in an unconditional terminator.
        for a in range(len(labels)):
            start = labels[a]
            end = labels[a + 1] if a + 1 < len(labels) else len(body)
            # clause tokens are AFTER the label's colon
            seg = body[start:end]
            # find the ':' that ends this label
            colon = next((p for p, (t, _l) in enumerate(seg) if t == ":"), None)
            if colon is None:
                continue
            stmt_toks = [t for t, _l in seg[colon + 1:]]
            # empty clause (immediately another label) is a permitted fall-through
            if not any(re.match(r"[A-Za-z_]\w*", t) or t in "({" for t in stmt_toks):
                continue
            if not self._clause_terminated(stmt_toks):
                clause_line = seg[-1][1]
                findings.append(self._emit(filepath, clause_line, "16.3", lang))

    @staticmethod
    def _clause_terminated(stmt_toks: List[str]) -> bool:
        """A clause is compliant if its LAST statement is an unconditional
        break/return/continue/goto/throw or a no-return call (exit/abort)."""
        # Strip trailing separators.
        toks = [t for t in stmt_toks if t not in (";",)]
        if not toks:
            return True
        # Split into statements on ';' was removed; scan for the last terminator kw
        # that is not inside a nested block after it. Approximate: the terminator
        # must appear, and no identifier statement should follow it.
        last_term = -1
        for idx, t in enumerate(stmt_toks):
            if t in _TERMINATORS or t in _TERM_CALLS:
                last_term = idx
        if last_term == -1:
            return False
        # nothing but separators / block-close after the terminator statement
        tail = [t for t in stmt_toks[last_term + 1:] if t not in (";", "}", ")", ",")]
        # allow `goto label;` / `return x;` operands (identifiers/numbers) right after
        # the terminator, but NOT a new statement keyword.
        for t in tail:
            if t in ("if", "for", "while", "switch", "do") or t in ("{",):
                return False
        return True
