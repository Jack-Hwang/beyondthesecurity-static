"""
Path-condition (guard) lattice for path-sensitive analysis (Coverity-gap closure #3).

The existing engine's path handling is lexical ("bounded"/null-checked by string
match). This models branch conditions as a small predicate lattice so a sink that is
DOMINATED by a validating/bounding/null guard on its path is not reported (false-
positive control), while an unguarded sink still is. It parses a condition into the
set of {VALIDATED, SANITIZED, NONNULL, BOUNDED} facts it establishes for each variable
on the true branch (and their negations on the false branch).

This is constraint-lite, not an SMT solver — deliberately conservative and explicit,
matching the honesty model: it never invents a guard, and only a guard that appears on
the path BEFORE the sink (a dominating check) suppresses a finding.
"""
import re
from enum import Enum
from typing import Dict, Set, Tuple

try:                                       # reuse the one true sanitizer table
    from misra_guard.tools.taint_scanner import _SANITIZERS
except Exception:                          # pragma: no cover
    _SANITIZERS = set()

# validator predicates: a TRUE result gates the guarded var (does not transform it)
_VALIDATORS = {
    "is_valid", "isvalid", "valid", "validate", "check", "checked", "is_allowed",
    "allow", "allowed", "verify", "verified", "whitelist", "is_whitelisted",
    "in_range", "inrange", "is_safe", "safe", "is_sane", "sane", "bounds_check",
    "ok", "is_ok", "isok",     # common short validation-predicate names
}
_LEN_FUNCS = {"strlen", "strnlen", "wcslen", "size", "length", "len"}
_IDENT = re.compile(r"[A-Za-z_]\w*")


class GuardKind(str, Enum):
    VALIDATED = "validated"
    SANITIZED = "sanitized"
    NONNULL = "nonnull"
    BOUNDED = "bounded"


def _args_of(cond: str, fname: str) -> Set[str]:
    out: Set[str] = set()
    for m in re.finditer(re.escape(fname) + r"\s*\(([^)]*)\)", cond):
        for ident in _IDENT.findall(m.group(1)):
            out.add(ident)
    return out


def guards_from_condition(cond: str) -> Tuple[Dict[str, Set[GuardKind]], Dict[str, Set[GuardKind]]]:
    """Return (true_branch_guards, false_branch_guards): var -> set of GuardKind."""
    cond = cond.strip()
    true_g: Dict[str, Set[GuardKind]] = {}
    false_g: Dict[str, Set[GuardKind]] = {}

    def add(store, var, kind):
        store.setdefault(var, set()).add(kind)

    # validator / sanitizer calls in the condition → validate their identifier args
    for fname in _VALIDATORS | set(_SANITIZERS):
        for v in _args_of(cond, fname):
            add(true_g, v, GuardKind.VALIDATED)

    # length checks: strlen(x) < N  →  x BOUNDED (true branch)
    for m in re.finditer(r"(\w+)\s*\(\s*([A-Za-z_]\w*)\s*\)\s*(<|<=)\s*", cond):
        if m.group(1) in _LEN_FUNCS:
            add(true_g, m.group(2), GuardKind.BOUNDED)

    # scalar bound: len < N / i <= count  →  LHS var BOUNDED (true branch)
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*(<|<=)\s*[A-Za-z_0-9]", cond):
        lhs = m.group(1)
        if lhs not in _LEN_FUNCS:
            add(true_g, lhs, GuardKind.BOUNDED)
    # reversed scalar bound: N > len / MAX >= i  →  RHS var BOUNDED (true branch)
    for m in re.finditer(r"[A-Za-z_0-9]\w*\s*(>|>=)\s*\b([A-Za-z_]\w*)\b", cond):
        rhs = m.group(2)
        if rhs not in _LEN_FUNCS:
            add(true_g, rhs, GuardKind.BOUNDED)

    # null checks — all four orderings of var/NULL with != and ==
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*!=\s*(NULL|0|nullptr)\b", cond):
        add(true_g, m.group(1), GuardKind.NONNULL)
    for m in re.finditer(r"\b(NULL|0|nullptr)\s*!=\s*([A-Za-z_]\w*)\b", cond):
        add(true_g, m.group(2), GuardKind.NONNULL)
    # var == NULL → var is NONNULL on the FALSE branch (execution continues past
    # a `if (var == NULL) return;` guard).
    for m in re.finditer(r"\b([A-Za-z_]\w*)\s*==\s*(NULL|0|nullptr)\b", cond):
        add(false_g, m.group(1), GuardKind.NONNULL)
    # Yoda form: NULL == var → same false-branch semantics.
    for m in re.finditer(r"\b(NULL|0|nullptr)\s*==\s*([A-Za-z_]\w*)\b", cond):
        add(false_g, m.group(2), GuardKind.NONNULL)

    # C/C++ pointer truthiness. Keep this deliberately strict: only a bare
    # identifier (optionally parenthesised) or its logical negation establishes a
    # NULL fact. A mere mention in a compound expression must not prove NONNULL.
    truth = re.fullmatch(r"\s*\(*\s*([A-Za-z_]\w*)\s*\)*\s*", cond)
    if truth:
        add(true_g, truth.group(1), GuardKind.NONNULL)
    falsy = re.fullmatch(r"\s*!\s*\(*\s*([A-Za-z_]\w*)\s*\)*\s*", cond)
    if falsy:
        add(false_g, falsy.group(1), GuardKind.NONNULL)

    return true_g, false_g


class GuardState:
    """Set of guard facts active on the current path (monotonic within a walk)."""

    def __init__(self):
        self._g: Dict[str, Set[GuardKind]] = {}

    def copy(self) -> "GuardState":
        s = GuardState()
        s._g = {k: set(v) for k, v in self._g.items()}
        return s

    def apply(self, guards: Dict[str, Set[GuardKind]]) -> None:
        for var, kinds in guards.items():
            self._g.setdefault(var, set()).update(kinds)

    def clear_var(self, var: str) -> None:
        self._g.pop(var, None)

    def is_guarded(self, var: str) -> bool:
        """Any validating/sanitizing/bounding/nonnull guard makes a sink on this var
        non-reportable for taint-to-dangerous-sink (the check dominates the sink)."""
        return bool(self._g.get(var))

    def kinds(self, var: str) -> Set[GuardKind]:
        return set(self._g.get(var, set()))
