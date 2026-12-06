"""
Path feasibility (roadmap G2) — the precision multiplier on top of G1's IR/CFG.

A finding on a path whose dominating branch conditions are mutually CONTRADICTORY is
a false positive: that path can never execute. This module accumulates the branch
conditions that dominate a program point and decides whether their conjunction is
satisfiable. Contradictory (UNSAT) => the code is unreachable => any finding there is
suppressed, and the dead branch itself is reported as an 'unreachable-path' defect
(Coverity-class UNREACHABLE).

Three tiers, honest about which one ran and what each can PROVE:

  * interval (always on, no dependency): per-variable REAL-valued intervals with
    strict/non-strict bounds + (dis)equalities, over `var OP literal` atoms and their
    top-level conjunctions. Real-valued (not integer) so it never claims `5<x<6`
    infeasible - it only reports a contradiction it can PROVE.
  * difference-constraint / relational (always on, no dependency): a Floyd-Warshall
    closure over `var OP var` ordering constraints proves cyclic-ordering
    contradictions such as `a>b && b>a` or `a<b && b<c && c<a`. This is a REAL,
    dependency-free capability - it does NOT require z3.
  * z3 (optional): when `z3-solver` is installed it runs a real SMT check whose
    MARGINAL delta over the two built-in tiers is DISJUNCTIVE / mixed-arithmetic
    contradictions the difference-logic tiers cannot model, e.g.
    `(x<0 || x>0) && x==0`. Absent => honest-skip to the built-in tiers
    (engine_health['smt:z3']=False); never simulated. z3 also SUBSUMES the two
    built-in tiers (it re-proves `a>b && b>a`), so that overlap is consistency,
    not a delta - the only measured delta is what the built-in tiers cannot prove.

Conservatism (no false suppression): anything no tier can model leaves the path
FEASIBLE. A path is suppressed only when a contradiction is proven.
"""
import re
from typing import Dict, List, Optional, Tuple

NEG_INF = float("-inf")
POS_INF = float("inf")

_ATOM = re.compile(r"^\s*([A-Za-z_]\w*)\s*(<=|>=|==|!=|<|>)\s*(.+?)\s*$")
_REL_ATOM = re.compile(
    r"^\s*([A-Za-z_]\w*)\s*(<=|>=|==|!=|<|>)\s*([A-Za-z_]\w*)\s*$")
_NEG_OP = {">": "<=", ">=": "<", "<": ">=", "<=": ">", "==": "!=", "!=": "=="}

_Z3_MODULE = None
_Z3_PROBED = False


def _z3():
    """Lazily import z3 once; None when the optional package is absent (honest-skip)."""
    global _Z3_MODULE, _Z3_PROBED
    if not _Z3_PROBED:
        _Z3_PROBED = True
        try:
            import z3  # type: ignore
            _Z3_MODULE = z3
        except Exception:
            _Z3_MODULE = None
    return _Z3_MODULE


def z3_available() -> bool:
    return _z3() is not None


def available() -> bool:
    """The path walker needs the real parser (G1). The condition logic itself is
    parser-independent and always available."""
    try:
        from misra_guard.frontend import cst_ir
        return cst_ir.available()
    except Exception:
        return False


# ─────────────────────────── condition text helpers ─────────────────────────
def _strip_parens(s: str) -> str:
    s = s.strip()
    while s.startswith("(") and s.endswith(")"):
        depth = 0
        wraps = True
        for i, c in enumerate(s):
            if c == "(":
                depth += 1
            elif c == ")":
                depth -= 1
                if depth == 0 and i != len(s) - 1:
                    wraps = False
                    break
        if wraps:
            s = s[1:-1].strip()
        else:
            break
    return s


def _split_top(s: str, sep: str) -> List[str]:
    """Split on `sep` only at paren-depth 0 and outside string literals.

    A C condition such as `strcmp(s, "a && b") == 0` must NOT be split on the
    `&&` inside the string literal.  Tracking `in_str` prevents malformed
    sub-expressions from reaching the interval domain and the z3 tier.
    """
    parts, depth, last, i, n, L = [], 0, 0, 0, len(s), len(sep)
    in_str = False
    while i < n:
        c = s[i]
        if in_str:
            if c == '\\':        # escaped character — skip next char unconditionally
                i += 2
                continue
            if c == '"':
                in_str = False
        elif c == '"':
            in_str = True
        elif c == '(':
            depth += 1
        elif c == ')':
            depth -= 1
        elif depth == 0 and s[i:i + L] == sep:
            parts.append(s[last:i])
            i += L
            last = i
            continue
        i += 1
    parts.append(s[last:])
    return parts


def _as_number(s: str) -> Optional[float]:
    s = s.strip()
    if re.fullmatch(r"-?\d+", s):
        return float(int(s))
    if re.fullmatch(r"0[xX][0-9a-fA-F]+", s):
        return float(int(s, 16))
    m = re.fullmatch(r"'(\\?.)'", s)
    if m:
        body = m.group(1)
        ch = {"\\0": "\0", "\\n": "\n", "\\t": "\t"}.get(body, body[-1])
        return float(ord(ch))
    return None


def _parse_atom(s: str) -> Optional[Tuple[str, str, float]]:
    """`var OP literal` -> (var, op, number). None if the interval tier can't model it
    (rhs is not a numeric literal, e.g. a var-var comparison or a call)."""
    m = _ATOM.match(_strip_parens(s))
    if not m:
        return None
    val = _as_number(m.group(3))
    if val is None:
        return None
    return (m.group(1), m.group(2), val)


def _neg_atom(a: Tuple[str, str, float]) -> Tuple[str, str, float]:
    return (a[0], _NEG_OP[a[1]], a[2])


def _to_conjuncts(cond: str, negate: bool) -> List[Tuple[str, str, float]]:
    """Atoms the interval tier can safely ASSERT for this (possibly negated) condition.
    Only pure conjunctions are asserted; disjunctions it cannot model are dropped."""
    cond = _strip_parens(cond)
    if not negate:
        out = []
        for part in _split_top(cond, "&&"):
            if len(_split_top(_strip_parens(part), "||")) > 1:
                continue                       # a disjunct — cannot assert
            a = _parse_atom(part)
            if a:
                out.append(a)
        return out
    # negation: !(A||B||...) = !A && !B && ...  (assertable)
    ors = _split_top(cond, "||")
    if len(ors) > 1:
        out = []
        for part in ors:
            a = _parse_atom(part)
            if a:
                out.append(_neg_atom(a))
        return out
    # !(A&&B) = disjunction -> cannot assert
    if len(_split_top(cond, "&&")) > 1:
        return []
    a = _parse_atom(cond)
    return [_neg_atom(a)] if a else []


def _to_relations(cond: str, negate: bool) -> List[Tuple[str, str, str]]:
    """Assertable variable-to-variable relations from a branch condition."""
    cond = _strip_parens(cond)
    parts: List[str]
    negate_each = negate
    if not negate:
        parts = _split_top(cond, "&&")
        if any(len(_split_top(_strip_parens(part), "||")) > 1 for part in parts):
            parts = [part for part in parts
                     if len(_split_top(_strip_parens(part), "||")) == 1]
    else:
        ors = _split_top(cond, "||")
        if len(ors) > 1:
            parts = ors                    # !(A || B) => !A && !B
        elif len(_split_top(cond, "&&")) > 1:
            return []                      # !(A && B) is a disjunction
        else:
            parts = [cond]
    out: List[Tuple[str, str, str]] = []
    for part in parts:
        match = _REL_ATOM.match(_strip_parens(part))
        if not match:
            continue
        left, operator, right = match.groups()
        out.append((left, _NEG_OP[operator] if negate_each else operator, right))
    return out


def _relational_unsat(relations: List[Tuple[str, str, str]]) -> bool:
    """Prove contradictions in strict/non-strict variable difference constraints.

    ``x < y`` is represented as ``x-y <= 0`` with a strict bit. Floyd-Warshall
    closure exposes a negative (or zero-strict) diagonal exactly when the ordering
    constraints contain an impossible cycle. This remains valid over reals and does
    not pretend that adjacent integers have no value between them.
    """
    names = sorted({name for relation in relations for name in (relation[0], relation[2])})
    if not names:
        return False
    position = {name: index for index, name in enumerate(names)}
    size = len(names)
    infinity = (POS_INF, False)
    distance = [[infinity for _ in range(size)] for _ in range(size)]
    for index in range(size):
        distance[index][index] = (0.0, False)
    unequal = set()

    def better(candidate, current) -> bool:
        return (candidate[0] < current[0]
                or (candidate[0] == current[0]
                    and candidate[1] and not current[1]))

    def add(left: str, right: str, strict: bool) -> None:
        i, j = position[left], position[right]
        candidate = (0.0, strict)
        if better(candidate, distance[i][j]):
            distance[i][j] = candidate

    for left, operator, right in relations:
        pair = tuple(sorted((left, right)))
        if operator == "<":
            add(left, right, True)
        elif operator == "<=":
            add(left, right, False)
        elif operator == ">":
            add(right, left, True)
        elif operator == ">=":
            add(right, left, False)
        elif operator == "==":
            add(left, right, False)
            add(right, left, False)
        elif operator == "!=":
            unequal.add(pair)

    for middle in range(size):
        for left in range(size):
            if distance[left][middle][0] == POS_INF:
                continue
            for right in range(size):
                if distance[middle][right][0] == POS_INF:
                    continue
                candidate = (
                    distance[left][middle][0] + distance[middle][right][0],
                    distance[left][middle][1] or distance[middle][right][1])
                if better(candidate, distance[left][right]):
                    distance[left][right] = candidate
    for index in range(size):
        bound, strict = distance[index][index]
        if bound < 0 or (bound == 0 and strict):
            return True
    for left, right in unequal:
        li, ri = position[left], position[right]
        if (distance[li][ri][0] == 0 and not distance[li][ri][1]
                and distance[ri][li][0] == 0 and not distance[ri][li][1]):
            return True
    return False


# ─────────────────────────── interval domain ────────────────────────────────
class _VarDom:
    __slots__ = ("lo", "lo_strict", "hi", "hi_strict", "neq")

    def __init__(self):
        self.lo = NEG_INF
        self.lo_strict = False
        self.hi = POS_INF
        self.hi_strict = False
        self.neq = set()

    def clone(self) -> "_VarDom":
        d = _VarDom()
        d.lo, d.lo_strict, d.hi, d.hi_strict, d.neq = (
            self.lo, self.lo_strict, self.hi, self.hi_strict, set(self.neq))
        return d

    def _raise_lo(self, v, strict):
        if v > self.lo:
            self.lo, self.lo_strict = v, strict
        elif v == self.lo and strict:
            self.lo_strict = True

    def _lower_hi(self, v, strict):
        if v < self.hi:
            self.hi, self.hi_strict = v, strict
        elif v == self.hi and strict:
            self.hi_strict = True

    def add(self, op: str, v: float):
        if op == ">":
            self._raise_lo(v, True)
        elif op == ">=":
            self._raise_lo(v, False)
        elif op == "<":
            self._lower_hi(v, True)
        elif op == "<=":
            self._lower_hi(v, False)
        elif op == "==":
            self._raise_lo(v, False)
            self._lower_hi(v, False)
        elif op == "!=":
            self.neq.add(v)

    def unsat(self) -> bool:
        if self.lo > self.hi:
            return True
        if self.lo == self.hi and (self.lo_strict or self.hi_strict):
            return True
        if self.lo == self.hi and self.lo in self.neq:   # pinned to an excluded value
            return True
        return False


# ─────────────────────────── path condition ─────────────────────────────────
class PathCondition:
    """Accumulated branch conditions dominating a point; decides satisfiability."""

    def __init__(self, use_z3: bool = False):
        self._doms: Dict[str, _VarDom] = {}
        self._terms: List[str] = []          # raw assumed conditions (for z3 tier)
        self._relations: List[Tuple[str, str, str]] = []
        self._use_z3 = bool(use_z3)

    def clone(self) -> "PathCondition":
        p = PathCondition(self._use_z3)
        p._doms = {k: v.clone() for k, v in self._doms.items()}
        p._terms = list(self._terms)
        p._relations = list(self._relations)
        return p

    def assume(self, cond: str, negate: bool = False) -> None:
        cond = (cond or "").strip()
        if not cond:
            return
        self._terms.append("!(" + cond + ")" if negate else cond)
        for var, op, val in _to_conjuncts(cond, negate):
            self._doms.setdefault(var, _VarDom()).add(op, val)
        self._relations.extend(_to_relations(cond, negate))

    def is_unsat(self) -> bool:
        # z3 tier first when enabled: it subsumes both built-in tiers AND proves the
        # disjunctive/arithmetic delta they cannot. On any inability z3 returns None
        # and we fall through. The two built-in tiers below are ALWAYS sound and run
        # whether or not z3 is present: the interval domain (var-vs-literal) and the
        # difference-constraint closure (var-vs-var ordering). _relational_unsat is
        # intentionally NOT gated on z3 - it is a real, dependency-free capability, so
        # `a>b && b>a` is proven UNSAT even with z3 off. z3's only MEASURED delta is
        # what these tiers cannot model (disjunctions); see run_pathfeasible_benchmark.
        if self._use_z3 and z3_available():
            r = _z3_unsat(self._terms)
            if r is not None:
                return r
        return (any(d.unsat() for d in self._doms.values())
                or _relational_unsat(self._relations))

    def is_feasible(self) -> bool:
        return not self.is_unsat()


def _z3_operand(s: str, z3, vars_):
    v = _as_number(s)
    if v is not None:
        return int(v) if float(v).is_integer() else v
    s = s.strip()
    if re.fullmatch(r"[A-Za-z_]\w*", s):
        if s not in vars_:
            vars_[s] = z3.Int(s)
        return vars_[s]
    raise ValueError(s)


def _z3_build(cond: str, z3, vars_):
    cond = _strip_parens(cond.strip())
    ors = _split_top(cond, "||")
    if len(ors) > 1:
        return z3.Or([_z3_build(o, z3, vars_) for o in ors])
    ands = _split_top(cond, "&&")
    if len(ands) > 1:
        return z3.And([_z3_build(a, z3, vars_) for a in ands])
    cond = cond.strip()
    if cond.startswith("!"):
        return z3.Not(_z3_build(cond[1:], z3, vars_))
    stripped = _strip_parens(cond)
    if stripped != cond:
        return _z3_build(stripped, z3, vars_)
    m = _ATOM.match(cond)
    if not m:
        raise ValueError(cond)
    lhs = _z3_operand(m.group(1), z3, vars_)
    rhs = _z3_operand(m.group(3), z3, vars_)
    op = m.group(2)
    return {">": lhs > rhs, ">=": lhs >= rhs, "<": lhs < rhs,
            "<=": lhs <= rhs, "==": lhs == rhs, "!=": lhs != rhs}[op]


def _z3_unsat(terms: List[str]) -> Optional[bool]:
    """True=UNSAT, False=SAT, None=z3 couldn't model these terms (caller falls back)."""
    z3 = _z3()
    if z3 is None:
        return None
    try:
        vars_: Dict[str, object] = {}
        exprs = [_z3_build(t, z3, vars_) for t in terms]
        s = z3.Solver()
        s.add(z3.And(exprs) if exprs else z3.BoolVal(True))
        r = s.check()
        if r == z3.unsat:
            return True
        if r == z3.sat:
            return False
        return None
    except Exception:
        return None


# ─────────────────────────── suppression helper ─────────────────────────────
def is_feasible(conditions: List[str], use_z3: Optional[bool] = None) -> bool:
    """For consuming engines: given the branch conditions (each asserted TRUE) that
    dominate a candidate finding, is that path satisfiable? Conservative — returns
    True unless a contradiction is proven, so a real finding is never wrongly dropped."""
    pc = PathCondition(z3_available() if use_z3 is None else use_z3)
    for c in conditions:
        pc.assume(c)
    return pc.is_feasible()


# ─────────────────────────── the walker (needs G1 parser) ────────────────────
def _cond_text(node) -> str:
    return _strip_parens(node.text.decode("utf-8", "ignore")) if node is not None else ""


class PathFeasibilityEngine:
    """Walks if/else nesting and reports statements on provably-infeasible paths."""

    def __init__(self, use_z3: Optional[bool] = None):
        self.use_z3 = z3_available() if use_z3 is None else bool(use_z3)

    def engine_health(self) -> Dict[str, bool]:
        return {"pathcond:parser": available(), "smt:z3": z3_available(),
                "pathcond:z3_active": self.use_z3 and z3_available()}

    def analyze_text(self, source: str, lang: str = "c") -> List[Dict]:
        from misra_guard.frontend import cst_ir
        tree = cst_ir._parse(source, lang)
        if tree is None:
            return []                       # honest-skip: no parser, never simulated
        findings: List[Dict] = []
        self._walk(tree.root_node, PathCondition(self.use_z3), findings, dead=False)
        return findings

    def _report(self, node, cond: str, findings: List[Dict], is_else: bool):
        findings.append({
            "line": node.start_point[0] + 1,
            "kind": "unreachable-path",
            "branch": "else" if is_else else "then",
            "condition": cond,
            "reason": f"path condition is contradictory (UNSAT) -> {'else' if is_else else 'then'} "
                      f"branch of `{cond}` is unreachable",
            "engine": "pathcond",
        })

    def _walk(self, node, pc: PathCondition, findings: List[Dict], dead: bool):
        if node.type == "if_statement":
            cond = _cond_text(node.child_by_field_name("condition"))
            cons = node.child_by_field_name("consequence")
            alt = node.child_by_field_name("alternative")
            if cons is not None:
                pct = pc.clone()
                if cond:
                    pct.assume(cond)
                cdead = dead or (bool(cond) and pct.is_unsat())
                if cdead and not dead:
                    self._report(cons, cond, findings, is_else=False)
                self._walk(cons, pct, findings, cdead)
            if alt is not None:
                pcf = pc.clone()
                if cond:
                    pcf.assume(cond, negate=True)
                adead = dead or (bool(cond) and pcf.is_unsat())
                if adead and not dead:
                    self._report(alt, cond, findings, is_else=True)
                self._walk(alt, pcf, findings, adead)
            return
        # loops/switch: their guards are not path-dominating (may run zero times), so
        # we descend WITHOUT asserting the header — conservative, no false suppression.
        for ch in node.named_children:
            self._walk(ch, pc, findings, dead)
