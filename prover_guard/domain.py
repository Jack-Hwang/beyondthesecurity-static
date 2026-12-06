"""prover_guard.domain -- Interval x Congruence abstract domain (reduced product).

Technique port (PG1-AC-1): the abstract-interpretation domain design below is a
fresh Python re-authoring of the classic interval / congruence lattice ideas
described in the classic abstract-interpretation literature.
No MathWorks code or data is reproduced; every line here is original.

Elements
--------
Interval  (lo, hi)          integer bounds; ``-inf``/``+inf`` (floats) are the
                            unbounded sentinels; bottom is the empty interval
                            (lo = +inf, hi = -inf).
Congruence (c, m)           value ~= c (mod m); top is (0, 1); m == 0 encodes
                            the single point c; bottom is the empty set
                            (m == -1 sentinel).
AbsValue   reduced product of one Interval and one Congruence with mutual
           reduction (e.g. [0,7] x (2Z) reduces to [0,6] x (2Z)).
AbsState   variable name -> AbsValue, plus the NIV side-channel (initialization
           tracking: ``uninit_always`` / ``uninit_maybe`` per variable).  The
           boolean algebra of that side-channel mirrors the Code Prover
           "orange source" idea and lives OUTSIDE the numeric lattice.

A whole AbsState may be ``None`` -- the program point is unreachable (bottom),
which is what the gray verdict is built from.

All transfer/join/widen operations are sound over-approximations: the concrete
value set of a result always contains every concrete execution value.
"""
from __future__ import annotations

import math
from dataclasses import dataclass, field
from fractions import Fraction
from typing import Dict, Iterable, Optional, Tuple, Union

INF = float("inf")

# Standard widening thresholds (PG1-AC-1).  Widening jumps to the smallest
# threshold beyond the growing bound before jumping to infinity, which keeps
# loop fixpoints precise around typical buffer sizes and type limits.
WIDENING_THRESHOLDS: Tuple[int, ...] = (0, 1, 8, 16, 64, 255, 1024, 32767, 65535)

Bound = Union[int, float]


# --------------------------------------------------------------------------
# bound helpers (int | +/-inf float)
# --------------------------------------------------------------------------

def is_inf(b: Bound) -> bool:
    return isinstance(b, float) and math.isinf(b)


def fmt_bound(b: Bound) -> Union[int, str]:
    if isinstance(b, float) and math.isinf(b):
        return "inf" if b > 0 else "-inf"
    return int(b)


def _mul_bound(a: Bound, b: Bound) -> Optional[Bound]:
    """Multiply two bounds; 0 * inf is treated as 0 (sound in interval hull
    arithmetic -- see module notes in tests).  Returns None for never-occurring
    nan guard cases, which callers filter out."""
    if a == 0 or b == 0:
        return 0
    r = a * b
    if isinstance(r, float) and math.isnan(r):  # pragma: no cover - defensive
        return None
    return r


def _div_floor(a: Bound, b: Bound) -> Bound:
    """a / b rounded outward (down for a lower bound)."""
    if is_inf(a) or is_inf(b):
        return a / b if not (is_inf(a) and is_inf(b)) else (INF if (a > 0) == (b > 0) else -INF)
    return math.floor(Fraction(a) / Fraction(b))


def _div_ceil(a: Bound, b: Bound) -> Bound:
    """a / b rounded outward (up for an upper bound)."""
    if is_inf(a) or is_inf(b):
        return a / b if not (is_inf(a) and is_inf(b)) else (INF if (a > 0) == (b > 0) else -INF)
    return math.ceil(Fraction(a) / Fraction(b))


# --------------------------------------------------------------------------
# Interval
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Interval:
    lo: Bound = -INF
    hi: Bound = INF

    # -- constructors ------------------------------------------------------
    @staticmethod
    def top() -> "Interval":
        return Interval()

    @staticmethod
    def bottom() -> "Interval":
        return Interval(INF, -INF)

    @staticmethod
    def point(v: int) -> "Interval":
        return Interval(v, v)

    @staticmethod
    def of(lo: Bound, hi: Bound) -> "Interval":
        return Interval(lo, hi)

    # -- predicates --------------------------------------------------------
    def is_bottom(self) -> bool:
        return self.lo > self.hi

    def is_top(self) -> bool:
        return self.lo == -INF and self.hi == INF

    def is_point(self) -> bool:
        return not self.is_bottom() and self.lo == self.hi

    def contains(self, v: Bound) -> bool:
        return not self.is_bottom() and self.lo <= v <= self.hi

    def leq(self, other: "Interval") -> bool:
        """self is a subset of other."""
        if self.is_bottom():
            return True
        if other.is_bottom():
            return False
        return self.lo >= other.lo and self.hi <= other.hi

    # -- lattice ops -------------------------------------------------------
    def join(self, other: "Interval") -> "Interval":
        if self.is_bottom():
            return other
        if other.is_bottom():
            return self
        return Interval(min(self.lo, other.lo), max(self.hi, other.hi))

    def meet(self, other: "Interval") -> "Interval":
        m = Interval(max(self.lo, other.lo), min(self.hi, other.hi))
        return m

    def widen(self, other: "Interval", thresholds: Iterable[int] = WIDENING_THRESHOLDS) -> "Interval":
        """Threshold widening: keep stable bounds; a growing bound jumps to the
        smallest threshold beyond it, then to infinity.  Terminates because the
        threshold set is finite."""
        if self.is_bottom():
            return other
        if other.is_bottom():
            return self
        if other.leq(self):
            return self
        th = sorted(set(int(t) for t in thresholds))
        if other.lo < self.lo:
            cands = [t for t in th if t <= other.lo]
            lo: Bound = cands[-1] if cands else -INF
        else:
            lo = self.lo
        if other.hi > self.hi:
            cands = [t for t in th if t >= other.hi]
            hi: Bound = cands[0] if cands else INF
        else:
            hi = self.hi
        return Interval(lo, hi)

    def narrow(self, other: "Interval") -> "Interval":
        """Narrowing: refine only the sides widened to infinity (or toward a
        threshold) using the re-propagated state ``other``.  Result always
        contains ``other`` (soundness preserved)."""
        if self.is_bottom() or other.is_bottom():
            return other if self.is_bottom() else self
        lo = max(self.lo, other.lo) if is_inf(self.lo) and self.lo < 0 else self.lo
        hi = min(self.hi, other.hi) if is_inf(self.hi) and self.hi > 0 else self.hi
        if lo > hi:  # defensive: never produce an empty refinement
            return self
        return Interval(lo, hi)

    # -- arithmetic (sound over-approximation of concrete integer ops) -----
    def add(self, other: "Interval") -> "Interval":
        if self.is_bottom() or other.is_bottom():
            return Interval.bottom()
        return Interval(self.lo + other.lo, self.hi + other.hi)

    def sub(self, other: "Interval") -> "Interval":
        if self.is_bottom() or other.is_bottom():
            return Interval.bottom()
        return Interval(self.lo - other.hi, self.hi - other.lo)

    def mul(self, other: "Interval") -> "Interval":
        if self.is_bottom() or other.is_bottom():
            return Interval.bottom()
        if self.is_point() and self.lo == 0:
            return Interval(0, 0)
        if other.is_point() and other.lo == 0:
            return Interval(0, 0)
        cands = []
        for a in (self.lo, self.hi):
            for b in (other.lo, other.hi):
                r = _mul_bound(a, b)
                if r is not None:
                    cands.append(r)
        return Interval(min(cands), max(cands))

    def band(self, other: "Interval") -> "Interval":
        """Sound x & y (conservative; signed negatives = implementation-
        defined in ISO C90, flagged by BITWISE_NEG before this runs)."""
        if self.is_bottom() or other.is_bottom():
            return Interval.bottom()
        lo = min(self.lo, other.lo, 0)
        hi = max(self.hi, other.hi, 0)
        if lo >= 0:
            return Interval(0, hi)
        return Interval(lo, hi)

    def bor(self, other: "Interval") -> "Interval":
        if self.is_bottom() or other.is_bottom():
            return Interval.bottom()
        lo = min(0, self.lo, other.lo)
        hi = max(0, self.hi, other.hi)
        if lo >= 0 and self.lo >= 0 and other.lo >= 0:
            hi = max(self.hi, other.hi)
            return Interval(0, hi)
        return Interval(lo, hi)

    def bxor(self, other: "Interval") -> "Interval":
        if self.is_bottom() or other.is_bottom():
            return Interval.bottom()
        lo = min(0, self.lo, other.lo)
        hi = max(0, self.hi, other.hi)
        if lo >= 0:
            return Interval(0, hi)
        return Interval(lo, hi)

    def bnot(self) -> "Interval":
        if self.is_bottom():
            return Interval.bottom()
        return Interval(-(self.hi + 1) if self.hi < (2**31) else -(2**31),
                        -(self.lo - 1) if self.lo > -(2**31) else (2**31 - 1))

    def div(self, other: "Interval") -> "Interval":
        """Integer division with outward rounding.  A divisor interval that
        touches 0 yields an unbounded (sound) result; the ZDV check, not the
        domain, reports the violation."""
        if self.is_bottom() or other.is_bottom():
            return Interval.bottom()
        if not other.contains(0):
            cands = [_div_floor(a, b) for a in (self.lo, self.hi) for b in (other.lo, other.hi)]
            return Interval(min(cands), max(cands))
        if other.is_point() and other.lo == 0:
            return Interval.top()  # division by a certainly-zero divisor
        # divisor interval straddles 0: split at the hole and join the hulls
        neg = Interval(other.lo, -1)
        pos = Interval(1, other.hi)
        return self.div(neg).join(self.div(pos))

    def refine_cmp(self, opr: str, c: Bound, take_true: bool) -> "Interval":
        """Refine self against the comparison ``self <opr> c`` under the given
        branch polarity.  Sound: the refined interval only removes values that
        cannot satisfy (or, on the false branch, must satisfy) the comparison.
        """
        if self.is_bottom():
            return self
        if opr in ("<", "<="):
            cut = c if opr == "<=" else c - 1
            if take_true:
                return Interval(self.lo, min(self.hi, cut))
            return Interval(max(self.lo, cut + 1), self.hi)
        if opr in (">", ">="):
            cut = c if opr == ">=" else c + 1
            if take_true:
                return Interval(max(self.lo, cut), self.hi)
            return Interval(self.lo, min(self.hi, cut - 1))
        if opr == "==":
            if take_true:
                return Interval(c, c)
            return self  # != is not representable by one interval
        if opr == "!=":
            if take_true:
                return self
            return Interval(c, c)
        raise ValueError(f"unsupported cmp operator: {opr}")

    def __str__(self) -> str:  # pragma: no cover - display only
        if self.is_bottom():
            return "bottom"
        return f"[{fmt_bound(self.lo)},{fmt_bound(self.hi)}]"


# --------------------------------------------------------------------------
# Congruence
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class Congruence:
    """value ~= c (mod m).  m == 0 encodes the point {c}; (0, 1) is top;
    m == -1 is the bottom sentinel (empty set)."""
    c: int = 0
    m: int = 1

    # -- constructors ------------------------------------------------------
    @staticmethod
    def top() -> "Congruence":
        return Congruence(0, 1)

    @staticmethod
    def bottom() -> "Congruence":
        return Congruence(0, -1)

    @staticmethod
    def point(v: int) -> "Congruence":
        return Congruence(v, 0)

    @staticmethod
    def of(c: int, m: int) -> "Congruence":
        if m < 0:
            return Congruence.bottom()
        if m == 0:
            return Congruence(c, 0)
        return Congruence(c % m, m)

    # -- predicates --------------------------------------------------------
    def is_bottom(self) -> bool:
        return self.m < 0

    def is_top(self) -> bool:
        return not self.is_bottom() and self.m == 1

    def is_point(self) -> bool:
        return not self.is_bottom() and self.m == 0

    def leq(self, other: "Congruence") -> bool:
        """Subset test: {c2 + m2 k} is a subset of {c1 + m1 j} iff m1 divides
        m2 and c2 = c1 (mod m1)."""
        if self.is_bottom():
            return True
        if other.is_bottom():
            return False
        if other.m == 0:
            return self.m == 0 and self.c == other.c
        if self.m == 0:
            return (self.c - other.c) % other.m == 0
        return self.m % other.m == 0 and (self.c - other.c) % other.m == 0

    def satisfies(self, v: int) -> bool:
        if self.is_bottom():
            return False
        if self.m == 0:
            return v == self.c
        return (v - self.c) % self.m == 0

    # -- lattice ops -------------------------------------------------------
    def join(self, other: "Congruence") -> "Congruence":
        if self.is_bottom():
            return other
        if other.is_bottom():
            return self
        if self == other:
            return self
        if self.is_point() and other.is_point():
            g = abs(self.c - other.c)
        elif self.is_point():
            g = math.gcd(other.m, abs(self.c - other.c))
        elif other.is_point():
            g = math.gcd(self.m, abs(other.c - self.c))
        else:
            g = math.gcd(math.gcd(self.m, other.m), abs(self.c - other.c))
        if g == 0:  # both points, same value -- handled by equality above
            return self
        if g == 1:
            return Congruence.top()
        return Congruence(self.c % g, g)

    def meet(self, other: "Congruence") -> "Congruence":
        if self.is_bottom() or other.is_bottom():
            return Congruence.bottom()
        if self == other:
            return self
        if self.is_point():
            return self if other.satisfies(self.c) else Congruence.bottom()
        if other.is_point():
            return other if self.satisfies(other.c) else Congruence.bottom()
        g = math.gcd(self.m, other.m)
        if (self.c - other.c) % g != 0:
            return Congruence.bottom()
        lcm = self.m * other.m // g
        # CRT: x = c1 (mod m1), x = c2 (mod m2)
        m1g, m2g = self.m // g, other.m // g
        diff = (other.c - self.c) // g
        inv = pow(m1g % m2g, -1, m2g)
        k = (diff * inv) % m2g
        return Congruence((self.c + self.m * k) % lcm, lcm)

    def widen(self, other: "Congruence") -> "Congruence":
        """Congruence widening: stable element stays, any growth goes to top.
        Terminates in one step."""
        if self.is_bottom():
            return other
        if other.is_bottom():
            return self
        return self if other.leq(self) else Congruence.top()

    def narrow(self, other: "Congruence") -> "Congruence":
        """Narrowing: take the re-propagated element when it is a genuine
        refinement, otherwise keep the widened element."""
        if self.is_bottom():
            return other
        if other.is_bottom() or not other.leq(self):
            return self
        return other

    # -- arithmetic --------------------------------------------------------
    def add(self, other: "Congruence") -> "Congruence":
        if self.is_bottom() or other.is_bottom():
            return Congruence.bottom()
        if self.is_point() and other.is_point():
            return Congruence.point(self.c + other.c)
        if self.is_point():
            return Congruence((self.c + other.c) % other.m, other.m)
        if other.is_point():
            return Congruence((self.c + other.c) % self.m, self.m)
        m = math.gcd(self.m, other.m)
        return Congruence((self.c + other.c) % m, m)

    def negate(self) -> "Congruence":
        if self.is_bottom():
            return self
        if self.is_point():
            return Congruence.point(-self.c)
        return Congruence((-self.c) % self.m, self.m)

    def mul(self, other: "Congruence") -> "Congruence":
        if self.is_bottom() or other.is_bottom():
            return Congruence.bottom()
        if self.is_point() and other.is_point():
            return Congruence.point(self.c * other.c)
        if self.is_point():
            if self.c == 0:
                return Congruence.point(0)
            m = abs(self.c) * other.m  # other.m >= 1 in this branch
            return Congruence((self.c * other.c) % m, m)
        if other.is_point():
            return other.mul(self)
        m = self.m * other.m
        return Congruence((self.c * other.c) % m, m)

    def div(self, other: "Congruence") -> "Congruence":
        """Integer division generally destroys the residue; only the
        point/point case stays exact."""
        if self.is_bottom() or other.is_bottom():
            return Congruence.bottom()
        if self.is_point() and other.is_point() and other.c != 0 and self.c % other.c == 0:
            return Congruence.point(self.c // other.c)
        return Congruence.top()

    def __str__(self) -> str:  # pragma: no cover - display only
        if self.is_bottom():
            return "bottom"
        if self.m == 0:
            return f"point {self.c}"
        if self.m == 1:
            return "top"
        return f"{self.c} mod {self.m}"


# --------------------------------------------------------------------------
# AbsValue: reduced product of Interval x Congruence
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class AbsValue:
    interval: Interval = field(default_factory=Interval.top)
    cong: Congruence = field(default_factory=Congruence.top)

    # -- constructors ------------------------------------------------------
    @staticmethod
    def top() -> "AbsValue":
        return AbsValue(Interval.top(), Congruence.top())

    @staticmethod
    def bottom() -> "AbsValue":
        return AbsValue(Interval.bottom(), Congruence.bottom())

    def shl(self, k: int) -> "AbsValue":
        """Sound x << k for a non-negative point shift k: exact interval
        widening by 2**k (negative bounds widen conservatively)."""
        f = 2 ** int(k)
        lo, hi = self.interval.lo, self.interval.hi
        if self.interval.is_top() or abs(lo) > (2 ** 62) or abs(hi) > (2 ** 62):
            return AbsValue.top()
        return AbsValue(Interval(min(lo * f, hi * f), max(lo * f, hi * f)),
                        self.cong)

    def shr(self, k: int) -> "AbsValue":
        """Sound arithmetic x >> k (floor division, monotone)."""
        f = 2 ** int(k)
        lo, hi = self.interval.lo, self.interval.hi
        if self.interval.is_top() or abs(lo) > (2 ** 62) or abs(hi) > (2 ** 62):
            return AbsValue.top()
        import math as _m
        return AbsValue(Interval(int(_m.floor(lo / f)), int(_m.floor(hi / f))),
                        self.cong)

    @staticmethod
    def point(v: int) -> "AbsValue":
        return AbsValue(Interval.point(v), Congruence.point(v))

    @staticmethod
    def of_interval(lo: Bound, hi: Bound) -> "AbsValue":
        return AbsValue(Interval(lo, hi), Congruence.top())

    # -- predicates --------------------------------------------------------
    def is_bottom(self) -> bool:
        return self.interval.is_bottom() or self.cong.is_bottom()

    def is_top(self) -> bool:
        return self.interval.is_top() and self.cong.is_top()

    def leq(self, other: "AbsValue") -> bool:
        return self.interval.leq(other.interval) and self.cong.leq(other.cong)

    # -- reduction (reduced product, blueprint invariant 3) -----------------
    def reduce(self) -> "AbsValue":
        """Mutual reduction: the interval is tightened to the values satisfying
        the congruence (e.g. [0,7] x (2Z) -> [0,6] x (2Z)); a point interval
        pins the congruence to that point; contradictions collapse to bottom."""
        if self.interval.is_bottom() or self.cong.is_bottom():
            return AbsValue.bottom()
        iv, cg = self.interval, self.cong
        if cg.is_point():
            v = cg.c
            if not iv.contains(v):
                return AbsValue.bottom()
            return AbsValue(Interval.point(v), cg)
        if iv.is_point():
            pinned = cg.meet(Congruence.point(int(iv.lo)))
            if pinned.is_bottom():
                return AbsValue.bottom()
            return AbsValue(iv, pinned)
        if cg.m > 1:
            lo = iv.lo
            if not is_inf(lo):
                # smallest integer >= lo with v ~= c (mod m)
                shift = (cg.c - int(lo)) % cg.m
                lo2 = int(lo) + shift
            else:
                lo2 = lo
            hi = iv.hi
            if not is_inf(hi):
                shift = (int(hi) - cg.c) % cg.m
                hi2 = int(hi) - shift
            else:
                hi2 = hi
            iv = Interval(lo2, hi2)
            if iv.is_bottom():
                return AbsValue.bottom()
        return AbsValue(iv, cg)

    # -- lattice ops -------------------------------------------------------
    def join(self, other: "AbsValue") -> "AbsValue":
        if self.is_bottom():
            return other
        if other.is_bottom():
            return self
        return AbsValue(self.interval.join(other.interval), self.cong.join(other.cong)).reduce()

    def meet(self, other: "AbsValue") -> "AbsValue":
        if self.is_bottom() or other.is_bottom():
            return AbsValue.bottom()
        return AbsValue(self.interval.meet(other.interval), self.cong.meet(other.cong)).reduce()

    def widen(self, other: "AbsValue", thresholds: Iterable[int] = WIDENING_THRESHOLDS) -> "AbsValue":
        if self.is_bottom():
            return other
        if other.is_bottom():
            return self
        return AbsValue(
            self.interval.widen(other.interval, thresholds),
            self.cong.widen(other.cong),
        ).reduce()

    def narrow(self, other: "AbsValue") -> "AbsValue":
        if self.is_bottom():
            return other
        if other.is_bottom():
            return self
        return AbsValue(self.interval.narrow(other.interval), self.cong.narrow(other.cong)).reduce()

    # -- arithmetic --------------------------------------------------------
    def add(self, other: "AbsValue") -> "AbsValue":
        if self.is_bottom() or other.is_bottom():
            return AbsValue.bottom()
        return AbsValue(self.interval.add(other.interval), self.cong.add(other.cong)).reduce()

    def sub(self, other: "AbsValue") -> "AbsValue":
        if self.is_bottom() or other.is_bottom():
            return AbsValue.bottom()
        return AbsValue(
            self.interval.sub(other.interval),
            self.cong.add(other.cong.negate()),
        ).reduce()

    def mul(self, other: "AbsValue") -> "AbsValue":
        if self.is_bottom() or other.is_bottom():
            return AbsValue.bottom()
        return AbsValue(self.interval.mul(other.interval), self.cong.mul(other.cong)).reduce()

    def div(self, other: "AbsValue") -> "AbsValue":
        if self.is_bottom() or other.is_bottom():
            return AbsValue.bottom()
        return AbsValue(self.interval.div(other.interval), self.cong.div(other.cong)).reduce()

    def __str__(self) -> str:  # pragma: no cover - display only
        if self.is_bottom():
            return "bottom"
        return f"{self.interval}/{self.cong}"


# --------------------------------------------------------------------------
# Uninitialization side-channel (NIV orange-source tracking)
# --------------------------------------------------------------------------

@dataclass(frozen=True)
class InitFlags:
    """always=True : every reaching path leaves the variable uninitialized
    (a read is a certain NIV failure -> red).  maybe=True : some reaching path
    may leave it uninitialized (orange).  Both False : initialization provably
    dominates (green)."""
    always: bool = False
    maybe: bool = False

    @staticmethod
    def uninitialized() -> "InitFlags":
        return InitFlags(always=True, maybe=True)

    @staticmethod
    def unknown() -> "InitFlags":
        return InitFlags(always=False, maybe=True)

    def join(self, other: "InitFlags") -> "InitFlags":
        return InitFlags(self.always and other.always, self.maybe or other.maybe)


# --------------------------------------------------------------------------
# AbsState: variable environment
# --------------------------------------------------------------------------

from .dstore import propagate as _dpropagate
from .dstore import unary_bounds as _dunary
from .floats import FInterval


@dataclass(frozen=True)
class AbsState:
    values: Dict[str, AbsValue] = field(default_factory=dict)
    init: Dict[str, InitFlags] = field(default_factory=dict)
    # prover_guard STEP B/D additions (additive, default keeps old ctor):
    dcons: Tuple[Tuple[str, str, int], ...] = ()
    fvalues: Dict[str, FInterval] = field(default_factory=dict)
    # IDP pointer-lite model: ptr var -> (base, pointee type, offset Interval)
    ptr_targets: Dict[str, Tuple[str, str, Interval]] = field(default_factory=dict)

    def with_ptr(self, name: str, base: str, off: Interval,
                 ptype: str = "unknown*") -> "AbsState":
        pt = dict(self.ptr_targets)
        pt[name] = (base, ptype, off)
        return AbsState(self.values, dict(self.init), self.dcons,
                        dict(self.fvalues), pt)

    def drop_ptr(self, name: str) -> "AbsState":
        pt = dict(self.ptr_targets)
        pt.pop(name, None)
        return AbsState(self.values, dict(self.init), self.dcons,
                        dict(self.fvalues), pt)

    # -- constructors ------------------------------------------------------
    @staticmethod
    def bottom() -> Optional["AbsState"]:
        return None

    @staticmethod
    def of(variables: Dict[str, AbsValue], init: Optional[Dict[str, InitFlags]] = None) -> Optional["AbsState"]:
        return AbsState(dict(variables), dict(init or {k: InitFlags() for k in variables}))

    # -- prover_guard extensions: difference store + float env --------------
    def fget(self, name: str) -> FInterval:
        return self.fvalues.get(name, FInterval.top())

    def with_fvalue(self, name: str, fiv: FInterval) -> "AbsState":
        fv = dict(self.fvalues)
        fv[name] = fiv
        return AbsState(self.values, dict(self.init), self.dcons, fv,
                        dict(self.ptr_targets))

    def add_dcons(self, triples, fold: bool = False) -> Optional["AbsState"]:
        """Merge difference constraints.  With ``fold`` the unary bounds are
        also folded into the intervals and an empty refined range returns
        None — the gray/Deadness path of 02§9.2.  The main propagation loop
        merges WITHOUT folding (widening must explore growth first; the fold
        runs in the final judging pass only — invariant 2 ordering)."""
        dc = tuple(sorted(set(tuple(t) for t in triples) | set(self.dcons)))
        values: Dict[str, AbsValue] = {}
        if not fold:
            return AbsState(self.values, dict(self.init), dc, dict(self.fvalues),
                            dict(self.ptr_targets))
        bounds = _dpropagate(dc, _dunary(dc))
        for name, v in self.values.items():
            iv = v.interval
            b = bounds.get(name)
            if b is not None:
                lo_b, hi_b = b
                if abs(lo_b) < (2 ** 61) or abs(hi_b) < (2 ** 61):
                    from .domain import Interval as _I
                    fold_lo = int(lo_b) if abs(lo_b) < (2 ** 61) else iv.lo
                    fold_hi = int(hi_b) if abs(hi_b) < (2 ** 61) else iv.hi
                    iv = iv.meet(_I(fold_lo, fold_hi))   # intersect, never replace
                    if iv.is_bottom():
                        return None
            values[name] = AbsValue(iv, v.cong)
        return AbsState(values, dict(self.init), dc, dict(self.fvalues))

    def drop_dcons_var(self, name: str) -> "AbsState":
        dc = tuple(t for t in self.dcons if t[0] != name and t[1] != name)
        return AbsState(self.values, dict(self.init), dc, dict(self.fvalues),
                        dict(self.ptr_targets))

    def substitute_dcons(self, var: str, w: Dict[str, int], c: int) -> "AbsState":
        from .dstore import substitute as _sub
        return AbsState(self.values, dict(self.init),
                        tuple(sorted(_sub(self.dcons, var, w, c))), dict(self.fvalues),
                        dict(self.ptr_targets))

    def dstore_bounds(self) -> Dict[str, Tuple[int, int]]:
        return _dpropagate(_dunary(self.dcons), self.dcons)

    def is_bottom(self) -> bool:
        return False  # bottom AbsState is represented by None

    def get(self, name: str) -> AbsValue:
        return self.values.get(name, AbsValue.top())

    def init_flags(self, name: str) -> InitFlags:
        return self.init.get(name, InitFlags.unknown())

    def with_value(self, name: str, value: AbsValue, initialized: bool = True) -> "AbsState":
        values = dict(self.values)
        values[name] = value
        init = dict(self.init)
        init[name] = InitFlags() if initialized else InitFlags.uninitialized()
        return AbsState(values, init, self.dcons, dict(self.fvalues),
                        dict(self.ptr_targets))

    def refined_value(self, name: str, value: AbsValue) -> "AbsState":
        """Replace a variable's value while PRESERVING its initialization
        flags (used by path refinement, which must never turn a maybe-uninit
        variable into definitely-uninit or vice versa)."""
        values = dict(self.values)
        values[name] = value
        return AbsState(values, dict(self.init), self.dcons, dict(self.fvalues),
                        dict(self.ptr_targets))

    def with_interval(self, name: str, interval: Interval, initialized: bool = True) -> "AbsState":
        return self.with_value(name, AbsValue(interval, Congruence.top()), initialized)

    # -- lattice ops (None == bottom state) --------------------------------
    def join(self, other: Optional["AbsState"]) -> Optional["AbsState"]:
        if self is None:
            return other
        if other is None:
            return self
        names = set(self.values) | set(other.values)
        values: Dict[str, AbsValue] = {}
        init: Dict[str, InitFlags] = {}
        for n in sorted(names):
            a = self.values.get(n, AbsValue.top())
            b = other.values.get(n, AbsValue.top())
            values[n] = a.join(b)
            init[n] = self.init_flags(n).join(other.init_flags(n))
        dcons = tuple(sorted(set(self.dcons) & set(other.dcons)))
        fvalues = {}
        for n in set(self.fvalues) | set(other.fvalues):
            fa = self.fvalues.get(n)
            fb = other.fvalues.get(n)
            fvalues[n] = (fa or FInterval.top()).join(fb or FInterval.top())
        # pointer-lite merge: same base AND pointee type -> offset join;
        # different base/type or a side missing the var -> dropped (sound unknown)
        ptr: Dict[str, Tuple[str, str, Interval]] = {}
        for n in set(self.ptr_targets) & set(other.ptr_targets):
            b1, t1, o1 = self.ptr_targets[n]
            b2, t2, o2 = other.ptr_targets[n]
            if b1 == b2 and t1 == t2:
                ptr[n] = (b1, t1, o1.join(o2))
        return AbsState(values, init, dcons, fvalues, ptr)

    def meet(self, other: Optional["AbsState"]) -> Optional["AbsState"]:
        if self is None or other is None:
            return None
        names = set(self.values) & set(other.values)
        values: Dict[str, AbsValue] = {}
        init: Dict[str, InitFlags] = {}
        for n in sorted(names):
            m = self.values[n].meet(other.values[n])
            if m.is_bottom():
                return None
            values[n] = m
            ia, ib = self.init_flags(n), other.init_flags(n)
            init[n] = InitFlags(ia.always or ib.always, ia.maybe and ib.maybe)
        dcons = tuple(sorted(set(self.dcons) | set(other.dcons)))
        fvalues = {}
        for n in set(self.fvalues) | set(other.fvalues):
            fa = self.fvalues.get(n)
            fb = other.fvalues.get(n)
            if fa is None:
                fvalues[n] = fb
            elif fb is None:
                fvalues[n] = fa
            else:
                fvalues[n] = fa.meet(fb)
        return AbsState(values, init, dcons, fvalues)

    def leq(self, other: Optional["AbsState"]) -> bool:
        if other is None:
            return False
        if self is None:
            return True
        for n, v in self.values.items():
            if not v.leq(other.values.get(n, AbsValue.top())):
                return False
        if not set(other.dcons) <= set(self.dcons):
            return False
        for n, fv in self.fvalues.items():
            ofv = other.fvalues.get(n)
            if ofv is not None and not fv.leq(ofv):
                return False
        return True

    def widen(self, other: Optional["AbsState"],
              thresholds: Iterable[int] = WIDENING_THRESHOLDS) -> Optional["AbsState"]:
        if self is None:
            return other
        if other is None:
            return self
        names = set(self.values) | set(other.values)
        values: Dict[str, AbsValue] = {}
        init: Dict[str, InitFlags] = {}
        for n in sorted(names):
            a = self.values.get(n, AbsValue.top())
            b = other.values.get(n, AbsValue.top())
            values[n] = a.widen(b, thresholds)
            init[n] = self.init_flags(n).join(other.init_flags(n))
        dcons = tuple(sorted(set(self.dcons) & set(other.dcons)))
        fvalues = {}
        for n in set(self.fvalues) | set(other.fvalues):
            fa = self.fvalues.get(n)
            fb = other.fvalues.get(n)
            fvalues[n] = (fa or FInterval.top()).widen(fb or FInterval.top())
        return AbsState(values, init, dcons, fvalues)

    def narrow(self, other: Optional["AbsState"]) -> Optional["AbsState"]:
        if self is None or other is None:
            return self
        names = set(self.values) | set(other.values)
        values: Dict[str, AbsValue] = {}
        init: Dict[str, InitFlags] = {}
        for n in sorted(names):
            a = self.values.get(n, AbsValue.top())
            b = other.values.get(n, AbsValue.top())
            values[n] = a.narrow(b) if b.leq(a) else a
            init[n] = other.init_flags(n) if _init_leq(other.init_flags(n), self.init_flags(n)) else self.init_flags(n)
        return AbsState(values, init, self.dcons, dict(self.fvalues),
                        dict(self.ptr_targets))

    # -- serialization (evidence snapshots) ---------------------------------
    def to_json(self) -> Dict[str, object]:
        out: Dict[str, object] = {}
        for name in sorted(self.values):
            v = self.values[name]
            entry: Dict[str, object] = {"interval": [fmt_bound(v.interval.lo), fmt_bound(v.interval.hi)],
                                        "congruence": str(v.cong)}
            f = self.init_flags(name)
            if f.always or f.maybe:
                entry["init"] = {"uninit_always": f.always, "uninit_maybe": f.maybe}
            out[name] = entry
        if self.dcons:
            out["dcons"] = [list(t) for t in self.dcons]
        for n in sorted(self.fvalues):
            fiv = self.fvalues[n]
            out.setdefault(n, {})["float"] = [fiv.lo, fiv.hi]
        return out

    def __str__(self) -> str:  # pragma: no cover - display only
        return "{" + ", ".join(f"{k}={v}" for k, v in sorted(self.values.items())) + "}"


def _init_leq(a: InitFlags, b: InitFlags) -> bool:
    """a is at least as precise as b (fewer suspicions)."""
    return (not a.always or b.always) and (not a.maybe or b.maybe)


__all__ = [
    "INF",
    "WIDENING_THRESHOLDS",
    "AbsState",
    "AbsValue",
    "Bound",
    "Congruence",
    "InitFlags",
    "Interval",
    "fmt_bound",
    "is_inf",
]
