"""prover_guard.floats — FloatInterval abstract domain (02§2.1 Float_Interval).

Conservative float interval with outward rounding.  Bottom is lo > hi.
NaN/Inf tracking is 02§2.1 ``Floats_Non_Finite`` territory and is deliberately
NOT modelled in v0.1 (recorded honestly; a division whose divisor interval
crosses zero is still judged conservatively at the ZDV site).

Bounds are Python floats; ``-inf``/``+inf`` are used directly (arithmetic is
guarded so inf-inf never happens on well-formed intervals).
"""
from __future__ import annotations

import math as _math
from dataclasses import dataclass
from typing import Tuple

_MAX_FLOAT = 3.4028234663852886e38   # FLT_MAX (float, not double)
FLT_MIN = 1.1754943508222875e-38     # smallest normal positive float
FLT_TRUE_MIN = 1.401298464324817e-45  # smallest subnormal positive float


def _out_down(x: float) -> float:
    return _math.nextafter(x, -_math.inf) if x != 0 else x


def _out_up(x: float) -> float:
    return _math.nextafter(x, _math.inf) if x != 0 else x


@dataclass(frozen=True)
class FInterval:
    lo: float
    hi: float
    nan: bool = False     # Floats_Non_Finite: NaN is possible

    # -- constructors -------------------------------------------------------
    @staticmethod
    def top() -> "FInterval":
        return FInterval(-_MAX_FLOAT, _MAX_FLOAT)

    @staticmethod
    def bottom() -> "FInterval":
        return FInterval(_math.inf, -_math.inf)

    @staticmethod
    def point(v: float) -> "FInterval":
        return FInterval(v, v)

    # -- predicates ---------------------------------------------------------
    def is_bottom(self) -> bool:
        return self.lo > self.hi

    def is_top(self) -> bool:
        return self.lo <= -_MAX_FLOAT and self.hi >= _MAX_FLOAT

    def contains_zero(self) -> bool:
        return self.lo <= 0.0 <= self.hi

    def leq(self, other: "FInterval") -> bool:
        return self.lo >= other.lo and self.hi <= other.hi

    # -- lattice ------------------------------------------------------------
    def join(self, other: "FInterval") -> "FInterval":
        if self.is_bottom():
            if other.is_bottom():
                return FInterval(_math.inf, -_math.inf, self.nan or other.nan)
            return FInterval(other.lo, other.hi, other.nan)
        if other.is_bottom():
            return FInterval(self.lo, self.hi, self.nan)
        return FInterval(min(self.lo, other.lo), max(self.hi, other.hi),
                         self.nan or other.nan)

    def meet(self, other: "FInterval") -> "FInterval":
        lo, hi = max(self.lo, other.lo), min(self.hi, other.hi)
        if lo > hi:
            return FInterval.bottom()
        return FInterval(lo, hi)

    def widen(self, other: "FInterval") -> "FInterval":
        lo = other.lo if self.lo == _math.inf or other.lo < self.lo else self.lo
        hi = other.hi if self.hi == -_math.inf or other.hi > self.hi else self.hi
        # jump straight to the type ceiling when the bound escapes upward
        if hi > _MAX_FLOAT:
            hi = _math.inf
        if lo < -_MAX_FLOAT:
            lo = -_math.inf
        return FInterval(lo, hi)

    def narrow(self, other: "FInterval") -> "FInterval":
        lo = other.lo if other.lo > self.lo else self.lo
        hi = other.hi if other.hi < self.hi else self.hi
        return FInterval(lo, hi)

    # -- arithmetic (outward rounding; div returns zero-crossing flag) -------
    def fadd(self, other: "FInterval") -> "FInterval":
        nan = self.nan or other.nan
        if self.lo == self.hi and other.lo == other.hi:
            if _math.isinf(self.lo) and _math.isinf(other.lo)                     and (self.lo > 0) != (other.lo > 0):
                return FInterval(-_MAX_FLOAT, _MAX_FLOAT, True)   # inf + -inf
            return FInterval.point(self.lo + other.lo)  # exact single rounding
        if _math.isinf(self.hi) and _math.isinf(other.lo):
            nan = True    # +inf + -inf -> NaN (not excluded)
        if _math.isinf(self.lo) and _math.isinf(other.hi):
            nan = True
        lo = -_math.inf if (self.lo == -_math.inf or other.lo == -_math.inf) else _out_down(self.lo + other.lo)
        hi = _math.inf if (self.hi == _math.inf or other.hi == _math.inf) else _out_up(self.hi + other.hi)
        return FInterval(lo, hi, nan)

    def fsub(self, other: "FInterval") -> "FInterval":
        nan = self.nan or other.nan
        if self.lo == self.hi and other.lo == other.hi:
            if _math.isinf(self.lo) and _math.isinf(other.lo)                     and self.lo == other.lo:
                return FInterval(-_MAX_FLOAT, _MAX_FLOAT, True)   # inf - inf
            return FInterval.point(self.lo - other.lo)  # exact single rounding
        if _math.isinf(self.hi) and _math.isinf(other.hi):
            nan = True    # +inf - +inf -> NaN (not excluded)
        if _math.isinf(self.lo) and _math.isinf(other.lo):
            nan = True    # -inf - -inf -> NaN
        if other.lo == -_math.inf or other.hi == _math.inf:
            # negation of an interval that crosses zero keeps both sides open
            lo = -_math.inf if other.hi == _math.inf else _out_down(-other.hi)
            hi = _math.inf if other.lo == -_math.inf else _out_up(-other.lo)
            return FInterval(lo, hi)
        lo = -_math.inf if self.lo == -_math.inf else _out_down(self.lo - other.hi)
        hi = _math.inf if self.hi == _math.inf else _out_up(self.hi - other.lo)
        return FInterval(lo, hi, nan)

    def fneg(self) -> "FInterval":
        return FInterval(-self.hi if self.hi != _math.inf else -_math.inf,
                         -self.lo if self.lo != -_math.inf else _math.inf)

    def fmul(self, other: "FInterval") -> "FInterval":
        if self.is_bottom() or other.is_bottom():
            return FInterval.bottom()
        nan = self.nan or other.nan
        self_inf = _math.isinf(self.lo) or _math.isinf(self.hi)
        other_inf = _math.isinf(other.lo) or _math.isinf(other.hi)
        if self_inf and other.contains_zero():
            nan = True    # 0 * inf -> NaN (not excluded)
        if other_inf and self.contains_zero():
            nan = True
        if self.lo == self.hi and other.lo == other.hi:
            if (_math.isinf(self.lo) and other.lo == 0.0) or                     (_math.isinf(other.lo) and self.lo == 0.0):
                return FInterval(-_MAX_FLOAT, _MAX_FLOAT, nan)
            return FInterval.point(self.lo * other.lo)  # exact single rounding
        lo = -_math.inf if self.lo == -_math.inf or self.hi == _math.inf or \
            other.lo == -_math.inf or other.hi == _math.inf else \
            _out_down(min(self.lo * other.lo, self.lo * other.hi,
                          self.hi * other.lo, self.hi * other.hi))
        hi = _math.inf if lo == -_math.inf else \
            _out_up(max(self.lo * other.lo, self.lo * other.hi,
                        self.hi * other.lo, self.hi * other.hi))
        return FInterval(lo, hi)

    def fdiv_nonzero(self, other: "FInterval") -> "FInterval":
        """Division assuming the divisor never evaluates to 0 (the ZDV check
        is judged BEFORE this transfer; soundness is preserved because the
        check already reported the possible zero)."""
        vals = []
        for a in (self.lo, self.hi):
            for b in (other.lo, other.hi):
                if b != 0 and not (_math.isinf(a) and _math.isinf(b)):
                    vals.append(a / b)
        if not vals:
            return FInterval.top()
        lo = -_math.inf if min(vals) < -_MAX_FLOAT else _out_down(min(vals))
        hi = _math.inf if max(vals) > _MAX_FLOAT else _out_up(max(vals))
        return FInterval(lo, hi)

    def refine_cmp(self, opr: str, c: float, take_true: bool) -> "FInterval":
        """Branch refinement var OP c (c is a constant)."""
        if not take_true:
            flip = {"<": ">=", "<=": ">", ">": "<", ">=": "<=",
                    "==": "!=", "!=": "=="}
            opr = flip[opr]
        lo, hi = self.lo, self.hi
        if opr == "<":
            hi = _out_down(_math.nextafter(c, -_math.inf)) if hi > c else hi
        elif opr == "<=":
            hi = c if hi > c else hi
        elif opr == ">":
            lo = _out_up(_math.nextafter(c, _math.inf)) if lo < c else lo
        elif opr == ">=":
            lo = c if lo < c else lo
        elif opr == "==":
            if not (lo <= c <= hi):
                return FInterval.bottom()
            return FInterval(c, c)
        elif opr == "!=":
            pass  # a single interval cannot exclude one point (sound no-op)
        if lo > hi:
            return FInterval.bottom()
        return FInterval(lo, hi)

    def to_tuple(self) -> Tuple[float, float]:
        return (self.lo, self.hi)

    @staticmethod
    def from_tuple(t: Tuple[float, float]) -> "FInterval":
        return FInterval(t[0], t[1])

    def __str__(self) -> str:  # pragma: no cover - display only
        if self.is_bottom():
            return "fbottom" + ("+nan" if self.nan else "")
        return f"[{self.lo:g},{self.hi:g}]" + ("+nan" if self.nan else "")


__all__ = ["FInterval"]
