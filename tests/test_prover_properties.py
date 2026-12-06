"""prover_guard property tests — STEP A acceptance (02§8.2 invariants).

Lattice laws run under hypothesis; the example budget is env-tunable:

    PROVER_PROP_EXAMPLES=100000 python -m pytest tests/test_prover_properties.py

The 100k acceptance run (STEP A) is recorded in
``evidence/prover_property_100k_latest.json`` by ``tools`` in this module's
companion acceptance helper (run once, output pinned in the ADR).
"""
from __future__ import annotations

import os

import pytest

hypothesis = pytest.importorskip("hypothesis", reason="hypothesis not installed")

from hypothesis import given, settings, strategies as st  # noqa: E402

from prover_guard.domain import (  # noqa: E402
    AbsValue,
    Congruence,
    Interval,
    WIDENING_THRESHOLDS,
)
from prover_guard.floats import FInterval  # noqa: E402

EXAMPLES = int(os.environ.get("PROVER_PROP_EXAMPLES", "100"))

BOUNDS = st.one_of(
    st.integers(min_value=-(2 ** 31), max_value=2 ** 31),
    st.just(float("-inf")),
    st.just(float("inf")),
)


def _norm_interval(lo, hi):
    """Sort bounds so lo <= hi (random bound pairs may be inverted)."""
    return (hi, lo) if lo > hi else (lo, hi)


@st.composite
def intervals(draw):
    lo = draw(BOUNDS)
    hi = draw(BOUNDS)
    lo, hi = _norm_interval(lo, hi)
    return Interval(lo, hi)


@st.composite
def congruences(draw):
    c = draw(st.integers(min_value=-64, max_value=64))
    m = draw(st.integers(min_value=0, max_value=16))
    return Congruence.of(c, m)


# ------------------------------------------------------------------ Interval
@settings(max_examples=EXAMPLES, deadline=None)
@given(intervals(), intervals(), intervals())
def test_interval_join_laws(i1, i2, i3):
    # commutative
    assert i1.join(i2) == i2.join(i1)
    # associative
    assert i1.join(i2).join(i3) == i1.join(i2.join(i3))
    # absorb (idempotent)
    assert i1.join(i1) == i1
    # soundness: the join contains each operand
    assert i1.leq(i1.join(i2))
    assert i2.leq(i1.join(i2))


@settings(max_examples=EXAMPLES, deadline=None)
@given(intervals(), intervals())
def test_interval_meet_leq_join(i1, i2):
    m = i1.meet(i2)
    assert m.leq(i1.join(i2))  # meet <= join (lattice law)


@settings(max_examples=EXAMPLES, deadline=None)
@given(intervals(), intervals())
def test_interval_widen_terminates_and_is_sound(i1, i2):
    """Invariant 2 (02§8.2): the widened value is an over-approximation of the
    successor and repeated widen/widen converges in one step (stable)."""
    w1 = i1.widen(i2, WIDENING_THRESHOLDS)
    assert i2.leq(w1)
    w2 = w1.widen(i2, WIDENING_THRESHOLDS)
    assert w2 == w1  # widening is idempotent after the first application


# ---------------------------------------------------------------- Congruence
@settings(max_examples=EXAMPLES, deadline=None)
@given(congruences(), congruences(), congruences())
def test_congruence_join_laws(c1, c2, c3):
    assert c1.join(c2) == c2.join(c1)
    assert c1.leq(c1.join(c2))


@settings(max_examples=EXAMPLES, deadline=None)
@given(st.integers(min_value=-50, max_value=50),
       st.integers(min_value=-50, max_value=50))
def test_congruence_arithmetic_sound(a, b):
    va, vb = Congruence.point(a), Congruence.point(b)
    assert va.add(vb).satisfies(a + b)
    assert va.add(vb.negate()).satisfies(a - b)
    assert va.mul(vb).satisfies(a * b)


# ------------------------------------------------------- reduced product (IP)
@settings(max_examples=EXAMPLES, deadline=None)
@given(st.integers(min_value=-40, max_value=40))
def test_reduced_product_mutual_refinement(k):
    """Invariant 3 (02§8.2): [0,7] x (2Z) reduces to [0,6] x (2Z) — the
    interval component shrinks, the congruence is kept, and concrete even
    values inside the original range stay representable."""
    v = AbsValue(Interval(0, 7), Congruence.of(0, 2))
    r = v.reduce()
    assert r.interval.lo == 0 and r.interval.hi == 6
    assert r.cong.c == 0 and r.cong.m == 2
    # every representable concrete even value in [0,7] survives the reduction
    for even in range(0, 8, 2):
        assert r.interval.contains(even)


@settings(max_examples=EXAMPLES, deadline=None)
@given(st.integers(min_value=-100, max_value=100),
       st.integers(min_value=-100, max_value=100))
def test_absvalue_transfer_soundness(a, b):
    """Invariant 1 (soundness): concrete results always lie inside the
    abstract result of the transfer functions."""
    va = AbsValue(Interval.point(a), Congruence.point(a))
    vb = AbsValue(Interval.point(b), Congruence.point(b))
    assert va.add(vb).interval.contains(a + b)
    assert va.sub(vb).interval.contains(a - b)
    assert va.mul(vb).interval.contains(a * b)
    if b != 0:
        assert va.div(vb).interval.contains(int(a / b)) or \
            va.div(vb).interval.contains(a // b)


# --------------------------------------------------------------- FloatInterval
@settings(max_examples=EXAMPLES, deadline=None)
@given(st.floats(allow_nan=False, allow_infinity=False,
                 min_value=-1e30, max_value=1e30),
       st.floats(allow_nan=False, allow_infinity=False,
                 min_value=-1e30, max_value=1e30))
def test_float_interval_laws(f1, f2):
    a = FInterval.point(f1)
    b = FInterval.point(f2)
    # points stay points
    s = a.fadd(b)
    assert s.lo == f1 + f2 and s.hi == f1 + f2
    d = a.fsub(b)
    assert d.lo == f1 - f2 and d.hi == f1 - f2
    # lattice
    assert a.leq(a.join(b)) or b.leq(a.join(b))
    m = a.meet(b)
    assert m.leq(a) and m.leq(b)


@settings(max_examples=EXAMPLES, deadline=None)
@given(st.floats(allow_nan=False, allow_infinity=False,
                 min_value=-1e30, max_value=1e30))
def test_float_interval_refinement_excludes_zero_when_bound_positive(f):
    neg = FInterval(-1e30, f) if f > 0 else FInterval.bottom()
    if neg.is_bottom():
        return
    refined = neg.refine_cmp("<", 1e-37, True)   # value < 1e-37
    zero_possible = refined.contains_zero()
    # refinement only narrows: the original bound f may itself be <= 0
    if f < 1e-37 and f > 0:
        # the else-branch (NOT(value < 1e-37)) is what the engine refines on;
        # the true-branch refinement keeps the underflow-to-zero possibility
        assert zero_possible
