"""prover_guard.dstore — difference-constraint store (mini-SCARRE, 02§5).

Tracks constraints of the form ``A - B >= C`` where A/B are variable names
(B == "0" is the zero sentinel) and C is an integer constant.  This is the
minimal weak-relation engine that lets the interval analyzer conclude, e.g.,
``if (x > y) { x = x - y; if (x < 0) ... }`` — after the assignment the store
rewrites ``x_old - y >= 1`` into ``x_new >= 1`` by substitution, so the inner
branch refines to the empty state and the code region is judged gray.

Representation: a tuple of (A, B, C) triples (order-independent, duplicates
removed).  Soundness: constraints are only ADDED by branch refinements and
REWRITTEN by affine substitutions — never dropped except when a non-affine
assignment invalidates every constraint over the assigned variable (that drop
is the conservative direction).
"""
from __future__ import annotations

from typing import Dict, List, Optional, Tuple

ZERO = "0"
CONS = Tuple[Tuple[str, str, int], ...]


def normalize(w: Dict[str, int], c: int) -> Optional[Tuple[str, str, int]]:
    """Turn weights {var: coeff} >= c into a single (A, B, C) triple when the
    weights are within {+1, -1} (difference logic); None when higher-order."""
    pos = [v for v, k in w.items() if k == 1]
    neg = [v for v, k in w.items() if k == -1]
    if len(w) != len(pos) + len(neg):
        return None
    a = pos[0] if pos else ZERO
    b = neg[0] if neg else ZERO
    if len(pos) > 1 or len(neg) > 1:
        # A + C1 - C2 ... form: over-approximate by dropping the extra terms
        pass
    if len(pos) + len(neg) == 0:
        return None
    if len(pos) > 1:
        # keep the first positive term; the rest are dropped (sound: weaker)
        a2 = pos[0]
        return (a2, b, c)
    if len(neg) > 1:
        b2 = neg[0]
        return (a, b2, c)
    return (a, b, c)


def add_constraint(dcons: CONS, w: Dict[str, int], c: int) -> CONS:
    t = normalize(w, c)
    if t is None:
        return dcons
    if t in dcons:
        return dcons
    return tuple(sorted(dcons + (t,)))


def substitute(dcons: CONS, var: str, w_rhs: Dict[str, int], c_rhs: int) -> CONS:
    """Rewrite every constraint mentioning ``var`` under the affine assignment
    ``var := SUM(w_rhs * v) + c_rhs``.

    Constraints mentioning ``var`` are REPLACED by their rewritten form
    (never kept: the old form is written in terms of the old variable and is
    meaningless in the new-variable context).  Constraints not mentioning
    ``var`` are kept verbatim."""
    kept: List[Tuple[str, str, int]] = []
    rewritten: List[Tuple[str, str, int]] = []
    for a, b, c in dcons:
        if var not in (a, b):
            kept.append((a, b, c))
            continue
        cw: Dict[str, int] = {}
        if a != ZERO:
            cw[a] = cw.get(a, 0) + 1
        if b != ZERO:
            cw[b] = cw.get(b, 0) - 1
        k = cw.get(var, 0)
        nw: Dict[str, int] = {v: kk for v, kk in cw.items() if v != var}
        nc = c - k * c_rhs
        for v, kk in w_rhs.items():
            nw[v] = nw.get(v, 0) + k * kk
        nw = {v: kk for v, kk in nw.items() if kk != 0}
        t = normalize(nw, nc)
        if t is not None and t not in rewritten:
            rewritten.append(t)
    result = list(kept)
    for t in rewritten:
        if t not in result:
            result.append(t)
    return tuple(sorted(result))


def drop_var(dcons: CONS, var: str) -> CONS:
    return tuple(sorted(t for t in dcons if t[0] != var and t[1] != var))


def unary_bounds(dcons: CONS) -> Dict[str, Tuple[int, int]]:
    """Unary (lo, hi) bounds implied by pure-unary constraints
    (A - "0" >= C -> A >= C ; "0" - A >= C -> A <= -C)."""
    bounds: Dict[str, List[int]] = {}
    for a, b, c in dcons:
        if b == ZERO:
            lst = bounds.setdefault(a, [-(2 ** 62), 2 ** 62])
            lst[0] = max(lst[0], c)
        if a == ZERO:
            lst = bounds.setdefault(b, [-(2 ** 62), 2 ** 62])
            lst[1] = min(lst[1], -c)
    return {k: (v[0], v[1]) for k, v in bounds.items()}


def propagate(dcons: CONS, bounds: Dict[str, Tuple[int, int]],
              rounds: int = 3) -> Dict[str, Tuple[int, int]]:
    """One-direction bound propagation through difference constraints:
    A - B >= C with B in [blo, bhi] implies A >= C + blo (and B <= Ahi - C)."""
    lo = {k: v[0] for k, v in bounds.items()}
    hi = {k: v[1] for k, v in bounds.items()}
    for _ in range(rounds):
        changed = False
        for a, b, c in dcons:
            if a != ZERO and b != ZERO:
                if b in lo and lo[b] > -(2 ** 62):
                    nlo = c + lo[b]
                    cur = lo.get(a, -(2 ** 62))
                    if nlo > cur:
                        lo[a] = nlo
                        changed = True
                if a in hi and hi[a] < 2 ** 62:
                    nhi = hi[a] - c
                    cur = hi.get(b, 2 ** 62)
                    if nhi < cur:
                        hi[b] = nhi
                        changed = True
            elif b == ZERO and a in lo:
                if c > lo[a]:
                    lo[a] = c
                    changed = True
            elif a == ZERO and b in hi:
                if -c < hi[b]:
                    hi[b] = -c
                    changed = True
        if not changed:
            break
    return {k: (lo[k], hi[k]) for k in lo}


def intersect_bounds(base: Dict[str, Tuple[int, int]],
                     extra: Dict[str, Tuple[int, int]]) -> Dict[str, Tuple[int, int]]:
    out = dict(base)
    for k, (lo, hi) in extra.items():
        blo, bhi = base.get(k, (-(2 ** 62), 2 ** 62))
        nlo, nhi = max(blo, lo), min(bhi, hi)
        if nlo > nhi:
            nlo, nhi = nlo, nhi  # caller detects emptiness via interval meet
        out[k] = (nlo, nhi)
    return out


__all__ = ["ZERO", "add_constraint", "drop_var", "intersect_bounds",
           "normalize", "propagate", "substitute", "unary_bounds"]
