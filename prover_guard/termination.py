"""Loop-termination analysis (industry NTC/NTL/K_NTC equivalent).

For each loop (head block of a back edge), scan the loop body for:
  - a MONOTONE COUNTER: an assignment ``v = v + k`` (or ``- k``) inside the
    loop (affine, |k| > 0);
  - a COMPATIBLE BOUND: an in-loop branch assumption ``v < N`` / ``v <= N``
    (for an increasing counter) or ``v > N`` / ``v >= N`` (decreasing).

Green is emitted ONLY when both exist for the same variable - a monotone
counter that provably walks toward its bound terminates.  Every other loop
is orange ("termination not proven") and RED IS NEVER EMITTED: proving
non-termination is not implemented and pretending otherwise would violate
the platform honesty contract.  NTL / K_NTC are the labeled / kernel-bounded
variants and share the same oracle.
"""

from __future__ import annotations

from typing import Any, Dict, List, Set

BOUND_LE = ("<=", "<")     # upper bounds -> increasing counters
BOUND_GE = (">=", ">")     # lower bounds -> decreasing counters


def _reachable(fcfg, start: str) -> Set[str]:
    seen: Set[str] = set()
    stack = [start]
    while stack:
        b = stack.pop()
        if b in seen:
            continue
        seen.add(b)
        stack.extend(fcfg.blocks[b].succs)
    return seen


def loop_bodies(fcfg) -> Dict[str, Set[str]]:
    """loop head -> body blocks (reachable from head AND can reach head)."""
    out: Dict[str, Set[str]] = {}
    heads = find_heads(fcfg)
    for head in sorted(heads):
        fwd = _reachable(fcfg, head)
        # reverse reachability: blocks that can reach head
        preds: Dict[str, Set[str]] = {b: set() for b in fcfg.blocks}
        for b, blk in fcfg.blocks.items():
            for s in blk.succs:
                preds.setdefault(s, set()).add(b)
        bwd: Set[str] = set()
        stack = [head]
        while stack:
            b = stack.pop()
            if b in bwd:
                continue
            bwd.add(b)
            stack.extend(preds.get(b, ()))
        body = (fwd & bwd) | {head}
        out[head] = body
    return out


def find_heads(fcfg) -> Set[str]:
    """Loop heads = targets of back edges (DFS gray-hit, engine-local copy
    kept decoupled from the fixpoint module)."""
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {bid: WHITE for bid in fcfg.blocks}
    heads: Set[str] = set()
    stack = [(fcfg.entry, iter(sorted(fcfg.blocks[fcfg.entry].succs)))]
    color[fcfg.entry] = GRAY
    while stack:
        node, it = stack[-1]
        advanced = False
        for nxt in it:
            c = color.get(nxt, BLACK)
            if c == GRAY:
                heads.add(nxt)
            elif c == WHITE:
                color[nxt] = GRAY
                stack.append((nxt, iter(sorted(fcfg.blocks[nxt].succs))))
                advanced = True
                break
        if not advanced:
            color[node] = BLACK
            stack.pop()
    return heads


def analyze_termination(fcfg) -> List[Dict[str, Any]]:
    """One honest verdict per loop: green (proven via monotone counter +
    compatible bound) or orange (not proven).  Never red."""
    from .engine import affine_weights
    out: List[Dict[str, Any]] = []
    bodies = loop_bodies(fcfg)
    for head in sorted(bodies):
        body = bodies[head]
        counters: Dict[str, int] = {}
        bounds: Dict[str, tuple] = {}
        for bid in sorted(body):
            for op in fcfg.blocks[bid].ops:
                if op["op"] == "assign":
                    w = affine_weights(op["value"])
                    if w is None:
                        continue
                    weights, const = w
                    if weights.get(op["target"]) == 1 and len(weights) == 1 \
                            and const != 0:
                        counters[op["target"]] = counters.get(
                            op["target"], 0) + const
                elif op["op"] == "assume":
                    cond = op.get("cond") or {}
                    if cond.get("expr") != "cmp" \
                            or op.get("branch", "true") != "true":
                        continue
                    l, r = cond.get("left", {}), cond.get("right", {})
                    if l.get("expr") == "var" and r.get("expr") == "const":
                        opr = cond["opr"]
                        if opr in BOUND_LE or opr in BOUND_GE:
                            bounds[l["name"]] = (opr, r["value"])
        proven = None
        for var, delta in counters.items():
            bnd = bounds.get(var)
            if bnd is None:
                continue
            opr, n = bnd
            if delta > 0 and opr in BOUND_LE:
                proven = {"counter": var, "delta": delta,
                          "bound": f"{var} {opr} {n}",
                          "argument": f"{var} increases by {delta} per "
                                      f"iteration toward the bound {n}"}
                break
            if delta < 0 and opr in BOUND_GE:
                proven = {"counter": var, "delta": delta,
                          "bound": f"{var} {opr} {n}",
                          "argument": f"{var} decreases by {abs(delta)} per "
                                      f"iteration toward the bound {n}"}
                break
        if proven:
            out.append({"loop_head": head, "color": "green",
                        "kind": "NTC", **proven})
        else:
            out.append({"loop_head": head, "color": "orange",
                        "kind": "NTC",
                        "reason": "no monotone counter with a compatible "
                                  "in-loop bound found - termination not "
                                  "proven (red/non-termination is NOT "
                                  "implemented, honestly)"})
    return out


__all__ = ["analyze_termination", "loop_bodies", "find_heads"]
