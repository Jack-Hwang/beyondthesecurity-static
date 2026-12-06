"""prover_guard.engine -- CFG model + worklist fixpoint (PG1-AC-2).

A tiny C-like CFG is loaded from JSON fixtures.  Blocks hold a list of ops:

  {"op": "assign", "target": "x", "value": EXPR}          x := EXPR
  {"op": "assume", "cond": CMPEXPR, "branch": "true|false"}  path condition
  {"op": "check",  "id": ..., "kind": obai|zdv|niv|ovfl|assert, ...}  check site
  {"op": "halt"}                                          path stops here

EXPR  := {"expr": "const", "value": n} | {"expr": "var", "name": v}
       | {"expr": "binop", "opr": +|-|*|/, "left": EXPR, "right": EXPR}
CMPEXPR := {"expr": "cmp", "opr": <|<=|==|!=|>=|>, "left": EXPR, "right": EXPR}

The worklist propagates AbsState per block; loop heads (targets of DFS back
edges) widen with the standard threshold ladder; a bounded narrowing phase
re-refines the widened fixpoint.  After stabilization, checks are judged once
against the final states so every verdict reflects the true fixpoint.
"""
from __future__ import annotations

import json
from collections import deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple

from .checks.ids import internal_ids
from .domain import INF, WIDENING_THRESHOLDS, AbsState, AbsValue, InitFlags, Interval
from .dstore import ZERO as _DZERO
from .floats import FInterval
from .verdict import (
    CheckVerdict,
    judge_abs_addr,
    judge_ptr_type,
    judge_assert,
    judge_bitwise_neg,
    judge_bool_operation,
    judge_conv_precision,
    judge_float_invalid_op,
    judge_float_precision_loss,
    judge_idp,
    judge_float_subnormal,
    judge_float_underflow,
    judge_power,
    judge_range_contract,
    judge_range_inclusion,
    judge_shift,
    judge_std_lib,
    judge_uninit,
    judge_zero_divisor,
    judge_zero_divisor_float,
    summarize,
)

CFG_SCHEMA = "prover-cfg-v1"

MAX_BLOCK_VISITS = 100       # safety net; threshold widening makes this unreachable in practice
NARROWING_PASSES = 5


class CfgError(ValueError):
    """Invalid CFG fixture (missing keys, dangling edges, bad ops)."""


# --------------------------------------------------------------------------
# CFG model
# --------------------------------------------------------------------------

@dataclass
class Block:
    bid: str
    ops: List[dict] = field(default_factory=list)
    succs: List[str] = field(default_factory=list)


@dataclass
class FunctionCFG:
    name: str
    params: List[str]
    locals: List[str]
    entry: str
    blocks: Dict[str, Block]
    kinds: Dict[str, str] = field(default_factory=dict)   # var -> "float"
    arrays: Dict[str, int] = field(default_factory=dict)  # name -> element count (IDP)

    def is_float_var(self, name: str) -> bool:
        return self.kinds.get(name) == "float"

    def block(self, bid: str) -> Optional[Block]:
        return self.blocks.get(bid)

    def preds(self, bid: str) -> List[str]:
        return sorted(p for p, b in self.blocks.items() if bid in b.succs)


@dataclass
class ProgramCFG:
    path: str
    name: str
    description: str
    functions: Dict[str, FunctionCFG]


def parse_function(name: str, spec: dict) -> FunctionCFG:
    for key in ("entry", "blocks"):
        if key not in spec:
            raise CfgError(f"function '{name}': missing required key '{key}'")
    blocks_spec = spec["blocks"]
    if not isinstance(blocks_spec, dict) or not blocks_spec:
        raise CfgError(f"function '{name}': 'blocks' must be a non-empty object")
    blocks: Dict[str, Block] = {}
    for bid, bspec in blocks_spec.items():
        if not isinstance(bspec, dict):
            raise CfgError(f"function '{name}': block '{bid}' must be an object")
        ops = bspec.get("ops", [])
        succs = bspec.get("succs", [])
        if not isinstance(ops, list) or not isinstance(succs, list):
            raise CfgError(f"function '{name}': block '{bid}' ops/succs must be lists")
        blocks[bid] = Block(bid, list(ops), list(succs))
    entry = spec["entry"]
    if entry not in blocks:
        raise CfgError(f"function '{name}': entry '{entry}' is not a declared block")
    for bid, b in blocks.items():
        for s in b.succs:
            if s not in blocks:
                raise CfgError(f"function '{name}': block '{bid}' has dangling successor '{s}'")
        for op in b.ops:
            _validate_op(name, bid, op)
    params = list(spec.get("params", []))
    locals_ = list(spec.get("locals", []))
    dup = set(params) & set(locals_)
    if dup:
        raise CfgError(f"function '{name}': params/locals overlap: {sorted(dup)}")
    kinds = dict(spec.get("kinds", {}))
    arrays = {str(k): int(v) for k, v in (spec.get("arrays", {}) or {}).items()}
    return FunctionCFG(name, params, locals_, entry, blocks, kinds, arrays)


def _validate_op(fname: str, bid: str, op: dict) -> None:
    if not isinstance(op, dict) or "op" not in op:
        raise CfgError(f"{fname}.{bid}: op without 'op' key: {op!r}")
    kind = op["op"]
    required = {
        "assign": ("target", "value"),
        "assume": ("cond",),
        "check": ("id", "kind"),
        "call": ("callee",),
        "halt": (),
    }
    if kind not in required:
        raise CfgError(f"{fname}.{bid}: unknown op '{kind}'")
    for key in required[kind]:
        if key not in op:
            raise CfgError(f"{fname}.{bid}: '{kind}' op missing '{key}'")
    if kind == "assume" and op.get("branch", "true") not in ("true", "false"):
        raise CfgError(f"{fname}.{bid}: assume branch must be 'true' or 'false'")
    if kind == "check":
        if op["kind"] not in ("obai", "zdv", "niv", "nivl", "irv", "frv",
                              "ovfl", "uovfl", "unfl", "subnormal",
                              "shf", "pow", "invalid_float_op",
                              "nip", "abs_addr", "std_lib", "idp", "ipt", "call",
                              "bitwise_neg", "conv_precision",
                              "float_precision_loss",
                              "bool_operation",
                              "precondition", "postcondition",
                              "stub_precondition", "cor",
                              "assert"):
            raise CfgError(f"{fname}.{bid}: unknown check kind '{op['kind']}'")


def parse_program(data: dict, path: str = "<memory>") -> ProgramCFG:
    if data.get("schema") != CFG_SCHEMA:
        raise CfgError(f"unsupported schema {data.get('schema')!r} (expected {CFG_SCHEMA!r})")
    if "functions" not in data or not isinstance(data["functions"], dict) or not data["functions"]:
        raise CfgError("program missing non-empty 'functions' object")
    funcs = {n: parse_function(n, spec) for n, spec in data["functions"].items()}
    prog = ProgramCFG(path, str(data.get("name", Path(path).stem)),
                      str(data.get("description", "")), funcs)
    prog.roots = [str(r) for r in (data.get("roots") or ["main"])]
    return prog


def load_program(path) -> ProgramCFG:
    p = Path(path)
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise CfgError(f"{p}: invalid JSON: {exc}") from exc
    return parse_program(data, str(p))


# --------------------------------------------------------------------------
# expression evaluation
# --------------------------------------------------------------------------

_MIRROR = {"<": ">", "<=": ">=", ">": "<", ">=": "<=", "==": "==", "!=": "!="}


def eval_fexpr(fstate: Optional[Dict[str, FInterval]], fcfg: Optional[FunctionCFG],
               expr: dict) -> FInterval:
    """Float expression evaluation (STEP C: Close_To_Zero acceptance)."""
    kind = expr.get("expr")
    if kind == "ftop":
        return FInterval.top()
    if kind == "fconst":
        return FInterval.point(float(expr["value"]))
    if kind == "fcast":
        return eval_fexpr(fstate, fcfg, expr["value"])
    if kind == "var":
        if fstate is not None and expr["name"] in fstate:
            return fstate[expr["name"]]
        return FInterval.top()          # unknown/extern float: TOP
    if kind == "fbinop":
        left = eval_fexpr(fstate, fcfg, expr["left"])
        right = eval_fexpr(fstate, fcfg, expr["right"])
        opr = expr["opr"]
        if opr == "+":
            return left.fadd(right)
        if opr == "-":
            return left.fsub(right)
        if opr == "*":
            return left.fmul(right)
        if opr == "/":
            zero_possible = right.contains_zero()
            res = left.fdiv_nonzero(right)
            if zero_possible:
                # sound: division by a maybe-zero divisor widens to TOP;
                # 0/0 makes a NaN result not excluded (INVALID_FLOAT_OP)
                nan = left.nan or right.nan or True
                lo, hi = res.lo, res.hi
                return FInterval(lo, hi, nan)
            if left.nan or right.nan:
                return FInterval(res.lo, res.hi, True)
            return res
        if opr == "neg":
            return left.fneg()
        raise CfgError(f"unsupported float binop '{opr}'")
    raise CfgError(f"unsupported float expression kind '{kind}'")


def eval_expr(state: AbsState, expr: dict) -> AbsValue:
    kind = expr.get("expr")
    if kind == "top":
        return AbsValue.top()
    if kind == "const":
        return AbsValue.point(int(expr["value"]))
    if kind == "var":
        return state.get(expr["name"])
    if kind == "binop":
        left = eval_expr(state, expr["left"])
        right = eval_expr(state, expr["right"])
        opr = expr["opr"]
        if opr == "+":
            return left.add(right)
        if opr == "-":
            return left.sub(right)
        if opr == "*":
            return left.mul(right)
        if opr == "/":
            return left.div(right)
        if opr in ("<<", ">>"):
            n_iv = right.interval
            if n_iv.is_point() and 0 <= n_iv.lo <= 62:
                return left.shl(n_iv.lo) if opr == "<<" else left.shr(n_iv.lo)
            return AbsValue.top()          # sound: non-point shift -> top
        if opr in ("&", "|", "^"):
            a, b = left.interval, right.interval
            if opr == "&":
                res = a.band(b)
            elif opr == "|":
                res = a.bor(b)
            else:
                res = a.bxor(b)
            return AbsValue(res, left.cong.join(right.cong))
        if opr == "pow":
            b_iv, e_iv = left.interval, right.interval
            if b_iv.is_point() and e_iv.is_point() and 0 <= e_iv.lo <= 32                     and abs(b_iv.lo) <= 2 ** 16:
                r = b_iv.lo ** e_iv.lo
                return AbsValue.point(r)
            return AbsValue.top()          # sound: non-point power -> top
        raise CfgError(f"unsupported binop '{opr}'")
    if kind == "cmp":
        return AbsValue.top()  # booleans are consumed by assume/assert, not as values
    raise CfgError(f"unsupported expression kind '{kind}'")


def eval_cmp(state: AbsState, cond: dict) -> Tuple[AbsValue, AbsValue, str]:
    if cond.get("expr") != "cmp":
        raise CfgError("condition must be a cmp expression")
    return eval_expr(state, cond["left"]), eval_expr(state, cond["right"]), cond["opr"]


def _normalize_cmp(left_expr: dict, right_expr: dict, state: AbsState):
    """Identify (var_name, bound_value, mirror) when exactly one side is a
    plain variable; else (None, None, False)."""
    if left_expr.get("expr") == "var":
        return left_expr["name"], eval_expr(state, right_expr), False
    if right_expr.get("expr") == "var":
        return right_expr["name"], eval_expr(state, left_expr), True
    return None, None, False


def refine_assume(state: Optional[AbsState], cond: dict, take_true: bool) -> Optional[AbsState]:
    """Path refinement: apply the interval/congruence consequences of one branch
    of a comparison.  Only removes impossible values (sound)."""
    if state is None:
        return None
    _, _, _ = eval_cmp(state, cond)  # validates the condition shape
    name, bound, mirrored = _normalize_cmp(cond["left"], cond["right"], state)
    if name is None:
        return state  # no refinement without a variable operand (sound no-op)
    opr = _MIRROR[cond["opr"]] if mirrored else cond["opr"]
    cur = state.get(name)
    effective = opr if take_true else {"<": ">=", "<=": ">", ">": "<", ">=": "<=",
                                       "==": "!=", "!=": "=="}[opr]
    if effective == "==":
        new = cur.meet(bound)
    elif effective == "!=":
        if (bound.interval.is_point() and cur.interval.is_point()
                and cur.interval.lo == bound.interval.lo):
            return None  # x == c contradicts x != c: path is dead
        new = cur  # otherwise a single interval cannot express the hole (sound no-op)
    else:
        # cut with the sound side of the bound interval
        biv = bound.interval
        if effective == "<":
            cut = biv.hi - 1 if biv.hi != INF else INF
            new_iv = cur.interval.refine_cmp("<", cut, True)
        elif effective == "<=":
            new_iv = cur.interval.refine_cmp("<=", biv.hi, True)
        elif effective == ">":
            cut = biv.lo + 1 if biv.lo != -INF else -INF
            new_iv = cur.interval.refine_cmp(">", cut, True)
        else:  # ">="
            new_iv = cur.interval.refine_cmp(">=", biv.lo, True)
        new = AbsValue(new_iv, cur.cong)
    new = new.reduce()
    if new.is_bottom():
        return None
    return state.refined_value(name, new)


# --------------------------------------------------------------------------
# affine weights (difference-constraint substitution, STEP B/D)
# --------------------------------------------------------------------------

def affine_weights(expr: dict) -> Optional[Tuple[Dict[str, int], int]]:
    """Return ({var: coeff}, const) when expr is affine over variables, else
    None.  Used by the difference-constraint store (branch constraints and
    assignment substitution)."""
    kind = expr.get("expr")
    if kind == "var":
        return {expr["name"]: 1}, 0
    if kind == "const":
        return {}, int(expr["value"])
    if kind == "binop":
        left = affine_weights(expr["left"])
        right = affine_weights(expr["right"])
        if left is None or right is None:
            return None
        lw, lc = left
        rw, rc = right
        opr = expr["opr"]
        if opr == "+":
            w = dict(lw)
            for k, v in rw.items():
                w[k] = w.get(k, 0) + v
            return w, lc + rc
        if opr == "-":
            w = dict(lw)
            for k, v in rw.items():
                w[k] = w.get(k, 0) - v
            return w, lc - rc
        if opr == "*" and not rw:
            return {k: v * rc for k, v in lw.items()}, lc * rc
        if opr == "*" and not lw:
            return {k: v * lc for k, v in rw.items()}, lc * rc
        return None
    if kind == "unary_minus":
        w = affine_weights(expr["value"])
        if w is None:
            return None
        return {k: -v for k, v in w[0].items()}, -w[1]
    return None


# --------------------------------------------------------------------------
# block transfer
# --------------------------------------------------------------------------

def run_block(state: Optional[AbsState], block: Block,
              collector: Optional[List[CheckVerdict]] = None,
              fname: str = "", judge: bool = False,
              fstate: Optional[Dict[str, FInterval]] = None,
              fcfg: Optional[FunctionCFG] = None,
              fold_dstore: bool = False
              ) -> Tuple[Optional[AbsState], Optional[Dict[str, FInterval]]]:
    """Apply the block's ops to (state, fstate).  When ``judge`` is set, check
    ops produce CheckVerdicts against the state at the check site."""
    st = state
    fst = fstate
    for op in block.ops:
        kind = op["op"]
        if kind == "assign":
            if st is None:
                continue
            if op["value"].get("expr") == "addr":
                # IDP/IPT pointer-lite: record (base, pointee type, offset)
                base = op["value"].get("base", "")
                ptype = op["value"].get("type", "unknown*")
                off_expr = op["value"].get("offset") or {"expr": "const",
                                                         "value": 0}
                off_iv = eval_expr(st, off_expr).interval
                st = st.with_ptr(op["target"], base, off_iv, ptype)
                st = st.with_value(op["target"], AbsValue.top(),
                                   initialized=True)
                continue
            is_float = fcfg is not None and fcfg.is_float_var(op["target"])
            if is_float:
                if fst is None:
                    fst = {}
                fst[op["target"]] = eval_fexpr(fst, fcfg, op["value"])
                st = st.with_value(op["target"], AbsValue.top(), initialized=True)
                continue
            value = eval_expr(st, op["value"])
            aw = affine_weights(op["value"])
            if aw is not None:
                u_w, u_c = aw
                a = u_w.get(op["target"], 0)
                if a == 1:
                    # x_old = x_new - (other terms) - const  (self-affine solve)
                    repl_w = {op["target"]: 1}
                    for tv, tvu in u_w.items():
                        if tv != op["target"]:
                            repl_w[tv] = -tvu
                    st = st.substitute_dcons(op["target"], repl_w, -u_c)
                else:
                    st = st.drop_dcons_var(op["target"])  # sound: |a| != 1
            else:
                st = st.drop_dcons_var(op["target"])
            st = st.with_value(op["target"], value, initialized=True)
        elif kind == "assume":
            if st is None:
                continue
            if op["cond"].get("expr") != "cmp":
                continue  # compound (&&/||) conditions: sound no-refinement
            if _cond_is_float(op["cond"], fcfg):
                # float comparison: refine through the float domain (var OP
                # float-const); expression operands stay unrefined (sound —
                # this is exactly what keeps Close_To_Zero ZDV orange)
                fst = _refine_fassume(fst, fcfg, op["cond"],
                                      op.get("branch", "true") == "true")
                continue
            st = refine_assume(st, op["cond"], op.get("branch", "true") == "true")
            if st is not None:
                # STEP B/D: difference-constraint refinement (affine conditions)
                dcs = _dcons_from_cmp(op["cond"], take_true=op.get("branch", "true") == "true")
                if dcs:
                    st = st.add_dcons(dcs, fold=fold_dstore)
                # float branch refinement (var OP fconst only)
                if fcfg is not None:
                    fst = _refine_fassume(fst, fcfg, op["cond"], op.get("branch", "true") == "true")
        elif kind == "halt":
            st = None
        elif kind == "check":
            if judge and collector is not None:
                collector.append(judge_check(op, st, fname, fstate=fst, fcfg=fcfg))
    return st, fst


def _dcons_from_cmp(cond: dict, take_true: bool):
    """Difference-constraint triples (A, B, C) meaning A - B >= C for an
    affine comparison, or None when not representable (sound no-op)."""
    lw_lc = affine_weights(cond["left"])
    if lw_lc is None:
        return None
    lw, lc = lw_lc
    rw_rc = affine_weights(cond["right"])
    if rw_rc is None:
        return None
    rw, rc = rw_rc
    w = dict(lw)
    for k, v in rw.items():
        w[k] = w.get(k, 0) - v
    # canonical threshold: left - right >= T  (T = rc - lc), i.e.
    # (lw-rw)*x >= rc - lc.  Audit fix 2026-11-15: the previous code used
    # the NEGATED threshold, which emitted inverted unary constraints
    # (x >= C recorded as x <= -C).  Latent until the final judging pass
    # folded them, collapsing any >=2-assume function to gray (checks
    # silently vanished instead of being judged).
    T = rc - lc
    opr = cond["opr"]

    # canonical: (weights, const) meaning SUM(weights) >= const
    if opr == ">":
        cw, cc = w, T + 1
    elif opr == ">=":
        cw, cc = w, T
    elif opr == "<":
        cw = {k: -v for k, v in w.items()}
        cc = 1 - T
    elif opr == "<=":
        cw = {k: -v for k, v in w.items()}
        cc = -T
    elif opr == "==":
        cw, cc = w, T
    else:  # != : the negation of == is a disjunction — not one difference
        return None

    def _norm_triple(pair_w, pair_c):
        pos = [v for v, k in pair_w.items() if k == 1]
        neg = [v for v, k in pair_w.items() if k == -1]
        if len(pair_w) != len(pos) + len(neg) or not (pos or neg):
            return None
        if len(pos) > 1 or len(neg) > 1:
            return None
        a = pos[0] if pos else _DZERO
        b = neg[0] if neg else _DZERO
        return (a, b, pair_c)

    out = []
    t = _norm_triple(cw, cc)
    if t is not None:
        out.append(t)
    if opr == "==":
        t2 = _norm_triple({k: -v for k, v in cw.items()}, -cc)
        if t2 is not None:
            out.append(t2)
    if not out:
        return None
    if not take_true:
        # ¬(A - B >= C)  ==  B - A >= 1 - C
        out = [(b, a, 1 - c2) for (a, b, c2) in out]
    return out


def _refine_fassume(fst, fcfg, cond, take_true):
    """Float branch refinement: var OP float-const only (sound no-op else)."""
    if fst is None:
        fst = {}
    ln, r = cond.get("left", {}), cond.get("right", {})
    lname = ln.get("name") if ln.get("expr") == "var" else None
    rname = r.get("name") if r.get("expr") == "var" else None
    fconst = None
    var_name = None
    mirrored = False
    if ln.get("expr") == "fconst":
        fconst = float(ln["value"])
        if rname:
            var_name, mirrored = rname, True
    elif r.get("expr") == "fconst":
        fconst = float(r["value"])
        if lname:
            var_name, mirrored = lname, False
    if var_name is None or fconst is None:
        return fst
    if not (fcfg and fcfg.is_float_var(var_name)):
        return fst
    opr = cond["opr"]
    if mirrored:
        opr = {"<": ">", "<=": ">=", ">": "<", ">=": "<="}.get(opr, opr)
    if not take_true:
        flip = {"<": ">=", "<=": ">", ">": "<", ">=": "<="}
        opr = flip.get(opr, opr)
    cur = fst.get(var_name, FInterval.top())
    new = cur.refine_cmp(opr, fconst, True)
    fst = dict(fst)
    fst[var_name] = new
    return fst


def type_bounds(bits: int, signed: bool) -> Tuple[int, int]:
    if signed:
        return -(2 ** (bits - 1)), 2 ** (bits - 1) - 1
    return 0, 2 ** bits - 1


def judge_check(op: dict, state: Optional[AbsState], fname: str,
                fstate: Optional[Dict[str, FInterval]] = None,
                fcfg: Optional[FunctionCFG] = None) -> CheckVerdict:
    check_id, kind = op["id"], op["kind"]
    if state is None:
        return CheckVerdict(check_id, kind, fname, "gray",
                            "check site is unreachable (bottom abstract state)",
                            {"reason": "unreachable"})

    def finish(judgment) -> CheckVerdict:
        ev = dict(judgment.evidence)
        ev.setdefault("internal_ids", list(internal_ids(kind)))
        if op.get("access_path"):
            ev["access_path"] = op["access_path"]
        return CheckVerdict(check_id, kind, fname, judgment.color, judgment.reason, ev)

    if kind == "obai":
        idx = eval_expr(state, op["index"])
        return finish(judge_range_inclusion(idx.interval, int(op["low"]), int(op["high"]),
                                            "OBAI", state))
    if kind == "zdv":
        divisor_expr = op["divisor"]
        if fcfg is not None and _expr_is_float(divisor_expr, fcfg):
            fiv = eval_fexpr(fstate or {}, fcfg, divisor_expr)
            return finish(judge_zero_divisor_float(fiv, state))
        divisor = eval_expr(state, divisor_expr)
        return finish(judge_zero_divisor(divisor.interval, state))
    if kind == "niv":
        flags = state.init_flags(op["var"])
        return finish(judge_uninit(flags.always, flags.maybe, op["var"], state))
    if kind == "ovfl":
        value = eval_expr(state, op["expr"])
        lo, hi = type_bounds(int(op.get("bits", 32)), bool(op.get("signed", True)))
        return finish(judge_range_inclusion(value.interval, lo, hi, "OVFL", state))
    if kind == "shf":
        n_iv = eval_expr(state, op["shift"]).interval
        bits = int(op.get("bits", 32))
        stage = judge_shift(n_iv, bits, state)
        if stage is not None:
            return finish(stage)
        value = eval_expr(state, op["value"])
        lo, hi = type_bounds(bits, False)
        return finish(judge_range_inclusion(value.interval, lo, hi, "SHF", state))
    if kind == "pow":
        base_iv = eval_expr(state, op["base"]).interval
        exp_iv = eval_expr(state, op["exp"]).interval
        lo, hi = type_bounds(int(op.get("bits", 32)), bool(op.get("signed", True)))
        return finish(judge_power(base_iv, exp_iv, hi, state))
    if kind == "nivl":
        flags = state.init_flags(op["var"])
        return finish(judge_uninit(flags.always, flags.maybe, op["var"], state))
    if kind == "irv":
        # industry IRV: use of an uninitialized value (any variable) - the
        # init-flag machinery is the same oracle as NIV under another id.
        flags = state.init_flags(op["var"])
        return finish(judge_uninit(flags.always, flags.maybe, op["var"], state))
    if kind == "frv":
        # industry FRV: float random-value read - an uninitialized FLOAT
        # local read through the float store; the init flags are shared.
        flags = state.init_flags(op["var"])
        return finish(judge_uninit(flags.always, flags.maybe, op["var"], state))
    if kind == "uovfl":
        # unsigned overflow: same range-inclusion judge over the unsigned
        # type bounds (rte_catalog UOVFL - no internal precision variants,
        # the base engine judges it directly; round-14 catalog data).
        value = eval_expr(state, op["expr"])
        lo, hi = type_bounds(int(op.get("bits", 32)), False)
        return finish(judge_range_inclusion(value.interval, lo, hi, "UOVFL", state))
    if kind == "unfl":
        fiv = eval_fexpr(fstate or {}, fcfg, op["expr"])
        return finish(judge_float_underflow(fiv, state))
    if kind == "subnormal":
        fiv = eval_fexpr(fstate or {}, fcfg, op["expr"])
        return finish(judge_float_subnormal(fiv, state))
    if kind == "invalid_float_op":
        fiv = eval_fexpr(fstate or {}, fcfg, op["expr"])
        return finish(judge_float_invalid_op(fiv, state))
    if kind == "idp":
        pt = getattr(state, "ptr_targets", {}).get(op["ptr"])
        size = int(op.get("size", 0))
        return finish(judge_idp(pt, size, state))
    if kind == "ipt":
        p1 = getattr(state, "ptr_targets", {}).get(op["ptr_a"])
        p2 = getattr(state, "ptr_targets", {}).get(op["ptr_b"])
        return finish(judge_ptr_type(p1, p2, state))
    if kind == "nip":
        flags = state.init_flags(op["var"])
        return finish(judge_uninit(flags.always, flags.maybe, op["var"], state))
    if kind == "abs_addr":
        iv = eval_expr(state, op["expr"]).interval
        return finish(judge_abs_addr(iv, state))
    if kind == "std_lib":
        arg_ivs = [eval_expr(state, a).interval for a in op.get("args", [])]
        return finish(judge_std_lib(op["func"], arg_ivs, state))
    if kind in ("precondition", "postcondition", "stub_precondition"):
        iv = eval_expr(state, op["expr"]).interval
        label = {"precondition": "PRECONDITION",
                 "postcondition": "POSTCONDITION",
                 "stub_precondition": "STUB_PRECONDITION"}[kind]
        return finish(judge_range_contract(
            label, iv, float(op["lo"]), float(op["hi"]), state))
    if kind == "bitwise_neg":
        lw = op.get("left_iv") or eval_expr(state, op["expr"]).interval
        return finish(judge_bitwise_neg({"left_iv": lw}, state))
    if kind == "conv_precision":
        iv = eval_expr(state, op["expr"]).interval
        lo, hi = type_bounds(int(op.get("bits", 8)), bool(op.get("signed", True)))
        return finish(judge_conv_precision(iv, lo, hi, state))
    if kind == "float_precision_loss":
        fiv = eval_fexpr(fstate or {}, fcfg, op["expr"])
        return finish(judge_float_precision_loss(
            Interval(fiv.lo, fiv.hi), state))
    if kind == "bool_operation":
        opr = op.get("opr", op.get("opr_override", ""))
        return finish(judge_bool_operation(op.get("var", "?"), opr, state))
    if kind == "cor":
        st_t = refine_assume(state, op["cond"], True)
        st_f = refine_assume(state, op["cond"], False)
        return finish(judge_assert(st_t is not None, st_f is not None,
                                   _cond_text(op["cond"]), state))
    if kind == "assert":
        st_t = refine_assume(state, op["cond"], True)
        st_f = refine_assume(state, op["cond"], False)
        cond_text = _cond_text(op["cond"])
        return finish(judge_assert(st_t is not None, st_f is not None, cond_text, state))
    raise CfgError(f"unknown check kind '{kind}'")  # pragma: no cover (validated at load)


def _cond_is_float(cond: dict, fcfg: Optional[FunctionCFG]) -> bool:
    return (_expr_is_float(cond.get("left", {}), fcfg)
            or _expr_is_float(cond.get("right", {}), fcfg))


def _expr_is_float(expr: dict, fcfg: Optional[FunctionCFG]) -> bool:
    """True when the expression is a float expression (fconst/fbinop/float var
    or a float cast)."""
    if expr.get("expr") in ("fconst", "fbinop", "fcast"):
        return True
    if expr.get("expr") == "var" and fcfg is not None:
        return fcfg.is_float_var(expr.get("name", ""))
    return False


def _cond_text(cond: dict) -> str:
    def side(e: dict) -> str:
        k = e.get("expr")
        if k == "const":
            return str(e["value"])
        if k == "var":
            return e["name"]
        if k == "binop":
            return f"({side(e['left'])} {e['opr']} {side(e['right'])})"
        return "?"

    if cond.get("expr") == "cmp":
        return f"{side(cond['left'])} {cond['opr']} {side(cond['right'])}"
    return "?"


# --------------------------------------------------------------------------
# loop-head detection (DFS back edges)
# --------------------------------------------------------------------------

def find_loop_heads(fcfg: FunctionCFG) -> set:
    WHITE, GRAY, BLACK = 0, 1, 2
    color = {bid: WHITE for bid in fcfg.blocks}
    heads: set = set()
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


# --------------------------------------------------------------------------
# worklist fixpoint
# --------------------------------------------------------------------------

def _entry_state(fcfg: FunctionCFG) -> AbsState:
    values: Dict[str, AbsValue] = {}
    init: Dict[str, InitFlags] = {}
    for p in fcfg.params + fcfg.locals:
        values[p] = AbsValue.top()
    for p in fcfg.params:
        init[p] = InitFlags()                    # parameters arrive initialized
    for lname in fcfg.locals:
        init[lname] = InitFlags.uninitialized()  # locals start uninitialized (NIV)
    return AbsState(values, init)


def _entry_fstate(fcfg: FunctionCFG) -> Optional[Dict[str, FInterval]]:
    fvars = [v for v in fcfg.params + fcfg.locals if fcfg.is_float_var(v)]
    if not fvars:
        return None
    return {v: FInterval.top() for v in fvars}


@dataclass
class FunctionResult:
    name: str
    stable: bool = True
    terminated: bool = True
    safety_cap_hit: bool = False
    iterations_total: int = 0
    loop_heads: List[str] = field(default_factory=list)
    narrowing_passes: int = 0
    checks: List[CheckVerdict] = field(default_factory=list)
    block_states: Dict[str, Optional[AbsState]] = field(default_factory=dict)
    judging_dead_blocks: List[str] = field(default_factory=list)
    termination: List[Dict[str, object]] = field(default_factory=list)

    def to_json(self) -> Dict[str, object]:
        return {
            "name": self.name,
            "stable": self.stable,
            "terminated": self.terminated,
            "safety_cap_hit": self.safety_cap_hit,
            "iterations_total": self.iterations_total,
            "loop_heads": sorted(self.loop_heads),
            "narrowing_passes": self.narrowing_passes,
            "checks": [c.to_json() for c in self.checks],
            "counts": summarize(self.checks),
            "reachable_blocks": sorted(b for b, s in self.block_states.items() if s is not None),
            "unreachable_blocks": sorted(b for b, s in self.block_states.items() if s is None),
            "judging_dead_blocks": sorted(self.judging_dead_blocks),
            "termination": self.termination,
        }


def analyze_function(fcfg: FunctionCFG,
                     max_block_visits: int = MAX_BLOCK_VISITS,
                     narrowing_passes: int = NARROWING_PASSES,
                     thresholds: Tuple[int, ...] = WIDENING_THRESHOLDS,
                     entry_state: Optional[AbsState] = None,
                     entry_fstate: Optional[Dict[str, FInterval]] = None,
                     ) -> FunctionResult:
    result = FunctionResult(fcfg.name)
    result.loop_heads = sorted(find_loop_heads(fcfg))
    loop_heads = set(result.loop_heads)

    entry = entry_state if entry_state is not None else _entry_state(fcfg)
    fentry = (entry_fstate if entry_fstate is not None
              else _entry_fstate(fcfg))
    states: Dict[str, Optional[AbsState]] = {bid: None for bid in fcfg.blocks}
    fstates: Dict[str, Optional[Dict[str, FInterval]]] = {bid: None for bid in fcfg.blocks}
    states[fcfg.entry] = entry
    fstates[fcfg.entry] = fentry
    visits: Dict[str, int] = {bid: 0 for bid in fcfg.blocks}
    work: deque = deque([fcfg.entry])
    queued = {fcfg.entry}

    while work:
        bid = work.popleft()
        queued.discard(bid)
        visits[bid] += 1
        result.iterations_total += 1
        st = states[bid]
        fst = fstates[bid]
        if visits[bid] > max_block_visits:
            # Defensive: widening at loop heads guarantees termination; this cap
            # keeps the engine total for any (e.g. irreducible) input CFG.
            result.safety_cap_hit = True
            result.terminated = False
            st = _entry_state(fcfg)  # restart from top: sound over-approximation
            fst = _entry_fstate(fcfg)
        out, fout = run_block(st, fcfg.blocks[bid], fstate=fst, fcfg=fcfg)
        for succ in sorted(fcfg.blocks[bid].succs):
            cur = states[succ]
            fcur = fstates[succ]
            if succ in loop_heads and cur is not None and out is not None:
                new = cur.widen(cur.join(out), thresholds)
            else:
                new = cur.join(out) if cur is not None else out
            fnew = None
            if fcur is not None or fout is not None:
                a = fcur or {}
                b = fout or {}
                fnew = {}
                for n in set(a) | set(b):
                    fa, fb = a.get(n), b.get(n)
                    fnew[n] = (fa if fa is not None else FInterval.top()).join(
                        fb if fb is not None else FInterval.top())
            if new != cur or fnew != fcur:
                states[succ] = new
                fstates[succ] = fnew
                if succ not in queued:
                    work.append(succ)
                    queued.add(succ)
    result.stable = not result.safety_cap_hit

    # ---- narrowing phase: bounded join-only recomputation -----------------
    passes = 0
    for _ in range(narrowing_passes):
        changed = False
        passes += 1
        for bid in sorted(fcfg.blocks):
            if bid == fcfg.entry or states[bid] is None:
                continue
            cand: Optional[AbsState] = None
            fcand: Optional[Dict[str, FInterval]] = None
            for p in fcfg.preds(bid):
                out, fout = run_block(states[p], fcfg.blocks[p],
                                      fstate=fstates[p], fcfg=fcfg)
                cand = cand.join(out) if cand is not None else out
                if fout is not None:
                    if fcand is None:
                        fcand = dict(fout)
                    else:
                        for n in set(fcand) | set(fout):
                            fa = fcand.get(n)
                            fb = fout.get(n)
                            if fa is None:
                                fcand[n] = fb
                            elif fb is not None:
                                fcand[n] = fa.join(fb)
            cur = states[bid]
            if cand is None or cur is None:
                continue
            if cand.leq(cur):
                refined = cur.narrow(cand)
                if refined != cur:
                    states[bid] = refined
                    changed = True
        if not changed:
            break
    result.narrowing_passes = passes

    # ---- final judging pass: checks see the stabilized states; the dstore
    # fold runs HERE (invariant-2 ordering) so genuinely contradictory paths
    # become gray instead of polluting the widening exploration -------------
    collector: List[CheckVerdict] = []
    for bid in sorted(fcfg.blocks):
        st_j, _ = run_block(states[bid], fcfg.blocks[bid], fstate=fstates[bid],
                            fcfg=fcfg, collector=collector, fname=fcfg.name,
                            judge=True, fold_dstore=True)
        if st_j is None:
            result.judging_dead_blocks.append(bid)
    result.checks = collector
    result.block_states = dict(states)
    try:
        from .termination import analyze_termination
        result.termination = analyze_termination(fcfg)
    except Exception as _terr:  # honest: analysis failure recorded
        result.termination = [{"loop_head": sorted(
            find_loop_heads(fcfg)), "color": "orange",
            "kind": "NTC",
            "reason": f"termination analysis failed: {_terr}"}]
    result.unreachable_blocks = sorted(
        bid for bid, st2 in states.items() if st2 is None)
    return result


def analyze_program(program: ProgramCFG) -> Dict[str, object]:
    functions: Dict[str, Dict[str, object]] = {}
    verdicts: List[CheckVerdict] = []
    for fname in sorted(program.functions):
        res = analyze_function(program.functions[fname])
        functions[fname] = res.to_json()
        verdicts.extend(res.checks)

    # ---- FNC / FNR: call-graph reachability (industry checks) ------------
    calls: Dict[str, List[str]] = {}
    for fname in sorted(program.functions):
        callees: List[str] = []
        blk = program.functions[fname]
        for b in sorted(blk.blocks):
            for op in blk.blocks[b].ops:
                if op.get("op") == "call" and op.get("callee"):
                    callees.append(str(op["callee"]))
        calls[fname] = callees
    called: set = {c for cs in calls.values() for c in cs}
    roots = [r for r in getattr(program, "roots", ["main"])
             if r in program.functions]
    if not roots:
        roots = sorted(f for f in program.functions if f not in called)
    reached: set = set()
    stack = list(roots)
    while stack:
        f = stack.pop()
        if f in reached or f not in program.functions:
            continue
        reached.add(f)
        stack.extend(calls.get(f, []))
    root_set = set(roots)
    fnc = sorted(f for f in program.functions
                 if f not in called and f not in root_set)
    fnr = sorted(f for f in program.functions if f not in reached)

    return {
        "program": program.name,
        "description": program.description,
        "path": program.path,
        "functions": functions,
        "fnc_functions": fnc,
        "fnr_functions": fnr,
        "callgraph_roots": roots,
        "_verdicts": verdicts,
    }


def analyze_cfg_file(path) -> Dict[str, object]:
    return analyze_program(load_program(path))


__all__ = [
    "CFG_SCHEMA",
    "CfgError",
    "FunctionCFG",
    "FunctionResult",
    "ProgramCFG",
    "analyze_cfg_file",
    "analyze_function",
    "analyze_program",
    "find_loop_heads",
    "judge_check",
    "load_program",
    "refine_assume",
    "run_block",
    "type_bounds",
]
