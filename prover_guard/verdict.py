"""prover_guard.verdict -- Code Prover-style 4-color judgment + evidence.

Color semantics (PG1-AC-3), re-authored from the technique-only blueprint:
  green  -- violation is PROVEN IMPOSSIBLE on every reaching path; the verdict
            MUST carry a stored domain-state evidence snapshot (honesty
            contract: a green without a stored snapshot is a lint-level
            failure, rejected by ``validate_verdicts`` and by the test-suite).
  red    -- the violation is PROVEN reachable on every reaching path.
  orange -- a violation is possible on some path (the analysis could not
            exclude it); orange means "not excluded", never "confirmed bug".
  gray   -- the check site is unreachable (bottom abstract state); nothing to
            judge.
"""
from __future__ import annotations

import datetime as _dt
import json
import os
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Tuple

from .domain import AbsState, Interval, fmt_bound
from .floats import FLT_MIN
from .sarif_out import build_sarif_document, write_sarif_document

COLORS: Tuple[str, ...] = ("green", "orange", "red", "gray")

EVIDENCE_SCHEMA = "bts-prover-evidence-v1"


class VerdictError(ValueError):
    """Raised for honesty-contract violations (e.g. green without evidence)."""


@dataclass(frozen=True)
class CheckJudgment:
    """Raw judgment for one check site (color + reason + evidence payload)."""
    color: str
    reason: str
    evidence: Dict[str, object] = field(default_factory=dict)


@dataclass
class CheckVerdict:
    check_id: str
    kind: str
    function: str
    color: str
    reason: str
    evidence: Dict[str, object] = field(default_factory=dict)

    @property
    def key(self) -> str:
        return f"{self.function}|{self.check_id}"

    def to_json(self) -> Dict[str, object]:
        return {
            "check_id": self.check_id,
            "kind": self.kind,
            "function": self.function,
            "color": self.color,
            "reason": self.reason,
            "evidence": self.evidence,
        }


# --------------------------------------------------------------------------
# judgments (one per check kind)
# --------------------------------------------------------------------------

def _snap(state: Optional[AbsState]) -> Dict[str, object]:
    return state.to_json() if state is not None else {}


def judge_range_inclusion(value: Interval, lo: float, hi: float, kind: str,
                          state: Optional[AbsState]) -> CheckJudgment:
    """Generic bounds judgment used by OBAI (index inside [low, high]) and
    OVFL (value inside the type range).  Disjoint from the safe range = every
    execution violates (red); contained = provably safe (green); partial
    overlap = not excluded (orange)."""
    snap = _snap(state)
    vi = f"[{fmt_bound(value.lo)},{fmt_bound(value.hi)}]"
    safe = f"[{fmt_bound(lo)},{fmt_bound(hi)}]"
    if value.is_bottom():
        return CheckJudgment("gray", "value interval is bottom (no possible value)", {"state": snap})
    if value.hi < lo or value.lo > hi:
        return CheckJudgment("red", f"{kind}: value {vi} entirely outside safe range {safe}",
                             {"value_interval": vi, "safe_range": safe, "state": snap})
    if value.lo >= lo and value.hi <= hi:
        return CheckJudgment(
            "green",
            f"{kind}: value {vi} provably inside safe range {safe}",
            {"value_interval": vi, "safe_range": safe, "state": snap,
             "exclusion": "interval bounds exclude every out-of-range value"},
        )
    return CheckJudgment("orange", f"{kind}: value {vi} partially overlaps safe range {safe}",
                         {"value_interval": vi, "safe_range": safe, "state": snap})


def judge_zero_divisor(divisor: Interval, state: Optional[AbsState]) -> CheckJudgment:
    snap = _snap(state)
    vi = f"[{fmt_bound(divisor.lo)},{fmt_bound(divisor.hi)}]"
    if divisor.is_bottom():
        return CheckJudgment("gray", "divisor interval is bottom (no possible value)", {"state": snap})
    if divisor.is_point() and divisor.lo == 0:
        return CheckJudgment("red", f"ZDV: divisor is certainly 0 ({vi})",
                             {"divisor_interval": vi, "state": snap})
    if divisor.lo <= 0 <= divisor.hi:
        return CheckJudgment("orange", f"ZDV: divisor {vi} may be 0 (not excluded)",
                             {"divisor_interval": vi, "state": snap})
    return CheckJudgment(
        "green",
        f"ZDV: divisor {vi} provably excludes 0",
        {"divisor_interval": vi, "state": snap,
         "exclusion": "interval bounds exclude the value 0"},
    )


def judge_zero_divisor_float(fiv, state: Optional[AbsState]) -> CheckJudgment:
    """FLOAT_ZDV judgment over a FloatInterval divisor.  Same honest 4-color
    contract as the integer variant; a NaN-carrying or zero-crossing divisor
    is "not excluded" (orange), never a confirmed failure."""
    snap = _snap(state)
    vi = str(fiv)
    if fiv.is_bottom():
        return CheckJudgment("gray", "float divisor interval is bottom", {"state": snap})
    if fiv.contains_zero():
        return CheckJudgment("orange", f"FLOAT_ZDV: float divisor {vi} may be 0 (not excluded)",
                             {"divisor_interval": vi, "state": snap,
                              "internal_ids": ["FLOAT_ZDV"],
                              "note": "float subtraction may underflow to 0; not excluded"})
    return CheckJudgment("green", f"FLOAT_ZDV: float divisor {vi} provably excludes 0",
                         {"divisor_interval": vi, "state": snap,
                          "internal_ids": ["FLOAT_ZDV"],
                          "exclusion": "float bounds exclude the value 0"})


def judge_float_underflow(fiv, state: Optional[AbsState]) -> CheckJudgment:
    """UNFL judgment: nonzero float results falling below the smallest
    normal float (FLT_MIN).  Honest 4-color contract:
      gray   - bottom interval (site unreachable);
      green  - result is exactly 0, or provably in the normal range;
      red    - a POINT interval strictly inside the subnormal zone;
      orange - underflow not excluded (interval math cannot rule out the
               interior; we never fold "possible" into "proven")."""
    snap = _snap(state)
    vi = str(fiv)
    ev = {"interval": vi, "state": snap, "internal_ids": ["UNFL"]}
    if fiv.is_bottom():
        return CheckJudgment("gray", "float result interval is bottom", ev)
    lo, hi = fiv.lo, fiv.hi
    if lo == hi == 0.0:
        return CheckJudgment("green", "UNFL: result is exactly 0 (no underflow)", ev)
    if lo >= FLT_MIN or hi <= -FLT_MIN:
        return CheckJudgment("green",
                             f"UNFL: result {vi} is provably of normal magnitude",
                             dict(ev, exclusion="bounds outside subnormal zone"))
    if lo == hi and 0.0 < abs(lo) < FLT_MIN:
        return CheckJudgment("red",
                             f"UNFL: result {vi} certainly underflows (nonzero subnormal)",
                             ev)
    return CheckJudgment("orange",
                         f"UNFL: result {vi} may underflow below the smallest "
                         f"normal float (not excluded)", ev)


def judge_shift(n_iv: Interval, bits: int, state: Optional[AbsState]) -> Optional[CheckJudgment]:
    """SHF shift-amount stage: negative or >= width shifts are certain
    errors (red), shifts that may reach the width are orange (not excluded).
    None = shift amount is provably safe; the caller then judges the value."""
    snap = _snap(state)
    vi = str(n_iv)
    ev = {"shift_interval": vi, "state": snap, "internal_ids": ["SHF", "LSHFP"]}
    if n_iv.is_bottom():
        return CheckJudgment("gray", "shift amount interval is bottom", ev)
    if n_iv.lo < 0:
        return CheckJudgment("red", f"SHF: shift amount {vi} may be negative", ev)
    if n_iv.lo >= bits:
        return CheckJudgment("red",
                             f"SHF: shift amount {vi} certainly >= width {bits}", ev)
    if n_iv.hi >= bits:
        return CheckJudgment("orange",
                             f"SHF: shift amount {vi} may reach width {bits} (not excluded)",
                             ev)
    return None


def judge_power(base_iv: Interval, exp_iv: Interval, limit: int,
                state: Optional[AbsState]) -> CheckJudgment:
    """POW judgment: pow(base, exp) overflow.  Exact only when both operands
    are small point intervals; anything else is orange (not excluded)."""
    snap = _snap(state)
    ev = {"base_interval": str(base_iv), "exp_interval": str(exp_iv),
          "state": snap, "internal_ids": ["INT_POW", "FLOAT_POW"]}
    if base_iv.is_point() and exp_iv.is_point():
        b, e = base_iv.lo, exp_iv.lo
        if e < 0:
            return CheckJudgment("red",
                                 f"POW: negative exponent {e} on integer base {b}",
                                 ev)
        if e <= 64 and abs(b) <= 2 ** 16:
            r = b ** e
            if r > limit:
                return CheckJudgment("red",
                                     f"POW: {b}**{e} = {r} exceeds {limit}", ev)
            return CheckJudgment("green",
                                 f"POW: {b}**{e} = {r} within {limit}",
                                 dict(ev, result=r))
    return CheckJudgment("orange",
                         "POW: non-constant power - overflow not excluded", ev)


def judge_float_subnormal(fiv, state: Optional[AbsState]) -> CheckJudgment:
    """SUBNORMAL judgment: nonzero results in the denormal range
    (0 < |x| < FLT_MIN).  Same honest contract as UNFL; the difference is
    the oracle band - subnormal results are usually usable but lose
    precision, so the industry check reports them distinctly."""
    snap = _snap(state)
    vi = str(fiv)
    ev = {"interval": vi, "state": snap, "internal_ids": ["SUBNORMAL"]}
    if fiv.is_bottom():
        return CheckJudgment("gray", "float result interval is bottom", ev)
    lo, hi = fiv.lo, fiv.hi
    if lo == hi == 0.0:
        return CheckJudgment("green", "SUBNORMAL: result is exactly 0", ev)
    if lo >= FLT_MIN or hi <= -FLT_MIN:
        return CheckJudgment("green",
                             f"SUBNORMAL: result {vi} stays in the normal range",
                             dict(ev, exclusion="bounds above smallest normal"))
    if lo == hi and 0.0 < abs(lo) < FLT_MIN:
        return CheckJudgment("red",
                             f"SUBNORMAL: result {vi} is certainly subnormal",
                             ev)
    return CheckJudgment("orange",
                         f"SUBNORMAL: result {vi} may be subnormal (not excluded)",
                         ev)


# --- standard library contract table (interval-expressible subset) -------
# Each entry: func -> [(arg_index, lo, hi, message)]; None bound = unbounded.
# Only interval-expressible constraints are modeled; anything richer stays
# orange (not excluded) - never a fabricated green.
_LIB_CONTRACTS: Dict[str, List[Tuple[int, Optional[int], Optional[int], str]]] = {
    "memcpy": [(2, 0, None, "memcpy size must be non-negative")],
    "memmove": [(2, 0, None, "memmove size must be non-negative")],
    "memset": [(2, 0, None, "memset size must be non-negative")],
    "malloc": [(0, 0, None, "malloc size must be non-negative")],
    "calloc": [(0, 0, None, "calloc count must be non-negative"),
               (1, 0, None, "calloc size must be non-negative")],
    "isdigit": [(0, -1, 255, "isdigit argument must be in [-1, 255]")],
    "tolower": [(0, -1, 255, "tolower argument must be in [-1, 255]")],
    "toupper": [(0, -1, 255, "toupper argument must be in [-1, 255]")],
    "abs": [],          # no argument constraint modeled
}


def judge_ptr_type(p1: Optional[Tuple[str, str, Interval]],
                   p2: Optional[Tuple[str, str, Interval]],
                   state: Optional[AbsState]) -> CheckJudgment:
    """IPT judgment: two pointers assigned to each other must share the
    pointee type; different recorded types are certain (red), unknown
    targets orange (not excluded), same type green."""
    snap = _snap(state)
    ev = {"state": snap, "internal_ids": ["IPT"],
          "type_a": p1[1] if p1 else None, "type_b": p2[1] if p2 else None}
    if p1 is None or p2 is None:
        return CheckJudgment("orange",
                             "IPT: pointer target unknown (not excluded)", ev)
    if p1[1] != p2[1]:
        return CheckJudgment("red",
                             f"IPT: incompatible pointee types '{p1[1]}' vs '{p2[1]}'",
                             ev)
    return CheckJudgment("green",
                         f"IPT: pointee types agree ('{p1[1]}')", ev)


def judge_idp(pt: Optional[Tuple[str, str, Interval]], size: int,
              state: Optional[AbsState]) -> CheckJudgment:
    """IDP judgment (pointer-lite): a pointer into a known array of ``size``
    elements is dereferenced - green when the offset is certainly within
    [0, size), red when certainly outside, orange when crossing or the
    target base is unknown (sound: interval math cannot exclude the seam)."""
    snap = _snap(state)
    if pt is None:
        ev = {"state": snap, "internal_ids": ["IDP"]}
        return CheckJudgment("orange",
                             "IDP: pointer target unknown (not excluded)", ev)
    base, ptype, off = pt
    ev = {"base": base, "offset_interval": str(off), "size": size,
          "state": snap, "internal_ids": ["IDP"]}
    if off.is_bottom():
        return CheckJudgment("gray", "offset interval is bottom", ev)
    if off.hi < size and off.lo >= 0:
        return CheckJudgment("green",
                             f"IDP: offsets {off} provably within {base}[0:{size})",
                             dict(ev, exclusion="offset interval inside bounds"))
    if off.lo >= size or off.hi < 0:
        return CheckJudgment("red",
                             f"IDP: offsets {off} certainly outside {base}[0:{size})",
                             ev)
    return CheckJudgment("orange",
                         f"IDP: offsets {off} cross the boundary of {base}"
                         f"[0:{size}) (not excluded)", ev)


def judge_std_lib(func: str, arg_ivs: List[Interval],
                  state: Optional[AbsState]) -> CheckJudgment:
    """STD_LIB judgment: a call to a known library function is checked
    against its interval-expressible argument contract.  Unmodeled
    functions are orange (not excluded) - honestly."""
    snap = _snap(state)
    ev = {"function": func, "state": snap, "internal_ids": ["STD_LIB"]}
    contract = _LIB_CONTRACTS.get(func)
    if contract is None:
        return CheckJudgment("orange",
                             f"STD_LIB: no model for '{func}' (not excluded)", ev)
    for idx, lo, hi, msg in contract:
        if idx >= len(arg_ivs):
            continue
        iv = arg_ivs[idx]
        if iv.is_bottom():
            continue
        below = lo is not None and iv.hi < lo
        above = hi is not None and iv.lo > hi
        if below or above:
            return CheckJudgment("red",
                                 f"STD_LIB: {func} arg[{idx}] certainly violates "
                                 f"contract ({msg}); interval {iv}", ev)
        crossing = (lo is not None and iv.lo < lo) or \
                   (hi is not None and iv.hi > hi)
        if crossing:
            return CheckJudgment("orange",
                                 f"STD_LIB: {func} arg[{idx}] may violate contract "
                                 f"({msg}); interval {iv}", ev)
    return CheckJudgment("green",
                         f"STD_LIB: {func} arguments within contract",
                         dict(ev, exclusion="argument intervals satisfy contract"))


def judge_abs_addr(iv: Interval, state: Optional[AbsState]) -> CheckJudgment:
    """ABS_ADDR judgment: a non-zero integer constant used as an address."""
    snap = _snap(state)
    ev = {"interval": str(iv), "state": snap, "internal_ids": ["ABS_ADDR"]}
    if iv.is_bottom():
        return CheckJudgment("gray", "address expression interval is bottom", ev)
    if iv.is_point():
        if iv.lo == 0:
            return CheckJudgment("green",
                                 "ABS_ADDR: NULL constant (no absolute address)", ev)
        return CheckJudgment("red",
                             f"ABS_ADDR: absolute address {iv.lo} used as pointer", ev)
    return CheckJudgment("orange",
                         f"ABS_ADDR: address expression {iv} not constant (not excluded)",
                         ev)


def judge_range_contract(label: str, iv: Interval, lo: float, hi: float,
                         state: Optional[AbsState]) -> CheckJudgment:
    """PRECONDITION / POSTCONDITION / STUB_PRECONDITION shared judge:
    the value must lie within the declared contract range."""
    return judge_range_inclusion(iv, lo, hi, label, state)


def judge_bitwise_neg(op: dict, state: Optional[AbsState]) -> CheckJudgment:
    """BITWISE_NEG judgment: bitwise &,|,^,~ on negative SIGNED values is
    implementation-defined (ISO C90 6.3.7).  green = both operands provably
    non-negative; orange = a signed operand may be negative (the expression
    itself is evaluated conservatively in the interval domain, not flagged
    as a value failure - it is a portability finding)."""
    snap = _snap(state)
    ev = {"state": snap, "internal_ids": ["BITWISE_NEG"]}
    for key in ("left_iv", "right_iv"):
        iv = op.get(key)
        if iv is None:
            continue
        if iv.lo < 0:
            return CheckJudgment("orange",
                                 f"BITWISE_NEG: {key} interval {iv} may be "
                                 f"negative (implementation-defined result)", ev)
    return CheckJudgment("green",
                         "BITWISE_NEG: all bitwise operands provably non-negative",
                         dict(ev, exclusion="operand intervals >= 0"))


def judge_conv_precision(iv: Interval, lo: int, hi: int,
                         state: Optional[AbsState]) -> CheckJudgment:
    """INT_PRECISION_EXCEEDED: an integer conversion where the value may
    exceed the destination range (same range-inclusion shape as OVFL but
    the finding severity is MEDIUM by convention for explicit casts)."""
    return judge_range_inclusion(iv, lo, hi, "INT_PRECISION_EXCEEDED", state)


def judge_float_precision_loss(iv: Interval, state: Optional[AbsState]) -> CheckJudgment:
    """INT_TO_FLOAT_PRECISION_LOSS: |value| > 2**24 cannot be represented
    exactly in a 32-bit float."""
    snap = _snap(state)
    ev = {"interval": str(iv), "state": snap,
          "internal_ids": ["INT_TO_FLOAT_PRECISION_LOSS"]}
    if iv.is_bottom():
        return CheckJudgment("gray", "interval is bottom", ev)
    limit = 16777216  # 2 ** 24
    if iv.lo >= -limit and iv.hi <= limit:
        return CheckJudgment("green",
                             f"INT_TO_FLOAT_PRECISION_LOSS: {iv} exactly "
                             f"representable in 32-bit float mantissa",
                             dict(ev, exclusion="|value| <= 2**24"))
    return CheckJudgment("orange",
                         f"INT_TO_FLOAT_PRECISION_LOSS: {iv} may lose "
                         f"precision in 32-bit float (not excluded)", ev)


def judge_bool_operation(var: str, opr: str, state: Optional[AbsState]) -> CheckJudgment:
    """INVALID_OPERATION_ON_BOOLEAN: arithmetic (+,-,*,/) applied to a
    boolean-typed variable."""
    snap = _snap(state)
    ev = {"var": var, "op": opr, "state": snap,
          "internal_ids": ["INVALID_OPERATION_ON_BOOLEAN"]}
    return CheckJudgment("orange",
                         f"INVALID_OPERATION_ON_BOOLEAN: arithmetic '{opr}' "
                         f"on boolean '{var}' (not excluded)", ev)


def judge_float_invalid_op(fiv, state: Optional[AbsState]) -> CheckJudgment:
    """INVALID_FLOAT_OP judgment: the operation may produce NaN
    (0/0, inf-inf, 0*inf, or an operand that is already NaN).
      red   - the result is certainly NaN (bottom interval + NaN flag);
      green - NaN excluded (no NaN source on this path);
      orange- NaN not excluded.  Never folded into a value verdict."""
    snap = _snap(state)
    vi = str(fiv)
    ev = {"interval": vi, "state": snap,
          "internal_ids": ["NON_FINITE_NAN", "INVALID_FLOAT_OP"]}
    if fiv.is_bottom():
        if getattr(fiv, "nan", False):
            return CheckJudgment("red", "INVALID_FLOAT_OP: result is certainly NaN", ev)
        return CheckJudgment("gray", "float result interval is bottom", ev)
    if getattr(fiv, "nan", False):
        return CheckJudgment("orange",
                             f"INVALID_FLOAT_OP: result {vi} may be NaN (not excluded)",
                             ev)
    return CheckJudgment("green",
                         f"INVALID_FLOAT_OP: result {vi} provably not NaN",
                         dict(ev, exclusion="no NaN source on this path"))


def judge_uninit(always: bool, maybe: bool, var: str, state: Optional[AbsState]) -> CheckJudgment:
    snap = _snap(state)
    if always:
        return CheckJudgment("red", f"NIV: '{var}' is certainly uninitialized at the read",
                             {"var": var, "state": snap})
    if maybe:
        return CheckJudgment("orange", f"NIV: '{var}' may be uninitialized on some path",
                             {"var": var, "state": snap})
    return CheckJudgment(
        "green",
        f"NIV: initialization of '{var}' provably dominates the read",
        {"var": var, "state": snap,
         "exclusion": "init tracking shows the variable is assigned on every reaching path"},
    )


def judge_assert(feasible_true: bool, feasible_false: bool,
                 cond_text: str, state: Optional[AbsState]) -> CheckJudgment:
    snap = _snap(state)
    if not feasible_true and not feasible_false:
        return CheckJudgment("gray", "assert: no feasible execution reaches the condition", {"state": snap})
    if feasible_true and not feasible_false:
        return CheckJudgment(
            "green",
            f"assert: '{cond_text}' provably holds on every reaching path",
            {"cond": cond_text, "state": snap,
             "exclusion": "the negated condition refines the state to bottom"},
        )
    if feasible_false and not feasible_true:
        return CheckJudgment("red", f"assert: '{cond_text}' fails on every reaching path",
                             {"cond": cond_text, "state": snap})
    return CheckJudgment("orange", f"assert: '{cond_text}' cannot be proven (both outcomes feasible)",
                         {"cond": cond_text, "state": snap})


# --------------------------------------------------------------------------
# honesty validation
# --------------------------------------------------------------------------

def validate_verdict(verdict: CheckVerdict) -> List[str]:
    problems: List[str] = []
    if verdict.color not in COLORS:
        problems.append(f"{verdict.key}: invalid color '{verdict.color}'")
        return problems
    if verdict.color == "green":
        ev = verdict.evidence or {}
        if not ev:
            problems.append(f"{verdict.key}: GREEN_WITHOUT_EVIDENCE (empty evidence)")
        elif not ev.get("state"):
            problems.append(f"{verdict.key}: GREEN_WITHOUT_EVIDENCE (no stored state snapshot)")
        elif not ev.get("exclusion"):
            problems.append(f"{verdict.key}: GREEN_WITHOUT_EVIDENCE (no exclusion rationale)")
    return problems


def validate_verdicts(verdicts: Iterable[CheckVerdict]) -> List[str]:
    problems: List[str] = []
    for v in verdicts:
        problems.extend(validate_verdict(v))
    return problems


# --------------------------------------------------------------------------
# summaries
# --------------------------------------------------------------------------

def summarize(verdicts: Iterable[CheckVerdict]) -> Dict[str, int]:
    counts = {c: 0 for c in COLORS}
    for v in verdicts:
        counts[v.color] += 1
    return counts


def verdict_map(verdicts: Iterable[CheckVerdict]) -> Dict[str, str]:
    return {v.key: v.color for v in verdicts}


# --------------------------------------------------------------------------
# evidence report + persistence (evidence/prover_latest.json, ADR-0006 style)
# --------------------------------------------------------------------------

def build_evidence_report(mode: str, functions: Dict[str, Dict[str, object]],
                          verdicts: List[CheckVerdict], extra: Optional[Dict[str, object]] = None) -> Dict[str, object]:
    now = _dt.datetime.now(_dt.timezone.utc)
    report: Dict[str, object] = {
        "schema": EVIDENCE_SCHEMA,
        "product": "BTS -- Beyond the Security",
        "generated_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "mode": mode,
        "domain": "Interval x Congruence (reduced product)",
        "colors": list(COLORS),
        "functions": functions,
        "verdicts": verdict_map(verdicts),
        "counts": summarize(verdicts),
        "green_evidence_snapshots": {
            v.key: v.evidence for v in verdicts if v.color == "green"
        },
    }
    if extra:
        report.update(extra)
    return report


def evidence_dir(default_root: Path) -> Path:
    env = os.environ.get("PROVER_GUARD_EVIDENCE_DIR")
    return Path(env) if env else default_root / "evidence"


def write_evidence(report: Dict[str, object], out_dir: Path) -> Dict[str, str]:
    """Evidence convention: *_latest.json at a fixed path + timestamped history
    copy (same pattern as evals/run_eval.py, ADR-0006)."""
    stamp = _dt.datetime.now(_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    out_dir = Path(out_dir)
    (out_dir / "history").mkdir(parents=True, exist_ok=True)
    latest = out_dir / "prover_latest.json"
    history = out_dir / "history" / f"prover_{stamp}.json"
    payload = json.dumps(report, ensure_ascii=True, indent=2, sort_keys=True)
    latest.write_text(payload, encoding="utf-8")
    history.write_text(payload, encoding="utf-8")
    return {"latest": str(latest), "history": str(history)}


def load_evidence(path: Path) -> Dict[str, object]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def interval_text(iv: Interval) -> str:
    return f"[{fmt_bound(iv.lo)},{fmt_bound(iv.hi)}]"


# --------------------------------------------------------------------------
# SARIF 2.1.0 output (PX-AC-1, round 16) -- thin delegates to sarif_out
# --------------------------------------------------------------------------

def to_sarif(verdicts: Dict[str, object],
             evidence_report: Optional[Dict[str, object]] = None, **opts) -> Dict[str, object]:
    """Render verdicts as a deterministic SARIF 2.1.0 document (PX-AC-1).

    ``verdicts`` maps ``"function|check_id"`` -> verdict JSON (to_json());
    values may carry an optional ``"site"`` ({"uri", "block"}) from
    sarif_out.resolve_sites to make the result location resolvable to the CFG
    site in the fixture (otherwise logical name only).

    Mapping rules: red -> result level "error", orange -> result level
    "warning"; green (proven safe) and gray (dead code is not a finding) are
    NEVER results -- they surface only as runs[0].properties counts.  Each
    result carries the evidence snapshot reference (function + sha256 of the
    state snapshot) in partialFingerprints and attachments.  Byte-identical
    for identical inputs: sorted keys/order, no timestamps unless one is
    passed explicitly via the injectable ``generated_utc`` option.
    """
    return build_sarif_document(verdicts, evidence_report, **opts)


def write_sarif(verdicts: Dict[str, object], path: str,
                evidence_report: Optional[Dict[str, object]] = None, **opts) -> str:
    """Write to_sarif(...) output to ``path`` (sorted keys, ASCII-safe) and
    return the path as text."""
    return write_sarif_document(verdicts, path, evidence_report=evidence_report, **opts)


__all__ = [
    "COLORS",
    "CheckJudgment",
    "CheckVerdict",
    "EVIDENCE_SCHEMA",
    "VerdictError",
    "build_evidence_report",
    "evidence_dir",
    "judge_assert",
    "judge_range_inclusion",
    "judge_uninit",
    "judge_zero_divisor",
    "judge_zero_divisor_float",
    "load_evidence",
    "summarize",
    "to_sarif",
    "validate_verdict",
    "validate_verdicts",
    "verdict_map",
    "write_evidence",
    "write_sarif",
]
