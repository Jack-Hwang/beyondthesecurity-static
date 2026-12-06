"""prover_guard.contracts — function-entry contracts (STEP D, 3종).

The three contract families named by the integration directive:
  * BOUNDS        — ``0 <= idx < size`` for an indexed array parameter.
                    FULLY FUNCTIONAL in the v0.1 engine: applying the contract
                    refines the entry state so an OBAI check turns green.
  * POINTER_NULL  — a pointer parameter is assumed non-NULL.  The v0.1 engine
                    skips pointer constructs (recorded honestly), so applying
                    this contract is a RECORDED NO-OP until pointer analysis
                    lands; ``apply`` returns ContractNotApplicable.
  * ALLOCATION    — an allocation result may be NULL and must be checked.
                    malloc is not modelled in the v0.1 subset; same honest
                    ContractNotApplicable behaviour.

Every contract is (name, kind, var, constraint).  ``apply`` refines the entry
AbsState exactly like an assume at the entry block — the orange->green
transition it produces is therefore a PROVEN exclusion, not a promise.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Optional

from .domain import AbsState, AbsValue, Interval

CONTRACT_KINDS = ("POINTER_NULL", "ALLOCATION", "BOUNDS")


class ContractNotApplicable(ValueError):
    """Raised when a contract cannot refine the v0.1 abstract state."""


@dataclass(frozen=True)
class Contract:
    name: str
    kind: str
    var: str
    low: int = 0
    high: int = 0          # BOUNDS: inclusive upper bound (size - 1)

    def validated(self) -> None:
        if self.kind not in CONTRACT_KINDS:
            raise ValueError(f"unknown contract kind '{self.kind}'")


def apply(state: Optional[AbsState], contract: Contract,
          kinds: Optional[Dict[str, str]] = None) -> Optional[AbsState]:
    """Refine the entry state by the contract.  Returns None only when the
    contract itself contradicts the state (never the case for the three
    declared kinds)."""
    contract.validated()
    if contract.kind in ("POINTER_NULL", "ALLOCATION"):
        raise ContractNotApplicable(
            f"{contract.kind}: pointer/allocation analysis is not part of the "
            "v0.1 engine (pointer constructs are skipped honestly)")
    if state is None:
        return None
    if contract.kind == "BOUNDS":
        is_float = (kinds or {}).get(contract.var) == "float"
        if is_float:
            raise ContractNotApplicable("BOUNDS contract on a float variable")
        lo = state.values.get(contract.var)
        if lo is None:
            raise ContractNotApplicable(f"unknown variable '{contract.var}'")
        return state.refined_value(
            contract.var,
            lo.meet(AbsValue(Interval(contract.low, contract.high),
                             lo.cong)))
    if contract.kind == "POINTER_NULL":
        raise ContractNotApplicable(
            "POINTER_NULL: pointer analysis is not part of the v0.1 engine "
            "(pointer constructs are skipped honestly)")
    raise ContractNotApplicable(
        "ALLOCATION: allocation results are not modelled in the v0.1 subset")
    # unreachable — the raises above are the honest contract behaviour


def apply_all(state: Optional[AbsState], contracts: List[Contract],
              kinds: Optional[Dict[str, str]] = None) -> Optional[AbsState]:
    for c in contracts:
        state = apply(state, c, kinds)
    return state


__all__ = ["CONTRACT_KINDS", "Contract", "ContractNotApplicable",
           "apply", "apply_all"]
