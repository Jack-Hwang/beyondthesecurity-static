"""prover_guard.checks.ids — internal-checker ID mapping (verified).

User-facing RTE checks expand to the internal checker catalog IDs exactly as
decrypted from the original engine's XML (02§9.1 "42 user checks mapped to the
internal_checkers_catalog precision variants").  Keeping the internal IDs in
every verdict/evidence is what will let a future standards-binding table
(ADR-0014 follow-up) map each check 1:N onto MISRA/CERT/CWE.
"""

from typing import Dict, Tuple

CHECKER_IDS: Dict[str, Tuple[str, ...]] = {
    "ZDV": ("INT_ZDV", "FLOAT_ZDV"),
    "OVFL": ("INT_OVFL", "FLOAT_OVFL", "INT_CONV_OVFL", "FLOAT_CONV_OVFL",
             "INT_DIV_OVFL", "FLOAT_DIV_OVFL", "NON_FINITE_INF"),
    "INVALID_FLOAT_OP": ("NON_FINITE_NAN", "INVALID_FLOAT_OP"),
    "SHF": ("SHF", "LSHFP"),
    "POW": ("INT_POW", "FLOAT_POW"),
    "IDP": ("IDP", "IDR"),
    "OBAI": ("OBAI",),
    "NIV": ("NIV",),
    "NIVL": ("NIVL",),
    "IRV": ("IRV",),
    "FRV": ("FRV",),
    "NIP": ("NIP",),
    "ABS_ADDR": ("ABS_ADDR",),
    "COR": ("COR",),
    "STD_LIB": ("STD_LIB",),
    "PRECONDITION": ("PRECONDITION",),
    "POSTCONDITION": ("POSTCONDITION",),
    "STUB_PRECONDITION": ("STUB_PRECONDITION",),
}

# our four RTE check kinds (engine "kind" field) -> user-facing RTE name
KIND_TO_RTE = {"zdv": "ZDV", "ovfl": "OVFL", "obai": "OBAI", "niv": "NIV"}


# RTE checks the base engine judges DIRECTLY under their own id - the
# original catalog's mappings field is empty for them (verified):
# they carry no internal precision variants.  SUBNORMAL maps to internal
# "SUBNORMAL" (present in internal_checkers_catalog) but is not implemented
# in v0.1 - recorded honestly.
RTE_IDENTITY_CHECKS: Dict[str, Tuple[str, ...]] = {
    "UOVFL": ("UOVFL",),
    "UNFL": ("UNFL",),
}


def internal_ids(kind: str) -> Tuple[str, ...]:
    """Internal checker IDs for one engine check kind, per 02§9.1."""
    rte = KIND_TO_RTE.get(kind)
    if rte:
        return CHECKER_IDS[rte]
    return (kind.upper(),)


__all__ = ["CHECKER_IDS", "KIND_TO_RTE", "internal_ids"]
