"""prover_guard -- BTS abstract-interpretation engine guard (BTS round 14, PG1).

Code Prover-style 4-color static prover over a pure-Python Interval x
Congruence reduced-product domain:

  python -m prover_guard.cli golden      # run the 4 golden CFGs + write evidence
  python -m prover_guard.cli run CFG.json

Technique-only port: the domain/worklist/4-color ideas follow the
technique-only blueprint; all code and fixtures here are original.

Deviation from the usual guard shape (documented in README.md): this is a
PURE ENGINE GUARD -- no agent/ or ai/ LLM lane is required or present.
"""
from __future__ import annotations

__version__ = "0.1.0"

from .domain import (  # noqa: F401  (re-exported domain algebra)
    WIDENING_THRESHOLDS,
    AbsState,
    AbsValue,
    Congruence,
    InitFlags,
    Interval,
)
from .engine import (  # noqa: F401
    CfgError,
    analyze_cfg_file,
    analyze_function,
    analyze_program,
    find_loop_heads,
    load_program,
    parse_program,
)
from .verdict import (  # noqa: F401
    COLORS,
    CheckVerdict,
    validate_verdicts,
    verdict_map,
)

__all__ = [
    "COLORS",
    "CfgError",
    "CheckVerdict",
    "Congruence",
    "AbsState",
    "AbsValue",
    "InitFlags",
    "Interval",
    "WIDENING_THRESHOLDS",
    "analyze_cfg_file",
    "analyze_function",
    "analyze_program",
    "find_loop_heads",
    "load_program",
    "parse_program",
    "validate_verdicts",
    "verdict_map",
    "__version__",
]
