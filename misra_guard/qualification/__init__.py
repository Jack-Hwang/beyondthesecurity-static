"""
Tool-qualification evidence kit (Tier 2-13).

Full ISO 26262 / DO-178C tool *qualification* needs an accredited assessor — code
cannot grant it. What code CAN do is generate the EVIDENCE PACKAGE a qualification
argues from: a determinism/reproducibility proof, a requirements→detector→test
traceability matrix, a tool+version manifest, an honest coverage/limitations
statement. This kit assembles that package.

    from misra_guard.qualification import generate_qualification_report
    report = generate_qualification_report("src/")
"""
from misra_guard.qualification.kit import (
    generate_qualification_report, determinism_evidence, traceability_matrix,
    tool_manifest, limitations, result_digest,
)

__all__ = [
    "generate_qualification_report", "determinism_evidence", "traceability_matrix",
    "tool_manifest", "limitations", "result_digest",
]
