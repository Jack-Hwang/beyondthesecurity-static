"""
MISRA Guard — MISRA C:2012 / MISRA C++:2023 / AUTOSAR C++14 compliance + CWE
security analysis for C/C++.

First-class programmatic entry point:

    from misra_guard import analyze, MisraResult
    res = analyze("src/")
    res.to_sarif("misra.sarif")
"""
from misra_guard.service import analyze, MisraResult

__all__ = ["analyze", "MisraResult"]
