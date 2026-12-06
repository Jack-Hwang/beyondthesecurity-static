"""Shared, evidence-aware result contract for SCA and firmware analysis.

The contract deliberately separates *findings* from *analysis coverage*.  A tool
that could not parse an artifact must never turn absence of findings into PASS.
"""
from __future__ import annotations

from typing import Any, Dict, Iterable, Mapping, Optional


GOOD_ENGINE_STATES = {"ok", "complete", "completed", "available"}
BAD_ENGINE_STATES = {"error", "timeout", "failed"}
SKIP_ENGINE_STATES = {"skipped", "not-parsed", "not_applicable", "unavailable"}


def redact_secret(value: Any, visible: int = 4) -> str:
    """Return safe evidence text without exposing a complete credential/token."""
    text = str(value or "")
    if not text:
        return ""
    if len(text) <= visible * 2:
        return "*" * len(text)
    return f"{text[:visible]}...{text[-visible:]}"


def normalize_engines(engines: Mapping[str, Any]) -> Dict[str, Dict[str, Any]]:
    normalized: Dict[str, Dict[str, Any]] = {}
    for name, raw in engines.items():
        item = dict(raw) if isinstance(raw, Mapping) else {"status": raw}
        state = str(item.get("status") or "unknown").strip().lower().replace("_", "-")
        item["status"] = state
        normalized[str(name)] = item
    return normalized


def build_contract(
    domain: str,
    engines: Mapping[str, Any],
    *,
    finding_count: int = 0,
    blocking: bool = False,
    minimum_coverage: float = 60.0,
    required_engines: Iterable[str] = (),
    forced_verdict: Optional[str] = None,
    reason: str = "",
) -> Dict[str, Any]:
    """Build a stable PASS/FAIL/INCONCLUSIVE/SKIPPED contract.

    Coverage is the percentage of engines that actually completed.  Required
    engines are an additional gate: a missing parser cannot be compensated for by
    several lightweight regex checks.
    """
    normalized = normalize_engines(engines)
    total = len(normalized)
    completed = sum(1 for e in normalized.values() if e["status"] in GOOD_ENGINE_STATES)
    failed = sum(1 for e in normalized.values() if e["status"] in BAD_ENGINE_STATES)
    skipped = sum(1 for e in normalized.values() if e["status"] in SKIP_ENGINE_STATES)
    coverage = round((completed / total * 100.0) if total else 0.0, 1)
    missing_required = [
        name for name in required_engines
        if normalized.get(name, {}).get("status") not in GOOD_ENGINE_STATES
    ]

    if forced_verdict:
        verdict = forced_verdict.upper()
    elif blocking or finding_count > 0:
        verdict = "FAIL"
    elif not total or (completed == 0 and skipped == total):
        verdict = "SKIPPED"
    elif failed or missing_required or coverage < minimum_coverage:
        verdict = "INCONCLUSIVE"
    else:
        verdict = "PASS"

    evidence_state = (
        "COMPLETE" if verdict in {"PASS", "FAIL"} and coverage >= minimum_coverage
        and not missing_required else
        "NONE" if completed == 0 else
        "PARTIAL"
    )
    return {
        "schema": "ecu-sentinel-analysis-contract-v1",
        "domain": domain,
        "verdict": verdict,
        "evidence_state": evidence_state,
        "coverage_pct": coverage,
        "score_eligible": verdict in {"PASS", "FAIL"} and evidence_state == "COMPLETE",
        "finding_count": int(finding_count),
        "engine_summary": {
            "total": total, "completed": completed, "failed": failed,
            "skipped": skipped, "missing_required": missing_required,
        },
        "engines": normalized,
        "reason": reason or (
            "Required analysis evidence is incomplete." if verdict in {"INCONCLUSIVE", "SKIPPED"}
            else "Findings require remediation." if verdict == "FAIL"
            else "Required engines completed without blocking findings."
        ),
    }


__all__ = ["build_contract", "normalize_engines", "redact_secret"]
