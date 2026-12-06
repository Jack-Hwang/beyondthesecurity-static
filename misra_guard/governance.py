"""
MISRA governance — persistent suppression store + CI quality gate.

The MISRA analogue of SCA's policy/triage layer, so a coding-standard scan is as
CI-ready as the SCA one:

  1. Suppression store — a documented DEVIATION recorded by finding fingerprint
     (from misra_guard.baseline.fingerprint) with a rationale, so an approved
     false-positive / accepted deviation stays suppressed across re-scans and feeds
     the compliance report's "documented deviations" section. This is the
     MISRA-world equivalent of a VEX not_affected statement.

  2. Quality gate — evaluate a run against a policy and produce a pass/fail
     decision. Commercial SAST in CI blocks on NEW findings of blocking severities
     (Mandatory/Required) while tolerating a legacy baseline; that is exactly the
     default here.

Suppression DB: <DATA_DIR>/misra_suppressions.db
Policy file (optional JSON): <BASE>/config/misra_policy.json — else DEFAULT_POLICY.
"""
import os
import json
import time
import sqlite3
import logging
from typing import List, Any, Dict, Optional

from config import settings
from misra_guard import baseline

logger = logging.getLogger("MisraGovernance")

SUPPRESS_DB_PATH = os.path.join(settings.DATA_DIR, "misra_suppressions.db")
POLICY_PATH = os.path.join(str(settings.BASE_DIR), "config", "misra_policy.json")

_SEV_ORDER = {"advisory": 1, "required": 2, "mandatory": 3}

DEFAULT_POLICY: Dict[str, Any] = {
    "name": "default",
    # NEW (vs baseline) findings of these categories fail the build.
    "fail_on_new": ["Mandatory", "Required"],
    # ANY finding (even in the baseline) of these categories fails — non-negotiable.
    "fail_on_any": ["Mandatory"],
    # Optional hard cap on total true (non-suppressed) findings; null = no cap.
    "max_total": None,
    # If true, security (CWE) findings of HIGH confidence also block.
    "fail_on_security": True,
}


def load_policy() -> Dict[str, Any]:
    if os.path.exists(POLICY_PATH):
        try:
            with open(POLICY_PATH, encoding="utf-8") as f:
                return {**DEFAULT_POLICY, **json.load(f)}
        except Exception as e:
            logger.error("Bad MISRA policy file, using default: %s", e)
    return dict(DEFAULT_POLICY)


# ---------------------------------------------------------------- suppression store
def _connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(SUPPRESS_DB_PATH), exist_ok=True)
    return sqlite3.connect(SUPPRESS_DB_PATH)


def init_suppress_db() -> None:
    conn = _connect()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS suppressions (
            fingerprint TEXT PRIMARY KEY,
            rule_id TEXT, file TEXT, reason TEXT, created_at REAL
        )
    """)
    conn.commit()
    conn.close()


def set_suppression(violation: Any, reason: str) -> str:
    """Record a documented deviation for a finding; returns its fingerprint."""
    init_suppress_db()
    fp = baseline.fingerprint(violation)
    conn = _connect()
    conn.execute(
        "INSERT OR REPLACE INTO suppressions (fingerprint, rule_id, file, reason, created_at) "
        "VALUES (?,?,?,?,?)",
        (fp, getattr(violation, "rule_id", ""), os.path.basename(getattr(violation, "file", "")),
         reason, time.time()),
    )
    conn.commit()
    conn.close()
    return fp


def get_suppression_map() -> Dict[str, str]:
    init_suppress_db()
    conn = _connect()
    rows = conn.execute("SELECT fingerprint, reason FROM suppressions").fetchall()
    conn.close()
    return {fp: reason for fp, reason in rows}


def apply_suppressions(violations: List[Any]) -> int:
    """Mark findings that match a stored suppression (documented deviation)."""
    smap = get_suppression_map()
    if not smap:
        return 0
    n = 0
    for v in violations:
        fp = baseline.fingerprint(v)
        if fp in smap:
            v.suppressed = True
            v.false_positive = True     # excluded from the active/blocking set
            v.suppression_reason = smap[fp]
            if not getattr(v, "rationale", ""):
                v.rationale = f"Documented deviation: {smap[fp]}"
            n += 1
    if n:
        logger.info("Applied %d documented suppression(s).", n)
    return n


# ---------------------------------------------------------------- quality gate
def _active(violations: List[Any]) -> List[Any]:
    return [v for v in violations
            if not getattr(v, "false_positive", False) and not getattr(v, "suppressed", False)]


def evaluate_gate(violations: List[Any],
                  baseline_diff: Optional[Dict[str, Any]] = None,
                  policy: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
    """Evaluate findings against the MISRA policy → CI pass/fail decision.

    Returns {passed, policy, violations:[...], counts:{...}}.
    A finding blocks if its category is in `fail_on_any`, or it is NEW (vs the
    baseline) and its category is in `fail_on_new`, or it is a high-confidence
    security finding and `fail_on_security` is set.
    """
    policy = policy or load_policy()
    fail_any = {s.lower() for s in policy.get("fail_on_any", [])}
    fail_new = {s.lower() for s in policy.get("fail_on_new", [])}
    active = _active(violations)
    blocking: List[Dict[str, Any]] = []

    for v in active:
        sev = str(getattr(v, "severity", "Required")).lower()
        is_new = bool(getattr(v, "is_new", False))
        reason = None
        if sev in fail_any:
            reason = f"{v.severity} finding (blocks regardless of baseline)"
        elif is_new and sev in fail_new:
            reason = f"new {v.severity} finding vs baseline"
        elif (policy.get("fail_on_security") and getattr(v, "finding_type", "") == "security"
              and str(getattr(v, "confidence", "") or "").lower() == "high"):
            reason = "high-confidence security (CWE) finding"
        if reason:
            blocking.append({
                "rule_id": v.rule_id, "standard": getattr(v, "standard", ""),
                "file": os.path.basename(getattr(v, "file", "")), "line": getattr(v, "line", 0),
                "severity": v.severity, "reason": reason,
            })

    max_total = policy.get("max_total")
    over_cap = max_total is not None and len(active) > max_total

    by_sev = {
        "Mandatory": sum(1 for v in active if str(getattr(v, "severity", "")).title() == "Mandatory"),
        "Required":  sum(1 for v in active if str(getattr(v, "severity", "")).title() == "Required"),
        "Advisory":  sum(1 for v in active if str(getattr(v, "severity", "")).title() == "Advisory"),
    }

    passed = not blocking and not over_cap
    result = {
        "passed": passed,
        "policy": policy.get("name", "default"),
        "violations": blocking,
        "counts": {
            "active": len(active),
            "blocking": len(blocking),
            "new": (baseline_diff or {}).get("new_count", sum(1 for v in active if getattr(v, "is_new", False))),
            "suppressed": sum(1 for v in violations if getattr(v, "suppressed", False)),
            "by_severity": by_sev,
        },
    }
    if over_cap:
        result["violations"].append({"rule_id": "-", "reason": f"total active {len(active)} > max_total {max_total}"})
    return result
