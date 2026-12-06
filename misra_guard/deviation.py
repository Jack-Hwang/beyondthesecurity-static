"""MISRA deviation (dispensation) records + the compliance report (round 5).

A deviation is a HUMAN decision that a specific rule violation is acceptable
for a specific scope, with a rationale, a task reference, a mitigation and an
expiry. This is what customer audits ask for next after "list the
violations": the Coverity-style compliance report with deviations.

Rules of the house (same as every other store in this product):
  * deviations are APPEND-ONLY records - same content re-recorded is
    idempotent, a different content for the same id is a conflict
  * only a named HUMAN may approve (machine/service identities are refused)
  * an EXPIRED deviation no longer suppresses anything - the violation
    re-opens and the report says so (never silently extended)
  * the report separates: violations / deviated / open, per rule AND per
    official classification (Mandatory/Required/Advisory/Direction from the
    shipped catalog); rules missing from the catalog are listed separately
    instead of being guessed into a class
"""
from __future__ import annotations

import json
import os
import sqlite3
import time
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

_MACHINE_ACTOR_MARKERS = ("machine", "ai-", "ecu-sentinel", "autopilot")
ALLOWED_APPROVAL_ROLES = {"safety", "security", "lead", "manager", "legal"}

_CATALOG_DIRS = (
    os.path.join("misramd", "misra_c_2012_analyzer.json"),
    os.path.join("misramd", "misra_c_2025_catalog.json"),
)


@dataclass
class DeviationRecord:
    deviation_id: str
    rule_id: str                      # e.g. "Rule 15.5" / "Dir 1.1"
    scope: str = "global"             # "global" | "module:<x>" | "file:<path>"
    rationale: str = ""
    task_ref: str = ""                # ticket / CR the decision traces to
    mitigation: str = ""
    approved_by: Tuple[str, str] = ("", "")   # (actor, role) - a human
    created_at: str = ""
    expires_at: str = ""              # ISO date; empty = does not expire

    def is_valid(self) -> bool:
        actor, role = self.approved_by
        if not actor or not role:
            return False
        if str(role).lower() not in ALLOWED_APPROVAL_ROLES:
            return False
        low = actor.lower()
        return not any(m in low for m in _MACHINE_ACTOR_MARKERS)

    def is_expired(self, now: Optional[float] = None) -> bool:
        if not self.expires_at:
            return False
        import datetime as _dt
        now = now if now is not None else time.time()
        try:
            limit = _dt.datetime.fromisoformat(self.expires_at.strip()).timestamp()
        except ValueError:
            return True                    # unparseable expiry = expired (fail-closed)
        return now > limit

    def as_dict(self) -> Dict[str, Any]:
        return {"deviation_id": self.deviation_id, "rule_id": self.rule_id,
                "scope": self.scope, "rationale": self.rationale,
                "task_ref": self.task_ref, "mitigation": self.mitigation,
                "approved_by": {"actor": self.approved_by[0],
                                "role": self.approved_by[1]},
                "created_at": self.created_at, "expires_at": self.expires_at}


def _scope_covers(scope: str, file_path: str) -> bool:
    """Does this deviation scope cover a violation in ``file_path``?"""
    scope = (scope or "global").strip()
    if scope == "global":
        return True
    if scope.startswith("file:"):
        want = scope[len("file:"):].replace("\\", "/").strip("/").lower()
        have = (file_path or "").replace("\\", "/").strip("/").lower()
        return have == want or have.endswith("/" + want)
    if scope.startswith("module:"):
        mod = scope[len("module:"):].strip("/").lower()
        have = (file_path or "").replace("\\", "/").strip("/").lower()
        return mod == "" or ("/%s/" % mod) in ("/%s/" % have)
    return False


class DeviationStore:
    """Append-only deviation store (sqlite, WAL, IMMEDIATE transactions)."""

    def __init__(self, db_path: str):
        self.db_path = db_path
        os.makedirs(os.path.dirname(os.path.abspath(db_path)) or ".", exist_ok=True)
        with self._conn() as conn:
            conn.execute("""CREATE TABLE IF NOT EXISTS deviations (
                deviation_id TEXT PRIMARY KEY, rule_id TEXT, scope TEXT,
                payload_json TEXT, digest TEXT, recorded_at REAL)""")
            conn.execute("""CREATE TABLE IF NOT EXISTS deviation_audit (
                audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
                deviation_id TEXT, action TEXT, at REAL, detail TEXT)""")

    def _conn(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA busy_timeout=5000")
        return conn

    @staticmethod
    def _digest(rec: DeviationRecord) -> str:
        import hashlib
        return hashlib.sha256(json.dumps(rec.as_dict(), sort_keys=True,
                                         separators=(",", ":")).encode()).hexdigest()

    def record(self, rec: DeviationRecord, actor: str, role: str) -> Dict[str, Any]:
        if not rec.is_valid():
            return {"ok": False,
                    "error": "deviation needs a valid human approver "
                             "(allowed roles: %s)" % ", ".join(sorted(ALLOWED_APPROVAL_ROLES))}
        if not (actor and role):
            return {"ok": False, "error": "recording requires the authenticated principal"}
        digest = self._digest(rec)
        now = time.time()
        with self._conn() as conn:
            conn.execute("BEGIN IMMEDIATE")
            row = conn.execute("SELECT digest FROM deviations WHERE deviation_id=?",
                               (rec.deviation_id,)).fetchone()
            if row is not None:
                if row[0] != digest:
                    conn.execute("ROLLBACK")
                    return {"ok": False, "conflict": True, "existing_digest": row[0],
                            "error": "deviation %s already recorded with different "
                                     "content - file a NEW deviation" % rec.deviation_id}
                conn.execute("ROLLBACK")
                return {"ok": True, "digest": digest, "idempotent": True}
            conn.execute("INSERT INTO deviations (deviation_id, rule_id, scope, "
                         "payload_json, digest, recorded_at) VALUES (?,?,?,?,?,?)",
                         (rec.deviation_id, rec.rule_id, rec.scope,
                          json.dumps(rec.as_dict()), digest, now))
            conn.execute("INSERT INTO deviation_audit (deviation_id, action, at, detail) "
                         "VALUES (?,?,?,?)",
                         (rec.deviation_id, "record", now,
                          "by %s (%s)" % (actor, role)))
            conn.commit()
        return {"ok": True, "digest": digest, "idempotent": False}

    def load(self) -> List[DeviationRecord]:
        with self._conn() as conn:
            rows = conn.execute("SELECT payload_json FROM deviations "
                                "ORDER BY deviation_id").fetchall()
        out = []
        for (payload,) in rows:
            try:
                d = json.loads(payload)
                appr = d.get("approved_by") or {}
                out.append(DeviationRecord(
                    deviation_id=d.get("deviation_id", ""),
                    rule_id=d.get("rule_id", ""),
                    scope=d.get("scope", "global"),
                    rationale=d.get("rationale", ""),
                    task_ref=d.get("task_ref", ""),
                    mitigation=d.get("mitigation", ""),
                    approved_by=(appr.get("actor", ""), appr.get("role", "")),
                    created_at=d.get("created_at", ""),
                    expires_at=d.get("expires_at", "")))
            except (json.JSONDecodeError, TypeError):
                continue                      # quarantined - never guessed back in
        return out

    def active_for(self, rule_id: str, now: Optional[float] = None
                   ) -> List[DeviationRecord]:
        return [d for d in self.load()
                if d.rule_id == rule_id and not d.is_expired(now)]


# --------------------------------------------------------------- catalog
def load_rule_catalog(base_dir: Optional[str] = None) -> Dict[str, Dict[str, Any]]:
    """rule_id -> {title, category, standard} from the shipped catalogs."""
    base = base_dir or os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    # base points at repo root's misra_guard/.. when default; catalogs live in <root>/misramd
    root = os.path.dirname(os.path.abspath(base)) if os.path.basename(base) == "misra_guard" else base
    catalog: Dict[str, Dict[str, Any]] = {}

    def _norm(rule_id: str) -> str:
        rid = str(rule_id or "").strip()
        low = rid.lower()
        if low.startswith("dir"):
            return "Dir " + rid[3:].strip(" .:")
        if low.startswith("rule"):
            return "Rule " + rid[4:].strip(" .:")
        return rid

    for rel, standard in ((_CATALOG_DIRS[0], "MISRA C:2012"),
                          (_CATALOG_DIRS[1], "MISRA C:2025")):
        path = os.path.join(root, rel) if os.path.basename(root) != "misramd" \
            else os.path.join(root, os.path.basename(rel))
        try:
            with open(path, encoding="utf-8") as fh:
                data = json.load(fh)
        except (OSError, json.JSONDecodeError):
            continue
        rules = data.get("rules") or data.get("entries") or []
        for r in rules:
            if not isinstance(r, dict) or not r.get("id"):
                continue
            rid = _norm(r["id"])
            # first catalog wins (2012 shape is the stable one)
            catalog.setdefault(rid, {
                "title": str(r.get("title", "") or ""),
                "category": str(r.get("category", "") or "Required"),
                "standard": standard,
            })
    return catalog


# --------------------------------------------------------------- report
def apply_deviations(violations: List[Dict[str, Any]],
                     deviations: List[DeviationRecord],
                     now: Optional[float] = None
                     ) -> Dict[str, Any]:
    """Partition violations into (open, deviated).

    A violation is deviated only when an ACTIVE deviation for its rule
    covers its file scope. Expired deviations never suppress."""
    active: Dict[str, List[DeviationRecord]] = {}
    expired_hits = 0
    for d in deviations:
        if d.is_expired(now):
            if any(v.get("rule_id") == d.rule_id for v in violations):
                expired_hits += 1
            continue
        active.setdefault(d.rule_id, []).append(d)
    open_v: List[Dict[str, Any]] = []
    deviated: List[Dict[str, Any]] = []
    for v in violations or []:
        matched = None
        for d in active.get(str(v.get("rule_id", "")), []):
            if _scope_covers(d.scope, str(v.get("file", v.get("path", "")))):
                matched = d
                break
        if matched is None:
            open_v.append(v)
        else:
            out = dict(v)
            out["deviation_id"] = matched.deviation_id
            out["deviation_rationale"] = matched.rationale
            deviated.append(out)
    return {"open": open_v, "deviated": deviated, "expired_deviations_hit": expired_hits}


def compliance_report(violations: List[Dict[str, Any]],
                      deviations: List[DeviationRecord],
                      catalog: Optional[Dict[str, Dict[str, Any]]] = None,
                      project: str = "", now: Optional[float] = None,
                      ) -> Dict[str, Any]:
    """The customer-facing MISRA compliance report (structure + text render).

    Per rule: classification from the catalog, violations / deviated / open.
    Per classification rollup. Rules absent from the catalog are listed
    separately (classification UNKNOWN is never guessed). The method note
    states this reports the ANALYZED scope only - not whole-project
    compliance."""
    catalog = catalog if catalog is not None else load_rule_catalog()
    split = apply_deviations(violations, deviations, now=now)
    rule_ids = sorted({str(v.get("rule_id", "")) for v in violations})
    per_rule: List[Dict[str, Any]] = []
    per_class: Dict[str, Dict[str, int]] = {}
    unclassified: List[str] = []
    for rid in rule_ids:
        rule_v = [v for v in violations if str(v.get("rule_id", "")) == rid]
        dev = [v for v in split["deviated"] if str(v.get("rule_id", "")) == rid]
        opn = [v for v in split["open"] if str(v.get("rule_id", "")) == rid]
        meta = catalog.get(rid)
        category = (meta or {}).get("category", "") or "Unclassified"
        if meta is None:
            unclassified.append(rid)
        c = per_class.setdefault(category, {"rules": 0, "violations": 0,
                                            "deviated": 0, "open": 0})
        c["rules"] += 1
        c["violations"] += len(rule_v)
        c["deviated"] += len(dev)
        c["open"] += len(opn)
        per_rule.append({"rule_id": rid,
                         "title": (meta or {}).get("title", ""),
                         "category": category,
                         "violations": len(rule_v), "deviated": len(dev),
                         "open": len(opn),
                         "compliant": len(opn) == 0})
    report = {
        "project": project,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now if now is not None else time.time())),
        "summary": {
            "rules_with_violations": len(rule_ids),
            "total_violations": len(violations),
            "deviated": len(split["deviated"]),
            "open": len(split["open"]),
            "expired_deviations_no_longer_suppressing":
                split["expired_deviations_hit"],
            "unclassified_rules": unclassified,
        },
        "by_classification": per_class,
        "per_rule": per_rule,
        "deviations": [d.as_dict() for d in deviations],
        "method_note": "Counts cover the ANALYZED scope only (engines that ran); "
                       "unclassified rules lack catalog metadata and are never "
                       "guessed into a class. An expired deviation re-opens its "
                       "violations.",
    }
    return report


def render_report_text(report: Dict[str, Any]) -> str:
    """ASCII text rendering for customer submission bundles."""
    s = report.get("summary", {})
    lines = ["MISRA Compliance Report (deviations included)",
             "Project: %s" % (report.get("project") or "(unnamed)"),
             "Generated: %s" % report.get("generated_at", ""),
             "",
             "Summary:",
             "  rules with violations : %s" % s.get("rules_with_violations"),
             "  total violations      : %s" % s.get("total_violations"),
             "  deviated (approved)   : %s" % s.get("deviated"),
             "  open                  : %s" % s.get("open"),
             "  expired deviations no longer suppressing: %s"
             % s.get("expired_deviations_no_longer_suppressing"),
             "",
             "By classification:",
             "  %-14s %6s %9s %9s %6s" % ("class", "rules", "violations",
                                          "deviated", "open")]
    for cat in sorted(report.get("by_classification", {})):
        c = report["by_classification"][cat]
        lines.append("  %-14s %6d %9d %9d %6d"
                     % (cat, c["rules"], c["violations"], c["deviated"], c["open"]))
    if s.get("unclassified_rules"):
        lines.append("")
        lines.append("Unclassified rules (no catalog metadata): %s"
                     % ", ".join(s["unclassified_rules"]))
    lines.append("")
    lines.append("Per rule:")
    for r in report.get("per_rule", []):
        lines.append("  %-10s %-12s violations=%d deviated=%d open=%d %s"
                     % (r["rule_id"], r["category"], r["violations"],
                        r["deviated"], r["open"],
                        "OK" if r["compliant"] else "OPEN"))
        if r["title"]:
            lines.append("      %s" % r["title"][:90])
    lines.append("")
    lines.append("Deviations on record: %d" % len(report.get("deviations", [])))
    for d in report.get("deviations", []):
        appr = d.get("approved_by", {})
        lines.append("  %s %s scope=%s expires=%s approved=%s(%s)"
                     % (d.get("deviation_id"), d.get("rule_id"), d.get("scope"),
                        d.get("expires_at") or "never",
                        appr.get("actor"), appr.get("role")))
    lines.append("")
    lines.append("Method: %s" % report.get("method_note", ""))
    return "\n".join(lines)


__all__ = ["DeviationRecord", "DeviationStore", "load_rule_catalog",
           "apply_deviations", "compliance_report", "render_report_text",
           "ALLOWED_APPROVAL_ROLES"]
