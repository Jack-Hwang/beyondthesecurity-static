"""
Baseline / diff for static-analysis findings.

Commercial SAST in CI only blocks on *new* findings — a baseline of accepted
existing issues is suppressed so a large legacy codebase doesn't fail every build.
We fingerprint each finding stably (rule + file + normalized code, line-agnostic so
edits elsewhere don't churn it) and diff a run against a saved baseline.

Baseline DB: <DATA_DIR>/misra_baseline.db (one row per fingerprint per baseline name)
"""
import os
import time
import hashlib
import sqlite3
import logging
from typing import List, Any, Dict, Set

from config import settings

logger = logging.getLogger("MisraBaseline")

DB_PATH = os.path.join(settings.DATA_DIR, "misra_baseline.db")


def _connect() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    return sqlite3.connect(DB_PATH)


def init_db() -> None:
    conn = _connect()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS baseline (
            name TEXT, fingerprint TEXT,
            rule_id TEXT, file TEXT, created_at REAL,
            PRIMARY KEY (name, fingerprint)
        )
    """)
    conn.commit()
    conn.close()


def fingerprint(v: Any) -> str:
    """Stable, line-insensitive fingerprint for a finding."""
    code = (getattr(v, "original_code", "") or "").strip()
    # Normalize whitespace so reformatting doesn't change the hash.
    code_norm = " ".join(code.split())
    basis = f"{v.rule_id}|{os.path.basename(v.file)}|{code_norm}"
    return hashlib.sha1(basis.encode("utf-8", "ignore")).hexdigest()[:16]


def save_baseline(name: str, violations: List[Any]) -> int:
    """Replace the named baseline with the current true findings."""
    init_db()
    conn = _connect()
    conn.execute("DELETE FROM baseline WHERE name=?", (name,))
    n = 0
    for v in violations:
        if getattr(v, "false_positive", False):
            continue
        fp = fingerprint(v)
        conn.execute(
            "INSERT OR REPLACE INTO baseline (name, fingerprint, rule_id, file, created_at) "
            "VALUES (?,?,?,?,?)",
            (name, fp, v.rule_id, os.path.basename(v.file), time.time()),
        )
        n += 1
    conn.commit()
    conn.close()
    logger.info(f"Baseline '{name}' saved with {n} fingerprint(s).")
    return n


def _baseline_fps(name: str) -> Set[str]:
    init_db()
    conn = _connect()
    rows = conn.execute("SELECT fingerprint FROM baseline WHERE name=?", (name,)).fetchall()
    conn.close()
    return {r[0] for r in rows}


def diff_against_baseline(name: str, violations: List[Any]) -> Dict[str, Any]:
    """Classify current findings vs a saved baseline (new / existing / fixed)."""
    base = _baseline_fps(name)
    have_baseline = bool(base)
    current_fps = {}
    for v in violations:
        if getattr(v, "false_positive", False):
            continue
        current_fps[fingerprint(v)] = v

    new_fps = set(current_fps) - base
    existing_fps = set(current_fps) & base
    fixed_fps = base - set(current_fps)

    # Stamp a flag onto each violation for downstream display.
    for fp, v in current_fps.items():
        v.is_new = fp not in base

    return {
        "baseline": name,
        "has_baseline": have_baseline,
        "new_count": len(new_fps),
        "existing_count": len(existing_fps),
        "fixed_count": len(fixed_fps),
        "new_violations": [current_fps[fp] for fp in new_fps],
    }


def list_baselines() -> List[Dict[str, Any]]:
    init_db()
    conn = _connect()
    rows = conn.execute(
        "SELECT name, COUNT(*), MAX(created_at) FROM baseline GROUP BY name ORDER BY name"
    ).fetchall()
    conn.close()
    return [
        {"name": n, "fingerprints": c,
         "saved_at": time.strftime("%Y-%m-%d %H:%M", time.localtime(t))}
        for (n, c, t) in rows
    ]
