"""
Analysis history & trend tracking (SPEC 13장: 취약점 추이 트래킹).

Records every MISRA / SCA analysis run into a persistent SQLite database
so the platform can render trend charts (violation/CVE counts over time)
and an audit trail of past analyses.

DB location: <REPORTS_DIR>/history.db  (persistent, NOT the 24h CVE cache).
"""
import os
import json
import time
import sqlite3
import logging
from typing import List, Dict, Any, Optional

from config import settings

logger = logging.getLogger("HistoryDB")

HISTORY_DB_PATH = os.path.join(settings.REPORTS_DIR, "history.db")


def _connect() -> sqlite3.Connection:
    conn = sqlite3.connect(HISTORY_DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_history_db() -> None:
    """Create history tables if they do not exist (idempotent)."""
    conn = _connect()
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS misra_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL,
            datetime TEXT,
            source_path TEXT,
            target_standard TEXT,
            total_files INTEGER,
            total_violations INTEGER,
            mandatory_count INTEGER,
            required_count INTEGER,
            advisory_count INTEGER,
            false_positives_count INTEGER,
            report_path TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS sca_history (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            timestamp REAL,
            datetime TEXT,
            analysis_name TEXT,
            input_path TEXT,
            input_type TEXT,
            total_packages INTEGER,
            total_cves INTEGER,
            critical_count INTEGER,
            high_count INTEGER,
            medium_count INTEGER,
            low_count INTEGER,
            risk_score REAL,
            report_path TEXT
        )
        """
    )
    conn.commit()
    conn.close()


def record_misra_run(
    summary: Dict[str, Any],
    source_path: str,
    target_standard: str,
    report_path: str,
) -> None:
    """Persist one MISRA analysis run. Failures are logged, never raised."""
    try:
        init_history_db()
        now = time.time()
        conn = _connect()
        conn.execute(
            """
            INSERT INTO misra_history (
                timestamp, datetime, source_path, target_standard,
                total_files, total_violations, mandatory_count,
                required_count, advisory_count, false_positives_count, report_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                source_path,
                target_standard,
                int(summary.get("total_files", 0)),
                int(summary.get("total_violations", 0)),
                int(summary.get("mandatory_count", 0)),
                int(summary.get("required_count", 0)),
                int(summary.get("advisory_count", 0)),
                int(summary.get("false_positives_count", 0)),
                report_path,
            ),
        )
        conn.commit()
        conn.close()
        logger.info("Recorded MISRA run into history DB.")
    except Exception as e:
        logger.error(f"Failed to record MISRA run: {e}")


def record_sca_run(
    summary: Dict[str, Any],
    input_path: str,
    input_type: str,
    analysis_name: str,
    report_path: str,
) -> None:
    """Persist one SCA analysis run. Failures are logged, never raised."""
    try:
        init_history_db()
        now = time.time()
        conn = _connect()
        conn.execute(
            """
            INSERT INTO sca_history (
                timestamp, datetime, analysis_name, input_path, input_type,
                total_packages, total_cves, critical_count, high_count,
                medium_count, low_count, risk_score, report_path
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                now,
                time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)),
                analysis_name,
                input_path,
                input_type,
                int(summary.get("total_packages", 0)),
                int(summary.get("total_cves", 0)),
                int(summary.get("critical_count", 0)),
                int(summary.get("high_count", 0)),
                int(summary.get("medium_count", 0)),
                int(summary.get("low_count", 0)),
                float(summary.get("risk_score", 0.0)),
                report_path,
            ),
        )
        conn.commit()
        conn.close()
        logger.info("Recorded SCA run into history DB.")
    except Exception as e:
        logger.error(f"Failed to record SCA run: {e}")


def get_misra_history(limit: int = 100) -> List[Dict[str, Any]]:
    """Return MISRA runs, oldest→newest (chronological for trend charts)."""
    return _fetch("misra_history", limit)


def get_sca_history(limit: int = 100) -> List[Dict[str, Any]]:
    """Return SCA runs, oldest→newest (chronological for trend charts)."""
    return _fetch("sca_history", limit)


def _fetch(table: str, limit: int) -> List[Dict[str, Any]]:
    try:
        init_history_db()
        conn = _connect()
        # Most recent `limit` rows, then re-ordered chronologically.
        rows = conn.execute(
            f"SELECT * FROM (SELECT * FROM {table} ORDER BY id DESC LIMIT ?) "
            f"ORDER BY id ASC",
            (limit,),
        ).fetchall()
        conn.close()
        return [dict(r) for r in rows]
    except Exception as e:
        logger.error(f"Failed to fetch history from {table}: {e}")
        return []
