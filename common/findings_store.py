"""
Findings Store (Tier 1-10).
Maintains an SQLite database logging historical analysis findings,
enabling tracking of new, existing, and resolved findings over time.
"""
import os
import sqlite3
import hashlib
import logging
from typing import List, Dict, Any, Tuple

from config import settings

logger = logging.getLogger("FindingsStore")

DB_PATH = os.path.join(settings.TEMP_DIR, "findings_history.db")


def init_db():
    """Initializes the SQLite findings tracking database."""
    os.makedirs(os.path.dirname(DB_PATH), exist_ok=True)
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS historical_findings (
            fingerprint TEXT PRIMARY KEY,
            file TEXT,
            line INTEGER,
            rule_id TEXT,
            description TEXT,
            engine TEXT,
            finding_type TEXT,
            cwe TEXT,
            severity TEXT,
            status TEXT,
            first_seen_run TEXT,
            last_seen_run TEXT
        )
    """)
    cursor.execute("""
        CREATE TABLE IF NOT EXISTS runs (
            run_id TEXT PRIMARY KEY,
            scanned_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )
    """)
    conn.commit()
    conn.close()


def generate_fingerprint(file: str, line: int, rule_id: str, description: str) -> str:
    """Generates a stable unique hash for a finding to track it across runs."""
    norm_file = os.path.basename(file).lower()
    norm_rule = str(rule_id).strip().lower()
    norm_desc = str(description).strip().lower()
    raw = f"{norm_file}:{line}:{norm_rule}:{norm_desc}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def track_findings(run_id: str, current_findings: List[Dict[str, Any]], scanned_files: List[str]) -> List[Dict[str, Any]]:
    """
    Saves and updates findings in the history DB.
    Returns annotated findings with status ('new', 'existing', 'resolved') and is_new boolean.
    """
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Register the run
    cursor.execute("INSERT OR IGNORE INTO runs (run_id) VALUES (?)", (run_id,))
    
    annotated_findings = []
    scanned_basenames = {os.path.basename(f).lower() for f in scanned_files}
    
    # 1. Gather all current fingerprints
    current_fingerprints = {}
    for f in current_findings:
        fp = generate_fingerprint(f["file"], f["line"], f["rule_id"], f["description"])
        current_fingerprints[fp] = f
        
    # 2. Query all existing records in the DB
    cursor.execute("SELECT fingerprint, status, first_seen_run, last_seen_run FROM historical_findings")
    db_records = {row[0]: {"status": row[1], "first_seen": row[2], "last_seen": row[3]} for row in cursor.fetchall()}
    
    # 3. Insert or Update current findings
    for fp, f in current_fingerprints.items():
        is_new = True
        status = "new"
        first_seen = run_id
        
        if fp in db_records:
            is_new = False
            status = "existing"
            first_seen = db_records[fp]["first_seen"]
            
            cursor.execute(
                "UPDATE historical_findings SET status = ?, last_seen_run = ? WHERE fingerprint = ?",
                ("existing", run_id, fp)
            )
        else:
            cursor.execute(
                "INSERT INTO historical_findings VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (fp, f["file"], f["line"], f["rule_id"], f["description"], f["engine"],
                 f.get("finding_type", "misra"), f.get("cwe"), f.get("severity"), "new", run_id, run_id)
            )
            
        annotated = dict(f)
        annotated["is_new"] = is_new
        annotated["status"] = status
        annotated["first_seen"] = first_seen
        annotated["last_seen"] = run_id
        annotated_findings.append(annotated)
        
    # 4. Identify resolved findings
    for fp, record in db_records.items():
        if fp not in current_fingerprints:
            cursor.execute("SELECT file, line, rule_id, description, engine, finding_type, cwe, severity FROM historical_findings WHERE fingerprint = ?", (fp,))
            row = cursor.fetchone()
            if row:
                hist_file, line, rule_id, desc, engine, f_type, cwe, sev = row
                if os.path.basename(hist_file).lower() in scanned_basenames:
                    cursor.execute("UPDATE historical_findings SET status = ? WHERE fingerprint = ?", ("resolved", fp))
                    
                    resolved_finding = {
                        "file": hist_file,
                        "line": line,
                        "rule_id": rule_id,
                        "description": desc,
                        "engine": engine,
                        "finding_type": f_type,
                        "cwe": cwe,
                        "severity": sev,
                        "is_new": False,
                        "status": "resolved",
                        "first_seen": record["first_seen"],
                        "last_seen": record["last_seen"]
                    }
                    annotated_findings.append(resolved_finding)
                    
    conn.commit()
    conn.close()
    
    return annotated_findings


def get_trend_history() -> List[Dict[str, Any]]:
    """Returns a list of trend history statistics per run."""
    init_db()
    conn = sqlite3.connect(DB_PATH)
    cursor = conn.cursor()
    
    # Query distinct runs from the runs table
    cursor.execute("SELECT run_id FROM runs ORDER BY scanned_at ASC")
    runs = [row[0] for row in cursor.fetchall()]
    
    history = []
    for r in runs:
        # New findings introduced in this run
        cursor.execute("SELECT COUNT(*) FROM historical_findings WHERE first_seen_run = ?", (r,))
        new_cnt = cursor.fetchone()[0]
        
        # Existing active findings in this run (first_seen before r, last_seen >= r)
        cursor.execute("""
            SELECT COUNT(*) FROM historical_findings 
            WHERE first_seen_run < ? AND last_seen_run >= ?
        """, (r, r))
        exist_cnt = cursor.fetchone()[0]
        
        # Resolved findings prior to or at this run
        cursor.execute("SELECT COUNT(*) FROM historical_findings WHERE status = 'resolved' AND last_seen_run < ?", (r,))
        res_cnt = cursor.fetchone()[0]
        
        history.append({
            "run_id": r,
            "new": new_cnt,
            "existing": exist_cnt,
            "resolved": res_cnt,
            "total": new_cnt + exist_cnt
        })
        
    conn.close()
    return history
