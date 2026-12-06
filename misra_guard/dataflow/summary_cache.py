"""Thread-safe bounded cache for interprocedural function summaries.

Invalidation is dependency aware: when a function body/signature changes, that
function and every transitive caller are invalidated while unrelated summaries remain
reusable.  Cache keys include the analysis namespace and deterministic function hash.
"""
from __future__ import annotations

import hashlib
import json
import logging
import os
import sqlite3
import threading
import time
from collections import OrderedDict, defaultdict
from typing import Any, Dict, Optional, Set, Tuple


logger = logging.getLogger("MisraSummaryCache")
_SCHEMA_VERSION = 1


class FunctionSummaryCache:
    def __init__(self, max_entries: int = 2048, db_path: Optional[str] = None):
        self.max_entries = max(32, int(max_entries))
        self.db_path = os.path.abspath(db_path) if db_path else None
        self._lock = threading.RLock()
        self._entries: "OrderedDict[Tuple[str, str, str], Dict[str, Any]]" = OrderedDict()
        self._fingerprints: Dict[str, Dict[str, str]] = {}
        self._current: Dict[str, Dict[str, str]] = {}
        self._reverse_dependencies: Dict[str, Dict[str, Set[str]]] = {}
        if self.db_path:
            try:
                self._init_db()
            except (OSError, sqlite3.Error) as exc:
                # Analysis must remain available if a read-only filesystem or a
                # damaged cache prevents persistence.  The bounded memory tier still
                # works and the capability report can expose zero cross-process hits.
                logger.warning("Persistent summary cache disabled: %s", exc)
                self.db_path = None

    def _connect(self) -> sqlite3.Connection:
        if not self.db_path:
            raise RuntimeError("persistent cache is disabled")
        return sqlite3.connect(self.db_path, timeout=5.0)

    def _init_db(self) -> None:
        assert self.db_path is not None
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        with self._connect() as conn:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("""
                CREATE TABLE IF NOT EXISTS summary_entry (
                    namespace TEXT NOT NULL,
                    function TEXT NOT NULL,
                    fingerprint TEXT NOT NULL,
                    summary_json TEXT NOT NULL,
                    last_access REAL NOT NULL,
                    schema_version INTEGER NOT NULL,
                    PRIMARY KEY (namespace, function, fingerprint)
                )
            """)
            conn.execute("""
                CREATE TABLE IF NOT EXISTS namespace_state (
                    namespace TEXT PRIMARY KEY,
                    fingerprints_json TEXT NOT NULL,
                    reverse_json TEXT NOT NULL,
                    schema_version INTEGER NOT NULL
                )
            """)

    def _load_namespace(self, namespace: str) -> None:
        if namespace in self._fingerprints or not self.db_path:
            return
        try:
            with self._connect() as conn:
                row = conn.execute(
                    "SELECT fingerprints_json, reverse_json, schema_version "
                    "FROM namespace_state WHERE namespace = ?", (namespace,)
                ).fetchone()
            if row and int(row[2]) == _SCHEMA_VERSION:
                fingerprints = json.loads(row[0])
                reverse = json.loads(row[1])
                self._fingerprints[namespace] = {
                    str(name): str(value) for name, value in dict(fingerprints).items()
                }
                self._reverse_dependencies[namespace] = {
                    str(callee): {str(caller) for caller in callers}
                    for callee, callers in dict(reverse).items()
                }
        except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError) as exc:
            logger.warning("Ignoring unreadable function-summary cache state: %s", exc)

    def _persist_state(self, namespace: str) -> None:
        if not self.db_path:
            return
        fingerprints = self._fingerprints.get(namespace, {})
        reverse = self._reverse_dependencies.get(namespace, {})
        try:
            with self._connect() as conn:
                conn.execute(
                    "INSERT OR REPLACE INTO namespace_state "
                    "(namespace, fingerprints_json, reverse_json, schema_version) "
                    "VALUES (?, ?, ?, ?)",
                    (namespace, json.dumps(fingerprints, sort_keys=True, separators=(",", ":")),
                     json.dumps({k: sorted(v) for k, v in reverse.items()}, sort_keys=True,
                                separators=(",", ":")), _SCHEMA_VERSION),
                )
        except (OSError, sqlite3.Error) as exc:
            logger.warning("Could not persist function-summary dependency state: %s", exc)

    @staticmethod
    def fingerprint(function: object) -> str:
        material = "\0".join([
            str(getattr(function, "name", "")),
            ",".join(getattr(function, "params", []) or []),
            json.dumps(getattr(function, "param_decls", {}) or {},
                       sort_keys=True, separators=(",", ":")),
            str(bool(getattr(function, "noexcept", False))),
            str(getattr(function, "template_args", "")),
            str(getattr(function, "constraint", "")),
            str(getattr(function, "start_line", 0)),
            str(getattr(function, "body", "")),
        "interproc-summary-v6-cpp-type-identity",
        ])
        return hashlib.sha256(material.encode("utf-8", "replace")).hexdigest()

    def prepare(self, namespace: str, graph: object) -> Set[str]:
        functions = dict(getattr(graph, "functions", {}))
        current = {name: self.fingerprint(fn) for name, fn in functions.items()}
        with self._lock:
            self._load_namespace(namespace)
            previous = self._fingerprints.get(namespace, {})
            changed = {name for name in set(previous) | set(current)
                       if previous.get(name) != current.get(name)}

            reverse: Dict[str, Set[str]] = defaultdict(set)
            for caller in functions:
                for site in getattr(functions[caller], "calls", []) or []:
                    for callee in graph.resolve(site):
                        if callee in functions:
                            reverse[callee].add(caller)
            # Use both generations.  The previous graph is essential when a callee
            # was deleted or a formerly-resolved indirect edge disappears: that
            # caller is no longer discoverable by walking only the new graph.
            previous_reverse = self._reverse_dependencies.get(namespace, {})
            combined_reverse: Dict[str, Set[str]] = defaultdict(set)
            for dependencies in (previous_reverse, reverse):
                for callee, callers in dependencies.items():
                    combined_reverse[callee].update(callers)
            invalidated = set(changed)
            queue = list(changed)
            while queue:
                callee = queue.pop()
                for caller in combined_reverse.get(callee, set()):
                    if caller not in invalidated:
                        invalidated.add(caller)
                        queue.append(caller)

            for key in list(self._entries):
                ns, name, _fingerprint = key
                if ns == namespace and (name in invalidated or name not in current):
                    self._entries.pop(key, None)
            if self.db_path and invalidated:
                try:
                    with self._connect() as conn:
                        conn.executemany(
                            "DELETE FROM summary_entry WHERE namespace = ? AND function = ?",
                            [(namespace, name) for name in invalidated],
                        )
                except (OSError, sqlite3.Error) as exc:
                    logger.warning("Could not invalidate persistent function summaries: %s", exc)
            self._fingerprints[namespace] = current
            self._current[namespace] = current
            self._reverse_dependencies[namespace] = {
                callee: set(callers) for callee, callers in reverse.items()
            }
            self._persist_state(namespace)
            # A first analysis creates misses; it does not invalidate prior work.
            return invalidated.intersection(previous)

    def get_with_tier(self, namespace: str, function: str) -> Tuple[Dict[str, Any] | None, str]:
        with self._lock:
            fingerprint = self._current.get(namespace, {}).get(function)
            if fingerprint is None:
                return None, "miss"
            key = (namespace, function, fingerprint)
            value = self._entries.get(key)
            if value is not None:
                self._entries.move_to_end(key)
                return dict(value), "memory"
            if self.db_path:
                try:
                    with self._connect() as conn:
                        row = conn.execute(
                            "SELECT summary_json, schema_version FROM summary_entry "
                            "WHERE namespace = ? AND function = ? AND fingerprint = ?",
                            key,
                        ).fetchone()
                        if row and int(row[1]) == _SCHEMA_VERSION:
                            value = json.loads(row[0])
                            conn.execute(
                                "UPDATE summary_entry SET last_access = ? WHERE "
                                "namespace = ? AND function = ? AND fingerprint = ?",
                                (time.time(), *key),
                            )
                            self._entries[key] = dict(value)
                            self._entries.move_to_end(key)
                            self._trim_memory()
                            return dict(value), "persistent"
                except (sqlite3.Error, ValueError, TypeError, json.JSONDecodeError) as exc:
                    logger.warning("Ignoring unreadable cached function summary: %s", exc)
            return None, "miss"

    def get(self, namespace: str, function: str) -> Dict[str, Any] | None:
        value, _tier = self.get_with_tier(namespace, function)
        return value

    def put(self, namespace: str, function: str, summary: Dict[str, Any]) -> None:
        with self._lock:
            fingerprint = self._current.get(namespace, {}).get(function)
            if fingerprint is None:
                return
            key = (namespace, function, fingerprint)
            self._entries[key] = dict(summary)
            self._entries.move_to_end(key)
            self._trim_memory()
            if self.db_path:
                try:
                    payload = json.dumps(summary, sort_keys=True, separators=(",", ":"))
                    with self._connect() as conn:
                        conn.execute(
                            "INSERT OR REPLACE INTO summary_entry "
                            "(namespace, function, fingerprint, summary_json, last_access, "
                            "schema_version) VALUES (?, ?, ?, ?, ?, ?)",
                            (*key, payload, time.time(), _SCHEMA_VERSION),
                        )
                        excess = conn.execute(
                            "SELECT COUNT(*) - ? FROM summary_entry", (self.max_entries,)
                        ).fetchone()[0]
                        if excess > 0:
                            conn.execute(
                                "DELETE FROM summary_entry WHERE rowid IN "
                                "(SELECT rowid FROM summary_entry ORDER BY last_access ASC LIMIT ?)",
                                (excess,),
                            )
                except (OSError, sqlite3.Error, TypeError, ValueError) as exc:
                    logger.warning("Could not persist function summary: %s", exc)

    def _trim_memory(self) -> None:
        while len(self._entries) > self.max_entries:
            self._entries.popitem(last=False)

    def clear(self) -> None:
        with self._lock:
            self._entries.clear()
            self._fingerprints.clear()
            self._current.clear()
            self._reverse_dependencies.clear()
            if self.db_path:
                try:
                    with self._connect() as conn:
                        conn.execute("DELETE FROM summary_entry")
                        conn.execute("DELETE FROM namespace_state")
                except (OSError, sqlite3.Error) as exc:
                    logger.warning("Could not clear persistent function-summary cache: %s", exc)


try:
    from config import settings
    _DEFAULT_DB_PATH = os.path.join(settings.DATA_DIR, "misra_summary_cache.db")
except Exception:  # pragma: no cover - minimal-library fallback
    _DEFAULT_DB_PATH = None

SUMMARY_CACHE = FunctionSummaryCache(db_path=_DEFAULT_DB_PATH)


__all__ = ["FunctionSummaryCache", "SUMMARY_CACHE"]
