"""Cross-standard rule binding index (authored bindings).

Loads ``verifier/data/internal_checker_to_standards.json``: 2,031 rule keys
with 6,110 binding tuples mapping every rule onto related rules in other
standards ([standard_label, rule_id, catalog] - internal 4,819 / defects 931
/ misra_c_2012 250 / rte 68 / misra_cpp_2008 36 / misra_c_2004 6).

This is the reverse index that lets a scan_core / verifier finding cite not
just its own rule but every standard the industry binds it to (1:N), the
same relationship the original engine ships in its own data.
"""

from __future__ import annotations

import json
import os
import threading
from functools import lru_cache
from typing import Any, Dict, List, Optional

_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "data", "internal_checker_to_standards.json")
_LOCK = threading.RLock()


@lru_cache(maxsize=1)
def _load() -> Dict[str, List[List[str]]]:
    with _LOCK:
        if not os.path.isfile(_DATA):
            return {}  # optional bindings not bundled - degrade honestly
        with open(_DATA, encoding="utf-8") as f:
            return json.load(f)


def stats() -> Dict[str, Any]:
    d = _load()
    by_catalog: Dict[str, int] = {}
    tuples = 0
    for v in d.values():
        for t in v:
            tuples += 1
            by_catalog[t[2]] = by_catalog.get(t[2], 0) + 1
    return {"ok": os.path.exists(_DATA),
            "rule_keys": len(d),
            "binding_tuples": tuples,
            "by_catalog": dict(sorted(by_catalog.items(), key=lambda x: -x[1]))}


def bindings_for(rule_id: str) -> List[List[str]]:
    """All cross-standard bindings for one rule id (e.g. "0-1-1")."""
    return list(_load().get(rule_id, []))


def reverse_index(catalog: Optional[str] = None,
                  rule_id: Optional[str] = None) -> Dict[str, List[str]]:
    """catalog->rule -> rule keys that bind to it (optionally filtered)."""
    out: Dict[str, List[str]] = {}
    for key, tuples in _load().items():
        for label, rid, cat in tuples:
            if catalog and cat != catalog:
                continue
            if rule_id and rid != rule_id:
                continue
            out.setdefault(f"{cat}:{rid}", []).append(key)
    return out


def catalogs_summary() -> Dict[str, int]:
    return stats()["by_catalog"]


__all__ = ["stats", "bindings_for", "reverse_index", "catalogs_summary"]
