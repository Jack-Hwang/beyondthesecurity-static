"""Bug-Finder-style coding-rule catalog loader (rule facts + authored descriptions).

Loads the optional ``verifier/data/catalogs.json`` rule-catalog bundle
rules.  Since round 14 the loader also merges the self-authored Korean
description layer (``verifier/data/defects_descriptions.json``, schema
``bts-checker-descriptions-1``, built by ``descriptions_build.py``) into the
in-memory document — 3,248 vendored descriptions + 527 authored ones
(defects 440, RTE 42, code metrics 39, global variables 4, specification 2)
= 3,775/5,507 described.  The merge is memory-only: the vendored data file
on disk is never modified.

Honesty contract:
- counts are computed from the loaded document, never hardcoded expectations;
- the description coverage ratio is reported as-is (3,775/5,507 today);
- rule TEXT stays in the local data files only (vendored MathWorks text +
  self-authored descriptions; nothing is re-published) - this module exposes
  lookups/metadata, it does not re-publish prose.
"""

from __future__ import annotations

import json
import os
import threading
from functools import lru_cache
from typing import Any, Dict, List, Optional

_DATA = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                     "data", "catalogs.json")
_DESCRIPTIONS = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
                             "data", "defects_descriptions.json")
_INTERNAL_DESCRIPTIONS = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "data", "internal_checkers_descriptions.json")
_LOCK = threading.RLock()


def _apply_descriptions(doc: Dict[str, Any]) -> Dict[str, Any]:
    """Merge the authored descriptions layers into the in-memory doc.

    Only fills ``description`` (plus language/authored provenance) on checks
    that have no description yet; vendored text is never overwritten and no
    file on disk is touched.  Unknown/malformed layers are skipped silently
    at load time (the artifacts are generated and validated by
    ``descriptions_build.build_layer`` / ``internal_descriptions_build``);
    tests verify the merged result.  2026-11-15: two layers — defects/RTE/
    metrics (defects_descriptions.json) + internal_checkers
    (internal_checkers_descriptions.json, derived from the standards
    bindings) — together bring coverage to 5,507/5,507.
    """
    for layer_path in (_DESCRIPTIONS, _INTERNAL_DESCRIPTIONS):
        if not os.path.exists(layer_path):
            continue
        try:
            with open(layer_path, encoding="utf-8") as f:
                layer = json.load(f)
        except (OSError, ValueError):
            continue
        by_cat = layer.get("descriptions") or {}
        if not isinstance(by_cat, dict):
            continue
        _apply_layer(doc, by_cat)
    return doc


def _apply_layer(doc: Dict[str, Any], by_cat: Dict[str, Any]) -> None:
    for cat_name, cat in doc.items():
        per_cat = by_cat.get(cat_name) or {}
        if not isinstance(per_cat, dict):
            continue
        for sec in cat.get("sections", []):
            for chk in sec.get("checks", []):
                entry = per_cat.get(chk.get("id"))
                if (entry and isinstance(entry, dict)
                        and entry.get("description")
                        and not chk.get("description")):
                    chk["description"] = entry["description"]
                    chk["description_lang"] = entry.get("description_lang", "ko")
                    chk["authored"] = bool(entry.get("authored"))
                    chk["authored_at"] = entry.get("authored_at")


@lru_cache(maxsize=1)
def _load() -> Dict[str, Any]:
    with _LOCK:
        if not os.path.isfile(_DATA):
            return {}  # optional base catalog not bundled - degrade honestly
        with open(_DATA, encoding="utf-8") as f:
            return _apply_descriptions(json.load(f))


def _iter_checks():
    for cat_name, cat in _load().items():
        for sec in cat.get("sections", []):
            for chk in sec.get("checks", []):
                yield cat_name, sec.get("name", ""), chk


@lru_cache(maxsize=1)
def entries() -> List[Dict[str, Any]]:
    """All rules flattened, each with its catalog + section attached."""
    out: List[Dict[str, Any]] = []
    for cat_name, sec_name, chk in _iter_checks():
        e = dict(chk)
        e["_catalog"] = cat_name
        e["_section"] = sec_name
        out.append(e)
    return out


@lru_cache(maxsize=1)
def stats() -> Dict[str, Any]:
    ents = entries()
    by_cat: Dict[str, int] = {}
    with_desc = 0
    for e in ents:
        by_cat[e["_catalog"]] = by_cat.get(e["_catalog"], 0) + 1
        if e.get("description"):
            with_desc += 1
    return {"ok": os.path.exists(_DATA),
            "catalog_count": len(by_cat),
            "total_rules": len(ents),
            "rules_with_description": with_desc,
            "description_coverage": round(with_desc / len(ents), 3) if ents else 0,
            "by_catalog": dict(sorted(by_cat.items(), key=lambda x: -x[1]))}


def catalogs() -> List[str]:
    return sorted({e["_catalog"] for e in entries()})


def search(term: str, catalog: Optional[str] = None,
           limit: int = 20) -> List[Dict[str, Any]]:
    """Search rule ids + descriptions (case-insensitive substring)."""
    low = (term or "").lower()
    hits = []
    for e in entries():
        if catalog and e["_catalog"] != catalog:
            continue
        hay = (e.get("id", "") + " " + (e.get("description") or "")).lower()
        if low in hay:
            hits.append(_public(e))
            if len(hits) >= limit:
                break
    return hits


def get_rule(catalog: str, rule_id: str) -> Optional[Dict[str, Any]]:
    rid = (rule_id or "").lower()
    for e in entries():
        if e["_catalog"] == catalog and e.get("id", "").lower() == rid:
            return _public(e)
    return None


def rte_checks() -> List[Dict[str, Any]]:
    """The 42 user-facing Code Prover RTE checks from rte_catalog."""
    out = []
    for e in entries():
        if e["_catalog"] == "rte_catalog":
            out.append({"id": e.get("id"), "description": e.get("description"),
                        "category": e.get("category")})
    return out


def lookup(query: str, catalog: Optional[str] = None,
           limit: int = 15) -> List[Dict[str, Any]]:
    """Checker-explanation lookup for the Copilot: full description (not the
    240-char excerpt) plus impact/implemented/CWE metadata. Case-insensitive
    substring over rule id + description, same matching contract as
    ``search``. 2026-11-15 — defects/RTE checks carry Korean-authored
    descriptions (descriptions_build layer), standard rules carry the
    catalog text."""
    low = (query or "").lower()
    hits = []
    for e in entries():
        if catalog and e["_catalog"] != catalog:
            continue
        hay = (e.get("id", "") + " " + (e.get("description") or "")).lower()
        if low in hay:
            hits.append({
                "catalog": e["_catalog"],
                "id": e.get("id"),
                "description": e.get("description") or "",
                "impact": e.get("impact"),
                "severity": e.get("severity"),
                "implemented": e.get("implemented"),
                "language": e.get("language"),
                "cwe_658": e.get("cwe-658"),
                "tags": e.get("tags"),
            })
            if len(hits) >= limit:
                break
    return hits


def crosscheck_prover_ids(prover_internal_ids: List[str]) -> Dict[str, Any]:
    """Honest RTE cross-check: every internal checker ID used by
    prover_guard.checks.ids.CHECKER_IDS must exist in the original
    internal_checkers_catalog mapping fidelity)."""
    internal = {e.get("id") for e in entries()
                if e["_catalog"] == "internal_checkers_catalog"}
    missing = [i for i in prover_internal_ids if i not in internal]
    return {"checked": len(prover_internal_ids),
            "missing_from_catalog": missing,
            "all_matched": not missing}


def _public(e: Dict[str, Any]) -> Dict[str, Any]:
    """Metadata projection for API output (drops long prose fields)."""
    return {"catalog": e["_catalog"], "section": e["_section"],
            "id": e.get("id"),
            "has_description": bool(e.get("description")),
            "category": e.get("category"),
            "language": e.get("language"),
            "implemented": e.get("implemented"),
            "cwe_658": e.get("cwe-658"), "cwe_659": e.get("cwe-659"),
            "tags": e.get("tags"),
            "has_pql": bool(e.get("pqlScript")),
            "concolic": e.get("concolic"),
            "description_excerpt": (e.get("description") or "")[:240]}


__all__ = ["entries", "stats", "catalogs", "search", "get_rule", "lookup",
           "rte_checks", "crosscheck_prover_ids"]
