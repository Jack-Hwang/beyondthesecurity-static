"""
CWE catalog — Top 25 ranking + CERT C secure-coding cross-reference.

Enriches security findings (from clang-sa/flawfinder/semgrep/CodeChecker) with:
  - human-readable CWE name,
  - 2023 CWE Top 25 rank (if applicable) — drives security prioritization,
  - the corresponding CERT C rule id — bridges to that secure-coding standard.

Small curated map focused on the C/C++ weakness classes these engines emit.
"""
from typing import Any, Dict, Optional

# cwe -> {name, top25_rank (0=not in top25), cert_c}
CWE_CATALOG: Dict[str, Dict[str, Any]] = {
    "CWE-787": {"name": "Out-of-bounds Write", "top25_rank": 1, "cert_c": "ARR30-C"},
    "CWE-125": {"name": "Out-of-bounds Read", "top25_rank": 7, "cert_c": "ARR30-C"},
    "CWE-20":  {"name": "Improper Input Validation", "top25_rank": 6, "cert_c": "ERR34-C"},
    "CWE-416": {"name": "Use After Free", "top25_rank": 4, "cert_c": "MEM30-C"},
    "CWE-476": {"name": "NULL Pointer Dereference", "top25_rank": 12, "cert_c": "EXP34-C"},
    "CWE-190": {"name": "Integer Overflow or Wraparound", "top25_rank": 14, "cert_c": "INT30-C"},
    "CWE-78":  {"name": "OS Command Injection", "top25_rank": 5, "cert_c": "ENV33-C"},
    "CWE-77":  {"name": "Command Injection", "top25_rank": 16, "cert_c": "ENV33-C"},
    "CWE-89":  {"name": "SQL Injection", "top25_rank": 3, "cert_c": "STR02-C"},
    "CWE-119": {"name": "Improper Restriction of Memory Buffer", "top25_rank": 17, "cert_c": "ARR38-C"},
    "CWE-120": {"name": "Buffer Copy without Size Check (Classic Overflow)", "top25_rank": 0, "cert_c": "STR31-C"},
    "CWE-134": {"name": "Uncontrolled Format String", "top25_rank": 0, "cert_c": "FIO30-C"},
    "CWE-131": {"name": "Incorrect Calculation of Buffer Size", "top25_rank": 0, "cert_c": "MEM35-C"},
    "CWE-369": {"name": "Divide By Zero", "top25_rank": 0, "cert_c": "INT33-C"},
    "CWE-401": {"name": "Missing Release of Memory (Leak)", "top25_rank": 0, "cert_c": "MEM31-C"},
    "CWE-457": {"name": "Use of Uninitialized Variable", "top25_rank": 0, "cert_c": "EXP33-C"},
    "CWE-563": {"name": "Assignment to Variable without Use (Dead Store)", "top25_rank": 0, "cert_c": "MSC13-C"},
    "CWE-676": {"name": "Use of Potentially Dangerous Function", "top25_rank": 0, "cert_c": "MSC24-C"},
    "CWE-758": {"name": "Reliance on Undefined Behavior", "top25_rank": 0, "cert_c": "MSC15-C"},
    "CWE-362": {"name": "Race Condition", "top25_rank": 21, "cert_c": "CON43-C"},
    "CWE-662": {"name": "Improper Synchronization", "top25_rank": 0,
                "cert_c": "CON44-C"},
}


def enrich(cwe: Optional[str]) -> Dict[str, Any]:
    """Return catalog info for a CWE id (empty dict if unknown/None)."""
    if not cwe:
        return {}
    return CWE_CATALOG.get(cwe.strip().upper(), {})


def is_top25(cwe: Optional[str]) -> bool:
    info = enrich(cwe)
    return bool(info.get("top25_rank"))


def annotate_violation(v: Any) -> Any:
    """Stamp CWE name / Top25 / CERT C onto a finding's security_category in-place."""
    info = enrich(getattr(v, "cwe", None))
    if not info:
        return v
    parts = [info["name"]]
    if info.get("top25_rank"):
        parts.append(f"CWE Top25 #{info['top25_rank']}")
    if info.get("cert_c"):
        parts.append(f"CERT {info['cert_c']}")
    v.security_category = " | ".join(parts)
    return v


# ---------------------------------------------------------------------------
# Year-tagged Top-25 ranks (IMPL step [9].5: rule catalogs carry top25:2025).
# Single source of truth is common/cwe_top25.py (published MITRE lists);
# this module derives per-year rank tags from it lazily so standalone users
# of the catalog (integration tooling) still work without it (honest
# degradation: no year tags, legacy 2023 top25_rank untouched).
_TOP25_YEARS_CACHE: Optional[Dict[int, Dict[str, int]]] = None


def _top25_year_maps() -> Dict[int, Dict[str, int]]:
    """{year: {cwe_id: rank}} from the published MITRE lists (lazy, cached)."""
    global _TOP25_YEARS_CACHE
    if _TOP25_YEARS_CACHE is None:
        maps: Dict[int, Dict[str, int]] = {}
        try:
            from common.cwe_top25 import TOP25_LISTS
            for year, entries in TOP25_LISTS.items():
                maps[int(year)] = {e["cwe_id"]: int(e["rank"]) for e in entries}
        except Exception:            # pragma: no cover - standalone fallback
            maps = {}
        _TOP25_YEARS_CACHE = maps
    return _TOP25_YEARS_CACHE


def top25_years(cwe: Optional[str]) -> Dict[str, int]:
    """Which published Top-25 lists contain *cwe*: {"2024": 10, "2025": 13}."""
    if not cwe:
        return {}
    cwe_id = cwe.strip().upper()
    out: Dict[str, int] = {}
    for year, mapping in _top25_year_maps().items():
        rank = mapping.get(cwe_id)
        if rank:
            out[str(year)] = rank
    return out


def is_top25_year(cwe: Optional[str], year: int) -> bool:
    """Is *cwe* on the published Top-25 list for *year*?"""
    return str(year) in top25_years(cwe)
