"""prover_guard.autosar_report -- AUTOSAR C++14 compliance reports (4 kinds).

The four AUTOSAR_* catalog entries classified as spec-compliance in
rte_matrix.py (AUTOSAR_USE / AUTOSAR_IMPL / AUTOSAR_NOIMPL /
AUTOSAR_COMPLIANCE) are compliance REPORTS, not abstract-interpretation
checks: the interval engine judges check sites (zdv, ovfl, niv, ...), not
coding guidelines.  These generators aggregate engine verdicts against the
vendored AUTOSAR C++14 catalog (common.misra_catalog.list_rules("autosar")).

Honesty contract
  * KIND_TO_AUTOSAR below is a static CONFIGURATION TABLE declared at
    module scope.  Each entry maps one engine check kind to the AUTOSAR
    rule ids whose subject the check actually judges, and carries a
    rationale note saying how tight the match is ("exact" vs
    "source-family"/"construction-family" vs "broader rule").
  * Only rule ids present in the real catalog are referenced.  The report
    functions re-validate every mapped id against the catalog passed in;
    any id the catalog does not carry is dropped AND reported in
    ``dropped_rule_ids`` instead of hidden.
  * Kinds without a defensible rule counterpart (IEEE-754 float checks,
    pointer checks, concurrency, assert, termination, function-return)
    stay unmapped -- see the _UNMAPPED note below.  A small report is the
    honest result; it is never inflated to look more complete.
  * Verdict colors aggregate violation-dominating: red/orange -> violated,
    green -> compliant, gray -> unproven (neither), any other color ->
    unknown bucket.  A rule covered by several kinds is violated if ANY
    covering verdict is red/orange; gray beats green (an unproven
    occurrence means the rule is not proven compliant).
  * ``location`` on a verdict is ignored at rule-bucket level (buckets are
    per rule id, not per site).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Mapping, Sequence, Set, Tuple

__all__ = [
    "KIND_TO_AUTOSAR",
    "NOIMPL_NOTE",
    "HONESTY_NOTE",
    "mapping_table",
    "autosar_impl",
    "autosar_noimpl",
    "autosar_use",
    "autosar_compliance",
]

# ---------------------------------------------------------------------------
# configuration table: engine check kind -> AUTOSAR C++14 rules it judges
# ---------------------------------------------------------------------------

KIND_TO_AUTOSAR: Dict[str, Dict[str, Any]] = {
    "zdv": {
        "rules": ["A5-6-1"],
        "note": ("exact: A5-6-1 forbids a zero right-hand operand on integer "
                 "division/remainder; the ZDV check judges exactly that "
                 "property at runtime (red = some path divides by zero)."),
    },
    "shf": {
        "rules": ["M5-8-1"],
        "note": ("exact: M5-8-1 requires the shift right-hand operand to lie "
                 "in [0, width-1]; the SHF check judges exactly that range "
                 "property."),
    },
    "obai": {
        "rules": ["A5-2-5"],
        "note": ("exact: A5-2-5 forbids accessing an array or container "
                 "beyond its range; the OBAI check judges out-of-bounds "
                 "array indexing."),
    },
    "ovfl": {
        "rules": ["A4-7-1"],
        "note": ("source-family: A4-7-1 forbids integer expressions leading "
                 "to data loss; a signed overflow (OVFL) is exactly such a "
                 "loss.  The rule is broader than the check (it also covers "
                 "lossy truncation conversions)."),
    },
    "niv": {
        "rules": ["M5-0-4", "M5-0-9"],
        "note": ("source-family: M5-0-4 / M5-0-9 forbid implicit/explicit "
                 "integral conversions changing signedness -- the classic "
                 "source of the out-of-range values the NIV check flags.  "
                 "The check is broader (any out-of-range conversion)."),
    },
    "nivl": {
        "rules": ["M5-0-6", "A4-7-1"],
        "note": ("source-family: M5-0-6 forbids implicit size-reducing "
                 "conversions (information loss = what NIVL flags) and "
                 "A4-7-1 forbids integer data loss through lossy "
                 "expressions."),
    },
    "abs_addr": {
        "rules": ["M5-2-8", "M5-2-9"],
        "note": ("construction-family: absolute-addressed memory (ABS_ADDR) "
                 "is built through integer->pointer conversions (M5-2-8 "
                 "forbids) or pointer->integral casts (M5-2-9 forbids); the "
                 "rules forbid a superset of the flagged patterns."),
    },
    "unr": {
        "rules": ["M0-1-1", "M0-1-9"],
        "note": ("exact + family: M0-1-1 forbids unreachable code (the UNR "
                 "check judges exactly that); M0-1-9 forbids the broader "
                 "dead-code family of which UNR flags are a subset."),
    },
    "auto_fnc": {
        "rules": ["M0-1-10"],
        "note": ("exact: M0-1-10 requires every defined function to be "
                 "called at least once; the FNC (function-not-called) check "
                 "judges exactly that property."),
    },
}

# Kinds deliberately left unmapped -- no catalog rule whose subject the
# check judges, and fabricating one would over-claim:
#   unfl / subnormal / invalid_float_op / pow / frv / irv : IEEE-754 float
#     value behaviour; A0-4-1 is about the toolchain implementation
#     complying with IEEE 754, not about algorithm values, so it is NOT a
#     defensible target.
#   nip / idp / std_lib / cor / assert : dereference validity, library-use
#     validity, concurrent corruption and assert() truth have no AUTOSAR
#     C++14 rule whose subject they judge.
#   auto_ntc / auto_ntl / auto_k_ntc / auto_fnr : loop-termination proof and
#     function-return proof are structural analysis, not M6-5-x/A15-x style
#     conformance.

NOIMPL_NOTE = ("도구가 아직 판정 커버하지 않는 룰 — NOIMPL 리포트: catalog "
               "rules no engine judgment kind covers in this run.  Absence "
               "of coverage is NOT evidence of non-compliance.")

HONESTY_NOTE = (
    "KIND_TO_AUTOSAR is a static configuration table declared at module "
    "scope; every kind entry carries a rationale note ('exact' / "
    "'source-family' / 'construction-family'), only rule ids verified "
    "present in the AUTOSAR catalog are referenced (others are dropped and "
    "reported), kinds without a defensible counterpart stay unmapped, and "
    "compliance_pct uses the FULL catalog as denominator (compliant rules "
    "/ total catalog rules).  A small report is the honest result -- never "
    "inflated."
)

# ---------------------------------------------------------------------------
# internal helpers
# ---------------------------------------------------------------------------

_VIOLATION_RANK = 3      # red / orange
_UNKNOWN_RANK = 2        # any non-standard color
_GRAY_RANK = 1           # gray = unproven
_COMPLIANT_RANK = 0      # green

_RANK_STATUS = {
    _VIOLATION_RANK: "violated",
    _UNKNOWN_RANK: "unknown",
    _GRAY_RANK: "gray",
    _COMPLIANT_RANK: "compliant",
}


def _field(obj: Any, name: str) -> Any:
    """Read ``name`` from a verdict dict (or a CheckVerdict-like object)."""
    if isinstance(obj, Mapping):
        return obj.get(name)
    return getattr(obj, name, None)


def _catalog_ids(autosar_rules: Iterable[Any]) -> Set[str]:
    """Rule-id set from list_rules('autosar') rows (or bare id strings)."""
    ids: Set[str] = set()
    for r in autosar_rules or ():
        rid = r.get("id") if isinstance(r, Mapping) else r
        if rid:
            ids.add(str(rid))
    return ids


def _color_rank(color: str) -> int:
    if color in ("red", "orange"):
        return _VIOLATION_RANK
    if color == "green":
        return _COMPLIANT_RANK
    if color == "gray":
        return _GRAY_RANK
    return _UNKNOWN_RANK


def _aggregate(verdicts: Iterable[Any], catalog_ids: Set[str]) -> Dict[str, Any]:
    """Aggregate verdicts into per-rule status ranks.

    Returns covered kinds (violation-dominating colors), unmapped kinds,
    per-rule worst rank and any mapped rule ids the catalog does not carry.
    """
    kind_colors: Dict[str, str] = {}
    unmapped: Set[str] = set()
    for v in verdicts or ():
        kind = str(_field(v, "kind") or "")
        color = str(_field(v, "color") or "").lower()
        if not kind:
            continue
        prev = kind_colors.get(kind)
        if prev is None or _color_rank(color) > _color_rank(prev):
            kind_colors[kind] = color
        if kind not in KIND_TO_AUTOSAR:
            unmapped.add(kind)

    rule_status: Dict[str, int] = {}
    dropped: Set[str] = set()
    covered: Set[str] = set()
    for kind, color in kind_colors.items():
        entry = KIND_TO_AUTOSAR.get(kind)
        if entry is None:
            continue
        rank = _color_rank(color)
        hit = False
        for rid in entry["rules"]:
            if rid not in catalog_ids:
                dropped.add(rid)
                continue
            hit = True
            rule_status[rid] = max(rule_status.get(rid, rank), rank)
        if hit:
            covered.add(kind)

    return {
        "kind_colors": {k: kind_colors[k] for k in sorted(kind_colors)
                        if k in KIND_TO_AUTOSAR},
        "covered_kinds": sorted(covered),
        "unmapped_kinds": sorted(unmapped),
        "rule_status": rule_status,
        "dropped_rule_ids": sorted(dropped),
    }


# ---------------------------------------------------------------------------
# AUTOSAR_IMPL
# ---------------------------------------------------------------------------

def autosar_impl(verdicts: Iterable[Any], autosar_rules: Iterable[Any]) -> Dict[str, Any]:
    """AUTOSAR_IMPL report.

    Rules of the catalog the engine's verdict-covered check kinds map to
    (via KIND_TO_AUTOSAR).  Any verdict color counts as coverage -- a gray
    verdict still proves the tool examines that property.

    verdicts: engine judgments [{kind, color, location}]; autosar_rules:
    rows from common.misra_catalog.list_rules("autosar").
    """
    catalog_ids = _catalog_ids(autosar_rules)
    agg = _aggregate(verdicts, catalog_ids)
    return {
        "schema": "autosar-impl-v1",
        "implemented_rules": sorted(agg["rule_status"]),
        "covered_kinds": agg["covered_kinds"],
        "unmapped_kinds": agg["unmapped_kinds"],
        "dropped_rule_ids": agg["dropped_rule_ids"],
        "total_catalog": len(catalog_ids),
    }


# ---------------------------------------------------------------------------
# AUTOSAR_NOIMPL
# ---------------------------------------------------------------------------

def _implemented_ids(mapping: Any) -> Tuple[List[str], str]:
    """Covered rule ids from an impl report, a use report, an id collection,
    or the KIND_TO_AUTOSAR kind table (configured coverage)."""
    if isinstance(mapping, Mapping):
        for key, source in (("implemented_rules", "impl_report"),
                            ("used_rules", "use_report")):
            if key in mapping:
                ids = mapping.get(key) or []
                return [str(r) for r in ids], source
        out: List[str] = []
        for entry in mapping.values():
            rules = entry.get("rules") if isinstance(entry, Mapping) else entry
            if isinstance(rules, (list, tuple, set, frozenset)):
                out.extend(str(r) for r in rules)
            elif isinstance(rules, str):
                out.append(rules)
        return out, "kind_table"
    if isinstance(mapping, str):
        return [mapping], "id_collection"
    return [str(r) for r in (mapping or ())], "id_collection"


def autosar_noimpl(autosar_rules: Iterable[Any], mapping: Any) -> Dict[str, Any]:
    """AUTOSAR_NOIMPL report.

    Catalog rules no engine judgment covers in this run:
    total_catalog - |implemented rules|.

    mapping accepts (a) the AUTOSAR_IMPL report dict, (b) the AUTOSAR_USE
    report dict (used rules count as covered), (c) an iterable of
    implemented rule ids, or (d) the KIND_TO_AUTOSAR kind table itself
    (all configured rules count as tool coverage).
    """
    catalog_ids = _catalog_ids(autosar_rules)
    ids, source = _implemented_ids(mapping)
    covered = len(set(ids) & catalog_ids)
    return {
        "schema": "autosar-noimpl-v1",
        "not_implemented_rules": len(catalog_ids) - covered,
        "implemented_rules": covered,
        "total_catalog": len(catalog_ids),
        "mapping_source": source,
        "note": NOIMPL_NOTE,
    }


# ---------------------------------------------------------------------------
# AUTOSAR_USE
# ---------------------------------------------------------------------------

def autosar_use(verdicts: Iterable[Any], autosar_rules: Iterable[Any]) -> Dict[str, Any]:
    """AUTOSAR_USE report.

    Rules exercised by this run's verdicts bucketed by color:
    green -> compliant ("준수 사용"), red/orange -> violated, gray ->
    unproven, other colors -> unknown.  A rule shared by several kinds is
    violated if ANY covering verdict is red/orange; gray beats green.
    """
    catalog_ids = _catalog_ids(autosar_rules)
    agg = _aggregate(verdicts, catalog_ids)
    buckets: Dict[int, List[str]] = {rank: [] for rank in _RANK_STATUS}
    for rid, rank in agg["rule_status"].items():
        buckets[rank].append(rid)
    return {
        "schema": "autosar-use-v1",
        "used_rules": sorted(agg["rule_status"]),
        "violated_rules": sorted(buckets[_VIOLATION_RANK]),
        "unknown_rules": sorted(buckets[_UNKNOWN_RANK]),
        "gray_rules": sorted(buckets[_GRAY_RANK]),
        "compliant_rules": sorted(buckets[_COMPLIANT_RANK]),
        "compliant_count": len(buckets[_COMPLIANT_RANK]),
        "violation_count": len(buckets[_VIOLATION_RANK]),
        "total_catalog": len(catalog_ids),
        "covered_kinds": agg["covered_kinds"],
        "unmapped_kinds": agg["unmapped_kinds"],
        "dropped_rule_ids": agg["dropped_rule_ids"],
    }


# ---------------------------------------------------------------------------
# AUTOSAR_COMPLIANCE
# ---------------------------------------------------------------------------

def autosar_compliance(verdicts: Iterable[Any],
                       autosar_rules: Iterable[Any]) -> Dict[str, Any]:
    """AUTOSAR_COMPLIANCE report: AUTOSAR_USE result + NOIMPL count and the
    honest compliance percentage over the FULL catalog.

    compliance_pct = 100 * compliant_count / total_catalog (0.0 on an empty
    catalog or empty verdict set -- no fabricated coverage).
    """
    use = autosar_use(verdicts, autosar_rules)
    total = use["total_catalog"]
    summary = {
        "used_rules": use["used_rules"],
        "compliant_rules": use["compliant_rules"],
        "violated_rules": use["violated_rules"],
        "gray_rules": use["gray_rules"],
        "unknown_rules": use["unknown_rules"],
        "compliant_count": use["compliant_count"],
        "violation_count": use["violation_count"],
        "not_implemented_rules": total - len(use["used_rules"]),
        "total_catalog": total,
    }
    pct = round(100.0 * use["compliant_count"] / total, 2) if total else 0.0
    return {
        "schema": "autosar-compliance-v1",
        "summary": summary,
        "compliance_pct": pct,
        "honesty": HONESTY_NOTE,
    }


def mapping_table() -> Dict[str, Dict[str, Any]]:
    """Copy of KIND_TO_AUTOSAR (rules + rationale notes) for inspection or
    report embedding -- reading the declared configuration, not the catalog."""
    return {kind: {"rules": list(entry["rules"]), "note": entry["note"]}
            for kind, entry in KIND_TO_AUTOSAR.items()}
