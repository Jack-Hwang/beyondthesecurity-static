"""
Cross-engine finding de-duplication for MISRA Guard.

The hybrid static-analysis pass runs several engines (cppcheck, clang-tidy, clang
Static Analyzer, the built-in lexical/AST-lite detectors, flawfinder/semgrep) and
they frequently report the SAME defect — e.g. cppcheck and clang-tidy both flag
the same MISRA rule at the same line. A raw union double-counts, inflating the
report and the compliance matrix.

This merges duplicates on (file, line, rule_id) into ONE violation that records
EVERY engine that saw it in `detected_by` — the MISRA analogue of SCA's component/
CVE provenance. Independent agreement by ≥2 engines is a strong signal, so a merged
finding's confidence is bumped (a pattern tool + a path-sensitive tool concurring is
far less likely to be a false positive).

Note: `standard` is intentionally excluded from the key — different engines label
the same finding with different standard strings ("MISRA C:2012" vs "MISRA", or
"CWE" vs "MISRA C++:2023"), which would defeat deduplication if included.

The merged record keeps the richest evidence available (a taint flow, a
cross-standard mapping, or catalog rule_detail) rather than an arbitrary winner.
"""
import os
import logging
from typing import List, Any, Dict, Tuple

logger = logging.getLogger("MisraDedup")

_CONF_RANK = {"low": 0, "medium": 1, "high": 2}
_CONF_NAME = ["low", "medium", "high"]


def _file_key(path: str) -> str:
    """Normalize a file path for dedup keying.

    All engines in static_analyzer_node receive the same absolute `file_path`
    string, so their violations carry identical absolute paths and we can use the
    full normalized form.  A plain basename (no directory separator) is kept as-is
    for hypothetical runners that strip directory info — using the basename avoids
    silently discarding cross-engine merges while still preventing false merges
    between same-named files in *different* directories when at least one engine
    reports the full path.
    """
    if not path:
        return ""
    # Has a directory component → use the absolute normalized form so that
    # src/a/utils.c and src/b/utils.c are never merged by accident.
    if os.path.dirname(path):
        return os.path.normcase(os.path.abspath(path))
    # Bare filename only (no slashes) → basename fallback.
    return os.path.basename(path)


def _key(v: Any) -> Tuple:
    # Do NOT include `standard` in the key: different engines attribute the same
    # finding to different standard labels ("MISRA C:2012" vs "MISRA", "CWE" vs
    # "MISRA C++:2023"), so including it prevents legitimate cross-engine merges.
    # Identity of a finding is (file, line, rule_id) — the winner record keeps
    # whatever `standard` value it carried.
    return (_file_key(getattr(v, "file", "") or ""),
            getattr(v, "line", 0),
            getattr(v, "rule_id", "") or "")


def _richness(v: Any) -> int:
    """How much evidence a finding carries — the richer one wins the merge."""
    score = 0
    if getattr(v, "taint_flow", None):
        score += 4
    if getattr(v, "cross_standard", None):
        score += 2
    if getattr(v, "rule_detail", None):
        score += 1
    if getattr(v, "cwe", None):
        score += 1
    if (getattr(v, "suggested_fix", "") or ""):
        score += 1
    return score


# ---------------------------------------------------------------------------
# Second pass: SEMANTIC merge of weakness (CWE) findings.
#
# The exact (file, line, rule_id) key above cannot merge the same defect when
# every engine names it differently: for `printf(line)` the e2e run of
# 2026-11-16 produced "Rule CWE-134", "CWE-134" and "taint:printf" at one
# location, and `system(line)` came back four times ("Rule CWE-78", "CWE-78",
# "builtin:system", "taint:system").  A defect list that counts one defect four
# times inflates every KPI and forces four triage decisions for one fix.
#
# Merge rule (deliberately conservative): two CWE findings (finding_type security
# or bug - never MISRA coding-standard rules) merge only when
# they sit on the same (file, line) and their CWEs are the same weakness or the
# same weakness *family*:
#   * buffer WRITE   119/120/121/122/787     * buffer READ  125/126/127
#   * resource leak  401/772/404             * hard-coded credential 798/259
#   * 788 (access past buffer end) and 676 (dangerous function) are WILDCARDS:
#     they fold into the buffer finding on that line only when there is exactly
#     one such buffer group - otherwise they stay separate (never guess).
# MISRA/coding-standard findings (no CWE) are never touched.
# Kill switch: ECU_SENTINEL_SEMANTIC_DEDUP=0.
# ---------------------------------------------------------------------------
_FAMILIES = (
    ("FAM:BUF-WRITE", {"CWE-119", "CWE-120", "CWE-121", "CWE-122", "CWE-787"}),
    ("FAM:BUF-READ", {"CWE-125", "CWE-126", "CWE-127"}),
    ("FAM:LEAK", {"CWE-401", "CWE-772", "CWE-404"}),
    ("FAM:CRED", {"CWE-798", "CWE-259"}),
)
_BUF_FAMILIES = ("FAM:BUF-WRITE", "FAM:BUF-READ")
_BUF_WILDCARDS = {"CWE-788", "CWE-676"}
_SEV_RANK = {"critical": 5, "high": 4, "mandatory": 4, "required": 3,
             "medium": 3, "advisory": 2, "low": 2, "info": 1}
# evidence fields back-filled onto the surviving record from its siblings
_FILL_FIELDS = ("taint_flow", "taint_flow_steps", "suggested_fix",
                "original_code", "rationale", "rule_detail", "cross_standard",
                "security_category")


def _canon_cwe(cwe: Any) -> str:
    c = str(cwe or "").strip().upper()
    for fam, members in _FAMILIES:
        if c in members:
            return fam
    return c


def _is_cwe_defect(v: Any) -> bool:
    """A weakness report: it carries a CWE and is not a MISRA coding-standard rule.
    Engines label these "security" (taint/bounds/format...) or "bug" (valueflow,
    range-analysis) - both name the same defect classes, so both take part."""
    return (str(getattr(v, "finding_type", "") or "").lower() != "misra"
            and bool(str(getattr(v, "cwe", "") or "").strip()))


def _semantic_merge(items: List[Any]) -> Tuple[List[Any], int, int]:
    """Returns (merged_items, removed_count, newly_corroborated_count)."""
    # group key -> member indexes (in input order)
    by_loc: Dict[Tuple, Dict[str, List[int]]] = {}
    for i, v in enumerate(items):
        if not _is_cwe_defect(v):
            continue
        loc = (_file_key(getattr(v, "file", "") or ""), getattr(v, "line", 0))
        by_loc.setdefault(loc, {}).setdefault(_canon_cwe(v.cwe), []).append(i)

    groups: List[List[int]] = []
    for per_cwe in by_loc.values():
        buf = [c for c in _BUF_FAMILIES if c in per_cwe]
        for canon, idxs in per_cwe.items():
            if canon in _BUF_WILDCARDS:
                if len(buf) == 1:                 # unambiguous: fold into it
                    per_cwe[buf[0]] = per_cwe[buf[0]] + idxs
                    per_cwe[canon] = []
        for idxs in per_cwe.values():
            if len(idxs) > 1:
                groups.append(sorted(set(idxs)))

    if not groups:
        return items, 0, 0

    drop: set = set()
    corroborated = 0
    for idxs in groups:
        members = [items[i] for i in idxs]
        winner = max(members, key=_richness)
        engines: List[str] = []
        for m in members:
            for e in (getattr(m, "detected_by", None) or [getattr(m, "engine", "")]):
                if e and e not in engines:
                    engines.append(e)
        before = len(getattr(winner, "detected_by", None) or [])
        winner.detected_by = engines
        for fld in _FILL_FIELDS:
            if not getattr(winner, fld, None):
                for m in members:
                    val = getattr(m, fld, None)
                    if val:
                        setattr(winner, fld, val)
                        break
        # keep the strongest severity any engine assigned
        best = max(members, key=lambda m: _SEV_RANK.get(
            str(getattr(m, "severity", "")).lower(), 0))
        if (_SEV_RANK.get(str(best.severity).lower(), 0)
                > _SEV_RANK.get(str(winner.severity).lower(), 0)):
            winner.severity = best.severity
        if len(engines) >= 2 and len(engines) > before:
            corroborated += 1
            base = _CONF_RANK.get((winner.confidence or "medium").lower(), 1)
            winner.confidence = _CONF_NAME[min(2, base + 1)]
        # the survivor sits where the group's first member sat
        first = idxs[0]
        if items[first] is not winner:
            items[first] = winner
        drop.update(i for i in idxs if i != first)

    merged = [v for i, v in enumerate(items) if i not in drop]
    return merged, len(drop), corroborated


def dedup_violations(violations: List[Any]) -> Tuple[List[Any], Dict[str, Any]]:
    """Merge cross-engine duplicates. Returns (deduped, stats)."""
    groups: Dict[Tuple, List[Any]] = {}
    order: List[Tuple] = []
    for v in violations:
        k = _key(v)
        if k not in groups:
            groups[k] = []
            order.append(k)
        groups[k].append(v)

    merged: List[Any] = []
    duplicates_removed = 0
    corroborated = 0
    for k in order:
        grp = groups[k]
        engines = []
        for v in grp:
            for e in (getattr(v, "detected_by", None) or [getattr(v, "engine", "")]):
                if e and e not in engines:
                    engines.append(e)
        # A single-item group has nothing to merge regardless of how many engines
        # are already listed in detected_by (e.g. if the input was pre-merged).
        # Never bump confidence here — corroboration requires ≥2 distinct input
        # findings, not a finding that already carries a multi-engine label.
        if len(grp) == 1:
            v = grp[0]
            if not getattr(v, "detected_by", None):
                v.detected_by = [v.engine] if getattr(v, "engine", None) else []
            merged.append(v)
            continue

        # Choose the richest record as the survivor.
        winner = max(grp, key=_richness)
        duplicates_removed += len(grp) - 1
        winner.detected_by = engines
        # ≥2 independent engines agreeing → bump confidence one tier.
        # `engines` is already deduplicated by the loop above.
        if len(engines) >= 2:
            corroborated += 1
            base = _CONF_RANK.get((winner.confidence or "medium").lower(), 1)
            winner.confidence = _CONF_NAME[min(2, base + 1)]
        merged.append(winner)

    semantic_removed = 0
    if os.environ.get("ECU_SENTINEL_SEMANTIC_DEDUP", "1").strip() != "0":
        merged, semantic_removed, sem_corr = _semantic_merge(merged)
        duplicates_removed += semantic_removed
        corroborated += sem_corr

    stats = {
        "input": len(violations),
        "output": len(merged),
        "duplicates_removed": duplicates_removed,
        "semantic_merged": semantic_removed,
        "cross_engine_corroborated": corroborated,
    }
    if duplicates_removed:
        logger.info("Dedup: %d -> %d findings (%d cross-engine duplicates merged, "
                    "%d corroborated).", stats["input"], stats["output"],
                    duplicates_removed, corroborated)
    return merged, stats
