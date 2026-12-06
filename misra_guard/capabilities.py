"""Static-analysis capability and defect-taxonomy registry.

This is the machine-readable spine for a Coverity-class analyzer: product claims are
derived from implemented capabilities and their evidence level, not endpoint count.
"""
from __future__ import annotations

from typing import Any, Dict, List


DEFECT_TAXONOMY: Dict[str, Dict[str, Any]] = {
    "NULL_DEREFERENCE": {"cwes": ["CWE-476"], "engines": ["memory-safety", "typestate", "valueflow", "global-flow", "cpp-resource"]},
    "USE_AFTER_FREE": {"cwes": ["CWE-416"],
                       "engines": ["memory-safety", "typestate", "project-ownership", "cpp-resource"]},
    "DOUBLE_FREE": {"cwes": ["CWE-415"],
                    "engines": ["memory-safety", "typestate", "project-ownership", "cpp-resource"]},
    "RESOURCE_LEAK": {"cwes": ["CWE-401", "CWE-772", "CWE-775"],
                      "engines": ["resource-leak", "typestate", "project-ownership"]},
    "UNINITIALIZED_READ": {"cwes": ["CWE-457"], "engines": ["memory-safety", "valueflow"]},
    "OUT_OF_BOUNDS": {"cwes": ["CWE-125", "CWE-787"], "engines": ["bounds-check", "valueflow", "range-analysis"]},
    "INTEGER_OVERFLOW": {"cwes": ["CWE-190", "CWE-191", "CWE-197"], "engines": ["integer-safety", "range-analysis"]},
    "DIVIDE_BY_ZERO": {"cwes": ["CWE-369"], "engines": ["numeric-safety", "valueflow", "range-analysis"]},
    "TAINTED_DATA": {"cwes": ["CWE-22", "CWE-78", "CWE-89", "CWE-120", "CWE-134"],
                     "engines": ["ssa-taint", "interproc-taint", "project-taint", "global-flow"]},
    "CONCURRENCY": {"cwes": ["CWE-362", "CWE-367", "CWE-662", "CWE-667", "CWE-833"],
                    "engines": ["concurrency", "project-concurrency"]},
    "CRYPTO_MISUSE": {"cwes": ["CWE-208", "CWE-295", "CWE-327", "CWE-328", "CWE-329", "CWE-330"],
                      "engines": ["crypto-misuse", "secure-coding"]},
}

ANALYSIS_CAPABILITIES: Dict[str, Dict[str, str]] = {
    "external_cppcheck": {"status": "implemented", "evidence": "Subprocess bridge to a locally installed cppcheck engine (settings.CPPCHECK_PATH or PATH): XML v2 findings parsed into a dedicated payload section separate from the native MISRA ledger, runtime rule catalog via `cppcheck --errorlist`, honest license state (community engine; no premium addon is claimed). Advisory standards attribution is served from the project's own bindings, not a vendor knowledge base."},
    "typed_frontend": {"status": "partial", "evidence": "tree-sitter C/C++ CST plus safe line-preserving #if/#ifdef/#elif lowering for compile-database -D/-U TU variants, augmented by an installed Clang AST semantic tier for real template instantiation/overload identity and target record layouts; whole-program include/macro provenance remains incomplete"},
    "cfg_ssa": {"status": "implemented", "evidence": "built-in CFG and SSA dataflow"},
    "interprocedural": {"status": "implemented", "evidence": "function summaries and cross-TU taint"},
    "global_state_interproc": {"status": "implemented", "evidence": "interprocedural global/static file-scope variable context: direct taint, argv, global-to-global closure, one-caller param-gateway resolution through the call graph, cross-function NULL-deref and cross-function taint-to-sink with provenance chains - the flow class Coverity 2025 documents as not tracked interprocedurally"},
    "abstract_interpretation": {"status": "implemented", "evidence": "loop fixpoint interval abstract interpretation with Cousot widening/narrowing, branch- and loop-exit-condition refinement; loop-driven index OOB (CWE-125), provable int32 overflow (CWE-190), exactly-zero division (CWE-369); honest-skip without tree-sitter (no unsound regex fallback)"},
    "path_sensitive": {"status": "partial", "evidence": "structured if/loop/switch/goto/try paths in interprocedural taint and bounded typestate path states with branch-specific null/ownership facts, callee may-throw exceptional edges, catch cleanup joins and rethrow exits; interval feasibility and optional Z3"},
    "points_to_alias": {"status": "partial", "evidence": "sound inclusion may-sets plus sequential flow tier for callback/copy/load/store/field/union resolution, offsets, must-alias and overlap queries"},
    "heap_object_model": {"status": "partial", "evidence": "allocation-site objects with literal extents, cross-function heap-field graph propagation, bounded reachability and recursive SCC shape summaries, union overlap, control-safe singleton strong updates, cross-TU owned-return/free-parameter/alias/global-or-heap escape summaries, shared control-block groups and aliasing owners, shared_ptr cycle/enable_shared_from_this checks, ranges/span/string_view/node-handle borrowed lifetime, allocator_traits/stateful deleter/pool/PMR lifetime, must/may cross-TU ownership effects, exception transfer, callee-throw/catch/rethrow ownership joins, and STL invalidation families; arbitrary branch-complete reference counts and compiler-complete exception typing remain incomplete"},
    "cpp_virtual_dispatch": {"status": "partial", "evidence": "nominal inheritance, override-aware receivers, CFG loop/switch/goto and interprocedural try-catch/noexcept RTTI paths, explicit specialization identity with primary fallback, standard concept fallback, and installed-Clang proof for user concepts/SFINAE-selected overloads plus concrete target record/base/vbase byte layouts; compiler proof failures retain conservative joins and complete cross-TU ABI devirtualization remains incomplete"},
    "concurrency_lockset": {"status": "partial", "evidence": "intra-function lock/TOCTOU checks plus interprocedural lock/access summaries, wrapper parameter substitution, file-static and allocation-site heap-field identity passed to threads, cross-TU ABBA graph, pthread/C11/std::thread/RTOS entry discovery including bounded multi-level creation-wrapper escape, common-lockset filtering, join, release/acquire and release-fence/relaxed-store plus relaxed-load/acquire-fence publication happens-before, relaxed-order distinction, and condition-wait lock/predicate protocol checks; condition-variable notification matching, full lock-free modification order, arbitrary container-stored callbacks and the complete C++ memory model remain incomplete"},
    "incremental_summaries": {"status": "implemented", "evidence": "deterministic bounded SQLite+memory LRU function-summary cache with transitive caller invalidation across process restarts"},
    "misra_c_2025": {"status": "partial", "evidence": "full licensed catalog inventory and per-rule checked/not_run/manual/gap ledger that requires rule->detector->TU execution records - engine status or catalog presence alone never promotes a rule to checked, an executed-but-unrecorded detector stays not_run; optional cppcheck/clang-sa mappings audited per rule (check id, active configuration, language, edition, TU file coverage) before external credit; parse failures, timeouts, uncaptured TUs, TU caveats and missing engines are explicit limitation fields separating 0 findings from unanalyzable input; edition-new detector coverage incomplete"},
    "misra_cpp_2023": {"status": "partial", "evidence": "full catalog inventory and per-rule checked/not_run/manual/gap ledger that requires rule->detector->TU execution records, native decidable subset plus optional Clang; clang-tidy/clang-sa mappings audited per rule (check id, active configuration, language, edition, TU file coverage) before external credit; manual_required, automation_gap and not_run rows are flagged non-evidence and never count as compliance"},
    "verified_ai_fix": {"status": "implemented", "evidence": "candidate patch is applied only to a throwaway tree, target removal and zero new findings are checked, optional compiler syntax plus configured project build/test commands gate VERIFIED, and missing executable proof is labeled STATICALLY_VERIFIED"},
}


def capability_report() -> Dict[str, Any]:
    implemented = sum(1 for item in ANALYSIS_CAPABILITIES.values()
                      if item["status"] == "implemented")
    partial = sum(1 for item in ANALYSIS_CAPABILITIES.values() if item["status"] == "partial")
    planned = sum(1 for item in ANALYSIS_CAPABILITIES.values() if item["status"] == "planned")
    return {
        "schema": "ecu-sentinel-static-capabilities-v1",
        "summary": {"implemented": implemented, "partial": partial, "planned": planned},
        "capabilities": ANALYSIS_CAPABILITIES,
        "defect_taxonomy": DEFECT_TAXONOMY,
        "coverity_replacement_complete": planned == 0 and partial == 0,
    }


def engines_for_defect(defect: str) -> List[str]:
    return list(DEFECT_TAXONOMY.get(defect, {}).get("engines", []))


__all__ = ["ANALYSIS_CAPABILITIES", "DEFECT_TAXONOMY", "capability_report", "engines_for_defect"]
