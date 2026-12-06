"""
CWE coverage ledger — a MEASURABLE record of the weakness classes the built-in
static pipeline covers, so "coverage" is an auditable number, not a slogan.

Each entry maps an engine to the exact CWE identifiers it emits (verified against the
engines' own output in the deep-coverage benchmark: every CWE an engine actually
produces must be declared here, and the ledger never lists a CWE an engine cannot
produce). Engines that are pattern/heuristic based and do NOT emit a CWE id
(errorprone rule patterns, fuzzgen target detection) are recorded separately and do
NOT inflate the CWE count — honesty over optics.

`summary()` returns the distinct-CWE total and per-category breakdown; the platform
surfaces it so a reviewer can see coverage breadth at a glance and compare it,
concretely, against any commercial baseline they choose.
"""
from typing import Dict, List, Any

# engine -> [(cwe, short title)] — the CWEs the engine actually reports.
ENGINE_CWES: Dict[str, List[tuple]] = {
    "memory-safety": [
        ("CWE-401", "missing free (memory leak)"), ("CWE-416", "use-after-free"),
        ("CWE-415", "double free"), ("CWE-476", "NULL dereference"),
        ("CWE-457", "use of uninitialized variable")],
    "taint": [
        ("CWE-78", "OS command injection"), ("CWE-134", "uncontrolled format string"),
        ("CWE-120", "unbounded copy / buffer overflow"), ("CWE-22", "path traversal"),
        ("CWE-89", "SQL injection"), ("CWE-789", "uncontrolled allocation size")],
    "project-taint": [   # same sink set, resolved across translation units
        ("CWE-78", "OS command injection (cross-TU)"), ("CWE-134", "format string (cross-TU)"),
        ("CWE-120", "buffer overflow (cross-TU)"), ("CWE-22", "path traversal (cross-TU)"),
        ("CWE-89", "SQL injection (cross-TU)"), ("CWE-789", "uncontrolled alloc (cross-TU)")],
    "project-ownership": [
        ("CWE-401", "cross-TU ownership leak"),
        ("CWE-415", "cross-TU double free"),
        ("CWE-416", "cross-TU use after free"),
        ("CWE-562", "cross-TU escaped stack lifetime"),
        ("CWE-762", "cross-TU mismatched allocator/deallocator")],
    "integer-safety": [
        ("CWE-190", "integer overflow in allocation"), ("CWE-252", "unchecked return"),
        ("CWE-197", "numeric truncation (wide int assigned to narrow type without bounds check)")],
    "secure-coding": [
        ("CWE-327", "broken/weak crypto"), ("CWE-328", "weak hash"),
        ("CWE-337", "predictable seed"), ("CWE-338", "weak PRNG for security"),
        ("CWE-798", "hardcoded credentials")],
    "statistical-inconsistency": [   # Coverity-style: contract inferred from majority usage
        ("CWE-252", "unchecked return value (statistical, checked at K/N call sites)")],
    "return-safety": [("CWE-562", "return of stack address")],
    "concurrency": [("CWE-667", "lock defect"), ("CWE-367", "TOCTOU race"),
                    ("CWE-833", "ABBA lock-order deadlock")],
    "project-concurrency": [
        ("CWE-362", "cross-TU shared-memory data race"),
        ("CWE-662", "condition-variable synchronization protocol"),
        ("CWE-667", "interprocedural double lock"),
        ("CWE-833", "cross-TU lock-order deadlock")],
    "controlflow": [("CWE-561", "dead code"), ("CWE-476", "null-check after deref")],
    "api-misuse": [
        ("CWE-242", "inherently dangerous function"), ("CWE-377", "insecure temp file"),
        ("CWE-676", "dangerous function"), ("CWE-770", "alloc without limit"),
        ("CWE-762", "mismatched alloc/free")],
    "format-string": [
        ("CWE-134", "uncontrolled format string"), ("CWE-685", "wrong argument count")],
    "bounds-check": [
        ("CWE-125", "out-of-bounds read"), ("CWE-787", "out-of-bounds write")],
    "cpp-resource": [
        ("CWE-416", "moved/smart-pointer/STL iterator lifetime misuse"),
        ("CWE-762", "delete of smart-ptr get()"),
        ("CWE-401", "leaked release()"), ("CWE-477", "obsolete auto_ptr"),
        ("CWE-415", "duplicate smart-pointer ownership/control block"),
        ("CWE-476", "unchecked weak_ptr lock"),
        ("CWE-562", "borrowed view/resource escaping local lifetime"),
        ("CWE-131", "allocator deallocation count mismatch"),
        ("CWE-665", "inaccessible enable_shared_from_this initialization"),
        ("CWE-755", "shared_from_this outside shared-owned lifetime"),
        ("CWE-758", "undefined stateful allocator swap"),
        ("CWE-843", "mismatched enable_shared_from_this type")],
    "resource-leak": [
        ("CWE-772", "missing release of resource"), ("CWE-775", "missing release of fd/handle")],
    "numeric-safety": [
        ("CWE-369", "divide by zero"), ("CWE-682", "undefined shift / incorrect calc"),
        ("CWE-467", "sizeof on a pointer")],
    # crypto_misuse.py — OpenSSL/TLS API misuse patterns (eight rules).
    # CWE-327 and CWE-328 overlap with secure-coding; CWE-329/330/208/295/916/780 are new.
    "crypto-misuse": [
        ("CWE-208", "non-constant-time credential comparison"),
        ("CWE-295", "TLS certificate verification disabled (SSL_VERIFY_NONE)"),
        ("CWE-327", "deprecated/broken cipher in EVP_EncryptInit_ex"),
        ("CWE-328", "weak hash in EVP_DigestInit_ex"),
        ("CWE-329", "ECB cipher mode (no IND-CPA security)"),
        ("CWE-330", "all-zero hardcoded IV / nonce"),
        ("CWE-780", "RSA PKCS#1 v1.5 padding (Bleichenbacher)"),
        ("CWE-916", "PBKDF2 with SHA-1 (PKCS5_PBKDF2_HMAC_SHA1)"),
    ],
    # typestate.py — value-state / resource-lifecycle analysis (Coverity-gap closure).
    # CWEs overlap with memory-safety; listed here to reflect that a second,
    # path-sensitive engine independently verifies them (raises effective recall).
    "typestate": [
        ("CWE-401", "resource leak (never freed, never escapes)"),
        ("CWE-415", "double-free"),
        ("CWE-416", "use-after-free"),
        ("CWE-476", "forward-null (malloc result used before null-check)"),
    ],
    # global_flow.py — interprocedural GLOBAL/static file-scope variable context:
    # the documented Coverity 2025 limitation. Taint written into a global in one
    # function (source call, argv, tainted local, tainted global, param gateway
    # resolved one caller level) and consumed at a sink in ANOTHER function.
    "global-flow": [
        ("CWE-78", "cross-function command injection through a global"),
        ("CWE-89", "cross-function SQL injection through a global"),
        ("CWE-120", "cross-function unbounded copy of a tainted global"),
        ("CWE-134", "tainted global used as a format string in another function"),
        ("CWE-22", "tainted global reaches a file-open path in another function"),
        ("CWE-476", "global pointer set NULL in one function, dereferenced in another"),
        ("CWE-789", "tainted global drives allocation size in another function"),
    ],
    # range_analysis.py — loop fixpoint interval abstract interpretation
    # (Cousot widening/narrowing + loop-exit refinement). Facts that only
    # emerge from ITERATING a loop; barrier-reset value engines cannot see them.
    "range-analysis": [
        ("CWE-125", "loop-driven index out of bounds (interval fixpoint proof)"),
        ("CWE-190", "provable int32 overflow (whole result interval outside int32)"),
        ("CWE-369", "division by a variable refined to exactly zero"),
    ],
    # loop_safety.py — loop and switch structural defects.
    "loop-safety": [
        ("CWE-193", "off-by-one in loop bound / array index"),
        ("CWE-484", "omitted break in switch (fall-through)"),
        ("CWE-835", "infinite loop with no exit path"),
    ],
    # autosar_ecu.py — ECU / embedded-specific rules.
    "autosar-ecu": [
        ("CWE-252", "safety-critical return value discarded (ECU variant)"),
        ("CWE-693", "MMIO register access without volatile (compiler may discard)"),
        ("CWE-770", "dynamic allocation inside ISR (real-time violation)"),
        ("CWE-1233", "trivially do-nothing security-function stub"),
        ("CWE-1284", "protocol-supplied length in memcpy without bounds check"),
    ],
}

# Engines that add value but do NOT emit a CWE id (kept out of the CWE tally).
NON_CWE_ENGINES: Dict[str, str] = {
    "points-to-alias": "inclusion-based pointer/callback target resolution (precision support, no direct CWE)",
    "cpp-virtual-dispatch": "template-id/concept-aware and symbolic ABI-adjusted C++ call resolution",
    "errorprone": "Error Prone-style bug patterns with suggested fixes (rule IDs, no CWE)",
    "fuzzgen": "OSS-Fuzz/ClusterFuzzLite target detection (sanitizer→CWE only at runtime)",
    "model-rules": "user-extensible declarative checkers (CWE set depends on the loaded sast_models file)",
    "cppcheck": "external MISRA/CWE engine (CWE set depends on the installed tool)",
    "clang-tidy": "external MISRA C++/Core-Guidelines engine",
    "clang-sa": "external path-sensitive analyzer",
    "codechecker-ctu": "external cross-TU analyzer",
    "std-lexical": "multi-standard MISRA/AUTOSAR lexical rules",
    "ast-lite": "lightweight AST MISRA rules",
    "structural": "multi-line structural MISRA rules",
    "misra-c-2012": "native MISRA C:2012 library/header/preprocessor/constant/single-exit rules",
    "cpp-standards": "native MISRA C++:2023 + AUTOSAR C++14 decidable-construct rules (cross-linked)",
}


def distinct_cwes() -> List[str]:
    seen = set()
    for entries in ENGINE_CWES.values():
        for cwe, _ in entries:
            seen.add(cwe)
    return sorted(seen, key=lambda c: int(c.split("-")[1]))


# ---------------------------------------------------------------------------
# MISRA automation mapping (round 8): which MISRA C rules the pipeline can
# flag, with the EVIDENCE for each mapping. Two sources only:
#   native   - misra_c_2012.MisraC2012Runner has a concrete detector
#              (verified by misra_guard.tools.misra_c_2012.native_rule_ids())
#   engine   - a dataflow engine emits a CWE that IS the rule's defect class
# A rule without one of these two evidence kinds is NOT mapped - the ledger
# never claims automation it cannot demonstrate.
MISRA_ENGINE_MAPPING: Dict[str, List[tuple]] = {
    # rule -> [(engine, cwe, why-the-CWE-is-the-rule)]
    "Rule 18.1": [("bounds-check", "CWE-125",
                   "pointer index / offset outside the object bounds")],
    "Rule 18.1w": [],   # (placeholder removed - see below)
    "Rule 10.3": [("integer-safety", "CWE-197",
                   "wide-to-narrow assignment without a bounds check")],
    "Rule 22.1": [("memory-safety", "CWE-401",
                   "allocated resource never released")],
    "Rule 9.1": [("memory-safety", "CWE-457",
                  "value read before it is initialized")],
}
MISRA_ENGINE_MAPPING.pop("Rule 18.1w", None)
MISRA_ENGINE_MAPPING["Rule 18.1"].append(
    ("bounds-check", "CWE-787", "out-of-bounds write through pointer arithmetic"))


def misra_automation_mapping() -> Dict[str, Any]:
    """Union of native detectors and engine-backed mappings with the count
    a customer report can cite - each entry carries its evidence kind."""
    from misra_guard.tools.misra_c_2012 import native_rule_ids
    from misra_guard.tools import structural as _structural
    # the structural engine's multi-line detectors are native evidence too
    structural_ids = sorted("Rule %s" % rid for rid in getattr(
        _structural, "_RULES", {}) or {})
    native = sorted(set(native_rule_ids()) | set(structural_ids))
    engine_backed = {r: [(e, c, why) for e, c, why in pairs]
                     for r, pairs in MISRA_ENGINE_MAPPING.items()}
    all_rules = sorted(set(native) | set(engine_backed))
    return {
        "native_rules": native,
        "native_count": len(native),
        "engine_backed": engine_backed,
        "engine_backed_count": len(engine_backed),
        "total_automated": len(all_rules),
        "note": "engine-backed mappings rest on the CWEs each engine actually "
                "emits (ENGINE_CWES); a rule is mapped only with demonstrated "
                "detection, never by catalog presence",
    }


def summary() -> Dict[str, Any]:
    distinct = distinct_cwes()
    per_engine = {e: [c for c, _ in v] for e, v in ENGINE_CWES.items()}
    return {
        "distinct_cwe_count": len(distinct),
        "distinct_cwes": distinct,
        "cwe_emitting_engines": len(ENGINE_CWES),
        "supporting_engines": len(NON_CWE_ENGINES),
        "total_engines": len(ENGINE_CWES) + len(NON_CWE_ENGINES),
        "per_engine": per_engine,
    }


def render() -> str:
    s = summary()
    out = [f"# Static-analysis CWE coverage ledger",
           f"",
           f"- CWE-emitting engines: **{s['cwe_emitting_engines']}**  (+{s['supporting_engines']} supporting)",
           f"- Distinct CWEs covered: **{s['distinct_cwe_count']}**",
           f"",
           f"| Engine | CWEs |", f"|---|---|"]
    for e, entries in ENGINE_CWES.items():
        out.append(f"| `{e}` | {', '.join(c for c, _ in entries)} |")
    out.append("")
    out.append("Distinct CWE set: " + ", ".join(distinct_cwes()))
    return "\n".join(out)
