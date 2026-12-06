"""CWE counterexample corpus for static-analysis accuracy measurement
(P1-ST-2 / P2 preparation, DEV-1 + QA-1).

Single source of truth shared by:
  * tests/test_static_cwe_counterexamples.py   - the regression pin
  * benchmark/static_accuracy/run_static_accuracy_benchmark.py - the measured
    accuracy artifact (per-CWE TP/FP/FN, precision/recall, UNKNOWN separation)

The corpus holds bad cases, branch/alias/exception/macro/interproc CLEAN
TWINS, and the honest MEASURED_GAPS registry of known misses. The rule
(handoff P1-ST-2): small-fixture numbers are NEVER reported as overall
Coverity parity; a gap can neither silently appear (the measurement must
match the registry) nor silently disappear (closing one is a registry update
in the same commit).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List

SCANNERS = {
    "memory-safety": "misra_guard.dataflow.memory_safety:MemorySafetyScanner",
    "valueflow": "misra_guard.dataflow.valueflow:ValueFlowScanner",
    "bounds-check": "misra_guard.dataflow.bounds_check:BoundsCheckScanner",
    "range": "misra_guard.dataflow.range_analysis:RangeAnalysisScanner",
    "interproc": "misra_guard.dataflow.interproc:InterprocTaintScanner",
    # round-14 corpus expansion: one key per real engine that earned corpus
    # rows (bad fires the CWE, clean twin stays silent — probe-verified)
    "return-safety": "misra_guard.dataflow.return_safety:ReturnSafetyScanner",
    "integer-safety": "misra_guard.dataflow.integer_safety:IntegerSafetyScanner",
    "concurrency": "misra_guard.dataflow.concurrency:ConcurrencyScanner",
    "format-string": "misra_guard.tools.format_string:FormatStringScanner",
    "secure-coding": "misra_guard.tools.secure_coding:SecureCodingScanner",
}


@dataclass
class Case:
    cwe: str
    expect: str               # bad | clean | unknown | gap-fn | gap-fp
    name: str
    source: str
    scanner: str = "memory-safety"
    notes: str = ""


CORPUS: List[Case] = [
    # ------------------------------------------------------------ CWE-415 double free
    Case("CWE-415", "bad", "double-free-straight",
         "#include <stdlib.h>\n"
         "void f(void) { char *p = malloc(16); free(p); free(p); }\n",
         notes="two frees of the same live pointer"),
    Case("CWE-415", "bad", "double-free-interproc",
         "#include <stdlib.h>\n"
         "static void release(char *p) { free(p); }\n"
         "void f(void) { char *p = malloc(16); release(p); release(p); }\n",
         scanner="interproc", notes="second free via a callee"),
    Case("CWE-415", "bad", "double-free-alias",
         "#include <stdlib.h>\n"
         "void f(void) { char *p = malloc(16); char *q = p; free(p); free(q); }\n",
         notes="direct intra-procedural alias resolves to the allocation owner"),
    Case("CWE-415", "bad", "double-free-via-macro",
         "#include <stdlib.h>\n"
         "#define MYFREE(p) free(p)\n"
         "void f(void) { char *p = malloc(16); MYFREE(p); MYFREE(p); }\n",
         notes="function-like release wrapper is expanded semantically"),
    Case("CWE-415", "clean", "branch-guard-null-out",
         "#include <stdlib.h>\n"
         "void f(int again) { char *p = malloc(16);\n"
         "  if (again) { free(p); p = NULL; }\n"
         "  if (p) { free(p); } }\n",
         notes="branch twin: pointer nulled out after the first free"),
    Case("CWE-415", "clean", "exception-free-single",
         "#include <stdlib.h>\n"
         "void f(void) { char *p = malloc(16); if (!p) return; free(p); }\n",
         notes="exception twin: early return on allocation failure, one free"),
    Case("CWE-415", "clean", "macro-guard-null-out",
         "#include <stdlib.h>\n"
         "#define SAFEFREE(p) do { free(p); (p) = NULL; } while (0)\n"
         "void f(void) { char *p = malloc(16); SAFEFREE(p); SAFEFREE(p); }\n",
         notes="macro twin: the macro nulls the pointer after freeing"),
    Case("CWE-415", "clean", "interproc-single-release",
         "#include <stdlib.h>\n"
         "static void release(char *p) { free(p); }\n"
         "void f(void) { char *p = malloc(16); release(p); }\n",
         scanner="interproc", notes="interproc twin: exactly one release"),
    # ------------------------------------------------------------ CWE-476 null deref
    # ---- round 12 twins (handoff 2026-10-08 section 9 P1 generalization) ----
    Case("CWE-415", "bad", "double-free-field-alias",
         "#include <stdlib.h>\nstruct S { char *buf; };\n"
         "void f(struct S *s) { s->buf = malloc(16); free(s->buf); "
         "free(s->buf); }\n",
         notes="field allocation released twice through the member path"),
    Case("CWE-415", "clean", "field-alias-null-after-free",
         "#include <stdlib.h>\nstruct S { char *buf; };\n"
         "void f(struct S *s) { s->buf = malloc(16); free(s->buf); "
         "s->buf = 0; }\n",
         notes="clean twin: member pointer nulled after release"),
    Case("CWE-415", "bad", "double-free-multiline-macro",
         "#include <stdlib.h>\n"
         "#define RELEASE(p) \\\n    free(p)\n"
         "void f(void) { char *p = malloc(16); RELEASE(p); RELEASE(p); }\n",
         notes="multi-line release macro, no nulling"),
    Case("CWE-415", "clean", "multiline-macro-nulling",
         "#include <stdlib.h>\n"
         "#define SAFE_RELEASE(p) do { free(p); (p) = 0; } while (0)\n"
         "void f(void) { char *p = malloc(16); SAFE_RELEASE(p); SAFE_RELEASE(p); }\n",
         notes="multi-line macro twin: nulling keeps repeat calls clean"),
    Case("CWE-415", "bad", "double-free-func-wrapper",
         "#include <stdlib.h>\n"
         "static void rel_obj(void *o) { free(o); }\n"
         "void f(void) { char *p = malloc(16); rel_obj(p); rel_obj(p); }\n",
         notes="single-statement wrapper function, no nulling"),
    Case("CWE-415", "bad", "double-free-branch-guard",
         "#include <stdlib.h>\n"
         "void f(int c) { char *p = malloc(16); char *q;\n"
         "  if (c) { q = p; }\n  free(p);\n  if (c) { free(q); } }\n",
         notes="branch-guard alias freed under the same guard as the owner"),
    Case("CWE-415", "clean", "branch-guard-mismatch",
         "#include <stdlib.h>\n"
         "void f(int c, int d) { char *p = malloc(16); char *q;\n"
         "  if (c) { q = p; }\n  free(p);\n  if (d) { free(q); } }\n",
         notes="clean twin (sound skip): the free's guard differs from the "
               "aliasing guard - unproven, reported as nothing"),
    Case("CWE-476", "bad", "null-deref-direct",
         "void h(void) { int *r = NULL; *r = 5; }\n",
         scanner="valueflow", notes="deref of a NULL-initialized pointer"),
    Case("CWE-476", "clean", "null-checked-before-use",
         "void h(int *p) { if (p != NULL) { *p = 5; } }\n",
         scanner="valueflow", notes="branch twin: guarded deref"),
    Case("CWE-476", "clean", "null-check-then-return",
         "#include <stdlib.h>\n"
         "void h(void) { int *p = malloc(4); if (p == NULL) return; *p = 1; free(p); }\n",
         scanner="valueflow", notes="exception twin: allocation failure handled"),
    # ------------------------------------------------------------ CWE-125 OOB read
    Case("CWE-125", "bad", "heap-read-one-past-end",
         "#include <stdlib.h>\n"
         "char f(void) { char *base = malloc(4); char *end = base + 4; return *end; }\n",
         scanner="bounds-check", notes="read at base + size"),
    Case("CWE-125", "bad", "heap-read-before-start",
         "#include <stdlib.h>\n"
         "char f(void) { char *base = calloc(1, 8); char *before = base - 1; return *before; }\n",
         scanner="bounds-check", notes="negative offset read"),
    Case("CWE-125", "clean", "heap-read-last-byte",
         "#include <stdlib.h>\n"
         "char f(void) { char *base = malloc(4); char *last = base + 3; return *last; }\n",
         scanner="bounds-check", notes="clean twin: last legal byte"),
    Case("CWE-125", "bad", "loop-read-one-past-end",
         "int sum(int n) { int a[8]; int t = 0;\n"
         "  for (int i = 0; i <= 8; ++i) { t += a[i]; } return t; }\n",
         scanner="range",
         notes="loop-driven stack-array OOB is proved by the interval engine"),
    Case("CWE-125", "unknown", "heap-param-length-unknown",
         "int sum(int *a, int n) { int t = 0; for (int i = 0; i <= n; ++i) { t += a[i]; } return t; }\n",
         scanner="range",
         notes="allocation size unknown: emits a low-confidence UNKNOWN contract "
               "diagnostic, never an automatic defect verdict"),
    # Round-13: pointer-length contract sources narrow the ambiguity — an
    # in-source @contract annotation or an EXACT heap allocation (malloc(n) /
    # calloc(n, ..)) turns the same loop shape into a PROVED one-past-the-end.
    Case("CWE-125", "bad", "heap-param-contract-annotation",
         "/* @contract n = count */\n"
         "int sum(int *a, int n) { int t = 0;\n"
         "  for (int i = 0; i <= n; ++i) { t += a[i]; } return t; }\n",
         scanner="range",
         notes="in-source @contract annotation declares count semantics, so the "
               "final iteration is a PROVED defect"),
    Case("CWE-125", "clean", "heap-param-contract-last-index",
         "/* @contract n = last_index */\n"
         "int sum(int *a, int n) { int t = 0;\n"
         "  for (int i = 0; i <= n; ++i) { t += a[i]; } return t; }\n",
         scanner="range",
         notes="clean twin: @contract declares last-valid-index semantics, so "
               "i <= n is exactly in-bounds and stays silent"),
    Case("CWE-125", "bad", "heap-malloc-exact-count",
         "#include <stdlib.h>\n"
         "int f(int n) { char *buf = malloc(n);\n"
         "  if (!buf) { return 0; }\n  int t = 0;\n"
         "  for (int i = 0; i <= n; ++i) { t += buf[i]; }\n"
         "  free(buf); return t; }\n",
         scanner="range",
         notes="malloc(n) is an EXACT allocation contract: the final iteration "
               "touches one byte past the region (proved, no annotation needed)"),
    Case("CWE-125", "clean", "heap-malloc-exact-safe",
         "#include <stdlib.h>\n"
         "int f(int n) { char *buf = malloc(n);\n"
         "  if (!buf) { return 0; }\n  int t = 0;\n"
         "  for (int i = 0; i < n; ++i) { t += buf[i]; }\n"
         "  free(buf); return t; }\n",
         scanner="range",
         notes="clean twin: strict < over an exactly-sized allocation"),
    # ---------------- round-14 corpus expansion: 8 more CWE classes, each pair
    # probe-verified against the REAL engine (bad fires the CWE, clean silent)
    # ------------------------------------------------------------ CWE-401 leak
    Case("CWE-401", "bad", "leak-never-freed",
         "#include <stdlib.h>\nvoid f(void) { char *p = malloc(16); }\n",
         notes="allocation with no release and no escape"),
    Case("CWE-401", "clean", "leak-freed-on-exit",
         "#include <stdlib.h>\nvoid f(void) { char *p = malloc(16); free(p); }\n",
         notes="clean twin: released on every path"),
    # ------------------------------------------------------------ CWE-416 UAF
    Case("CWE-416", "bad", "uaf-use-after-free",
         "#include <stdlib.h>\nvoid f(void) { char *p = malloc(8); free(p); *p = 1; }\n",
         notes="deref after the free"),
    Case("CWE-416", "clean", "uaf-use-before-free",
         "#include <stdlib.h>\nvoid f(void) { char *p = malloc(8); *p = 1; free(p); }\n",
         notes="clean twin: last use precedes the free"),
    # ------------------------------------------------------ CWE-457 uninit read
    Case("CWE-457", "bad", "uninit-read-straight",
         "int f(void) { int x; return x; }\n",
         notes="returned value is never initialized"),
    Case("CWE-457", "clean", "uninit-read-initialized",
         "int f(void) { int x = 0; return x; }\n",
         notes="clean twin: declared with an initializer"),
    # --------------------------------------------- CWE-562 return stack address
    Case("CWE-562", "bad", "ret-stack-address",
         "char *f(void) { char buf[8]; buf[0] = 0; return buf; }\n",
         scanner="return-safety",
         notes="returns a dead frame's buffer"),
    Case("CWE-562", "clean", "ret-static-buffer",
         "static char g_buf[8];\nchar *f(void) { g_buf[0] = 0; return g_buf; }\n",
         scanner="return-safety",
         notes="clean twin: static storage outlives the call"),
    # ------------------------------------------- CWE-190 allocation overflow
    Case("CWE-190", "bad", "alloc-overflow-unchecked-product",
         "#include <stdlib.h>\nvoid *f(int n, int w) { return malloc(n * w); }\n",
         scanner="integer-safety",
         notes="unvalidated product drives the allocation size"),
    Case("CWE-190", "clean", "alloc-overflow-guarded",
         "#include <stdlib.h>\n#include <stdint.h>\n"
         "void *f(int n, int w) { if (n <= 0 || w <= 0 || (int64_t)n * w > 65536) { return 0; }\n"
         "  return malloc((size_t)n * (size_t)w); }\n",
         scanner="integer-safety",
         notes="clean twin: bounds-checked, widened before the multiply"),
    # ---------------------------------------------------- CWE-134 format string
    Case("CWE-134", "bad", "fmt-string-uncontrolled",
         "#include <stdio.h>\nvoid f(char *u) { printf(u); }\n",
         scanner="format-string",
         notes="attacker data lands in the format position"),
    Case("CWE-134", "clean", "fmt-string-constant",
         "#include <stdio.h>\nvoid f(char *u) { printf(\"%s\", u); }\n",
         scanner="format-string",
         notes="clean twin: constant format, data as argument"),
    # ------------------------------------------- CWE-367 TOCTOU file access
    Case("CWE-367", "bad", "toctou-access-then-open",
         "#include <unistd.h>\n#include <fcntl.h>\n"
         "int f(const char *p) { if (access(p, W_OK) == 0) { return open(p, O_WRONLY); } return -1; }\n",
         scanner="concurrency",
         notes="the checked path can change between access() and open()"),
    Case("CWE-367", "clean", "toctou-open-direct",
         "#include <fcntl.h>\n"
         "int f(const char *p) { return open(p, O_RDWR | O_CREAT, 0600); }\n",
         scanner="concurrency",
         notes="clean twin: single atomic open, no TOCTOU window"),
    # ------------------------------------------------------ CWE-327 weak crypto
    Case("CWE-327", "bad", "weak-crypto-des-ecb",
         "#include <openssl/evp.h>\n"
         "int f(EVP_CIPHER_CTX *c, const unsigned char *k, const unsigned char *i) {\n"
         "  return EVP_EncryptInit_ex(c, EVP_des_ecb(), 0, k, i); }\n",
         scanner="secure-coding",
         notes="DES-ECB: broken cipher, no semantic security"),
    Case("CWE-327", "clean", "weak-crypto-aes-gcm",
         "#include <openssl/evp.h>\n"
         "int f(EVP_CIPHER_CTX *c, const unsigned char *k, const unsigned char *i) {\n"
         "  return EVP_EncryptInit_ex(c, EVP_aes_256_gcm(), 0, k, i); }\n",
         scanner="secure-coding",
         notes="clean twin: AES-256-GCM authenticated encryption"),
    # ====================================================== S3 FN closure twins
    # (Batch S3 / P1-07, 2026-10-26): DEV twins for the four generalization
    # capabilities added to close the disclosed holdout FNs (CWE-476 UAF write,
    # CWE-125 heap OOB read, CWE-190 literal-multiplier wrap, CWE-78
    # entry-param command injection).  The holdout corpus itself is frozen;
    # these pin the new engine behaviour in the regression suite.  The UNKNOWN
    # twins (function-pointer release, symbolic heap capacity, var*var product,
    # unresolved callback sink) live in tests/test_static_fn_closure.py — the
    # MEASURED_UNKNOWNS registry list for CWE-125 is pinned verbatim by an
    # existing round-12 test, so new entries cannot be registered there.
    # ------------------------------------------------------------ CWE-476 UAF write
    Case("CWE-476", "bad", "uaf-write-after-free-direct",
         "#include <stdlib.h>\n"
         "void g(void) { int *q = malloc(8); if (!q) { return; } "
         "*q = 1; free(q); *q = 2; }\n",
         scanner="valueflow", notes="write through a pointer freed two statements earlier"),
    Case("CWE-476", "bad", "uaf-write-through-alias",
         "#include <stdlib.h>\n"
         "void g(void) { int *p = malloc(8); int *alias = p; "
         "free(p); *alias = 3; }\n",
         scanner="valueflow", notes="one alias level: the free targets the owner, the write the alias"),
    Case("CWE-476", "clean", "free-then-null-no-use",
         "#include <stdlib.h>\n"
         "void g(void) { int *q = malloc(8); free(q); q = 0; }\n",
         scanner="valueflow", notes="clean twin: released then nulled, never dereferenced"),
    Case("CWE-476", "bad", "uaf-subscript-after-free",
         "#include <stdlib.h>\n"
         "void g(void) { char *s = malloc(32); if (!s) { return; } "
         "free(s); s[0] = 'A'; }\n",
         scanner="valueflow", notes="subscript write through a freed buffer"),
    # ------------------------------------------------- CWE-125 heap OOB (typed)
    Case("CWE-125", "bad", "heap-int-array-oob-read",
         "#include <stdlib.h>\n"
         "int f(void) { int *a = malloc(4 * sizeof(int)); if (!a) { return 0; } "
         "int v = a[4]; free(a); return v; }\n",
         scanner="bounds-check", notes="typed heap pointer indexed one past its element capacity"),
    Case("CWE-125", "bad", "heap-calloc-oob-read",
         "#include <stdlib.h>\n"
         "int f(void) { long *v = calloc(6, sizeof(long)); if (!v) { return 0; } "
         "int r = v[7]; free(v); return r; }\n",
         scanner="bounds-check", notes="calloc element contract: index beyond the count"),
    Case("CWE-125", "clean", "heap-int-array-in-bounds",
         "#include <stdlib.h>\n"
         "int f(void) { int *a = malloc(4 * sizeof(int)); if (!a) { return 0; } "
         "a[3] = 7; free(a); return a[3]; }\n",
         scanner="bounds-check", notes="clean twin: last valid element of an exact allocation"),
    Case("CWE-787", "bad", "heap-int-array-oob-write",
         "#include <stdlib.h>\n"
         "void f(void) { unsigned *u = malloc(3 * sizeof(unsigned)); if (!u) { return; } "
         "u[3] = 9; free(u); }\n",
         scanner="bounds-check", notes="typed heap write past the element capacity"),
    Case("CWE-787", "clean", "heap-write-in-capacity",
         "#include <stdlib.h>\n"
         "void f(void) { unsigned *u = malloc(3 * sizeof(unsigned)); if (!u) { return; } "
         "u[2] = 9; free(u); }\n",
         scanner="bounds-check",
         notes="clean twin: constant write at the last valid element"),
    # --------------------------------------------- CWE-190 literal-multiplier wrap
    Case("CWE-190", "bad", "multiply-wrap-unguarded-return",
         "int f(int t) { return t * 2000000; }\n",
         scanner="integer-safety",
         notes="unbounded 32-bit int times a large literal: safe ceiling INT_MAX/|K|"),
    Case("CWE-190", "clean", "multiply-wrap-widened",
         "int f(int t) { return (long long)t * 2000000; }\n",
         scanner="integer-safety",
         notes="clean twin: widening cast makes the product wide arithmetic"),
    Case("CWE-190", "clean", "multiply-wrap-guarded",
         "int f(int t) { if (t > 1000 || t < -1000) { return 0; } "
         "return t * 100000; }\n",
         scanner="integer-safety",
         notes="clean twin: relational guard proves the operand range"),
    # ------------------------------------ CWE-78 entry-param command injection
    Case("CWE-78", "bad", "param-taint-through-callee-system",
         "#include <stdlib.h>\n"
         "static void exec_cmd(const char *cmd) { system(cmd); }\n"
         "int f(const char *arg) { exec_cmd(arg); return 0; }\n",
         scanner="interproc",
         notes="entry parameter reaches system() through one callee layer"),
    Case("CWE-78", "clean", "param-never-reaches-sink",
         "#include <stdlib.h>\n"
         "static void exec_cmd(const char *cmd) { system(cmd); }\n"
         "int f(const char *arg, int mode) { if (mode == 1) { "
         "exec_cmd(\"ls -l\"); } return 0; }\n",
         scanner="interproc",
         notes="clean twin: the parameter never flows; the sink gets a literal"),
    Case("CWE-78", "clean", "param-fp-hook-undecided",
         "#include <stdlib.h>\n"
         "static void exec_cmd(const char *cmd) { system(cmd); }\n"
         "int f(const char *arg, void (*hook)(const char *)) { hook(arg); "
         "return 0; }\n",
         scanner="interproc",
         notes="sound-skip UNKNOWN: the call target is a function pointer, so "
               "whether the parameter reaches a sink is undecidable — reported "
               "as nothing, never as a verdict"),
]

# every CWE class the corpus measures — drives the pinned regression loops so
# a newly added class is automatically pinned (round-14: 11 classes)
CORPUS_CWES = tuple(sorted({c.cwe for c in CORPUS}))

# gaps that MUST still be measured as misses; improving the engine means
# updating this registry in the same commit (review-visible, never silent)
MEASURED_GAPS: Dict[str, List[str]] = {
}

# Cases for which source alone cannot establish a truth value.  The engine
# must surface these as low-confidence UNKNOWN evidence instead of silently
# treating them as clean or inflating true-positive recall.
MEASURED_UNKNOWNS: Dict[str, List[str]] = {
    "CWE-125": ["heap-param-length-unknown"],
}


def load_scanner(scanner_key: str):
    """Import and instantiate the real in-house scanner for a corpus row."""
    import importlib
    module_path, cls_name = SCANNERS[scanner_key].split(":")
    cls = getattr(importlib.import_module(module_path), cls_name)
    return cls()


def scan_case(case: Case, tmp_dir) -> List[Dict]:
    """Run the case's real scanner over a materialized fixture file."""
    import os
    path = os.path.join(str(tmp_dir), "%s.c" % case.name.replace("-", "_"))
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(case.source)
    return load_scanner(case.scanner).run(path)


def measure(tmp_dir) -> Dict[str, Dict[str, int]]:
    """Per-CWE confusion matrix over the corpus (tp/fp/fn/tn)."""
    stats: Dict[str, Dict[str, int]] = {}
    for case in CORPUS:
        findings = scan_case(case, tmp_dir)
        hit = any(f.get("cwe") == case.cwe for f in findings)
        s = stats.setdefault(case.cwe, {"tp": 0, "fp": 0, "fn": 0, "tn": 0,
                                        "unknown": 0})
        if case.expect == "bad":
            s["tp" if hit else "fn"] += 1
        elif case.expect == "clean":
            s["fp" if hit else "tn"] += 1
        elif case.expect == "gap-fn":
            s["fn" if not hit else "tp"] += 1
        elif case.expect == "gap-fp":
            s["fp" if hit else "tn"] += 1
        elif case.expect == "unknown":
            is_unknown = any(
                f.get("cwe") == case.cwe and f.get("proof_status") == "UNKNOWN"
                for f in findings
            )
            s["unknown" if is_unknown else "fn"] += 1
    return stats


def accuracy_report(tmp_dir) -> Dict:
    """The measured artifact: per-CWE precision/recall + the gap registry,
    with the explicit UNKNOWN/MANUAL separation (gaps are reported as
    UNKNOWN-for-recall, NOT silently counted as clean)."""
    stats = measure(tmp_dir)
    per_cwe = {}
    for cwe in sorted(stats):
        s = stats[cwe]
        tp, fp, fn = s["tp"], s["fp"], s["fn"]
        per_cwe[cwe] = {
            **s,
            "precision": round(tp / (tp + fp), 3) if tp + fp else 0.0,
            "recall": round(tp / (tp + fn), 3) if tp + fn else 0.0,
            "known_gaps": MEASURED_GAPS.get(cwe, []),
            "expected_unknowns": MEASURED_UNKNOWNS.get(cwe, []),
        }
    return {
        "corpus_size": len(CORPUS),
        "per_cwe": per_cwe,
        "measured_gaps_registry": dict(MEASURED_GAPS),
        "measured_unknowns_registry": dict(MEASURED_UNKNOWNS),
        "unknown_handling": "contract-ambiguous cases are counted as UNKNOWN, excluded from TP/FP/FN/TN",
        "parity_note": "fixture-scoped measurement only - NOT overall Coverity parity",
    }


__all__ = ["Case", "CORPUS", "MEASURED_GAPS", "MEASURED_UNKNOWNS", "SCANNERS",
           "load_scanner", "scan_case", "measure", "accuracy_report"]
