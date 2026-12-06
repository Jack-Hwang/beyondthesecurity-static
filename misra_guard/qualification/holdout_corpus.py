"""INDEPENDENT holdout corpus for static-analysis generalization measurement
(audit Batch 5 / STATIC-P1-A, 2026-10-11).

Deliberately SEPARATE from the fixed corpus (`corpus_cwe.CORPUS`):

  * different fixture names AND different code shapes — nothing here is a
    copy of a fixed-corpus case, so numbers measured here say something about
    GENERALIZATION, not about how well the engines fit the corpus they were
    developed against;
  * ground truth is TRUE C SEMANTICS (a "bad" case is genuinely undefined /
    exploitable behaviour per the standard; a "clean" case is genuinely safe)
    — never "whatever the tool currently does";
  * a missed bad case is a DISCLOSED FN, listed in the report — never dropped,
    never silently counted as clean, never moved into a gap registry to make
    the number look better;
  * HOLDOUT NUMBERS ARE NEVER MERGED WITH CORPUS NUMBERS.  Two corpora are
    two measurements; combining them into one product accuracy figure is
    exactly the fabrication the audit forbids.

Unrelated-finding adjudication (the audit's second Batch-5 requirement):
findings a case triggers that are NOT its target CWE are separated out and
each carries an adjudication status from
``ADJUDICATION_LEDGER`` — ``TRUE_RULE_VIOLATION`` / ``FALSE_POSITIVE`` /
``UNSUPPORTED`` once a human labels it, ``UNADJUDICATED`` until then.
Unadjudicated findings are counted NOWHERE — they are work items, not data.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Dict, List

from misra_guard.qualification.corpus_cwe import Case  # noqa: F401  (adapter type)

ADJUDICATION_LABELS = ("TRUE_RULE_VIOLATION", "FALSE_POSITIVE", "UNSUPPORTED")
UNADJUDICATED = "UNADJUDICATED"


@dataclass
class HoldoutCase:
    cwe: str
    expect: str                     # bad | clean   (true C semantics — no gap rows)
    name: str
    source: str
    scanner: str = "memory-safety"
    notes: str = ""


HOLDOUT: List[HoldoutCase] = [
    # --- CWE-415 double free: ownership transfer shape (corpus has direct /
    # alias / macro / plain-interproc shapes; this is owner-then-caller) ---
    HoldoutCase("CWE-415", "bad", "holdout-owner-transfer-double-free",
                "#include <stdlib.h>\n"
                "static void take_ownership(char *p) { free(p); }\n"
                "void f(void) { char *buf = malloc(32); if (!buf) return; "
                "take_ownership(buf); free(buf); }\n",
                scanner="interproc",
                notes="callee takes ownership; caller frees the same buffer again"),
    HoldoutCase("CWE-415", "clean", "holdout-error-path-single-free",
                "#include <stdlib.h>\n"
                "int f(int mode) { char *p = malloc(16); if (!p) return -1; "
                "if (mode == 1) { free(p); return 1; } free(p); return 0; }\n",
                notes="every path frees exactly once"),
    # --- CWE-476 use-after-free dereference (post-free write) ---
    HoldoutCase("CWE-476", "bad", "holdout-uaf-write-after-free",
                "#include <stdlib.h>\n"
                "void f(void) { int *p = malloc(sizeof(int)); if (!p) return; "
                "*p = 7; free(p); *p = 8; }\n",
                scanner="valueflow",
                notes="deref write through a freed pointer"),
    HoldoutCase("CWE-476", "clean", "holdout-null-checked-deref",
                "int f(int *p) { if (!p) return 0; return *p + 1; }\n",
                scanner="valueflow",
                notes="deref guarded by an explicit null test"),
    # --- CWE-125 / CWE-787 heap OOB read/write with a constant index ---
    HoldoutCase("CWE-125", "bad", "holdout-heap-oob-read-const",
                "#include <stdlib.h>\n"
                "int f(void) { int *a = malloc(8 * sizeof(int)); if (!a) return 0; "
                "int v = a[8]; free(a); return v; }\n",
                scanner="bounds-check",
                notes="read one past the end of an 8-int heap array"),
    HoldoutCase("CWE-787", "bad", "holdout-heap-oob-write-const",
                "#include <stdlib.h>\n"
                "void f(void) { char *b = malloc(16); if (!b) return; "
                "b[16] = 'x'; free(b); }\n",
                scanner="bounds-check",
                notes="write one past a 16-byte heap buffer"),
    HoldoutCase("CWE-787", "clean", "holdout-heap-write-in-bounds",
                "#include <stdlib.h>\n"
                "void f(int i) { char *b = malloc(16); if (!b) return; "
                "if (i < 0 || i > 15) { free(b); return; } b[i] = 'x'; free(b); }\n",
                scanner="bounds-check",
                notes="index range-checked before the write"),
    # --- CWE-190 signed overflow: unguarded vs range-proven ---
    HoldoutCase("CWE-190", "bad", "holdout-multiply-unguarded",
                "int f(int a) { return a * 1000000; }\n",
                scanner="integer-safety",
                notes="INT_MAX/1000 inputs overflow with no guard"),
    HoldoutCase("CWE-190", "clean", "holdout-multiply-range-proven",
                "int f(int a) { if (a > 2000 || a < -2000) return 0; "
                "return a * 1000; }\n",
                scanner="integer-safety",
                notes="range guard proves |a|<=2000 so the product fits"),
    # --- CWE-78 tainted command: user string straight into system() ---
    HoldoutCase("CWE-78", "bad", "holdout-user-string-into-system",
                "#include <stdlib.h>\n"
                "static void run(const char *cmd) { system(cmd); }\n"
                "int f(const char *user) { run(user); return 0; }\n",
                scanner="interproc",
                notes="attacker-controlled string reaches system() via a callee"),
    # --- CWE-134 non-literal format string ---
    HoldoutCase("CWE-134", "bad", "holdout-nonliteral-format",
                "#include <stdio.h>\n"
                "void f(const char *user) { printf(user); }\n",
                scanner="format-string",
                notes="user data used as the format string itself"),
    HoldoutCase("CWE-134", "clean", "holdout-literal-format",
                "#include <stdio.h>\n"
                "void f(const char *user) { printf(\"%s\", user); }\n",
                scanner="format-string",
                notes="user data passed as an argument, not the format"),
    # --- CWE-562 dangling stack return ---
    HoldoutCase("CWE-562", "bad", "holdout-return-stack-buffer",
                "#include <string.h>\n"
                "char *f(void) { char local[64]; strcpy(local, \"x\"); return local; }\n",
                scanner="return-safety",
                notes="returns a pointer to a dead stack frame"),
]

# Human adjudication ledger for UNRELATED findings (findings a case triggers
# that are not its target CWE).  Key: "<case_name>::<cwe>".  Value: one of
# ADJUDICATION_LABELS.  Empty by default — every unrelated finding starts
# UNADJUDICATED and is counted nowhere until a human labels it.
ADJUDICATION_LEDGER: Dict[str, str] = {}


def _case_keys() -> List[str]:
    from misra_guard.qualification.corpus_cwe import CORPUS
    return [c.name for c in CORPUS]


def independence_check() -> Dict[str, Any]:
    """Prove the holdout is independent of the fixed corpus: no shared case
    names, no shared source text, and (deliberately) no shared Case objects."""
    from misra_guard.qualification.corpus_cwe import CORPUS
    corpus_names = {c.name for c in CORPUS}
    corpus_sources = {c.source for c in CORPUS}
    shared_names = [c.name for c in HOLDOUT if c.name in corpus_names]
    shared_sources = [c.name for c in HOLDOUT if c.source in corpus_sources]
    return {"holdout_cases": len(HOLDOUT),
            "corpus_cases": len(CORPUS),
            "shared_names": shared_names,
            "shared_sources": shared_sources,
            "independent": not shared_names and not shared_sources}


def run_holdout(tmp_dir) -> Dict[str, Any]:
    """Measure the holdout: per-CWE confusion + per-case outcomes.

    Identical measurement semantics to corpus_cwe.measure (minus gap rows —
    a holdout bad case that is missed stays a DISCLOSED FN)."""
    from misra_guard.qualification.corpus_cwe import scan_case as _corpus_scan
    # scan_case is Case-typed but only touches .source/.name/.scanner — reuse
    # it via a lightweight adapter so both corpora measure identically.
    stats: Dict[str, Dict[str, int]] = {}
    cases_out: List[Dict[str, Any]] = []
    disclosed_fn: List[Dict[str, str]] = []
    unrelated: List[Dict[str, Any]] = []
    for case in HOLDOUT:
        adapter = Case(cwe=case.cwe, expect=case.expect, name=case.name,
                       source=case.source, scanner=case.scanner)
        findings = _corpus_scan(adapter, tmp_dir)
        hit = any(f.get("cwe") == case.cwe for f in findings)
        s = stats.setdefault(case.cwe, {"tp": 0, "fp": 0, "fn": 0, "tn": 0})
        if case.expect == "bad":
            s["tp" if hit else "fn"] += 1
            if not hit:
                disclosed_fn.append({"case": case.name, "cwe": case.cwe,
                                     "reason": "scanner produced no finding for "
                                               "a genuinely-bad fixture"})
        else:
            s["fp" if hit else "tn"] += 1
        for f in findings:
            f_cwe = str(f.get("cwe", ""))
            key = f"{case.name}::{f_cwe}"
            status = ADJUDICATION_LEDGER.get(key, UNADJUDICATED)
            if f_cwe == case.cwe:
                continue
            unrelated.append({"case": case.name, "cwe": f_cwe,
                              "rule": str(f.get("rule") or f.get("name") or ""),
                              "line": f.get("line"),
                              "adjudication": status})
        cases_out.append({"name": case.name, "cwe": case.cwe,
                          "expect": case.expect, "hit": hit,
                          "finding_cwes": sorted({str(f.get("cwe")) for f in findings})})
    adjudicated = [u for u in unrelated
                   if u["adjudication"] != UNADJUDICATED]
    return {"stats": stats, "cases": cases_out,
            "disclosed_fn": disclosed_fn, "unrelated_findings": unrelated,
            "adjudication": {"total_unrelated": len(unrelated),
                             "adjudicated": len(adjudicated),
                             "unadjudicated": len(unrelated) - len(adjudicated)},
            "independence": independence_check(),
            "note": "holdout numbers are NEVER merged with corpus numbers — "
                    "two corpora are two measurements; missed bad cases are "
                    "disclosed FNs, never silently clean; unrelated findings "
                    "count nowhere until a human adjudicates them"}


__all__ = ["HoldoutCase", "HOLDOUT", "ADJUDICATION_LEDGER",
           "ADJUDICATION_LABELS", "UNADJUDICATED", "independence_check",
           "run_holdout"]
