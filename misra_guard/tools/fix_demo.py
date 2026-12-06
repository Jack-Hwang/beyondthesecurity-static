"""
Developer fix-demo (guided defect -> fix -> proof) for the static-analysis view.

Each demo takes a SMALL, self-contained C/C++ snippet that contains ONE deliberate defect,
and walks a developer end-to-end:

  1. DETECT   - run the real misra_guard analyzer on the defective snippet and show the
                finding it raises (rule id, line, why it matters).
  2. FIX      - show a corrected snippet (before/after diff) with a plain-language
                explanation of the change.
  3. PROVE    - run the G6 FixVerifier: apply the fix to a throwaway copy, re-analyze, and
                confirm the target finding is GONE and NO new finding was introduced. This is
                the honest part -- a fix is only "verified" if re-analysis proves it, never
                because we assert it.
  4. REVIEW   - optionally ask Claude to review the fix (honest-skip with no API key).

The snippets and explanations here are OUR OWN authored teaching examples (not reproduced
from any standard's copyrighted text); the rule ids/titles are factual references. Every
"verified" claim is backed by a real re-analysis, so the demo cannot show a green result it
did not earn.
"""
import difflib
import os
import tempfile
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional

from misra_guard.tools.fix_verify import Fix, FixVerifier


@dataclass
class DemoCase:
    id: str
    standard: str          # "MISRA C:2012" | "MISRA C++:2023"
    rule_id: str           # the guideline our analyzer raises on the defect
    title: str             # short human title (fact)
    category: str          # Mandatory | Required | Advisory
    filename: str          # demo.c | demo.cpp
    defect_code: str
    fixed_code: str
    problem: str           # why the defect is dangerous (our words)
    fix_note: str          # what the corrected code does (our words)


# --- curated teaching cases (each raises a finding our in-house engines detect) --------
CASES: List[DemoCase] = [
    DemoCase(
        id="c-15.6-braces", standard="MISRA C:2012", rule_id="Rule 15.6",
        title="The body of a selection/iteration statement shall be a compound statement",
        category="Required", filename="demo.c",
        defect_code=(
            "extern void log_event(int code);\n"
            "void handle(int status)\n"
            "{\n"
            "    if (status != 0)\n"
            "        log_event(status);\n"        # unbraced body -> Rule 15.6
            "}\n"
        ),
        fixed_code=(
            "extern void log_event(int code);\n"
            "void handle(int status)\n"
            "{\n"
            "    if (status != 0)\n"
            "    {\n"
            "        log_event(status);\n"
            "    }\n"
            "}\n"
        ),
        problem=("An unbraced body means a later edit that adds a second statement silently "
                 "falls OUTSIDE the if -- the classic 'goto fail;' class of bug."),
        fix_note="Wrap the single statement in braces so the body is unambiguous and edit-safe.",
    ),
    DemoCase(
        id="c-14.4-boolean", standard="MISRA C:2012", rule_id="Rule 14.4",
        title="The controlling expression of an if statement shall be Boolean-essential",
        category="Required", filename="demo.c",
        defect_code=(
            "extern void act(void);\n"
            "void run(int *p, int *q)\n"
            "{\n"
            "    if (p = q)\n"                       # assignment, not Boolean -> Rule 14.4
            "    {\n"
            "        act();\n"
            "    }\n"
            "}\n"
        ),
        fixed_code=(
            "extern void act(void);\n"
            "void run(int *p, int *q)\n"
            "{\n"
            "    if (p == q)\n"
            "    {\n"
            "        act();\n"
            "    }\n"
            "}\n"
        ),
        problem=("The controlling expression is an ASSIGNMENT (`p = q`), not a Boolean test -- "
                 "almost always a typo for `==`. It silently assigns and then tests the result, "
                 "a classic hard-to-spot bug."),
        fix_note="Use the equality comparison `p == q` so the control expression is Boolean-essential.",
    ),
    DemoCase(
        id="c-15.1-goto", standard="MISRA C:2012", rule_id="Rule 15.1",
        title="The goto statement should not be used",
        category="Advisory", filename="demo.c",
        defect_code=(
            "extern int step(void);\n"
            "int drive(void)\n"
            "{\n"
            "    int rc = 0;\n"
            "    if (step() != 0)\n"
            "    {\n"
            "        rc = -1;\n"
            "        goto done;\n"                   # goto -> Rule 15.1
            "    }\n"
            "done:\n"
            "    return rc;\n"
            "}\n"
        ),
        fixed_code=(
            "extern int step(void);\n"
            "int drive(void)\n"
            "{\n"
            "    int rc = 0;\n"
            "    if (step() != 0)\n"
            "    {\n"
            "        rc = -1;\n"
            "    }\n"
            "    return rc;\n"
            "}\n"
        ),
        problem=("goto creates non-local control flow that defeats structured reasoning and "
                 "static analysis of the function's paths."),
        fix_note="Replace the jump with a direct early return -- same behaviour, structured flow.",
    ),
    DemoCase(
        id="c-cwe457-uninit", standard="MISRA C:2012", rule_id="Rule CWE-457",
        title="Use of an uninitialized variable",
        category="Required", filename="demo.c",
        defect_code=(
            "int compute(void)\n"
            "{\n"
            "    int acc;\n"                         # never initialized
            "    return acc + 1;\n"                  # read of uninitialized acc
            "}\n"
        ),
        fixed_code=(
            "int compute(void)\n"
            "{\n"
            "    int acc = 0;\n"
            "    return acc + 1;\n"
            "}\n"
        ),
        problem=("Reading `acc` before it is assigned yields an indeterminate value -- the "
                 "result is garbage and the behaviour is undefined."),
        fix_note="Initialize `acc = 0` at declaration so the accumulation starts from a defined value.",
    ),
    DemoCase(
        id="c-cwe787-overflow", standard="MISRA C:2012", rule_id="Rule CWE-787",
        title="Out-of-bounds write (buffer overflow)",
        category="Mandatory", filename="demo.c",
        defect_code=(
            "#include <string.h>\n"
            "void copy_name(void)\n"
            "{\n"
            "    char buf[8];\n"
            "    strcpy(buf, \"a-very-long-identifier-value\");\n"   # overflow
            "    (void)buf;\n"
            "}\n"
        ),
        fixed_code=(
            "#include <string.h>\n"
            "void copy_name(void)\n"
            "{\n"
            "    char buf[8];\n"
            "    strcpy(buf, \"ecu\");\n"
            "    (void)buf;\n"
            "}\n"
        ),
        problem=("strcpy of a 27-char literal into an 8-byte buffer writes past the end of "
                 "`buf`, corrupting the stack -- a textbook exploitable overflow."),
        fix_note=("Copy a value that fits the destination (here a 3-char literal). A production "
                  "fix would size the copy to sizeof(buf); the overflow is gone, proven by re-analysis."),
    ),
    DemoCase(
        id="cpp-8.2.2-cast", standard="MISRA C++:2023", rule_id="Rule 8.2.2",
        title="C-style casts and functional-notation casts shall not be used",
        category="Required", filename="demo.cpp",
        defect_code=(
            "int to_int(double d)\n"
            "{\n"
            "    int x = (int)d;\n"                  # C-style cast -> Rule 8.2.2
            "    return x;\n"
            "}\n"
        ),
        fixed_code=(
            "int to_int(double d)\n"
            "{\n"
            "    int x = static_cast<int>(d);\n"
            "    return x;\n"
            "}\n"
        ),
        problem=("A C-style cast can silently perform any of several conversions "
                 "(static/const/reinterpret) -- the reader can't see which, and a dangerous "
                 "reinterpret hides among harmless ones."),
        fix_note=("Use static_cast<>, which states the exact intent and is checked by the "
                  "compiler -- a reinterpret would have to be written explicitly."),
    ),
    DemoCase(
        id="cpp-a5.2.4-reinterpret", standard="MISRA C++:2023 / AUTOSAR C++14",
        rule_id="A5-2-4",
        title="reinterpret_cast shall not be used (MISRA C++ 8.2.5)",
        category="Required", filename="demo.cpp",
        defect_code=(
            "int read_int(void* raw)\n"
            "{\n"
            "    return *reinterpret_cast<int*>(raw);\n"   # A5-2-4 / Rule 8.2.5
            "}\n"
        ),
        fixed_code=(
            "int read_int(void* raw)\n"
            "{\n"
            "    return *static_cast<int*>(raw);\n"
            "}\n"
        ),
        problem=("reinterpret_cast performs an unchecked bit reinterpretation that defeats the "
                 "type system -- the primary source of undefined behaviour in low-level code."),
        fix_note=("A void* -> int* conversion is expressible with static_cast, which the compiler "
                  "checks; the cross-linked MISRA C++ 8.2.5 clears with it."),
    ),
    DemoCase(
        id="cpp-7.11.1-nullptr", standard="MISRA C++:2023", rule_id="Rule 7.11.1",
        title="nullptr shall be the only form of the null-pointer-constant",
        category="Required", filename="demo.cpp",
        defect_code=(
            "int* first(int* arr, int n)\n"
            "{\n"
            "    if (n == 0)\n"
            "    {\n"
            "        return NULL;\n"                       # Rule 7.11.1
            "    }\n"
            "    return arr;\n"
            "}\n"
        ),
        fixed_code=(
            "int* first(int* arr, int n)\n"
            "{\n"
            "    if (n == 0)\n"
            "    {\n"
            "        return nullptr;\n"
            "    }\n"
            "    return arr;\n"
            "}\n"
        ),
        problem=("The NULL macro expands to an integer constant, so it can silently take part in "
                 "integer arithmetic and overload resolution; nullptr has a distinct pointer type."),
        fix_note="Return nullptr, the only type-safe null-pointer constant in C++.",
    ),
]

CASES_BY_ID = {c.id: c for c in CASES}

# External subprocess engines (cppcheck/clang/semgrep/infer/flawfinder) run under a timeout
# and can produce FEWER findings under heavy CPU load -- a flaky baseline/patched delta that
# would wrongly flip a verify verdict. The demo's target guidelines are all raised by the
# deterministic IN-HOUSE AST/dataflow engines, so we analyze with only those: reproducible,
# load-independent, and still a true no-regression check over the engines that own these rules.
_EXTERNAL_ENGINES = frozenset({
    "cppcheck", "clang-tidy", "clang-sa", "clang", "semgrep", "infer", "flawfinder",
})


def _deterministic_findings(path: str) -> List[Any]:
    """misra_guard.analyze restricted to the deterministic in-house engines."""
    from misra_guard import analyze
    return [v for v in analyze(path).violations
            if (getattr(v, "engine", "") or "") not in _EXTERNAL_ENGINES
            and not getattr(v, "false_positive", False)]


def list_cases() -> List[Dict[str, Any]]:
    """Catalog rows for the picker (no analysis run)."""
    return [{"id": c.id, "standard": c.standard, "rule_id": c.rule_id,
             "title": c.title, "category": c.category} for c in CASES]


def _diff(before: str, after: str, name: str) -> str:
    return "".join(difflib.unified_diff(
        before.splitlines(keepends=True), after.splitlines(keepends=True),
        fromfile=f"a/{name}", tofile=f"b/{name}"))


def run_demo(case_id: str, ai_review: bool = False,
             verifier: Optional[FixVerifier] = None) -> Dict[str, Any]:
    """Run one demo end-to-end: detect -> show fix -> PROVE via re-analysis -> (opt) AI review."""
    case = CASES_BY_ID.get(case_id)
    if case is None:
        return {"error": f"unknown demo case '{case_id}'"}

    tmp = tempfile.mkdtemp(prefix="fixdemo_")
    try:
        src = os.path.join(tmp, case.filename)
        with open(src, "w", encoding="utf-8") as f:
            f.write(case.defect_code)

        # 1. DETECT on the defective snippet (deterministic in-house engines)
        viols = _deterministic_findings(tmp)
        target = [v for v in viols if v.rule_id == case.rule_id]
        detected = {
            "found": bool(target),
            "count": len(target),
            "findings": [{"rule_id": v.rule_id, "line": v.line, "severity": str(v.severity),
                          "engine": v.engine, "description": v.description} for v in target],
            "total_findings": len(viols),
        }

        # 3. PROVE the fix with the G6 verifier over the same deterministic engine set
        fv = verifier or FixVerifier(analyze_fn=_deterministic_findings)
        vres = fv.verify(tmp, Fix(case.filename, case.fixed_code, case.fix_note),
                         target_rule=case.rule_id, target_file=case.filename,
                         compile_check=True)
        verify = vres.to_dict()
    finally:
        import shutil
        shutil.rmtree(tmp, ignore_errors=True)

    out = {
        "case": {"id": case.id, "standard": case.standard, "rule_id": case.rule_id,
                 "title": case.title, "category": case.category, "filename": case.filename,
                 "problem": case.problem, "fix_note": case.fix_note},
        "defect_code": case.defect_code,
        "fixed_code": case.fixed_code,
        "diff": _diff(case.defect_code, case.fixed_code, case.filename),
        "detected": detected,
        "verify": verify,
        # honest headline: only green when the analyzer actually detected AND re-analysis
        # proved the fix removed it without regressions. STATICALLY_VERIFIED (no compiler
        # on this machine) still counts as proven — `verify.verdict`/`compiled` keep the
        # proof level explicit so the UI never overstates it.
        "proven": bool(detected["found"]
                       and verify.get("verdict") in ("VERIFIED", "STATICALLY_VERIFIED")
                       and not verify.get("introduced")),
    }
    if ai_review:
        out["ai_review"] = ai_review_fix(case, out["proven"])
    return out


def ai_review_fix(case: DemoCase, proven: bool) -> Dict[str, Any]:
    """Ask Claude to review the before/after fix. Honest-skip (no fabrication) with no key."""
    try:
        from config import settings
        if not settings.ANTHROPIC_API_KEY:
            return {"available": False,
                    "reason": "no ANTHROPIC_API_KEY configured — AI review skipped (not mocked)."}
        from common.claude_client import ClaudeClient
        client = ClaudeClient()
        if not getattr(client, "client", None):
            return {"available": False, "reason": "Claude client unavailable — review skipped."}
        system = ("You are a MISRA/AUTOSAR reviewer. Given a defect and a proposed fix, confirm "
                  "in 3-4 sentences whether the fix is correct and complete, and name any residual "
                  "risk. Be concrete; do not invent standard text.")
        user = (f"Guideline: {case.rule_id} — {case.title}\n\n"
                f"BEFORE:\n{case.defect_code}\nAFTER:\n{case.fixed_code}\n\n"
                f"Automated re-analysis verdict: {'VERIFIED' if proven else 'NOT proven'}.")
        text = client.analyze(system, user, max_tokens=350)
        return {"available": True, "review": text.strip()}
    except Exception as e:
        return {"available": False, "reason": f"AI review skipped ({type(e).__name__})."}
