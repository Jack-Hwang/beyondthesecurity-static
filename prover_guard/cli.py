"""prover_guard.cli -- ASCII-only command line for the abstract prover.

  python -m prover_guard.cli golden [--evidence-dir DIR] [--no-evidence] [--sarif PATH]
  python -m prover_guard.cli run CFG.json [--evidence-dir DIR] [--no-evidence] [--sarif PATH]
  python -m prover_guard.cli capabilities

Exit codes: 0 = success (golden: all expected colors match + honesty checks
clean); 1 = golden mismatch or honesty failure; 2 = bad input.
Console output is strictly ASCII (Windows code-page safe).
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Dict, List, Optional

from . import __version__
from .baseline import GOLDEN_DIR, GOLDEN_EXPECTED, GOLDEN_FIXTURES, baseline_check, run_golden
from .capabilities import capabilities
from .domain import WIDENING_THRESHOLDS
from .engine import CfgError, analyze_program, load_program
from .sarif_out import resolve_sites
from .verdict import (
    CheckVerdict,
    build_evidence_report,
    evidence_dir,
    summarize,
    validate_verdicts,
    write_evidence,
    write_sarif,
)

ROOT = Path(__file__).resolve().parents[1]

WIDTH = 78


def _hr(ch: str = "=") -> str:
    return ch * WIDTH


def _row(*cols: str) -> str:
    widths = [20, 8, 9, 9, 7, 6]
    cells = []
    for i, c in enumerate(cols):
        w = widths[i] if i < len(widths) else 14
        cells.append(c[: w - 1].ljust(w))
    return "".join(cells).rstrip()


def _verdicts_for_sarif(checks: List[CheckVerdict],
                        sites: Dict[str, Dict[str, str]]) -> Dict[str, Dict[str, object]]:
    """CheckVerdict list -> the dict form to_sarif consumes, with the CFG site
    attached per key when it resolves in the fixture (PX-AC-1 locations)."""
    out: Dict[str, Dict[str, object]] = {}
    for v in checks:
        entry = v.to_json()
        site = sites.get(v.key)
        if site:
            entry["site"] = site
        out[v.key] = entry
    return out


def run_golden_and_report(evidence_path: Optional[Path] = None,
                          write: bool = True,
                          sarif_path: Optional[Path] = None) -> int:
    baseline = baseline_check()
    golden = run_golden()
    verdicts_map = baseline["actual"]

    print(_hr())
    print(f" BTS prover_guard v{__version__} -- golden set "
          f"(Interval x Congruence, 4-color)")
    print(f" thresholds: {list(WIDENING_THRESHOLDS)}")
    print(_hr())
    print(_row("function|check", "kind", "expected", "actual", "result", "evid"))
    print(_hr("-"))

    kind_by_key: Dict[str, str] = {}
    evid_by_key: Dict[str, bool] = {}
    all_checks = []
    for fname_spec, fres in golden["functions"].items():
        fname = fname_spec.split(":", 1)[1]
        for chk in fres["checks"]:
            key = f"{fname}|{chk['check_id']}"
            kind_by_key[key] = chk["kind"]
            evid_by_key[key] = bool((chk.get("evidence") or {}).get("state"))
            all_checks.append(CheckVerdict(chk["check_id"], chk["kind"], fname,
                                           chk["color"], chk["reason"], chk.get("evidence") or {}))
    problems = validate_verdicts(all_checks)

    ok = True
    for key in sorted(GOLDEN_EXPECTED):
        fname, cid = key.split("|", 1)
        expected = GOLDEN_EXPECTED[key]
        actual = verdicts_map.get(key, "-")
        match = actual == expected
        ok = ok and match
        evid = "yes" if evid_by_key.get(key) else "NO"
        print(_row(f"{fname}.{cid}", kind_by_key.get(key, "-"),
                   expected, actual, "PASS" if match else "FAIL", evid))
    print(_hr("-"))
    counts = baseline["counts"]
    total = len(GOLDEN_EXPECTED)
    passed = sum(1 for r in baseline["expected_vs_actual"] if r["match"])
    print(f" {passed}/{total} PASS   "
          f"green={counts.get('green', 0)} orange={counts.get('orange', 0)} "
          f"red={counts.get('red', 0)} gray={counts.get('gray', 0)}")
    print(f" honesty: {'clean' if not problems else '; '.join(problems)}")
    ok = ok and not problems and baseline["ok"]

    report = build_evidence_report(
        "golden",
        golden["functions"],
        all_checks,
        extra={
            "baseline": {"ok": baseline["ok"],
                         "expected": baseline["expected"],
                         "actual": baseline["actual"],
                         "expected_vs_actual": baseline["expected_vs_actual"]},
            "honesty_validations": problems,
        },
    )
    if write:
        out_dir = Path(evidence_path) if evidence_path else evidence_dir(ROOT)
        paths = write_evidence(report, out_dir)
        print(f" evidence: {paths['latest']}")
    if sarif_path:
        sites: Dict[str, Dict[str, str]] = {}
        for fixture in GOLDEN_FIXTURES:
            sites.update(resolve_sites(load_program(GOLDEN_DIR / fixture)))
        written = write_sarif(_verdicts_for_sarif(all_checks, sites), sarif_path,
                              evidence_report=report, tool_version=__version__)
        print(f"SARIF written: {written}")
    print(_hr())
    print(f" GOLDEN {'PASS' if ok else 'FAIL'}")
    return 0 if ok else 1


def run_cfg_and_report(cfg_path: Path, evidence_path: Optional[Path] = None,
                       write: bool = True,
                       sarif_path: Optional[Path] = None) -> int:
    program = load_program(cfg_path)
    result = analyze_program(program)
    functions = result["functions"]
    checks = result["_verdicts"]

    print(_hr())
    print(f" BTS prover_guard v{__version__} -- run {cfg_path.name}")
    print(f" program: {result['program']}  functions: {len(functions)}")
    print(_hr())
    print(_row("function", "check", "kind", "color", "evid"))
    print(_hr("-"))
    for fname in sorted(functions):
        fres = functions[fname]
        for chk in fres["checks"]:
            has_ev = "yes" if (chk.get("evidence") or {}).get("state") else "no"
            print(_row(fname, chk["check_id"], chk["kind"], chk["color"], has_ev))
            print(f"    - {chk['reason']}")
    print(_hr("-"))
    counts = summarize(checks)
    print(f" checks={len(checks)}  green={counts['green']} orange={counts['orange']} "
          f"red={counts['red']} gray={counts['gray']}")
    terminated = all(fres["terminated"] and fres["stable"] for fres in functions.values())
    print(f" fixpoint: {'stable (terminated)' if terminated else 'SAFETY CAP HIT'}")

    report = build_evidence_report("run", functions, checks,
                                   extra={"source": str(cfg_path)})
    if write:
        out_dir = Path(evidence_path) if evidence_path else evidence_dir(ROOT)
        paths = write_evidence(report, out_dir)
        print(f" evidence: {paths['latest']}")
    if sarif_path:
        written = write_sarif(_verdicts_for_sarif(checks, resolve_sites(program)),
                              sarif_path, evidence_report=report, tool_version=__version__)
        print(f"SARIF written: {written}")
    print(_hr())
    print(f" RUN {'COMPLETE' if terminated else 'INCOMPLETE'}")
    return 0 if terminated else 1


def main(argv: Optional[List[str]] = None) -> int:
    ap = argparse.ArgumentParser(
        prog="prover_guard",
        description="BTS prover_guard -- Code Prover-style 4-color abstract interpreter",
    )
    ap.add_argument("--version", action="version", version=f"prover_guard {__version__}")
    sub = ap.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("golden", help="run the 4 golden CFGs and check the pinned verdicts")
    g.add_argument("--evidence-dir", default=None, help="override evidence output directory")
    g.add_argument("--no-evidence", action="store_true", help="skip evidence writing")
    g.add_argument("--sarif", default=None, help="write a deterministic SARIF 2.1.0 report to this path (PX-AC-1)")

    r = sub.add_parser("run", help="analyze any CFG JSON fixture")
    r.add_argument("cfg", help="path to a prover-cfg-v1 JSON file")
    r.add_argument("--evidence-dir", default=None, help="override evidence output directory")
    r.add_argument("--no-evidence", action="store_true", help="skip evidence writing")
    r.add_argument("--sarif", default=None, help="write a deterministic SARIF 2.1.0 report to this path (PX-AC-1)")

    sub.add_parser("capabilities", help="print the capability flags JSON")

    args = ap.parse_args(argv)
    try:
        if args.cmd == "golden":
            ev = Path(args.evidence_dir) if args.evidence_dir else None
            sp = Path(args.sarif) if args.sarif else None
            return run_golden_and_report(ev, write=not args.no_evidence, sarif_path=sp)
        if args.cmd == "run":
            ev = Path(args.evidence_dir) if args.evidence_dir else None
            sp = Path(args.sarif) if args.sarif else None
            return run_cfg_and_report(Path(args.cfg), ev, write=not args.no_evidence, sarif_path=sp)
        if args.cmd == "capabilities":
            print(json.dumps(capabilities(), indent=2, ensure_ascii=True, sort_keys=True))
            return 0
    except CfgError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    except FileNotFoundError as exc:
        print(f"ERROR: file not found: {exc.filename}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
