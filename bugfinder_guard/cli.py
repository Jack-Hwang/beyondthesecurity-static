"""Bug Finder-style CLI — scan C/C++ sources with the domain scanners and
report findings + the honest detection summary.

    PYTHONPATH=. python -m bugfinder_guard.cli scan <file.c> [more.c ...]
    PYTHONPATH=. python -m bugfinder_guard.cli coverage
"""
from __future__ import annotations

import argparse
import json
import sys


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(prog="bugfinder_guard")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sc = sub.add_parser("scan", help="scan C/C++ sources")
    sc.add_argument("files", nargs="+")
    sc.add_argument("--format", choices=["text", "json"], default="text")
    sc.add_argument("--summary", action="store_true",
                    help="join findings with the 440-check ledger")
    cov = sub.add_parser("coverage",
                         help="440-check detection ledger (runtime-derived)")
    args = ap.parse_args(argv)

    if args.cmd == "coverage":
        from bugfinder_guard.scan import detection_summary
        print(json.dumps(detection_summary([]), ensure_ascii=False, indent=1))
        return 0

    rc = 0
    total = 0
    for path in args.files:
        from bugfinder_guard.scan import scan_file
        try:
            res = scan_file(path)
        except (OSError, UnicodeError) as exc:
            print(f"== {path}: read failed ({exc})", file=sys.stderr)
            rc = 2
            continue
        if args.format == "json":
            print(json.dumps(res, ensure_ascii=False, indent=1))
        else:
            print(f"== {res['file']}: {res['total_findings']} finding(s)")
            for f in res["findings"]:
                print(f"   [{f['id']}] line {f['line']}: {f['message'][:90]}")
        total += res["total_findings"]
    print(f"total findings: {total}", file=sys.stderr)
    return 0 if rc == 0 else rc


if __name__ == "__main__":
    sys.exit(main())
