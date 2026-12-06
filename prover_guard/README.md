# prover_guard -- BTS abstract-interpretation prover (4-color)

BTS -- Beyond the Security, round 14 (PG1). A Code Prover-style static prover:
a pure-Python abstract interpreter over an **Interval x Congruence reduced
product** domain that judges every check site with the classic 4-color
verdict -- green / orange / red / gray.

## Technique provenance (honesty)

The domain design, worklist scheme, threshold widening and the 4-color
semantics follow the **technique-only** blueprint in
the classic abstract-interpretation literature
(ideas only: Interval x Congruence, reduced product with mutual information
transfer, widening with threshold scales, red = all paths violate / orange =
some path possible / green = proven impossible / gray = unreachable).
**No MathWorks code or data is reproduced** -- every line of code, every
fixture and every string here is original.

## Deviation from the standard guard shape

`prover_guard` is a **pure engine guard, no LLM lane**: `agent/` and `ai/`
sub-modules are intentionally absent. There is no model call, no prompt, no
retrieval -- the value comes from the abstract interpreter itself. The
standard guard surface (`cli.py`, `capabilities.py`, `baseline.py`,
evidence writing) is fully present.

## Domain (`domain.py`)

| Component    | Meaning                                                                 |
|--------------|-------------------------------------------------------------------------|
| `Interval`   | integer bounds `[lo, hi]`, `+/-inf` sentinels; bottom = empty interval  |
| `Congruence` | `x = c (mod m)`; top `(0,1)`; `m=0` encodes a point; bottom = empty     |
| `AbsValue`   | reduced product with **mutual reduction**: `[0,7] x (2Z) -> [0,6] x (2Z)`, point interval pins the congruence, contradictions collapse to bottom |
| `AbsState`   | variable environment + NIV side-channel (`uninit_always` / `uninit_maybe` flags -- the orange-source tracking idea); a whole state may be `None` (unreachable) |

Lattice ops on all levels: `join`, `meet`, `widen` (threshold ladder
`[0, 1, 8, 16, 64, 255, 1024, 32767, 65535]`), `narrow` (refines only sides
widened to infinity, gated so soundness is preserved). Transfer arithmetic
(`+ - * /`) over-approximates concrete integer semantics; soundness invariant:
a transfer result never excludes a concretely possible value.

## Engine (`engine.py`)

- JSON CFG fixtures (`prover-cfg-v1`): blocks of ops
  `assign / assume(true|false) / check / halt`, expressions `const / var /
  binop(+ - * /)`, comparisons `< <= == != >= >`.
- Worklist fixpoint per function (PG1-AC-2): FIFO worklist, sorted successors,
  loop heads = targets of DFS back edges; loop heads **widen** with the
  threshold ladder; a bounded (5-pass) **narrowing** phase re-refines the
  widened fixpoint; checks are judged once against the **stabilized** states.
- Checks: `obai` (index bounds), `zdv` (divisor excludes 0), `niv`
  (initialization dominance), `ovfl` (value inside type range),
  `assert` (generic condition provability).
- Defensive termination: per-block visit cap; the cap is unreachable for
  reducible CFGs because widening at loop heads forces convergence.

## Colors (`verdict.py`, PG1-AC-3)

| Color  | Meaning                                        | Evidence contract |
|--------|------------------------------------------------|-------------------|
| green  | violation proven impossible on all paths       | MUST store a domain-state snapshot + exclusion rationale (a green without evidence is a lint-level failure rejected by `validate_verdicts` and the tests) |
| orange | violation possible (not excluded) on some path | state snapshot included; never called a confirmed bug |
| red    | violation proven reachable on all paths        | offending bounds included |
| gray   | check site unreachable (bottom state)          | reason recorded |

## Golden set (`golden/`, PG1-AC-4)

| Fixture            | Function     | Check      | Expected |
|--------------------|--------------|------------|----------|
| `obai_green.json`  | obai_green   | obai_1     | green    |
| `zdv_green.json`   | zdv_green    | zdv_1      | green    |
| `niv.json`         | niv_green    | niv_read   | green    |
| `niv.json`         | niv_orange   | niv_read   | orange   |
| `ovfl_red.json`    | ovfl_red     | ovfl_add   | red      |

`baseline.py` pins these expectations (`GOLDEN_EXPECTED`) and returns
`{"ok", "expected", "actual", "expected_vs_actual", ...}`; `ok` is True only
on a 5/5 exact match **plus** a clean green-evidence honesty audit.

## Usage

```
python -m prover_guard.cli golden            # ASCII PASS/FAIL table + evidence
python -m prover_guard.cli run CFG.json      # analyze any prover-cfg-v1 JSON
python -m prover_guard.cli capabilities      # capability flags JSON
# add --sarif PATH to golden/run for a deterministic SARIF 2.1.0 report (PX-AC-1)
```

Exit codes: `0` success, `1` golden mismatch / honesty failure, `2` bad input.
Console output is strictly ASCII.

## Evidence (`evidence/prover_latest.json`, PG1-AC-5)

Per run (ADR-0006 convention: `prover_latest.json` + timestamped copy under
`history/`):

```json
{
  "schema": "bts-prover-evidence-v1",
  "product": "BTS -- Beyond the Security",
  "generated_utc": "...",
  "mode": "golden",
  "domain": "Interval x Congruence (reduced product)",
  "functions": {"<fixture>:<fn>": {"stable": true, "terminated": true,
                "iterations_total": N, "checks": [...]}},
  "verdicts": {"fn|check": "green", ...},
  "counts": {"green": 3, "orange": 1, "red": 1, "gray": 0},
  "green_evidence_snapshots": {"fn|check": {"state": {...}, "exclusion": "..."}},
  "baseline": {"ok": true, ...}
}
```

Override the output directory with `--evidence-dir` or the
`PROVER_GUARD_EVIDENCE_DIR` environment variable (used by the tests).

## Accepted precision limits (honest)

- Intervals cannot represent holes: `assume(d != 0)` refines nothing (an
  unbounded divisor stays orange); branch conditions that exclude a single
  value inside a range remain orange. Red requires the whole interval outside
  the safe range.
- `ovfl_red` is red because `y = 2000000000 + 2000000000` is provably `4e9` on
  **every** path; a partially-out-of-range value would be orange by design.
- Integer division bounds round outward (floor/ceil), 1 ulp coarser than C
  truncation -- sound over-approximation.
- No relational domain (no two-variable equalities / octagons): `y = x` joins
  lose correlation. congruence tracks strides only.
- No pointer/heap model: checks are scalar-value based; arrays are modeled as
  index ranges only.

## File map

```
prover_guard/
  __init__.py      package exports
  domain.py        Interval + Congruence + reduced product + AbsState
  engine.py        CFG model, worklist fixpoint, widening/narrowing, checks
  verdict.py       4-color judgments, honesty validation, evidence reports
  baseline.py      golden verdict comparator (GOLDEN_EXPECTED)
  capabilities.py  capability flags for the health endpoint family
  cli.py           ASCII CLI (golden / run / capabilities)
  golden/          4 demo CFG fixtures (OBAI / ZDV / NIV / OVFL)
tests/test_prover_guard.py   property tests + golden colors + CLI/evidence
```

## Verify

```
python -m pytest -q tests/test_prover_guard.py
python -m prover_guard.cli golden
ruff check prover_guard tests/test_prover_guard.py
```
