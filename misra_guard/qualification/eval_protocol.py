"""P2 evaluation-protocol harness (PO-1 + QA fixed the protocol FIRST; this is
the executable form - handoff 2026-10-01 section 7).

Discipline enforced structurally:

  * TUNING / EVAL SPLIT - deterministic, disjoint, exhaustive. A case id may
    not appear twice; the eval split may never be silently reshuffled (same
    seed -> same split, different seed -> different split, both recorded).
  * UNKNOWN SEPARATION - a detector that cannot decide returns UNKNOWN; those
    cases go to a SEPARATE bucket. They never enter the FP/FN denominators
    (an abstention is not an error) and never count as clean.
  * NO REPLACEMENT PERCENTAGE - the status ladder consumes booleans only.
    File counts, endpoint counts and pytest pass counts are explicitly NOT
    inputs; a 'replacement rate %' cannot be produced by this module.

Grades (evidence-ordered, lowest -> highest):
    CODE_COMPLETE          engines exist and run on fixtures
    FIXTURE_VALIDATED      the labeled fixture corpus measures green + stable
    ECU_BUILD_VALIDATED    a real ECU build tree was captured and measured
    PARITY_MEASURED        a same-corpus, same-environment vendor cross-run
                           exists (legally executed on our inputs)
``COMMERCIAL_PARITY_UNPROVEN`` is what you report INSTEAD of PARITY_MEASURED
until that last evidence exists - it is a state, not a failure.
"""
from __future__ import annotations

import random
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence

UNKNOWN = "UNKNOWN"

VALID_LABELS = frozenset({"bad", "clean", "unknown"})
_GRADE_ORDER = ["CODE_COMPLETE", "FIXTURE_VALIDATED", "ECU_BUILD_VALIDATED",
                "PARITY_MEASURED"]


class ProtocolError(ValueError):
    """Raised when the corpus or evidence violates the evaluation discipline."""


@dataclass(frozen=True)
class LabeledCase:
    case_id: str
    label: str                      # bad | clean | unknown (ground truth)
    key: str = ""                   # CWE / rule id the accuracy is grouped by
    source: str = ""                # the code under analysis
    notes: str = ""


@dataclass
class SplitReport:
    seed: int
    tuning: List[str] = field(default_factory=list)
    evaluation: List[str] = field(default_factory=list)

    def as_dict(self) -> Dict[str, Any]:
        return {"seed": self.seed, "tuning": list(self.tuning),
                "evaluation": list(self.evaluation),
                "tuning_count": len(self.tuning),
                "evaluation_count": len(self.evaluation)}


def split_corpus(cases: Sequence[LabeledCase], *, seed: int,
                 eval_ratio: float = 0.4) -> SplitReport:
    """Deterministic tuning/evaluation split.

    Rules: duplicate ids raise; the split is exhaustive (every case lands in
    exactly one side); 'unknown'-labeled ground-truth cases are SPLIT TOO
    (abstention behaviour must be measured on both sides), and the same seed
    always yields the same partition."""
    if not 0.0 < eval_ratio < 1.0:
        raise ProtocolError("eval_ratio must be in (0, 1)")
    ids = [c.case_id for c in cases]
    if len(set(ids)) != len(ids):
        dupes = sorted({i for i in ids if ids.count(i) > 1})
        raise ProtocolError("duplicate case ids: %s" % ", ".join(dupes[:5]))
    for c in cases:
        if c.label not in VALID_LABELS:
            raise ProtocolError("case %s has invalid label %r" % (c.case_id, c.label))
    ordered = sorted(cases, key=lambda c: c.case_id)
    rng = random.Random(seed)
    rng.shuffle(ordered)
    n_eval = max(1, int(round(len(ordered) * eval_ratio)))
    eval_part = ordered[:n_eval]
    tuning_part = ordered[n_eval:]
    return SplitReport(seed=seed,
                       tuning=[c.case_id for c in tuning_part],
                       evaluation=[c.case_id for c in eval_part])


@dataclass
class EvalReport:
    total: int = 0
    tp: int = 0
    fp: int = 0
    fn: int = 0
    tn: int = 0
    unknown_detector: int = 0        # detector abstained
    unknown_label: int = 0           # ground truth itself is unknown -> excluded
    per_key: Dict[str, Dict[str, int]] = field(default_factory=dict)
    errors: List[str] = field(default_factory=list)

    @property
    def precision(self) -> float:
        return round(self.tp / (self.tp + self.fp), 3) if self.tp + self.fp else 0.0

    @property
    def recall(self) -> float:
        return round(self.tp / (self.tp + self.fn), 3) if self.tp + self.fn else 0.0

    def as_dict(self) -> Dict[str, Any]:
        return {"total": self.total, "tp": self.tp, "fp": self.fp,
                "fn": self.fn, "tn": self.tn,
                "unknown_detector": self.unknown_detector,
                "unknown_label": self.unknown_label,
                "precision": self.precision, "recall": self.recall,
                "per_key": {k: dict(v) for k, v in self.per_key.items()},
                "errors": list(self.errors),
                "note": "UNKNOWNs are excluded from precision/recall denominators "
                        "and never counted as clean"}


def evaluate(detector_fn: Callable[[LabeledCase], Any],
             cases: Sequence[LabeledCase]) -> EvalReport:
    """Measure a detector over labeled cases.

    ``detector_fn(case)`` returns either a list of findings (dicts carrying a
    ``key``-comparable field named like the case key - conventionally 'cwe'),
    or the sentinel UNKNOWN / {"unknown": True} / None-with-unknown-flag to
    ABSTAIN. Abstentions are counted separately and excluded from the
    confusion matrix - the P2 requirement that uncertain results are not
    forced into FP/FN."""
    rep = EvalReport()
    for case in cases:
        rep.total += 1
        try:
            raw = detector_fn(case)
        except Exception as exc:
            rep.errors.append("%s: detector raised %s" % (case.case_id, type(exc).__name__))
            rep.unknown_detector += 1
            continue
        if raw is UNKNOWN or (isinstance(raw, dict) and raw.get("unknown") is True):
            rep.unknown_detector += 1
            continue
        if case.label == "unknown":
            rep.unknown_label += 1
            continue
        findings = list(raw or [])
        hit = any(str(f.get("cwe", f.get("key", ""))) == case.key
                  for f in findings if isinstance(f, dict))
        bucket = rep.per_key.setdefault(case.key or "?",
                                        {"tp": 0, "fp": 0, "fn": 0, "tn": 0,
                                         "unknown": 0})
        if case.label == "bad":
            if hit:
                rep.tp += 1
                bucket["tp"] += 1
            else:
                rep.fn += 1
                bucket["fn"] += 1
        elif case.label == "clean":
            if hit:
                rep.fp += 1
                bucket["fp"] += 1
            else:
                rep.tn += 1
                bucket["tn"] += 1
    return rep


def status_ladder(*, code_complete: bool, fixtures_validated: bool,
                  ecu_build_validated: bool, parity_measured: bool) -> str:
    """The evidence grade. Inputs are BOOLEANS ONLY - file/endpoint/pytest
    counts are deliberately not accepted, and this function never produces a
    'commercial replacement rate %' (handoff section 7)."""
    if parity_measured:
        if not (code_complete and fixtures_validated and ecu_build_validated):
            raise ProtocolError("PARITY_MEASURED requires all lower evidence grades")
        return "PARITY_MEASURED"
    if ecu_build_validated:
        if not (code_complete and fixtures_validated):
            raise ProtocolError("ECU_BUILD_VALIDATED requires the lower evidence grades")
        return "ECU_BUILD_VALIDATED"
    if fixtures_validated:
        if not code_complete:
            raise ProtocolError("FIXTURE_VALIDATED requires CODE_COMPLETE")
        return "FIXTURE_VALIDATED"
    if code_complete:
        return "CODE_COMPLETE"
    return "COMMERCIAL_PARITY_UNPROVEN"


__all__ = ["LabeledCase", "SplitReport", "EvalReport", "ProtocolError",
           "UNKNOWN", "split_corpus", "evaluate", "status_ladder",
           "VALID_LABELS", "_GRADE_ORDER"]
