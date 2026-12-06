"""Stale-safe patch application gate (Batch S2 item 5).

Gap this closes (reproduced on the pre-change tree): a patch computed from a
scan could be applied to a source tree that had changed AFTER the scan - the
stale fix landed wherever the old line number now points, with no refusal and
no audit trail.

The gate snapshots the tree at scan time (sha256 + size + mtime_ns per file)
and refuses to apply anything unless the tree still matches:

  REJECTED_NO_APPROVAL     no human approval record supplied
  REJECTED_STALE           file missing / content hash changed / (strict)
                           mtime changed since the snapshot
  REJECTED_SYNTAX          the patched text failed the supplied syntax probe
  REJECTED_BUILD_TIMEOUT   the post-patch build probe exceeded its budget
                           (a DISTINCT refusal reason - not a generic failure)
  REJECTED_BUILD_FAILED    the post-patch build probe failed
  APPLY_ALLOWED            applied atomically to the tree; before/after hashes
                           and the approval reference are audited

Every verdict - refusal or allow - is appended to a JSONL audit file so the
decision is reviewable after the fact. Evidence level is honest by
construction: when no build probe ran, the verdict records
``evidence_level: "static-only"`` and never claims build-proven.

Approval contract: the caller supplies the recorded human approval as
``{"granted": bool, "by": <actor>, "role": <role>, "label": <str>}``. The gate
does NOT create approvals and does not impersonate anyone; automated harnesses
pass label "fixture" so the record can never be mistaken for a human one.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import tempfile
from typing import Any, Callable, Dict, List, Optional

from common.file_utils import run_command

BuildProbe = Callable[[str], Dict[str, Any]]     # sandbox_tree -> probe record


def _hash_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def snapshot_tree(tree: str, relpaths: Optional[List[str]] = None) -> Dict[str, Dict[str, Any]]:
    """Per-file {sha256, size, mtime_ns} for every file under `tree` (or the
    given relpaths). Relative keys, forward slashes, so snapshots stay stable
    across drive-case differences."""
    snap: Dict[str, Dict[str, Any]] = {}
    root = os.path.abspath(tree)
    if relpaths is None:
        relpaths = []
        for dirpath, _dirs, files in os.walk(root):
            for fn in files:
                full = os.path.join(dirpath, fn)
                relpaths.append(os.path.relpath(full, root))
    for rel in relpaths:
        full = os.path.normpath(os.path.join(root, rel))
        if not os.path.isfile(full):
            continue
        st = os.stat(full)
        snap[rel.replace("\\", "/")] = {
            "sha256": _hash_file(full), "size": st.st_size, "mtime_ns": st.st_mtime_ns}
    return snap


def stale_reasons(tree: str, snapshot: Dict[str, Dict[str, Any]],
                  strict_mtime: bool = True) -> Dict[str, str]:
    """Files that changed since `snapshot`: 'missing' / 'hash-changed' /
    'mtime-changed'. Content hash is authoritative; with ``strict_mtime`` a
    bare touch (same bytes, new mtime) is stale too - Batch S2 names BOTH
    mtime and hash drift as refusal causes."""
    root = os.path.abspath(tree)
    out: Dict[str, str] = {}
    for rel, entry in snapshot.items():
        full = os.path.normpath(os.path.join(root, rel))
        if not os.path.isfile(full):
            out[rel] = "missing"
            continue
        if _hash_file(full) != entry.get("sha256"):
            out[rel] = "hash-changed"
            continue
        if strict_mtime and os.stat(full).st_mtime_ns != entry.get("mtime_ns"):
            out[rel] = "mtime-changed"
    return out


def run_build_probe(tree: str, argv: List[str], timeout: int = 60,
                    extra_args: Optional[List[str]] = None) -> Dict[str, Any]:
    """Run a REAL build/syntax probe inside `tree`. The timeout is a DISTINCT
    outcome (``timed_out: True``) - a build that was killed for running too
    long is a refusal cause, never a green and never a generic 'failed'."""
    cmd = [str(a) for a in (argv or [])] + [str(a) for a in (extra_args or [])]
    code, out, err = run_command(cmd, cwd=tree, timeout=timeout)
    timed_out = (err or "").lstrip().startswith("Timeout expired")
    return {"ok": (code == 0 and not timed_out), "timed_out": timed_out,
            "exit_code": code if isinstance(code, int) else None,
            "detail": (err or out or "")[:400]}


def _audit(audit_path: Optional[str], record: Dict[str, Any]) -> None:
    if not audit_path:
        return
    os.makedirs(os.path.dirname(os.path.abspath(audit_path)), exist_ok=True)
    with open(audit_path, "a", encoding="utf-8", newline="\n") as fh:
        fh.write(json.dumps(record, ensure_ascii=False) + "\n")


def _apply_atomic(tree: str, rel: str, content: str) -> str:
    full = os.path.normpath(os.path.join(os.path.abspath(tree), rel))
    os.makedirs(os.path.dirname(full) or full, exist_ok=True)
    tmp = full + ".s2gate.tmp"
    with open(tmp, "w", encoding="utf-8", newline="") as fh:
        fh.write(content)
    os.replace(tmp, full)
    return full


def gate_apply(tree: str, files: Dict[str, str],
               snapshot: Dict[str, Dict[str, Any]],
               approval: Optional[Dict[str, Any]] = None,
               build_fn: Optional[BuildProbe] = None,
               syntax_fn: Optional[BuildProbe] = None,
               audit_path: Optional[str] = None,
               strict_mtime: bool = True) -> Dict[str, Any]:
    """Refuse-or-apply `files` onto `tree`, with sandbox-first verification.

    The patches are verified on a THROWAWAY COPY first (syntax probe, then the
    build probe); only an allowed verdict touches the real tree, applied
    file-by-file with atomic replace. The verdict dict is always returned
    (never raises for policy refusals) and mirrored into the audit file."""
    verdict: Dict[str, Any] = {"verdict": None, "files": sorted(files),
                               "reasons": {}, "evidence_level": "static-only",
                               "build": "skipped:not configured",
                               "syntax": "skipped:not configured",
                               "approval": None, "applied": [],
                               "before_sha256": {}, "after_sha256": {}}

    def finish(v: str, reasons: Optional[Dict[str, str]] = None) -> Dict[str, Any]:
        verdict["verdict"] = v
        verdict["reasons"] = reasons or {}
        rec = {"verdict": v, "files": verdict["files"],
               "reasons": verdict["reasons"],
               "approval": verdict["approval"],
               "evidence_level": verdict["evidence_level"],
               "build": verdict["build"], "syntax": verdict["syntax"],
               "before_sha256": verdict["before_sha256"],
               "after_sha256": verdict["after_sha256"],
               "tree": os.path.abspath(tree)}
        _audit(audit_path, rec)
        return verdict

    # gate 1: the human approval record (never created here, never faked)
    if not (isinstance(approval, dict) and approval.get("granted")
            and approval.get("by")):
        verdict["approval"] = "absent"
        return finish("REJECTED_NO_APPROVAL",
                      {"approval": "no human approval record supplied"})
    verdict["approval"] = {"by": str(approval.get("by")),
                           "role": str(approval.get("role") or ""),
                           "label": str(approval.get("label") or "")}

    # gate 2: staleness - the tree must still be the one that was scanned
    stale = stale_reasons(tree, snapshot, strict_mtime=strict_mtime)
    if stale:
        return finish("REJECTED_STALE", stale)

    # gate 3 + 4: verify the PATCHED tree in a throwaway sandbox first
    tmp = tempfile.mkdtemp(prefix="s2gate-")
    sandbox = os.path.join(tmp, "tree")
    try:
        shutil.copytree(tree, sandbox)
        for rel, content in files.items():
            _apply_atomic(sandbox, rel, content)
        if syntax_fn is not None:
            rec = syntax_fn(sandbox)
            ok = bool(rec.get("ok"))
            verdict["syntax"] = ("ok" if ok else
                                 ("timeout" if rec.get("timed_out")
                                  else "failed"))
            if rec.get("timed_out"):
                return finish("REJECTED_SYNTAX",
                              {"syntax": "syntax probe timed out"})
            if not ok:
                return finish("REJECTED_SYNTAX",
                              {"syntax": (rec.get("detail") or "syntax probe failed")[:200]})
        if build_fn is not None:
            rec = build_fn(sandbox)
            ok = bool(rec.get("ok"))
            verdict["build"] = ("ok" if ok else
                                ("timeout" if rec.get("timed_out") else "failed"))
            if rec.get("timed_out"):
                return finish("REJECTED_BUILD_TIMEOUT",
                              {"build": (rec.get("detail")
                                         or "build probe timed out")[:200]})
            if not ok:
                return finish("REJECTED_BUILD_FAILED",
                              {"build": (rec.get("detail")
                                         or "build probe failed")[:200]})
            verdict["evidence_level"] = "build-proven"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)

    # allowed: apply to the real tree, audit before/after hashes
    verdict["before_sha256"] = {rel: snapshot.get(rel, {}).get("sha256")
                                for rel in files}
    for rel, content in files.items():
        _apply_atomic(tree, rel, content)
        verdict["applied"].append(rel)
    verdict["after_sha256"] = {
        rel: _hash_file(os.path.normpath(os.path.join(os.path.abspath(tree), rel)))
        for rel in files}
    return finish("APPLY_ALLOWED")


__all__ = ["snapshot_tree", "stale_reasons", "run_build_probe", "gate_apply"]
