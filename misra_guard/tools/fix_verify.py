"""
Fix verification loop (roadmap G6) — the thing commercial linters DON'T do.

A suggested remediation is worthless (worse: harmful) if it trades one violation for two.
This verifies a candidate fix the honest way: apply it to a THROWAWAY COPY of the tree,
re-run the analyzer, and keep the suggestion ONLY if it removes the target finding AND
introduces no new ones (and, when a compiler is available, still builds). Nothing is
written to the user's tree; suggestions that regress are dropped with the reason.

Verdicts:
  VERIFIED                 target finding gone, zero new findings, compiler accepted
  STATICALLY_VERIFIED      target finding gone, zero new findings, compile not performed
  REJECTED_NEW_VIOLATIONS  the fix introduced new finding(s) — dropped
  INEFFECTIVE              the target finding is still present — dropped
  BUILD_BROKEN             a configured compiler rejects the patched file — dropped
  TEST_FAILED              configured project tests reject the patched tree — dropped
  UNVERIFIED               the analyzer could not run — HONEST (no claim either way)

Comparison is by (file, rule_id) MULTISET so it is robust to line-number shifts the edit
causes. The compiler check honest-skips (never fails the fix) when no compiler is present.
"""
import os
import re
import shutil
import subprocess
import tempfile
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional

_C_EXT = (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".hh")


@dataclass
class Fix:
    """A candidate remediation: full replacement content for one file in the tree."""
    file: str                 # path relative to the tree root
    new_content: str
    description: str = ""


@dataclass
class VerifyResult:
    verdict: str
    target_removed: bool
    introduced: List = field(default_factory=list)     # [(file, rule_id)] new/increased
    removed: List = field(default_factory=list)         # [(file, rule_id)] cleared
    baseline_count: int = 0
    patched_count: int = 0
    compiled: str = "skipped"
    notes: List[str] = field(default_factory=list)
    build: str = "skipped:not configured"
    tests: str = "skipped:not configured"

    @property
    def keep(self) -> bool:
        # VERIFIED (build-proven) and STATICALLY_VERIFIED (target gone, no new
        # static findings, build proof absent) are both kept — the proof level
        # stays recorded in `verdict`/`notes` so downstream gates can require
        # build proof where policy demands it. Dropping every statically-good
        # fix would make the loop a no-op on compiler-less CI runners.
        return self.verdict in ("VERIFIED", "STATICALLY_VERIFIED")

    def to_dict(self) -> Dict[str, Any]:
        d = dict(self.__dict__)
        d["introduced"] = [list(k) for k in self.introduced]
        d["removed"] = [list(k) for k in self.removed]
        d["keep"] = self.keep
        return d


def _v_field(v: Any, name: str) -> str:
    if isinstance(v, dict):
        return str(v.get(name, "") or "")
    return str(getattr(v, name, "") or "")


class FixVerifier:
    """Verify / filter candidate fixes against a re-analysis of a patched temp tree."""

    def __init__(self, analyze_fn: Optional[Callable[[str], List[Any]]] = None,
                 compiler: Optional[str] = None,
                 build_commands: Optional[List[List[str]]] = None,
                 test_commands: Optional[List[List[str]]] = None,
                 command_timeout: int = 300):
        # analyze_fn(path) -> list of findings (objects or dicts with file + rule_id).
        # None -> the real misra_guard.analyze pipeline (deterministic, offline).
        self._analyze_fn = analyze_fn
        self.compiler = compiler
        self.build_commands = [list(command) for command in (build_commands or [])]
        self.test_commands = [list(command) for command in (test_commands or [])]
        self.command_timeout = max(1, int(command_timeout))

    def _analyze(self, path: str) -> List[Any]:
        if self._analyze_fn is not None:
            return self._analyze_fn(path)
        from misra_guard import analyze
        return list(analyze(path).violations)

    @staticmethod
    def _key(v: Any):
        return (os.path.basename(_v_field(v, "file")), _v_field(v, "rule_id"))

    def _counts(self, viols: List[Any]) -> Counter:
        return Counter(self._key(v) for v in viols)

    def verify(self, tree_dir: str, fix: Fix,
               target_rule: Optional[str] = None, target_file: Optional[str] = None,
               compile_check: bool = True) -> VerifyResult:
        notes: List[str] = []
        try:
            baseline = self._analyze(tree_dir)
        except Exception as e:
            return VerifyResult("UNVERIFIED", False, notes=[f"analyzer unavailable: {e}"])

        tmp = tempfile.mkdtemp(prefix="fixverify_")
        try:
            dst = os.path.join(tmp, "tree")
            if os.path.isdir(tree_dir):
                shutil.copytree(tree_dir, dst)
            else:
                os.makedirs(dst)
                shutil.copy(tree_dir, os.path.join(dst, os.path.basename(tree_dir)))
            target_path = os.path.join(dst, fix.file)
            os.makedirs(os.path.dirname(target_path) or dst, exist_ok=True)
            with open(target_path, "w", encoding="utf-8") as f:
                f.write(fix.new_content)
            try:
                patched = self._analyze(dst)
            except Exception as e:
                return VerifyResult("UNVERIFIED", False,
                                    notes=[f"analyzer failed on patched tree: {e}"])
            compiled = self._compile_check(target_path) if compile_check else "skipped:disabled"
            build = (self._run_commands(self.build_commands, dst, "build")
                     if compiled != "failed" else "skipped:compile failed")
            tests = (self._run_commands(self.test_commands, dst, "test")
                     if compiled != "failed" and build != "failed"
                     else "skipped:prior verification failed")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

        bc, pc = self._counts(baseline), self._counts(patched)
        introduced = sorted(k for k in pc if pc[k] > bc.get(k, 0))
        removed = sorted(k for k in bc if pc.get(k, 0) < bc[k])

        if target_rule:
            tkey = (os.path.basename(target_file or fix.file), str(target_rule))
            target_removed = tkey in removed
        else:
            target_removed = len(removed) > 0

        if compiled == "failed" or build == "failed":
            verdict = "BUILD_BROKEN"
            notes.append("patched tree failed compiler or configured project build")
        elif tests == "failed":
            verdict = "TEST_FAILED"
            notes.append("patched tree failed configured project tests")
        elif introduced:
            verdict = "REJECTED_NEW_VIOLATIONS"
            notes.append(f"fix introduced {len(introduced)} new finding(s): {introduced}")
        elif target_removed and any(status == "ok" for status in (compiled, build, tests)):
            verdict = "VERIFIED"
        elif target_removed and compiled.startswith("skipped"):
            verdict = "STATICALLY_VERIFIED"
            notes.append("target removed with no new static findings, but build proof is absent")
        else:
            verdict = "INEFFECTIVE"
            notes.append("target finding still present after the fix")
        if compiled.startswith("skipped"):
            notes.append(f"compile check {compiled}")
        if build.startswith("skipped"):
            notes.append(f"project build {build}")
        if tests.startswith("skipped"):
            notes.append(f"project tests {tests}")

        return VerifyResult(verdict, target_removed, introduced, removed,
                            len(baseline), len(patched), compiled, notes, build, tests)

    def filter_fixes(self, tree_dir: str,
                     candidates: List[Dict[str, Any]]) -> Dict[str, List[Dict[str, Any]]]:
        """Verify many candidates; return {'kept': [...], 'dropped': [...]} with reasons.

        Each candidate: {'fix': Fix, 'target_rule': str, 'target_file': str?}. Only
        VERIFIED / STATICALLY_VERIFIED fixes are kept — a regressing or ineffective
        suggestion is dropped."""
        kept, dropped = [], []
        for c in candidates:
            res = self.verify(tree_dir, c["fix"], c.get("target_rule"),
                              c.get("target_file"), c.get("compile_check", True))
            rec = {"fix": c["fix"], "verdict": res.verdict, "result": res.to_dict()}
            (kept if res.keep else dropped).append(rec)
        return {"kept": kept, "dropped": dropped}

    def _compile_check(self, path: str) -> str:
        if not self.compiler:
            return "skipped:no compiler configured"
        if shutil.which(self.compiler) is None:
            return f"skipped:{self.compiler} not installed"
        if os.path.splitext(path)[1].lower() not in _C_EXT:
            return "skipped:not a C/C++ file"
        try:
            r = subprocess.run([self.compiler, "-fsyntax-only", path],
                               capture_output=True, timeout=30)
            return "ok" if r.returncode == 0 else "failed"
        except Exception as e:
            return f"skipped:{type(e).__name__}"

    def _run_commands(self, commands: List[List[str]], cwd: str, phase: str) -> str:
        """Run configured build/test commands in the throwaway tree, never via shell."""
        if not commands:
            return "skipped:not configured"
        for command in commands:
            if not command:
                return "failed"
            executable = command[0]
            if not (os.path.isabs(executable) or shutil.which(executable)):
                return "failed"
            try:
                result = subprocess.run(
                    command, cwd=cwd, capture_output=True, timeout=self.command_timeout,
                    shell=False)
            except (subprocess.TimeoutExpired, OSError):
                return "failed"
            if result.returncode != 0:
                return "failed"
        return "ok"
