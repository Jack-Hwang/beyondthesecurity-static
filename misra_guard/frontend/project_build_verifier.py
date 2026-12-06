"""Registered real-project build verifier (P1-ST-1, DEV-1).

The default SAST sandbox build check runs ``clang -fsyntax-only`` over the
sandbox tree - real, but NOT the project's own build (no target options from
the vendor toolchain, no generated sources, no link step). This module adds
the honest upgrade path: a build command REGISTERED SERVER-SIDE (never client
supplied) is executed inside the isolated sandbox, with exit code + captured
log + log hash recorded as evidence.

Registry sources (both server-side only):
  * module-level :func:`register_build_command`
  * env ``ECU_FIX_BUILD_COMMANDS`` = "id=command;id2=command2"

Without a registered command there is nothing to run - callers keep their
INCONCLUSIVE behaviour (a project build that did not run is never green).
"""
from __future__ import annotations

import os
from typing import Dict, List, Optional, Tuple

from common import evidence_manifest as EM
from common.file_utils import run_command

BUILD_COMMANDS: Dict[str, str] = {}
_TIMEOUT = 600


def _seed_from_env() -> None:
    spec = os.environ.get("ECU_FIX_BUILD_COMMANDS", "") or ""
    for part in spec.split(";"):
        part = part.strip()
        if not part or "=" not in part:
            continue
        bid, _, cmd = part.partition("=")
        if bid.strip() and cmd.strip():
            BUILD_COMMANDS[bid.strip()] = cmd.strip()


_seed_from_env()


def register_build_command(build_id: str, command: str) -> Optional[str]:
    """Register a build command under an id (server-side). Returns the command
    or None for an empty id/command."""
    if not (isinstance(build_id, str) and build_id.strip()
            and isinstance(command, str) and command.strip()):
        return None
    BUILD_COMMANDS[build_id.strip()] = command.strip()
    return BUILD_COMMANDS[build_id.strip()]


def registered_build_commands() -> Dict[str, str]:
    return dict(BUILD_COMMANDS)


def _build_argv(command: str) -> List[str]:
    """A robust argv for a registered command string.

    On Windows ``cmd /c "<quoted exe> args"`` mangles a leading quote (the
    classic cmd rule), so a command without shell metacharacters is shlex-split
    and executed DIRECTLY; anything shell-flavored goes through cmd with the
    extra outer quotes that make cmd's parser behave."""
    if os.name != "nt":
        return ["sh", "-c", command]
    if not (set(command) & set("&|<>%^")):
        try:
            import shlex
            parts = [p.strip('"') for p in shlex.split(command, posix=False)]
            if parts and (os.path.isfile(parts[0]) or _which(parts[0])):
                return parts
        except ValueError:
            pass
    if command.lstrip().startswith('"'):
        return ["cmd", "/c", '"%s"' % command.lstrip()]
    return ["cmd", "/c", command]


def _which(name: str) -> Optional[str]:
    import shutil
    return shutil.which(name)


def run_project_build(command: str, sandbox_tree: str,
                      timeout: int = _TIMEOUT) -> Dict[str, object]:
    """Execute a REGISTERED build command inside the sandbox tree.

    Returns the verifier record: name/kind 'build', available=True,
    ran=True once executed, ok=(exit 0), the exact command, exit code and the
    sha256 of the captured log. A missing sandbox tree is available-but-not-run
    (never green). A build killed by the timeout budget carries
    ``timed_out=True`` + a distinct ``reason`` (Batch S2: a timeout is a
    refusal cause of its own - never a green, never a generic failure)."""
    rec: Dict[str, object] = {"name": "project-build", "kind": "build",
                              "available": True, "ran": False, "ok": False,
                              "exit_code": None, "command": command,
                              "log_hash": "", "timed_out": False, "reason": ""}
    if not (sandbox_tree and os.path.isdir(sandbox_tree)):
        rec["log_hash"] = EM.hash_text("sandbox tree missing - project build not run")
        return rec
    argv = _build_argv(command)
    code, out, err = run_command(argv, cwd=sandbox_tree, timeout=timeout)
    log = (out or "") + "\n" + (err or "")
    rec["ran"] = True
    timed_out = (err or "").lstrip().startswith("Timeout expired")
    rec["timed_out"] = timed_out
    if timed_out:
        rec["reason"] = "build timeout after %ds" % int(timeout)
    rec["ok"] = (code == 0 and not timed_out)
    rec["exit_code"] = int(code) if isinstance(code, int) else None
    rec["log_hash"] = EM.hash_text(log)
    rec["log"] = log
    return rec


def verifier_for_registered_commands() -> List:
    """Injected verifier callables for every REGISTERED build command (empty
    when none are registered - the clang syntax check then remains the build
    evidence and nothing regresses)."""
    def _make(command: str):
        def _verifier(sandbox) -> Dict[str, object]:
            tree = ""
            try:
                tree = getattr(sandbox, "tree", "") or getattr(sandbox, "root", "") or ""
            except Exception:
                tree = ""
            return run_project_build(command, tree if isinstance(tree, str) else "")
        return _verifier
    return [_make(cmd) for cmd in BUILD_COMMANDS.values()]


__all__ = ["BUILD_COMMANDS", "register_build_command", "registered_build_commands",
           "run_project_build", "verifier_for_registered_commands"]
