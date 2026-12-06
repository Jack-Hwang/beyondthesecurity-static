"""Honest external-tool health probes.

`os.path.exists(binary)` is NOT proof a tool can run. A truncated download, a
wrong-architecture binary, or a missing runtime DLL all pass an existence check
yet emit nothing when invoked. An empty tool output is then indistinguishable
from "ran clean", so the MISRA coverage ledger would mark rules as
``checked_external_no_violation`` - a fabricated compliance claim (CLAUDE.md 2.1).

`tool_is_runnable` gates health on ACTUAL execution: the tool must exit 0 on a
cheap probe (default ``--version``). A clean exit proves the binary loads and
runs on this host; a corrupt/absent/incompatible binary returns non-zero (or the
launcher raises, which ``run_command`` maps to a negative exit code). Results are
cached per process so repeated analyses do not re-spawn the probe.

Note: a ``--version`` banner is not required to contain the tool's own name -
e.g. ``clang-tidy --version`` prints only "LLVM ..." - so a name/needle match
would produce false negatives. Exit code is the honest, tool-agnostic signal.
"""
from __future__ import annotations

from functools import lru_cache
from typing import Optional, Tuple

from common.file_utils import run_command


@lru_cache(maxsize=None)
def tool_is_runnable(executable: Optional[str],
                     probe_args: Tuple[str, ...] = ("--version",),
                     timeout: int = 10) -> bool:
    """True only if ``executable`` actually runs (exit 0 on the probe).

    Cached per process keyed by (executable, probe_args, timeout). A short
    timeout guarantees a broken installation never blocks the pipeline.
    """
    if not executable:
        return False
    code, _out, _err = run_command([executable, *probe_args], timeout=timeout)
    return code == 0


def clear_cache() -> None:
    """Forget cached probe results (e.g. after installing a tool mid-session)."""
    tool_is_runnable.cache_clear()


__all__ = ["tool_is_runnable", "clear_cache"]
