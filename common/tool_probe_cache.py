"""Small process-wide TTL cache for external-tool availability probes.

Why: a probe such as ``semgrep --version`` costs ~5 s on a cold Python start,
and one SAST scan asked the same question ~10 times (engine health, per-file
runner, security runner, per file).  Measured on the two-file sample folder:
~36 s of a 76 s scan were repeated ``--version`` probes.  Besides the wasted
time, every probe has a 10 s timeout, so a loaded machine could flip an
installed tool to "missing" between two calls of the same scan.

The cache stores the *boolean* outcome only for ``ttl`` seconds (default 120);
a tool installed mid-session is picked up after the TTL, and ``clear()`` drops
everything (tests, "re-check tools" buttons).  Callers put whatever makes the
answer differ into ``key`` (executable path, the callable used to probe) so
unit tests that substitute the command runner never see a stale entry.
"""
from __future__ import annotations

import threading
import time
from typing import Any, Callable, Dict, Hashable, Tuple

DEFAULT_TTL = 120.0

_lock = threading.Lock()
_cache: Dict[Hashable, Tuple[float, Any]] = {}


def cached_probe(key: Hashable, probe: Callable[[], Any], ttl: float = DEFAULT_TTL) -> Any:
    """Return ``probe()``'s result, reusing a result younger than ``ttl`` s."""
    now = time.monotonic()
    with _lock:
        hit = _cache.get(key)
        if hit is not None and ttl > 0 and (now - hit[0]) < ttl:
            return hit[1]
    value = probe()                      # run outside the lock: probes are slow
    with _lock:
        _cache[key] = (time.monotonic(), value)
    return value


def clear() -> None:
    with _lock:
        _cache.clear()
