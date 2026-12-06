"""Hardened tar extraction for untrusted firmware / container images.

The project extracts tar archives from firmware images and OCI/Docker layers.
A name-prefix check before ``tar.extractall`` is NOT sufficient: tar members
can be symlinks or hardlinks whose *target* (``linkname``) escapes the
destination, special files (character/block devices, FIFOs), or a decompression
bomb (few compressed bytes -> enormous or innumerable files). This module vets
every member and extracts the survivors one at a time so a single malicious
member cannot escape the root nor abort the whole extraction.

What it blocks / bounds:
  * Path traversal        - member path resolving outside the extract root
                            (``os.sep`` boundary, so /root_foo != /root).
  * Absolute paths        - leading '/' is stripped before the boundary check.
  * Symlink/hardlink escape - the resolved link *target* must also stay inside
                            the extract root; links that point outside are
                            skipped (prevents later writes "through" the link).
  * Special files         - device / FIFO / other non file/dir/link members.
  * Archive bombs         - per-file byte cap, total-bytes cap, file-count cap.
  * Runaway extraction    - wall-clock time budget.

Everything skipped is reported (name + reason) so callers can record exactly
what was and was NOT extracted instead of silently claiming success.
"""
from __future__ import annotations

import os
import tarfile
import time
from dataclasses import dataclass, field
from typing import Iterable, List, Optional, Tuple

# Conservative defaults for untrusted input. Callers may tighten them.
DEFAULT_MAX_FILES = 200_000
DEFAULT_MAX_TOTAL_BYTES = 2 * 1024 ** 3      # 2 GiB uncompressed
DEFAULT_MAX_FILE_BYTES = 512 * 1024 ** 2     # 512 MiB for a single member
DEFAULT_TIME_BUDGET_S = 180.0


@dataclass
class ExtractReport:
    extracted_files: int = 0
    extracted_dirs: int = 0
    total_bytes: int = 0
    skipped: List[Tuple[str, str]] = field(default_factory=list)  # (name, reason)
    errors: List[Tuple[str, str]] = field(default_factory=list)   # (name, error)
    limit_hit: Optional[str] = None           # set when a bomb/time cap stopped us

    def note(self) -> str:
        """One-line ASCII summary suitable for engine_notes."""
        parts = [
            f"extracted {self.extracted_files} file(s), {self.extracted_dirs} dir(s), "
            f"{self.total_bytes} byte(s)"
        ]
        if self.skipped:
            parts.append(f"skipped {len(self.skipped)} unsafe member(s)")
        if self.errors:
            parts.append(f"{len(self.errors)} extract error(s)")
        if self.limit_hit:
            parts.append(f"LIMIT: {self.limit_hit}")
        return "; ".join(parts)


def _within(abs_path: str, abs_root: str) -> bool:
    """True if abs_path is the root itself or strictly inside it."""
    return abs_path == abs_root or abs_path.startswith(abs_root + os.sep)


def vet_member(member: "tarfile.TarInfo", abs_root: str
               ) -> Tuple[bool, Optional[str]]:
    """Return (is_safe, skip_reason). Mutates member.name to a relative path.

    Does NOT enforce byte/count/time limits - those are stateful and handled by
    the extraction loop so the decision can account for running totals.
    """
    member.name = member.name.lstrip("/")
    name = member.name
    if not name or name in (".", ".."):
        return (False, "empty or dot name")

    abs_member = os.path.abspath(os.path.join(abs_root, name))
    if not _within(abs_member, abs_root):
        return (False, "path traversal (name escapes root)")

    if member.isdir():
        return (True, None)

    if member.issym() or member.islnk():
        link = member.linkname or ""
        # Symlink target is relative to the link's own directory; a hardlink's
        # linkname is an archive path relative to the extract root.
        base = os.path.dirname(abs_member) if member.issym() else abs_root
        target_abs = os.path.abspath(os.path.join(base, link))
        if not _within(target_abs, abs_root):
            kind = "symlink" if member.issym() else "hardlink"
            return (False, f"{kind} target escapes root -> {link}")
        return (True, None)

    if member.isfile():
        return (True, None)

    # Everything else: char/block device, FIFO, contiguous, GNU types, etc.
    return (False, f"special member type {member.type!r}")


def vet_and_extract(
    tar: "tarfile.TarFile",
    extract_dir: str,
    *,
    members: Optional[Iterable["tarfile.TarInfo"]] = None,
    max_files: int = DEFAULT_MAX_FILES,
    max_total_bytes: int = DEFAULT_MAX_TOTAL_BYTES,
    max_file_bytes: int = DEFAULT_MAX_FILE_BYTES,
    time_budget_s: float = DEFAULT_TIME_BUDGET_S,
    start: Optional[float] = None,
) -> ExtractReport:
    """Vet every member and extract the safe ones one at a time.

    Returns an ExtractReport recording what was extracted and, crucially, what
    was skipped and why, plus the limit that stopped extraction (if any).
    """
    abs_root = os.path.abspath(extract_dir)
    os.makedirs(abs_root, exist_ok=True)
    report = ExtractReport()
    start = time.monotonic() if start is None else start
    member_iter = tar.getmembers() if members is None else members

    for member in member_iter:
        if time_budget_s and (time.monotonic() - start) > time_budget_s:
            report.limit_hit = f"time budget {time_budget_s}s exceeded"
            break

        safe, reason = vet_member(member, abs_root)
        if not safe:
            report.skipped.append((member.name, reason or "unsafe"))
            continue

        is_regular = member.isfile()
        if is_regular and max_file_bytes and member.size > max_file_bytes:
            report.skipped.append(
                (member.name, f"file exceeds {max_file_bytes} byte cap "
                              f"({member.size})"))
            continue
        if is_regular and max_total_bytes and (
                report.total_bytes + member.size > max_total_bytes):
            report.limit_hit = (
                f"total-bytes budget {max_total_bytes} exceeded")
            break
        if (report.extracted_files + report.extracted_dirs) >= max_files:
            report.limit_hit = f"file-count budget {max_files} exceeded"
            break

        try:
            # set_attrs=False: never restore archive-supplied permissions/owner
            # /mtime onto the host. filter is passed where supported for an
            # extra stdlib-level guard (our vetting is the primary defense).
            try:
                tar.extract(member, path=abs_root, set_attrs=False,
                            filter="data")
            except TypeError:
                # Python < 3.12 has no `filter` kwarg.
                tar.extract(member, path=abs_root, set_attrs=False)
        except Exception as e:  # pragma: no cover - per-member robustness
            report.errors.append((member.name, str(e)))
            continue

        if member.isdir():
            report.extracted_dirs += 1
        else:
            report.extracted_files += 1
            if is_regular:
                report.total_bytes += member.size

    return report


@dataclass
class TreeAudit:
    """What an external extractor (binwalk, 7z, ...) actually left on disk."""
    files: int = 0
    dirs: int = 0
    total_bytes: int = 0
    neutralized_links: List[Tuple[str, str]] = field(default_factory=list)  # (rel, target)
    truncated: bool = False

    def note(self) -> str:
        s = (f"{self.files} file(s), {self.dirs} dir(s), {self.total_bytes} byte(s) "
             f"on disk")
        if self.neutralized_links:
            s += f"; neutralized {len(self.neutralized_links)} escaping symlink(s)"
        if self.truncated:
            s += "; audit truncated at file cap"
        return s


def audit_extracted_tree(root: str, *, max_entries: int = DEFAULT_MAX_FILES * 2,
                         neutralize_links: bool = True) -> TreeAudit:
    """Audit a directory produced by an external extractor.

    * Counts the files/bytes that REALLY exist, so "extraction succeeded" can be
      distinguished from "extractor exited 0 but wrote nothing".
    * Removes symlinks whose real target resolves outside ``root``. Downstream
      scanners open files under the unpacked path; an untrusted image that ships
      ``etc/passwd -> /etc/passwd`` (or a ``../`` chain) would otherwise make
      them read HOST files. Links are deleted (never followed) and recorded.
    """
    audit = TreeAudit()
    abs_root = os.path.realpath(root)
    if not os.path.isdir(abs_root):
        return audit
    seen = 0
    for dirpath, dirnames, filenames in os.walk(abs_root, followlinks=False):
        for d in list(dirnames):
            full = os.path.join(dirpath, d)
            if os.path.islink(full):
                dirnames.remove(d)           # never descend through a dir symlink
                _audit_link(full, abs_root, audit, neutralize_links)
            else:
                audit.dirs += 1
        for f in filenames:
            seen += 1
            if seen > max_entries:
                audit.truncated = True
                return audit
            full = os.path.join(dirpath, f)
            if os.path.islink(full):
                _audit_link(full, abs_root, audit, neutralize_links)
                continue
            try:
                audit.total_bytes += os.path.getsize(full)
                audit.files += 1
            except OSError:
                continue
    return audit


def _audit_link(path: str, abs_root: str, audit: TreeAudit, neutralize: bool) -> None:
    try:
        target = os.readlink(path)
    except OSError:
        return
    resolved = os.path.realpath(path)
    if _within(resolved, abs_root):
        return
    audit.neutralized_links.append((os.path.relpath(path, abs_root), target))
    if neutralize:
        try:
            os.remove(path)
        except OSError:
            pass


def safe_extract_tar_path(
    tar_path: str,
    extract_dir: str,
    **limits,
) -> ExtractReport:
    """Open a tar archive by path and extract it safely. See vet_and_extract."""
    with tarfile.open(tar_path, "r:*") as tar:
        return vet_and_extract(tar, extract_dir, **limits)
