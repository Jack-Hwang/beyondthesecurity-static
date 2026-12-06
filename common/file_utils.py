import os
import shutil
import hashlib
import logging
import subprocess
from typing import List, Union, Tuple, Optional
from config import settings

logger = logging.getLogger("FileUtils")

def run_command(cmd: Union[str, List[str]], cwd: Optional[str] = None, shell: bool = False,
                timeout: int = 300) -> Tuple[int, str, str]:
    """
    Runs a shell command on the host (Windows).
    Returns (exit_code, stdout, stderr).

    timeout: seconds before the child process is *killed* (default 300).
             Always pass a short timeout (e.g. timeout=10) for tool version
             probes so a broken installation never blocks the pipeline.
    """
    try:
        if isinstance(cmd, list) and shell:
            # Join list into string if shell=True is requested
            cmd = " ".join(cmd)

        logger.info(f"Running command: {cmd} (cwd={cwd})")
        # Use Popen + communicate so we can kill the child on timeout.
        # subprocess.run() raises TimeoutExpired but does NOT kill the process,
        # leaving it as a zombie that consumes CPU/memory until the OS reaps it.
        with subprocess.Popen(
            cmd,
            cwd=cwd,
            shell=shell,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        ) as proc:
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
                return proc.returncode, stdout, stderr
            except subprocess.TimeoutExpired:
                proc.kill()
                # Drain pipes after kill to avoid deadlock; cap at 5s.
                try:
                    stdout, stderr = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    stdout, stderr = "", ""
                logger.error(
                    f"Command timed out after {timeout}s and was killed: {cmd}"
                )
                return -1, stdout or "", f"Timeout expired after {timeout}s"
    except Exception as e:
        logger.error(f"Command execution error: {cmd}. Error: {e}")
        return -1, "", str(e)

def run_wsl_command(cmd: Union[str, List[str]], wsl_cwd: Optional[str] = None,
                    timeout: int = 300) -> Tuple[int, str, str]:
    """
    Runs a command inside the configured WSL distribution.
    If cmd is a string, it's executed as a shell command.
    If it's a list, it's joined or passed as separate arguments.
    Returns (exit_code, stdout, stderr).
    timeout: seconds before the WSL child process is killed (default 300).
    """
    if not settings.WSL_ENABLED:
        logger.warning("WSL is disabled in settings. Skipping WSL command.")
        return -1, "", "WSL is disabled in configuration"

    distro = settings.WSL_DISTRO
    # Build the WSL command: wsl -d <distro> [--cd <wsl_cwd>] -- <command>
    wsl_prefix = ["wsl", "-d", distro]

    if wsl_cwd:
        # Note: newer wsl supports --cd. For older wsl, we can prepend `cd <cwd> && ` to the command.
        # Let's convert Windows path to WSL path if needed, or assume it's already a WSL path.
        wsl_prefix.extend(["--cd", wsl_cwd])

    wsl_prefix.append("--")

    if isinstance(cmd, str):
        # Run inside a bash shell
        full_cmd = wsl_prefix + ["bash", "-c", cmd]
    else:
        full_cmd = wsl_prefix + cmd

    logger.info(f"Running WSL command: {' '.join(full_cmd)}")
    try:
        with subprocess.Popen(
            full_cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            errors="replace",
        ) as proc:
            try:
                stdout, stderr = proc.communicate(timeout=timeout)
                return proc.returncode, stdout, stderr
            except subprocess.TimeoutExpired:
                proc.kill()
                # Drain pipes after kill; cap at 5s to avoid infinite block.
                try:
                    stdout, stderr = proc.communicate(timeout=5)
                except subprocess.TimeoutExpired:
                    stdout, stderr = "", ""
                logger.error(f"WSL command timed out after {timeout}s and was killed.")
                return -1, stdout or "", f"WSL Timeout expired after {timeout}s"
    except Exception as e:
        logger.error(f"WSL command execution error. Error: {e}")
        return -1, "", str(e)

def run_capture(cmd: Union[str, List[str]], *, timeout: int,
                cwd: Optional[str] = None, shell: bool = False
                ) -> "subprocess.CompletedProcess":
    """subprocess.run that NEVER raises UnicodeDecodeError on binary tool output.

    External binary-analysis tools (binwalk, strings, readelf, objdump, and
    wsl.exe itself) emit bytes that are not valid UTF-8 when pointed at firmware
    or opaque/encrypted blobs. ``subprocess.run(..., text=True)`` without an
    explicit ``errors=`` decodes stdout/stderr in a background reader thread; a
    UnicodeDecodeError there is swallowed as an *unraisable* thread exception
    (PytestUnhandledThreadExceptionWarning) and silently truncates the captured
    output -> lost logs and mis-analysis of the firmware. Decoding with
    ``errors="replace"`` makes the decode total so output is never dropped.

    Drop-in replacement for ``subprocess.run(cmd, capture_output=True,
    text=True, timeout=...)``; returns a CompletedProcess with ``str`` stdout
    and stderr (invalid bytes shown as U+FFFD).
    """
    return subprocess.run(
        cmd, cwd=cwd, shell=shell, capture_output=True,
        encoding="utf-8", errors="replace", timeout=timeout,
    )

def to_wsl_path(win_path: str) -> str:
    """
    Converts a Windows absolute path (e.g. C:\\foo\\bar) to a WSL path (/mnt/c/foo/bar).
    """
    normalized = os.path.abspath(win_path).replace("\\", "/")
    if ":" in normalized:
        parts = normalized.split(":")
        drive = parts[0].lower()
        path = parts[1]
        return f"/mnt/{drive}{path}"
    return normalized

def calculate_sha256(filepath: str) -> str:
    """
    Calculates the SHA-256 checksum of a file.
    """
    sha256_hash = hashlib.sha256()
    try:
        with open(filepath, "rb") as f:
            for byte_block in iter(lambda: f.read(4096), b""):
                sha256_hash.update(byte_block)
        return sha256_hash.hexdigest()
    except Exception as e:
        logger.error(f"Failed to calculate SHA-256 for {filepath}: {e}")
        return ""

def safe_extract_tar(tar_path: str, extract_dir: str):
    """
    Safely extracts a tar archive to a directory.

    Delegates to common.archive_safety, which blocks path traversal AND the
    cases a name-only check misses: symlink/hardlink targets that escape the
    root, special files (device/FIFO), and decompression bombs (per-file /
    total-byte / file-count / time caps). Unsafe members are skipped and
    recorded rather than silently extracted.

    Returns the ExtractReport (what was and was not extracted).
    """
    from common.archive_safety import safe_extract_tar_path  # noqa: PLC0415
    return safe_extract_tar_path(tar_path, extract_dir)

def find_files_by_extensions(dir_path: str, extensions: List[str]) -> List[str]:
    """
    Recursively finds all files in dir_path matching any of the extensions.
    extensions should include dot, e.g. ['.c', '.cpp', '.h']
    """
    matches = []
    for root, _, files in os.walk(dir_path):
        for file in files:
            ext = os.path.splitext(file)[1].lower()
            if ext in extensions:
                matches.append(os.path.join(root, file))
    return matches
