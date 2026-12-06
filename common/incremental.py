"""
Incremental / Diff Scanning (Tier 1-10).
Extracts modified line ranges from git diffs, filters findings to
changed areas only, and tracks historical trend classification.
"""
import os
import re
import logging
from typing import List, Dict, Any, Set, Tuple, Optional

from common.file_utils import run_command

logger = logging.getLogger("IncrementalScan")


def get_git_diff_modified_lines(repo_dir: str) -> Optional[Dict[str, Set[int]]]:
    """
    Runs 'git diff -U0' in the repo_dir to find modified files and line numbers.
    Returns a dictionary mapping relative filepath -> set of modified line numbers,
    or None if the directory is not a git repository or git fails.
    """
    # Check if directory exists and is a git repository
    if not os.path.exists(repo_dir):
        return None
        
    code, _, _ = run_command(["git", "rev-parse", "--is-inside-work-tree"], cwd=repo_dir)
    if code != 0:
        logger.warning(f"Directory {repo_dir} is not a Git work tree. Falling back to full scan.")
        return None

    # Run git diff
    # -U0 sets context lines to 0 so we only get exactly modified hunks
    cmd = ["git", "diff", "-U0", "HEAD"]
    code, stdout, stderr = run_command(cmd, cwd=repo_dir)
    if code != 0:
        logger.warning(f"Git diff failed: {stderr}. Falling back to full scan.")
        return None

    if not stdout:
        # No diffs (workspace is clean vs HEAD), check staged or HEAD~1
        cmd_staged = ["git", "diff", "--cached", "-U0"]
        code, stdout, _ = run_command(cmd_staged, cwd=repo_dir)
        if not stdout:
            # Check last commit diff
            cmd_commit = ["git", "diff", "HEAD~1", "-U0"]
            code, stdout, _ = run_command(cmd_commit, cwd=repo_dir)

    if not stdout:
        return {}

    modified: Dict[str, Set[int]] = {}
    curr_file = None
    
    for line in stdout.splitlines():
        # Look for file markers: +++ b/file.c
        if line.startswith("+++ b/"):
            curr_file = line[6:].strip()
            modified.setdefault(curr_file, set())
            continue
            
        # Look for hunk markers: @@ -old_start,old_len +new_start,new_len @@
        if line.startswith("@@ ") and curr_file:
            m = re.match(r'^@@\s+-\d+(?:,\d+)?\s+\+(\d+)(?:,(\d+))?\s+@@', line)
            if m:
                new_start = int(m.group(1))
                new_len = int(m.group(2)) if m.group(2) else 1
                if new_len == 0:
                    new_len = 1
                # Mark all lines in the hunk as modified
                for l in range(new_start, new_start + new_len):
                    modified[curr_file].add(l)
                    
    return modified


def filter_findings_to_diff(findings: List[Dict[str, Any]], repo_dir: str) -> List[Dict[str, Any]]:
    """
    Filters violations/findings to include only those that fall within modified line ranges.
    Returns the filtered list.
    """
    diff_lines = get_git_diff_modified_lines(repo_dir)
    if diff_lines is None:
        # Fallback: git not available, return all
        return findings
        
    filtered = []
    for f in findings:
        fpath = f.get("file", "")
        # Relativize the file path to repository root
        rel_path = os.path.relpath(fpath, repo_dir).replace("\\", "/")
        
        # Check if file has modified lines
        if rel_path in diff_lines:
            line_no = f.get("line", 1)
            if line_no in diff_lines[rel_path]:
                filtered.append(f)
        else:
            # If the file is not in diff at all, it's outside the change scope
            pass
            
    logger.info(f"Incremental Scan: filtered down from {len(findings)} to {len(filtered)} changed-line findings.")
    return filtered
