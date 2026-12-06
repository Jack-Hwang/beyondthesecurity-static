import os
import re
import shutil
import logging
from urllib.parse import urlparse
from config import settings
from common.file_utils import run_command

logger = logging.getLogger("GitCloner")

class GitCloner:
    def __init__(self):
        self.username = settings.GIT_USERNAME
        self.token = settings.GIT_TOKEN

    def clone_or_pull(self, repo_url: str, dest_dir: str) -> bool:
        """
        Clones a repository to dest_dir. If dest_dir already exists and contains a git repo,
        it performs a pull instead.
        Returns True on success, False on failure.
        """
        # Inject credentials into URL if provided
        auth_url = self._inject_credentials(repo_url)

        if os.path.exists(dest_dir) and os.path.exists(os.path.join(dest_dir, ".git")):
            logger.info(f"Target repository exists at {dest_dir}. Pulling latest changes...")
            return self._pull(dest_dir)
        else:
            # Clean up target dir if exists but not git repo
            if os.path.exists(dest_dir):
                logger.info(f"Destination {dest_dir} exists but is not a git repo. Cleaning it up...")
                shutil.rmtree(dest_dir, ignore_errors=True)

            os.makedirs(dest_dir, exist_ok=True)
            logger.info(f"Cloning {repo_url} into {dest_dir}...")
            return self._clone(auth_url, dest_dir)

    def _inject_credentials(self, url: str) -> str:
        if not self.username or not self.token:
            return url

        parsed = urlparse(url)
        if parsed.scheme in ["http", "https"]:
            # Format: https://<username>:<token>@domain/path
            netloc = f"{self.username}:{self.token}@{parsed.netloc}"
            return parsed._replace(netloc=netloc).geturl()
        return url

    def _clone(self, url: str, dest_dir: str) -> bool:
        cmd = ["git", "clone", "--depth", "1", url, dest_dir]
        # We run the command. To avoid leaking token in logs, we sanitize the command string in logs if needed.
        # But run_command will receive the actual command.
        
        # Make a sanitized logging string
        sanitized_cmd = [c.replace(self.token, "********") if self.token else c for c in cmd]
        logger.info(f"Executing: {' '.join(sanitized_cmd)}")

        code, stdout, stderr = run_command(cmd)
        if code == 0:
            logger.info("Clone completed successfully.")
            return True
        else:
            # Clean up DEST on failure
            shutil.rmtree(dest_dir, ignore_errors=True)
            # Remove credentials from error message before logging
            clean_stderr = stderr.replace(self.token, "********") if self.token else stderr
            logger.error(f"Git clone failed. Error: {clean_stderr}")
            return False

    def _pull(self, dest_dir: str) -> bool:
        cmd = ["git", "-C", dest_dir, "pull"]
        code, stdout, stderr = run_command(cmd)
        if code == 0:
            logger.info("Pull completed successfully.")
            return True
        else:
            logger.error(f"Git pull failed. Error: {stderr}")
            return False
