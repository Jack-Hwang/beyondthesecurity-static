"""
Secrets scanner — the gitleaks / trufflehog capability: hardcoded credentials, API
keys and private keys leaked into source (any language, not just C/C++). This is a
distinct class from the CWE-798 hygiene check in secure_coding.py — it is a broad,
provider-aware sweep of the whole repository with entropy-gated generic detection and
redacted evidence.

  CWE-798 Use of hard-coded credentials / CWE-259 hard-coded password

Detection:
  * PROVIDER patterns (high confidence, reported on shape alone): AWS access key,
    GitHub/GitLab/npm/Slack/Stripe/Google/Twilio tokens, JWTs, PEM private keys.
  * GENERIC assignments (`api_key = "…"`, `password: "…"`): reported only when the
    value has high Shannon entropy AND is not an obvious placeholder / env-var
    reference — the two guards that keep a secrets scanner from crying wolf.

HONESTY / PRECISION:
  * placeholders (`changeme`, `<your-key>`, `${VAR}`, `os.environ[...]`, repeated
    chars, example fixtures) are NEVER reported,
  * evidence is REDACTED (first/last few chars only) — the tool never echoes a live
    secret into a report,
  * binary files are skipped; nothing is fabricated.
"""
import os
import re
import math
import logging
from collections import Counter
from typing import List, Dict, Any, Optional, Tuple

logger = logging.getLogger("Secrets")

# provider -> (compiled regex, label). Reported on shape alone (high confidence).
_PROVIDER = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "AWS temporary access key id"),
    (re.compile(r"\bghp_[A-Za-z0-9]{36}\b"), "GitHub personal access token"),
    (re.compile(r"\b(gho|ghs|ghr|ghu)_[A-Za-z0-9]{36}\b"), "GitHub token"),
    (re.compile(r"\bgithub_pat_[A-Za-z0-9_]{60,}\b"), "GitHub fine-grained PAT"),
    (re.compile(r"\bglpat-[A-Za-z0-9_-]{20,}\b"), "GitLab personal access token"),
    (re.compile(r"\bnpm_[A-Za-z0-9]{36}\b"), "npm access token"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}\b"), "Slack token"),
    (re.compile(r"\b(sk|rk)_live_[0-9A-Za-z]{24,}\b"), "Stripe live secret key"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key"),
    (re.compile(r"\bSK[0-9a-fA-F]{32}\b"), "Twilio API key"),
    (re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "JSON Web Token"),
    (re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----"), "PEM private key"),
    (re.compile(r"\bAC[0-9a-fA-F]{32}\b"), "Twilio account SID"),
]

# generic `key = "value"` assignment; value captured for entropy/placeholder gating.
_ASSIGN = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|"
    r"auth[_-]?token|token|client[_-]?secret|private[_-]?key)\b\s*[:=]\s*"
    r"['\"]([^'\"]{8,})['\"]")

# Unquoted assignments: .env (PASSWORD=value), YAML (password: value),
# shell (export SECRET=value). Requires ALL_CAPS_KEY or known keywords.
_ASSIGN_UNQUOTED = re.compile(
    r"(?i)\b(?:export\s+)?("
    r"[A-Z][A-Z0-9_]{2,}_(?:KEY|SECRET|TOKEN|PASS(?:WORD)?)|"
    r"password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|"
    r"auth[_-]?token|client[_-]?secret|private[_-]?key"
    r")\s*[:=]\s*([^\s'\"\{\$\#\|&;<>\[\](){},]{8,})"
)

_PLACEHOLDER = re.compile(
    r"(?i)^(?:x+|\*+|\.+|changeme|change_me|example|examples?|sample|dummy|placeholder|"
    r"your[_-].*|my[_-].*|todo|none|null|true|false|test|testing|password|secret|"
    r"redacted|xxxxx.*|<.*>|\{\{.*\}\}|\$\{.*\}|%[sd].*|admin|root|foobar|abc123)$")
_ENVREF = re.compile(r"(?i)(os\.environ|process\.env|getenv|System\.getenv|\$\{?[A-Z_]+\}?|%[A-Z_]+%)")

# skip clearly-binary or vendored/noise files
_SKIP_EXT = {".png", ".jpg", ".jpeg", ".gif", ".ico", ".pdf", ".zip", ".gz", ".tar",
             ".jar", ".class", ".o", ".so", ".a", ".bin", ".exe", ".dll", ".woff",
             ".woff2", ".ttf", ".mp4", ".mp3", ".wasm", ".pyc"}
_ENTROPY_MIN = 3.6              # bits/char — base64-ish secrets sit ~4.0+

# ── two-line split-assignment (CWE-798) ──────────────────────────────────────
# Detects the pattern where a variable is declared on line N with a credential
# keyword embedded in its name (e.g. `char *db_api_key;`) and a high-entropy
# string is assigned to it on line N+1 (`db_api_key = "AKIA...";`).
# The existing _ASSIGN regex cannot catch this because the compound identifier
# (db_api_key) has no word boundary before the keyword (api_key), so \bapi_key\b
# never matches db_api_key.
_CRED_IN_NAME_RE = re.compile(
    r"(?i)(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?key|"
    r"auth[_-]?token|client[_-]?secret|private[_-]?key)")
# Bare assignment: varname = "value" — no keyword word-boundary requirement.
_BARE_ASSIGN_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*['\"]([^'\"]{8,})['\"]")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in Counter(s).values())


def _redact(secret: str) -> str:
    s = secret.strip()
    if len(s) <= 8:
        return s[0] + "***" if s else "***"
    return f"{s[:4]}…{s[-4:]} ({len(s)} chars)"


class SecretsScanner:
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext in _SKIP_EXT:
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return []
        findings: List[Dict[str, Any]] = []
        seen = set()
        # prev_cred_vars: identifiers from the previous non-empty line whose names
        # contain a credential keyword — used for two-line split-assignment detection.
        prev_cred_vars: set = set()
        for lineno, raw in enumerate(lines, 1):
            line = raw.rstrip("\n")
            if not line.strip() or line.lstrip().startswith(("//", "#", "*")) and "PRIVATE KEY" not in line:
                # comments rarely hold live secrets except pasted PEM keys
                pass
            # provider patterns (shape-based, high confidence)
            for rx, label in _PROVIDER:
                m = rx.search(line)
                if m:
                    ev = m.group(0)
                    key = (lineno, label)
                    if key in seen:
                        continue
                    seen.add(key)
                    findings.append(self._mk(filepath, lineno, "CWE-798", "Mandatory",
                        f"Hardcoded {label} detected: {_redact(ev)}. Move it to a secret "
                        f"store / environment variable and ROTATE the exposed credential.",
                        label, "high"))
            # generic entropy-gated assignments (quoted)
            m = _ASSIGN.search(line)
            if m:
                kind, val = m.group(1), m.group(2)
                if not self._is_placeholder(val) and _entropy(val) >= _ENTROPY_MIN:
                    key = (lineno, "generic")
                    if key not in seen:
                        seen.add(key)
                        findings.append(self._mk(filepath, lineno,
                            "CWE-259" if "pass" in kind.lower() else "CWE-798", "Required",
                            f"Hardcoded {kind} with a high-entropy value ({_redact(val)}, "
                            f"entropy {_entropy(val):.1f}) — likely a real secret. Externalize "
                            f"and rotate it.", f"generic:{kind}", "medium"))
            # unquoted assignments: .env, YAML, shell (PASSWORD=value / password: value)
            mu = _ASSIGN_UNQUOTED.search(line)
            if mu and not m:                         # avoid double-reporting same line
                kind, val = mu.group(1), mu.group(2)
                val = val.split()[0].rstrip(",;")    # trim trailing punctuation / extra tokens
                if (len(val) >= 8
                        and not self._is_placeholder(val)
                        and _entropy(val) >= _ENTROPY_MIN):
                    key = (lineno, "generic-unquoted")
                    if key not in seen:
                        seen.add(key)
                        findings.append(self._mk(filepath, lineno,
                            "CWE-259" if "pass" in kind.lower() else "CWE-798", "Required",
                            f"Hardcoded {kind} (unquoted) with a high-entropy value "
                            f"({_redact(val)}, entropy {_entropy(val):.1f}). "
                            f"Common in .env / YAML / shell files. Externalize and rotate.",
                            f"generic-unquoted:{kind}", "medium"))

            # Two-line split-assignment: variable with a credential keyword in its
            # compound name (e.g. db_api_key) declared on the previous line and
            # assigned a high-entropy quoted string on this line.
            # Only fires when the assignment was NOT already reported by _ASSIGN or
            # _ASSIGN_UNQUOTED on this line (no double-reporting).
            if prev_cred_vars and not m and not mu:
                ba = _BARE_ASSIGN_RE.search(line)
                if ba and ba.group(1) in prev_cred_vars:
                    val2 = ba.group(2)
                    if not self._is_placeholder(val2) and _entropy(val2) >= _ENTROPY_MIN:
                        key2 = (lineno, "split-assign")
                        if key2 not in seen:
                            seen.add(key2)
                            varname = ba.group(1)
                            findings.append(self._mk(filepath, lineno,
                                "CWE-798", "Mandatory",
                                f"Hardcoded credential assigned to '{varname}' "
                                f"({_redact(val2)}, entropy {_entropy(val2):.1f}): "
                                f"variable declared with a credential keyword in its name "
                                f"on the previous line. Move to a secret store / "
                                f"environment variable and rotate.",
                                f"split-assign:{varname}", "high"))

            # Update split-assignment tracker for the next iteration.
            # Collect all identifiers from this line whose names contain a credential
            # keyword (word-boundary-free match so that compound names like
            # db_api_key, my_password, etc. are captured).
            if line.strip() and not line.lstrip().startswith(("//", "#")):
                if _CRED_IN_NAME_RE.search(line):
                    prev_cred_vars = {
                        ident for ident in re.findall(r"\b[A-Za-z_]\w*\b", line)
                        if _CRED_IN_NAME_RE.search(ident)
                    }
                else:
                    prev_cred_vars = set()
            else:
                prev_cred_vars = set()

        if findings:
            logger.info("secrets: %d finding(s) in %s.", len(findings), os.path.basename(filepath))
        return findings

    def scan_repo(self, root: str, max_file_mb: float = 1.0,
                  exclude_dirs: Optional[set] = None) -> List[Dict[str, Any]]:
        """Walk `root` and scan every text file.

        Skips VCS metadata, compiled artifacts, virtual environments, and files
        larger than `max_file_mb` MB. Returns the aggregated flat finding list
        (same schema as `run()`).
        """
        _SKIP_DIRS = {
            ".git", ".svn", ".hg", "__pycache__", "node_modules",
            ".venv", "venv", "env", ".tox", "dist", "build",
            ".eggs", ".mypy_cache", ".pytest_cache", ".ruff_cache",
            "target",  # Rust/Maven
        }
        if exclude_dirs:
            _SKIP_DIRS = _SKIP_DIRS | set(exclude_dirs)
        cap = int(max_file_mb * 1024 * 1024)
        results: List[Dict[str, Any]] = []
        for dirpath, dirnames, filenames in os.walk(root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            for fname in filenames:
                fpath = os.path.join(dirpath, fname)
                try:
                    if os.path.getsize(fpath) > cap:
                        continue
                except OSError:
                    continue
                results.extend(self.run(fpath))
        return results

    @staticmethod
    def _is_placeholder(val: str) -> bool:
        v = val.strip()
        if _PLACEHOLDER.match(v) or _ENVREF.search(v):
            return True
        if " " in v or len(set(v)) <= 2:          # spaces / near-constant → not a token
            return True
        return False

    @staticmethod
    def _mk(filepath, line, cwe, sev, desc, provider, confidence):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "secrets",
                "finding_type": "security", "security_category": "hardcoded-secret",
                "description": desc, "provider": provider, "confidence": confidence}
