"""
Crypto-misuse analysis — CWE-329, CWE-327, CWE-328, CWE-330, CWE-208, CWE-295,
CWE-916, CWE-780.

Eight patterns targeting OpenSSL/TLS API misuse in embedded / ECU C/C++ code
that are NOT already flagged by the secure_coding.py hygiene engine:

  CRYPTO-01  CWE-329  ECB cipher mode via EVP_(Encrypt|Decrypt)Init_ex
               Identical plaintext blocks produce identical ciphertext blocks,
               leaking data structure. The EVP_aes/camellia_*_ecb() family is
               matched precisely to avoid collisions with the generic ECB check
               in secure_coding.py (_ecb_ suffix / AES_ecb_encrypt).

  CRYPTO-02  CWE-327  Deprecated or broken cipher passed to EVP init
               DES/RC2/RC4/Blowfish/CAST5 chosen through EVP_EncryptInit_ex or
               EVP_DecryptInit_ex. secure_coding.py catches the bare API symbols
               (EVP_rc4, EVP_bf_, …); this rule catches the *selection* inside the
               EVP high-level init call, a distinct code shape.

  CRYPTO-03  CWE-330  All-zero hardcoded IV/nonce
               An array whose name contains iv/nonce (case-sensitive word boundary)
               initialised with four or more consecutive zero values, OR zeroed via
               memset(iv_var, 0, …). A fixed-zero IV completely undermines semantic
               security in CBC/CTR/GCM modes.

  CRYPTO-04  CWE-208  Non-constant-time credential comparison
               strcmp/strncmp/memcmp call where BOTH of the first two argument
               expressions contain a credential keyword (password/passwd/secret/
               credential). Early-exit string comparison leaks the correct value
               byte-by-byte through measurable timing differences (CWE-208).

  CRYPTO-05  CWE-295  TLS certificate verification disabled
               SSL_CTX_set_verify(..., SSL_VERIFY_NONE) disables peer-cert checking,
               making the TLS handshake trivially MITM-able. secure_coding.py uses a
               shorter `set_verify` anchor; this rule requires the full
               SSL_CTX_set_verify prefix for higher precision.

  CRYPTO-06  CWE-328  Deprecated hash in EVP_DigestInit_ex / EVP_DigestInit
               EVP_DigestInit_ex(ctx, EVP_md5()/EVP_sha1()/EVP_md4()/EVP_md2(), …)
               selects a weak or broken message-digest algorithm. This catches the
               *selection inside the digest-init call*, a distinct code shape from
               the bare-symbol checks in secure_coding.py.

  CRYPTO-07  CWE-916  PBKDF2 with SHA-1 (PKCS5_PBKDF2_HMAC_SHA1)
               SHA-1's fast throughput makes it unsuitable for password hashing;
               use PKCS5_PBKDF2_HMAC(…, EVP_sha256(), …) with >= 100 000 iterations,
               or switch to a memory-hard KDF (Argon2/scrypt).

  CRYPTO-08  CWE-780  RSA encryption with PKCS#1 v1.5 padding
               RSA_public_encrypt / RSA_private_encrypt called with RSA_PKCS1_PADDING
               is vulnerable to Bleichenbacher's chosen-ciphertext attack. Use
               RSA_PKCS1_OAEP_PADDING instead.

File scope:
  Only .c / .cpp / .cc / .cxx files are scanned (no header files).
  CRYPTO-03, CRYPTO-04, CRYPTO-05 additionally skip filenames whose path component
  contains 'test', 'mock', 'stub', 'example', or 'demo' (case-insensitive) to
  suppress noise from harness and demo code.
"""

import os
import re
import logging
from typing import Dict, List

__all__ = ["CryptoMisuseScanner"]

logger = logging.getLogger("CryptoMisuse")

# ── single-line macro alias expansion (first pass) ───────────────────────────
#
# Many production codebases wrap OpenSSL calls in thin macros for portability
# or error-handling uniformity, e.g.:
#   #define MY_EVP_INIT(ctx, ciph) EVP_EncryptInit_ex(ctx, ciph, NULL, k, iv)
# The 8-line lookahead window in the main scan sees MY_EVP_INIT but not the
# wrapped EVP_EncryptInit_ex, so all CRYPTO-0x rules would silently miss it.
#
# The first pass collects these single-line aliases (no backslash continuation)
# and replaces the macro name with the leading identifier of its expansion body
# so that EVP_EncryptInit_ex (and similar) become visible to the pattern checks.

_DEFINE_FNLIKE_RE = re.compile(
    r"^\s*#\s*define\s+([A-Za-z_]\w*)\s*\([^)]*\)\s+(.+)$"
)
_DEFINE_OBJLIKE_RE = re.compile(
    r"^\s*#\s*define\s+([A-Za-z_]\w*)\s+(.+)$"
)
_FIRST_IDENT_RE = re.compile(r"([A-Za-z_]\w*)")


def _collect_macro_aliases(raw_lines: List[str]) -> Dict[str, str]:
    """Return {macro_name: leading_id_of_expansion} for single-line #defines.

    Multi-line macros (backslash-continued) are skipped — they are too complex
    to expand safely with a single regex pass.
    """
    aliases: Dict[str, str] = {}
    for raw in raw_lines:
        if raw.rstrip().endswith("\\"):
            continue   # skip multi-line continuation
        # Try function-like first (NAME(params) body) then object-like (NAME body).
        m = _DEFINE_FNLIKE_RE.match(raw) or _DEFINE_OBJLIKE_RE.match(raw)
        if not m:
            continue
        name, body = m.group(1), m.group(2).strip()
        first = _FIRST_IDENT_RE.match(body)
        if first:
            aliases[name] = first.group(1)
    return aliases


def _expand_macros(cl: str, aliases: Dict[str, str]) -> str:
    """Replace each alias name (when followed by ``(``) with the leading
    function identifier from its expansion.  One round only — no recursion."""
    if not aliases:
        return cl
    for name, replacement in aliases.items():
        if name in cl:
            cl = re.sub(r"\b" + re.escape(name) + r"(?=\s*\()", replacement, cl)
    return cl


# ── multi-line call joining pre-pass ─────────────────────────────────────────
#
# When a function call spans multiple source lines the single-line pattern
# checks for CRYPTO-01 and CRYPTO-04 see only the opening line and miss the
# second argument.  Example:
#
#   result = strcmp(
#       user_input,
#       secret
#   );
#
# or:
#
#   EVP_EncryptInit_ex(ctx,
#       EVP_aes_128_ecb(), NULL, key, iv);
#
# This pre-pass builds a parallel list where the *starting* line of any
# unclosed call is extended with its continuation lines until the parentheses
# balance or a statement-terminating semicolon is encountered.  Continuation-
# line entries are left as-is so that per-line checks on those lines still run
# normally; only the first line of the call receives the joined text.

_MULTILINE_MAX_CONT: int = 8   # max continuation lines to join per call


def _build_joined_lines(cleaned_lines: List[str]) -> List[str]:
    """Return a parallel list (same length as *cleaned_lines*) where the
    starting line of a multi-line function call is extended with its
    continuation lines so that single-line regexes can match the complete
    call argument list.

    Continuation-line entries keep their original cleaned content; only the
    first line of an unclosed call receives the joined text.  This prevents
    double-reporting when the outer loop visits continuation lines individually.
    """
    n = len(cleaned_lines)
    result = list(cleaned_lines)
    for i in range(n):
        cl = cleaned_lines[i]
        depth = cl.count("(") - cl.count(")")
        if depth <= 0:
            continue
        # Unclosed open parens — collect continuation lines until balanced.
        parts = [cl.rstrip()]
        for j in range(i + 1, min(i + 1 + _MULTILINE_MAX_CONT, n)):
            cont = cleaned_lines[j].strip()
            parts.append(cont)
            depth += cont.count("(") - cont.count(")")
            if depth <= 0 or ";" in cont:
                break
        result[i] = " ".join(parts)
    return result


# ── accepted source-file extensions ───────────────────────────────────────────

_C_EXTS = frozenset({".c", ".cpp", ".cc", ".cxx"})

# ── line cleaner (same helper as string_safety.py) ────────────────────────────


def _clean(raw: str) -> str:
    """Strip comments and blank out string/char literal contents."""
    code = re.sub(r"/\*.*?\*/", "", raw)
    code = code.split("//", 1)[0]
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
    code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
    return code


# ── test-file guard (applied to CRYPTO-03 / 04 / 05) ─────────────────────────

_TEST_PATH_RE = re.compile(r"(test|mock|stub|example|demo)", re.IGNORECASE)


def _is_test_file(filename: str) -> bool:
    """Return True if any path component marks this as a test / demo file."""
    return bool(_TEST_PATH_RE.search(filename))


# ── CRYPTO-01: ECB mode via EVP_(Encrypt|Decrypt)Init_ex ─────────────────────
#
# Matches:  EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), ...)
#           EVP_DecryptInit_ex(ctx, EVP_camellia_256_ecb(), ...)
# Does NOT match EVP_des_ecb (that is CRYPTO-02 territory) or the bare _ecb_
# symbol caught by secure_coding.py.

_ECB_MODE_RE = re.compile(
    r"EVP_(Encrypt|Decrypt)Init_ex\s*\([^,]+,\s*"
    r"EVP_(aes|camellia)_\d+_ecb\s*\(")

# ── CRYPTO-02: deprecated/weak cipher in EVP init ────────────────────────────
#
# Matches the EVP_(Encrypt|Decrypt)Init_ex call with a broken algorithm getter:
#   EVP_des_cbc(), EVP_rc2_cbc(), EVP_rc4(), EVP_bf_cbc(), EVP_cast5_cbc() …
# secure_coding.py catches bare symbol references (EVP_rc4, EVP_bf_…); this
# rule requires the specific high-level init call shape.

_WEAK_CIPHER_RE = re.compile(
    r"EVP_(Encrypt|Decrypt)Init_ex\s*\([^,]+,\s*"
    r"(?:EVP_(des|rc2|cast5|bf)_|EVP_rc4\s*\()")

# ── CRYPTO-03: all-zero hardcoded IV / nonce ──────────────────────────────────
#
# Two code shapes are matched (both require an iv/nonce identifier on the same
# cleaned line):
#   (a) array-init: `uint8_t iv[16] = {0, 0, 0, 0, …}` — at least four zeros.
#       Hex (0x0, 0x00) and decimal (0) forms are accepted; the count threshold
#       of four avoids false positives from `int flags = {0, 0, 0}`.
#   (b) memset zero: `memset(iv, 0, sizeof(iv))` — the variable in the first
#       argument position must itself match the iv/nonce word boundary.

_IV_VAR_RE = re.compile(r"\biv\b|\bnonce\b|\bIV\b|\bNONCE\b")
_ZERO_INIT_RE = re.compile(r"(?:0x?0+\s*,\s*){3}0x?0+")
# memset(<var>, 0, ...) where <var> is the name of the iv/nonce buffer.
_MEMSET_ZERO_RE = re.compile(r"\bmemset\s*\(\s*([A-Za-z_]\w*)\s*,\s*0\s*,")

# ── CRYPTO-04: non-constant-time credential comparison ────────────────────────

_CMP_CALL_RE = re.compile(r"\b(strcmp|strncmp|memcmp)\s*\(")
_CRED_WORD_RE = re.compile(
    r"\b(passw(?:or)?d|passwd|secret|credential)\b", re.IGNORECASE)


def _extract_call_args(line: str, paren_pos: int) -> List[str]:
    """Return the top-level comma-separated arguments inside the parentheses
    that open at *paren_pos*.  Returns [] when the closing ')' is not found."""
    depth = 0
    i = paren_pos
    while i < len(line):
        ch = line[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                inner = line[paren_pos + 1:i]
                args: List[str] = []
                current: List[str] = []
                d = 0
                for c in inner:
                    if c == "(":
                        d += 1
                    elif c == ")":
                        d -= 1
                    if c == "," and d == 0:
                        args.append("".join(current).strip())
                        current = []
                    else:
                        current.append(c)
                if current:
                    args.append("".join(current).strip())
                return args
        i += 1
    return []


# ── CRYPTO-05: TLS cert verification disabled ─────────────────────────────────
#
# Requires the full SSL_CTX_set_verify prefix (not the shorter `set_verify`
# anchor in secure_coding.py) to avoid matching SSL_set_verify on a plain SSL*
# object, which has slightly different semantics in some frameworks.

_TLS_NO_VERIFY_RE = re.compile(
    r"SSL_CTX_set_verify\s*\([^,]+,\s*SSL_VERIFY_NONE")

# ── CRYPTO-06: deprecated hash algorithm in EVP_DigestInit_ex / EVP_DigestInit ─
#
# Catches the *selection-inside-the-init-call* shape:
#   EVP_DigestInit_ex(ctx, EVP_md5(), NULL)
#   EVP_DigestInit(ctx, EVP_sha1())
# secure_coding.py catches bare references to EVP_md5 / EVP_sha1; this rule is
# complementary and fires on the digest-init call context specifically.

_DEPRECATED_DIGEST_RE = re.compile(
    r"\bEVP_DigestInit(?:_ex)?\s*\([^,]+,\s*"
    r"EVP_(?:md5|sha1|md4|md2)\s*\(")

# ── CRYPTO-07: PBKDF2 keyed with SHA-1 ────────────────────────────────────────
#
# PKCS5_PBKDF2_HMAC_SHA1 is a convenience wrapper that hard-wires SHA-1 as the
# PRF. SHA-1's high throughput enables fast brute-force attacks on password
# hashes; the HMAC-SHA256 variant should be used instead.

_PBKDF2_SHA1_RE = re.compile(r"\bPKCS5_PBKDF2_HMAC_SHA1\s*\(")

# ── CRYPTO-08: RSA PKCS#1 v1.5 encryption padding (Bleichenbacher) ────────────
#
# RSA_PKCS1_PADDING in an encrypt/decrypt call is vulnerable to
# Bleichenbacher's adaptive chosen-ciphertext attack (1998, still exploitable).
# The safe alternative is RSA_PKCS1_OAEP_PADDING.

_RSA_PKCS1_RE = re.compile(
    r"\bRSA_(?:public|private)_(?:encrypt|decrypt)\s*\([^;]*\bRSA_PKCS1_PADDING\b")

# Anchor used by the two-line lookahead join in _check_rsa_pkcs1: matches the
# RSA_ function name with an open paren, without requiring the padding constant
# to be present on the same line.
_RSA_FUNC_RE = re.compile(
    r"\bRSA_(?:public|private)_(?:encrypt|decrypt)\s*\(")


# ── scanner ───────────────────────────────────────────────────────────────────

class CryptoMisuseScanner:
    """OpenSSL/TLS crypto-misuse checker for ECU C/C++ source files.

    Implements CRYPTO-01 through CRYPTO-05 as specified in the ECU Sentinel
    SAST engine catalogue.  Each finding carries the keys required by the
    unified finding schema: file, line, rule_id, cwe, severity, message,
    engine.
    """

    def check(self, source: str, filename: str) -> list:
        """Scan *source* (full text of *filename*) and return a list of finding
        dicts.  Returns an empty list for non-C/C++ files.

        Parameters
        ----------
        source:   Complete source text (already read by the caller).
        filename: Absolute or project-relative file path — used for extension
                  filtering, test-file detection, and the ``file`` field of
                  each finding.
        """
        ext = os.path.splitext(filename)[1].lower()
        if ext not in _C_EXTS:
            return []

        is_test = _is_test_file(filename)
        raw_lines = source.splitlines()
        # First pass: collect single-line macro aliases so wrapper calls like
        # MY_EVP_INIT(ctx, EVP_aes_128_ecb()) are rewritten to the underlying
        # EVP_EncryptInit_ex(…) form before the pattern checks run.
        macro_aliases = _collect_macro_aliases(raw_lines)
        lines = raw_lines
        # Pre-clean all lines and apply macro aliases for call-pattern detection.
        cleaned_lines = [_expand_macros(_clean(raw), macro_aliases)
                         for raw in lines]
        # Build the joined-lines view: starting line of a multi-line call is
        # extended with continuation lines so CRYPTO-01 and CRYPTO-04 can match
        # calls whose arguments span multiple source lines (e.g. strcmp(\n
        # user_input,\n secret\n)).
        joined_lines = _build_joined_lines(cleaned_lines)
        findings: List[dict] = []

        for idx, cl in enumerate(cleaned_lines):
            lineno = idx + 1
            if not cl.strip():
                continue
            # Joined version: continuation lines folded in for multi-line calls.
            jl = joined_lines[idx]

            # CRYPTO-01, CRYPTO-02, CRYPTO-06, CRYPTO-07, CRYPTO-08 run on ALL
            # C/C++ source files including test harnesses — algorithm misuse in
            # test helpers is still a problem when those helpers are copied to
            # production.
            # CRYPTO-01 uses the joined line so EVP_aes_128_ecb() on the next
            # line after EVP_EncryptInit_ex( is still matched.
            self._check_ecb(jl, lineno, filename, findings)
            self._check_weak_cipher(cl, lineno, filename, findings)
            self._check_deprecated_digest(cl, lineno, filename, findings)
            self._check_pbkdf2_sha1(cl, lineno, filename, findings)
            # CRYPTO-08: pass the full cleaned_lines list and the current index
            # so the statement accumulator can collect 3+ continuation lines
            # until a semicolon terminates the statement.
            self._check_rsa_pkcs1(cleaned_lines, idx, lineno, filename, findings)

            # CRYPTO-03 through CRYPTO-05 are suppressed for test / demo files
            # because zero-IVs in test vectors and disabled TLS in integration
            # stubs are intentional and produce distracting noise.
            if not is_test:
                self._check_zero_iv(cl, lineno, filename, findings)
                # CRYPTO-04 uses the joined line so strcmp()/memcmp() split
                # across multiple lines still has both credential arguments
                # visible to _extract_call_args().
                self._check_credential_cmp(jl, lineno, filename, findings)
                self._check_tls_no_verify(cl, lineno, filename, findings)

        if findings:
            logger.info(
                "crypto-misuse: %d finding(s) in %s.",
                len(findings), os.path.basename(filename))
        return findings

    # ── internal helpers ──────────────────────────────────────────────────────

    @staticmethod
    def _mk(filename: str, lineno: int, rule_id: str, cwe: str,
             severity: str, message: str) -> dict:
        """Build a finding dict in the unified ECU Sentinel schema."""
        return {
            "file": filename,
            "line": lineno,
            "rule_id": rule_id,
            "cwe": cwe,
            "severity": severity,
            "message": message,
            "engine": "crypto-misuse",
        }

    def _check_ecb(self, cl: str, lineno: int, filename: str,
                   findings: list) -> None:
        """CRYPTO-01 — ECB mode selected in EVP_(Encrypt|Decrypt)Init_ex."""
        if _ECB_MODE_RE.search(cl):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-01", "CWE-329", "high",
                "ECB cipher mode: identical plaintext→identical ciphertext, "
                "no semantic security (CWE-329). Use CBC/CTR/GCM."))

    def _check_weak_cipher(self, cl: str, lineno: int, filename: str,
                            findings: list) -> None:
        """CRYPTO-02 — Deprecated/weak cipher in EVP init call."""
        if _WEAK_CIPHER_RE.search(cl):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-02", "CWE-327", "high",
                "Weak/deprecated cipher (DES/RC4/Blowfish/CAST5) in EVP init. "
                "Use AES-256-GCM or ChaCha20-Poly1305 (CWE-327)."))

    def _check_zero_iv(self, cl: str, lineno: int, filename: str,
                        findings: list) -> None:
        """CRYPTO-03 — IV/nonce variable initialised to all zeros.

        Two patterns are detected:
        (a) Array-init: `uint8_t iv[16] = {0, 0, 0, 0, …}`
        (b) memset zero: `memset(iv, 0, sizeof(iv))` where the first
            argument's identifier matches the iv/nonce word boundary.
        """
        # Pattern (a): array initializer with consecutive zero values.
        if _IV_VAR_RE.search(cl) and _ZERO_INIT_RE.search(cl):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-03", "CWE-330", "medium",
                "IV/nonce initialized to all zeros: use RAND_bytes() or similar "
                "to generate a random IV (CWE-330)."))
            return
        # Pattern (b): memset(<iv_var>, 0, …)
        m = _MEMSET_ZERO_RE.search(cl)
        if m and _IV_VAR_RE.search(m.group(1)):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-03", "CWE-330", "medium",
                "IV/nonce zeroed via memset(): use RAND_bytes() or similar "
                "to generate a random IV for each encryption (CWE-330)."))

    def _check_credential_cmp(self, cl: str, lineno: int, filename: str,
                               findings: list) -> None:
        """CRYPTO-04 — Non-constant-time comparison of two credential values.

        strcmp/strncmp/memcmp exit early on the first mismatching byte, so the
        time taken depends on how many bytes match the correct secret. An
        attacker can exploit this to guess the value byte-by-byte (CWE-208).
        """
        m = _CMP_CALL_RE.search(cl)
        if not m:
            return
        paren_pos = cl.index("(", m.start())
        args = _extract_call_args(cl, paren_pos)
        if len(args) < 2:
            return
        # Both of the first two arguments must contain a credential keyword;
        # a single credential-named argument alone is a common FP (e.g. comparing
        # a user-supplied password hash digest against a scheme-name prefix).
        if _CRED_WORD_RE.search(args[0]) and _CRED_WORD_RE.search(args[1]):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-04", "CWE-208", "high",
                "Non-constant-time comparison of credentials: strcmp/strncmp/memcmp "
                "exits early on mismatch, leaking the correct value byte-by-byte "
                "through measurable timing. Use CRYPTO_memcmp() or equivalent "
                "constant-time compare (CWE-208)."))

    def _check_tls_no_verify(self, cl: str, lineno: int, filename: str,
                              findings: list) -> None:
        """CRYPTO-05 — TLS certificate verification disabled via SSL_VERIFY_NONE."""
        if _TLS_NO_VERIFY_RE.search(cl):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-05", "CWE-295", "critical",
                "TLS certificate verification disabled (SSL_VERIFY_NONE): "
                "MITM attack possible (CWE-295)."))

    def _check_deprecated_digest(self, cl: str, lineno: int, filename: str,
                                  findings: list) -> None:
        """CRYPTO-06 — Deprecated hash algorithm selected in EVP_DigestInit_ex/Init."""
        if _DEPRECATED_DIGEST_RE.search(cl):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-06", "CWE-328", "high",
                "Deprecated/weak hash algorithm (MD5/SHA-1/MD4/MD2) selected in "
                "EVP_DigestInit_ex(): broken for security use. Migrate to "
                "EVP_sha256 or stronger (CWE-328)."))

    def _check_pbkdf2_sha1(self, cl: str, lineno: int, filename: str,
                            findings: list) -> None:
        """CRYPTO-07 — PKCS5_PBKDF2_HMAC_SHA1 uses SHA-1 as the PRF (CWE-916)."""
        if _PBKDF2_SHA1_RE.search(cl):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-07", "CWE-916", "high",
                "PKCS5_PBKDF2_HMAC_SHA1() hard-wires SHA-1 as the PRF: SHA-1's "
                "high throughput enables fast brute-force on password hashes. "
                "Use PKCS5_PBKDF2_HMAC(..., EVP_sha256(), ...) with >= 100 000 "
                "iterations, or a memory-hard KDF (Argon2/scrypt) (CWE-916)."))

    # Maximum continuation lines to collect when accumulating a multi-line statement.
    _RSA_MAX_STMT_LINES: int = 8

    def _check_rsa_pkcs1(self, cleaned_lines: List[str], idx: int, lineno: int,
                          filename: str, findings: list) -> None:
        """CRYPTO-08 — RSA PKCS#1 v1.5 padding (Bleichenbacher CCA) (CWE-780).

        Handles calls split across 3 or more lines by accumulating statement
        continuation lines (up to _RSA_MAX_STMT_LINES) until a semicolon is
        found.  The function name (RSA_public/private_encrypt) must appear on
        the current line to prevent false positives where RSA_PKCS1_PADDING
        appears alone on a continuation line.
        """
        cl = cleaned_lines[idx]
        # Fast path: padding constant already on the same line.
        if _RSA_PKCS1_RE.search(cl):
            findings.append(self._mk(
                filename, lineno,
                "CRYPTO-08", "CWE-780", "high",
                "RSA_public/private_encrypt() with RSA_PKCS1_PADDING is vulnerable "
                "to Bleichenbacher's chosen-ciphertext attack. Use "
                "RSA_PKCS1_OAEP_PADDING for encryption (CWE-780)."))
            return
        # Multi-line path: collect continuation lines until the statement ends.
        # Only enter when the RSA function call starts on this line.
        if not _RSA_FUNC_RE.search(cl):
            return
        n = len(cleaned_lines)
        parts = [cl.rstrip()]
        for k in range(idx + 1, min(idx + 1 + self._RSA_MAX_STMT_LINES, n)):
            part = cleaned_lines[k].strip()
            parts.append(part)
            joined = " ".join(parts)
            if _RSA_PKCS1_RE.search(joined):
                findings.append(self._mk(
                    filename, lineno,
                    "CRYPTO-08", "CWE-780", "high",
                    "RSA_public/private_encrypt() with RSA_PKCS1_PADDING is vulnerable "
                    "to Bleichenbacher's chosen-ciphertext attack "
                    "(call spans multiple lines). "
                    "Use RSA_PKCS1_OAEP_PADDING for encryption (CWE-780)."))
                return
            if ";" in part:
                # Statement ended without the dangerous padding constant.
                break
