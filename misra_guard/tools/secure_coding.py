"""
Secure-coding / security-hygiene analyzer — the "security quality" pillar that
commercial tools (Coverity Security, Fortify, Semgrep) ship alongside memory and
injection analysis. These are cryptography / secret-management defects that the
taint, memory-safety and integer-safety engines do not look for.

Checks (each a curated, high-precision pattern set — a hygiene checker that cries
wolf gets turned off, so recall is traded for precision):

  CWE-328  Weak / broken hash          MD2/MD4/MD5/SHA-1 (and EVP_md5/SHA1_Init …)
  CWE-327  Weak / broken cipher & mode DES/3DES weak use, RC2/RC4, ECB mode
  CWE-337  Predictable PRNG seed        srand(time(...)) / srand(getpid())
  CWE-338  Non-cryptographic PRNG       rand()/random() feeding a security value
                                        (key/token/nonce/iv/salt/secret/password …)
  CWE-798  Hardcoded credential/secret  password/api_key/secret/private_key = "literal"

Reported severity is Advisory/Required and the message says "review whether this is
a security context" for the dual-use cases (MD5 as a non-security checksum, rand()
for a game) — matching how Coverity/Fortify surface these as triage-worthy findings
rather than guaranteed bugs. Deterministic and offline; no toolchain required.
"""
import os
import re
import logging
from typing import List, Dict, Any

logger = logging.getLogger("SecureCoding")

# Identifiers that mark a value as security-sensitive (for the RNG context test
# and to strengthen the hardcoded-secret signal).
_SECURITY_WORDS = (r"key|token|nonce|iv|salt|secret|passw(or)?d|passwd|pwd|"
                   r"session|cookie|cipher|crypt|hmac|signature|seed|otp|apikey|api_key|"
                   r"credential|auth|private")

# Weak cryptographic primitives → (regex, cwe, message). Word-boundaried so
# "MD5" matches but "cmd5x"/"DESCRIPTOR" do not.
_WEAK_CRYPTO = [
    (re.compile(r"\b(MD2|MD4|MD5|md5)\b"), "CWE-328",
     "Weak hash MD5/MD4/MD2 — broken for collision resistance; use SHA-256+ in a "
     "security context (review if this is a non-security checksum)."),
    (re.compile(r"\b(SHA1|SHA_1|sha1)\b"), "CWE-328",
     "Weak hash SHA-1 — collisions are practical; use SHA-256+ for security uses."),
    (re.compile(r"\b(EVP_md5|EVP_sha1|EVP_md4|EVP_md2|MD5_Init|MD5_Update|SHA1_Init|SHA1_Update)\b"), "CWE-328",
     "OpenSSL weak-hash API (MD5/SHA-1/MD4/MD2) — migrate to EVP_sha256 for security uses."),
    (re.compile(r"\b(DES_set_key|DES_ecb_encrypt|DES_cbc_encrypt|EVP_des_(cbc|ecb)|EVP_des_ede)\b"), "CWE-327",
     "Weak cipher DES/3DES — small key / broken; use AES-GCM."),
    (re.compile(r"\b(RC4|RC2|ARC4|EVP_rc4|EVP_rc2)\b"), "CWE-327",
     "Weak stream cipher RC4/RC2 — broken; use AES-GCM/ChaCha20-Poly1305."),
    (re.compile(r"\b(EVP_[a-z0-9_]*_ecb|AES_ecb_encrypt|_ecb_)\b"), "CWE-327",
     "ECB block-cipher mode leaks plaintext structure — use an AEAD mode (GCM)."),
    # EVP_bf_* / EVP_rc5_* / EVP_cast5_* / EVP_idea_* are PREFIX patterns:
    # the trailing '_' is part of the function-family name and is always followed
    # by a mode suffix (e.g. EVP_bf_cbc, EVP_cast5_ecb).  Using \b alone after
    # the trailing underscore fails because '_' is a word character and the mode
    # suffix immediately follows it.  Use \w+ to consume the full token, then let
    # the outer \b anchor the end.  BF_set_key / CAST_set_key are complete tokens
    # and use the normal \b on both sides.
    (re.compile(r"\b(?:EVP_bf_\w+|BF_set_key|EVP_rc5\w+|EVP_cast5\w+|CAST_set_key|EVP_idea\w+)\b"), "CWE-327",
     "Weak/legacy cipher (Blowfish/RC5/CAST5/IDEA) — use AES."),
]

# Insecure-PRNG APIs.
_RNG_CALL = re.compile(r"\b(rand|random|rand_r|drand48|lrand48)\s*\(")
_SRAND_PREDICTABLE = re.compile(r"\b(srand|srandom)\s*\(\s*(time\s*\(|getpid\s*\(|clock\s*\(|\d)")
# Non-cryptographic C++ <random> engines (predictable when used for security values).
_CPP_RNG = re.compile(r"\b(mt19937(?:_64)?|minstd_rand0?|ranlux(?:24|48)(?:_base)?|"
                      r"knuth_b|default_random_engine)\b")
# a variable declared with a non-crypto engine type, e.g. `std::mt19937 gen;`
_ENGINE_DECL = re.compile(
    r"\b(?:std::)?(?:mt19937(?:_64)?|minstd_rand0?|ranlux(?:24|48)(?:_base)?|"
    r"knuth_b|default_random_engine)\b(?:\s*<[^>]*>)?\s+([A-Za-z_]\w*)")

# CWE-295: TLS peer/host certificate verification explicitly disabled.
_INSECURE_TLS = [
    (re.compile(r"set_verify\s*\([^;]*\bSSL_VERIFY_NONE\b"),
     "TLS peer-certificate verification disabled via SSL(_CTX)_set_verify(..., SSL_VERIFY_NONE)"),
    (re.compile(r"CURLOPT_SSL_VERIFYPEER\s*,\s*(?:0|0L|false|FALSE|NULL)\b"),
     "libcurl peer verification disabled (CURLOPT_SSL_VERIFYPEER = 0)"),
    (re.compile(r"CURLOPT_SSL_VERIFYHOST\s*,\s*(?:0|1|0L)\b"),
     "libcurl hostname verification disabled (CURLOPT_SSL_VERIFYHOST = 0 or 1)"),
]
# CWE-326: an asymmetric key generated with < 2048 bits (RSA / DSA / DH).
_WEAK_KEYSIZE = re.compile(
    r"\b(?:RSA_generate_key(?:_ex)?|DH_generate_parameters(?:_ex)?|"
    r"DSA_generate_parameters(?:_ex)?)\s*\([^;]*?\b(?:512|768|1024)\b"
    r"|\bEVP_PKEY_CTX_set_(?:rsa|dsa|dh)_keygen_bits\s*\([^;]*,\s*(?:512|768|1024)\b")
# CWE-377: predictable temporary-file APIs (mkstemp/mkdtemp are the safe forms).
_INSECURE_TEMP = re.compile(r"(?<![\w.>])(mktemp|tmpnam|tempnam)\s*\(")
# CWE-732: overly permissive file mode — umask(0) or chmod with a group/other-writable mode.
_UMASK_PERMISSIVE = re.compile(r"\bumask\s*\(\s*0{1,4}\s*\)")
_CHMOD_RE = re.compile(r"\b(?:l|f)?chmod\s*\([^,;]+,\s*(0[0-7]{2,4})\s*\)")

_SEC_CONTEXT = re.compile(r"\b\w*(" + _SECURITY_WORDS + r")\w*\b", re.IGNORECASE)

# Hardcoded credential: a security-named lvalue (or #define) set to a non-empty,
# non-format string literal. Kept precise: literal >= 4 chars, no '%', not a URL.
# The identifier prefix before the credential keyword may be EMPTY (the whole name
# IS the keyword, e.g. `password`), so use `\w*` (can match "") not `[A-Za-z_]\w*`.
_CRED_NAME = (r"(?:const\s+|static\s+|char\s*\*?\s*|std::string\s+)*"
              r"(\w*(?:pass(?:wor|w)?d|passwd|pwd|secret|api_?key|apikey|token|"
              r"priv(?:ate)?_?key|access_?key|auth_?token|credential)\w*)")
_CRED_ASSIGN = re.compile(_CRED_NAME + r"\s*(?:\[[^\]]*\])?\s*=\s*(?:L|u8?|U)?\"([^\"%]{4,})\"", re.IGNORECASE)
_CRED_DEFINE = re.compile(r"#\s*define\s+([A-Z0-9_]*(?:PASS(?:WORD)?|PWD|SECRET|API_?KEY|"
                          r"TOKEN|PRIV(?:ATE)?_?KEY|ACCESS_?KEY|AUTH)[A-Z0-9_]*)\s+(?:L|u8?|U)?\"([^\"%]{4,})\"",
                          re.IGNORECASE)
# A credential macro NAME whose password-ness is strong enough that any USE of it in
# code is itself a hardcoded-credential defect (reported at the use site — the
# dataflow sink — which is where a commercial SAST anchors CWE-259/798).
_PWD_MACRO_NAME = re.compile(r"(?:PASS(?:WORD)?|PASSWD|PWD|PASSPHRASE)", re.IGNORECASE)
# Obvious placeholders that are NOT real secrets (reduce false positives).
_PLACEHOLDER = re.compile(r"^(?:x+|\.+|\-+|todo|none|null|changeme|your[_-]?\w+|"
                          r"<[^>]+>|\{\{?\w+\}?\}|example|placeholder|test)$", re.IGNORECASE)

# Well-known hardcoded-secret FORMATS — matched by value, regardless of the variable
# name, so a secret the name-based check misses (`const char* x = "AKIA…";`) is still
# caught. High precision: each pattern is specific to a provider's key shape.
_SECRET_PATTERNS = [
    (re.compile(r"\bAKIA[0-9A-Z]{16}\b"), "AWS access key ID"),
    (re.compile(r"\bASIA[0-9A-Z]{16}\b"), "AWS temporary access key ID"),
    (re.compile(r"\bAIza[0-9A-Za-z_\-]{35}\b"), "Google API key"),
    (re.compile(r"\bgh[pousr]_[0-9A-Za-z]{36}\b"), "GitHub token"),
    (re.compile(r"\bxox[baprs]-[0-9A-Za-z-]{10,}"), "Slack token"),
    (re.compile(r"\bsk_live_[0-9A-Za-z]{24,}\b"), "Stripe live secret key"),
    (re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----"),
     "private key material"),
]
# CWE-78: a command passed to system()/popen() that is NOT a string literal (i.e. a
# variable/expression) — the classic OS command-injection sink. A literal command is
# left to the banned-function rules; this flags the injection-shaped call.
_CMD_INJECTION = re.compile(r"\b(system|popen)\s*\(\s*(?![\"'])([A-Za-z_]\w*)")

# CWE-259: a hardcoded password used in an authentication COMPARISON. A string-compare
# call where one argument is a (strongly) password-named identifier and another is a
# non-placeholder string literal — the classic `if (strcmp(pwd,"admin123")==0)` back
# door. Kept high-precision: the compare path uses only unambiguous password-ish names
# (NOT generic token/key, which legitimately compare against literals), the literal
# must be >= 4 chars and not a placeholder.
_CMP_CALL = re.compile(r"\b(?:strn?cmp|strn?casecmp|_?stricmp|memcmp|wcsn?cmp)\s*\(([^;{}]*)\)",
                       re.IGNORECASE)
_CRED_STRONG_IDENT = re.compile(
    r"\b\w*(?:pass(?:wor|w)?d|passwd|pwd|passphrase|secret|credential)\w*\b", re.IGNORECASE)
_CMP_STR_LIT = re.compile(r"\"([^\"%]{4,})\"")


def _strip_comments(raw_lines: List[str]) -> List[str]:
    """Remove // and /* */ comments but KEEP string-literal contents (needed to
    detect hardcoded secrets)."""
    out, in_block = [], False
    for raw in raw_lines:
        code = raw.rstrip("\n")
        if in_block:
            end = code.find("*/")
            if end == -1:
                out.append("")
                continue
            code = code[end + 2:]
            in_block = False
        code = re.sub(r"/\*.*?\*/", "", code)
        if "/*" in code:
            code = code[:code.find("/*")]
            in_block = True
        # strip // only when not inside a string (best-effort: ignore // within "")
        code = re.sub(r'(?<!:)//.*$', "", code) if '"' not in code else _strip_line_comment(code)
        out.append(code)
    return out


def _strip_line_comment(code: str) -> str:
    in_str, i = False, 0
    while i < len(code) - 1:
        c = code[i]
        if c == '"' and (i == 0 or code[i - 1] != "\\"):
            in_str = not in_str
        elif not in_str and c == "/" and code[i + 1] == "/":
            return code[:i]
        i += 1
    return code


# ── C13: automotive / ECU-specific secure-coding patterns ─────────────────────
# Four new rules covering common defects in embedded C/C++ that are specific to
# automotive ECU software and not covered by the existing CWE-327/337/338/798 set.

# CWE-676: atoi/atol/atof/atoll provide no error feedback — silent truncation on
# overflow and silently return 0 on invalid input. The strtol/strtod family sets
# errno and returns the end-pointer so callers can detect both conditions. In
# safety-critical ECU code (AUTOSAR, MISRA C:2012 Rule 21.7) these functions are
# banned or must be wrapped.
_ATOI_RE = re.compile(
    r"\b(atoi|atol|atof|atoll|atoq)\s*\(",
    re.IGNORECASE,
)

# CWE-369: Division or modulo by a literal zero — guaranteed undefined behaviour
# (integer division) or implementation-defined behaviour (FP) in C.
_DIV_ZERO_RE = re.compile(
    r"(?:/\s*0(?:[LUlu]+)?\b|%\s*0(?:[LUlu]+)?\b)",
)

# CWE-704: strlen()/sizeof() result assigned directly to a signed `int` variable.
# strlen() returns size_t (unsigned, typically 64-bit); assigning to int silently
# truncates on strings > INT_MAX and produces a negative value — a source of
# heap-based buffer-overflow bugs (CERT C STR31-C, MISRA C++ 5-0-6).
_INT_NARROW_RE = re.compile(
    r"\bint\s+[A-Za-z_]\w*\s*=\s*(?:strlen|wcslen|strnlen|mbslen)\s*\(",
)

# CWE-415: Simple same-line double-free — `free(x); free(x)` on consecutive
# non-blank lines for the same pointer without an intervening NULL assignment.
# This catches the most obvious copy-paste errors. A NULL assignment (`x = NULL;`)
# between two free() calls is the standard mitigation and suppresses the flag.
_FREE_RE = re.compile(r"\bfree\s*\(\s*([A-Za-z_]\w*)\s*\)")
_NULL_ASSIGN_RE = re.compile(r"\b([A-Za-z_]\w*)\s*=\s*(?:NULL|0|nullptr)\s*;")


class _AutomotiveSecureCodingMixin:
    """Mixin carrying the four C13 automotive rules; consumed by SecureCodingScanner."""

    @staticmethod
    def _mk_auto(filepath, line, cwe, sev, cat, desc):
        return {
            "file": filepath, "line": line, "rule_id": f"Rule {cwe}",
            "standard": "CWE", "severity": sev, "cwe": cwe,
            "engine": "secure-coding-automotive",
            "finding_type": "security", "security_category": cat,
            "description": desc,
        }

    def _atoi_usage(self, filepath, line, code, findings):
        m = _ATOI_RE.search(code)
        if m:
            fn = m.group(1)
            findings.append(self._mk_auto(
                filepath, line, "CWE-676", "Required", "atoi-no-error-check",
                f"{fn}() provides no error feedback: overflow returns INT_MIN/INT_MAX "
                f"without errno, and invalid input silently returns 0. "
                f"Use strtol()/strtod() with endptr + errno check (MISRA C:2012 Rule 21.7).",
            ))

    def _division_by_zero(self, filepath, line, code, findings):
        if _DIV_ZERO_RE.search(code):
            findings.append(self._mk_auto(
                filepath, line, "CWE-369", "Required", "div-by-zero",
                "Division or modulo by literal zero — undefined behaviour (integer) or "
                "implementation-defined (FP) in C. This line will trap on most MCUs.",
            ))

    def _int_narrowing_strlen(self, filepath, line, code, findings):
        if _INT_NARROW_RE.search(code):
            findings.append(self._mk_auto(
                filepath, line, "CWE-704", "Advisory", "int-narrowing-strlen",
                "strlen()/wcslen() result (size_t, ≥64-bit) assigned to signed int: "
                "silently truncates for strings >2 GB and can yield a negative length, "
                "causing heap-buffer-overflow downstream (CERT C STR31-C).",
            ))

    def _double_free_scan(self, lines, filepath, findings):
        """File-level pass: detect free(x); ... free(x) without NULL reassignment."""
        last_free: Dict[str, int] = {}
        for i, raw in enumerate(lines, 1):
            code = raw if isinstance(raw, str) else raw
            for m in _NULL_ASSIGN_RE.finditer(code):
                last_free.pop(m.group(1), None)
            for m in _FREE_RE.finditer(code):
                ptr = m.group(1)
                if ptr in last_free:
                    findings.append(self._mk_auto(
                        filepath, i, "CWE-415", "Required", "double-free",
                        f"Potential double-free of pointer '{ptr}': free() called at lines "
                        f"{last_free[ptr]} and {i} without intervening NULL assignment. "
                        f"Set ptr = NULL after the first free() to prevent use-after-free and "
                        f"double-free crashes.",
                    ))
                    last_free.pop(ptr)
                else:
                    last_free[ptr] = i


class SecureCodingScanner(_AutomotiveSecureCodingMixin):
    """Cryptography / secret-management hygiene checks for a C/C++ file."""

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        lines = _strip_comments(raw)
        findings: List[Dict[str, Any]] = []
        cred_macros = self._collect_cred_macros(lines)
        for i, code in enumerate(lines, 1):
            if not code.strip():
                continue
            # `next_line` is passed to _hardcoded_secret so it can detect
            # two-line split declarations (type+name on line N, = "value" on N+1).
            next_line = lines[i] if i < len(lines) else ""
            self._weak_crypto(filepath, i, code, findings)
            self._insecure_rng(filepath, i, code, findings)
            self._insecure_tls(filepath, i, code, findings)
            self._weak_keysize(filepath, i, code, findings)
            self._insecure_temp(filepath, i, code, findings)
            self._file_perms(filepath, i, code, findings)
            self._cmd_injection(filepath, i, code, findings)
            self._known_secrets(filepath, i, code, findings)
            self._hardcoded_secret(filepath, i, code, findings, next_line)
            self._hardcoded_compare(filepath, i, code, findings)
            self._cred_macro_use(filepath, i, code, cred_macros, findings)
            # C13 automotive rules
            self._atoi_usage(filepath, i, code, findings)
            self._division_by_zero(filepath, i, code, findings)
            self._int_narrowing_strlen(filepath, i, code, findings)
        self._cpp_rng_pass(lines, filepath, findings)
        self._double_free_scan(lines, filepath, findings)  # C13 file-level pass

        seen, out = set(), []
        for f in findings:
            k = (f["line"], f["cwe"], f["rule_id"])
            if k not in seen:
                seen.add(k)
                out.append(f)
        if out:
            logger.info("secure-coding: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc):
        return {
            "file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
            "severity": sev, "cwe": cwe, "engine": "secure-coding",
            "finding_type": "security", "security_category": cat, "description": desc,
        }

    def _weak_crypto(self, filepath, line, code, findings):
        for rx, cwe, msg in _WEAK_CRYPTO:
            if rx.search(code):
                findings.append(self._mk(filepath, line, cwe, "Advisory",
                                         "weak-crypto", msg))

    def _insecure_rng(self, filepath, line, code, findings):
        if _SRAND_PREDICTABLE.search(code):
            findings.append(self._mk(filepath, line, "CWE-337", "Required", "predictable-seed",
                "Predictable PRNG seed (srand(time()/getpid()/constant)): the sequence is "
                "reproducible. Seed a CSPRNG from an OS entropy source for security uses."))
        # rand()/random() only flagged when the statement is in a security context
        # (assigns to / mentions a key/token/nonce/... value) — precision guard.
        if _RNG_CALL.search(code):
            # ignore the srand line itself (seeding is covered above)
            if not re.search(r"\bsrand(om)?\s*\(", code) and _SEC_CONTEXT.search(code):
                findings.append(self._mk(filepath, line, "CWE-338", "Required", "insecure-rng",
                    "Non-cryptographic PRNG (rand()/random()) used for a security-sensitive "
                    "value — predictable. Use a CSPRNG (getrandom/RAND_bytes/arc4random)."))

    def _cpp_rng_pass(self, lines, filepath, findings):
        """File-level pass: a non-crypto C++ <random> engine feeding a security value.
        Handles the common two-line shape (`std::mt19937 g;` then `key = g();`) by
        tracking engine-typed variable names and flagging their use in a security
        context. A game/dice use (no security word on the line) is NOT flagged."""
        engine_vars = set()
        for code in lines:
            for m in _ENGINE_DECL.finditer(code):
                engine_vars.add(m.group(1))
        msg = ("Non-cryptographic C++ <random> engine (mt19937/default_random_engine/…) "
               "used for a security-sensitive value — deterministic given the seed. Use a "
               "CSPRNG (getrandom/RAND_bytes; std::random_device only if truly non-deterministic).")
        for i, code in enumerate(lines, 1):
            if not _SEC_CONTEXT.search(code):
                continue
            if _CPP_RNG.search(code) or (engine_vars and any(
                    re.search(r"\b" + re.escape(v) + r"\s*\(", code) for v in engine_vars)):
                findings.append(self._mk(filepath, i, "CWE-338", "Required", "insecure-rng", msg))

    def _insecure_tls(self, filepath, line, code, findings):
        for rx, msg in _INSECURE_TLS:
            if rx.search(code):
                findings.append(self._mk(filepath, line, "CWE-295", "Required",
                    "tls-verification-disabled",
                    f"{msg} — an active man-in-the-middle can present any certificate. Enable "
                    f"full peer AND hostname verification."))
                break

    def _weak_keysize(self, filepath, line, code, findings):
        if _WEAK_KEYSIZE.search(code):
            findings.append(self._mk(filepath, line, "CWE-326", "Required", "weak-key-size",
                "Asymmetric key smaller than 2048 bits (RSA/DSA/DH) — factorable with feasible "
                "effort. Use >= 2048-bit RSA/DSA/DH or an elliptic-curve key (P-256 or better)."))

    def _insecure_temp(self, filepath, line, code, findings):
        m = _INSECURE_TEMP.search(code)
        if m:
            findings.append(self._mk(filepath, line, "CWE-377", "Required", "insecure-temp-file",
                f"Predictable temporary-file API '{m.group(1)}()' — the name can be pre-created "
                f"(symlink/TOCTOU attack). Use mkstemp()/mkdtemp() which create the file atomically."))

    def _file_perms(self, filepath, line, code, findings):
        if _UMASK_PERMISSIVE.search(code):
            findings.append(self._mk(filepath, line, "CWE-732", "Required", "permissive-mode",
                "umask(0) leaves newly created files world-readable/writable — set a restrictive "
                "umask (e.g. 077) so files default to owner-only."))
            return
        m = _CHMOD_RE.search(code)
        if m:
            try:
                mode = int(m.group(1), 8)
            except ValueError:
                return
            if mode & 0o022:   # group- or other-writable
                findings.append(self._mk(filepath, line, "CWE-732", "Required", "permissive-mode",
                    f"chmod grants a group/other-writable mode ({m.group(1)}) — any local user can "
                    f"tamper with the file. Restrict to the owner (e.g. 0600/0640/0700)."))

    @staticmethod
    def _collect_cred_macros(lines: List[str]) -> Dict[str, str]:
        """Return {MACRO_NAME: literal} for password-like `#define NAME "literal"`
        whose value is not a placeholder — these are hardcoded credentials whose USE
        sites (inside functions) are the real dataflow sink for CWE-259."""
        macros: Dict[str, str] = {}
        for code in lines:
            m = _CRED_DEFINE.search(code)
            if not m:
                continue
            name, literal = m.group(1), m.group(2)
            if _PWD_MACRO_NAME.search(name) and not _PLACEHOLDER.match(literal.strip()):
                macros[name] = literal
        return macros

    def _cred_macro_use(self, filepath, line, code, cred_macros, findings):
        if not cred_macros or code.lstrip().startswith("#"):
            return                                   # skip the #define line itself
        for name in cred_macros:
            # whole-word reference to the macro that is NOT a (re)definition
            if re.search(r"\b" + re.escape(name) + r"\b", code):
                findings.append(self._mk(filepath, line, "CWE-259", "Required",
                    "hardcoded-password",
                    f"Hardcoded password: the credential macro '{name}' "
                    f"(defined as a string literal) is used here — the password is "
                    f"baked into the binary. Read it from a secret store / prompt at "
                    f"runtime instead."))
                break

    def _cmd_injection(self, filepath, line, code, findings):
        m = _CMD_INJECTION.search(code)
        if m:
            findings.append(self._mk(filepath, line, "CWE-78", "Required", "command-injection",
                f"'{m.group(1)}()' is invoked with a non-literal command ('{m.group(2)}') — if any "
                f"part derives from untrusted input this is OS command injection. Avoid a shell; use "
                f"execve()/posix_spawn() with a fixed program and an argument vector."))

    def _known_secrets(self, filepath, line, code, findings):
        for rx, label in _SECRET_PATTERNS:
            if rx.search(code):
                findings.append(self._mk(filepath, line, "CWE-798", "Required", "hardcoded-secret",
                    f"Hardcoded {label} embedded in source — exposed in the binary and VCS history. "
                    f"Revoke it and load the secret from a vault/environment at runtime."))
                break

    def _hardcoded_compare(self, filepath, line, code, findings):
        """CWE-259 — a hardcoded password compared in an authentication check
        (`strcmp(pwd, "admin123")`). Requires a string-compare call with BOTH a
        strongly password-named identifier AND a non-placeholder string literal."""
        m = _CMP_CALL.search(code)
        if not m:
            return
        args = m.group(1)
        if not _CRED_STRONG_IDENT.search(args):
            return
        lit = _CMP_STR_LIT.search(args)
        if not lit or _PLACEHOLDER.match(lit.group(1).strip()):
            return
        findings.append(self._mk(filepath, line, "CWE-259", "Required", "hardcoded-password",
            "Hardcoded password in an authentication comparison — the credential is "
            "compared against a string literal baked into the binary, so anyone with the "
            "binary can recover it. Compare against a salted hash from a secret store, "
            "not a literal."))

    def _hardcoded_secret(self, filepath, line, code, findings, next_line: str = ""):
        """Detect CWE-798 hardcoded credential/secret on a single line or split
        across two lines (type/name declaration on line N, `= "value"` on N+1).

        The two-line join covers patterns like:
            const char* password          // line N
                = "super_secret_123";     // line N+1
        which a single-line regex cannot match.
        """
        for rx in (_CRED_ASSIGN, _CRED_DEFINE):
            m = rx.search(code)
            if not m:
                continue
            name, literal = m.group(1), m.group(2)
            if _PLACEHOLDER.match(literal.strip()):
                continue
            findings.append(self._mk(filepath, line, "CWE-798", "Required", "hardcoded-secret",
                f"Hardcoded credential/secret assigned to '{name}' — embedding secrets in "
                f"source exposes them in the binary and VCS history. Load from a secret "
                f"store / environment / key vault at runtime."))
            return  # found on single line — no need to try the two-line join

        # Two-line join: join the current line (stripped of trailing whitespace)
        # with the next line (stripped of leading whitespace) and attempt the
        # _CRED_ASSIGN pattern only (not _CRED_DEFINE, which is always one line).
        if next_line and next_line.strip():
            joined = code.rstrip() + " " + next_line.strip()
            m = _CRED_ASSIGN.search(joined)
            if m:
                name, literal = m.group(1), m.group(2)
                if not _PLACEHOLDER.match(literal.strip()):
                    findings.append(self._mk(filepath, line, "CWE-798", "Required",
                        "hardcoded-secret",
                        f"Hardcoded credential/secret '{name}' assigned across two lines — "
                        f"embedding secrets in source exposes them in the binary and VCS history. "
                        f"Load from a secret store / environment / key vault at runtime."))
