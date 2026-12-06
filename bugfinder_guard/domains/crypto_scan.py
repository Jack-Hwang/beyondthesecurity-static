"""bugfinder_guard.domains.crypto_scan -- static OpenSSL EVP/BIO usage scanner
for the 54 CRYPTO_* defects_catalog rules (Bug Finder style, line/token level).

Scope
-----
Implements the ``crypto`` domain named in
``verifier/rules/defects_mapping.py`` (54 rules prefixed ``CRYPTO_``).  The
checkers are realized as a pure text scanner over C/C++ source that uses the
OpenSSL EVP/BIO/SSL API: no compiler front end, no preprocessor, no clang.
The source-cleaning pipeline is the same design as
``prover_guard/spec_source.py``: comments, string/char literal CONTENTS and
preprocessor directives are blanked to spaces while every newline and all
other character positions are preserved 1:1, so (a) brace structure cannot be
corrupted by a ``'{'`` inside a literal or comment and (b) every reported
line is the true source line.  String/char literal contents are re-read from
the RAW source at the same offsets when a rule needs literal data (cipher
name strings, cipher-suite lists, byte-array initializers given as string
literals) -- comments never contribute findings.

What the scanners judge (RULE_MAP below maps every catalog id)
--------------------------------------------------------------
* EVP cipher sequence gaps: Init without usable cipher/key/IV arguments
  followed by Update/Final (NO_ALGORITHM / NO_KEY / NO_IV), Init with no
  Update (NO_DATA), Update with no Final (NO_FINAL), cipher-namespace API
  calls outside the modeled supported set (BAD_FUNCTION), padding disabled
  (NO_PADDING), password KDF with NULL salt (NO_SALT_IN_PASSWD_HASH).
* Weak primitives: DES/RC2/RC4/RC5/IDEA/Blowfish/CAST/SEED cipher factories
  and cipher-name strings (WEAK_CIPHER), ECB mode (WEAK_MODE), MD5/SHA1/MD4/
  MD2/legacy-SHA digest factories and low-level calls (WEAK_HASH), weak
  SSL/TLS methods (WEAK_PROTOCOL), weak cipher-suite list entries
  (WEAK_CIPHER_SUITE), unsafe legacy renegotiation (WEAK_RENEGOCIATION).
* Constant material: key/IV argument given as a string literal, an
  all-identical non-zero byte array, or a const-qualified byte array
  (CONSTANT_KEY / CONSTANT_IV); zeroed or sequential test-vector arrays
  (PREDICTABLE_KEY / PREDICTABLE_IV); fixed IV reused across a key change
  (IV_REUSE_ON_KEY_CHANGE).
* PKEY/RSA: sign/verify/derive flows with NULL key or peer arguments
  (NO_PRIVATE_KEY / NO_PUBLIC_KEY / NO_PEER), paramgen without parameters
  (NO_PARAMS), op-init without the operation (NO_DATA), keygen below 2048
  bits (WEAK_PARAMS), wrong key direction by in-function provenance
  (INCORRECT_KEY), two different operation inits on one ctx (INCORRECT_INIT),
  RSA exponent 3 (LOW_EXPONENT), PKCS#1 v1.5 / SSLv23 padding (WEAK_PADDING),
  unknown padding constants (BAD_PADDING), RSA_NO_PADDING (NO_PADDING),
  blinding disabled (NO_BLINDING).
* MD sequence: DigestInit with NULL md (NO_ALGORITHM), init without update
  (NO_DATA), update without final (NO_FINAL), NULL-salt PBKDF2 (NO_SALT),
  digest-namespace API outside the modeled set (BAD_FUNCTION).
* SSL flow: client without verify configuration / verify-result check /
  hostname check / CA locations (CERT_NOT_CHECKED / NO_CERT_CHECK /
  HOSTNAME_NOT_CHECKED / NO_CA), explicit SSL_VERIFY_NONE
  (WEAK_AUTHENTICATION), server without certificate / private key
  (NO_CERTIFICATE / NO_PRIVATE_KEY), SSL_do_handshake with no connect/accept
  (NO_ROLE), both connect and accept on one SSL object (BAD_ROLE), no fd/BIO
  attached (NO_SOCKET), non-symbol option literals (BAD_OPTION).
* Lifetime: ctx created without init (NO_INIT), ctx created without its
  family free (NO_FREE), sensitive key/IV buffers not cleansed after final
  (NO_CLEANUP), wrong deallocator / free(NULL) (BAD_FREE), legacy ctx init or
  use-after-free of an OpenSSL ctx (BAD_INIT), deprecated OpenSSL APIs
  (DEPRECATED).

Honest limits (also exposed as LIMITS)
--------------------------------------
* Token/line level: no type system, no macro expansion, no semantic key
  inference.  A key passed through a wrapper function or a struct member is
  invisible; provenance is tracked ONLY through direct
  ``var = OpenSSL_load(...)`` assignments inside one function body.
* Flows are judged per function body.  A context created in one function and
  initialized in another is judged inside the creating function only.
* BAD_FUNCTION fires for cipher/digest-namespace names outside the modeled
  supported set (CIPHER_API_SUPPORTED / MD_API_SUPPORTED); OpenSSL 3.0-only
  param APIs added after this list are reported until the set is extended.
* Constants are recognized only for direct arguments (string literals) and
  byte-array initializers (function- or file-scoped); heap-built key
  material is not judged.
* An id is emitted only with the evidence described above; ids whose facts
  the scanner cannot recover never appear in findings.
"""

from __future__ import annotations

import bisect
import re
from typing import Dict, List, Optional, Tuple

__all__ = ["CATALOG_IDS", "RULE_MAP", "LIMITS", "scan"]

# --------------------------------------------------------------------------
# catalog ids implemented by this module (exact defects_catalog strings)
# --------------------------------------------------------------------------

CATALOG_IDS: Tuple[str, ...] = (
    "CRYPTO_CIPHER_BAD_FUNCTION", "CRYPTO_CIPHER_NO_ALGORITHM",
    "CRYPTO_CIPHER_NO_KEY", "CRYPTO_CIPHER_NO_IV",
    "CRYPTO_CIPHER_NO_DATA", "CRYPTO_CIPHER_NO_FINAL",
    "CRYPTO_CIPHER_WEAK_CIPHER", "CRYPTO_CIPHER_WEAK_MODE",
    "CRYPTO_CIPHER_CONSTANT_KEY", "CRYPTO_CIPHER_CONSTANT_IV",
    "CRYPTO_CIPHER_PREDICTABLE_KEY", "CRYPTO_CIPHER_PREDICTABLE_IV",
    "CRYPTO_PKEY_NO_PUBLIC_KEY", "CRYPTO_PKEY_NO_PRIVATE_KEY",
    "CRYPTO_PKEY_NO_PEER", "CRYPTO_PKEY_NO_PARAMS",
    "CRYPTO_PKEY_NO_DATA", "CRYPTO_PKEY_WEAK_PARAMS",
    "CRYPTO_RSA_LOW_EXPONENT", "CRYPTO_RSA_WEAK_PADDING",
    "CRYPTO_RSA_BAD_PADDING", "CRYPTO_RSA_NO_BLINDING",
    "CRYPTO_PKEY_INCORRECT_KEY", "CRYPTO_PKEY_INCORRECT_INIT",
    "CRYPTO_RSA_NO_PADDING", "CRYPTO_MD_WEAK_HASH",
    "CRYPTO_MD_BAD_FUNCTION", "CRYPTO_MD_NO_SALT",
    "CRYPTO_SSL_WEAK_PROTOCOL", "CRYPTO_SSL_NO_CERTIFICATE",
    "CRYPTO_SSL_NO_CA", "CRYPTO_MD_NO_ALGORITHM",
    "CRYPTO_MD_NO_DATA", "CRYPTO_MD_NO_FINAL",
    "CRYPTO_SSL_NO_ROLE", "CRYPTO_SSL_BAD_ROLE",
    "CRYPTO_SSL_NO_PRIVATE_KEY", "CRYPTO_SSL_CERT_NOT_CHECKED",
    "CRYPTO_SSL_HOSTNAME_NOT_CHECKED", "CRYPTO_NO_CLEANUP",
    "CRYPTO_NO_FREE", "CRYPTO_NO_INIT",
    "CRYPTO_DEPRECATED", "CRYPTO_BAD_INIT",
    "CRYPTO_BAD_FREE", "CRYPTO_BAD_OPTION",
    "CRYPTO_CIPHER_IV_REUSE_ON_KEY_CHANGE",
    "CRYPTO_CIPHER_NO_SALT_IN_PASSWD_HASH", "CRYPTO_CIPHER_NO_PADDING",
    "CRYPTO_SSL_WEAK_AUTHENTICATION", "CRYPTO_SSL_WEAK_CIPHER_SUITE",
    "CRYPTO_SSL_WEAK_RENEGOCIATION", "CRYPTO_SSL_NO_SOCKET",
    "CRYPTO_SSL_NO_CERT_CHECK",
)

# id -> (scanner rule, honest note about what evidence fires it)
RULE_MAP: Dict[str, Tuple[str, str]] = {
    # ---- EVP cipher sequence ----
    "CRYPTO_CIPHER_BAD_FUNCTION": (
        "cipher_bad_function",
        "EVP cipher-namespace call whose name is outside the modeled "
        "supported set (CIPHER_API_SUPPORTED)"),
    "CRYPTO_CIPHER_NO_ALGORITHM": (
        "cipher_sequence",
        "EVP_*Init called with a NULL cipher argument"),
    "CRYPTO_CIPHER_NO_KEY": (
        "cipher_sequence",
        "Init with NULL/absent key argument followed by Update/Final in the "
        "same function with no later key-providing Init"),
    "CRYPTO_CIPHER_NO_IV": (
        "cipher_sequence",
        "IV-mode cipher (cbc/cfb/ofb/ctr/gcm/ccm/xts/ocb/chacha20...) Init "
        "with NULL/absent IV argument followed by Update/Final"),
    "CRYPTO_CIPHER_NO_DATA": (
        "cipher_sequence",
        "cipher Init present but no EVP_*Update call in the same function"),
    "CRYPTO_CIPHER_NO_FINAL": (
        "cipher_sequence",
        "EVP_*Update present but no EVP_*Final* call in the same function"),
    "CRYPTO_CIPHER_WEAK_CIPHER": (
        "weak_names",
        "DES/RC2/RC4/RC5/IDEA/Blowfish/CAST/SEED cipher factory call or "
        "cipher-name string literal (get_cipherbyname)"),
    "CRYPTO_CIPHER_WEAK_MODE": (
        "weak_names",
        "cipher factory call or cipher-name string whose name selects ECB "
        "mode"),
    "CRYPTO_CIPHER_CONSTANT_KEY": (
        "constant_material",
        "key argument is a string literal, or an array initializer of "
        "all-identical non-zero bytes, or a const-qualified byte array"),
    "CRYPTO_CIPHER_CONSTANT_IV": (
        "constant_material",
        "IV argument is a string literal, or an all-identical non-zero byte "
        "array, or a const-qualified byte array"),
    "CRYPTO_CIPHER_PREDICTABLE_KEY": (
        "constant_material",
        "key argument resolves to an all-zero or sequential (0,1,2,...) "
        "test-vector byte array"),
    "CRYPTO_CIPHER_PREDICTABLE_IV": (
        "constant_material",
        "IV argument resolves to an all-zero or sequential test-vector byte "
        "array"),
    "CRYPTO_CIPHER_IV_REUSE_ON_KEY_CHANGE": (
        "cipher_sequence",
        "two cipher Inits in one function reuse the identical IV argument "
        "expression while the key arguments differ"),
    "CRYPTO_CIPHER_NO_SALT_IN_PASSWD_HASH": (
        "kdf_salt",
        "EVP_BytesToKey called with a NULL salt argument"),
    "CRYPTO_CIPHER_NO_PADDING": (
        "cipher_padding",
        "EVP_CIPHER_CTX_set_padding called with 0 (padding disabled)"),
    # ---- PKEY ----
    "CRYPTO_PKEY_NO_PUBLIC_KEY": (
        "pkey_flow",
        "verify/digest-verify Init with a NULL pkey argument"),
    "CRYPTO_PKEY_NO_PRIVATE_KEY": (
        "pkey_flow",
        "sign/digest-sign Init with a NULL pkey argument"),
    "CRYPTO_PKEY_NO_PEER": (
        "pkey_flow",
        "EVP_PKEY_derive called with an explicit NULL peer argument"),
    "CRYPTO_PKEY_NO_PARAMS": (
        "pkey_flow",
        "EVP_PKEY_paramgen_init present with no EVP_PKEY_CTX_set_* parameter "
        "call in the function"),
    "CRYPTO_PKEY_NO_DATA": (
        "pkey_flow",
        "an EVP_PKEY_*_init operation is initialized but its operation call "
        "(sign/verify/encrypt/decrypt/derive/keygen/paramgen) never runs"),
    "CRYPTO_PKEY_WEAK_PARAMS": (
        "rsa_params",
        "set_rsa_keygen_bits / set_dh_paramgen_prime_len / other keygen-size "
        "setters below 2048"),
    "CRYPTO_RSA_LOW_EXPONENT": (
        "rsa_params",
        "BN_set_word(exponent, 3) literal"),
    "CRYPTO_RSA_WEAK_PADDING": (
        "rsa_padding",
        "RSA_PKCS1_PADDING or RSA_SSLV23_PADDING constant as padding "
        "argument"),
    "CRYPTO_RSA_BAD_PADDING": (
        "rsa_padding",
        "padding argument is an unknown RSA_*PADDING symbol or a numeric "
        "literal outside the known padding constants"),
    "CRYPTO_RSA_NO_BLINDING": (
        "rsa_blinding",
        "RSA_blinding_off call or RSA_FLAG_NO_BLINDING token"),
    "CRYPTO_PKEY_INCORRECT_KEY": (
        "pkey_flow",
        "sign-flow pkey argument loaded by PEM_read_PUBKEY/d2i_PUBKEY/"
        "X509_get_pubkey, or verify-flow pkey loaded by PEM_read_PrivateKey/"
        "d2i_PrivateKey (in-function provenance only)"),
    "CRYPTO_PKEY_INCORRECT_INIT": (
        "pkey_flow",
        "two different EVP_PKEY operation inits (e.g. sign_init then "
        "encrypt_init) on the same ctx variable"),
    "CRYPTO_RSA_NO_PADDING": (
        "rsa_padding",
        "RSA_NO_PADDING constant as padding argument"),
    # ---- MD ----
    "CRYPTO_MD_WEAK_HASH": (
        "weak_names",
        "MD5/SHA1/MD4/MD2/legacy-SHA digest factory or low-level call "
        "(MD5(), SHA(), SHA1_Update(), PKCS5_PBKDF2_HMAC_SHA1, HMAC_Init)"),
    "CRYPTO_MD_BAD_FUNCTION": (
        "md_bad_function",
        "EVP_MD_*/EVP_Digest*/HMAC_* call outside the modeled supported set"),
    "CRYPTO_MD_NO_SALT": (
        "kdf_salt",
        "PKCS5_PBKDF2_HMAC / PKCS5_PBKDF2_HMAC_SHA1 called with a NULL salt"),
    "CRYPTO_MD_NO_ALGORITHM": (
        "md_sequence",
        "EVP_DigestInit* called with a NULL md argument"),
    "CRYPTO_MD_NO_DATA": (
        "md_sequence",
        "digest Init present but no EVP_DigestUpdate in the function"),
    "CRYPTO_MD_NO_FINAL": (
        "md_sequence",
        "EVP_DigestUpdate present but no EVP_DigestFinal* in the function"),
    # ---- SSL ----
    "CRYPTO_SSL_WEAK_PROTOCOL": (
        "weak_names",
        "SSLv2/SSLv3/SSLv23/TLSv1/TLSv1_1/DTLSv1 *_method factory call"),
    "CRYPTO_SSL_NO_CERTIFICATE": (
        "ssl_flow",
        "server path (SSL_accept) with no SSL_CTX_use_certificate* call"),
    "CRYPTO_SSL_NO_CA": (
        "ssl_flow",
        "client path (SSL_connect) with no load_verify_locations or "
        "set_default_verify_paths"),
    "CRYPTO_SSL_NO_ROLE": (
        "ssl_flow",
        "SSL_do_handshake driven with neither SSL_connect nor SSL_accept"),
    "CRYPTO_SSL_BAD_ROLE": (
        "ssl_flow",
        "SSL_connect and SSL_accept called on the same SSL object variable"),
    "CRYPTO_SSL_NO_PRIVATE_KEY": (
        "ssl_flow",
        "server path with certificate usage but no SSL_CTX_use_PrivateKey*"),
    "CRYPTO_SSL_CERT_NOT_CHECKED": (
        "ssl_flow",
        "client path with no SSL_CTX_set_verify configuring peer "
        "verification"),
    "CRYPTO_SSL_HOSTNAME_NOT_CHECKED": (
        "ssl_flow",
        "client path with no SSL_set1_host/X509_check_host/"
        "X509_VERIFY_PARAM_set1_host call"),
    # ---- generic lifetime ----
    "CRYPTO_NO_CLEANUP": (
        "lifetime",
        "function finishes EVP_*Final* with a declared key/IV byte buffer "
        "but no OPENSSL_cleanse/explicit_bzero/SecureZeroMemory"),
    "CRYPTO_NO_FREE": (
        "lifetime",
        "OpenSSL object created via a *_new family call with no matching "
        "family free call in the same function"),
    "CRYPTO_NO_INIT": (
        "lifetime",
        "EVP_CIPHER_CTX_new / EVP_MD_CTX_new with no Init call of the same "
        "family in the function"),
    "CRYPTO_DEPRECATED": (
        "deprecated_api",
        "RSA_/DH_/DSA_/EC_KEY_ low-level call or other OpenSSL 3.0-deprecated "
        "name (legacy ctx init/cleanup, RAND_pseudo_bytes, HMAC_Init, "
        "get1/set1 low-level key accessors)"),
    "CRYPTO_BAD_INIT": (
        "lifetime",
        "legacy EVP_CIPHER_CTX_init/EVP_MD_CTX_init call, or any OpenSSL "
        "call using a variable after its family free in the same function"),
    "CRYPTO_BAD_FREE": (
        "lifetime",
        "free() called on an OpenSSL *_new object, or a family free called "
        "with a literal NULL argument"),
    "CRYPTO_BAD_OPTION": (
        "ssl_options",
        "SSL_CTX_set_options / SSL_set_options / SSL_CTX_ctrl argument "
        "carries a bare numeric literal instead of SSL_OP_*/SSL_CTRL_* "
        "symbols"),
    # ---- SSL extras ----
    "CRYPTO_SSL_WEAK_AUTHENTICATION": (
        "ssl_flow",
        "SSL_CTX_set_verify called with SSL_VERIFY_NONE"),
    "CRYPTO_SSL_WEAK_CIPHER_SUITE": (
        "ssl_options",
        "SSL_CTX_set_cipher_list string contains an un-negated weak token "
        "(md5/rc4/des/null/export/low/@SECLEVEL<=1)"),
    "CRYPTO_SSL_WEAK_RENEGOCIATION": (
        "ssl_options",
        "SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION token in the function"),
    "CRYPTO_SSL_NO_SOCKET": (
        "ssl_flow",
        "handshake call (connect/accept/do_handshake) with no SSL_set_fd/"
        "SSL_set_bio/SSL_set_rfd/SSL_set_wfd"),
    "CRYPTO_SSL_NO_CERT_CHECK": (
        "ssl_flow",
        "client path with no SSL_get_verify_result call"),
}

# honest, user-visible limits (mirrors of the docstring section)
LIMITS: Tuple[str, ...] = (
    "line/token scanner: no type system, no macro expansion, no semantic "
    "key inference; keys behind wrapper functions or struct members are "
    "invisible",
    "flows are judged per function body; a context created in one function "
    "and initialized in another is judged only in the creating function",
    "key/peer provenance is tracked only for direct "
    "'var = OpenSSL_load(...)' assignments inside the same function; keys "
    "received as function parameters are never judged weak or incorrect",
    "BAD_FUNCTION depends on the modeled supported-set lists "
    "(CIPHER_API_SUPPORTED / MD_API_SUPPORTED); newer OpenSSL 3.0 param "
    "APIs report until the lists are extended",
    "constants are recognized for literal arguments and byte-array "
    "initializers only; heap-built key material is not judged",
)

# --------------------------------------------------------------------------
# severity: catalog impact, lazily looked up, None when unavailable
# --------------------------------------------------------------------------

_SEV_CACHE: Dict[str, Optional[str]] = {}


def _severity_for(cid: str) -> Optional[str]:
    """Catalog ``impact`` for the id; None when the catalog is not importable
    or does not list the id (honest unknown, never a fabricated severity)."""
    if _SEV_CACHE:
        return _SEV_CACHE.get(cid)
    try:
        from verifier.rules.catalogs import entries  # lazy; optional coupling
    except Exception:
        return None
    try:
        for e in entries():
            if e.get("_catalog") == "defects_catalog":
                _SEV_CACHE[e["id"]] = e.get("impact")
    except Exception:
        return None
    return _SEV_CACHE.get(cid)


# --------------------------------------------------------------------------
# source cleaning (same semantics as prover_guard/spec_source._clean)
# --------------------------------------------------------------------------

def _clean(source: str) -> str:
    """Blank comments, string/char literal contents and preprocessor
    directives; preserve every newline and all other positions 1:1."""
    out: List[str] = []
    i, n = 0, len(source)
    state = "code"
    while i < n:
        ch = source[i]
        nxt = source[i + 1] if i + 1 < n else ""
        if state == "code":
            if ch == "/" and nxt == "*":
                out.append("  ")
                i += 2
                state = "block"
            elif ch == "/" and nxt == "/":
                out.append("  ")
                i += 2
                state = "line"
            elif ch == '"':
                out.append('"')
                i += 1
                state = "dstr"
            elif ch == "'":
                out.append("'")
                i += 1
                state = "cstr"
            else:
                out.append(ch)
                i += 1
        elif state == "block":
            if ch == "*" and nxt == "/":
                out.append("  ")
                i += 2
                state = "code"
            elif ch == "\n":
                out.append("\n")
                i += 1
            else:
                out.append(" ")
                i += 1
        elif state == "line":
            if ch == "\n":
                out.append("\n")
                i += 1
                state = "code"
            else:
                out.append(" ")
                i += 1
        else:  # dstr / cstr
            quote = '"' if state == "dstr" else "'"
            if ch == "\\" and nxt:
                if nxt == "\n":
                    out.append("\\\n")  # spliced newline stays 1:1
                else:
                    out.append("  ")
                i += 2
            elif ch == quote:
                out.append(quote)
                i += 1
                state = "code"
            elif ch == "\n":
                out.append("\n")  # unterminated literal: recover honestly
                i += 1
                state = "code"
            else:
                out.append(" ")
                i += 1
    cleaned = "".join(out)
    lines = cleaned.split("\n")
    in_directive = False
    for idx, line in enumerate(lines):
        is_directive = in_directive or line.lstrip().startswith("#")
        if is_directive:
            lines[idx] = " " * len(line)
        in_directive = is_directive and line.rstrip().endswith("\\")
    return "\n".join(lines)


def _line_starts(text: str) -> List[int]:
    return [0] + [m.end() for m in re.finditer("\n", text)]


def _line_of(starts: List[int], pos: int) -> int:
    return bisect.bisect_right(starts, pos)


# --------------------------------------------------------------------------
# function bodies (depth-0 brace blocks preceded by a parameter list)
# --------------------------------------------------------------------------

def _match_back_paren(text: str, open_of: int) -> Optional[int]:
    """Position of the '(' whose ')' closes just before the '{' at
    ``open_of``.  None when the '{' is not preceded by a balanced ')'.  Both
    positions refer to the cleaned text (literals/comments blanked)."""
    j = open_of - 1
    while j >= 0 and text[j] in " \t\r\n":
        j -= 1
    if j < 0 or text[j] != ")":
        return None
    depth = 0
    while j >= 0:
        if text[j] == ")":
            depth += 1
        elif text[j] == "(":
            depth -= 1
            if depth == 0:
                return j
        j -= 1
    return None


_IDENT_BEFORE_RE = re.compile(r"([A-Za-z_]\w*)\s*$")


def _function_bodies(cleaned: str) -> List[Tuple[str, int, int]]:
    """(name, body_start, body_end) for depth-0 blocks that look like
    function definitions.  struct/enum/initializer blocks are skipped
    (tracked but never returned)."""
    bodies: List[Tuple[str, int, int]] = []
    depth = 0
    body_open = False  # inside a depth-0 block (function or foreign)
    is_function = False
    for i, ch in enumerate(cleaned):
        if ch == "{":
            if depth == 0:
                body_open = True
                is_function = False
                popen = _match_back_paren(cleaned, i)
                if popen is not None:
                    seg = cleaned[popen + 1:i]
                    if "=" not in seg and ";" not in seg:
                        m = _IDENT_BEFORE_RE.search(cleaned[:popen])
                        if m:
                            bodies.append((m.group(1), i + 1, -1))
                            is_function = True
            depth += 1
        elif ch == "}":
            depth = max(0, depth - 1)
            if depth == 0 and body_open:
                if is_function and bodies:
                    bodies[-1] = (bodies[-1][0], bodies[-1][1], i)
                body_open = False
                is_function = False
        elif ch == ";" and depth == 0:
            body_open = False
            is_function = False
    return [(n, s, e) for (n, s, e) in bodies if e > s]


# --------------------------------------------------------------------------
# call sites and arguments
# --------------------------------------------------------------------------

_CALL_RE = re.compile(r"([A-Za-z_]\w*)\s*\(")
_SKIP_NAMES = frozenset({"if", "while", "for", "switch", "return", "sizeof",
                         "else", "do", "defined"})


class Call:
    __slots__ = ("name", "pos", "open", "end", "args")

    def __init__(self, name: str, pos: int, open_p: int, end: int,
                 args: List[Tuple[str, int, int]]):
        self.name = name          # callee identifier
        self.pos = pos            # position of the name (absolute)
        self.open = open_p        # position of '('
        self.end = end            # position just past ')'
        self.args = args          # [(text, start, end), ...]


def _read_args(text: str, open_p: int) -> Tuple[int, List[Tuple[str, int, int]]]:
    """Balanced-paren scan from '('; returns (end_pos, top-level args)."""
    depth = 0
    i = open_p
    n = len(text)
    args: List[Tuple[str, int, int]] = []
    arg_start = open_p + 1
    while i < n:
        ch = text[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                seg = text[arg_start:i]
                if seg.strip():
                    args.append((seg.strip(), arg_start, i))
                return i + 1, args
        elif ch == "," and depth == 1:
            seg = text[arg_start:i]
            if seg.strip():
                args.append((seg.strip(), arg_start, i))
            arg_start = i + 1
        i += 1
    return n, args


def _collect_calls(cleaned: str) -> List[Tuple[Call, int]]:
    """Every identifier(...) call site in the cleaned text with its line."""
    calls: List[Tuple[Call, int]] = []
    starts = _line_starts(cleaned)
    for m in _CALL_RE.finditer(cleaned):
        name = m.group(1)
        if name in _SKIP_NAMES:
            continue
        end, args = _read_args(cleaned, m.end() - 1)
        calls.append((Call(name, m.start(), m.end() - 1, end, args),
                      _line_of(starts, m.start())))
    return calls


def _calls_in(calls: List[Tuple[Call, int]], start: int, end: int
              ) -> List[Tuple[Call, int]]:
    return [(c, ln) for (c, ln) in calls if start <= c.pos < end]


def _is_null(arg_text: str) -> bool:
    t = re.sub(r"\s+", "", arg_text)
    return t in {"NULL", "0", "(NULL)", "(void*)0", "(void*)0L"}


def _int_literal(text: str) -> Optional[int]:
    m = re.match(r"^\(?[+\-]?(0[xX][0-9a-fA-F]+|\d+)\s*\)?[uUlL]*$",
                 text.strip())
    if not m:
        return None
    return int(m.group(1), 0)


def _raw_literal(raw: str, start: int, end: int) -> Optional[str]:
    """First string-literal content inside raw[start:end] (positions are the
    cleaned-text offsets, valid 1:1 on raw)."""
    m = re.search(r'"((?:[^"\\\n]|\\.)*)"', raw[start:end])
    return m.group(1) if m else None


# --------------------------------------------------------------------------
# byte-array declarations (key/iv material provenance)
# --------------------------------------------------------------------------

_BYTE_DECL_RE = re.compile(
    r"\b(?:static\s+|const\s+|unsigned\s+|signed\s+|volatile\s+)*"
    r"(?:const\s+)?(?:unsigned\s+|signed\s+|volatile\s+)*"
    r"(?:char|uint8_t|int8_t|BYTE|byte|UCHAR|INT8)"
    r"(?:\s+const)*\s+(\w+)\s*(\[[^\]]*\])?\s*=\s*([^;]*);",
    re.S)


class ByteDecl:
    __slots__ = ("name", "line", "is_const", "values", "literal")

    def __init__(self, name: str, line: int, is_const: bool,
                 values: Optional[List[int]], literal: Optional[str]):
        self.name = name
        self.line = line
        self.is_const = is_const
        self.values = values      # brace-list ints or None
        self.literal = literal    # string-literal content or None


def _collect_decls(cleaned: str, raw: str) -> List[Tuple[ByteDecl, int]]:
    decls: List[Tuple[ByteDecl, int]] = []
    starts = _line_starts(cleaned)
    for m in _BYTE_DECL_RE.finditer(cleaned):
        literal = _raw_literal(raw, m.start(3), m.end(3))
        values: Optional[List[int]] = None
        if literal is None:
            brace = re.search(r"\{([^{}]*)\}", m.group(3))
            if brace:
                toks = re.findall(r"-?(?:0[xX][0-9a-fA-F]+|\d+)", brace.group(1))
                if toks:
                    values = [int(t, 0) for t in toks]
        prefix = cleaned[:m.start(1)].rsplit(";", 1)[-1]
        is_const = bool(re.search(r"\bconst\b", prefix))
        d = ByteDecl(m.group(1), _line_of(starts, m.start()), is_const,
                     values, literal)
        decls.append((d, d.line))
    return decls


def _classify_bytes(d: ByteDecl, cst_id: str, prd_id: str) -> Optional[str]:
    """CONSTANT vs PREDICTABLE classification for one declared array."""
    if d.literal is not None:
        return cst_id
    if d.values is None:
        return cst_id if d.is_const else None
    if not d.values:
        return None
    if all(v == d.values[0] for v in d.values):
        return cst_id if d.values[0] != 0 else prd_id
    if d.values == list(range(len(d.values))):
        return prd_id  # sequential test vector
    if d.is_const:
        return cst_id
    return None


def _decl_reason(d: ByteDecl) -> str:
    if d.literal is not None:
        return "declared as a string-literal initializer"
    if d.values is not None:
        if all(v == 0 for v in d.values):
            return "all-zero bytes"
        if d.values == list(range(len(d.values))):
            return "sequential test vector"
        return "all bytes identical"
    return "const-qualified compile-time data"


# --------------------------------------------------------------------------
# supported API sets (BAD_FUNCTION)
# --------------------------------------------------------------------------

_CIPHER_NS_RE = re.compile(
    r"^EVP_(?:CIPHER_CTX_|CIPHER_|Encrypt|Decrypt|Cipher|get_cipherbyname)")
_CIPHER_API_SUPPORTED = frozenset({
    "EVP_CIPHER_CTX_new", "EVP_CIPHER_CTX_reset", "EVP_CIPHER_CTX_free",
    "EVP_CIPHER_CTX_copy", "EVP_CIPHER_CTX_dup",
    "EVP_CIPHER_CTX_set_key_length", "EVP_CIPHER_CTX_set_padding",
    "EVP_CIPHER_CTX_ctrl", "EVP_CIPHER_CTX_rand_key",
    "EVP_CIPHER_CTX_block_size", "EVP_CIPHER_CTX_key_length",
    "EVP_CIPHER_CTX_iv_length", "EVP_CIPHER_CTX_nid", "EVP_CIPHER_CTX_type",
    "EVP_CIPHER_CTX_mode", "EVP_CIPHER_CTX_cipher",
    "EVP_CIPHER_CTX_flags", "EVP_CIPHER_CTX_set_flags",
    "EVP_CIPHER_CTX_clear_flags", "EVP_CIPHER_CTX_test_flags",
    "EVP_CIPHER_CTX_set_app_data", "EVP_CIPHER_CTX_get_app_data",
    "EVP_CIPHER_CTX_get_params", "EVP_CIPHER_CTX_set_params",
    "EVP_CIPHER_CTX_gettable_params", "EVP_CIPHER_CTX_settable_params",
    "EVP_CIPHER_CTX_get_iv", "EVP_CIPHER_CTX_set_iv",
    "EVP_CIPHER_CTX_get_updated_iv", "EVP_CIPHER_CTX_get_final_iv",
    "EVP_CIPHER_CTX_buffer_flags", "EVP_CIPHER_CTX_get_num",
    "EVP_CIPHER_CTX_set_num", "EVP_CIPHER_CTX_init", "EVP_CIPHER_CTX_cleanup",
    "EVP_EncryptInit", "EVP_EncryptInit_ex", "EVP_EncryptInit_ex2",
    "EVP_EncryptUpdate", "EVP_EncryptFinal", "EVP_EncryptFinal_ex",
    "EVP_DecryptInit", "EVP_DecryptInit_ex", "EVP_DecryptInit_ex2",
    "EVP_DecryptUpdate", "EVP_DecryptFinal", "EVP_DecryptFinal_ex",
    "EVP_CipherInit", "EVP_CipherInit_ex", "EVP_CipherInit_ex2",
    "EVP_CipherUpdate", "EVP_CipherFinal", "EVP_CipherFinal_ex",
    "EVP_Cipher",
    "EVP_get_cipherbyname", "EVP_CIPHER_nid", "EVP_CIPHER_type",
    "EVP_CIPHER_block_size", "EVP_CIPHER_key_length", "EVP_CIPHER_iv_length",
    "EVP_CIPHER_flags", "EVP_CIPHER_mode", "EVP_CIPHER_name",
    "EVP_CIPHER_get_nid", "EVP_CIPHER_get_type", "EVP_CIPHER_get_block_size",
    "EVP_CIPHER_get_key_length", "EVP_CIPHER_get_iv_length",
    "EVP_CIPHER_get_flags", "EVP_CIPHER_get_mode", "EVP_CIPHER_get_name",
    "EVP_CIPHER_free", "EVP_CIPHER_fetch", "EVP_CIPHER_up_ref",
    "EVP_CIPHER_is_a", "EVP_CIPHER_gettable_params",
    "EVP_CIPHER_settable_params", "EVP_CIPHER_get_params",
    "EVP_CIPHER_set_params", "EVP_CIPHER_CTX_get_cipher",
    "EVP_CIPHER_do_all", "EVP_CIPHER_do_all_sorted",
    "EVP_CIPHER_get_provider_name", "EVP_CIPHER_get_description",
    "EVP_CIPHER_names_do_all", "EVP_CIPHER_get_origin",
})

_MD_NS_RE = re.compile(
    r"^EVP_(?:MD_CTX_|MD_|Digest|get_digestbyname)|^HMAC_")
_MD_API_SUPPORTED = frozenset({
    "EVP_MD_CTX_new", "EVP_MD_CTX_free", "EVP_MD_CTX_reset",
    "EVP_MD_CTX_copy", "EVP_MD_CTX_copy_ex", "EVP_MD_CTX_md",
    "EVP_MD_CTX_size", "EVP_MD_CTX_block_size", "EVP_MD_CTX_type",
    "EVP_MD_CTX_flags", "EVP_MD_CTX_set_flags", "EVP_MD_CTX_clear_flags",
    "EVP_MD_CTX_test_flags", "EVP_MD_CTX_ctrl", "EVP_MD_CTX_md_data",
    "EVP_MD_CTX_set_pkey_ctx", "EVP_MD_CTX_get_pkey_ctx",
    "EVP_MD_CTX_pkey_ctx", "EVP_MD_CTX_set_update_fn",
    "EVP_MD_CTX_get_update_fn",
    "EVP_MD_size", "EVP_MD_block_size", "EVP_MD_type", "EVP_MD_pkey_type",
    "EVP_MD_flags", "EVP_MD_name", "EVP_MD_up_ref", "EVP_MD_free",
    "EVP_MD_fetch", "EVP_MD_get_size", "EVP_MD_get_block_size",
    "EVP_MD_get_type", "EVP_MD_get_flags", "EVP_MD_get_name",
    "EVP_MD_get_pkey_type", "EVP_MD_is_a", "EVP_MD_gettable_params",
    "EVP_MD_settable_params", "EVP_MD_get_params", "EVP_MD_set_params",
    "EVP_MD_provider", "EVP_MD_get_description", "EVP_MD_get_origin",
    "EVP_MD_do_all", "EVP_MD_do_all_sorted", "EVP_MD_names_do_all",
    "EVP_MD_get_provider_name",
    "EVP_DigestInit", "EVP_DigestInit_ex", "EVP_DigestInit_ex2",
    "EVP_DigestUpdate", "EVP_DigestFinal", "EVP_DigestFinal_ex",
    "EVP_DigestFinal_ex2", "EVP_DigestFinalXOF", "EVP_Digest",
    "EVP_DigestSignInit", "EVP_DigestSignInit_ex2", "EVP_DigestSignUpdate",
    "EVP_DigestSignFinal", "EVP_DigestSign", "EVP_DigestSign_ex2",
    "EVP_DigestVerifyInit", "EVP_DigestVerifyInit_ex2",
    "EVP_DigestVerifyUpdate", "EVP_DigestVerifyFinal", "EVP_DigestVerify",
    "EVP_get_digestbyname",
    "HMAC", "HMAC_CTX_new", "HMAC_CTX_free", "HMAC_Init_ex", "HMAC_Update",
    "HMAC_Final", "HMAC_CTX_copy", "HMAC_CTX_reset", "HMAC_size",
    "HMAC_get_size", "HMAC_CTX_get_md", "HMAC_CTX_set_flags",
})


# --------------------------------------------------------------------------
# name classifiers
# --------------------------------------------------------------------------

_WEAK_CIPHER_TOKENS = ("des", "desx", "rc2", "rc4", "rc5", "idea",
                       "blowfish", "bf", "cast", "seed")

_WEAK_DIGEST_NAME_RE = re.compile(
    r"^(?:EVP_(?:md2|md4|md5|sha|sha1|dss|dss1|mdc2|whirlpool)"
    r"|(?:MD2|MD4|MD5|SHA1|SHA)(?:_Init|_Update|_Final)?"
    r"|HMAC_Init|PKCS5_PBKDF2_HMAC_SHA1)$")

_WEAK_DIGEST_FLAT = frozenset({"md2", "md4", "md5", "sha", "sha1", "dss",
                               "dss1", "mdc2", "whirlpool"})

_WEAK_PROTOCOL_NAME_RE = re.compile(
    r"^(?:SSLv2|SSLv3|SSLv23|TLSv1|TLSv1_1|DTLSv1)_(?:client_|server_)?method$")

_DEPRECATED_EXACT = frozenset({
    "EVP_CIPHER_CTX_init", "EVP_CIPHER_CTX_cleanup", "EVP_MD_CTX_init",
    "EVP_MD_CTX_cleanup", "RAND_pseudo_bytes", "HMAC_Init",
})
_DEPRECATED_RE = re.compile(
    r"^(?:RSA_|DH_|DSA_|EC_KEY_)\w+$"
    r"|^EVP_PKEY_(?:get1|set1)_(?:RSA|DSA|DH|EC_KEY)\w*$")

_IV_SUFFIXES = ("_cbc", "_cfb", "_cfb1", "_cfb8", "_cfb128", "_ofb",
                "_ofb8", "_ofb128", "_ctr", "_gcm", "_ccm", "_xts", "_ocb",
                "_siv")
_IV_EXACT = frozenset({"EVP_chacha20_poly1305", "EVP_chacha20",
                       "EVP_rc4_hmac_md5", "EVP_des_ede3_wrap"})

_CLEANSE_RE = re.compile(
    r"\b(?:OPENSSL_cleanse|explicit_bzero|explicit_memset|SecureZeroMemory|"
    r"memset_s)\s*\(")


def _cipher_suffix(name: str) -> Optional[str]:
    """Cipher-name suffix for EVP_<lowercase> factory calls / identifier
    args; None for anything else (EVP_PKEY_*, variables, ...)."""
    m = re.match(r"^EVP_([a-z0-9_]+)$", name)
    return m.group(1) if m else None


def _flat(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def _is_weak_cipher_name(name: str) -> bool:
    flat = _flat(name)
    return any(t in flat for t in _WEAK_CIPHER_TOKENS)


def _arg_cipher_name(call_arg_text: str) -> Optional[str]:
    """Resolve a cipher argument: `EVP_aes_128_cbc()`, `EVP_aes_128_cbc`,
    or a variable/getbyname call (returns None for the latter two unless a
    plain identifier)."""
    arg = call_arg_text.strip()
    m = re.match(r"^([A-Za-z_]\w*)\s*\(\s*\)$", arg)
    cand = m.group(1) if m else (arg if re.match(r"^[A-Za-z_]\w*$", arg)
                                 else None)
    if cand and re.match(r"^EVP_\w+$", cand):
        return cand
    return None


# --------------------------------------------------------------------------
# finding sink
# --------------------------------------------------------------------------

class _Sink:
    def __init__(self, file: str):
        self.file = file
        self.items: List[dict] = []
        self._seen = set()

    def add(self, cid: str, line: int, message: str) -> None:
        key = (cid, line, message)
        if key in self._seen:
            return
        self._seen.add(key)
        self.items.append({"id": cid, "severity": _severity_for(cid),
                           "file": self.file, "line": int(line),
                           "message": message})

    def sorted(self) -> List[dict]:
        return sorted(self.items,
                      key=lambda f: (f["line"], f["id"], f["message"]))


# --------------------------------------------------------------------------
# engine: weak names / deprecated / protocols (file-wide call scan)
# --------------------------------------------------------------------------

def _engine_weak_names(calls: List[Tuple[Call, int]], raw: str,
                       sink: _Sink) -> None:
    for c, ln in calls:
        name = c.name
        suf = _cipher_suffix(name)
        if suf:
            if _is_weak_cipher_name(suf):
                sink.add("CRYPTO_CIPHER_WEAK_CIPHER", ln,
                         "weak cipher factory %s() (DES/RCx/IDEA/"
                         "Blowfish/CAST/SEED family)" % name)
            if "ecb" in suf:
                sink.add("CRYPTO_CIPHER_WEAK_MODE", ln,
                         "%s() selects ECB mode (no IV, deterministic)"
                         % name)
        if name == "EVP_get_cipherbyname" and c.args:
            lit = _raw_literal(raw, c.args[0][1], c.args[0][2])
            if lit:
                if _is_weak_cipher_name(lit):
                    sink.add("CRYPTO_CIPHER_WEAK_CIPHER", ln,
                             "cipher name \"%s\" selects a weak cipher" % lit)
                if "ecb" in lit.lower():
                    sink.add("CRYPTO_CIPHER_WEAK_MODE", ln,
                             "cipher name \"%s\" selects ECB mode" % lit)
        if name == "EVP_get_digestbyname" and c.args:
            lit = _raw_literal(raw, c.args[0][1], c.args[0][2])
            if lit and _flat(lit) in _WEAK_DIGEST_FLAT:
                sink.add("CRYPTO_MD_WEAK_HASH", ln,
                         "digest name \"%s\" selects a weak/broken digest"
                         % lit)
        if _WEAK_DIGEST_NAME_RE.match(name):
            sink.add("CRYPTO_MD_WEAK_HASH", ln,
                     "weak/broken digest API %s()" % name)
        if _WEAK_PROTOCOL_NAME_RE.match(name):
            sink.add("CRYPTO_SSL_WEAK_PROTOCOL", ln,
                     "%s() negotiates a deprecated/weak protocol version"
                     % name)
        if _DEPRECATED_RE.match(name) or name in _DEPRECATED_EXACT:
            sink.add("CRYPTO_DEPRECATED", ln,
                     "%s is a deprecated OpenSSL API" % name)


def _engine_bad_function(calls: List[Tuple[Call, int]], sink: _Sink) -> None:
    for c, ln in calls:
        if _CIPHER_NS_RE.match(c.name) and c.name not in _CIPHER_API_SUPPORTED:
            sink.add("CRYPTO_CIPHER_BAD_FUNCTION", ln,
                     "%s is outside the modeled OpenSSL cipher API set"
                     % c.name)
        if _MD_NS_RE.match(c.name) and c.name not in _MD_API_SUPPORTED:
            sink.add("CRYPTO_MD_BAD_FUNCTION", ln,
                     "%s is outside the modeled OpenSSL digest API set"
                     % c.name)


def _engine_kdf_salt(calls: List[Tuple[Call, int]], sink: _Sink) -> None:
    for c, ln in calls:
        if c.name == "EVP_BytesToKey" and len(c.args) >= 3 \
                and _is_null(c.args[2][0]):
            sink.add("CRYPTO_CIPHER_NO_SALT_IN_PASSWD_HASH", ln,
                     "EVP_BytesToKey called with a NULL salt")
        if c.name in ("PKCS5_PBKDF2_HMAC", "PKCS5_PBKDF2_HMAC_SHA1") \
                and len(c.args) >= 3 and _is_null(c.args[2][0]):
            sink.add("CRYPTO_MD_NO_SALT", ln,
                     "%s called with a NULL salt" % c.name)


def _engine_token_rules(cleaned: str, starts: List[int], sink: _Sink) -> None:
    for m in re.finditer(r"\bRSA_blinding_off\s*\(|\bRSA_FLAG_NO_BLINDING\b",
                         cleaned):
        sink.add("CRYPTO_RSA_NO_BLINDING", _line_of(starts, m.start()),
                 "RSA blinding is disabled")
    for m in re.finditer(r"\bSSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION\b",
                         cleaned):
        sink.add("CRYPTO_SSL_WEAK_RENEGOCIATION", _line_of(starts, m.start()),
                 "unsafe legacy renegotiation is allowed")


# --------------------------------------------------------------------------
# engine: EVP cipher sequence
# --------------------------------------------------------------------------

_CIPHER_INITS = frozenset({
    "EVP_EncryptInit", "EVP_EncryptInit_ex", "EVP_EncryptInit_ex2",
    "EVP_DecryptInit", "EVP_DecryptInit_ex", "EVP_DecryptInit_ex2",
    "EVP_CipherInit", "EVP_CipherInit_ex", "EVP_CipherInit_ex2"})
_CIPHER_UPDATES = frozenset({"EVP_EncryptUpdate", "EVP_DecryptUpdate",
                             "EVP_CipherUpdate"})
_CIPHER_FINALS = frozenset({"EVP_EncryptFinal", "EVP_EncryptFinal_ex",
                            "EVP_DecryptFinal", "EVP_DecryptFinal_ex",
                            "EVP_CipherFinal", "EVP_CipherFinal_ex"})


def _init_arg_indices(name: str) -> Tuple[int, int, int]:
    """(cipher_idx, key_idx, iv_idx) for a cipher init call."""
    if name.endswith("_ex") or name in ("EVP_EncryptInit", "EVP_DecryptInit",
                                        "EVP_CipherInit"):
        # *_ex: (ctx, cipher, impl, key, iv); plain: (ctx, cipher, key, iv)
        return (1, 3, 4) if name.endswith("_ex") else (1, 2, 3)
    if name.endswith("_ex2"):
        # (ctx, cipher, key, iv, params)
        return (1, 2, 3)
    return (1, 3, 4)


def _engine_cipher(fcalls: List[Tuple[Call, int]], raw: str, sink: _Sink,
                   decls: Dict[str, ByteDecl]) -> None:
    inits: List[Tuple[Call, int]] = []
    updates: List[Tuple[Call, int]] = []
    finals: List[Tuple[Call, int]] = []
    for c, ln in fcalls:
        if c.name in _CIPHER_INITS:
            inits.append((c, ln))
        elif c.name in _CIPHER_UPDATES:
            updates.append((c, ln))
        elif c.name in _CIPHER_FINALS:
            finals.append((c, ln))
    proceeds = bool(updates or finals)

    key_texts: List[str] = []
    iv_texts: List[str] = []
    init_key_null: List[int] = []
    init_iv_null: List[int] = []

    for c, ln in inits:
        ci, ki, ii = _init_arg_indices(c.name)
        cipher_t = c.args[ci][0] if len(c.args) > ci else ""
        key_t = c.args[ki][0] if len(c.args) > ki else ""
        iv_t = c.args[ii][0] if len(c.args) > ii else ""
        key_texts.append(key_t)
        iv_texts.append(iv_t)

        # NO_ALGORITHM: NULL/missing cipher argument
        if not cipher_t or _is_null(cipher_t):
            sink.add("CRYPTO_CIPHER_NO_ALGORITHM", ln,
                     "%s called with a NULL cipher argument" % c.name)

        # resolve cipher name (factory identifier or getbyname string)
        cname: Optional[str] = _arg_cipher_name(cipher_t)
        if cname is None and cipher_t and not _is_null(cipher_t):
            lit = _raw_literal(raw, c.args[ci][1], c.args[ci][2])
            if lit:
                cname = lit.lower()
        needs_iv = False
        if cname:
            base = _cipher_suffix(cname) or cname.replace("-", "_")
            needs_iv = any(base.endswith(s) for s in _IV_SUFFIXES) \
                or base in _IV_EXACT or cname in _IV_EXACT

        if (not key_t) or _is_null(key_t):
            init_key_null.append(ln)
        if ((not iv_t) or _is_null(iv_t)) and needs_iv:
            init_iv_null.append(ln)

    if proceeds:
        for i, ln in enumerate(init_key_null):
            later = [t for t in key_texts[i + 1:] if t and not _is_null(t)]
            if not later:
                sink.add("CRYPTO_CIPHER_NO_KEY", ln,
                         "cipher reaches Update/Final without any key "
                         "(key argument is NULL)")
        for i, ln in enumerate(init_iv_null):
            later = [t for t in iv_texts[i + 1:] if t and not _is_null(t)]
            if not later:
                sink.add("CRYPTO_CIPHER_NO_IV", ln,
                         "IV-mode cipher reaches Update/Final without an IV")

    # constant / predictable material at Init arguments
    for c, ln in inits:
        _ci, ki, ii = _init_arg_indices(c.name)
        for idx, cst_id, prd_id, what in (
                (ki, "CRYPTO_CIPHER_CONSTANT_KEY",
                 "CRYPTO_CIPHER_PREDICTABLE_KEY", "key"),
                (ii, "CRYPTO_CIPHER_CONSTANT_IV",
                 "CRYPTO_CIPHER_PREDICTABLE_IV", "IV")):
            if len(c.args) <= idx:
                continue
            atext, a_s, a_e = c.args[idx]
            if not atext or _is_null(atext):
                continue
            lit = _raw_literal(raw, a_s, a_e)
            if lit is not None:
                sink.add(cst_id, ln,
                         "%s argument is the string literal \"%s\""
                         % (what, lit))
                continue
            ident = atext.strip()
            if re.match(r"^[A-Za-z_]\w*$", ident) and ident in decls:
                cls = _classify_bytes(decls[ident], cst_id, prd_id)
                if cls:
                    sink.add(cls, ln,
                             "%s argument %s is %s (%s)"
                             % (what, ident,
                                "a constant byte array"
                                if cls == cst_id else
                                "a predictable test-vector byte array",
                                _decl_reason(decls[ident])))

    # IV reuse across a key change
    if len(inits) >= 2:
        norm = lambda t: re.sub(r"\s+", "", t)
        for i in range(1, len(inits)):
            k0, iv0 = key_texts[i - 1], iv_texts[i - 1]
            k1, iv1 = key_texts[i], iv_texts[i]
            if (iv0 and iv1 and not _is_null(iv0) and not _is_null(iv1)
                    and norm(iv0) == norm(iv1)
                    and k0 and k1 and not _is_null(k0) and not _is_null(k1)
                    and norm(k0) != norm(k1)):
                sink.add("CRYPTO_CIPHER_IV_REUSE_ON_KEY_CHANGE", inits[i][1],
                         "IV argument %s reused across a key change "
                         "(%s -> %s)" % (iv1.strip(), k0.strip(), k1.strip()))

    if inits and not updates:
        sink.add("CRYPTO_CIPHER_NO_DATA", inits[-1][1],
                 "cipher initialized but EVP_*Update is never called")
    if updates and not finals:
        sink.add("CRYPTO_CIPHER_NO_FINAL", updates[-1][1],
                 "cipher updated but EVP_*Final is never called")

    for c, ln in fcalls:
        if c.name == "EVP_CIPHER_CTX_set_padding" and len(c.args) >= 2:
            if _int_literal(c.args[1][0]) == 0:
                sink.add("CRYPTO_CIPHER_NO_PADDING", ln,
                         "block cipher padding disabled "
                         "(EVP_CIPHER_CTX_set_padding(ctx, 0))")


# --------------------------------------------------------------------------
# engine: md sequence
# --------------------------------------------------------------------------

_MD_INITS = frozenset({"EVP_DigestInit", "EVP_DigestInit_ex",
                       "EVP_DigestInit_ex2"})
_MD_UPDATES = frozenset({"EVP_DigestUpdate"})
_MD_FINALS = frozenset({"EVP_DigestFinal", "EVP_DigestFinal_ex",
                        "EVP_DigestFinal_ex2", "EVP_DigestFinalXOF"})


def _engine_md(fcalls: List[Tuple[Call, int]], sink: _Sink) -> None:
    inits: List[Tuple[Call, int]] = []
    updates: List[Tuple[Call, int]] = []
    finals: List[Tuple[Call, int]] = []
    for c, ln in fcalls:
        if c.name in _MD_INITS:
            inits.append((c, ln))
            if len(c.args) >= 2 and _is_null(c.args[1][0]):
                sink.add("CRYPTO_MD_NO_ALGORITHM", ln,
                         "%s called with a NULL md argument" % c.name)
        elif c.name in _MD_UPDATES:
            updates.append((c, ln))
        elif c.name in _MD_FINALS:
            finals.append((c, ln))
    if inits and not updates:
        sink.add("CRYPTO_MD_NO_DATA", inits[-1][1],
                 "digest initialized but EVP_DigestUpdate is never called")
    if updates and not finals:
        sink.add("CRYPTO_MD_NO_FINAL", updates[-1][1],
                 "digest updated but EVP_DigestFinal is never called")


# --------------------------------------------------------------------------
# engine: pkey / rsa
# --------------------------------------------------------------------------

_PKEY_OP_INITS = {
    "EVP_PKEY_sign_init": "sign", "EVP_DigestSignInit": "sign",
    "EVP_DigestSignInit_ex2": "sign",
    "EVP_PKEY_verify_init": "verify", "EVP_DigestVerifyInit": "verify",
    "EVP_DigestVerifyInit_ex2": "verify",
    "EVP_PKEY_verify_recover_init": "verify",
    "EVP_PKEY_encrypt_init": "encrypt", "EVP_PKEY_decrypt_init": "decrypt",
    "EVP_PKEY_derive_init": "derive", "EVP_PKEY_keygen_init": "keygen",
    "EVP_PKEY_paramgen_init": "paramgen",
}
_PKEY_OPS = {
    "EVP_PKEY_sign": "sign", "EVP_DigestSign": "sign",
    "EVP_PKEY_verify": "verify", "EVP_DigestVerify": "verify",
    "EVP_PKEY_verify_recover": "verify",
    "EVP_PKEY_encrypt": "encrypt", "EVP_PKEY_decrypt": "decrypt",
    "EVP_PKEY_derive": "derive", "EVP_PKEY_keygen": "keygen",
    "EVP_PKEY_keygen_ex": "keygen", "EVP_PKEY_paramgen": "paramgen",
}


def _engine_pkey(fcalls: List[Tuple[Call, int]], body: str, sink: _Sink
                 ) -> None:
    op_inits: List[Tuple[str, str, int]] = []   # (ctx var, kind, line)
    ops_seen = set()
    params_seen = False
    weak_bits_fired = False

    # provenance: var -> "private" | "public" (direct assignments only)
    provenance: Dict[str, str] = {}
    for m in re.finditer(r"([A-Za-z_]\w*)\s*=\s*[^;]*?\b"
                         r"(PEM_read_PrivateKey|d2i_PrivateKey|"
                         r"d2i_AutoPrivateKey|PEM_read_bio_PrivateKey)\s*\(",
                         body):
        provenance[m.group(1)] = "private"
    for m in re.finditer(r"([A-Za-z_]\w*)\s*=\s*[^;]*?\b"
                         r"(PEM_read_PUBKEY|d2i_PUBKEY|PEM_read_bio_PUBKEY|"
                         r"X509_get_pubkey)\s*\(", body):
        provenance[m.group(1)] = "public"

    for c, ln in fcalls:
        if c.name in _PKEY_OP_INITS:
            var = ""
            if c.args:
                vm = re.match(r"^[&\s]*([A-Za-z_]\w*)", c.args[0][0])
                if vm:
                    var = vm.group(1)
            op_inits.append((var, _PKEY_OP_INITS[c.name], ln))
        elif c.name in _PKEY_OPS:
            ops_seen.add(_PKEY_OPS[c.name])
        if c.name.startswith("EVP_PKEY_CTX_set_"):
            params_seen = True
        if c.name in ("EVP_PKEY_CTX_set_rsa_keygen_bits",
                      "EVP_PKEY_CTX_set_dh_paramgen_prime_len",
                      "EVP_PKEY_CTX_set_dsa_paramgen_bits",
                      "EVP_PKEY_CTX_set_ec_paramgen_bits") \
                and len(c.args) >= 2:
            v = _int_literal(c.args[1][0])
            if v is not None and v < 2048 and not weak_bits_fired:
                sink.add("CRYPTO_PKEY_WEAK_PARAMS", ln,
                         "%s uses %d bits (< 2048)" % (c.name, v))
                weak_bits_fired = True

    # NULL key / peer arguments at init & derive call sites
    for c, ln in fcalls:
        if c.name in ("EVP_DigestSignInit", "EVP_DigestSignInit_ex2") \
                and len(c.args) >= 5 and _is_null(c.args[4][0]):
            sink.add("CRYPTO_PKEY_NO_PRIVATE_KEY", ln,
                     "signing initialized with a NULL private key")
        elif c.name in ("EVP_DigestVerifyInit", "EVP_DigestVerifyInit_ex2") \
                and len(c.args) >= 5 and _is_null(c.args[4][0]):
            sink.add("CRYPTO_PKEY_NO_PUBLIC_KEY", ln,
                     "verification initialized with a NULL public key")
        elif c.name == "EVP_PKEY_derive" and len(c.args) >= 2 \
                and _is_null(c.args[1][0]):
            sink.add("CRYPTO_PKEY_NO_PEER", ln,
                     "EVP_PKEY_derive called with a NULL peer key")

    # wrong key direction by in-function provenance
    for c, ln in fcalls:
        if c.name in ("EVP_DigestSignInit", "EVP_DigestSignInit_ex2") \
                and len(c.args) >= 5:
            arg = c.args[4][0].strip()
            if provenance.get(arg) == "public":
                sink.add("CRYPTO_PKEY_INCORRECT_KEY", ln,
                         "signing with %s loaded from a public-key source"
                         % arg)
        if c.name in ("EVP_DigestVerifyInit", "EVP_DigestVerifyInit_ex2") \
                and len(c.args) >= 5:
            arg = c.args[4][0].strip()
            if provenance.get(arg) == "private":
                sink.add("CRYPTO_PKEY_INCORRECT_KEY", ln,
                         "verifying with %s loaded from a private-key source"
                         % arg)
        if c.name.startswith("SSL_CTX_use_PrivateKey") and len(c.args) >= 2:
            arg = c.args[1][0].strip()
            if provenance.get(arg) == "public":
                sink.add("CRYPTO_PKEY_INCORRECT_KEY", ln,
                         "SSL_CTX_use_PrivateKey with %s loaded from a "
                         "public-key source" % arg)

    # INCORRECT_INIT: two different operation kinds on the same ctx variable
    first_kind: Dict[str, str] = {}
    for var, kind, ln in op_inits:
        if not var:
            continue
        if var in first_kind and first_kind[var] != kind:
            sink.add("CRYPTO_PKEY_INCORRECT_INIT", ln,
                     "EVP_PKEY ctx %s re-initialized for a different "
                     "operation (%s after %s)"
                     % (var, kind, first_kind[var]))
        else:
            first_kind.setdefault(var, kind)

    # NO_DATA: an operation initialized but never performed
    for _var, kind, ln in op_inits:
        if kind not in ops_seen:
            sink.add("CRYPTO_PKEY_NO_DATA", ln,
                     "EVP_PKEY %s operation initialized but never performed"
                     % kind)
            break

    # NO_PARAMS: paramgen_init without any EVP_PKEY_CTX_set_* parameter call
    for _var, kind, ln in op_inits:
        if kind == "paramgen" and not params_seen:
            sink.add("CRYPTO_PKEY_NO_PARAMS", ln,
                     "parameter generation initialized without setting any "
                     "parameters")
            break


def _engine_rsa(fcalls: List[Tuple[Call, int]], sink: _Sink) -> None:
    _PAD_CALLS = {"RSA_public_encrypt": 4, "RSA_private_encrypt": 4,
                  "RSA_public_decrypt": 4, "RSA_private_decrypt": 4,
                  "EVP_PKEY_CTX_set_rsa_padding": 1}
    _PAD_WEAK = {"RSA_PKCS1_PADDING", "RSA_SSLV23_PADDING"}
    _PAD_NONE = {"RSA_NO_PADDING"}
    _PAD_OK = {"RSA_PKCS1_OAEP_PADDING", "RSA_X931_PADDING",
               "RSA_PKCS1_PSS_PADDING", "RSA_PKCS1_WITH_TLS_PADDING"}
    for c, ln in fcalls:
        if c.name in _PAD_CALLS and len(c.args) > _PAD_CALLS[c.name]:
            atext = c.args[_PAD_CALLS[c.name]][0].strip()
            if atext in _PAD_WEAK:
                sink.add("CRYPTO_RSA_WEAK_PADDING", ln,
                         "%s uses %s (PKCS#1 v1.5 type padding)"
                         % (c.name, atext))
            elif atext in _PAD_NONE:
                sink.add("CRYPTO_RSA_NO_PADDING", ln,
                         "%s uses RSA_NO_PADDING (textbook RSA)" % c.name)
            elif atext in _PAD_OK:
                pass
            elif re.match(r"^RSA_\w*PADDING$", atext):
                sink.add("CRYPTO_RSA_BAD_PADDING", ln,
                         "%s uses unknown padding symbol %s" % (c.name, atext))
            else:
                v = _int_literal(atext)
                if v is None:
                    continue  # computed padding: not judged
                if v in (1, 2):
                    sink.add("CRYPTO_RSA_WEAK_PADDING", ln,
                             "%s uses padding literal %d (PKCS#1 v1.5 type)"
                             % (c.name, v))
                elif v == 3:
                    sink.add("CRYPTO_RSA_NO_PADDING", ln,
                             "%s uses padding literal 3 (RSA_NO_PADDING)"
                             % c.name)
                elif v < 1 or v > 7:
                    sink.add("CRYPTO_RSA_BAD_PADDING", ln,
                             "%s uses unknown padding literal %d"
                             % (c.name, v))
        if c.name == "BN_set_word" and len(c.args) >= 2:
            if _int_literal(c.args[1][0]) == 3:
                sink.add("CRYPTO_RSA_LOW_EXPONENT", ln,
                         "RSA public exponent set to 3 (use RSA_F4 = 65537)")


# --------------------------------------------------------------------------
# engine: ssl flow
# --------------------------------------------------------------------------

_SSL_FD_ATTACH = frozenset({"SSL_set_fd", "SSL_set_bio", "SSL_set_rfd",
                            "SSL_set_wfd"})
_SSL_CA = frozenset({"SSL_CTX_load_verify_locations",
                     "SSL_CTX_set_default_verify_paths"})
_SSL_HOST = frozenset({"SSL_set1_host", "SSL_set_hostflags",
                       "X509_check_host", "X509_VERIFY_PARAM_set1_host"})
_SSL_CIPHER_SUITE_WEAK = re.compile(r"md5|rc2|rc4|des|idea|null|export|low",
                                    re.I)


def _engine_ssl(fcalls: List[Tuple[Call, int]], raw: str, sink: _Sink) -> None:
    connect: List[Tuple[str, int]] = []
    accept: List[Tuple[str, int]] = []
    handshake_line: Optional[int] = None
    set_verify_line: Optional[int] = None
    set_verify_none = False
    verify_result = False
    ca_ok = False
    host_ok = False
    fd_ok = False
    cert_ok = False
    privkey_ok = False

    for c, ln in fcalls:
        if c.name == "SSL_connect":
            connect.append((c.args[0][0].strip() if c.args else "", ln))
        elif c.name == "SSL_accept":
            accept.append((c.args[0][0].strip() if c.args else "", ln))
        elif c.name == "SSL_do_handshake" and handshake_line is None:
            handshake_line = ln
        elif c.name == "SSL_CTX_set_verify" and len(c.args) >= 2:
            if set_verify_line is None:
                set_verify_line = ln
            if "SSL_VERIFY_NONE" in c.args[1][0]:
                set_verify_none = True
        elif c.name == "SSL_get_verify_result":
            verify_result = True
        elif c.name in _SSL_CA:
            ca_ok = True
        elif c.name in _SSL_HOST:
            host_ok = True
        elif c.name in _SSL_FD_ATTACH:
            fd_ok = True
        elif c.name.startswith("SSL_CTX_use_certificate"):
            cert_ok = True
        elif c.name.startswith(("SSL_CTX_use_PrivateKey",
                                "SSL_CTX_use_RSAPrivateKey")):
            privkey_ok = True

        if c.name in ("SSL_CTX_set_cipher_list", "SSL_set_cipher_list") \
                and len(c.args) >= 2:
            lit = _raw_literal(raw, c.args[1][1], c.args[1][2])
            if lit:
                weak: List[str] = []
                for tok in lit.split(":"):
                    t = tok.strip()
                    negated = t.startswith(("!", "+", "-"))
                    core = t.lstrip("!+-").strip()
                    if not core:
                        continue
                    if core.lower().startswith("@seclevel="):
                        if negated:
                            continue
                        try:
                            lvl = int(core.split("=", 1)[1])
                        except ValueError:
                            continue
                        if lvl <= 1:
                            weak.append(tok)
                        continue
                    if not negated and _SSL_CIPHER_SUITE_WEAK.search(core):
                        weak.append(tok)
                if weak:
                    sink.add("CRYPTO_SSL_WEAK_CIPHER_SUITE", ln,
                             "cipher list contains weak entries: %s"
                             % ", ".join(weak))

        if c.name in ("SSL_CTX_set_options", "SSL_set_options",
                      "SSL_CTX_set_mode", "SSL_set_mode") \
                and len(c.args) >= 2:
            stripped = re.sub(r"\b(?:SSL|TLS|OSSL)_[A-Za-z0-9_]+", "",
                              c.args[1][0])
            if re.search(r"\b(?:0[xX][0-9a-fA-F]+|\d+)[uUlL]*", stripped):
                sink.add("CRYPTO_BAD_OPTION", ln,
                         "%s uses a numeric literal option mask instead of "
                         "SSL_OP_* symbols" % c.name)
        if c.name == "SSL_CTX_ctrl" and len(c.args) >= 2:
            if _int_literal(c.args[1][0]) is not None:
                sink.add("CRYPTO_BAD_OPTION", ln,
                         "SSL_CTX_ctrl uses a numeric literal command "
                         "instead of an SSL_CTRL_* symbol")

    # role judgement
    connect_vars = {v for v, _ in connect}
    for av, aln in accept:
        if av in connect_vars:
            sink.add("CRYPTO_SSL_BAD_ROLE", aln,
                     "SSL_connect and SSL_accept are both called on SSL "
                     "object %s" % av)
            break
    if handshake_line is not None and not connect and not accept:
        sink.add("CRYPTO_SSL_NO_ROLE", handshake_line,
                 "handshake driven by SSL_do_handshake with no client/server "
                 "role selected")

    first_hs: Optional[int] = None
    if connect:
        first_hs = connect[0][1]
    elif accept:
        first_hs = accept[0][1]
    elif handshake_line is not None:
        first_hs = handshake_line
    if first_hs is not None and not fd_ok:
        sink.add("CRYPTO_SSL_NO_SOCKET", first_hs,
                 "no SSL_set_fd/SSL_set_bio attaches a socket to the SSL "
                 "object before the handshake")

    if connect:
        cln = connect[0][1]
        if set_verify_none:
            sink.add("CRYPTO_SSL_WEAK_AUTHENTICATION", set_verify_line or cln,
                     "SSL_CTX_set_verify(SSL_VERIFY_NONE) disables peer "
                     "certificate authentication")
        elif set_verify_line is None:
            sink.add("CRYPTO_SSL_CERT_NOT_CHECKED", cln,
                     "peer certificate verification is never configured "
                     "(no SSL_CTX_set_verify)")
        if not verify_result:
            sink.add("CRYPTO_SSL_NO_CERT_CHECK", cln,
                     "SSL_get_verify_result is never checked on the client "
                     "path")
        if not host_ok:
            sink.add("CRYPTO_SSL_HOSTNAME_NOT_CHECKED", cln,
                     "no hostname verification (SSL_set1_host / "
                     "X509_check_host) on the client path")
        if not ca_ok:
            sink.add("CRYPTO_SSL_NO_CA", cln,
                     "no trust anchors loaded (SSL_CTX_load_verify_locations "
                     "/ SSL_CTX_set_default_verify_paths)")

    if accept:
        sln = accept[0][1]
        if not cert_ok:
            sink.add("CRYPTO_SSL_NO_CERTIFICATE", sln,
                     "server path sends no certificate "
                     "(no SSL_CTX_use_certificate)")
        if not privkey_ok:
            sink.add("CRYPTO_SSL_NO_PRIVATE_KEY", sln,
                     "server path loads no private key "
                     "(no SSL_CTX_use_PrivateKey)")


# --------------------------------------------------------------------------
# engine: lifetime / generic
# --------------------------------------------------------------------------

_NEW_FREE_FAMILY = {
    "EVP_CIPHER_CTX_new": "EVP_CIPHER_CTX_free",
    "EVP_MD_CTX_new": "EVP_MD_CTX_free",
    "EVP_PKEY_CTX_new": "EVP_PKEY_CTX_free",
    "EVP_PKEY_CTX_new_id": "EVP_PKEY_CTX_free",
    "EVP_PKEY_CTX_new_from_name": "EVP_PKEY_CTX_free",
    "EVP_PKEY_CTX_new_from_pkey": "EVP_PKEY_CTX_free",
    "EVP_PKEY_new": "EVP_PKEY_free",
    "SSL_new": "SSL_free",
    "SSL_CTX_new": "SSL_CTX_free",
    "BIO_new": "BIO_free",
    "BIO_new_file": "BIO_free",
    "BIO_new_fp": "BIO_free",
    "BIO_new_socket": "BIO_free",
    "BIO_new_connect": "BIO_free",
    "BIO_new_accept": "BIO_free",
    "BIO_new_ssl": "BIO_free",
    "BIO_new_ssl_connect": "BIO_free_all",
    "BIO_new_buffer_ssl_connect": "BIO_free_all",
    "RSA_new": "RSA_free",
    "DSA_new": "DSA_free",
    "DH_new": "DH_free",
    "EC_KEY_new": "EC_KEY_free",
    "EC_KEY_new_by_curve_name": "EC_KEY_free",
}
_FREE_FAMILIES = frozenset(_NEW_FREE_FAMILY.values())
_FREE_TO_VAR_RE = re.compile(
    r"\b(EVP_CIPHER_CTX_free|EVP_MD_CTX_free|EVP_PKEY_CTX_free|EVP_PKEY_free|"
    r"SSL_free|SSL_CTX_free|BIO_free_all|BIO_free|RSA_free|DSA_free|DH_free|"
    r"EC_KEY_free)\s*\(\s*&?\s*([A-Za-z_]\w*)\s*\)")
_CTX_INIT_LEGACY = frozenset({"EVP_CIPHER_CTX_init", "EVP_MD_CTX_init"})


def _engine_lifetime(fcalls: List[Tuple[Call, int]], body: str, body_off: int,
                     sink: _Sink, decls: Dict[str, ByteDecl]) -> None:
    fam_new: List[Tuple[str, int]] = []
    for c, ln in fcalls:
        if c.name in _NEW_FREE_FAMILY:
            fam_new.append((_NEW_FREE_FAMILY[c.name], ln))

    # var = X_new(...) assignments (direct only)
    new_assigned: Dict[str, str] = {}
    for m in re.finditer(r"([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\))?\s*("
                         + "|".join(sorted(_NEW_FREE_FAMILY)) + r")\s*\(",
                         body):
        new_assigned[m.group(1)] = m.group(2)

    present_free_fams = {c.name for c, _ln in fcalls}
    for fam, ln in fam_new:
        if fam not in present_free_fams:
            sink.add("CRYPTO_NO_FREE", ln,
                     "OpenSSL object is never released (%s not called in "
                     "this function)" % fam)

    # NO_INIT: cipher/md ctx created without any Init of the same family
    created_cipher = any(c.name == "EVP_CIPHER_CTX_new" for c, _ in fcalls)
    created_md = any(c.name == "EVP_MD_CTX_new" for c, _ in fcalls)
    has_cipher_init = any(c.name in _CIPHER_INITS for c, _ in fcalls)
    has_md_init = any(c.name in _MD_INITS for c, _ in fcalls)
    if created_cipher and not has_cipher_init:
        for c, ln in fcalls:
            if c.name == "EVP_CIPHER_CTX_new":
                sink.add("CRYPTO_NO_INIT", ln,
                         "EVP_CIPHER_CTX created without any EVP_*Init call")
                break
    if created_md and not has_md_init:
        for c, ln in fcalls:
            if c.name == "EVP_MD_CTX_new":
                sink.add("CRYPTO_NO_INIT", ln,
                         "EVP_MD_CTX created without any EVP_DigestInit call")
                break

    # NO_CLEANUP: final + declared key/IV buffer, no cleanse
    has_final = any(c.name in _CIPHER_FINALS or c.name in _MD_FINALS
                    for c, _ in fcalls)
    has_cleanse = bool(_CLEANSE_RE.search(body))
    if has_final and not has_cleanse:
        for name, d in decls.items():
            low = name.lower()
            if ("key" in low or "iv" in low or "nonce" in low
                    or "salt" in low) and (d.values is not None
                                           or d.literal is not None):
                for c, ln in fcalls:
                    if c.name in _CIPHER_FINALS or c.name in _MD_FINALS:
                        sink.add("CRYPTO_NO_CLEANUP", ln,
                                 "key/IV buffer %s is never cleansed after "
                                 "final (no OPENSSL_cleanse/explicit_bzero)"
                                 % name)
                        break
                break

    # BAD_FREE
    for c, ln in fcalls:
        if c.name == "free" and c.args:
            var = re.sub(r"^\([^()]*\)", "",
                         c.args[0][0]).strip().lstrip("&").strip()
            if var in new_assigned:
                sink.add("CRYPTO_BAD_FREE", ln,
                         "free() used on OpenSSL object %s (use %s)"
                         % (var, _NEW_FREE_FAMILY[new_assigned[var]]))
        if c.name in _FREE_FAMILIES and c.args and _is_null(c.args[0][0]):
            sink.add("CRYPTO_BAD_FREE", ln,
                     "%s called with a literal NULL argument" % c.name)

    # BAD_INIT: legacy ctx init; use after free
    for c, ln in fcalls:
        if c.name in _CTX_INIT_LEGACY:
            sink.add("CRYPTO_BAD_INIT", ln,
                     "%s is the removed legacy context initializer" % c.name)
    freed_at: Dict[str, int] = {}
    for m in _FREE_TO_VAR_RE.finditer(body):
        freed_at.setdefault(m.group(2), body_off + m.start())
    for c, ln in fcalls:
        for atext, _s, _e in c.args:
            var = atext.strip().lstrip("&").strip()
            fpos = freed_at.get(var)
            if fpos is not None and c.pos > fpos:
                sink.add("CRYPTO_BAD_INIT", ln,
                         "%s uses %s after its free in the same function"
                         % (c.name, var))
                break


# --------------------------------------------------------------------------
# entry point
# --------------------------------------------------------------------------

def _line_span_start(starts: List[int], line: int, total: int) -> int:
    """Start offset of a 1-based line (for decl-in-body membership)."""
    if line < 1:
        return 0
    if line - 1 < len(starts):
        return starts[line - 1]
    return total


def scan(source: str, file: str = "<source>") -> List[dict]:
    """Scan C/C++ source for the 54 CRYPTO_* defect patterns.

    Returns findings ``[{"id", "severity", "file", "line", "message"}]``;
    ``id`` is always one of :data:`CATALOG_IDS`, ``line`` is 1-based and
    points at the offending call or declaration.  Ids without recoverable
    evidence are never emitted -- see the module docstring and
    :data:`LIMITS` for the honest boundary of this scanner.
    """
    cleaned = _clean(source)
    starts = _line_starts(cleaned)
    total = len(cleaned)
    sink = _Sink(file)

    calls = _collect_calls(cleaned)
    bodies = _function_bodies(cleaned)
    decls_all = _collect_decls(cleaned, source)

    # file-wide, context-free rules
    _engine_weak_names(calls, source, sink)
    _engine_bad_function(calls, sink)
    _engine_kdf_salt(calls, sink)
    _engine_token_rules(cleaned, starts, sink)

    body_ranges = [(s, e) for (_n, s, e) in bodies]
    file_decls: Dict[str, ByteDecl] = {}
    for d, ln in decls_all:
        lstart = _line_span_start(starts, ln, total)
        if not any(s <= lstart <= e for (s, e) in body_ranges):
            file_decls.setdefault(d.name, d)

    for name, bstart, bend in bodies:
        fcalls = _calls_in(calls, bstart, bend)
        decls = dict(file_decls)
        for d, ln in decls_all:
            lstart = _line_span_start(starts, ln, total)
            if bstart <= lstart <= bend:
                decls.setdefault(d.name, d)
        _engine_cipher(fcalls, source, sink, decls)
        _engine_md(fcalls, sink)
        _engine_pkey(fcalls, cleaned[bstart:bend], sink)
        _engine_rsa(fcalls, sink)
        _engine_ssl(fcalls, source, sink)
        _engine_lifetime(fcalls, cleaned[bstart:bend], bstart, sink, decls)

    return sink.sorted()
