"""Tests for bugfinder_guard.domains.crypto_scan (CRYPTO_* defects domain).

The scanner is a line/token-level OpenSSL EVP/BIO/SSL usage scanner over
synthetic C sources.  Every test source below is synthetic; no external
tool, compiler or network is involved.  Assertions check:

* the catalog contract: CATALOG_IDS equals exactly the 54 CRYPTO_* ids of
  verifier.rules.catalogs' defects_catalog, and RULE_MAP maps every one of
  them to a scanner rule with an honest note;
* the finding contract: exact key set, id membership, file/line fields,
  severity taken from the catalog impact;
* per-rule firing on purpose-built snippets (sequence gaps, weak
  primitives, constant material, PKEY/RSA/SSL flows, lifetime) and
  non-firing on clean sequences and comment-only mentions.

Known honest behavior asserted on purpose: sequence-gap rules are scoped to
one function body, and side findings (e.g. CRYPTO_PKEY_NO_DATA alongside a
bare Init, CRYPTO_NO_CLEANUP when a key buffer is never cleansed) are part
of the documented conservative policy, not accidents.
"""

import pytest

from verifier.rules.catalogs import entries
from bugfinder_guard.domains.crypto_scan import (
    CATALOG_IDS, LIMITS, RULE_MAP, scan,
)


def ids_of(source, file="t.c"):
    return [f["id"] for f in scan(source, file)]


def lines_of(source, cid):
    return [f["line"] for f in scan(source) if f["id"] == cid]


def line_of_marker(source, marker):
    for i, ln in enumerate(source.splitlines(), 1):
        if marker in ln:
            return i
    raise AssertionError("marker %r not in source" % marker)


# --------------------------------------------------------------------------
# catalog + contract
# --------------------------------------------------------------------------

def test_catalog_ids_match_defects_catalog():
    catalog = {e["id"] for e in entries()
               if e["_catalog"] == "defects_catalog"
               and e["id"].startswith("CRYPTO")}
    assert len(catalog) == 54
    assert set(CATALOG_IDS) == catalog
    assert len(CATALOG_IDS) == 54


def test_rule_map_covers_all_ids_and_limits():
    assert set(RULE_MAP) == set(CATALOG_IDS)
    for cid, (rule, note) in RULE_MAP.items():
        assert isinstance(rule, str) and rule, cid
        assert isinstance(note, str) and len(note) > 10, cid
    assert len(LIMITS) >= 3


def test_findings_contract_fields():
    src = "void f(void) { EVP_des_ecb(); }\n"
    fs = scan(src, "vuln.c")
    assert fs, "weak factory must produce at least one finding"
    for f in fs:
        assert set(f.keys()) == {"id", "severity", "file", "line", "message"}
        assert f["id"] in CATALOG_IDS
        assert f["file"] == "vuln.c"
        assert isinstance(f["line"], int) and f["line"] >= 1
        assert isinstance(f["message"], str) and f["message"]
    assert all(f["file"] == "<source>" for f in scan(src))


def test_severity_comes_from_catalog_impact():
    impact = {e["id"]: e.get("impact") for e in entries()
              if e["_catalog"] == "defects_catalog"}
    src = "void f(void) { EVP_des_ecb(); }\n"
    for f in scan(src):
        assert f["severity"] == impact.get(f["id"])


def test_line_numbers_point_at_offending_call():
    src = (
        "void a(void) { int x = 1; (void)x; }\n"
        "void b(void) { EVP_des_ecb(); }\n"
        "void c(void) { int y = 2; (void)y; }\n"
    )
    expect = line_of_marker(src, "EVP_des_ecb()")
    assert lines_of(src, "CRYPTO_CIPHER_WEAK_CIPHER") == [expect]


# --------------------------------------------------------------------------
# EVP cipher sequence gaps
# --------------------------------------------------------------------------

_CIPHER_SEQ = """#include <openssl/evp.h>
static unsigned char gkey[16];
static unsigned char giv[16];

void no_key(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
            const unsigned char *in, int inl) {
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, NULL, giv);
    EVP_EncryptUpdate(ctx, out, outl, in, inl);
    EVP_EncryptFinal_ex(ctx, out, outl);
}

void no_algorithm(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
                  const unsigned char *in, int inl, unsigned char *k) {
    EVP_EncryptInit_ex(ctx, NULL, NULL, k, giv);
    EVP_EncryptUpdate(ctx, out, outl, in, inl);
    EVP_EncryptFinal_ex(ctx, out, outl);
}

void no_iv(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
           const unsigned char *in, int inl, unsigned char *k) {
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k, NULL);
    EVP_EncryptUpdate(ctx, out, outl, in, inl);
    EVP_EncryptFinal_ex(ctx, out, outl);
}

void no_data(EVP_CIPHER_CTX *ctx, unsigned char *k, unsigned char *iv) {
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k, iv);
}

void no_final(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl,
              const unsigned char *in, int inl, unsigned char *k,
              unsigned char *iv) {
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k, iv);
    EVP_EncryptUpdate(ctx, out, outl, in, inl);
}
"""


def test_cipher_sequence_gaps_fire():
    got = ids_of(_CIPHER_SEQ)
    assert "CRYPTO_CIPHER_NO_KEY" in got
    assert "CRYPTO_CIPHER_NO_ALGORITHM" in got
    assert "CRYPTO_CIPHER_NO_IV" in got
    assert "CRYPTO_CIPHER_NO_DATA" in got
    assert "CRYPTO_CIPHER_NO_FINAL" in got


def test_cipher_sequence_gaps_line_attribution():
    fs = scan(_CIPHER_SEQ)
    by_id = {}
    for f in fs:
        by_id.setdefault(f["id"], []).append(f["line"])
    assert by_id["CRYPTO_CIPHER_NO_KEY"] == \
        [line_of_marker(_CIPHER_SEQ, "NULL, NULL, giv")]
    assert by_id["CRYPTO_CIPHER_NO_ALGORITHM"] == \
        [line_of_marker(_CIPHER_SEQ, "EVP_EncryptInit_ex(ctx, NULL")]
    assert by_id["CRYPTO_CIPHER_NO_IV"] == \
        [line_of_marker(_CIPHER_SEQ, "NULL, k, NULL")]
    assert by_id["CRYPTO_CIPHER_NO_DATA"] == \
        [line_of_marker(_CIPHER_SEQ, "EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k, iv)")]
    assert by_id["CRYPTO_CIPHER_NO_FINAL"] == \
        [max(lines_of(_CIPHER_SEQ, "CRYPTO_CIPHER_NO_FINAL"))]


# --------------------------------------------------------------------------
# BAD_FUNCTION (modeled API sets)
# --------------------------------------------------------------------------

def test_bad_function_cipher_and_md():
    src = (
        "void bf(EVP_CIPHER_CTX *ctx, EVP_MD_CTX *mctx) {\n"
        "    EVP_CIPHER_CTX_magic(ctx);\n"
        "    EVP_MD_CTX_md_size(mctx);\n"
        "}\n"
    )
    got = ids_of(src)
    assert "CRYPTO_CIPHER_BAD_FUNCTION" in got
    assert "CRYPTO_MD_BAD_FUNCTION" in got
    known = "void ok(EVP_CIPHER_CTX *ctx) { EVP_CIPHER_CTX_new(); }\n"
    assert "CRYPTO_CIPHER_BAD_FUNCTION" not in ids_of(known)


# --------------------------------------------------------------------------
# weak primitives
# --------------------------------------------------------------------------

def test_weak_cipher_and_ecb_mode_factories():
    src = "void f(void) { EVP_des_ecb(); EVP_rc4(); }\n"
    got = ids_of(src)
    assert got.count("CRYPTO_CIPHER_WEAK_CIPHER") == 2
    assert "CRYPTO_CIPHER_WEAK_MODE" in got
    strong = "void g(void) { EVP_aes_256_gcm(); }\n"
    assert "CRYPTO_CIPHER_WEAK_CIPHER" not in ids_of(strong)
    assert "CRYPTO_CIPHER_WEAK_MODE" not in ids_of(strong)


def test_weak_digest_calls():
    src = (
        "void h(const unsigned char *d, size_t n, unsigned char *out) {\n"
        "    MD5(d, n, out);\n"
        "    SHA1(d, n, out);\n"
        "    (void)d; (void)n; (void)out;\n"
        "}\n"
    )
    got = ids_of(src)
    assert got.count("CRYPTO_MD_WEAK_HASH") == 2
    strong = ("void h(const unsigned char *d, size_t n, unsigned char *out)"
              " {\n    SHA256(d, n, out);\n    (void)d; (void)n; (void)out;\n}\n")
    assert "CRYPTO_MD_WEAK_HASH" not in ids_of(strong)


def test_weak_protocol_methods():
    src = "SSL_CTX *f(void) { return SSL_CTX_new(SSLv3_client_method()); }\n"
    got = ids_of(src)
    assert "CRYPTO_SSL_WEAK_PROTOCOL" in got
    good = "SSL_CTX *g(void) { return SSL_CTX_new(TLS_client_method()); }\n"
    assert "CRYPTO_SSL_WEAK_PROTOCOL" not in ids_of(good)


def test_cipher_name_string_literals():
    src = (
        "void f(EVP_CIPHER_CTX *ctx) {\n"
        "    EVP_EncryptInit_ex(ctx, EVP_get_cipherbyname(\"des-cbc\"),"
        " NULL, NULL, NULL);\n"
        "}\n"
    )
    got = ids_of(src)
    assert "CRYPTO_CIPHER_WEAK_CIPHER" in got


# --------------------------------------------------------------------------
# constant / predictable key material
# --------------------------------------------------------------------------

_CONST_SRC = """void consts(EVP_CIPHER_CTX *ctx, const unsigned char *in,
             unsigned char *out, int *outl) {
    unsigned char key[16] = "0123456789abcdef";
    unsigned char iv[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0};
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, outl, in, 16);
    EVP_EncryptFinal_ex(ctx, out, outl);
    EVP_CIPHER_CTX_free(ctx);
}
"""


def test_constant_key_and_predictable_iv():
    got = ids_of(_CONST_SRC)
    assert "CRYPTO_CIPHER_CONSTANT_KEY" in got
    assert "CRYPTO_CIPHER_PREDICTABLE_IV" in got
    # documented side policy: key/IV buffers never cleansed after final
    assert "CRYPTO_NO_CLEANUP" in got


def test_sequential_and_identical_byte_arrays():
    src = """void seqs(EVP_CIPHER_CTX *ctx, const unsigned char *in,
           unsigned char *out, int *outl) {
    unsigned char key[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
    unsigned char iv[8] = {0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA, 0xAA};
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, outl, in, 16);
    EVP_EncryptFinal_ex(ctx, out, outl);
    EVP_CIPHER_CTX_free(ctx);
}
"""
    got = ids_of(src)
    assert "CRYPTO_CIPHER_PREDICTABLE_KEY" in got
    assert "CRYPTO_CIPHER_CONSTANT_IV" in got


def test_string_literal_argument_is_constant_key():
    src = """void lit(EVP_CIPHER_CTX *ctx, const unsigned char *in,
          unsigned char *out, int *outl) {
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, "SixteenByteKey!!", NULL);
    EVP_EncryptUpdate(ctx, out, outl, in, 16);
    EVP_EncryptFinal_ex(ctx, out, outl);
}
"""
    got = ids_of(src)
    assert "CRYPTO_CIPHER_CONSTANT_KEY" in got


# --------------------------------------------------------------------------
# IV reuse / KDF salt / padding
# --------------------------------------------------------------------------

def test_iv_reuse_on_key_change():
    src = """void reuse(EVP_CIPHER_CTX *ctx, unsigned char *k1, unsigned char *k2,
          unsigned char *iv, unsigned char *out, int *outl,
          const unsigned char *in, int inl) {
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k1, iv);
    EVP_EncryptUpdate(ctx, out, outl, in, inl);
    EVP_EncryptFinal_ex(ctx, out, outl);
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, k2, iv);
    EVP_EncryptUpdate(ctx, out, outl, in, inl);
    EVP_EncryptFinal_ex(ctx, out, outl);
}
"""
    fs = scan(src)
    assert [f["line"] for f in fs
            if f["id"] == "CRYPTO_CIPHER_IV_REUSE_ON_KEY_CHANGE"] == \
        [line_of_marker(src, "NULL, k2, iv")]
    assert "CRYPTO_CIPHER_NO_KEY" not in ids_of(src)


def test_kdf_salt_and_padding_disabled():
    src = """void kdf(EVP_CIPHER_CTX *ctx, const char *pw, int pwlen,
         unsigned char *key, unsigned char *iv, unsigned char *out) {
    EVP_BytesToKey(EVP_aes_128_cbc(), EVP_sha256(), NULL, pw, pwlen, 1, key, iv);
    PKCS5_PBKDF2_HMAC(pw, pwlen, NULL, 0, 1000, EVP_sha256(), 32, out);
    EVP_CIPHER_CTX_set_padding(ctx, 0);
}
"""
    got = ids_of(src)
    assert "CRYPTO_CIPHER_NO_SALT_IN_PASSWD_HASH" in got
    assert "CRYPTO_MD_NO_SALT" in got
    assert "CRYPTO_CIPHER_NO_PADDING" in got


# --------------------------------------------------------------------------
# RSA / PKEY
# --------------------------------------------------------------------------

def test_rsa_rules():
    src = """void rsa_fns(RSA *rsa, BIGNUM *e, EVP_PKEY_CTX *pctx,
             const unsigned char *in, unsigned char *out) {
    BN_set_word(e, 3);
    RSA_public_encrypt(16, in, out, rsa, RSA_PKCS1_PADDING);
    RSA_private_decrypt(256, in, out, rsa, RSA_NO_PADDING);
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_SSLV23_PADDING);
    EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_UNKNOWN_MODE_PADDING);
    RSA_public_encrypt(16, in, out, rsa, 99);
    RSA_public_encrypt(16, in, out, rsa, RSA_PKCS1_OAEP_PADDING);
    EVP_PKEY_CTX_set_rsa_keygen_bits(pctx, 1024);
}
"""
    got = ids_of(src)
    assert "CRYPTO_RSA_LOW_EXPONENT" in got
    assert got.count("CRYPTO_RSA_WEAK_PADDING") == 2
    assert "CRYPTO_RSA_NO_PADDING" in got
    assert got.count("CRYPTO_RSA_BAD_PADDING") == 2
    assert "CRYPTO_PKEY_WEAK_PARAMS" in got
    assert "CRYPTO_RSA_NO_BLINDING" not in got
    blinded = "void b(RSA *r) { RSA_blinding_off(r); }\n"
    assert "CRYPTO_RSA_NO_BLINDING" in ids_of(blinded)


def test_pkey_null_key_and_peer():
    sign = ("void f(EVP_MD_CTX *mctx) {\n"
            "    EVP_DigestSignInit(mctx, NULL, EVP_sha256(), NULL, NULL);\n"
            "}\n")
    assert "CRYPTO_PKEY_NO_PRIVATE_KEY" in ids_of(sign)
    ver = ("void f(EVP_MD_CTX *mctx) {\n"
           "    EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, NULL);\n"
           "}\n")
    assert "CRYPTO_PKEY_NO_PUBLIC_KEY" in ids_of(ver)
    peer = ("void f(EVP_PKEY_CTX *ctx) {\n"
            "    EVP_PKEY_derive_init(ctx);\n"
            "    EVP_PKEY_derive(ctx, NULL);\n"
            "}\n")
    assert "CRYPTO_PKEY_NO_PEER" in ids_of(peer)


def test_pkey_wrong_direction_and_reinit():
    wrong = """void f(EVP_MD_CTX *mctx, FILE *fp) {
    EVP_PKEY *priv = PEM_read_PrivateKey(fp, NULL, NULL, NULL);
    EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, priv);
    EVP_DigestVerifyFinal(mctx, sig, siglen);
}
"""
    got = ids_of(wrong)
    assert "CRYPTO_PKEY_INCORRECT_KEY" in got
    assert "CRYPTO_PKEY_INCORRECT_KEY" not in ids_of(
        "void f(EVP_MD_CTX *mctx, FILE *fp) {\n"
        "    EVP_PKEY *pub = PEM_read_PUBKEY(fp, NULL, NULL, NULL);\n"
        "    EVP_DigestVerifyInit(mctx, NULL, EVP_sha256(), NULL, pub);\n"
        "}\n")
    reinit = ("void f(EVP_PKEY_CTX *ctx) {\n"
              "    EVP_PKEY_sign_init(ctx);\n"
              "    EVP_PKEY_encrypt_init(ctx);\n"
              "}\n")
    fs = scan(reinit)
    assert "CRYPTO_PKEY_INCORRECT_INIT" in [f["id"] for f in fs]
    assert max(f["line"] for f in fs
               if f["id"] == "CRYPTO_PKEY_INCORRECT_INIT") == \
        line_of_marker(reinit, "EVP_PKEY_encrypt_init")


def test_pkey_no_params_and_no_data():
    nop = ("void f(EVP_PKEY_CTX *ctx, EVP_PKEY **out) {\n"
           "    EVP_PKEY_paramgen_init(ctx);\n"
           "    EVP_PKEY_paramgen(ctx, out);\n"
           "}\n")
    assert "CRYPTO_PKEY_NO_PARAMS" in ids_of(nop)
    nod = ("void f(EVP_PKEY_CTX *ctx) {\n"
           "    EVP_PKEY_encrypt_init(ctx);\n"
           "}\n")
    assert "CRYPTO_PKEY_NO_DATA" in ids_of(nod)


# --------------------------------------------------------------------------
# SSL flow
# --------------------------------------------------------------------------

def test_ssl_client_obligations():
    src = """void bad_client(SSL_CTX *c, int sock) {
    SSL *s = SSL_new(c);
    SSL_set_fd(s, sock);
    SSL_connect(s);
    SSL_free(s);
}
"""
    got = ids_of(src)
    for cid in ("CRYPTO_SSL_CERT_NOT_CHECKED", "CRYPTO_SSL_NO_CERT_CHECK",
                "CRYPTO_SSL_HOSTNAME_NOT_CHECKED", "CRYPTO_SSL_NO_CA"):
        assert cid in got, cid
    assert "CRYPTO_SSL_NO_SOCKET" not in got
    assert "CRYPTO_SSL_NO_CERTIFICATE" not in got


def test_ssl_server_missing_private_key():
    src = """void bad_server(SSL_CTX *c, int sock) {
    SSL_CTX_use_certificate_file(c, "cert.pem", SSL_FILETYPE_PEM);
    SSL *s = SSL_new(c);
    SSL_set_fd(s, sock);
    SSL_accept(s);
    SSL_free(s);
}
"""
    got = ids_of(src)
    assert "CRYPTO_SSL_NO_PRIVATE_KEY" in got
    assert "CRYPTO_SSL_NO_CERTIFICATE" not in got
    nocert = """void worse(SSL_CTX *c, int sock) {
    SSL *s = SSL_new(c);
    SSL_set_fd(s, sock);
    SSL_accept(s);
    SSL_free(s);
}
"""
    got2 = ids_of(nocert)
    assert "CRYPTO_SSL_NO_CERTIFICATE" in got2
    assert "CRYPTO_SSL_NO_PRIVATE_KEY" in got2


def test_ssl_roles():
    both = ("void both(SSL *s) {\n"
            "    SSL_connect(s);\n"
            "    SSL_accept(s);\n"
            "}\n")
    fs = scan(both)
    assert "CRYPTO_SSL_BAD_ROLE" in [f["id"] for f in fs]
    assert max(f["line"] for f in fs
               if f["id"] == "CRYPTO_SSL_BAD_ROLE") == \
        line_of_marker(both, "SSL_accept(s)")
    mid = ("void mid(SSL *s) {\n"
           "    SSL_set_fd(s, 0);\n"
           "    SSL_do_handshake(s);\n"
           "}\n")
    assert "CRYPTO_SSL_NO_ROLE" in ids_of(mid)


def test_ssl_verify_none_weak_cipher_suite_and_options():
    src = """void extras(SSL_CTX *c, int sock) {
    SSL *s = SSL_new(c);
    SSL_set_fd(s, sock);
    SSL_CTX_set_verify(c, SSL_VERIFY_NONE, NULL);
    SSL_CTX_set_cipher_list(c, "RC4-SHA:HIGH");
    SSL_CTX_set_options(c, SSL_OP_ALLOW_UNSAFE_LEGACY_RENEGOTIATION | SSL_OP_NO_SSLv3);
    SSL_connect(s);
    SSL_free(s);
    SSL_CTX_free(c);
}

void badopt(SSL_CTX *c) { SSL_CTX_set_options(c, 0x00000004L); }

void good_list(SSL_CTX *c) {
    SSL_CTX_set_cipher_list(c, "HIGH:!aNULL:!eNULL:!MD5");
}
"""
    got = ids_of(src)
    assert "CRYPTO_SSL_WEAK_AUTHENTICATION" in got
    assert "CRYPTO_SSL_WEAK_CIPHER_SUITE" in got
    assert "CRYPTO_SSL_WEAK_RENEGOCIATION" in got
    assert got.count("CRYPTO_BAD_OPTION") == 1
    only_good = ("void good_list(SSL_CTX *c) {\n"
                 "    SSL_CTX_set_cipher_list(c, \"HIGH:!aNULL:!eNULL:!MD5\");\n"
                 "}\n")
    assert ids_of(only_good) == []


def test_ssl_no_socket():
    src = ("void f(SSL_CTX *c) {\n"
           "    SSL *s = SSL_new(c);\n"
           "    SSL_connect(s);\n"
           "    SSL_free(s);\n"
           "}\n")
    assert "CRYPTO_SSL_NO_SOCKET" in ids_of(src)


# --------------------------------------------------------------------------
# lifetime
# --------------------------------------------------------------------------

def test_lifetime_rules():
    leak = ("void leak(void) {\n"
            "    EVP_CIPHER_CTX *a = EVP_CIPHER_CTX_new();\n"
            "    EVP_CIPHER_CTX *b = EVP_CIPHER_CTX_new();\n"
            "}\n")
    got = ids_of(leak)
    assert "CRYPTO_NO_FREE" in got
    assert len(lines_of(leak, "CRYPTO_NO_FREE")) == 2

    noinit = ("void noinit(void) {\n"
              "    EVP_MD_CTX *m = EVP_MD_CTX_new();\n"
              "    EVP_MD_CTX_free(m);\n"
              "}\n")
    assert "CRYPTO_NO_INIT" in ids_of(noinit)

    noclean = """void noclean(EVP_CIPHER_CTX *ctx, unsigned char *out, int *outl) {
    unsigned char key[16] = {0};
    EVP_EncryptFinal_ex(ctx, out, &outl);
    (void)out;
}
"""
    assert "CRYPTO_NO_CLEANUP" in ids_of(noclean)

    badfree = ("void badfree(void) {\n"
               "    EVP_CIPHER_CTX *a = EVP_CIPHER_CTX_new();\n"
               "    free(a);\n"
               "    EVP_CIPHER_CTX_free(NULL);\n"
               "}\n")
    fs = scan(badfree)
    assert [f["id"] for f in fs].count("CRYPTO_BAD_FREE") == 2

    uaf = ("void uaf(EVP_CIPHER_CTX *ctx) {\n"
           "    EVP_CIPHER_CTX_free(ctx);\n"
           "    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, NULL, NULL);\n"
           "}\n")
    fs = scan(uaf)
    assert "CRYPTO_BAD_INIT" in [f["id"] for f in fs]
    assert max(f["line"] for f in fs
               if f["id"] == "CRYPTO_BAD_INIT") == \
        line_of_marker(uaf, "EVP_EncryptInit_ex(ctx")

    legacy = ("void legacy(EVP_CIPHER_CTX *ctx) {\n"
              "    EVP_CIPHER_CTX_init(ctx);\n"
              "}\n")
    got = ids_of(legacy)
    assert "CRYPTO_BAD_INIT" in got
    assert "CRYPTO_DEPRECATED" in got

    depre = ("void depre(void) {\n"
             "    RSA *r = RSA_new();\n"
             "    RAND_pseudo_bytes((unsigned char *)&r, sizeof(r));\n"
             "    RSA_free(r);\n"
             "}\n")
    got = ids_of(depre)
    assert got.count("CRYPTO_DEPRECATED") >= 3
    assert "CRYPTO_NO_FREE" not in got


# --------------------------------------------------------------------------
# clean programs and false-positive guards
# --------------------------------------------------------------------------

_CLEAN_CIPHER = """#include <openssl/evp.h>

int encrypt_frame(EVP_CIPHER_CTX *ctx) {
    unsigned char key[16];
    unsigned char iv[16];
    unsigned char out[64];
    int outl = 0;
    if (1 != RAND_bytes(key, sizeof(key))) return 0;
    if (1 != RAND_bytes(iv, sizeof(iv))) return 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_cbc(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, out, &outl, out, 16);
    EVP_EncryptFinal_ex(ctx, out, &outl);
    EVP_CIPHER_CTX_free(ctx);
    OPENSSL_cleanse(key, sizeof(key));
    OPENSSL_cleanse(iv, sizeof(iv));
    return 1;
}
"""

_CLEAN_CLIENT = """#include <openssl/ssl.h>

int fetch(SSL_CTX *c, int sock) {
    SSL *s = SSL_new(c);
    SSL_set_fd(s, sock);
    SSL_set1_host(s, "host.example");
    SSL_CTX_set_verify(c, SSL_VERIFY_PEER, NULL);
    SSL_CTX_load_verify_locations(c, "ca.pem", NULL);
    SSL_connect(s);
    long vr = SSL_get_verify_result(s);
    (void)vr;
    SSL_shutdown(s);
    SSL_free(s);
    return 1;
}
"""


def test_clean_programs_produce_no_findings():
    assert scan(_CLEAN_CIPHER) == []
    assert scan(_CLEAN_CLIENT) == []


def test_comments_and_plain_code_do_not_fire():
    src = """/* EVP_des_ecb(), MD5() and SSLv3_method() appear only in a comment */
// RSA_private_encrypt(...) and SSL_CTX_set_cipher_list(c, "RC4") too
void quiet(int x) {
    /* unsigned char key[16] = "constant"; inside a comment */
    (void)x;
}
"""
    assert scan(src) == []


def test_empty_and_non_c_input_are_safe():
    assert scan("") == []
    assert scan("int main(void) { return 0; }\n") == []


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
