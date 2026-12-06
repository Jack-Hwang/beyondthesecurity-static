"""Tests for bugfinder_guard.domains.control_scan (16 defect rules).

Pins the Bug-Finder string/buffer (8) + control (8) scanner: one firing +
one clean case per rule against synthetic C, plus the shared finding
contract, catalog existence/severity alignment, honesty LIMITS and a
kitchen-sink clean file + fire-all-16 integration sample.
"""

import pytest

from bugfinder_guard.domains import control_scan as cs
from verifier.rules import catalogs


# --------------------------------------------------------------------------
# helpers
# --------------------------------------------------------------------------

def _scan(src: str, **kw):
    return cs.scan(src, **kw)


def _one(src: str, rid: str):
    hits = [f for f in cs.scan(src) if f["id"] == rid]
    assert hits, f"expected {rid}; got {[f['id'] for f in cs.scan(src)]}"
    return hits


STRLIB_SRC = (
    "#include <string.h>\n"
    "void copy_name(const char *src) {\n"
    "    char buf[8];\n"
    "    strcpy(buf, src);\n"
    "}\n"
)

MEGA_SRC = """#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include <pthread.h>

int g_count;
int g_sink;
typedef int (*handler)(int);

static void *mega_job(void *arg) {
    return arg;
}

void m_copy(const char *src) {
    char buf[8];
    strcpy(buf, src);
}

void m_rev(char *out, const char *b) {
    int i;
    for (i = strlen(b); i >= 0; i--) {
        out[i] = b[i - 1];
    }
}

void m_tag(const char *a, const char *b2) {
    char out[16];
    sprintf(out, "%s/%s", a, b2);
}

void m_bound(const char *src) {
    char dst[16];
    strncpy(dst, src, strlen(src));
}

void m_path(void) {
    char path[PATH_MAX];
    strcpy(path, getenv("HOME"));
}

void m_env(void) {
    char envbuf[64];
    memcpy(envbuf, "MODE=1", 7);
    putenv(envbuf);
}

int *m_addr(void) {
    int local = 5;
    return &local;
}

void m_thread(void) {
    pthread_t t;
    int data = 1;
    pthread_create(&t, 0, mega_job, &data);
}

int m_noret(int x) {
    g_sink = x;
}

void m_shadow(void) {
    int g_count = 0;
    g_count = g_count + 1;
}

int m_noise(int seed) {
    int noise;
    return seed + noise;
}

int m_cell(int *src) {
    int *p;
    *p = src[0];
    return 1;
}

int m_cast(void *raw) {
    int *q;
    handler h;
    q = (int *)raw;
    h = (int (*)(int))raw;
    return q[0];
}

void m_useless(void) {
    int x = 1;
    x = 2;
    x = 3;
    g_sink = x;
}

int m_key(void) {
    char c;
    int got = 0;
    while ((c = getchar()) != EOF) {
        got = got + c;
    }
    return got;
}
"""

CLEAN_SRC = """#include <stdio.h>
#include <string.h>
#include <stdlib.h>

int g_total;
char g_name[32];

static int clamp(int v, int lo, int hi) {
    if (v < lo) return lo;
    if (v > hi) return hi;
    return v;
}

static void absorb(int add) {
    g_total = g_total + add;
}

void safe_string_work(const char *src) {
    char buf[32];
    int n = 0;
    buf[0] = 0;
    strcpy_s(buf, sizeof(buf), src);
    if (strlen(src) >= sizeof(buf)) {
        return;
    }
    strcpy(buf, src);
    n = clamp((int) strlen(buf), 0, 31);
    absorb(n);
}

void reverse_into(char *out, const char *b) {
    int i;
    for (i = strlen(b) - 1; i >= 0; i--) {
        out[i] = b[i];
    }
}

void bounded(const char *src) {
    char dst[16];
    strncpy(dst, src, sizeof(dst));
    snprintf(dst, sizeof(dst), "%s", src);
}

int *heap_cell(void) {
    int *p = malloc(sizeof(int));
    if (p != 0) {
        *p = 3;
        g_total = g_total + *p;
    }
    return p;
}

static char g_env[64];
void set_env_static(void) {
    putenv(g_env);
}

static int s_state = 1;
void *thread_job(void *arg);

void spawn_ok(void) {
    pthread_t t;
    pthread_create(&t, 0, thread_job, &s_state);
}

int read_byte(void) {
    int c;
    int got = 0;
    while ((c = getchar()) != EOF) {
        got = got + c;
    }
    return got;
}

void tally_ok(void) {
    int count = 0;
    count = count + 1;
    g_total = count;
}
"""


# --------------------------------------------------------------------------
# contract + catalog alignment
# --------------------------------------------------------------------------

def test_contract_shape_and_file_label():
    res = cs.scan(STRLIB_SRC)
    assert res, "sanity: sample fires"
    f = res[0]
    assert set(f) == {"id", "severity", "file", "line", "message"}
    assert isinstance(f["line"], int) and f["line"] >= 1
    assert isinstance(f["message"], str) and f["message"]
    assert all(x["file"] == "<source>" for x in res)
    labeled = cs.scan(STRLIB_SRC, file="ecu/firmware.c")
    assert labeled and all(x["file"] == "ecu/firmware.c" for x in labeled)


def test_empty_and_non_c_input_are_clean():
    assert cs.scan("") == []
    assert cs.scan("   \n\t\n") == []
    assert cs.scan("hello world\nnothing here\n") == []


def test_output_deterministic_and_sorted():
    a = cs.scan(MEGA_SRC)
    b = cs.scan(MEGA_SRC)
    assert a == b
    keys = [(f["line"], f["id"]) for f in a]
    assert keys == sorted(keys)
    assert len({(f["id"], f["line"], f["message"]) for f in a}) == len(a)


def test_all_sixteen_ids_exist_in_defects_catalog():
    cat_ids = {e["id"] for e in catalogs.entries()
               if e["_catalog"] == "defects_catalog"}
    assert len(cs.CATALOG_IDS) == 16
    assert len(set(cs.CATALOG_IDS)) == 16
    missing = set(cs.CATALOG_IDS) - cat_ids
    assert not missing, f"ids missing from defects_catalog: {sorted(missing)}"


def test_severity_table_matches_catalog_impact():
    impact = {"High": "high", "Medium": "medium", "Low": "low"}
    by_id = {e["id"]: e for e in catalogs.entries()
             if e["_catalog"] == "defects_catalog"}
    for rid in cs.CATALOG_IDS:
        assert cs.SEVERITY[rid] == impact[by_id[rid]["impact"]], rid
    # spot-check the ledger split itself
    assert cs.SEVERITY["STRLIB_BUFFER_OVERFLOW"] == "high"
    assert cs.SEVERITY["LOCAL_ADDR_ESCAPE_THREAD"] == "medium"
    assert cs.SEVERITY["USELESS_WRITE"] == "low"


def test_limits_are_documented():
    assert isinstance(cs.LIMITS, tuple) and len(cs.LIMITS) >= 3
    assert all(isinstance(x, str) and x for x in cs.LIMITS)
    joined = " ".join(cs.LIMITS)
    assert "macro" in joined and "no path sensitivity" in joined


# --------------------------------------------------------------------------
# per rule: fire + clean
# --------------------------------------------------------------------------

def test_strlib_buffer_overflow():
    hits = _one(STRLIB_SRC, "STRLIB_BUFFER_OVERFLOW")
    assert hits[0]["line"] == 4 and hits[0]["severity"] == "high"
    assert "buf" in hits[0]["message"] and "8" in hits[0]["message"]
    # clean: bounded strcpy_s and a strlen/sizeof guard both silence it
    guarded = (
        "void safe_copy(const char *src) {\n"
        "    char buf[8];\n"
        "    if (strlen(src) >= sizeof(buf)) return;\n"
        "    strcpy(buf, src);\n"
        "}\n"
    )
    assert cs.scan(guarded) == []
    safe_api = (
        "void api_copy(const char *src) {\n"
        "    char buf[8];\n"
        "    strcpy_s(buf, sizeof(buf), src);\n"
        "}\n"
    )
    assert cs.scan(safe_api) == []


def test_strlib_buffer_underflow():
    loop_src = (
        "#include <string.h>\n"
        "void rev_copy(char *out, const char *b) {\n"
        "    int i;\n"
        "    for (i = strlen(b); i >= 0; i--) {\n"
        "        out[i] = b[i - 1];\n"
        "    }\n"
        "}\n"
    )
    hits = _one(loop_src, "STRLIB_BUFFER_UNDERFLOW")
    assert hits[0]["line"] == 4
    neg_src = (
        "void wipe(void) {\n"
        "    int vals[4];\n"
        "    vals[0] = 1;\n"
        "    int k = vals[-1];\n"
        "}\n"
    )
    _one(neg_src, "STRLIB_BUFFER_UNDERFLOW")
    # clean: reversed loop stops at index 0 without the -1 offset
    clean = (
        "#include <string.h>\n"
        "void rev_safe(char *out, const char *b) {\n"
        "    int i;\n"
        "    for (i = strlen(b) - 1; i >= 0; i--) {\n"
        "        out[i] = b[i];\n"
        "    }\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_str_format_buffer_overflow():
    src = (
        '#include <stdio.h>\n'
        'void tag(const char *a, const char *b) {\n'
        '    char out[16];\n'
        '    sprintf(out, "%s/%s", a, b);\n'
        '}\n'
    )
    hits = _one(src, "STR_FORMAT_BUFFER_OVERFLOW")
    assert hits[0]["line"] == 4 and "2" in hits[0]["message"]
    assert {f["id"] for f in cs.scan(src)} == {"STR_FORMAT_BUFFER_OVERFLOW"}
    clean = (
        '#include <stdio.h>\n'
        'void tag_ok(const char *a) {\n'
        '    char out[16];\n'
        '    snprintf(out, sizeof(out), "%s", a);\n'
        '}\n'
    )
    assert cs.scan(clean) == []


def test_strib_overflow_using_source_size():
    src = (
        "#include <string.h>\n"
        "void risky(const char *src) {\n"
        "    char dst[16];\n"
        "    strncpy(dst, src, strlen(src));\n"
        "}\n"
    )
    hits = _one(src, "STRLIB_BUFFER_OVERFLOW_USING_SOURCE_SIZE")
    assert hits[0]["line"] == 4 and hits[0]["severity"] == "medium"
    clean = (
        "#include <string.h>\n"
        "void bounded_ok(const char *src) {\n"
        "    char dst[16];\n"
        "    strncpy(dst, src, sizeof(dst));\n"
        "    memcpy(dst, src, 16);\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_path_buffer_overflow():
    src = (
        '#include <stdlib.h>\n'
        '#include <string.h>\n'
        'void build_path(void) {\n'
        '    char path[PATH_MAX];\n'
        '    strcpy(path, getenv("HOME"));\n'
        '    strcat(path, "/bin");\n'
        '}\n'
    )
    hits = _one(src, "PATH_BUFFER_OVERFLOW")
    assert hits[0]["line"] == 5
    assert {f["id"] for f in cs.scan(src)} == {"PATH_BUFFER_OVERFLOW"}
    clean = (
        "#include <string.h>\n"
        "void fixed_path(void) {\n"
        "    char path[64];\n"
        '    strcpy(path, "/etc/ecu.conf");\n'
        '    strcat(path, ".bak");\n'
        "}\n"
    )
    assert cs.scan(clean) == []


def test_putenv_auto_var():
    src = (
        "#include <stdlib.h>\n"
        "void set_mode(void) {\n"
        "    char envbuf[64];\n"
        '    memcpy(envbuf, "MODE=1", 7);\n'
        "    putenv(envbuf);\n"
        "}\n"
    )
    hits = _one(src, "PUTENV_AUTO_VAR")
    assert hits[0]["line"] == 5 and hits[0]["severity"] == "high"
    src2 = (
        "#include <stdlib.h>\n"
        "void set_opt(void) {\n"
        "    char vbuf[32];\n"
        '    memcpy(vbuf, "OPT=2", 6);\n'
        '    setenv("ECU_OPT", vbuf, 1);\n'
        "}\n"
    )
    hits2 = _one(src2, "PUTENV_AUTO_VAR")
    assert hits2[0]["line"] == 5
    # clean: static storage survives the call, an auto array does not
    clean = (
        "static char g_env[64];\n"
        "void set_static(void) {\n"
        "    putenv(g_env);\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_local_addr_escape():
    src = (
        "int *bad_addr(void) {\n"
        "    int local = 5;\n"
        "    return &local;\n"
        "}\n"
        "char *bad_buf(void) {\n"
        "    char buf[16];\n"
        "    return buf;\n"
        "}\n"
        "int *bad_indirect(void) {\n"
        "    int v = 1;\n"
        "    int *p = &v;\n"
        "    return p;\n"
        "}\n"
    )
    hits = _one(src, "LOCAL_ADDR_ESCAPE")
    assert [h["line"] for h in hits] == [3, 7, 12]
    clean = (
        "#include <stdlib.h>\n"
        "int *ok_heap(void) {\n"
        "    int *p = malloc(sizeof(int));\n"
        "    *p = 7;\n"
        "    return p;\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_local_addr_escape_thread():
    src = (
        "#include <pthread.h>\n"
        "void *work(void *arg);\n"
        "\n"
        "void start_bad(void) {\n"
        "    pthread_t t;\n"
        "    int data = 1;\n"
        "    pthread_create(&t, 0, work, &data);\n"
        "}\n"
    )
    hits = _one(src, "LOCAL_ADDR_ESCAPE_THREAD")
    assert hits[0]["line"] == 7 and hits[0]["severity"] == "medium"
    clean = (
        "#include <pthread.h>\n"
        "static int s_data = 1;\n"
        "void *work(void *arg);\n"
        "\n"
        "void start_ok(void) {\n"
        "    pthread_t t;\n"
        "    pthread_create(&t, 0, work, &s_data);\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_missing_return():
    src = (
        "int g_sink;\n"
        "int compute(int x) {\n"
        "    int y = x + 1;\n"
        "    g_sink = y;\n"
        "}\n"
        "void log_only(int x) {\n"
        "    g_sink = x;\n"
        "}\n"
        "int fine(int x) {\n"
        "    return x * 2;\n"
        "}\n"
    )
    hits = _one(src, "MISSING_RETURN")
    assert len(hits) == 1 and hits[0]["line"] == 2
    assert hits[0]["severity"] == "low"
    assert {f["id"] for f in cs.scan(src)} == {"MISSING_RETURN"}


def test_var_shadowing():
    src = (
        "int g_count;\n"
        "void tally(void) {\n"
        "    int g_count = 0;\n"
        "    if (g_count) {\n"
        "        int g_count = 1;\n"
        "        g_count = g_count + 1;\n"
        "    }\n"
        "    g_count = g_count + 1;\n"
        "}\n"
    )
    hits = _one(src, "VAR_SHADOWING")
    assert [h["line"] for h in hits] == [3, 5]
    src2 = (
        "int volume(int h) {\n"
        "    {\n"
        "        int h = 3;\n"
        "        return h;\n"
        "    }\n"
        "}\n"
    )
    hits2 = _one(src2, "VAR_SHADOWING")
    assert len(hits2) == 1 and hits2[0]["line"] == 3
    assert "parameter" in hits2[0]["message"]
    clean = (
        "int g_total;\n"
        "void tally_ok(void) {\n"
        "    int count = 0;\n"
        "    count = count + 1;\n"
        "    g_total = count;\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_non_init_var():
    src = (
        "int add_noise(int seed) {\n"
        "    int noise;\n"
        "    return seed + noise;\n"
        "}\n"
    )
    hits = _one(src, "NON_INIT_VAR")
    assert hits[0]["line"] == 3 and hits[0]["severity"] == "high"
    clean = (
        "int add_noise_ok(int seed) {\n"
        "    int noise = 0;\n"
        "    return seed + noise;\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_non_init_ptr():
    src = (
        "int first_cell(int *src) {\n"
        "    int *p;\n"
        "    *p = src[0];\n"
        "    return 1;\n"
        "}\n"
    )
    hits = _one(src, "NON_INIT_PTR")
    assert hits[0]["line"] == 3
    clean = (
        "int first_safe(int *src) {\n"
        "    int *p;\n"
        "    p = &src[0];\n"
        "    return *p;\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_func_cast():
    src = (
        "typedef int (*handler)(int);\n"
        "int apply(void *raw) {\n"
        "    handler h;\n"
        "    h = (int (*)(int))raw;\n"
        "    return h(3);\n"
        "}\n"
    )
    hits = _one(src, "FUNC_CAST")
    assert hits[0]["line"] == 4
    clean = (
        "typedef int (*handler)(int);\n"
        "static int triple(int x) { return 3 * x; }\n"
        "int apply_ok(void) {\n"
        "    handler h;\n"
        "    h = &triple;\n"
        "    return h(2);\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_ptr_cast():
    src = (
        "int peek(char *raw) {\n"
        "    int *p;\n"
        "    p = (int *)raw;\n"
        "    return p[0];\n"
        "}\n"
    )
    hits = _one(src, "PTR_CAST")
    assert hits[0]["line"] == 3 and hits[0]["severity"] == "medium"
    assert {f["id"] for f in cs.scan(src)} == {"PTR_CAST"}
    clean = (
        "int peek_ok(char *raw) {\n"
        "    char *q;\n"
        "    q = raw;\n"
        "    return q[0];\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_useless_write():
    src = (
        "int g_total;\n"
        "void overwrite(void) {\n"
        "    int x = 1;\n"
        "    x = 2;\n"
        "    x = 3;\n"
        "    g_total = g_total + x;\n"
        "}\n"
    )
    hits = _one(src, "USELESS_WRITE")
    assert [h["line"] for h in hits] == [3, 4]
    clean = (
        "int g_total;\n"
        "void overwrite_ok(void) {\n"
        "    int x = 1;\n"
        "    g_total = g_total + x;\n"
        "    x = 2;\n"
        "    g_total = g_total + x;\n"
        "}\n"
    )
    assert cs.scan(clean) == []


def test_bad_plain_char_use():
    src = (
        "#include <stdio.h>\n"
        "int read_key(void) {\n"
        "    char c;\n"
        "    int got = 0;\n"
        "    while ((c = getchar()) != EOF) {\n"
        "        got = got + c;\n"
        "    }\n"
        "    return got;\n"
        "}\n"
    )
    hits = _one(src, "BAD_PLAIN_CHAR_USE")
    assert hits[0]["line"] == 5 and hits[0]["severity"] == "medium"
    clean = (
        "#include <stdio.h>\n"
        "int read_key_ok(void) {\n"
        "    int c;\n"
        "    int got = 0;\n"
        "    while ((c = getchar()) != EOF) {\n"
        "        got = got + c;\n"
        "    }\n"
        "    return got;\n"
        "}\n"
    )
    assert cs.scan(clean) == []


# --------------------------------------------------------------------------
# integration
# --------------------------------------------------------------------------

def test_clean_kitchen_sink_file_has_no_findings():
    assert cs.scan(CLEAN_SRC) == []


def test_all_sixteen_fire_in_one_sample():
    found = {f["id"] for f in cs.scan(MEGA_SRC)}
    assert found == set(cs.CATALOG_IDS)
