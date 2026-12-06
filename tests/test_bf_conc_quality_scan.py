"""Tests for bugfinder_guard.domains.conc_quality_scan.

Bug Finder style concurrency (7 ids) + code quality (4 ids) token scanner:
each implemented catalog id fires at least once on synthetic C, clean sources
stay quiet, unimplemented ids only carry an honest RULE_MAP note, and every
CATALOG_IDS entry must exist in verifier.rules.defects_catalog.
"""

from __future__ import annotations

from bugfinder_guard.domains import conc_quality_scan as cqs
from verifier.rules.catalogs import entries

CONTRACT_KEYS = {"id", "severity", "file", "line", "message"}


# ---------------------------------------------------------------------------
# catalog / rule-map integrity
# ---------------------------------------------------------------------------
def test_catalog_ids_exist_in_defects_catalog():
    catalog_ids = {e["id"] for e in entries()
                   if e["_catalog"] == "defects_catalog"}
    missing = set(cqs.CATALOG_IDS) - catalog_ids
    assert not missing, "scanner ids absent from defects_catalog: %s" % missing


def test_rule_map_covers_exactly_the_catalog_ids():
    assert set(cqs.RULE_MAP) == set(cqs.CATALOG_IDS)


def test_rule_map_honest_notes_for_unimplemented():
    for rid, meta in cqs.RULE_MAP.items():
        if meta["implemented"]:
            assert meta["severity"] in {"high", "medium", "low", "info"}, rid
            assert isinstance(meta["note"], str) and meta["note"], rid
        else:
            # honest non-implementation must explain WHY in the note
            assert meta["severity"] is None, rid
            assert len(meta["note"]) >= 20, rid
    assert cqs.RULE_MAP["COPY_MODIFYING_SOURCE"]["implemented"] is False
    assert "cross-file" in cqs.RULE_MAP["COPY_MODIFYING_SOURCE"]["note"]


# ---------------------------------------------------------------------------
# contract
# ---------------------------------------------------------------------------
def test_scan_contract_shape():
    src = """#include <unistd.h>
void bad(void) {
    pthread_mutex_lock(&m);
    sleep(1);
    pthread_mutex_unlock(&m);
}
"""
    findings = cqs.scan(src, file="contract.c")
    assert isinstance(findings, list)
    assert findings, "trigger source must produce at least one finding"
    for f in findings:
        assert set(f) == CONTRACT_KEYS
        assert isinstance(f["id"], str)
        assert isinstance(f["severity"], str)
        assert isinstance(f["file"], str)
        assert isinstance(f["line"], int) and f["line"] >= 1
        assert isinstance(f["message"], str) and f["message"]


# ---------------------------------------------------------------------------
# concurrency
# ---------------------------------------------------------------------------
def test_blocking_while_locked():
    src = """#include <unistd.h>
#include <pthread.h>

void bad(void) {
    pthread_mutex_lock(&m);
    sleep(1);
    pthread_mutex_unlock(&m);
}
"""
    findings = cqs.scan(src, file="blocking.c")
    hits = [f for f in findings if f["id"] == "BLOCKING_WHILE_LOCKED"]
    assert len(hits) == 1
    assert hits[0]["line"] == 6
    assert "sleep" in hits[0]["message"]
    assert "'m'" in hits[0]["message"]


def test_blocking_call_after_unlock_is_clean():
    src = """#include <stdio.h>
#include <pthread.h>

int read_line(FILE *fp) {
    pthread_mutex_lock(&io_lock);
    pthread_mutex_unlock(&io_lock);
    char buf[64];
    if (fgets(buf, sizeof(buf), fp) == NULL) {
        return -1;
    }
    return 0;
}
"""
    assert cqs.scan(src, file="ok_block.c") == []


def test_thread_killed_with_signal():
    src = """void stop_thread(pthread_t t) {
    pthread_kill(t, SIGTERM);
}
"""
    findings = cqs.scan(src, file="kill.c")
    hits = [f for f in findings if f["id"] == "THREAD_KILLED_WITH_SIGNAL"]
    assert len(hits) == 1
    assert hits[0]["line"] == 2
    assert {f["id"] for f in findings} == {"THREAD_KILLED_WITH_SIGNAL"}


def test_atomic_access_twice():
    src = """int g_counter;

int check(void) {
    int a = __atomic_load_n(&g_counter, 5);
    int b = __atomic_load_n(&g_counter, 5);
    return a + b;
}
"""
    findings = cqs.scan(src, file="twice.c")
    hits = [f for f in findings if f["id"] == "ATOMIC_VAR_ACCESS_TWICE"]
    assert len(hits) == 1
    assert hits[0]["line"] == 5
    assert "g_counter" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"ATOMIC_VAR_ACCESS_TWICE"}


def test_atomic_sequence_not_atomic():
    src = """int g_seq;

int update(void) {
    int cur = __atomic_load_n(&g_seq, 5);
    g_seq = cur + 1;
    __atomic_store_n(&g_seq, cur, 5);
    return cur;
}
"""
    findings = cqs.scan(src, file="seq.c")
    hits = [f for f in findings if f["id"] == "ATOMIC_VAR_SEQUENCE_NOT_ATOMIC"]
    assert len(hits) == 1
    assert hits[0]["line"] == 5, "plain write must be the flagged line"
    assert "g_seq" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"ATOMIC_VAR_SEQUENCE_NOT_ATOMIC"}


def test_thread_mem_leak_missing_join():
    src = """void start_work(void) {
    pthread_t t;
    pthread_create(&t, NULL, busy, NULL);
}
"""
    findings = cqs.scan(src, file="leak_thread.c")
    hits = [f for f in findings if f["id"] == "THREAD_MEM_LEAK"]
    assert len(hits) == 1
    assert hits[0]["line"] == 3
    assert "'t'" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"THREAD_MEM_LEAK"}


def test_thread_mem_leak_join_present_is_clean():
    src = """#include <stdlib.h>

void *work(void *a) {
    free(a);
    return NULL;
}

void run(void) {
    pthread_t t;
    int *p = (int *) malloc(sizeof(int));
    pthread_create(&t, NULL, work, p);
    pthread_join(t, NULL);
}
"""
    assert cqs.scan(src, file="joined.c") == []


def test_thread_routine_malloc_free_imbalance():
    src = """#include <stdlib.h>

void *leaky_routine(void *arg) {
    char *buf = malloc(64);
    char *tmp = malloc(32);
    (void) arg;
    buf[0] = 0;
    return NULL;
}

void spawn(void) {
    pthread_t t;
    pthread_create(&t, NULL, leaky_routine, NULL);
    pthread_join(t, NULL);
}
"""
    findings = cqs.scan(src, file="routine.c")
    hits = [f for f in findings if f["id"] == "THREAD_MEM_LEAK"]
    assert len(hits) == 1
    assert hits[0]["line"] == 3, "flag the routine, not the spawn site"
    assert "leaky_routine" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"THREAD_MEM_LEAK"}


def test_multi_mutex_one_cond_var():
    src = """#include <pthread.h>

pthread_mutex_t m_a;
pthread_mutex_t m_b;
pthread_cond_t cv;

void consumer_a(void) {
    pthread_mutex_lock(&m_a);
    pthread_cond_wait(&cv, &m_a);
    pthread_mutex_unlock(&m_a);
}

void consumer_b(int timeout_ms) {
    pthread_mutex_lock(&m_b);
    pthread_cond_timedwait(&cv, &m_b, 100);
    pthread_mutex_unlock(&m_b);
}
"""
    findings = cqs.scan(src, file="cond.c")
    hits = [f for f in findings if f["id"] == "MULTI_MUTEX_WITH_ONE_COND_VAR"]
    assert len(hits) == 1
    assert hits[0]["line"] == 9, "first wait line for the shared condvar"
    assert "cv" in hits[0]["message"]
    assert "m_a" in hits[0]["message"] and "m_b" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"MULTI_MUTEX_WITH_ONE_COND_VAR"}


def test_multi_stmt_macro_flagged():
    src = """#define SWAP_BUGGY(a, b) int _t = (a); (a) = (b); (b) = _t;

void use_it(void) {
    int x = 1;
    int y = 2;
    SWAP_BUGGY(x, y);
}
"""
    findings = cqs.scan(src, file="macro.c")
    hits = [f for f in findings if f["id"] == "MULTI_STMT_MACRO"]
    assert len(hits) == 1
    assert hits[0]["line"] == 1
    assert "SWAP_BUGGY" in hits[0]["message"]
    assert "while (0)" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"MULTI_STMT_MACRO"}


def test_macro_wrapped_in_do_while_is_clean():
    src = """#define SAFE_SWAP(a, b) do { int _t = (a); (a) = (b); (b) = _t; } while (0);

int main(void) {
    return 0;
}
"""
    assert cqs.scan(src, file="safe_macro.c") == []


# ---------------------------------------------------------------------------
# code quality (duplication)
# ---------------------------------------------------------------------------
def test_copy_paste_verbatim_bodies():
    src = """int add_all(int *a, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += a[i];
    }
    return total;
}

int add_again(int *a, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += a[i];
    }
    return total;
}
"""
    findings = cqs.scan(src, file="dup.c")
    hits = [f for f in findings if f["id"] == "COPY_PASTE"]
    assert len(hits) == 1
    assert hits[0]["line"] == 9, "the second (copied) function is flagged"
    assert "add_again" in hits[0]["message"]
    assert "add_all" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"COPY_PASTE"}


def test_copy_paste_error_only_constants_differ():
    src = """int scale_even(int *a, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += a[i] * 2;
    }
    return total;
}

int scale_odd(int *a, int n) {
    int total = 0;
    for (int i = 0; i < n; i++) {
        total += a[i] * 3;
    }
    return total;
}
"""
    findings = cqs.scan(src, file="cperr.c")
    hits = [f for f in findings if f["id"] == "COPY_PASTE_ERROR"]
    assert len(hits) == 1
    assert hits[0]["line"] == 9
    assert "scale_odd" in hits[0]["message"]
    assert "scale_even" in hits[0]["message"]
    assert "2" in hits[0]["message"] and "3" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"COPY_PASTE_ERROR"}


def test_almost_duplicated_code_structural_drift():
    src = """int tally_a(int *a, int n) {
    int total = 0;
    int seen = 0;
    for (int i = 0; i < n; i++) {
        seen++;
        total += a[i];
    }
    if (seen > n) {
        total = n;
    }
    if (total < 0) {
        total = 0;
    }
    while (total > 1000) {
        total -= 1000;
    }
    for (int i = 0; i < n; i++) {
        total += a[i] / 2;
    }
    return total + seen;
}

int tally_b(int *a, int n) {
    int total = 0;
    int seen = 0;
    for (int i = 0; i < n; i++) {
        seen++;
        total += a[i];
    }
    if (seen > n) {
        total = n;
    }
    if (total < 0) {
        total = 0;
    }
    while (total > 1000) {
        total -= 1000;
    }
    for (int i = 0; i < n; i++) {
        total -= a[i] / 2;
    }
    return total + seen;
}
"""
    findings = cqs.scan(src, file="almost.c")
    hits = [f for f in findings if f["id"] == "ALMOST_DUPLICATED_CODE"]
    assert len(hits) == 1
    assert hits[0]["line"] == 23
    assert "tally_a" in hits[0]["message"]
    assert "tally_b" in hits[0]["message"]
    assert {f["id"] for f in findings} == {"ALMOST_DUPLICATED_CODE"}


# ---------------------------------------------------------------------------
# honesty, clean source, fields, determinism
# ---------------------------------------------------------------------------
def test_clean_source_no_findings():
    src = """#include <pthread.h>
#include <stdlib.h>

#define SAFE_MAX(a, b) do { int _x = (a); int _y = (b); (_x > _y) ? _x : _y; } while (0);

static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t g_cv = PTHREAD_COND_INITIALIZER;
static int g_value = 0;

void *worker(void *arg) {
    int *p = (int *) arg;
    int local = *p + 1;
    free(p);
    return NULL;
}

int run(void) {
    pthread_t t;
    int *job = (int *) malloc(sizeof(int));
    *job = 7;
    pthread_create(&t, NULL, worker, job);
    pthread_join(t, NULL);
    pthread_mutex_lock(&g_lock);
    int v = __atomic_load_n(&g_value, 5);
    pthread_mutex_unlock(&g_lock);
    return v;
}
"""
    assert cqs.scan(src, file="clean.c") == []


def test_unimplemented_ids_are_never_emitted():
    trigger = """#include <unistd.h>
void bad(void) {
    pthread_mutex_lock(&m);
    sleep(1);
    pthread_mutex_unlock(&m);
}

void stop_thread(pthread_t t) {
    pthread_kill(t, SIGTERM);
}

void start_work(void) {
    pthread_t t;
    pthread_create(&t, NULL, busy, NULL);
}

#define SWAP_BUGGY(a, b) int _t = (a); (a) = (b); (b) = _t;
"""
    ids = {f["id"] for f in cqs.scan(trigger, file="sink.c")}
    assert "COPY_MODIFYING_SOURCE" not in ids
    assert ids <= set(cqs.CATALOG_IDS)


def test_file_param_default_and_custom():
    src = """#include <unistd.h>
void bad(void) {
    pthread_mutex_lock(&m);
    sleep(1);
    pthread_mutex_unlock(&m);
}
"""
    custom = cqs.scan(src, file="cust.c")
    assert custom
    for f in custom:
        assert f["file"] == "cust.c"
    for f in cqs.scan(src):
        assert f["file"] == "<source>"


def test_empty_source_and_determinism():
    assert cqs.scan("") == []
    src = """int g_counter;

int check(void) {
    int a = __atomic_load_n(&g_counter, 5);
    int b = __atomic_load_n(&g_counter, 5);
    return a + b;
}
"""
    first = cqs.scan(src, file="d.c")
    second = cqs.scan(src, file="d.c")
    assert first == second
    assert first
