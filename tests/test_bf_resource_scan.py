"""tests.test_bf_resource_scan -- Bug Finder style memory+resource scanner.

Covers the 12 assigned defects_catalog ids (memory 6 + resource 6):
allocation/deallocation pairing (malloc/calloc/realloc -> free,
fopen/opendir/open -> fclose/closedir/close) per variable name -- the same
pattern as prover_guard.cpp_checks.check_nnt's new/delete pairing -- plus
per-finding contract, catalog existence, honest non-implementation of
FILE_DOES_NOT_COMPILE, and severity fidelity to the catalog impact field.
"""
import pytest

from bugfinder_guard.domains.resource_scan import (
    CATALOG_IDS, LIMITS, RULE_MAP, scan)

# measured 2026-11-15 via verifier.rules.catalogs entries()
MEASURED_12 = sorted([
    "BAD_FREE", "CLOSED_RESOURCE_USE", "DOUBLE_DEALLOCATION",
    "FILE_DOES_NOT_COMPILE", "FILE_OBJECT_MISUSE", "FREED_PTR",
    "MEM_LEAK", "MEM_STD_LIB", "RESOURCE_ACCESS_MODE_MISMATCH",
    "RESOURCE_INJECTION", "RESOURCE_LEAK", "UNPROTECTED_MEMORY_ALLOCATION",
])
EXPECTED_11 = [i for i in MEASURED_12 if i != "FILE_DOES_NOT_COMPILE"]


# --------------------------------------------------------------------------
# synthetic C fixtures (line numbers are asserted, keep them stable)
# --------------------------------------------------------------------------

FIX_FREED = """#include <stdlib.h>
int main(void) {
    char *p = malloc(10);
    free(p);
    *p = 'x';
    return 0;
}
"""

FIX_FREED_CLEAN = """#include <stdlib.h>
int main(void) {
    char *p = malloc(10);
    free(p);
    p = NULL;
    return 0;
}
"""

FIX_DOUBLE = """#include <stdlib.h>
int main(void) {
    char *p = malloc(10);
    free(p);
    free(p);
    return 0;
}
"""

FIX_BAD_FREE_ADDR = """#include <stdlib.h>
int main(void) {
    int x = 1;
    free(&x);
    return 0;
}
"""

FIX_BAD_FREE_ARITH = """#include <stdlib.h>
int main(void) {
    char *p = malloc(10);
    free(p + 1);
    return 0;
}
"""

FIX_LEAK = """#include <stdlib.h>
int main(void) {
    char *p = malloc(64);
    *p = 'a';
    return 0;
}
"""

FIX_LEAK_CLEAN = """#include <stdlib.h>
int main(void) {
    char *p = malloc(64);
    free(p);
    return 0;
}
"""

FIX_REALLOC_CLEAN = """#include <stdlib.h>
#include <string.h>
int main(void) {
    char *p = malloc(64);
    p = realloc(p, 128);
    free(p);
    return 0;
}
"""

FIX_RETURN_EXEMPT = """#include <stdlib.h>
#include <string.h>
char *dup(const char *s) {
    char *p = malloc(strlen(s) + 1);
    if (p == NULL) return 0;
    strcpy(p, s);
    return p;
}
"""

FIX_STD_LIB = """#include <stdlib.h>
#include <string.h>
int main(void) {
    char *p = malloc(10);
    char dst[10];
    free(p);
    memcpy(dst, p, 10);
    return 0;
}
"""

FIX_UNPROTECTED_CLEAN = """#include <stdlib.h>
int main(void) {
    char *p = malloc(64);
    if (p == NULL) {
        return 1;
    }
    *p = 'x';
    free(p);
    return 0;
}
"""

FIX_RES_LEAK = """#include <stdio.h>
int main(void) {
    FILE *fp = fopen("cfg.txt", "r");
    if (fp == NULL) return 1;
    return 0;
}
"""

FIX_RES_LEAK_CLEAN = """#include <stdio.h>
int main(void) {
    FILE *fp = fopen("cfg.txt", "w");
    if (fp == NULL) return 1;
    fputs("hello", fp);
    fclose(fp);
    return 0;
}
"""

FIX_CLOSED_USE = """#include <stdio.h>
int main(void) {
    FILE *fp = fopen("a.txt", "r");
    char buf[64];
    fclose(fp);
    fgets(buf, sizeof(buf), fp);
    return 0;
}
"""

FIX_MODE_MISMATCH = """#include <stdio.h>
int main(void) {
    FILE *fp = fopen("a.txt", "r");
    char buf[8];
    fgets(buf, 8, fp);
    fputs("x", fp);
    fclose(fp);
    return 0;
}
"""

FIX_FILE_MISUSE = """#include <stdio.h>
#include <string.h>
int main(void) {
    FILE *fp = fopen("a.bin", "rb");
    char out[16];
    memcpy(out, fp, 16);
    fclose(fp);
    return 0;
}
"""

FIX_INJECTION = """#include <stdio.h>
int main(int argc, char **argv) {
    const char *conf = argv[1];
    FILE *f = fopen(conf, "r");
    if (f == NULL) return 1;
    fclose(f);
    return 0;
}
"""

FIX_INJECTION_GETENV = """#include <stdio.h>
#include <stdlib.h>
int main(void) {
    const char *path = getenv("CONF_PATH");
    FILE *g = fopen(path, "r");
    fclose(g);
    return 0;
}
"""

FIX_COMMENTS = """#include <stdio.h>
/* free(p); *p = 1; */
int main(void) {
    printf("free(q); q[0] = 1;");
    return 0;
}
"""

FIX_COMBINED = """#include <stdlib.h>
#include <string.h>
#include <stdio.h>
int main(int argc, char **argv) {
    const char *path = argv[1];
    FILE *fp = fopen(path, "r");
    char *p = malloc(16);
    *p = 'a';
    char *q = malloc(16);
    free(q);
    *q = 'b';
    free(q);
    char dst[8];
    memcpy(dst, q, 8);
    int sv = 1;
    free(&sv);
    memcpy(dst, fp, 8);
    fputs("x", fp);
    fclose(fp);
    fgets(dst, 8, fp);
    FILE *fp2 = fopen("x.txt", "r");
    return 0;
}
"""


def _ids(res):
    return {f["id"] for f in res}


# --------------------------------------------------------------------------
# catalog / rule map / contract
# --------------------------------------------------------------------------

def test_catalog_ids_measured():
    from verifier.rules.catalogs import entries
    cat = {e["id"] for e in entries()
           if e["_catalog"] == "defects_catalog"}
    assert sorted(CATALOG_IDS) == MEASURED_12
    assert set(CATALOG_IDS) <= cat


def test_rule_map_covers_catalog_and_honest_non_impl():
    assert set(RULE_MAP) == set(CATALOG_IDS)
    for rid, info in RULE_MAP.items():
        assert isinstance(info.get("note"), str) and info["note"]
        if rid == "FILE_DOES_NOT_COMPILE":
            assert info["rule"] is None
            assert "정직 미구현" in info["note"]
        else:
            assert info["rule"]
    # honest limits naming the unmodeled shapes
    joined = "\n".join(LIMITS)
    assert "별칭" in joined and "구조체 멤버" in joined
    assert any("FILE_DOES_NOT_COMPILE" in l for l in LIMITS)


def test_scan_contract():
    res = scan(FIX_COMBINED)
    assert isinstance(res, list) and len(res) >= 5
    for f in res:
        assert set(f) == {"id", "severity", "file", "line", "message"}
        assert isinstance(f["line"], int) and f["line"] >= 1
        assert f["severity"] in {"low", "medium", "high"}
        assert isinstance(f["message"], str) and f["message"]
    assert _ids(res) <= set(CATALOG_IDS)
    assert "FILE_DOES_NOT_COMPILE" not in _ids(res)
    lines = [f["line"] for f in res]
    assert lines == sorted(lines)


def test_scan_empty_source():
    assert scan("") == []
    assert scan("   \n\t") == []


def test_scan_file_param():
    for f in scan(FIX_RES_LEAK, "boot.c"):
        assert f["file"] == "boot.c"
    for f in scan(FIX_RES_LEAK):
        assert f["file"] == "<source>"


# --------------------------------------------------------------------------
# memory rules
# --------------------------------------------------------------------------

def test_freed_ptr_detected_and_clean():
    res = scan(FIX_FREED)
    assert _ids(res) == {"FREED_PTR"}
    assert res[0]["line"] == 5
    assert scan(FIX_FREED_CLEAN) == []


def test_double_deallocation():
    res = scan(FIX_DOUBLE)
    assert _ids(res) == {"DOUBLE_DEALLOCATION"}
    assert res[0]["line"] == 5


def test_bad_free_shapes():
    res = scan(FIX_BAD_FREE_ADDR)
    assert _ids(res) == {"BAD_FREE"}
    assert res[0]["line"] == 4
    res2 = scan(FIX_BAD_FREE_ARITH)
    assert "BAD_FREE" in _ids(res2)
    assert res2[[f["id"] for f in res2].index("BAD_FREE")]["line"] == 4
    # interior-pointer free also leaves the block unpaired -> leak candidate
    assert "MEM_LEAK" in _ids(res2)


def test_mem_leak_with_unprotected_deref():
    res = scan(FIX_LEAK)
    assert _ids(res) == {"MEM_LEAK", "UNPROTECTED_MEMORY_ALLOCATION"}
    leak = [f for f in res if f["id"] == "MEM_LEAK"][0]
    assert leak["line"] == 3


def test_mem_leak_paired_and_realloc_clean():
    assert scan(FIX_LEAK_CLEAN) == []
    assert scan(FIX_REALLOC_CLEAN) == []


def test_mem_leak_return_exempt():
    res = scan(FIX_RETURN_EXEMPT)
    assert "MEM_LEAK" not in _ids(res)
    assert res == []


def test_mem_std_lib():
    res = scan(FIX_STD_LIB)
    assert "MEM_STD_LIB" in _ids(res)
    # the same argument is also a linear-scan use of the freed pointer
    assert "FREED_PTR" in _ids(res)
    assert "MEM_LEAK" not in _ids(res)


def test_unprotected_null_check_clean():
    assert scan(FIX_UNPROTECTED_CLEAN) == []


# --------------------------------------------------------------------------
# resource rules
# --------------------------------------------------------------------------

def test_resource_leak():
    res = scan(FIX_RES_LEAK)
    assert _ids(res) == {"RESOURCE_LEAK"}
    assert res[0]["line"] == 3


def test_resource_leak_paired_clean():
    assert scan(FIX_RES_LEAK_CLEAN) == []


def test_closed_resource_use():
    res = scan(FIX_CLOSED_USE)
    assert _ids(res) == {"CLOSED_RESOURCE_USE"}
    assert res[0]["line"] == 6


def test_resource_access_mode_mismatch():
    res = scan(FIX_MODE_MISMATCH)
    assert _ids(res) == {"RESOURCE_ACCESS_MODE_MISMATCH"}
    assert res[0]["line"] == 6
    # "w" mode stream writing is fine
    assert scan(FIX_RES_LEAK_CLEAN) == []


def test_file_object_misuse():
    res = scan(FIX_FILE_MISUSE)
    assert _ids(res) == {"FILE_OBJECT_MISUSE"}
    assert res[0]["line"] == 6


def test_resource_injection():
    res = scan(FIX_INJECTION)
    assert _ids(res) == {"RESOURCE_INJECTION"}
    assert res[0]["line"] == 4
    res2 = scan(FIX_INJECTION_GETENV)
    assert _ids(res2) == {"RESOURCE_INJECTION"}
    assert "테인트" in res2[0]["message"]


def test_comments_and_strings_ignored():
    assert scan(FIX_COMMENTS) == []


# --------------------------------------------------------------------------
# combined coverage + severity fidelity to the catalog impact field
# --------------------------------------------------------------------------

def test_combined_all_ids_and_severities():
    from verifier.rules.catalogs import entries
    impact = {e["id"]: e.get("impact", "").lower()
              for e in entries() if e["_catalog"] == "defects_catalog"}
    res = scan(FIX_COMBINED)
    assert _ids(res) == set(EXPECTED_11)
    for f in res:
        assert f["severity"] == impact[f["id"]], (f["id"], f["severity"])
    # spot-check the FIRST line per emitted rule family (FREED_PTR fires
    # both at the *q write, line 11, and again inside memcpy, line 14)
    by_id = {}
    for f in res:
        by_id.setdefault(f["id"], f["line"])
    assert by_id["RESOURCE_INJECTION"] == 6
    assert by_id["MEM_LEAK"] == 7
    assert by_id["UNPROTECTED_MEMORY_ALLOCATION"] == 8
    assert by_id["FREED_PTR"] == 11
    assert by_id["DOUBLE_DEALLOCATION"] == 12
    assert by_id["MEM_STD_LIB"] == 14
    assert by_id["BAD_FREE"] == 16
    assert by_id["FILE_OBJECT_MISUSE"] == 17
    assert by_id["RESOURCE_ACCESS_MODE_MISMATCH"] == 18
    assert by_id["CLOSED_RESOURCE_USE"] == 20
    assert by_id["RESOURCE_LEAK"] == 21
