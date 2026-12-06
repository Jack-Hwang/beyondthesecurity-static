"""bugfinder_guard runner integration tests (domain scanners + ledger join).

The five domain scanners (crypto/cpp/resource/control/conc_quality) run
through one runner; findings carry EXACT defects_catalog ids and dedupe on
(id, file, line).  detection_summary() joins against the 440-check ledger.
Note: tests/test_bugfinder_scan.py belongs to the separate unified pipeline
(verifier/bugfinder_scan.py) — different layer, different ids.
"""
import io
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from bugfinder_guard.scan import (detection_summary, scan_file, scan_source)


KITCHEN_SINK = """
#include <stdlib.h>
#include <string.h>
const char *hardcoded_iv = "0123456789abcdef";      /* crypto: CONSTANT_IV */

void crypto_bad(char *in, unsigned char *out, int *n) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    EVP_EncryptInit_ex(ctx, EVP_des_ecb(), NULL,
                       (const unsigned char *) hardcoded_iv, NULL);
    EVP_EncryptUpdate(ctx, out, n, (const unsigned char *) in, 16);
}                                                    /* crypto family fires */
int helper(int a) { int t = a * 3; t = t - 2; return t + 1; }
int helper(int a) { int t = a * 4; t = t - 2; return t + 2; }   /* near-dup family */

void leak(void) {
    char *p = (char *) malloc(64);                   /* MEM_LEAK */
    (void) p;
}

void use_after_free(void) {
    char *p = (char *) malloc(16);
    free(p);
    p[0] = 'x';                                      /* FREED_PTR */
}

int missing_return(int a) {
    if (a > 0) { a = a + 1; }                        /* MISSING_RETURN (no
                                                        return on this path
                                                        and no trailing) */
}

void str_overflow(char *src) {
    char buf[8];
    strcpy(buf, src);                                /* STRLIB_BUFFER_OVERFLOW */
}
"""


class TestRunnerIntegration:
    def test_scanners_run_and_merge(self):
        res = scan_source(KITCHEN_SINK, file="kitchen.c")
        assert res["scanners"] == 5
        assert res["total_findings"] > 0
        ids = {f["id"] for f in res["findings"]}
        # one finding from each domain layer proves dispatch works
        assert any(i.startswith("CRYPTO") for i in ids)          # crypto
        assert "MEM_LEAK" in ids                                  # resource
        assert "STRLIB_BUFFER_OVERFLOW" in ids                    # control
        assert any(i.startswith(("COPY_", "ALMOST")) for i in ids)  # quality

    def test_findings_use_exact_catalog_ids(self):
        from verifier.rules.catalogs import entries
        catalog = {e["id"] for e in entries()
                   if e["_catalog"] == "defects_catalog"}
        res = scan_source(KITCHEN_SINK, file="k.c")
        for f in res["findings"]:
            assert f["id"] in catalog, f["id"]

    def test_findings_contract_and_sorting(self):
        res = scan_source(KITCHEN_SINK, file="k.c")
        for f in res["findings"]:
            assert set(f) >= {"id", "severity", "file", "line", "message"}
            assert isinstance(f["line"], int) and f["line"] >= 1
        lines = [f["line"] for f in res["findings"]]
        assert lines == sorted(lines)

    def test_findings_carry_file_label(self):
        res = scan_source(KITCHEN_SINK, file="project/mod.c")
        assert all(f["file"] == "project/mod.c" for f in res["findings"])

    def test_scan_file(self, tmp_path):
        p = tmp_path / "m.c"
        p.write_text("int f(void) { int a; return a; }\n", encoding="utf-8")
        res = scan_file(str(p))
        assert res["file"].endswith("m.c")

    def test_scan_file_missing_raises(self, tmp_path):
        with pytest.raises(FileNotFoundError):
            scan_file(str(tmp_path / "nope.c"))


class TestLedgerJoin:
    def test_summary_join_marks_scanned_rows(self):
        res = scan_source(KITCHEN_SINK, file="kitchen.c")
        joined = detection_summary(res["findings"])
        assert joined["ledger_total"] == 440
        fired = [r for r in joined["rows"] if r["fired"]]
        assert fired and all(r["status"] == "static_scanned" for r in fired)
        # engine_rte rows stay engine_rte (22 kinds)
        assert joined["by_status"].get("engine_rte", 0) >= 22
        assert joined["by_status"].get("static_scanned", 0) == len(fired)

    def test_empty_findings_no_false_static(self):
        joined = detection_summary([])
        assert joined["by_status"].get("static_scanned", 0) == 0


class TestCapabilities:
    def test_capability_report(self):
        from bugfinder_guard.capabilities import capability_report
        cap = capability_report()
        assert cap["ledger_total"] == 440
        assert cap["by_status"]["engine_rte"] >= 22
        assert cap["scanner_domains"] == 5
        assert cap["static_scanned_ids"] > 0
        assert "정직" in cap["honesty"] or "미분류" in cap["honesty"]


class TestCli:
    def test_cli_scan_json(self, tmp_path, capsys):
        from bugfinder_guard.cli import main
        p = tmp_path / "leak.c"
        p.write_text("void f(void) { char *p = malloc(8); (void)p; }\n",
                     encoding="utf-8")
        rc = main(["scan", str(p), "--format", "json"])
        assert rc == 0
        assert '"total_findings"' in capsys.readouterr().out

    def test_cli_coverage(self, capsys):
        from bugfinder_guard.cli import main
        assert main(["coverage"]) == 0
        assert '"ledger_total": 440' in capsys.readouterr().out
