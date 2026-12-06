"""tests/test_bf_cpp_scan.py -- Bug Finder style C++ / throw family scanner.

Contract under test (bugfinder_guard.domains.cpp_scan):
  * CATALOG_IDS: every id exists in the defects_catalog
    (verifier.rules.catalogs.entries()) and in the ledger attribution
    (verifier.rules.defects_mapping.defects_detection_ledger cpp /
    planned_value rows + the cppx throw group);
  * scan(source, file) -> [{"id", "severity", "file", "line", "message"}]
    sorted by (line, id), one synthetic positive per catalog id, clean
    sources produce no findings, and each id stays quiet on its own
    negative shape (no fabricated findings).
"""
from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from bugfinder_guard.domains.cpp_scan import (  # noqa: E402
    CATALOG_IDS,
    RULE_MAP,
    SEVERITY,
    scan,
)
from verifier.rules.catalogs import entries  # noqa: E402


def _ids(src: str, file: str = "t.cpp") -> list:
    return [f["id"] for f in scan(src, file)]


def _findings(src: str, file: str = "t.cpp") -> list:
    return scan(src, file)


# --------------------------------------------------------------------------
# catalog / contract integrity
# --------------------------------------------------------------------------

def test_every_catalog_id_exists_in_defects_catalog():
    catalog = {e["id"] for e in entries()
               if e["_catalog"] == "defects_catalog"}
    missing = [i for i in CATALOG_IDS if i not in catalog]
    assert not missing, "ids absent from defects_catalog: %s" % missing


def test_every_catalog_id_is_ledger_cpp_planned_or_cppx():
    # 13 ids carry ledger attribution (domain cpp / planned_value); the 8
    # throw-family ids belong to the "cppx" group of bugfinder_domain_split
    import json
    from verifier.rules.defects_mapping import defects_detection_ledger
    led = defects_detection_ledger()
    ledger_ids = {r["id"] for r in led["rows"]
                  if r["status"] == "planned_value" or r["domain"] == "cpp"}
    split_path = ROOT / "bugfinder_domain_split.json"
    cppx = set(json.loads(split_path.read_text(encoding="utf-8"))["cppx"])
    assert set(CATALOG_IDS) <= (ledger_ids | cppx), \
        "ids outside ledger attribution and cppx group: %s" % \
        sorted(set(CATALOG_IDS) - (ledger_ids | cppx))
    assert ledger_ids <= set(CATALOG_IDS)
    missing_cppx = (set(CATALOG_IDS) - ledger_ids) - cppx
    assert not missing_cppx, str(missing_cppx)
    assert "BAD_NEW" not in CATALOG_IDS  # absent from the catalog: never faked


def test_rules_map_and_severity_cover_exactly_the_catalog_ids():
    assert set(RULE_MAP) == set(CATALOG_IDS)
    assert set(SEVERITY) == set(CATALOG_IDS)
    assert all(v in ("high", "medium", "low") for v in SEVERITY.values())
    assert all(isinstance(v, str) and v for v in RULE_MAP.values())


def test_finding_contract_fields():
    src = (
        "void f(int x) {\n"
        "    throw 42;\n"
        "}\n"
    )
    fs = _findings(src)
    assert fs, "expected at least one finding"
    for f in fs:
        assert {"id", "severity", "file", "line", "message"} <= set(f)
        assert f["id"] in CATALOG_IDS
        assert f["severity"] == SEVERITY[f["id"]]
        assert isinstance(f["line"], int) and f["line"] >= 1
        assert isinstance(f["message"], str) and f["message"]
    assert fs[0]["file"] == "t.cpp"
    custom = _findings(src, "device/ecu/main.cpp")
    assert all(f["file"] == "device/ecu/main.cpp" for f in custom)


def test_findings_sorted_and_no_duplicate_id_line():
    src = (
        "void f() noexcept { throw 1; }\n"
        "int g(int a, int b, int c) { int r = a & b + c; return r; }\n"
        "void h() { int* p = new int[4]; delete p; }\n"
    )
    fs = _findings(src)
    keys = [(f["line"], f["id"]) for f in fs]
    assert keys == sorted(keys)
    assert len(keys) == len(set(keys))
    ids = {f["id"] for f in fs}
    assert "NOEXCEPT_FUNCTION_THROWS" in ids
    assert "BITWISE_ARITH_MIX" in ids
    assert "BAD_DELETE" in ids


# --------------------------------------------------------------------------
# clean sources
# --------------------------------------------------------------------------

CLEAN_SOURCE = """#include <string>

class Widget {
public:
    Widget() : v_(0) {}
    int value() const { return v_; }
    void set(int n) { v_ = n; }
private:
    int v_;
};

int add_all(int a, int b) { return a + b; }

int main() {
    Widget w;
    w.set(3);
    return w.value() + add_all(1, 2);
}
"""


def test_clean_source_produces_no_findings():
    assert _findings(CLEAN_SOURCE) == []


def test_empty_and_comment_only_sources():
    assert scan("") == []
    src = (
        "// throw std::runtime_error(\"nope\");\n"
        "/* catch (...) { } */\n"
        "void q() { const char* s = \"throw 42;\"; }\n"
    )
    assert _findings(src) == []


# --------------------------------------------------------------------------
# BAD_DELETE (check_nnt delete side)
# --------------------------------------------------------------------------

def test_bad_delete_new_array_plain_delete():
    src = (
        "void ok_pair() { int* a = new int[4]; delete[] a; }\n"
        "void bad_pair() { int* p = new int[10]; delete p; }\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "BAD_DELETE"]
    assert len(fs) == 1
    assert fs[0]["line"] == 2
    # the paired case alone stays silent
    assert "BAD_DELETE" not in _ids(
        "void ok() { int* a = new int[4]; delete[] a; }")
    # leak side (new without delete) is BAD_NEW family: not emitted
    assert "BAD_DELETE" not in _ids(
        "void leak() { int* a = new int[4]; }")


def test_bad_delete_delete_array_without_new_array():
    src = "void f() { int* p = new int; delete[] p; }\n"
    fs = [f for f in _findings(src) if f["id"] == "BAD_DELETE"]
    assert len(fs) == 1


# --------------------------------------------------------------------------
# VIRTUAL_FUNC_HIDING
# --------------------------------------------------------------------------

def test_virtual_func_hiding_different_signature():
    src = (
        "class Base {\n"
        "public:\n"
        "    void send(int n);\n"
        "    void send(double x);\n"
        "};\n"
        "class Derived : public Base {\n"
        "public:\n"
        "    void send(double y);\n"
        "};\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "VIRTUAL_FUNC_HIDING"]
    assert len(fs) == 1
    assert fs[0]["line"] == 8
    # identical signature is an override, not hiding
    src2 = (
        "class Base {\n"
        "public:\n"
        "    void send(int n);\n"
        "};\n"
        "class Derived : public Base {\n"
        "public:\n"
        "    void send(int n);\n"
        "};\n"
    )
    assert "VIRTUAL_FUNC_HIDING" not in _ids(src2)


# --------------------------------------------------------------------------
# throw family
# --------------------------------------------------------------------------

def test_throw_argument_expression_throws():
    src = "void h(int x) { throw build_error(x); }\n"
    fs = [f for f in _findings(src)
          if f["id"] == "THROW_ARGUMENT_EXPRESSION_THROWS"]
    assert len(fs) == 1
    # qualified names are not call-shaped candidates
    src2 = "void h() { throw std::runtime_error(\"x\"); }\n"
    assert "THROW_ARGUMENT_EXPRESSION_THROWS" not in _ids(src2)


def test_throw_expression_calls_new_takes_precedence():
    src = "void h() { throw make_err(new Buf(8)); }\n"
    ids = _ids(src)
    assert "THROW_EXPRESSION_CALLS_NEW" in ids
    assert "THROW_ARGUMENT_EXPRESSION_THROWS" not in ids


def test_rethrow_out_of_catch():
    src = (
        "void a(int x) {\n"
        "    if (x > 0) {\n"
        "        throw;\n"
        "    }\n"
        "}\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "RETHROW_OUT_OF_CATCH"]
    assert len(fs) == 1 and fs[0]["line"] == 3
    # bare throw inside catch is THROW_FOR_GENERIC_EXCEPTION, not RETHROW
    src2 = (
        "void b() {\n"
        "    try {\n"
        "        work();\n"
        "    } catch (const Err& e) {\n"
        "        throw;\n"
        "    }\n"
        "}\n"
    )
    ids = _ids(src2)
    assert "RETHROW_OUT_OF_CATCH" not in ids
    assert "THROW_FOR_GENERIC_EXCEPTION" in ids


def test_catch_for_generic_exception():
    src = (
        "void h() {\n"
        "    try {\n"
        "        run();\n"
        "    } catch (...) {\n"
        "    }\n"
        "}\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "CATCH_FOR_GENERIC_EXCEPTION"]
    assert len(fs) == 1
    src2 = (
        "void h() {\n"
        "    try {\n"
        "        run();\n"
        "    } catch (const Err& e) {\n"
        "    }\n"
        "}\n"
    )
    assert "CATCH_FOR_GENERIC_EXCEPTION" not in _ids(src2)


def test_throw_for_generic_exception_shapes():
    src = (
        "void k() { throw 42; }\n"
        "void m() { throw int(); }\n"
        "void s() { throw \"oops\"; }\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "THROW_FOR_GENERIC_EXCEPTION"]
    assert len(fs) == 3
    # user-defined exception type stays silent for this rule
    src2 = "void ok() { throw MyErr(\"x\"); }\n"
    assert "THROW_FOR_GENERIC_EXCEPTION" not in _ids(src2)


def test_noexcept_function_throws():
    src = (
        "void strict() noexcept { cleanup(); throw std::logic_error(\"x\"); }\n"
        "void loose() { cleanup(); throw std::logic_error(\"x\"); }\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "NOEXCEPT_FUNCTION_THROWS"]
    assert len(fs) == 1 and fs[0]["line"] == 1


# --------------------------------------------------------------------------
# destructor / swap / move throw family
# --------------------------------------------------------------------------

DTOR_SOURCE = """int teardown(int fd) {
    if (fd < 0) {
        throw std::runtime_error("bad fd");
    }
    return 0;
}

class Conn {
public:
    ~Conn() { teardown(fd); }
private:
    int fd;
};

class Guard {
public:
    ~Guard() { throw std::runtime_error("x"); }
};
"""


def test_dtor_may_throw_and_destructor_may_throw():
    ids = _ids(DTOR_SOURCE)
    assert "DTOR_MAY_THROW" in ids          # indirect: calls same-file thrower
    assert "DESTRUCTOR_MAY_THROW" in ids    # direct throw in dtor body
    dtor = [f for f in _findings(DTOR_SOURCE) if f["id"] == "DTOR_MAY_THROW"]
    assert len(dtor) == 1 and dtor[0]["line"] == 10
    destr = [f for f in _findings(DTOR_SOURCE)
             if f["id"] == "DESTRUCTOR_MAY_THROW"]
    assert len(destr) == 1 and destr[0]["line"] == 17


def test_dtor_clean_no_findings():
    src = (
        "class Safe {\n"
        "public:\n"
        "    ~Safe() { log_close(); }\n"
        "};\n"
        "void log_close() { }\n"
    )
    fs = _findings(src)
    assert not [f for f in fs if f["id"] in
                ("DTOR_MAY_THROW", "DESTRUCTOR_MAY_THROW")]


def test_swap_may_throw():
    src = (
        "class Cfg {};\n"
        "void swap(Cfg& a, Cfg& b) { throw std::runtime_error(\"no\"); }\n"
    )
    ids = _ids(src)
    assert "SWAP_MAY_THROW" in ids
    src2 = (
        "class Cfg {};\n"
        "void swap(Cfg& a, Cfg& b) { Cfg t = a; a = b; b = t; }\n"
    )
    assert "SWAP_MAY_THROW" not in _ids(src2)


def test_move_operation_may_throw():
    src = (
        "class Buf {\n"
        "public:\n"
        "    Buf(Buf&& other) : p_(other.p_) {\n"
        "        other.p_ = nullptr;\n"
        "        throw std::runtime_error(\"x\");\n"
        "    }\n"
        "private:\n"
        "    char* p_;\n"
        "};\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "MOVE_OPERATION_MAY_THROW"]
    assert len(fs) == 1
    # noexcept move ctor without throw stays silent
    src2 = (
        "class Buf {\n"
        "public:\n"
        "    Buf(Buf&& other) noexcept : p_(other.p_) { other.p_ = nullptr; }\n"
        "private:\n"
        "    char* p_;\n"
        "};\n"
    )
    assert "MOVE_OPERATION_MAY_THROW" not in _ids(src2)


def test_move_assignment_may_throw_reports_call_site_line():
    src = (
        "class Buf {\n"
        "public:\n"
        "    Buf& operator=(Buf&& other) {\n"
        "        p_ = other.p_;\n"
        "        other.p_ = nullptr;\n"
        "        throw std::runtime_error(\"x\");\n"
        "        return *this;\n"
        "    }\n"
        "private:\n"
        "    char* p_;\n"
        "};\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "MOVE_OPERATION_MAY_THROW"]
    assert len(fs) == 1 and fs[0]["line"] == 6


# --------------------------------------------------------------------------
# MISSING_BASE_ASSIGN_OP_CALL
# --------------------------------------------------------------------------

def test_missing_base_assign_op_call():
    src = (
        "class BaseA { public: int v; };\n"
        "class Der : public BaseA {\n"
        "public:\n"
        "    Der& operator=(const Der& o) { w = o.w; return *this; }\n"
        "    int w;\n"
        "};\n"
        "class Der2 : public BaseA {\n"
        "public:\n"
        "    Der2& operator=(const Der2& o) {\n"
        "        BaseA::operator=(o);\n"
        "        w = o.w;\n"
        "        return *this;\n"
        "    }\n"
        "    int w;\n"
        "};\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "MISSING_BASE_ASSIGN_OP_CALL"]
    assert len(fs) == 1
    assert fs[0]["line"] == 4


# --------------------------------------------------------------------------
# ENUM_BASE_TYPE_TOO_LARGE / EMPTY_DESTRUCTOR_DEFINED
# --------------------------------------------------------------------------

def test_enum_base_type_too_large():
    src = (
        "enum Big : unsigned long long { B1, B2 };\n"
        "enum class Wide : std::uint64_t { W1 };\n"
        "enum Small : int { S1, S2 };\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "ENUM_BASE_TYPE_TOO_LARGE"]
    assert len(fs) == 2
    assert "Small" not in "".join(f["message"] for f in fs)


def test_empty_destructor_defined():
    src = (
        "class R1 { public: ~R1() {} };\n"
        "class R2 { public: ~R2() { release(); } };\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "EMPTY_DESTRUCTOR_DEFINED"]
    assert len(fs) == 1 and fs[0]["line"] == 1


# --------------------------------------------------------------------------
# BITWISE_ARITH_MIX (C precedence-table segment scan)
# --------------------------------------------------------------------------

def test_bitwise_arith_mix():
    src = (
        "int mix1(int a, int b, int c) { int r = a & b + c; return r; }\n"
        "int ok1(int a, int b, int c) { int r = a & (b + c); return r; }\n"
        "int mix2(int a, int b, int c) { int r = a + b | c; return r; }\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "BITWISE_ARITH_MIX"]
    lines = sorted(f["line"] for f in fs)
    assert lines == [1, 3]


def test_bitwise_arith_mix_array_index_segment():
    src = (
        "int pick(int* t, int x) {\n"
        "    return t[x & 3 + 1];\n"
        "}\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "BITWISE_ARITH_MIX"]
    assert len(fs) == 1 and fs[0]["line"] == 2


def test_bitwise_only_and_arith_only_stay_silent():
    src = (
        "int bits(int a, int m) { return a & m; }\n"
        "int arith(int a, int b) { return a + b; }\n"
    )
    assert "BITWISE_ARITH_MIX" not in _ids(src)


# --------------------------------------------------------------------------
# CRITICAL_DATA_MEMBER_DECLARED_PUBLIC
# --------------------------------------------------------------------------

def test_critical_data_member_public():
    src = (
        "class Session {\n"
        "public:\n"
        "    std::string api_key;\n"
        "    std::string user;\n"
        "    bool check();\n"
        "private:\n"
        "    std::string password;\n"
        "};\n"
    )
    fs = [f for f in _findings(src)
          if f["id"] == "CRITICAL_DATA_MEMBER_DECLARED_PUBLIC"]
    assert len(fs) == 1
    assert fs[0]["line"] == 3
    assert "api_key" in fs[0]["message"]


def test_critical_data_private_section_stays_silent():
    src = (
        "class Vault {\n"
        "private:\n"
        "    std::string secret;\n"
        "};\n"
    )
    fs = [f for f in _findings(src)
          if f["id"] == "CRITICAL_DATA_MEMBER_DECLARED_PUBLIC"]
    assert fs == []


# --------------------------------------------------------------------------
# CLONE
# --------------------------------------------------------------------------

def test_clone_duplicate_shape_bodies():
    src = (
        "int add1(int a, int b) { int s = a + b; int t = s * 2; return t + s; }\n"
        "int add2(int x, int y) { int s = x + y; int t = s * 2; return t + s; }\n"
        "int sub3(int a, int b) { return a - b; }\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "CLONE"]
    assert len(fs) == 1
    assert fs[0]["line"] == 2
    # structurally different bodies stay silent
    src2 = (
        "int add1(int a, int b) { int s = a + b; int t = s * 2; return t + s; }\n"
        "int sub2(int x, int y) { int s = x - y; int t = s / 2; return t - s; }\n"
    )
    assert "CLONE" not in _ids(src2)


# --------------------------------------------------------------------------
# const family
# --------------------------------------------------------------------------

def test_const_return_value_scalar_only():
    src = (
        "const int answer() { return 42; }\n"
        "const char* name_of() { return \"n\"; }\n"
        "const Cfg& config() { return g_cfg; }\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "CONST_RETURN_VALUE"]
    assert len(fs) == 1
    assert fs[0]["line"] == 1
    assert "answer" in fs[0]["message"]


def test_const_parameter_value_scalar_only():
    src = (
        "int eval(const int base, const Cfg& c, const char* label, int plain) {\n"
        "    return base + plain;\n"
        "}\n"
    )
    fs = [f for f in _findings(src) if f["id"] == "CONST_PARAMETER_VALUE"]
    assert len(fs) == 1
    assert "base" in fs[0]["message"]


def test_const_rvalue_reference_parameter():
    src = (
        "void sink(const std::string&& payload) { keep(payload); }\n"
        "void fine(const std::string& shared) { keep(shared); }\n"
    )
    fs = [f for f in _findings(src)
          if f["id"] == "CONST_RVALUE_REFERENCE_PARAMETER"]
    assert len(fs) == 1
    assert fs[0]["line"] == 1
