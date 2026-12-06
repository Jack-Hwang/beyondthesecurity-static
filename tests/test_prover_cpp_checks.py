"""Round-12 prover_guard.cpp_checks tests: the five C++-front RTE checks
(EXCP, EXC, OOP, CPP, NNT) judged by the lightweight token scanner.

  * NNT new_delete_pairing -- leak violation, correct delete[] pass,
    new[]/delete mismatch + stray delete[] on an unallocated name,
    smart-pointer sources invisible (no '= new' path),
  * EXC exception_handling -- throw in noexcept (definite violation),
    local-try pass, throw without local try,
  * EXCP exception_propagation -- single-hop caller flagged (try-guarded
    caller immune), two-level chain with depth capped at 2,
  * OOP oop_virtual_in_ctor -- virtual call in ctor body, in dtor body,
    non-virtual call pass,
  * CPP removed_cpp_constructs -- auto_ptr/random_shuffle/bind/unary/
    binary_function tokens, dynamic exception specification (signature
    only; a body throw statement is immune), modern constructs pass,
  * common contract -- empty source pass, verdict single-valued, limits
    present and carrying the approximation notice.

Offline, stdlib only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import pytest

from prover_guard.cpp_checks import (
    REMOVED_CPP_TOKENS,
    check_cpp,
    check_exc,
    check_excp,
    check_nnt,
    check_oop,
)


# --------------------------------------------------------------------------
# 1. NNT -- new/delete pairing
# --------------------------------------------------------------------------

def test_nnt_leak_violation():
    src = ("void leak() {\n"
           "    int* p = new int(5);\n"
           "    int* q = new int[10];\n"
           "}\n")
    r = check_nnt(src)
    assert r["check_id"] == "NNT"
    assert r["scan"] == "new_delete_pairing"
    assert r["verdict"] == "violations"
    got = [(v["name"], v["kind"], v["line"]) for v in r["violations"]]
    assert ("p", "leak", 2) in got
    assert ("q", "leak", 3) in got
    assert len(r["violations"]) == 2
    assert all("detail" in v and "line" in v for v in r["violations"])


def test_nnt_array_delete_pass():
    src = ("void ok() {\n"
           "    int* buf = new int[10];\n"
           "    delete[] buf;\n"
           "    int* one = new int(3);\n"
           "    delete one;\n"
           "}\n")
    r = check_nnt(src)
    assert r["verdict"] == "pass"
    assert r["violations"] == []
    assert len(r["allocations"]) == 2
    assert len(r["deletes"]) == 2
    assert [a["is_array"] for a in r["allocations"]] == [True, False]
    assert [d["is_array"] for d in r["deletes"]] == [True, False]


def test_nnt_array_mismatch_and_stray_delete_array():
    src = ("void mixed(int* p) {\n"
           "    int* buf = new int[10];\n"
           "    delete buf;\n"      # (b) new[] freed with plain delete
           "    delete[] p;\n"      # (c) delete[] on a name with no new[]
           "}\n")
    r = check_nnt(src)
    assert r["verdict"] == "violations"
    assert len(r["violations"]) == 2
    got = {v["name"]: (v["kind"], v["line"]) for v in r["violations"]}
    assert got["buf"] == ("array_new_plain_delete", 2)
    assert got["p"] == ("delete_array_without_new_array", 4)


def test_nnt_smart_pointer_sources_invisible():
    src = ("#include <memory>\n"
           "void owner() {\n"
           "    std::unique_ptr<int> p(new int(5));\n"
           "    auto q = std::make_unique<int>(7);\n"
           "}\n")
    r = check_nnt(src)
    assert r["verdict"] == "pass"
    assert r["allocations"] == []
    assert r["violations"] == []
    # the 'new int(5)' ctor argument is seen but takes no '= new' path
    assert r["new_expressions_untracked"] == 1


# --------------------------------------------------------------------------
# 2. EXC -- local exception handling
# --------------------------------------------------------------------------

def test_exc_noexcept_throw_violation():
    src = ("int hard() noexcept {\n"
           "    throw std::runtime_error(\"x\");\n"
           "}\n")
    r = check_exc(src)
    assert r["check_id"] == "EXC"
    assert r["scan"] == "exception_handling"
    assert r["verdict"] == "violations"
    assert r["functions_scanned"] == 1
    assert r["violations"] == [{"line": 2, "function": "hard",
                                "detail": "throw in noexcept function"}]


def test_exc_local_try_pass():
    src = ("int guarded() {\n"
           "    try { risky(); } catch (...) { return 0; }\n"
           "    return 1;\n"
           "}\n")
    r = check_exc(src)
    assert r["verdict"] == "pass"
    assert r["functions_scanned"] == 1
    assert r["functions_with_try"] == 1
    assert r["violations"] == []


def test_exc_throw_without_try():
    src = ("int guarded() {\n"
           "    try { risky(); } catch (...) { return 0; }\n"
           "    return 1;\n"
           "}\n"
           "int naked() {\n"
           "    throw 42;\n"
           "}\n")
    r = check_exc(src)
    assert r["verdict"] == "violations"
    assert r["functions_scanned"] == 2
    # only the try-less thrower is flagged; the try-guarded body is not
    assert r["violations"] == [{"line": 6, "function": "naked",
                                "detail": "throw without local try"}]


# --------------------------------------------------------------------------
# 3. EXCP -- exception propagation
# --------------------------------------------------------------------------

def test_excp_single_hop_caller():
    src = ("int source() { throw 1; }\n"
           "int caller() { return source(); }\n"
           "int safe_caller() {\n"
           "    try { return source(); } catch (...) { return 0; }\n"
           "}\n")
    r = check_excp(src)
    assert r["check_id"] == "EXCP"
    assert r["scan"] == "exception_propagation"
    assert r["verdict"] == "violations"
    assert r["throwing_functions"] == ["source"]
    assert r["propagation_depth_limit"] == 2
    assert r["violations"] == [{"caller": "caller", "callee": "source",
                                "line": 2, "depth": 1,
                                "detail": "exception propagates through "
                                          "caller (approximation)"}]


def test_excp_two_level_chain():
    src = ("int source() { throw 1; }\n"
           "int middle() { return source(); }\n"
           "int top() { return middle(); }\n"
           "int main() { return top(); }\n")
    r = check_excp(src)
    assert r["verdict"] == "violations"
    got = [(v["caller"], v["callee"], v["depth"], v["line"])
           for v in r["violations"]]
    assert ("middle", "source", 1, 2) in got
    assert ("top", "middle", 2, 3) in got
    # depth is capped at 2 hops: main (a 3rd hop) is never reported
    assert all(caller != "main" for caller, _c, _d, _l in got)
    assert len(got) == 2


# --------------------------------------------------------------------------
# 4. OOP -- virtual calls in ctor/dtor bodies
# --------------------------------------------------------------------------

def test_oop_ctor_virtual_call():
    src = ("class Device {\n"
           "public:\n"
           "    Device() { init(); }\n"
           "    virtual void init();\n"
           "    void probe();\n"
           "};\n")
    r = check_oop(src)
    assert r["check_id"] == "OOP"
    assert r["scan"] == "oop_virtual_in_ctor"
    assert r["verdict"] == "violations"
    assert r["classes_scanned"] == 1
    assert r["virtual_methods_total"] == 1
    assert r["ctor_dtor_bodies_scanned"] == 1
    assert r["violations"] == [{"line": 3, "class": "Device",
                                "method": "init",
                                "detail": "virtual method 'init' called in "
                                          "constructor/destructor body"}]


def test_oop_dtor_virtual_call():
    src = ("class Device {\n"
           "public:\n"
           "    virtual void release();\n"
           "    ~Device() { release(); }\n"
           "};\n")
    r = check_oop(src)
    assert r["verdict"] == "violations"
    assert len(r["violations"]) == 1
    v = r["violations"][0]
    assert (v["line"], v["class"], v["method"]) == (4, "Device", "release")
    assert "constructor/destructor" in v["detail"]


def test_oop_nonvirtual_call_pass():
    src = ("class Device {\n"
           "public:\n"
           "    Device() { setup(); }\n"
           "    virtual void refresh();\n"
           "    void setup();\n"
           "};\n")
    r = check_oop(src)
    assert r["verdict"] == "pass"
    assert r["violations"] == []
    assert r["virtual_methods_total"] == 1  # refresh declared, not called
    assert r["ctor_dtor_bodies_scanned"] == 1


# --------------------------------------------------------------------------
# 5. CPP -- removed/deprecated C++ standard components
# --------------------------------------------------------------------------

def test_cpp_removed_tokens():
    src = ("#include <memory>\n"
           "void legacy() {\n"
           "    std::auto_ptr<int> p;\n"
           "    auto_ptr<int> q;\n"
           "    std::random_shuffle(v.begin(), v.end());\n"
           "    std::bind1st(f, 1);\n"
           "    std::bind2nd(f, 2);\n"
           "    typedef std::unary_function<int, bool> Pred;\n"
           "    typedef std::binary_function<int, int, bool> Pred2;\n"
           "}\n")
    r = check_cpp(src)
    assert r["check_id"] == "CPP"
    assert r["scan"] == "removed_cpp_constructs"
    assert r["verdict"] == "violations"
    got = [(v["line"], v["token"]) for v in r["violations"]]
    assert (3, "std::auto_ptr") in got
    assert (4, "auto_ptr<") in got
    assert (5, "std::random_shuffle") in got
    assert (6, "std::bind1st") in got
    assert (7, "std::bind2nd") in got
    assert (8, "std::unary_function") in got
    assert (9, "std::binary_function") in got
    # std::auto_ptr absorbs the overlapping auto_ptr< on the same construct
    assert len(got) == 7
    assert all(v["detail"] == "C++17에서 제거/폐기된 구성요소"
               for v in r["violations"])


def test_cpp_dynamic_exception_spec():
    src = ("void wrapper(int x) {\n"
           "    if (x) throw (x);\n"          # body throw statement: immune
           "}\n"
           "int old_api(int y) throw(std::bad_alloc);\n")
    r = check_cpp(src)
    assert r["verdict"] == "violations"
    assert len(r["violations"]) == 1
    v = r["violations"][0]
    assert (v["line"], v["token"]) == (4, "throw(")
    assert v["detail"] == "C++17에서 제거/폐기된 구성요소"
    assert r["dynamic_exception_specs"] == 1


def test_cpp_modern_constructs_pass():
    src = ("#include <memory>\n"
           "#include <algorithm>\n"
           "int fresh(int x) noexcept {\n"
           "    std::unique_ptr<int> p = std::make_unique<int>(x);\n"
           "    return *p;\n"
           "}\n")
    r = check_cpp(src)
    assert r["verdict"] == "pass"
    assert r["violations"] == []
    assert r["dynamic_exception_specs"] == 0
    assert REMOVED_CPP_TOKENS  # constant exported for review


# --------------------------------------------------------------------------
# 6. common contract
# --------------------------------------------------------------------------

CHECKERS = [
    ("NNT", check_nnt),
    ("EXC", check_exc),
    ("EXCP", check_excp),
    ("OOP", check_oop),
    ("CPP", check_cpp),
]


@pytest.mark.parametrize("check_id,checker", CHECKERS)
def test_common_contract(check_id, checker):
    for src in ("", "int f() { return 0; }\n"):
        r = checker(src)
        assert r["check_id"] == check_id
        assert r["scan"]
        assert r["verdict"] in ("pass", "violations")
        # verdict is single-valued and consistent with the violation list
        assert r["verdict"] == ("violations" if r["violations"] else "pass")
        assert r["violations"] == []
        assert isinstance(r["limits"], list) and r["limits"]
        joined = " ".join(r["limits"])
        assert "경량 스캐너 근사" in joined
        assert "전체 C++ 프론트 아님" in joined
