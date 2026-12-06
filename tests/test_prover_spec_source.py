"""Round-9 prover_guard.spec_source tests: the three C-source static
spec-compliance scans (clang-free lightweight scanner).

  * GLOBAL_SET_AT_INITIALIZATION -- initialized-only pass, exact
    name/line violation reporting, extern/const exclusion, multi-
    declarator + array declarations, prototype/struct-body immunity,
  * SIMULINK_DESIGN_MINMAX -- all three default annotation dialects,
    nearest-declaration attribution, custom pattern injection,
    no-extern pass,
  * I2C_SMBUS_COMPLIANCE -- unchecked-return violation with exact
    line/api, used-return pass (assignment / condition / argument),
    string-literal false-positive prevention, Wire.* calls,
  * common contract -- empty source, check_id/scan/limits fields.

Offline, stdlib only.
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from prover_guard.spec_source import (
    CHECK_DESIGN_MINMAX,
    CHECK_GLOBAL_INIT,
    CHECK_I2C_SMBUS,
    check_global_set_at_initialization,
    check_i2c_smbus_compliance,
    check_simulink_design_minmax,
)


# --------------------------------------------------------------------------
# 1. GLOBAL_SET_AT_INITIALIZATION
# --------------------------------------------------------------------------

def test_global_init_initialized_only_pass():
    src = ("int count = 0;\n"
           "float gain = 1.5f;\n"
           "void step(void) { count = count + 1; }\n")
    r = check_global_set_at_initialization(src)
    assert r["check_id"] == CHECK_GLOBAL_INIT
    assert r["scan"] == "global_init"
    assert r["verdict"] == "pass"
    assert r["total_globals"] == 2
    assert r["initialized"] == 2
    assert r["uninitialized"] == []


def test_global_init_uninitialized_exact_name_line():
    src = "#include <stdio.h>\nint tick;\nint seq = 1;\n"
    r = check_global_set_at_initialization(src)
    assert r["verdict"] == "violations"
    assert r["total_globals"] == 2
    # the preprocessor line is blanked, the violation keeps its real line
    assert r["uninitialized"] == [{"name": "tick", "line": 2}]


def test_global_init_extern_and_const_excluded():
    src = ("extern int cfg_value;\n"
           "const int LIMIT = 10;\n"
           "int mode = 0;\n")
    r = check_global_set_at_initialization(src)
    # extern is not a definition, const is read-only data: neither counted
    assert r["verdict"] == "pass"
    assert r["total_globals"] == 1
    assert r["excluded_counts"]["extern"] == 1
    assert r["excluded_counts"]["const"] == 1
    assert r["uninitialized"] == []


def test_global_init_multideclarator_and_array():
    src = ("int a = 0, b;\n"
           "int buf[8];\n"
           "int init_arr[2] = {1, 2};\n")
    r = check_global_set_at_initialization(src)
    assert r["verdict"] == "violations"
    # b shares the statement with initialized a; buf is an array without
    # an explicit initializer; init_arr is initialized via {1, 2}
    assert [d["name"] for d in r["uninitialized"]] == ["b", "buf"]
    assert [d["line"] for d in r["uninitialized"]] == [1, 2]
    assert r["total_globals"] == 4


def test_global_init_prototypes_and_struct_bodies_ignored():
    src = ("int helper(int x);\n"
           "int counter = 0;\n"
           "struct State { int inner; };\n"
           "int live = 1;\n")
    r = check_global_set_at_initialization(src)
    assert r["verdict"] == "pass"
    assert r["total_globals"] == 2
    assert r["excluded_counts"]["function_or_prototype"] == 1


# --------------------------------------------------------------------------
# 2. SIMULINK_DESIGN_MINMAX
# --------------------------------------------------------------------------

def test_minmax_annotated_extern_data_pass():
    src = ("/* @design min=0 max=4095 */\n"
           "extern int sensor_raw;\n"
           "/* Design requirement 12: signal range min -40 max 120 */\n"
           "extern int actuator_cmd;\n")
    r = check_simulink_design_minmax(src)
    assert r["check_id"] == CHECK_DESIGN_MINMAX
    assert r["scan"] == "design_minmax"
    assert r["verdict"] == "pass"
    assert r["annotated"] == 2
    assert all(d["has_minmax"] for d in r["extern_data"])
    assert [d["name"] for d in r["extern_data"]] == ["sensor_raw", "actuator_cmd"]


def test_minmax_missing_annotation_violation():
    src = ("/* @design min=0 max=100 */\n"
           "extern int good;\n"
           "extern int bad;\n")
    r = check_simulink_design_minmax(src)
    assert r["verdict"] == "violations"
    # the annotation attaches to the NEAREST following declaration only:
    # one comment must not silence the neighboring extern data
    by_name = {d["name"]: d["has_minmax"] for d in r["extern_data"]}
    assert by_name == {"good": True, "bad": False}
    assert r["annotated"] == 1


def test_minmax_minmax_range_dialect():
    src = "/* minmax: -50..50 */\nextern int pressure;\n"
    r = check_simulink_design_minmax(src)
    assert r["extern_data"][0]["has_minmax"] is True
    assert r["verdict"] == "pass"


def test_minmax_custom_patterns_configurable():
    src = "/* RANGE(0, 100) */\nextern int level;\n"
    default = check_simulink_design_minmax(src)
    assert default["verdict"] == "violations"
    custom = check_simulink_design_minmax(
        src, patterns=(r"RANGE\s*\(\s*[-0-9.]+\s*,\s*[-0-9.]+\s*\)",))
    assert custom["verdict"] == "pass"
    assert custom["extern_data"][0]["has_minmax"] is True


def test_minmax_no_extern_data_pass():
    src = "int local_thing = 0;\nvoid bump(void) { local_thing = local_thing + 1; }\n"
    r = check_simulink_design_minmax(src)
    assert r["extern_data"] == []
    assert r["annotated"] == 0
    assert r["verdict"] == "pass"


# --------------------------------------------------------------------------
# 3. I2C_SMBUS_COMPLIANCE
# --------------------------------------------------------------------------

def test_i2c_unchecked_return_violation_exact_line():
    src = ("void step(int fd) {\n"
           "    i2c_smbus_write_byte(fd, 0x10);\n"
           "}\n")
    r = check_i2c_smbus_compliance(src)
    assert r["check_id"] == CHECK_I2C_SMBUS
    assert r["scan"] == "i2c_smbus"
    assert r["verdict"] == "violations"
    assert r["unchecked"] == 1
    assert r["calls"] == [{"line": 2, "api": "i2c_smbus_write_byte",
                           "return_used": False}]


def test_i2c_used_return_pass():
    src = ("int rc;\n"
           "void step(int fd) {\n"
           "    rc = i2c_smbus_write_byte(fd, 1);\n"
           "    if (i2c_smbus_write_byte(fd, 2) < 0) { rc = -1; }\n"
           "    log_transfer(i2c_smbus_write_byte(fd, 3));\n"
           "    while (i2c_smbus_read_byte(fd) < 0) { }\n"
           "}\n")
    r = check_i2c_smbus_compliance(src)
    assert r["verdict"] == "pass"
    assert r["unchecked"] == 0
    assert len(r["calls"]) == 4
    assert all(c["return_used"] for c in r["calls"])
    # assignment, condition and argument positions all carry a line number
    assert [c["line"] for c in r["calls"]] == [3, 4, 5, 6]


def test_i2c_string_literal_no_false_positive():
    src = ('void log_usage(void) {\n'
           '    printf("call i2c_smbus_write_byte(fd, 1) to send");\n'
           '}\n')
    r = check_i2c_smbus_compliance(src)
    assert r["calls"] == []
    assert r["unchecked"] == 0
    assert r["verdict"] == "pass"


def test_i2c_wire_calls():
    src = ("void tick(void) {\n"
           "    Wire.beginTransmission(0x08);\n"
           "    Wire.endTransmission();\n"
           "    if (Wire.endTransmission() != 0) { }\n"
           "}\n")
    r = check_i2c_smbus_compliance(src)
    rows = [(c["line"], c["api"], c["return_used"]) for c in r["calls"]]
    # known-void beginTransmission is not judged; bare endTransmission is a
    # violation, the same call tested in an if-condition is compliant
    assert (3, "Wire.endTransmission", False) in rows
    assert (4, "Wire.endTransmission", True) in rows
    assert len(rows) == 2
    assert r["verdict"] == "violations"
    assert r["unchecked"] == 1


def test_i2c_prototype_site_skipped():
    src = ("int i2c_smbus_write_byte(int fd, unsigned char cmd);\n"
           "void caller(int fd) {\n"
           "    i2c_smbus_write_byte(fd, 1);\n"
           "}\n")
    r = check_i2c_smbus_compliance(src)
    # only the call inside the body is judged, the prototype is skipped
    assert len(r["calls"]) == 1
    assert r["calls"][0]["return_used"] is False
    assert r["declaration_sites_skipped"] == 1
    assert r["verdict"] == "violations"


# --------------------------------------------------------------------------
# 4. common contract
# --------------------------------------------------------------------------

def test_empty_source_all_checks_pass():
    g = check_global_set_at_initialization("")
    m = check_simulink_design_minmax("")
    i = check_i2c_smbus_compliance("")
    assert g["verdict"] == "pass" and g["total_globals"] == 0
    assert m["verdict"] == "pass" and m["extern_data"] == []
    assert i["verdict"] == "pass" and i["calls"] == []
    assert all(r["verdict"] in ("pass", "violations") for r in (g, m, i))


def test_contract_fields_check_id_scan_limits():
    src = "int untouched;\n"
    r1 = check_global_set_at_initialization(src)
    r2 = check_simulink_design_minmax(src)
    r3 = check_i2c_smbus_compliance(src)
    for r, scan in ((r1, "global_init"), (r2, "design_minmax"),
                    (r3, "i2c_smbus")):
        assert r["verdict"] in ("pass", "violations")
        assert r["scan"] == scan
        assert isinstance(r["limits"], list) and r["limits"]
        assert all(isinstance(x, str) and x for x in r["limits"])
    # honesty: the shared limits are recorded in every result
    assert all(any("clang-free" in x for x in r["limits"])
               for r in (r1, r2, r3))
    assert r1["uninitialized"][0] == {"name": "untouched", "line": 1}
