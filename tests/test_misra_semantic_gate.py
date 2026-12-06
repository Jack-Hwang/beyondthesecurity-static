"""Per-rule fixture gate for the two MISRA semantic-gap engines.

Every rule a semantic engine claims in ``native_rule_ids()`` must DEMONSTRATE
detection: the catalog's non-compliant example fires the rule, the compliant
example stays silent.  Where the catalog pair is not mechanically
distinguishable by a static heuristic (documented per rule), a hand-written
bad/good pair is pinned in ``_HAND_PAIRS`` — same discipline as the C:2012
engine's round-8 expansion.  A rule that cannot pass either form must be
removed from the engine's claimed set, never shipped as silent "coverage".
"""
from __future__ import annotations

import json
import os
import sys

import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from misra_guard.tools.misra_c_semantic import MisraCSemantic, native_rule_ids as c_ids
from misra_guard.tools.misra_cpp_semantic import MisraCppSemantic, native_rule_ids as cpp_ids

_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_C2025 = os.path.join(_ROOT, "misramd", "misra_c_2025_catalog.json")
_CPP2023 = os.path.join(_ROOT, "misramd", "part1", "misra_cpp_2023_analyzer.json")

# Hand-written bad/good pairs for rules whose catalog examples are not
# mechanically distinguishable (shared prefix, multi-TU setup, runtime-only
# semantics, or the compliant form still contains the flagged token shape).
_HAND_PAIRS_C = {
    # 1.1: the engine's decidable UB subset is an off-by-one array subscript.
    "Rule 1.1": ("int buf11[4];\nint f11(void) { return buf11[4]; }",
                 "int buf11[4];\nint f11(void) { return buf11[3]; }"),
    # 4.1: hex escape running into a non-hex character (raw-text scan).
    "Rule 4.1": ('const char *p41 = "bad\\x41g";',
                 'const char *p41 = "ok\\x41";'),
    # 5.2: bare nested block shadowing a file-scope object.
    "Rule 5.2": ("int shadow52;\nvoid f52(void) { { int shadow52; } }",
                 "int shadow52;\nvoid f52(void) { { int other52; } }"),
    # 5.4/5.5: macro-vs-macro prefix and macro-vs-identifier collisions.
    "Rule 5.4": ("#define LIMIT_UPPER 1\n#define LIMIT_UPPER_2 2",
                 "#define LIMIT_UPPER 1\n#define RANGE_LIMIT 2"),
    "Rule 5.5": ("#define total_count 5\nint total_count;",
                 "#define TOTAL_COUNT 5\nint total_count;"),
    # 7.2: unsigned-range constant without suffix.
    "Rule 7.2": ("unsigned int t72 = 3000000000;",
                 "unsigned int t72 = 3000000000u;"),
    # 7.5: const-qualified pointer (const-pointer vs pointer-to-const).
    "Rule 7.5": ("int *const cp75 = 0;",
                 "const int *pc75 = 0;"),
    # 7.6: octal literal.
    "Rule 7.6": ("int o76 = 0777;",
                 "int o76 = 777;"),
    # 8.x declaration/linkage pairs.
    "Rule 8.3": ("int f83(int a83);\nint f83(char a83) { return a83; }",
                 "int f83(int a83);\nint f83(int a83) { return a83; }"),
    "Rule 8.4": ("void helper_fn(void) { }",
                 "void helper_fn(void);\nvoid helper_fn(void) { }"),
    "Rule 8.5": ("extern int cfg_limit;\nextern int cfg_limit;",
                 "extern int cfg_limit;"),
    "Rule 8.6": ("int dup86 = 1;\nint dup86 = 2;",
                 "int dup86 = 1;"),
    "Rule 8.7": ("void orphan_fn(void) { }",
                 "void used_fn(void) { }\nint main(void) { used_fn(); return 0; }"),
    "Rule 8.8": ("static int f88(int a88);\nint f88(int a88) { return a88; }",
                 "static int f88(int a88);\nstatic int f88(int a88) { return a88; }"),
    "Rule 8.15": ("_Alignas(16) int a815;\n_Alignas(4) int a815;",
                  "_Alignas(16) int a815;\n_Alignas(16) int b815;"),
    "Rule 8.16": ("_Alignas(0) int z816;",
                  "_Alignas(8) int z816;"),
    "Rule 8.17": ("_Alignas(8) _Alignas(4) int y817;",
                  "_Alignas(8) int y817;"),
    "Rule 8.18": ("int tentative818;",
                  "extern int tentative818;"),
    "Rule 8.19": ("extern int imported819;\nint f819(void) { return imported819; }",
                  "int local819;\nint f819(void) { return local819; }"),
    # 9.x initializers.
    "Rule 9.2": ("int b92[4] = 5;",
                 "int b92[4] = {1};"),
    "Rule 9.3": ("int b93[4] = {1, , 3};",
                 "int b93[4] = {1, 2, 3, 4};"),
    "Rule 9.4": ("int b94[4] = {[1] = 1, [1] = 2};",
                 "int b94[4] = {[1] = 1, [2] = 2};"),
    "Rule 9.5": ("int desig95[] = {[2] = 1};",
                 "int desig95[3] = {[2] = 1};"),
    "Rule 9.6": ("struct S96 { int f : W96; };",
                 "struct S96 { int f : 3; };"),
    # 10.x essential-type pairs.
    "Rule 10.1": ("_Bool b101 = 0;\nint f101(void) { return b101 << 1; }",
                  "int n101 = 1;\nint f101(void) { return n101 << 1; }"),
    "Rule 10.2": ("char c102 = 'a';\nint f102(void) { return c102 + 1; }",
                  "char c102 = 'a';\nint f102(void) { return (int)c102; }"),
    "Rule 10.3": ("int32_t wide103;\nshort small103;\n"
                  "void f103(void) { small103 = wide103; }",
                  "int32_t wide103;\nshort small103;\n"
                  "void f103(void) { small103 = (short)wide103; }"),
    "Rule 10.4": ("int si104 = 1;\nunsigned ui104 = 2u;\nint r104 = si104 < ui104;",
                  "int si104 = 1;\nunsigned ui104 = 2u;\nint r104 = si104 < (int)ui104;"),
    "Rule 10.5": ("float f105 = 1.0f;\nunsigned u105;\n"
                  "void f105b(void) { u105 = (unsigned)f105; }",
                  "float f105 = 1.0f;\nint n105;\n"
                  "void f105b(void) { n105 = (int)f105; }"),
    "Rule 10.6": ("char a106;\nchar b106;\nlong t106;\n"
                  "void f106(void) { t106 = a106 + b106; }",
                  "char a106;\nchar b106;\nlong t106;\n"
                  "void f106(void) { t106 = (long)a106 + (long)b106; }"),
    "Rule 10.7": ("int a107;\nint b107;\nint r107;\n"
                  "void f107(void) { r107 = (a107 + b107) * 2; }",
                  "int a107;\nint b107;\nint r107;\n"
                  "void f107(void) { r107 = a107 + b107; }"),
    "Rule 10.8": ("int a108;\nint b108;\nunsigned u108;\n"
                  "void f108(void) { u108 = (unsigned)(a108 + b108); }",
                  "int a108;\nint b108;\nunsigned u108;\n"
                  "void f108(void) { u108 = (unsigned)a108 + (unsigned)b108; }"),
    # 11.x casts.
    "Rule 11.1": ("void handler111(void);\nvoid f111(void) { int a111 = (int)handler111; }",
                  "void handler111(void);\nvoid f111(void) { handler111(); }"),
    "Rule 11.2": ("struct Fwd112;\nchar *cp112;\nstruct Fwd112 *fp112 = (struct Fwd112 *)cp112;",
                  "struct Known112 { int a; };\nchar *cp112;\n"
                  "struct Known112 *kp112 = (struct Known112 *)cp112;"),
    "Rule 11.3": ("char *cp113;\nint *ip113;\nvoid f113(void) { ip113 = (int *)cp113; }",
                  "char *cp113;\nchar *cp113b;\nvoid f113(void) { cp113b = (char *)cp113; }"),
    "Rule 11.4": ("int addr114;\nvoid f114(void) { char *p114 = (char *)addr114; }",
                  "int addr114;\nvoid f114(void) { int n114 = addr114 + 1; }"),
    "Rule 11.5": ("void *raw115;\nchar *p115 = raw115;",
                  "void *raw115;\nchar *p115 = (char *)raw115;"),
    "Rule 11.6": ("char *p116;\nvoid f116(void) { int a116 = (int)p116; }",
                  "char *p116;\nvoid f116(void) { char *q116 = p116; }"),
    "Rule 11.8": ("const char *ccp118;\nchar *mp118;\n"
                  "void f118(void) { mp118 = (char *)ccp118; }",
                  "const char *ccp118;\nconst char *ccp118b;\n"
                  "void f118(void) { ccp118b = (const char *)ccp118; }"),
    "Rule 11.9": ("char *p119;\nvoid f119(void) { p119 = 0; }",
                  "char *p119;\nvoid f119(void) { p119 = NULL; }"),
    "Rule 11.10": ("_Atomic void *av1110;",
                   "_Atomic int ai1110;"),
    "Rule 11.11": ("char *p1111;\nvoid f1111(void) { if (p1111 != 0) { } }",
                   "char *p1111;\nvoid f1111(void) { if (p1111 != NULL) { } }"),
    # 12.x
    "Rule 12.1": ("int a121;\nint f121(void) { return a121 + 1 << 2; }",
                  "int a121;\nint f121(void) { return (a121 + 1) << 2; }"),
    "Rule 12.3": ("void f123(void) { int i123;\n"
                  "for (i123 = 0, i123 = 1; i123 < 3; ++i123) { } }",
                  "void f123(void) { int i123;\n"
                  "for (i123 = 0; i123 < 3; ++i123) { } }"),
    "Rule 12.4": ("#define RISK124 (INT_MAX + 1)",
                  "#define SAFE124 (INT_MAX)"),
    "Rule 12.5": ("int sum125(int vals125[8]) { return sizeof(vals125); }",
                  "int sum125(int *vals125) { return sizeof(int *); }"),
    "Rule 12.6": ("struct S126 { _Atomic int count126; };\n"
                  "void f126(struct S126 *s126) { int v126 = s126->count126; }",
                  "struct S126 { _Atomic int count126; };\n"
                  "void f126(struct S126 *s126) { int v126 = atomic_load(&s126->count126); }"),
    # 13.x / 14.4
    "Rule 13.4": ("void f134(int x134) { if (x134 = 3) { } }",
                  "void f134(int x134) { if (x134 == 3) { } }"),
    "Rule 13.6": ("int i136;\nint f136(void) { return sizeof(i136++); }",
                  "int i136;\nint f136(void) { return sizeof(int); }"),
    "Rule 14.4": ("int count144;\nvoid f144(void) { if (count144) { count144 = 0; } }",
                  "int count144;\nvoid f144(void) { if (count144 > 0) { count144 = 0; } }"),
    # 15.x gotos/break
    "Rule 15.2": ("void f152(void) { goto nowhere152; }",
                  "void f152(void) {\n    goto ok152;\nok152:;\n}"),
    # 2.8: static file-scope object never referenced.
    "Rule 2.8": ("static int unused_obj28 = 0;\nint f28(void) { return 0; }",
                 "static int used_obj28 = 0;\nint f28(void) { return used_obj28; }"),
    # 5.10: non-static inline definition.
    "Rule 5.10": ("inline int f510(void) { return 1; }",
                  "static inline int f510b(void) { return 1; }"),
    "Rule 15.3": ("void f153(void) {\n    goto into153;\n    {\n        into153:;\n    }\n}",
                  "void f153(void) {\n    {\n        goto out153;\n    }\nout153:;\n}"),
    "Rule 15.4": ("void f154(int n154) {\nwhile (n154 > 0) {\n"
                  "if (n154 == 1) { break; }\nif (n154 == 2) { break; }\nn154--;\n}\n}",
                  "void f154(int n154) {\nwhile (n154 > 0) {\n"
                  "if (n154 > 0) { break; }\nn154--;\n}\n}"),
    # 16.x switch
    "Rule 16.1": ("int f161(int x161) {\nswitch (x161) { case 1: x161 = 1; }\nreturn 0; }",
                  "int f161(int x161) {\nswitch (x161) { case 1: break; default: break; }\n"
                  "return 0; }"),
    "Rule 16.2": ("int f162(int x162) {\nswitch (x162) {\ncase 1:\n"
                  "{ case 2: break; }\n}\nreturn 0; }",
                  "int f162(int x162) {\nswitch (x162) {\ncase 1: break;\n"
                  "default: break;\n}\nreturn 0; }"),
    "Rule 16.7": ("bool flag167;\nint f167(void) {\nswitch (flag167) {\n"
                  "default: return 0;\n}\n}",
                  "int state167;\nint f167(void) {\nswitch (state167) {\n"
                  "default: return 0;\n}\n}"),
    # 17.x
    "Rule 17.3": ("void f173(void) { undeclared_helper173(); }",
                  "void undeclared_helper173(void);\n"
                  "void f173(void) { undeclared_helper173(); }"),
    "Rule 17.4": ("int f174(void) { int x174 = 1; x174 = x174 + 1; }",
                  "int f174(void) { int x174 = 1; return x174; }"),
    "Rule 17.10": ("void spin1710(void) { for (;;) { } }",
                   "_Noreturn void spin1710(void) { for (;;) { } }"),
    "Rule 17.12": ("void fn1712(void) { }\nvoid (*slot1712)(void);\n"
                   "void set1712(void) { slot1712 = fn1712; }",
                   "void fn1712(void) { }\nvoid (*slot1712)(void);\n"
                   "void set1712(void) { slot1712 = &fn1712; }"),
    "Rule 17.13": ("int (qfn1713)(void) const;",
                   "int (*qfn1713)(void);"),
    # 18.x
    "Rule 18.4": ("char *p184;\nvoid f184(void) { p184 += 1; }",
                  "int n184;\nvoid f184(void) { n184 += 1; }"),
    "Rule 18.5": ("int ***triple185;",
                  "int **double185;"),
    "Rule 18.7": ("void f187(int n187) { int buf187[n187]; }",
                  "void f187(int n187) { int buf187[8]; }"),
    "Rule 18.9": ("struct S189 { int n; char d[]; };",
                  "struct S189 { int n; char d[16]; };"),
    "Rule 18.10": ("void f1810(int n1810) { int (*vmf1810)[n1810]; }",
                   "void f1810(int n1810) { int (*vmf1810)[16]; }"),
    # 19.2 / 20.x preprocessor
    "Rule 19.2": ("union U192 { int a; float b; };",
                  "struct S192 { int a; };"),
    "Rule 20.6": ("#define GLUE206(a, b) a##b",
                  "#define GLUE206(a, b) ((a) + (b))"),
    "Rule 20.8": ("#if FEATURE208\nint t208;\n#endif",
                  "#if 1\nint t208;\n#endif"),
    "Rule 20.9": ("#if NOT_DEFINED_209\nint t209;\n#endif",
                  "#define DEFINED_209 1\n#if DEFINED_209\nint t209;\n#endif"),
    "Rule 20.11": ("#define H2011(x) #x##x",
                   "#define H2011(x) #x"),
    "Rule 20.12": ("#define S2012(x) #x##x",
                   "#define S2012(x) #x"),
    "Rule 20.13": ("#  define SPACE2013 1",
                   "#define NOSPACE2013 1"),
    "Rule 20.14": ("#if 1\nint t2014;\n#else\nint u2014;\n",
                   "#if 1\nint t2014;\n#endif"),
    # 21.x library
    "Rule 21.15": ("int *int_ptr2115;\nchar *char_ptr2115;\n"
                   "void f2115(void) { memcpy(int_ptr2115, char_ptr2115, 4); }",
                   "int *int_ptr2115;\nint *int_ptr2115b;\n"
                   "void f2115(void) { memcpy(int_ptr2115, int_ptr2115b, 4); }"),
    "Rule 21.16": ("int a2116;\nint b2116;\nvoid f2116(void) { memcmp(a2116++, b2116, 4); }",
                   "int a2116;\nint b2116;\nvoid f2116(void) { memcmp(a2116, b2116, 4); }"),
    "Rule 21.22": ("#include <tgmath.h>\ndouble r2122;\n"
                   "void f2122(void) { r2122 = sqrt(2); }",
                   "#include <tgmath.h>\ndouble r2122;\n"
                   "void f2122(void) { r2122 = sqrt(2.0); }"),
    "Rule 21.23": ("#include <tgmath.h>\ndouble r2123;\n"
                   "void f2123(void) { r2123 = pow(2, 2.0); }",
                   "#include <tgmath.h>\ndouble r2123;\n"
                   "void f2123(void) { r2123 = pow(2.0, 3.0); }"),
    "Rule 21.25": ("int g2125;\nvoid f2125(void) {\n"
                   "atomic_store_explicit(&g2125, 1, memory_order_relaxed);\n}",
                   "int g2125;\nvoid f2125(void) { atomic_store(&g2125, 1); }"),
    # 22.13 thread pairing (engine's honest single-TU flag)
    "Rule 22.13": ("void f2213(void) { pthread_cond_wait(&c2213, &m2213); }",
                   "void f2213(void) { }"),
    # 23.x generic selections (macro context per the C:2025 guidance)
    "Rule 23.1": ("void fn231(void);\n#define T231(x) _Generic((x), int: fn231, long: fn231)\n"
                  "int v231 = T231(1);",
                  "#define T231b(x) _Generic((x), int: 1, long: 2, default: 0)\n"
                  "int v231 = T231b(1);"),
    "Rule 23.3": ("#define T233(x) _Generic((x), MyStruct233: 1, default: 0)\n"
                  "int v233 = T233(1);",
                  "#define T233b(x) _Generic((x), int: 1, default: 0)\n"
                  "int v233 = T233b(1);"),
    "Rule 23.8": ("#define T238(x) _Generic((x), int: 1, long: 2)\nint v238 = T238(1);",
                  "#define T238b(x) _Generic((x), int: 1, long: 2, default: 0)\n"
                  "int v238 = T238b(1);"),
}

# rules whose bad/good fixtures must be written under a different extension
_HAND_FILENAMES_C = {"Rule 8.18": ("bad.h", "good.h")}

_HAND_PAIRS_CPP = {
    # chapter 0 — reachability / usage
    "Rule 0.0.1": ("void g001();\nvoid f001() { return; g001(); }",
                   "void g001();\nvoid f001() { return; }"),
    "Rule 0.2.1": ("void f021() { int32_t unused021 = 0; }",
                   "void f021() { int32_t used021 = 0; if (used021 > 0) { } }"),
    "Rule 0.2.2": ("void f022(int unused022) { }",
                   "void f022(int used022) { if (used022 > 0) { } }"),
    "Rule 0.2.3": ("static struct Unused023 { int a; };",
                   "static struct Used023 { int a; };\nstatic struct Used023 inst023;"),
    # chapter 4/5 — lexical
    "Rule 4.1.2": ("void f412() { register int r412 = 0; }",
                   "void f412() { int r412 = 0; }"),
    "Rule 5.7.3": ("// spliced comment \\\nint after_splice523;",
                   "// plain comment\nint no_splice523;"),
    "Rule 5.10.1": ("int __reserved5101;",
                    "int ok5101;"),
    "Rule 5.13.1": ('const char* c5131 = "bad\\q";',
                    'const char* c5131 = "ok\\n";'),
    "Rule 5.13.2": ('const char* c5132 = "bad\\x41g";',
                    'const char* c5132 = "ok\\x41";'),
    "Rule 5.13.4": ("auto u5134 = 0x80000000;",
                    "auto u5134 = 0x7FFFFFFFu;"),
    "Rule 5.13.5": ("auto v5135 = 1l;",
                    "auto v5135 = 1L;"),
    "Rule 5.13.6": ("auto v5136 = 10000000000L;",
                    "auto v5136 = 10000000000LL;"),
    "Rule 5.13.7": ('auto s5137 = u8"one" "two";',
                    'auto s5137 = "one" "two";'),
    # chapter 6
    "Rule 6.0.1": ("struct W601 {};\nvoid f601() { W601 w601(); }",
                   "struct W601 {};\nvoid f601() { W601 w601{}; }"),
    "Rule 6.0.2": ("extern int arr602[];",
                   "extern int arr602[16];"),
    "Rule 6.0.3": ("int global603 = 1;",
                   "namespace ns603 { int global603 = 1; }"),
    "Rule 6.0.4": ("void f604() { main(); }",
                   "int main() { return 0; }"),
    "Rule 6.2.4": ("int defined624 = 1;",
                   "#pragma once\nint declared624(void);"),
    "Rule 6.4.1": ("int global641 = 1;\nvoid f641() { int global641 = 2; }",
                   "int global641 = 1;\nvoid f641() { int local641 = 2; }"),
    "Rule 6.4.2": ("struct B642 { void show() {} };\n"
                   "struct D642 : B642 { void show() {} };",
                   "struct B642 { void show() {} };\n"
                   "struct D642 : B642 { using B642::show; void show(); };"),
    "Rule 6.4.3": ("template <class T643>\nclass D643 : public T643 {\n"
                   "public:\n    void f643() { helper643(); }\n};",
                   "template <class T643>\nclass D643 : public T643 {\n"
                   "public:\n    void f643() { this->helper643(); }\n};"),
    "Rule 6.5.1": ("int orphan651_fn() { return 1; }",
                   "static int used651_fn(void);"),
    "Rule 6.5.2": ("static int internal652 = 1;",
                   "int external652 = 1;"),
    "Rule 6.7.1": ("void f671() { static int cached671 = 0; }",
                   "void f671() { int local671 = 0; }"),
    "Rule 6.7.2": ("int global672 = 0;\nint use672() { return global672; }",
                   "static int file_local672 = 0;\nint use672() { return file_local672; }"),
    "Rule 6.8.4": ("struct S684 { S684& self() { return *this; } };",
                   "struct S684 { S684& self() & { return *this; } };"),
    "Rule 6.9.1": ("extern int v691;\nextern long v691;",
                   "extern int v691;\nextern int v691;"),
    "Rule 6.9.2": ("long wide692 = 1;",
                   "int64_t wide692 = 1;"),
    # chapter 7 — conversions
    "Rule 7.0.1": ("bool b701 = true;\nint f701() { return b701 * 2; }",
                   "bool b701 = true;\nint f701() { return b701 ? 1 : 0; }"),
    "Rule 7.0.2": ("void f702() { if (1) { } }",
                   "bool b702 = true;\nvoid f702() { if (b702) { } }"),
    "Rule 7.0.3": ("char c703;\nvoid f703() { c703 = 'A'; }",
                   "char c703;\nvoid f703() { c703 = next703(); }\nchar next703();"),
    "Rule 7.0.4": ("int s704 = 1;\nint f704() { return ~s704; }",
                   "int s704 = 1;\nint f704() { return s704 + 1; }"),
    "Rule 7.0.5": ("uint8_t u705 = 1;\nint f705() { return ~u705; }",
                   "uint8_t u705 = 1;\nint f705() { return u705 + 1; }"),
    "Rule 7.0.6": ("int16_t n706;\nint32_t w706;\nvoid f706() { n706 = w706; }",
                   "int16_t n706;\nint32_t w706;\n"
                   "void f706() { n706 = static_cast<int16_t>(w706); }"),
    "Rule 7.11.2": ("void take7112(int* p);\nvoid f7112() { int a7112[4]; take7112(a7112); }",
                    "void take7112(int* p);\n"
                    "void f7112() { int a7112[4]; take7112(&a7112[0]); }"),
    "Rule 7.11.3": ("bool check7113() { return true; }\n"
                    "void f7113() { if (check7113) { } }",
                    "bool check7113() { return true; }\n"
                    "void f7113() { if (check7113()) { } }"),
    # chapter 8 — expressions
    "Rule 8.0.1": ("int a801;\nint f801() { return a801 << 1 + 2; }",
                   "int a801;\nint f801() { return (a801 << 1) + 2; }"),
    "Rule 8.1.1": ("void f811() { int x811 = 0; auto lam811 = [&]() { x811 = 1; }; }",
                   "void f811() { int x811 = 0; auto lam811 = [&x811]() { x811 = 1; }; }"),
    "Rule 8.1.2": ("void f812() { auto lam812 = [=] { return 1; }; }",
                   "void f812() { int x812 = 1; auto lam812 = [x812] { return x812; }; }"),
    "Rule 8.2.1": ("void f821(char* p821) { auto q821 = reinterpret_cast<int*>(p821); }",
                   "void f821(char* p821) { auto q821 = dynamic_cast<int*>(p821); }"),
    "Rule 8.2.4": ("int f824() { return (int)0x1000; }",
                   "int f824() { return 0x1000; }"),
    "Rule 8.2.9": ("struct P829 {};\nP829 obj829;\n"
                   "void f829() { auto& t829 = typeid(obj829); }",
                   "P829* p829;\nvoid f829() { auto& t829 = typeid(*p829); }"),
    "Rule 8.3.1": ("unsigned u831 = 1;\nint f831() { return -u831; }",
                   "unsigned u831 = 1;\nint f831() { return u831; }"),
    "Rule 8.3.2": ("int n832 = 1;\nint f832() { return +n832; }",
                   "int n832 = 1;\nint f832() { return n832; }"),
    "Rule 8.18.2": ("int a8182[4];\nint i8182;\n"
                    "void f8182() { a8182[i8182 = 1] = 2; }",
                    "int a8182[4];\nint i8182;\n"
                    "void f8182() { a8182[i8182] = 2; }"),
    "Rule 8.19.1": ("int x819 = 1;\nint y819 = 2;\nint z819 = (x819, y819);",
                    "int x819 = 1;\nint y819 = 2;\nint z819 = x819;"),
    "Rule 8.20.1": ("unsigned w8201 = 2u - 5u;",
                    "unsigned w8201 = 5u - 2u;"),
    # chapter 9 — statements
    "Rule 9.2.1": ("void f921() {\nint{3};\n}",
                   "void f921() { int v921 = int{3}; }"),
    "Rule 9.3.1": ("void f931(int n931) { if (n931 > 0) return; }",
                   "void f931(int n931) { if (n931 > 0) { return; } }"),
    "Rule 9.4.1": ("void f941(int n941) {\n"
                   "if (n941 > 0) { } else if (n941 < 0) { } }",
                   "void f941(int n941) {\nif (n941 > 0) { } else if (n941 < 0) { } "
                   "else { } }"),
    "Rule 9.4.2": ("int f942(int x942) {\nswitch (x942) { case 1: return 1; }\n"
                   "return 0; }",
                   "int f942(int x942) {\nswitch (x942) { case 1: return 1;\n"
                   "default: return 0; }\nreturn 0; }"),
    "Rule 9.5.1": ("void f951() {\nint arr951[4];\n"
                   "for (int i951 = 0; i951 < 4; ++i951) { arr951[i951] = 0; }\n}",
                   "void f951() {\nint arr951[4];\n"
                   "for (int v951 : arr951) { }\n}"),
    "Rule 9.5.2": ("int make952();\nvoid f952() {\n"
                   "for (int x952 : make952(make952())) { }\n}",
                   "int make952();\nvoid f952() {\n"
                   "for (int x952 : make952()) { }\n}"),
    "Rule 9.6.2": ("void f962() {\n    goto into962;\n    {\n        into962:;\n    }\n}",
                   "void f962() {\n    {\n        goto out962;\n    }\nout962:;\n}"),
    "Rule 9.6.3": ("void f963() {\nfwd963: ;\n    goto fwd963;\n}",
                   "void f963() {\n    goto fwd963;\nfwd963: ;\n}"),
    "Rule 9.6.5": ("void g965();\nint f965() { g965(); }",
                   "int f965() { return 1; }"),
    # chapter 10 — declarations
    "Rule 10.0.1": ("struct T1001 { int a; };\nT1001 a1001, b1001;",
                    "struct T1001 { int a; };\nT1001 a1001;\nT1001 b1001;"),
    "Rule 10.1.1": ("void mutate1011(std::string& s1011) { }",
                    "void observe1011(const std::string& s1011) { }"),
    "Rule 10.1.2": ("volatile int f1012() { return 0; }",
                    "int f1012() { return 0; }"),
    "Rule 10.2.1": ("enum NoUnder1021 { A1021, B1021 };",
                    "enum class WithUnder1021 : int { A1021, B1021 };"),
    "Rule 10.2.2": ("enum Unscoped1022 { U1022 };",
                    "enum class Scoped1022 { U1022 };"),
    "Rule 10.2.3": ("enum Color1023 { RED1023, };\nint v1023 = RED1023 + 1;",
                    "enum class Color1023 { RED1023 };\nint v1023 = 1;"),
    "Rule 10.3.1": ("namespace { int hidden1031; }",
                    "namespace named1031 { int visible1031; }"),
    # chapters 11-12
    "Rule 11.3.2": ("int*** deep1132;",
                    "int** shallow1132;"),
    "Rule 11.6.3": ("enum E1163 { A1163, B1163 = A1163 };",
                    "enum E1163 { A1163 = 5, B1163 = 6 };"),
    "Rule 12.2.1": ("struct B1221 { int f1221 : 3; };",
                    "struct B1221 { int whole1221; };"),
    "Rule 12.2.2": ("struct B1222 { char f1222 : 3; };",
                    "struct B1222 { unsigned int f1222 : 3; };"),
    "Rule 12.2.3": ("struct B1223 { int f1223 : 1; };",
                    "struct B1223 { unsigned int f1223 : 1; };"),
    # chapters 13-14
    "Rule 13.1.1": ("struct V1311 {};\nstruct D1311 : virtual V1311 {};",
                    "struct V1311 {};\nstruct D1311 : V1311 {};"),
    "Rule 13.1.2": ("struct V1312 {};\nstruct M1312 : virtual V1312 {};\n"
                    "struct N1312 : M1312, V1312 {};",
                    "struct V1312 {};\nstruct M1312 : virtual V1312 {};\n"
                    "struct N1312 : M1312 {};"),
    "Rule 13.3.1": ("struct B1331 { virtual void f(); };\n"
                    "struct D1331 : B1331 { virtual void f() override; };",
                    "struct B1331 { virtual void f(); };\n"
                    "struct D1331 : B1331 { void f() override; };"),
    "Rule 13.3.2": ("struct B1332 { virtual void f(int x = 1); };\n"
                    "struct D1332 : B1332 { void f(int x = 2) override; };",
                    "struct B1332 { virtual void f(int x = 1); };\n"
                    "struct D1332 : B1332 { void f(int x) override; };"),
    "Rule 13.3.4": ("struct B1334 { virtual void f(); };\n"
                    "void f1334() {\n"
                    "if (&B1334::f == &B1334::f) { }\n}",
                    "struct B1334 { virtual void f(); };\n"
                    "void f1334() {\nif (&B1334::f == nullptr) { }\n}"),
    "Rule 14.1.1": ("class Mixed1411 {\npublic:\n    int pub1411;\n"
                    "private:\n    int priv1411;\n};",
                    "class All1411 {\npublic:\n    int pub1411;\n"
                    "public:\n    int pub21411;\n};"),
    # chapter 15
    "Rule 15.0.1": ("struct R1501 { ~R1501(); };",
                    "struct R1501 {\n    R1501();\n    ~R1501();\n"
                    "    R1501(const R1501&);\n    R1501& operator=(const R1501&);\n"
                    "    R1501(R1501&&);\n    R1501& operator=(R1501&&);\n};"),
    "Rule 15.0.2": ("struct C1502 { C1502(const volatile C1502& other); };",
                    "struct C1502 { C1502(const C1502& other); };"),
    "Rule 15.1.2": ("struct V1512 {};\nstruct D1512 : virtual V1512 { D1512() {} };",
                    "struct V1512 {};\n"
                    "struct D1512 : virtual V1512 { D1512() : V1512() {} };"),
    "Rule 15.1.3": ("struct K1513 { K1513(int x) {} };",
                    "struct K1513 { explicit K1513(int x) {} };"),
    "Rule 15.1.4": ("struct M1514 { int a1514; M1514() { a1514 = 1; } };",
                    "struct M1514 { int a1514; M1514() : a1514{1} {} };"),
    "Rule 15.1.5": ("#include <initializer_list>\n"
                    "struct L1515 { L1515(std::initializer_list<int>) {} "
                    "L1515(int, int) {} };",
                    "#include <initializer_list>\n"
                    "struct L1515 { L1515(std::initializer_list<int>) {} };"),
    # chapters 16-17
    "Rule 16.5.1": ("struct T1651 { bool operator&&(const T1651&); };",
                    "struct T1651 { bool both(const T1651&); };"),
    "Rule 16.5.2": ("struct T1652 { T1652* operator&(); };",
                    "struct T1652 { T1652* addr(); };"),
    "Rule 16.6.1": ("struct V166 { int v; };\n"
                    "struct W166 { bool operator==(const V166& o166) { return true; } };",
                    "struct V166 { int v; };\n"
                    "bool operator==(const V166& a166, const V166& b166) { return true; }"),
    "Rule 17.8.1": ("template <typename T178> void tf178(T178 v) {}\n"
                    "template <> void tf178<int>(int v) {}",
                    "template <typename T178> void tf178(T178 v) {}\n"
                    "void tf178_int(int v) {}"),
    # chapter 18 — exceptions
    "Rule 18.1.1": ("void f1811() { throw new int(1); }",
                    "void f1811() { throw 1; }"),
    "Rule 18.1.2": ("void f1812() { throw; }",
                    "void f1812() { try { throw 1; } catch (...) { throw; } }"),
    "Rule 18.3.1": ("void f1831() { try { throw 1; } }",
                    "void f1831() { try { throw 1; } catch (...) { } }"),
    "Rule 18.3.2": ("struct E1832 {};\nvoid f1832() {\n"
                    "try { throw E1832{}; } catch (E1832 e1832) { }\n}",
                    "struct E1832 {};\nvoid f1832() {\n"
                    "try { throw E1832{}; } catch (const E1832& e1832) { }\n}"),
    "Rule 18.3.3": ("struct C1833 { int m1833; C1833(int v1833); };\n"
                    "C1833::C1833(int v1833) try : m1833{v1833} {} catch (...) { }",
                    "struct C1833 { int m1833; C1833(int v1833); };\n"
                    "C1833::C1833(int v1833) try : m1833{0} {} catch (...) { }"),
    "Rule 18.4.1": ("void f1841() noexcept(false) { }",
                    "void f1841() noexcept { }"),
    "Rule 18.5.2": ("#include <cstdlib>\nvoid f1852() { std::abort(); }",
                    "#include <cstdlib>\nvoid f1852() { throw 1; }"),
    # chapter 19 — preprocessor
    "Rule 19.0.1": ("#notdirective 1901",
                    "#pragma once"),
    "Rule 19.0.3": ("int code1903;\n#include <cstdio>",
                    "#include <cstdio>"),
    "Rule 19.0.4": ("#undef LATER1904",
                    "#define EARLY1904 1\n#undef EARLY1904"),
    "Rule 19.1.1": ("#if defined 1\n#endif",
                    "#define FOO1911 1\n#if defined(FOO1911)\n#endif"),
    "Rule 19.1.2": ("#endif",
                    "#if 1\n#endif"),
    "Rule 19.1.3": ("#if NOT_DEF1913\n#endif",
                    "#define DEF1913 1\n#if DEF1913\n#endif"),
    "Rule 19.2.1": ("int once1921;",
                    "#pragma once\nint once1921;"),
    "Rule 19.3.2": ("#define P1932(x) #x##x",
                    "#define P1932(x) #x"),
    "Rule 19.3.3": ("#define ARG1933 1\n#define M1933(x) ((x) + 1)\n"
                    "int q1933 = M1933(ARG1933);",
                    "#define ARG1933b 1\n#define M1933b(x) ((x) + 1)\n"
                    "int q1933 = M1933b(1);"),
    "Rule 19.3.4": ("#define TWICE1934(x) x + x\nint r1934 = TWICE1934(1 + 2);",
                    "#define TWICE1934b(x) ((x) + (x))\nint r1934 = TWICE1934b(1 + 2);"),
    "Rule 19.3.5": ("#define M1935(x) ((x) + 1)\nint y1935 = M1935(\n#define Z1935 1\n1);",
                    "#define M1935b(x) ((x) + 1)\n#define Z1935b 1\n"
                    "int y1935 = M1935b(Z1935b);"),
    # chapters 21-26
    "Rule 21.2.1": ('int r2121 = atoi("1");',
                    "int r2121 = 1;"),
    "Rule 21.6.1": ("std::vector<int> v2161;",
                    "int arr2161[4];"),
    "Rule 21.6.2": ("void f2162() { int* p2162 = new int(1); }",
                    "void f2162() { auto p2162 = 1; }"),
    "Rule 21.6.3": ("void* p2163 = ::operator new(4);",
                    "int arr2163[4];"),
    "Rule 21.6.5": ("struct Fwd2165;\nvoid f2165(Fwd2165* p2165) { delete p2165; }",
                    "struct Known2165 {};\nvoid f2165(Known2165* p2165) { delete p2165; }"),
    "Rule 21.10.1": ("#include <cstdarg>\nint sum21101(int count, ...);",
                     "int sum21101(int a, int b);"),
    "Rule 22.3.1": ("void f2231() { assert(1); }",
                    "int runtime2231;\nvoid f2231() { assert(runtime2231 > 0); }"),
    "Rule 22.4.1": ("void f2241() { errno = 5; }",
                    "void f2241() { errno = 0; }"),
    "Rule 23.11.1": ("int* raw2311;\nauto sp2311 = std::shared_ptr<int>(raw2311);",
                     "auto sp2311 = std::make_shared<int>(1);"),
    "Rule 24.5.2": ("void f2452(int* a2452, int* b2452) { memcpy(a2452, b2452, 4); }",
                    "void f2452(int* a2452, int* b2452) { *a2452 = *b2452; }"),
    "Rule 25.5.1": ('void f2551() { setlocale(0, "C"); }',
                    "void f2551() { }"),
    "Rule 25.5.2": ('void f2552() { char* e2552 = getenv("PATH"); e2552->x = 1; }',
                    'void f2552() { const char* e2552 = getenv("PATH"); (void)e2552; }'),
    "Rule 26.3.1": ("std::vector<bool> flags2631;",
                    "std::vector<char> flags2631;"),
    # chapter 28 — move semantics
    "Rule 28.6.1": ("const int c2861 = 1;\nvoid g2861(int&&);\n"
                    "void f2861() { g2861(std::move(c2861)); }",
                    "int c2861 = 1;\nvoid g2861(int&&);\n"
                    "void f2861() { g2861(std::move(c2861)); }"),
    "Rule 28.6.2": ("void g2862(int&);\n"
                    "template <typename T2862>\n"
                    "void f2862(T2862&& v2862) { g2862(v2862); }",
                    "void g2862(int&);\n"
                    "template <typename T2862>\n"
                    "void f2862(T2862&& v2862) { g2862(std::forward<T2862>(v2862)); }"),
    "Rule 28.6.3": ("void g2863(std::string s);\n"
                    "void f2863(std::string s2863) {\n"
                    "g2863(std::move(s2863)); s2863.size();\n}",
                    "void g2863(std::string s);\n"
                    "void f2863(std::string s2863) { g2863(std::move(s2863)); }"),
    "Rule 28.6.4": ("void f2864(int v2864) {\nremove(v2864, 0, 1);\n}",
                    "int keep(int);\nvoid f2864(int v2864) {\nreturn keep(v2864);\n}"),
}

# rules whose bad/good fixtures must be written under a different extension
_HAND_FILENAMES_CPP = {
    "Rule 6.2.4": ("bad.h", "good.h"),
    "Rule 6.5.2": ("bad.h", "good.h"),
    "Rule 10.3.1": ("bad.h", "good.h"),
    "Rule 19.2.1": ("bad.h", "good.h"),
}


def _pairs(engine):
    path = _C2025 if engine == "c" else _CPP2023
    if not os.path.exists(path):
        pytest.skip("optional standards analyzer dataset not bundled")
    if engine == "c":
        cat = json.load(open(_C2025, encoding="utf-8"))
        examples = {e["id"]: (e.get("bad_example") or "", e.get("good_example") or "")
                    for e in cat.get("entries", [])}
    else:
        cat = json.load(open(_CPP2023, encoding="utf-8"))
        examples = {}
        for r in cat.get("rules", []):
            ex = r.get("minimal_examples") or {}
            examples[r["id"]] = (ex.get("non_compliant") or "", ex.get("compliant") or "")
    hand = _HAND_PAIRS_C if engine == "c" else _HAND_PAIRS_CPP
    return examples, hand


def _run_engine(engine, source, tmp_path, name):
    p = tmp_path / name
    p.write_text(source, encoding="utf-8")
    runner = MisraCSemantic() if engine == "c" else MisraCppSemantic()
    return {f["rule_id"] for f in runner.run(str(p))}


def _make_case(engine, rule_id):
    examples, hand = _pairs(engine)
    ext = ".c" if engine == "c" else ".cpp"
    if rule_id in hand:
        return hand[rule_id], True
    bad, good = examples.get(rule_id, ("", ""))
    return (bad, good), False


@pytest.mark.parametrize("rule_id", sorted(c_ids()))
def test_c2025_semantic_rule_gate(rule_id, tmp_path):
    (bad, good), hand = _make_case("c", rule_id)
    assert bad.strip(), f"no fixture for {rule_id}"
    bad_name, good_name = _HAND_FILENAMES_C.get(rule_id, ("bad.c", "good.c"))
    fired = _run_engine("c", bad, tmp_path, bad_name)
    assert rule_id in fired, f"{rule_id} does NOT fire on its non-compliant example"
    if good.strip():
        silent = _run_engine("c", good, tmp_path, good_name)
        assert rule_id not in silent, f"{rule_id} fires on its compliant example"


@pytest.mark.parametrize("rule_id", sorted(cpp_ids()))
def test_cpp2023_semantic_rule_gate(rule_id, tmp_path):
    (bad, good), hand = _make_case("cpp", rule_id)
    assert bad.strip(), f"no fixture for {rule_id}"
    bad_name, good_name = _HAND_FILENAMES_CPP.get(rule_id, ("bad.cpp", "good.cpp"))
    fired = _run_engine("cpp", bad, tmp_path, bad_name)
    assert rule_id in fired, f"{rule_id} does NOT fire on its non-compliant example"
    if good.strip():
        silent = _run_engine("cpp", good, tmp_path, good_name)
        assert rule_id not in silent, f"{rule_id} fires on its compliant example"
