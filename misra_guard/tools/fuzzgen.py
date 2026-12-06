"""
OSS-Fuzz / ClusterFuzzLite integration (Google fuzzing toolchain).

Google's OSS-Fuzz and ClusterFuzzLite continuously fuzz C/C++ with libFuzzer +
sanitizers (ASan/UBSan/MSan) and triage the crashes. This module brings the same
capabilities to the workbench, offline and deterministically:

  1. detect_targets()   — find existing libFuzzer targets (LLVMFuzzerTestOneInput)
  2. suggest_targets()  — find functions that take (const uint8_t*, size_t)-shaped
                          input and are therefore good fuzz-harness candidates
  3. generate_harness() — emit a libFuzzer harness stub for a chosen function
  4. parse_sanitizer()  — parse ASan/UBSan/MSan crash output into a structured
                          finding (crash type, CWE, frames) — the triage step
  5. clusterfuzzlite_config() / ossfuzz_project_yaml() — emit the build config
     Google's infra expects (.clusterfuzzlite/ + project.yaml), so a repo becomes
     fuzzable with no hand-written boilerplate.

Actually RUNNING the fuzzer needs a clang/libFuzzer build + time, which is a live
step; everything here (detection, harness/config generation, crash triage) is
deterministic and offline so it is testable and CI-friendly.
"""
import os
import re
import logging
from typing import List, Dict, Any, Optional

logger = logging.getLogger("FuzzGen")

# Sanitizer crash signature → (crash_type, CWE).
_SANITIZER_PATTERNS = [
    (re.compile(r"ERROR: AddressSanitizer: heap-use-after-free"), ("heap-use-after-free", "CWE-416")),
    (re.compile(r"ERROR: AddressSanitizer: heap-buffer-overflow"), ("heap-buffer-overflow", "CWE-122")),
    (re.compile(r"ERROR: AddressSanitizer: stack-buffer-overflow"), ("stack-buffer-overflow", "CWE-121")),
    (re.compile(r"ERROR: AddressSanitizer: global-buffer-overflow"), ("global-buffer-overflow", "CWE-787")),
    (re.compile(r"ERROR: AddressSanitizer: attempting double-free|double-free"), ("double-free", "CWE-415")),
    (re.compile(r"ERROR: AddressSanitizer: SEGV|SUMMARY: AddressSanitizer: SEGV"), ("segv", "CWE-476")),
    (re.compile(r"ERROR: LeakSanitizer: detected memory leaks"), ("memory-leak", "CWE-401")),
    (re.compile(r"runtime error: .* integer overflow|signed integer overflow"), ("integer-overflow", "CWE-190")),
    (re.compile(r"runtime error: .*index .* out of bounds"), ("array-oob", "CWE-125")),
    (re.compile(r"runtime error: load of null pointer|null pointer"), ("null-deref", "CWE-476")),
    (re.compile(r"runtime error: .*shift"), ("bad-shift", "CWE-682")),
    (re.compile(r"ERROR: MemorySanitizer: use-of-uninitialized-value"), ("uninit-value", "CWE-457")),
    (re.compile(r"ERROR: libFuzzer: timeout"), ("timeout", "CWE-834")),
    (re.compile(r"ERROR: libFuzzer: out-of-memory"), ("oom", "CWE-400")),
]

_FRAME_RE = re.compile(r"#\d+\s+0x[0-9a-fA-F]+\s+in\s+([^\s]+)\s+([^\s:]+):(\d+)")


def _clean_lines(raw_lines):
    out, in_block = [], False
    for raw in raw_lines:
        code = raw.rstrip("\n")
        if in_block:
            end = code.find("*/")
            if end == -1:
                out.append(""); continue
            code = code[end + 2:]; in_block = False
        code = re.sub(r"/\*.*?\*/", "", code)
        if "/*" in code:
            code = code[:code.find("/*")]; in_block = True
        code = code.split("//", 1)[0]
        out.append(code)
    return out


class FuzzGen:
    # ── 1. detect existing libFuzzer targets ───────────────────────────────────
    def detect_targets(self, filepath: str) -> List[Dict[str, Any]]:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                lines = _clean_lines(f.readlines())
        except Exception:
            return []
        out = []
        for i, line in enumerate(lines, 1):
            if re.search(r"\bLLVMFuzzerTestOneInput\b", line) and "(" in line:
                out.append({"file": filepath, "line": i, "target": "LLVMFuzzerTestOneInput",
                            "kind": "existing_libfuzzer_target"})
        return out

    # ── 2. suggest fuzz-harness candidates ─────────────────────────────────────
    def suggest_targets(self, filepath: str) -> List[Dict[str, Any]]:
        """Functions taking a (pointer, length)-shaped parameter list are ideal
        harness candidates — the classic parser/deserializer attack surface."""
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                text = "".join(_clean_lines(f.readlines()))
        except Exception:
            return []
        out = []
        # `ret name(... const? (unsigned char|uint8_t|char|void) * name, size_t|int len ...)`
        sig = re.compile(
            r"\b([A-Za-z_]\w*)\s*\(\s*(?:const\s+)?(?:unsigned\s+char|uint8_t|char|void)\s*\*\s*\w+\s*,"
            r"\s*(?:const\s+)?(?:size_t|int|unsigned|unsigned\s+int|uint32_t|uint64_t|long)\s+\w+")
        for m in sig.finditer(text):
            name = m.group(1)
            if name in ("if", "for", "while", "switch", "sizeof", "return", "LLVMFuzzerTestOneInput"):
                continue
            line = text[:m.start()].count("\n") + 1
            out.append({"file": filepath, "line": line, "function": name,
                        "reason": "takes a (buffer, length) input — good fuzz target",
                        "kind": "harness_candidate"})
        # de-dup by function name
        seen, uniq = set(), []
        for o in out:
            if o["function"] not in seen:
                seen.add(o["function"]); uniq.append(o)
        return uniq

    # ── 3. generate a libFuzzer harness stub ───────────────────────────────────
    @staticmethod
    def generate_harness(function: str, header: str = "target.h") -> str:
        return f"""// Auto-generated libFuzzer harness for {function}().
// Build with: clang -g -fsanitize=fuzzer,address,undefined harness.c {function}.c -o fuzz_{function}
#include <stdint.h>
#include <stddef.h>
#include "{header}"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {{
    // TODO: adapt the call to {function}'s real signature/preconditions.
    {function}(data, size);
    return 0;
}}
"""

    # ── 4. parse a sanitizer crash (triage) ────────────────────────────────────
    def parse_sanitizer(self, output: str, source_hint: str = "") -> Optional[Dict[str, Any]]:
        crash_type, cwe = None, None
        for pat, (ct, cw) in _SANITIZER_PATTERNS:
            if pat.search(output):
                crash_type, cwe = ct, cw
                break
        if crash_type is None:
            return None
        frames = []
        for m in _FRAME_RE.finditer(output):
            frames.append({"function": m.group(1), "file": m.group(2), "line": int(m.group(3))})
            if len(frames) >= 8:
                break
        top = frames[0] if frames else {}
        return {
            "file": top.get("file", source_hint), "line": top.get("line", 0),
            "rule_id": f"fuzz:{crash_type}", "cwe": cwe, "severity": "Mandatory",
            "engine": "fuzz-sanitizer", "finding_type": "security", "standard": "CWE",
            "crash_type": crash_type, "frames": frames,
            "description": f"Sanitizer-detected {crash_type} ({cwe}) reproduced by a fuzz input"
                           + (f" at {top.get('function')}" if top else ""),
        }

    # ── 5. Google infra config generation ──────────────────────────────────────
    @staticmethod
    def ossfuzz_project_yaml(project: str, language: str = "c++",
                             sanitizers=("address", "undefined", "memory"),
                             emails=("security@example.com",)) -> str:
        san = "\n".join(f"  - {s}" for s in sanitizers)
        mails = "\n".join(f"  - {e}" for e in emails)
        return (f"homepage: \"https://example.com/{project}\"\n"
                f"language: {language}\n"
                f"primary_contact: \"{emails[0]}\"\n"
                f"auto_ccs:\n{mails}\n"
                f"main_repo: \"https://github.com/example/{project}\"\n"
                f"sanitizers:\n{san}\n"
                f"fuzzing_engines:\n  - libfuzzer\n  - afl\n"
                f"architectures:\n  - x86_64\n")

    @staticmethod
    def clusterfuzzlite_config(language: str = "c++",
                               sanitizers=("address", "undefined")) -> Dict[str, str]:
        """Return the files ClusterFuzzLite expects under .clusterfuzzlite/."""
        san = ",".join(sanitizers)
        project_yaml = f"language: {language}\nsanitizers:\n" + \
            "".join(f"  - {s}\n" for s in sanitizers) + "fuzzing_engines:\n  - libfuzzer\n"
        dockerfile = ("FROM gcr.io/oss-fuzz-base/base-builder\n"
                      "COPY . $SRC/project\nWORKDIR $SRC/project\nCOPY .clusterfuzzlite/build.sh $SRC/\n")
        build_sh = ("#!/bin/bash -eu\n"
                    "# Build every fuzz target with the selected sanitizers.\n"
                    "for f in $(find . -name '*_fuzzer.c' -o -name '*_fuzzer.cc'); do\n"
                    "  name=$(basename \"$f\" | sed 's/\\.[^.]*$//')\n"
                    "  $CC $CFLAGS -fsanitize=fuzzer,%s \"$f\" -o $OUT/$name\n"
                    "done\n" % san)
        return {".clusterfuzzlite/project.yaml": project_yaml,
                ".clusterfuzzlite/Dockerfile": dockerfile,
                ".clusterfuzzlite/build.sh": build_sh}

    # ── convenience: analyze a source file (detection + suggestions) ───────────
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".cc", ".cpp", ".cxx", ".h", ".hpp"):
            return []
        out = []
        for t in self.detect_targets(filepath):
            out.append({"file": t["file"], "line": t["line"], "rule_id": "fuzz:existing-target",
                        "severity": "Advisory", "engine": "fuzzgen", "finding_type": "security",
                        "standard": "OSS-Fuzz", "cwe": None,
                        "description": "existing libFuzzer target found (LLVMFuzzerTestOneInput)"})
        for s in self.suggest_targets(filepath):
            out.append({"file": s["file"], "line": s["line"], "rule_id": "fuzz:harness-candidate",
                        "severity": "Advisory", "engine": "fuzzgen", "finding_type": "security",
                        "standard": "OSS-Fuzz", "cwe": None,
                        "description": f"function '{s['function']}' takes (buffer, length) — "
                                       f"good fuzz target; generate a harness"})
        if out:
            logger.info("fuzzgen: %d fuzz insight(s) in %s.", len(out), os.path.basename(filepath))
        return out
