import os
import shutil
import sys
from pathlib import Path
from dotenv import load_dotenv


def _tool(*names: str, win_path: str = "") -> str:
    """Return the env-override if set, else the first name found on PATH,
    else the Windows default path (falls back to the first name so callers
    that use shutil.which() downstream still get a sensible default)."""
    for n in names:
        found = shutil.which(n)
        if found:
            return found
    if sys.platform == "win32" and win_path:
        return win_path
    return names[0]  # caller will get 'not found' → engine skipped honestly

# Base Directory
BASE_DIR = Path(__file__).resolve().parent.parent


def _llvm_tool(name: str, system_default: str) -> str:
    """Prefer a real PATH tool, then the workspace-bundled LLVM toolchain."""
    found = shutil.which(name)
    if found:
        return found
    bundled_root = BASE_DIR / ".sca_workspace" / "tools"
    if bundled_root.is_dir():
        candidates = sorted(
            bundled_root.glob(f"clang+llvm-*/bin/{name}.exe"), reverse=True)
        if candidates:
            return str(candidates[0])
    return system_default

# Load .env file from either BASE_DIR or BASE_DIR/config
dotenv_paths = [
    BASE_DIR / "config" / ".env",
    BASE_DIR / ".env"
]
for path in dotenv_paths:
    if path.exists():
        load_dotenv(dotenv_path=path)
        break
else:
    load_dotenv()  # Fallback to default search

# Claude API Configuration
ANTHROPIC_API_KEY = os.getenv("ANTHROPIC_API_KEY", "")
# Default to the current Claude Sonnet (SPEC choice; cost-effective for high-volume
# analysis). Set CLAUDE_MODEL=claude-opus-4-8 in .env for the most capable model.
CLAUDE_MODEL = os.getenv("CLAUDE_MODEL", "claude-sonnet-4-6")
MAX_TOKENS = int(os.getenv("MAX_TOKENS", "8192"))

# GLM (Z.ai) configuration — the OpenAI-compatible chat-completions backend.
# When GLM_API_KEY (or ZAI_API_KEY) is set, every ClaudeClient call site routes
# to GLM automatically, so the AI Copilot / pentest recommend / analyze paths
# work without an Anthropic key. Priority: env vars, then config/llm_local.json
# (operator-pasted via POST /api/ai/key; git-ignored, never served).
GLM_API_KEY = os.getenv("GLM_API_KEY", "") or os.getenv("ZAI_API_KEY", "")
GLM_BASE_URL = os.getenv("GLM_BASE_URL", "https://api.z.ai/api/paas/v4")
GLM_MODEL = os.getenv("GLM_MODEL", "glm-5.3-flash")
# EXAONE (LG AI Research) — the second OpenAI-compatible backend. K-EXAONE 2.5
# at https://api.exaone.ai (docs.exaone.ai, Bearer key, /v1/chat/completions).
# Same routing contract as GLM: ClaudeClient call sites route EXAONE-first when
# a GLM key is absent and an EXAONE key is present. Priority: env vars, then
# config/llm_local.json (operator paste; git-ignored, never served).
EXAONE_API_KEY = os.getenv("EXAONE_API_KEY", "")
EXAONE_BASE_URL = os.getenv("EXAONE_BASE_URL", "https://api.exaone.ai/v1")
EXAONE_MODEL = os.getenv("EXAONE_MODEL", "k-exaone_v2.5")
LLM_LOCAL_CONFIG = BASE_DIR / "config" / "llm_local.json"


def _load_llm_local() -> None:
    """Merge config/llm_local.json into the LLM settings (file values win over
    defaults but env vars loaded above are re-read only if the file omits them —
    the file is the operator's explicit paste, so it is authoritative). GLM uses
    the unprefixed keys (api_key/base_url/model, the original format); EXAONE
    uses the exaone_ prefixed keys, so both providers can share one file."""
    import json
    try:
        data = json.loads(Path(LLM_LOCAL_CONFIG).read_text(encoding="utf-8"))
    except Exception:
        return
    if not isinstance(data, dict):
        return
    global GLM_API_KEY, GLM_BASE_URL, GLM_MODEL
    global EXAONE_API_KEY, EXAONE_BASE_URL, EXAONE_MODEL
    if data.get("api_key"):
        GLM_API_KEY = str(data["api_key"])
    if data.get("base_url"):
        GLM_BASE_URL = str(data["base_url"])
    if data.get("model"):
        GLM_MODEL = str(data["model"])
    if data.get("exaone_api_key"):
        EXAONE_API_KEY = str(data["exaone_api_key"])
    if data.get("exaone_base_url"):
        EXAONE_BASE_URL = str(data["exaone_base_url"])
    if data.get("exaone_model"):
        EXAONE_MODEL = str(data["exaone_model"])


_load_llm_local()

# MISRA Guard Configuration
CPPCHECK_PATH = os.getenv("CPPCHECK_PATH",
    _tool("cppcheck", win_path=r"C:\Program Files\Cppcheck\cppcheck.exe"))
CLANG_TIDY_PATH = os.getenv("CLANG_TIDY_PATH",
    _llvm_tool("clang-tidy", r"C:\Program Files\LLVM\bin\clang-tidy.exe"))
RULES_DIR = os.getenv("RULES_DIR", str(BASE_DIR / "misra_guard" / "rules"))
MAX_LINES_PER_CHUNK = int(os.getenv("MAX_LINES_PER_CHUNK", "300"))
# Optional MISRA addon rule-texts file for cppcheck (user-provided; not redistributed with this project).
MISRA_RULE_TEXTS = os.getenv("MISRA_RULE_TEXTS", "")

# Optional explicit path to the cppcheck MISRA addon (misra.py); auto-located
# next to the resolved cppcheck binary when unset.
MISRA_ADDON_PATH = os.getenv("MISRA_ADDON_PATH", "")

# MISRA C++:2023 rule catalog (179 rules with detection strategy, tool mappings,
# rationale, compliant/non-compliant examples). Drives precise rule-ID mapping,
# finding enrichment, and the built-in lexical/preprocessor pattern detector.
# Multi-standard coding-rule catalog root. Datasets (*_analyzer.json) are
# discovered recursively, so both misramd/ (MISRA C:2012, AUTOSAR C++14) and
# misramd/part1/ (MISRA C++:2023) are picked up automatically.
STANDARDS_DIR = os.getenv("STANDARDS_DIR", str(BASE_DIR / "misramd"))
MISRA_CPP_CATALOG_PATH = os.getenv(
    "MISRA_CPP_CATALOG_PATH",
    str(BASE_DIR / "misramd" / "part1" / "misra_cpp_2023_analyzer.json"))
ENABLE_MISRA_CPP_LEXICAL = os.getenv("ENABLE_MISRA_CPP_LEXICAL", "true").lower() == "true"
# Built-in AST-lite heuristic detector for high-value syntactic rules (no Clang).
ENABLE_AST_LITE = os.getenv("ENABLE_AST_LITE", "true").lower() == "true"

# KISA Unix/Linux security audit (67 hardening checks) run against an unpacked
# firmware rootfs — content-based, offline, no running system needed. Pairs with
# SCA Guard's image unpacking to add an OS-hardening dimension.
KISA_DATA_PATH = os.getenv(
    "KISA_DATA_PATH", str(BASE_DIR / "misramd" / "part1" / "kisa_unix_linux.json"))
ENABLE_KISA_AUDIT = os.getenv("ENABLE_KISA_AUDIT", "true").lower() == "true"

# KESE-KIT (KISA Enhanced Security Evaluation Kit) vendored guideline corpus —
# 7 assessment domains (CII, AI Security, Robot, Space, Secure Coding, Zero
# Trust, SW Supply Chain/SBOM) as markdown checklists/check-commands under
# kisamd/kese_kit/ (see kisamd/kese_kit/ATTRIBUTION.md for provenance/license).
KESE_KIT_DATA_PATH = os.getenv(
    "KESE_KIT_DATA_PATH", str(BASE_DIR / "kisamd" / "kese_kit"))
ENABLE_KESE_KIT = os.getenv("ENABLE_KESE_KIT", "true").lower() == "true"

# Hybrid secure-coding engines (interprocedural / security / CWE)
# clang Static Analyzer adds path-sensitive, interprocedural dataflow (NULL deref,
# use-after-free, leaks) that pattern tools miss. Flawfinder/Semgrep add CWE-based
# security defect coverage. All are optional; absent tools are skipped gracefully.

# HONESTY GUARD: when an engine binary is missing, runners must NOT fabricate
# findings. Mock/sample findings are for UI demos only and are OFF by default —
# a security tool that invents detections is worse than one that reports none.
ENABLE_MOCK_FINDINGS = os.getenv("ENABLE_MOCK_FINDINGS", "false").lower() == "true"

# flawfinder tuning (measured: default settings flag benign fixed-size char[] decls).
# --falsepositive suppresses common FPs; min level drops low-confidence hits.
FLAWFINDER_MIN_LEVEL = int(os.getenv("FLAWFINDER_MIN_LEVEL", "1"))  # 0-5; --falsepositive handles char[] FPs
FLAWFINDER_FALSEPOSITIVE = os.getenv("FLAWFINDER_FALSEPOSITIVE", "true").lower() == "true"

CLANG_PATH = os.getenv("CLANG_PATH",
    _llvm_tool("clang", r"C:\Program Files\LLVM\bin\clang.exe"))
CLANGXX_PATH = os.getenv("CLANGXX_PATH",
    _llvm_tool("clang++", r"C:\Program Files\LLVM\bin\clang++.exe"))
# Extra include dirs for clang-sa (comma-separated) when no compile DB is present.
CLANG_EXTRA_INCLUDES = [d for d in os.getenv("CLANG_EXTRA_INCLUDES", "").split(",") if d.strip()]
FLAWFINDER_PATH = os.getenv("FLAWFINDER_PATH", "flawfinder")  # often via WSL/pip
SEMGREP_PATH = os.getenv("SEMGREP_PATH", "semgrep")           # often via WSL/pip
ENABLE_CLANG_SA = os.getenv("ENABLE_CLANG_SA", "true").lower() == "true"
ENABLE_SECURITY_SCAN = os.getenv("ENABLE_SECURITY_SCAN", "true").lower() == "true"
# Interprocedural taint scanner (built-in, no external binary): tracks tainted
# sources (getenv/argv/fgets/scanf/recv) across function boundaries into sinks
# (system/exec/printf-format/strcpy/fopen/memcpy-length) → CWE-78/134/120/22/89.
ENABLE_TAINT_SCAN = os.getenv("ENABLE_TAINT_SCAN", "true").lower() == "true"
# Taint-informed gating: suppress pattern scanners' coarse command-injection
# (CWE-78) notes on exec/system calls the taint engine PROVED take an untainted
# (constant) argument — dataflow-gates-syntax, as Coverity/Polyspace do. OFF by
# default: conservative gating could hide a flow the taint engine cannot see, and
# for security a false negative is worse than a false positive. Enable only when
# false positives on constant system()/exec calls are the bigger cost.
ENABLE_TAINT_GATING = os.getenv("ENABLE_TAINT_GATING", "false").lower() == "true"

# CodeChecker: unified clang-sa + clang-tidy with cross-translation-unit (CTU)
# whole-program analysis driven by compile_commands.json. The closest free path
# to Coverity-style interprocedural depth across file boundaries.
CODECHECKER_PATH = os.getenv("CODECHECKER_PATH", "CodeChecker")  # usually via pip/WSL
ENABLE_CODECHECKER = os.getenv("ENABLE_CODECHECKER", "true").lower() == "true"
ENABLE_CTU = os.getenv("ENABLE_CTU", "true").lower() == "true"  # cross-TU analysis

# Semgrep rulesets (comma-separated). p/c + security-audit + cwe-top-25 give
# taint-based (source->sink) security coverage on top of MISRA style.
SEMGREP_RULESETS = os.getenv(
    "SEMGREP_RULESETS", "p/c,p/security-audit,p/cwe-top-25"
).split(",")

# Fable-5 hybrid SAST: a Claude Fable 5 (claude-fable-5) semantic source-review tier
# fused with the deterministic dataflow engines to widen RECALL on semantic/branchy
# bugs pure-dataflow misses. HONESTY: the LLM never decides a verdict alone — its
# findings are surfaced as `needs_review` unless a deterministic engine corroborates.
# OFF by default (needs an API key + real spend); honest skip when unavailable, and
# NEVER mocked in production.
ENABLE_FABLE_SAST = os.getenv("ENABLE_FABLE_SAST", "false").lower() == "true"
FABLE_SAST_EFFORT = os.getenv("FABLE_SAST_EFFORT", "high")  # low | medium | high | xhigh | max

# Path feasibility (roadmap G2): report branches provably unreachable due to
# contradictory (UNSAT) dominating conditions, and let engines suppress findings on
# dead paths. Interval tier is pure-Python (always available); z3 is an optional
# precision tier. OFF by default so it never perturbs existing baselines.
ENABLE_PATH_FEASIBILITY = os.getenv("ENABLE_PATH_FEASIBILITY", "false").lower() == "true"

# Precision filter (measured in benchmark/sast_gap): a guard/sanitizer/safe-form-aware
# post-pass that suppresses provably-safe pattern findings on FIXED code (lifts P from
# ~0.64 to ~0.93 on the adversarial corpus with NO recall loss). ON by default — this is
# what makes ECU Sentinel commercial-grade (guard-aware, not "flag everything"); drops
# only on a positive safety signal so recall is never lost.
ENABLE_PRECISION_FILTER = os.getenv("ENABLE_PRECISION_FILTER", "true").lower() == "true"

# Adversarial multi-vote LLM verification: N skeptics try to refute each candidate
# finding; majority-refute => false positive. Cuts residual false positives.
ENABLE_MULTIVOTE = os.getenv("ENABLE_MULTIVOTE", "true").lower() == "true"
VOTE_COUNT = int(os.getenv("VOTE_COUNT", "3"))
# Only multi-vote the higher-impact findings to bound API cost.
MULTIVOTE_SCOPE = os.getenv("MULTIVOTE_SCOPE", "security_and_mandatory")  # all | security_and_mandatory

# SCA Guard Configuration
SYFT_PATH = os.getenv("SYFT_PATH",
    _tool("syft", win_path=r"C:\tools\syft.exe"))
BINWALK_PATH = os.getenv("BINWALK_PATH",
    _tool("binwalk", win_path="binwalk"))
SEVENZ_PATH = os.getenv("SEVENZ_PATH",
    _tool("7z", "7za", "7zz", win_path=r"C:\Program Files\7-Zip\7z.exe"))
WSL_ENABLED = os.getenv("WSL_ENABLED", "true").lower() == "true"
WSL_DISTRO = os.getenv("WSL_DISTRO", "Ubuntu")
TEMP_DIR = os.getenv("TEMP_DIR", str(BASE_DIR / "tmp"))

# CVE DB Configuration
OSV_API_URL = os.getenv("OSV_API_URL", "https://api.osv.dev/v1/query")
NVD_API_URL = os.getenv("NVD_API_URL", "https://services.nvd.nist.gov/rest/json/cves/2.0")
NVD_API_KEY = os.getenv("NVD_API_KEY", "")
CVE_SEVERITY_THRESHOLD = os.getenv("CVE_SEVERITY_THRESHOLD", "MEDIUM")  # LOW | MEDIUM | HIGH | CRITICAL

# Git Configuration (for remote repo analysis)
GIT_USERNAME = os.getenv("GIT_USERNAME", "")
GIT_TOKEN = os.getenv("GIT_TOKEN", "")

# Report Directory
REPORTS_DIR = os.getenv("REPORTS_DIR", str(BASE_DIR / "reports"))

# CPE-based NVD matching for native/OS components (openssl, busybox, zlib, ...).
# OSV's ecosystem query misses these (they're CPE-indexed in NVD), so this closes
# a major firmware-SCA recall gap. Uses an offline NVD feed index (air-gapped safe)
# plus, optionally, a live NVD CPE search. Feed dir holds NVD 2.0 *.json/*.json.gz.
ENABLE_NVD_CPE_MATCH = os.getenv("ENABLE_NVD_CPE_MATCH", "true").lower() == "true"
NVD_LOCAL_DIR = os.getenv("NVD_LOCAL_DIR", str(BASE_DIR / "data" / "nvd"))
ENABLE_NVD_LIVE_CPE = os.getenv("ENABLE_NVD_LIVE_CPE", "false").lower() == "true"

# Binary-SCA: fingerprint statically-linked / source-built components inside a
# rootfs by their embedded version banners (OpenSSL, zlib, BusyBox, ...) — the
# components that leave no package-DB record. Bounded ELF-only scan.
ENABLE_BINARY_SIGNATURE_SCAN = os.getenv("ENABLE_BINARY_SIGNATURE_SCAN", "true").lower() == "true"

# Persistent local data (offline OSV vulnerability DB)
DATA_DIR = os.getenv("DATA_DIR", str(BASE_DIR / "data"))
OSV_LOCAL_DB_PATH = os.getenv("OSV_LOCAL_DB_PATH", str(Path(DATA_DIR) / "osv_local.db"))
# OSV public bulk-data bucket (gs://osv-vulnerabilities), documented HTTP form.
# Per-ecosystem dumps: <base>/<ECOSYSTEM>/all.zip ; index: <base>/ecosystems.txt
OSV_DUMP_BASE_URL = os.getenv(
    "OSV_DUMP_BASE_URL", "https://storage.googleapis.com/osv-vulnerabilities"
)

# ── Offline intel DB refresh (Snyk-Intel parity, air-gapped form) ──────────
# One SQLite store for the refreshable intel layers: bulk EPSS (FIRST.org daily
# dump), CISA KEV feed, curated malware signatures, and OSV-derived vuln_meta
# (CWE / published / modified / exploit-tagged references). Populated by
# `python -m sca_guard.db_refresh_cli ...` or POST /api/sca/db/refresh.
BULK_INTEL_DB_PATH = os.getenv("BULK_INTEL_DB_PATH", str(Path(DATA_DIR) / "bulk_intel.db"))
# Optional malware-signature feed (JSON). Empty default: offline installs use the
# curated seed data/malware_signatures.json instead. NEVER hardcode a guessed URL.
MALWARE_SIG_URL = os.getenv("MALWARE_SIG_URL", "")
# Staleness thresholds (days) surfaced by db status ("Intel DB: 3d old / STALE").
DB_STALE_DAYS_OSV = int(os.getenv("DB_STALE_DAYS_OSV", "30"))
DB_STALE_DAYS_EPSS = int(os.getenv("DB_STALE_DAYS_EPSS", "7"))
DB_STALE_DAYS_KEV = int(os.getenv("DB_STALE_DAYS_KEV", "7"))

# ───────────────────────── Deployment profile (§5-4) ────────────────────────
# ECU Sentinel ships in two build-time profiles:
#   * "core" — pure-Python deterministic engines only; NO external binary, network
#              or LLM. This is the slim single-exe build: it runs all six views
#              with zero toolchain installed.
#   * "full" — core PLUS optional tiers that DEEPEN analysis when their tool is
#              present (cppcheck/clang, syft/binwalk, LLM hybrid, live NVD/OSV,
#              browser-render DAST).
# The profile is advisory on top of the existing honesty model: an Optional engine
# already honest-skips when its tool is missing. The profile makes the tier
# EXPLICIT so the slim build never even probes for deliberately-excluded tools, and
# it drives the same Core/Optional split in engine_health at runtime.
DEPLOY_PROFILE = os.getenv("ECU_SENTINEL_PROFILE", "full").strip().lower()
if DEPLOY_PROFILE not in ("core", "full"):
    DEPLOY_PROFILE = "full"

# CORE = pure-Python, deterministic, offline (always available, no external dep).
CORE_ENGINES = frozenset({
    # SAST — pure-Python dataflow / structural (misra_guard)
    "misra_lexical", "misra_ast_lite", "interproc_taint", "typestate",
    "valueflow", "memory_safety", "integer_safety", "cst_ir_frontend",
    "path_feasibility",              # G2 interval tier (pure-Python; z3 is optional)
    "precision_filter",              # guard/sanitizer-aware FP suppression (pure-Python)
    # SCA — deterministic identification + offline matching
    "sca_manifest", "sca_elf_parser", "binary_hardening", "qnx_ifs",
    "osv_offline", "cpe_offline_nvd", "sbom", "kisa_audit",
    # DAST — static oracles over the bundled loopback double
    "dast_static_oracle",
    # ECU pentest — static evaluator (dry-run, no hardware I/O)
    "ecu_static_eval",
})
# OPTIONAL = needs an external binary, the network, or an LLM key; deepens results
# but is never required for a valid (degraded) run.
OPTIONAL_ENGINES = frozenset({
    "cppcheck", "clang_tidy", "clang_sa", "codechecker", "flawfinder", "semgrep",
    "syft", "binwalk", "sevenz", "fable_sast", "llm_fix_advisor",
    "nvd_live_cpe", "osv_online", "dast_render", "z3_smt",
})


def engine_tier(name: str) -> str:
    """'core' | 'optional' | 'unknown' for a capability id."""
    if name in CORE_ENGINES:
        return "core"
    if name in OPTIONAL_ENGINES:
        return "optional"
    return "unknown"


def optional_enabled(name: str) -> bool:
    """True iff a capability may be used under the active profile. CORE engines are
    always enabled; in the slim 'core' profile every OPTIONAL engine is off
    regardless of its ENABLE_* flag, so the build stays strictly toolchain-free."""
    if name in CORE_ENGINES:
        return True
    if DEPLOY_PROFILE == "core":
        return False
    return True


def profile_summary() -> dict:
    """Machine-readable profile for engine_health / /api/info (honest tiering)."""
    return {
        "profile": DEPLOY_PROFILE,
        "optional_active": DEPLOY_PROFILE == "full",
        "core_engines": sorted(CORE_ENGINES),
        "optional_engines": sorted(OPTIONAL_ENGINES),
    }


# Ensure paths exist
os.makedirs(TEMP_DIR, exist_ok=True)
os.makedirs(REPORTS_DIR, exist_ok=True)
os.makedirs(DATA_DIR, exist_ok=True)
os.makedirs(os.path.join(REPORTS_DIR, "misra"), exist_ok=True)
os.makedirs(os.path.join(REPORTS_DIR, "sca"), exist_ok=True)
os.makedirs(RULES_DIR, exist_ok=True)
