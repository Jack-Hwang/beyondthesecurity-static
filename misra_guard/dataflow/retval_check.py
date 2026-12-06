"""
Return-value check analysis — CWE-252.

Many I/O, network, and allocation functions signal errors via their return value.
When a call is used as a statement (return value completely discarded), errors go
silently undetected, leading to null-pointer dereferences, data corruption, or
continued execution on a failed resource:

    fopen("data.txt", "r");          // NULL on failure, silently dropped
    recv(sock, buf, 1024, 0);        // -1 or 0 undetected
    write(fd, buf, n);               // partial write undetected

FP guards (all handled structurally — the regex only fires when the call is the
FIRST meaningful token on the line):
    FILE *fp = fopen(...);           // assignment → fp=... leads the line
    if (fopen(...))                  // condition → 'if' leads the line
    return fopen(...);               // return → 'return' leads the line
    (void)fopen(...);                // explicit discard → '(' leads the line
    n = recv(sock, buf, len, 0);     // assignment → variable leads the line
"""
import os
import re
import logging
from typing import List, Dict, Any

logger = logging.getLogger("RetvalCheck")

# Functions whose return value must be checked.
_MUST_CHECK_FNS = frozenset({
    "fopen", "freopen",
    "fgets",
    "fread", "fwrite",
    "recv", "recvfrom", "recvmsg",
    "read", "write",
    "send", "sendto", "sendmsg",
    "connect", "bind", "listen", "accept", "socket",
    "malloc", "calloc", "realloc",
})

# Line matches when the function call is the FIRST token (after whitespace).
# Any assignment, return, cast-to-void, or nested call puts something else first.
_STMT_CALL_RE = re.compile(
    r"^\s*(" + "|".join(sorted(_MUST_CHECK_FNS)) + r")\s*\("
)

# Forward-declaration filter: if the first non-whitespace token inside the
# argument list is a C/C++ type keyword (optionally preceded by cv-qualifiers),
# the line is a prototype/forward-declaration, NOT a call statement.
# Example false positive:  recv(int, char *, size_t, int);   ← extern "C" decl
# Counter-example kept:    malloc(sizeof(int))               ← sizeof ≠ type kw
_DECL_ARGS_RE = re.compile(
    r"^\s*(?:const\s+|volatile\s+|unsigned\s+|signed\s+|struct\s+|union\s+|enum\s+)*"
    r"(?:void|int|char|short|long|float|double|"
    r"size_t|ssize_t|wchar_t|bool|ptrdiff_t|"
    r"uint8_t|uint16_t|uint32_t|uint64_t|"
    r"int8_t|int16_t|int32_t|int64_t)\b"
)

# Well-known platform/Windows/POSIX typedef names that appear as the first
# argument type in forward declarations but are not in _DECL_ARGS_RE because
# they are not C99/C11 built-in keywords.
_KNOWN_PLATFORM_TYPES: frozenset = frozenset({
    "HANDLE", "DWORD", "WORD", "BOOL", "BYTE", "UINT", "INT", "LONG",
    "ULONG", "HRESULT", "HWND", "HMODULE", "SOCKET", "LPVOID",
    "LPCSTR", "LPSTR", "LPCWSTR", "LPWSTR",
    "socklen_t", "pid_t", "uid_t", "gid_t", "mode_t", "off_t",
    "ino_t", "dev_t", "nfds_t", "sa_family_t", "in_addr_t",
    "FILE", "DIR",
})

# Detects function-pointer typedef declarations:
#   typedef void (*CB)(int x);
#   typedef ssize_t (*read_fn)(int, void *, size_t);
# These are TYPE DECLARATIONS, not callable functions.  Lines matching this
# pattern must be skipped before any call-statement or typedef-name analysis
# to prevent spurious findings and incorrect typedef name captures.
_TYPEDEF_FN_PTR_RE = re.compile(r"\btypedef\b.*\(\s*\*\s*\w+\s*\)")

# Function definition / declaration prefix filter.
# Lines that begin with a storage-class specifier, type qualifier, compiler
# attribute, or platform annotation cannot be standalone call statements.
# This is a defense-in-depth guard; _STMT_CALL_RE already requires the
# monitored function name to be the FIRST token, so 'static inline ssize_t
# read(...)' and '__attribute__((visibility("default"))) ssize_t write(...)'
# would never match _STMT_CALL_RE.  The explicit filter makes the guarantee
# visible and protects against future regex changes.
_FUNCDEF_PREFIX_RE = re.compile(
    r"^\s*(?:static|extern|inline|__inline__|__forceinline|_Noreturn"
    r"|__declspec\s*\(|__attribute__\s*\()"
)

# Captures the last identifier before the closing semicolon of a typedef.
# Works for simple typedefs (typedef int Foo;) and struct typedefs
# (typedef struct { … } Bar;) — not for function-pointer typedefs (handled
# by the _TYPEDEF_FN_PTR_RE pre-filter above).
_TYPEDEF_LAST_NAME_RE = re.compile(r"^\s*typedef\b.+\b(\w+)\s*;")

# Matches the very first identifier in the (already-trimmed) argument text.
_FIRST_ARG_IDENT_RE = re.compile(r"^\s*([A-Za-z_]\w*)")

_DESCRIPTIONS: Dict[str, str] = {
    "fopen":    "fopen() return value discarded — NULL means file open failed (CWE-252).",
    "freopen":  "freopen() return value discarded — NULL means failure (CWE-252).",
    "fgets":    "fgets() return value discarded — NULL means EOF or error (CWE-252).",
    "fread":    "fread() return value discarded — short count indicates read error (CWE-252).",
    "fwrite":   "fwrite() return value discarded — short count indicates write error (CWE-252).",
    "recv":     "recv() return value discarded — -1 means error, 0 means disconnect (CWE-252).",
    "recvfrom": "recvfrom() return value discarded — -1 means error (CWE-252).",
    "recvmsg":  "recvmsg() return value discarded — -1 means error (CWE-252).",
    "read":     "read() return value discarded — -1 means error, 0 means EOF (CWE-252).",
    "write":    "write() return value discarded — -1 means error, short write = partial (CWE-252).",
    "send":     "send() return value discarded — -1 means error (CWE-252).",
    "sendto":   "sendto() return value discarded — -1 means error (CWE-252).",
    "sendmsg":  "sendmsg() return value discarded — -1 means error (CWE-252).",
    "connect":  "connect() return value discarded — -1 means connection failed (CWE-252).",
    "bind":     "bind() return value discarded — -1 means bind failed (CWE-252).",
    "listen":   "listen() return value discarded — -1 means failure (CWE-252).",
    "accept":   "accept() return value discarded — -1 means error (CWE-252).",
    "socket":   "socket() return value discarded — -1 means socket creation failed (CWE-252).",
    "malloc":   "malloc() return value discarded — NULL means allocation failed; dereferencing it is UB (CWE-252).",
    "calloc":   "calloc() return value discarded — NULL means allocation failed; dereferencing it is UB (CWE-252).",
    "realloc":  "realloc() return value discarded — NULL means failure, old pointer leaked (CWE-252).",
}


def _clean(raw: str) -> str:
    """Strip comments and string/char literals."""
    code = re.sub(r"/\*.*?\*/", "", raw)
    code = code.split("//", 1)[0]
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
    code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
    return code


class RetvalCheckScanner:
    """Detect discarded return values of security-sensitive I/O functions (CWE-252)."""

    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp"):
            return []
        try:
            with open(filepath, encoding="utf-8", errors="ignore") as fh:
                code = fh.read()
        except OSError:
            return []
        return self._analyze(code, filepath)

    def _analyze(self, code: str, filename: str) -> List[Dict[str, Any]]:
        # Build a per-file typedef name set to suppress FPs on forward
        # declarations that use platform-specific or locally-defined typedef'd
        # types (e.g. HANDLE, DWORD, socklen_t) as argument types.
        # Function-pointer typedefs are skipped here because _TYPEDEF_LAST_NAME_RE
        # would capture a parameter name (the last word before ';') instead of
        # the type alias name, polluting typedef_names with spurious identifiers.
        typedef_names: set = set(_KNOWN_PLATFORM_TYPES)
        for raw_td in code.splitlines():
            cl_td = _clean(raw_td)
            if _TYPEDEF_FN_PTR_RE.search(cl_td):
                continue  # function-pointer typedef — skip, not a type alias name
            m_td = _TYPEDEF_LAST_NAME_RE.match(cl_td)
            if m_td:
                typedef_names.add(m_td.group(1))

        out: List[Dict[str, Any]] = []
        for lineno, raw in enumerate(code.splitlines(), start=1):
            cl = _clean(raw)
            # Pre-filter 1: function definition / declaration prefix — static,
            # extern, inline, __attribute__, __declspec, _Noreturn.  These lines
            # cannot be standalone call statements (defense-in-depth guard).
            if _FUNCDEF_PREFIX_RE.match(cl):
                continue
            # Pre-filter 2: typedef function-pointer declarations are type aliases,
            # not callable statements.  Skipping prevents spurious findings when
            # a monitored name (e.g. 'read', 'write') appears as the pointer name.
            if _TYPEDEF_FN_PTR_RE.search(cl):
                continue
            m = _STMT_CALL_RE.match(cl)
            if not m:
                continue
            # Reject forward declarations: extern "C" void recv(int, char *, ...);
            # The regex matched because the function name led the line (no return
            # type token), but the argument list starts with a C type keyword.
            if _DECL_ARGS_RE.match(cl[m.end():]):
                continue
            # Additional FP guard: first argument token is a typedef'd or
            # known platform-specific type → forward declaration, skip.
            m_first = _FIRST_ARG_IDENT_RE.match(cl[m.end():])
            if m_first and m_first.group(1) in typedef_names:
                continue
            fn = m.group(1)
            desc = _DESCRIPTIONS.get(fn, f"{fn}() return value discarded (CWE-252).")
            out.append({
                "file": filename,
                "line": lineno,
                "cwe": "CWE-252",
                "rule_id": f"unchecked-retval-{fn}",
                "severity": "Required",
                "engine": "retval-check",
                "finding_type": "bug",
                "security_category": "error-handling",
                "standard": "CWE",
                "description": desc,
            })
        return out
