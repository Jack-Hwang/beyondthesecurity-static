"""Bug Finder style token scanner: concurrency (7 ids) + code quality (4 ids).

Clean-room, static, token-level implementation over the defects_catalog ids
that the catalog probe (verifier.rules.catalogs.entries) actually defines on
2026-11-15 for the BLOCKING*/THREAD*/ATOMIC*/MULTI*/COPY_*/ALMOST_* families:

    concurrency (7):  BLOCKING_WHILE_LOCKED, THREAD_KILLED_WITH_SIGNAL,
                      ATOMIC_VAR_ACCESS_TWICE, ATOMIC_VAR_SEQUENCE_NOT_ATOMIC,
                      THREAD_MEM_LEAK, MULTI_MUTEX_WITH_ONE_COND_VAR,
                      MULTI_STMT_MACRO
    quality (4):      COPY_PASTE, COPY_PASTE_ERROR, ALMOST_DUPLICATED_CODE,
                      COPY_MODIFYING_SOURCE

The probe prefixes MT_ / NON_MT / PREEMPT / MULTI_THREADED returned NO ids in
defects_catalog, so there is nothing to implement (or honestly not implement)
for those families - verified, not assumed.

Implemented rules (token heuristics):
  BLOCKING_WHILE_LOCKED        blocking call between pthread_mutex_lock/unlock
                               of the same mutex (pthread_cond_wait is
                               intentionally excluded: it is designed to
                               release the mutex while waiting).
  THREAD_KILLED_WITH_SIGNAL    any use of pthread_kill (dangerous API).
  ATOMIC_VAR_ACCESS_TWICE      two consecutive atomic operations on the same
                               atomic variable with no other access between.
  ATOMIC_VAR_SEQUENCE_NOT_ATOMIC  a plain (non-atomic) write to the variable
                               sandwiched between atomic operations on it.
  THREAD_MEM_LEAK              pthread_create thread id never joined/detached;
                               thread routine with malloc > free imbalance
                               (allocations directly returned are excluded).
  MULTI_MUTEX_WITH_ONE_COND_VAR  one condition variable used with >= 2
                               distinct mutexes across pthread_cond_wait calls.
  MULTI_STMT_MACRO             #define body with >= 2 statements not wrapped
                               in do { ... } while (0).
  COPY_PASTE                   function bodies with identical raw token
                               sequences (verbatim duplicate).
  COPY_PASTE_ERROR             near-duplicate pair whose differences are
                               ONLY constants/variables (copy with a
                               possibly-missed update).
  ALMOST_DUPLICATED_CODE       normalized 5-gram similarity >= 0.8 pair whose
                               differences involve control/operator tokens.

Honest non-implementation:
  COPY_MODIFYING_SOURCE        deciding which of two files is the *source*
                               and that the copy modifies it requires a
                               cross-file original-vs-copy diff; this module
                               scans one source text at a time.  See RULE_MAP.

Known static-analysis limits (documented, not modeled):
  - data races and lock-ordering (deadlock cycles) are NOT modeled;
  - macros that hide pthread/atomic calls, and non-simple lock/thread
    expressions (e.g. ``&ctx->lock``), are skipped rather than guessed;
  - the duplication similarity threshold is configurable
    (DUP_SIMILARITY_THRESHOLD) and calibrated on normalized tokens, so two
    functions that differ only in identifier names are structural duplicates;
  - C++ member-form atomics (``x.load()``/``x.store()``) are best-effort and
    may over-approximate non-atomic classes with the same method names.

Finding contract (stable):
    scan(source: str, file: str = "<source>") -> list[dict]
    each dict: {"id", "severity", "file", "line", "message"}
"""

from __future__ import annotations

import difflib
import re
from collections import Counter
from typing import Dict, List, Optional, Tuple

CATALOG_IDS: List[str] = [
    # concurrency (7)
    "BLOCKING_WHILE_LOCKED",
    "THREAD_KILLED_WITH_SIGNAL",
    "ATOMIC_VAR_ACCESS_TWICE",
    "ATOMIC_VAR_SEQUENCE_NOT_ATOMIC",
    "THREAD_MEM_LEAK",
    "MULTI_MUTEX_WITH_ONE_COND_VAR",
    "MULTI_STMT_MACRO",
    # code quality (4)
    "COPY_PASTE",
    "COPY_PASTE_ERROR",
    "ALMOST_DUPLICATED_CODE",
    "COPY_MODIFYING_SOURCE",
]

RULE_MAP: Dict[str, Dict[str, object]] = {
    "BLOCKING_WHILE_LOCKED": {
        "implemented": True,
        "severity": "high",
        "note": "blocking call inside pthread_mutex_lock/unlock region of the "
                "same mutex; cond-wait excluded (releases the mutex).",
    },
    "THREAD_KILLED_WITH_SIGNAL": {
        "implemented": True,
        "severity": "medium",
        "note": "approximation: any pthread_kill use is flagged (signal "
                "delivery races vs. thread lifecycle).",
    },
    "ATOMIC_VAR_ACCESS_TWICE": {
        "implemented": True,
        "severity": "medium",
        "note": "two consecutive atomic ops on the same variable (the pair "
                "itself is not atomic; often a double-evaluation smell).",
    },
    "ATOMIC_VAR_SEQUENCE_NOT_ATOMIC": {
        "implemented": True,
        "severity": "high",
        "note": "plain write to an atomic variable between atomic ops on it "
                "defeats the atomic protocol.",
    },
    "THREAD_MEM_LEAK": {
        "implemented": True,
        "severity": "medium",
        "note": "pthread_create id never joined/detached, or thread routine "
                "with malloc/calloc/realloc count > free count (returned "
                "allocations excluded).",
    },
    "MULTI_MUTEX_WITH_ONE_COND_VAR": {
        "implemented": True,
        "severity": "high",
        "note": "one pthread_cond_t awaited with >= 2 distinct mutexes "
                "(lost-wakeup / deadlock prone).",
    },
    "MULTI_STMT_MACRO": {
        "implemented": True,
        "severity": "low",
        "note": "#define body with >= 2 statements and no do{}while(0) wrap.",
    },
    "COPY_PASTE": {
        "implemented": True,
        "severity": "low",
        "note": "function bodies with identical raw token sequences "
                "(signature excludes the function name and parameters).",
    },
    "COPY_PASTE_ERROR": {
        "implemented": True,
        "severity": "medium",
        "note": "duplicate pair where EVERY difference is a constant or "
                "identifier token - suspected copy with missed update.",
    },
    "ALMOST_DUPLICATED_CODE": {
        "implemented": True,
        "severity": "low",
        "note": "normalized 5-gram similarity >= DUP_SIMILARITY_THRESHOLD "
                "with structural (operator/keyword) differences.",
    },
    "COPY_MODIFYING_SOURCE": {
        "implemented": False,
        "severity": None,
        "note": "honest non-implementation: identifying which file is the "
                "copy and that it MODIFIES its source requires a cross-file "
                "original-vs-copy diff; this scanner sees one source text at "
                "a time.  Same-file near-duplicates are covered by "
                "COPY_PASTE_ERROR / ALMOST_DUPLICATED_CODE instead.",
    },
}

# --- tunables ---------------------------------------------------------------
DUP_SIMILARITY_THRESHOLD = 0.8   # normalized 5-gram Jaccard
NGRAM = 5
DUP_MIN_BODY_TOKENS = 9          # skip trivial bodies (getters, wrappers)

# --- C token vocabulary -----------------------------------------------------
KEYWORDS = {
    "if", "else", "while", "for", "do", "switch", "case", "default",
    "return", "break", "continue", "goto", "sizeof", "static", "const",
    "volatile", "register", "extern", "typedef", "struct", "union", "enum",
    "void", "int", "char", "short", "long", "float", "double", "signed",
    "unsigned", "_Bool", "bool", "true", "false", "inline", "restrict",
    "_Atomic", "auto", "_Alignof", "_Static_assert", "_Noreturn",
}
TYPE_KEYWORDS = {
    "volatile", "const", "int", "char", "short", "long", "unsigned",
    "signed", "float", "double", "void", "_Bool", "bool", "struct",
    "enum", "union", "register", "restrict", "_Atomic",
}

BLOCKING_CALLS = {
    "sleep", "usleep", "nanosleep", "Sleep",
    "read", "pread", "readv", "fread", "fgets", "fgetws", "gets", "gets_s",
    "getchar", "fgetc", "getline", "getdelim", "scanf", "fscanf",
    "recv", "recvfrom", "recvmsg", "recvmmsg",
    "accept", "accept4", "connect",
    "wait", "waitpid", "waitid", "wait3", "wait4",
    "poll", "ppoll", "select", "msgrcv", "pause",
    "sem_wait", "sem_timedwait", "mq_receive",
}
# pthread_cond_wait / pthread_cond_timedwait deliberately NOT in the set.

ATOMIC_C11_FUNCS = {
    "atomic_load", "atomic_load_explicit",
    "atomic_store", "atomic_store_explicit",
    "atomic_exchange", "atomic_exchange_explicit",
    "atomic_compare_exchange_strong", "atomic_compare_exchange_strong_explicit",
    "atomic_compare_exchange_weak", "atomic_compare_exchange_weak_explicit",
    "atomic_fetch_add", "atomic_fetch_add_explicit",
    "atomic_fetch_sub", "atomic_fetch_sub_explicit",
    "atomic_fetch_and", "atomic_fetch_and_explicit",
    "atomic_fetch_or", "atomic_fetch_or_explicit",
    "atomic_fetch_xor", "atomic_fetch_xor_explicit",
    "atomic_flag_test_and_set", "atomic_flag_test_and_set_explicit",
    "atomic_flag_clear", "atomic_flag_clear_explicit",
}
MEMBER_ATOMIC_METHODS = {
    "load", "store", "exchange",
    "fetch_add", "fetch_sub", "fetch_and", "fetch_or", "fetch_xor",
    "compare_exchange_strong", "compare_exchange_weak",
}

ASSIGN_OPS = {"=", "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
              "<<=", ">>="}
ALLOC_FUNCS = {"malloc", "calloc", "realloc", "strdup", "strndup",
               "aligned_alloc"}

_PUNCT3 = ("<<=", ">>=", "...")
_PUNCT2 = ("==", "!=", "<=", ">=", "&&", "||", "<<", ">>",
           "+=", "-=", "*=", "/=", "%=", "&=", "|=", "^=",
           "->", "++", "--", "::")


# ---------------------------------------------------------------------------
# source preparation
# ---------------------------------------------------------------------------
def _mask(source: str) -> str:
    """Blank comments and string/char literal contents, keep newlines."""
    out: List[str] = []
    i, n = 0, len(source)
    while i < n:
        c = source[i]
        if c == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and source[i + 1] == "*":
            j = source.find("*/", i + 2)
            seg = source[i:] if j < 0 else source[i:j + 2]
            out.extend(ch if ch == "\n" else " " for ch in seg)
            i = n if j < 0 else j + 2
            continue
        if c in "\"'":
            quote = c
            out.append(quote)
            i += 1
            while i < n:
                if source[i] == "\\" and i + 1 < n:
                    out.append("  ")
                    i += 2
                    continue
                if source[i] == quote:
                    out.append(quote)
                    i += 1
                    break
                if source[i] == "\n":  # unterminated literal
                    out.append("\n")
                    i += 1
                    break
                out.append(" ")
                i += 1
            continue
        out.append(c)
        i += 1
    return "".join(out)


def _tokenize(source: str) -> List[Tuple[str, str, int]]:
    """Tokenize original source: (kind, text, line); comments are skipped,
    string/char literals keep their contents."""
    tokens: List[Tuple[str, str, int]] = []
    i, n, line = 0, len(source), 1
    while i < n:
        c = source[i]
        if c == "\n":
            line += 1
            i += 1
            continue
        if c in " \t\r\f\v":
            i += 1
            continue
        if c == "/" and i + 1 < n and source[i + 1] == "/":
            j = source.find("\n", i)
            i = n if j < 0 else j
            continue
        if c == "/" and i + 1 < n and source[i + 1] == "*":
            j = source.find("*/", i + 2)
            if j < 0:
                line += source.count("\n", i)
                i = n
            else:
                line += source.count("\n", i, j + 2)
                i = j + 2
            continue
        if c in "\"'":
            quote = c
            j = i + 1
            start_line = line
            while j < n:
                if source[j] == "\\" and j + 1 < n:
                    j += 2
                    continue
                if source[j] == quote:
                    j += 1
                    break
                if source[j] == "\n":
                    break
                j += 1
            tokens.append(("str" if quote == '"' else "char",
                           source[i:j], start_line))
            line += source.count("\n", i, j)
            i = j
            continue
        if c.isalpha() or c == "_":
            j = i
            while j < n and (source[j].isalnum() or source[j] == "_"):
                j += 1
            tokens.append(("id", source[i:j], line))
            i = j
            continue
        if c.isdigit() or (c == "." and i + 1 < n and source[i + 1].isdigit()):
            j = i
            while j < n and (source[j].isalnum() or source[j] in "._"):
                j += 1
            tokens.append(("num", source[i:j], line))
            i = j
            continue
        if source[i:i + 3] in _PUNCT3:
            tokens.append(("punct", source[i:i + 3], line))
            i += 3
            continue
        if source[i:i + 2] in _PUNCT2:
            tokens.append(("punct", source[i:i + 2], line))
            i += 2
            continue
        tokens.append(("punct", c, line))
        i += 1
    return tokens


def _directive_line_set(masked: str) -> set:
    """Zero-based line indices of preprocessor logical lines (with \\\\\n
    continuations expanded)."""
    lines = masked.split("\n")
    out: set = set()
    i = 0
    while i < len(lines):
        if lines[i].lstrip().startswith("#"):
            out.add(i)
            j = i
            while lines[j].rstrip().endswith("\\") and j + 1 < len(lines):
                j += 1
                out.add(j)
            i = j + 1
        else:
            i += 1
    return out


# ---------------------------------------------------------------------------
# function extraction
# ---------------------------------------------------------------------------
def _header_name(tokens: List[Tuple[str, str, int]],
                 brace_idx: int) -> Optional[Tuple[str, int]]:
    """If tokens[brace_idx] == '{' opens a function body, return (name, line)."""
    p = brace_idx - 1
    if p < 0:
        return None
    if tokens[p][1] == "(":
        r = p
    elif tokens[p][1] == ")":
        depth = 0
        r = p
        while r >= 0:
            t = tokens[r][1]
            if t == ")":
                depth += 1
            elif t == "(":
                depth -= 1
                if depth == 0:
                    break
            r -= 1
        if r < 0 or depth != 0:
            return None
    else:
        return None
    if r - 1 < 0:
        return None
    kind, name, line = tokens[r - 1]
    if kind != "id" or name in KEYWORDS:
        return None
    for k in range(r, brace_idx):
        if tokens[k][1] == ";":
            return None
    return name, line


def _extract_functions(tokens: List[Tuple[str, str, int]]
                       ) -> List[Dict[str, object]]:
    funcs: List[Dict[str, object]] = []
    i, n = 0, len(tokens)
    while i < n:
        if tokens[i][1] == "{":
            header = _header_name(tokens, i)
            if header is not None:
                depth = 1
                j = i + 1
                while j < n and depth:
                    if tokens[j][1] == "{":
                        depth += 1
                    elif tokens[j][1] == "}":
                        depth -= 1
                    j += 1
                body = tokens[i + 1:j - 1] if depth == 0 else tokens[i + 1:j]
                funcs.append({"name": header[0], "name_line": header[1],
                              "body": list(body)})
                i = j
                continue
        i += 1
    return funcs


# ---------------------------------------------------------------------------
# small token helpers
# ---------------------------------------------------------------------------
def _deref_arg(tokens, open_idx: int) -> Optional[str]:
    """Name of a simple ``(&)name`` argument right after tokens[open_idx]=='('."""
    k = open_idx + 1
    if k >= len(tokens):
        return None
    if tokens[k][1] == "&":
        k += 1
    if k < len(tokens) and tokens[k][0] == "id":
        return tokens[k][1]
    return None


def _split_args(tokens, open_idx: int):
    """Split top-level call arguments into (start, end) index ranges.
    Returns (ranges, close_idx) or (None, None)."""
    args = []
    depth = 0
    start = open_idx + 1
    k = open_idx + 1
    n = len(tokens)
    while k < n:
        t = tokens[k][1]
        if t in "([{":
            depth += 1
        elif t in ")]}":
            if t == ")" and depth == 0:
                if start < k:
                    args.append((start, k))
                return args, k
            depth -= 1
        elif t == "," and depth == 0:
            if start < k:
                args.append((start, k))
            start = k + 1
        k += 1
    return None, None


def _arg_simple_name(tokens, rng) -> Optional[str]:
    if rng is None:
        return None
    start, end = rng
    width = end - start
    if width == 1 and tokens[start][0] == "id":
        return tokens[start][1]
    if width == 2 and tokens[start][1] == "&" and tokens[start + 1][0] == "id":
        return tokens[start + 1][1]
    return None


def _first_arg_target(body, open_idx: int) -> Optional[str]:
    """First non-type identifier at paren depth 0 of the argument list."""
    depth = 0
    k = open_idx + 1
    n = len(body)
    while k < n:
        kind, text, _ = body[k]
        if text in "([{":
            depth += 1
        elif text in ")]}":
            if text == ")" and depth == 0:
                return None
            depth -= 1
        elif depth == 0 and text == ",":
            return None
        elif depth == 0 and kind == "id" and text not in TYPE_KEYWORDS:
            return text
        k += 1
    return None


# ---------------------------------------------------------------------------
# concurrency rules
# ---------------------------------------------------------------------------
def _r_blocking_while_locked(tokens, file: str) -> List[dict]:
    findings: List[dict] = []
    seen: set = set()
    n = len(tokens)
    for i in range(n - 1):
        if tokens[i][1] != "pthread_mutex_lock" or tokens[i + 1][1] != "(":
            continue
        mutex = _deref_arg(tokens, i + 1)
        if mutex is None:
            continue
        depth = 0
        j = i + 2
        while j < n:
            t = tokens[j][1]
            if t == "{":
                depth += 1
            elif t == "}":
                depth -= 1
                if depth < 0:
                    break  # left the enclosing scope without unlocking
            elif t == "pthread_mutex_unlock" and j + 1 < n \
                    and tokens[j + 1][1] == "(":
                if _deref_arg(tokens, j + 1) == mutex:
                    break  # critical section ended
            elif (tokens[j][0] == "id" and t in BLOCKING_CALLS
                  and j + 1 < n and tokens[j + 1][1] == "("
                  and (j == 0 or tokens[j - 1][1] not in (".", "->", "::", "&"))
                  and (j, t) not in seen):
                seen.add((j, t))
                findings.append({
                    "id": "BLOCKING_WHILE_LOCKED",
                    "severity": RULE_MAP["BLOCKING_WHILE_LOCKED"]["severity"],
                    "file": file,
                    "line": tokens[j][2],
                    "message": "blocking call '%s()' may sleep while mutex "
                               "'%s' is held (locked at line %d)"
                               % (t, mutex, tokens[i][2]),
                })
            j += 1
    return findings


def _r_thread_killed(tokens, file: str) -> List[dict]:
    findings: List[dict] = []
    for kind, text, line in tokens:
        if kind == "id" and text == "pthread_kill":
            findings.append({
                "id": "THREAD_KILLED_WITH_SIGNAL",
                "severity": RULE_MAP["THREAD_KILLED_WITH_SIGNAL"]["severity"],
                "file": file,
                "line": line,
                "message": "pthread_kill() delivers an asynchronous signal to "
                           "a thread; using signals to kill threads races "
                           "with cleanup and can corrupt shared state",
            })
    return findings


def _atomic_target_events(body) -> List[Tuple[int, int, str]]:
    """[(token index, line, variable)] for atomic operations in a body."""
    events: List[Tuple[int, int, str]] = []
    n = len(body)
    for i in range(n):
        kind, text, line = body[i]
        target = None
        if kind == "id" and i + 1 < n and body[i + 1][1] == "(":
            is_gnu = text.startswith("__atomic_") or text.startswith("__sync_")
            if (is_gnu and "fence" not in text) or text in ATOMIC_C11_FUNCS:
                target = _first_arg_target(body, i + 1)
        elif (kind == "id" and text in MEMBER_ATOMIC_METHODS
              and i + 1 < n and body[i + 1][1] == "("
              and i >= 2 and body[i - 1][1] in (".", "->")
              and body[i - 2][0] == "id"
              and body[i - 2][1] not in KEYWORDS):
            target = body[i - 2][1]  # best-effort std::atomic member form
        if target:
            events.append((i, line, target))
    return events


def _plain_write_events(body, watch: set) -> List[Tuple[int, int, str]]:
    """[(token index, line, variable)] plain (non-atomic) writes to watched
    variables: assignment, compound assignment, ++/--, and a[i] = ..."""
    out: List[Tuple[int, int, str]] = []
    n = len(body)
    for i in range(n):
        kind, text, line = body[i]
        if kind != "id" or text not in watch or text in KEYWORDS:
            continue
        prev = body[i - 1][1] if i > 0 else ""
        nxt = body[i + 1][1] if i + 1 < n else ""
        is_write = False
        if nxt in ASSIGN_OPS or nxt in ("++", "--"):
            is_write = True
        elif prev in ("++", "--"):
            is_write = True
        elif nxt == "[":
            depth = 0
            j = i + 1
            while j < n:
                t = body[j][1]
                if t == "[":
                    depth += 1
                elif t == "]":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            if j + 1 < n and body[j + 1][1] in ASSIGN_OPS:
                is_write = True
        if is_write:
            out.append((i, line, text))
    return out


def _r_atomic_rules(fn: Dict[str, object], file: str) -> List[dict]:
    body = fn["body"]
    aev = _atomic_target_events(body)
    if not aev:
        return []
    watch = {v for _, _, v in aev}
    per_var: Dict[str, List[Tuple[int, int, str]]] = {}
    for seq, line, var in aev:
        per_var.setdefault(var, []).append((seq, line, "atomic"))
    for seq, line, var in _plain_write_events(body, watch):
        per_var.setdefault(var, []).append((seq, line, "plain"))

    findings: List[dict] = []
    for var, evs in per_var.items():
        evs.sort()
        for k in range(len(evs) - 1):
            if evs[k][2] == "atomic" and evs[k + 1][2] == "atomic":
                findings.append({
                    "id": "ATOMIC_VAR_ACCESS_TWICE",
                    "severity": RULE_MAP["ATOMIC_VAR_ACCESS_TWICE"]["severity"],
                    "file": file,
                    "line": evs[k + 1][1],
                    "message": "atomic variable '%s' receives two consecutive "
                               "atomic operations (lines %d and %d); the pair "
                               "is not atomic as a whole - double evaluation "
                               "or redundant re-read suspected"
                               % (var, evs[k][1], evs[k + 1][1]),
                })
        for k in range(len(evs) - 2):
            if (evs[k][2] == "atomic" and evs[k + 1][2] == "plain"
                    and evs[k + 2][2] == "atomic"):
                findings.append({
                    "id": "ATOMIC_VAR_SEQUENCE_NOT_ATOMIC",
                    "severity":
                        RULE_MAP["ATOMIC_VAR_SEQUENCE_NOT_ATOMIC"]["severity"],
                    "file": file,
                    "line": evs[k + 1][1],
                    "message": "plain (non-atomic) write to '%s' at line %d is "
                               "interleaved between atomic operations on '%s'; "
                               "the mixed access defeats atomicity"
                               % (var, evs[k + 1][1], var),
                })
    return findings


def _r_thread_mem_leak(tokens, funcs: List[Dict[str, object]],
                       file: str) -> List[dict]:
    findings: List[dict] = []
    by_name: Dict[str, Dict[str, object]] = {}
    for fn in funcs:
        by_name.setdefault(fn["name"], fn)

    created: List[Tuple[str, int]] = []       # (tid, create line)
    routines: List[Tuple[Optional[str], int]] = []
    released: set = set()
    n = len(tokens)
    i = 0
    while i < n - 1:
        name = tokens[i][1]
        if tokens[i][0] == "id" and tokens[i + 1][1] == "(":
            if name == "pthread_create":
                args, _close = _split_args(tokens, i + 1)
                if args:
                    tid = _arg_simple_name(tokens, args[0]) if args else None
                    routine = (_arg_simple_name(tokens, args[2])
                               if len(args) >= 3 else None)
                    if tid is not None:
                        created.append((tid, tokens[i][2]))
                        routines.append((routine, tokens[i][2]))
            elif name in ("pthread_join", "pthread_detach"):
                args, _close = _split_args(tokens, i + 1)
                if args:
                    tid = _arg_simple_name(tokens, args[0])
                    if tid is not None:
                        released.add(tid)
        i += 1

    for tid, line in created:
        if tid not in released:
            findings.append({
                "id": "THREAD_MEM_LEAK",
                "severity": RULE_MAP["THREAD_MEM_LEAK"]["severity"],
                "file": file,
                "line": line,
                "message": "thread '%s' is created but never joined or "
                           "detached (no pthread_join/pthread_detach for it); "
                           "the thread resource leaks" % tid,
            })

    # routine malloc/free imbalance
    for routine, _create_line in routines:
        if routine is None or routine == "NULL" or routine not in by_name:
            continue
        body = by_name[routine]["body"]
        allocs: List[int] = []
        frees = 0
        m = len(body)
        for k in range(m - 1):
            kind, text, line = body[k]
            if kind != "id" or body[k + 1][1] != "(":
                continue
            if text in ALLOC_FUNCS:
                if k > 0 and body[k - 1][1] == "return":
                    continue  # ownership transferred to the caller
                allocs.append(line)
            elif text == "free":
                frees += 1
        if len(allocs) > frees:
            findings.append({
                "id": "THREAD_MEM_LEAK",
                "severity": RULE_MAP["THREAD_MEM_LEAK"]["severity"],
                "file": file,
                "line": by_name[routine]["name_line"],
                "message": "thread routine '%s' performs %d allocation(s) but "
                           "only %d free(s); %d allocation(s) may leak in the "
                           "thread path"
                           % (routine, len(allocs), frees,
                              len(allocs) - frees),
            })
    return findings


def _r_multi_mutex_one_cond(tokens, file: str) -> List[dict]:
    cond_mutexes: Dict[str, Dict[str, int]] = {}
    n = len(tokens)
    for i in range(n - 1):
        if tokens[i][0] != "id" or tokens[i + 1][1] != "(":
            continue
        if tokens[i][1] not in ("pthread_cond_wait", "pthread_cond_timedwait"):
            continue
        args, _close = _split_args(tokens, i + 1)
        if not args or len(args) < 2:
            continue
        cond = _arg_simple_name(tokens, args[0])
        mutex = _arg_simple_name(tokens, args[1])
        if cond is None or mutex is None:
            continue
        table = cond_mutexes.setdefault(cond, {})
        if mutex not in table:
            table[mutex] = tokens[i][2]
    findings: List[dict] = []
    for cond, table in cond_mutexes.items():  # first-seen order preserved
        if len(table) < 2:
            continue
        first_line = min(table.values())
        findings.append({
            "id": "MULTI_MUTEX_WITH_ONE_COND_VAR",
            "severity": RULE_MAP["MULTI_MUTEX_WITH_ONE_COND_VAR"]["severity"],
            "file": file,
            "line": first_line,
            "message": "condition variable '%s' is waited on with multiple "
                       "mutexes (%s); mixing mutexes on one condvar invites "
                       "lost wakeups and deadlock"
                       % (cond, ", ".join(sorted(table))),
        })
    return findings


def _is_do_while_wrapped(body: str) -> bool:
    compact = re.sub(r"\s+", "", body)
    return bool(re.match(r"^do\{.*\}while\([A-Za-z0-9_]+\);?$", compact))


def _r_multi_stmt_macro(masked: str, file: str) -> List[dict]:
    lines = masked.split("\n")
    findings: List[dict] = []
    i, n = 0, len(lines)
    while i < n:
        stripped = lines[i].lstrip()
        if stripped.startswith("#"):
            logical = lines[i]
            j = i
            while logical.rstrip().endswith("\\") and j + 1 < n:
                logical = logical.rstrip()[:-1] + " " + lines[j + 1]
                j += 1
            m = re.match(r"\s*#\s*define\s+([A-Za-z_]\w*)(\([^)]*\))?(.*)$",
                         logical)
            if m:
                body = m.group(3) or ""
                if body.count(";") >= 2 and not _is_do_while_wrapped(body):
                    findings.append({
                        "id": "MULTI_STMT_MACRO",
                        "severity": RULE_MAP["MULTI_STMT_MACRO"]["severity"],
                        "file": file,
                        "line": i + 1,
                        "message": "macro '%s' expands to multiple statements; "
                                   "wrap the body in 'do { ... } while (0)' so "
                                   "it stays safe inside unbraced if/else"
                                   % m.group(1),
                    })
            i = j + 1
            continue
        i += 1
    return findings


# ---------------------------------------------------------------------------
# code-quality rules (duplication)
# ---------------------------------------------------------------------------
def _normalize_token(kind: str, text: str) -> str:
    if kind == "id":
        return text if text in KEYWORDS else "ID"
    if kind == "num":
        return "NUM"
    if kind == "str":
        return "STR"
    if kind == "char":
        return "CHR"
    return text


def _ngrams(tokens: List[str], n: int = NGRAM) -> Counter:
    if len(tokens) < n:
        return Counter()
    return Counter(tuple(tokens[k:k + n]) for k in range(len(tokens) - n + 1))


def _jaccard(c1: Counter, c2: Counter) -> float:
    union = sum((c1 | c2).values())
    if union == 0:
        return 0.0
    inter = sum((c1 & c2).values())
    return inter / union


_VALUE_KINDS = {"id", "num", "str", "char"}


def _r_duplicates(funcs: List[Dict[str, object]], file: str) -> List[dict]:
    sigs: List[Optional[Tuple[Counter, list]]] = []
    for fn in funcs:
        raw = [(kind, text) for kind, text, _ in fn["body"]]
        if len(raw) < DUP_MIN_BODY_TOKENS:
            sigs.append(None)
            continue
        norm = [_normalize_token(k, t) for k, t in raw]
        sigs.append((_ngrams(norm), raw))

    findings: List[dict] = []
    count = len(funcs)
    for i in range(count):
        if sigs[i] is None:
            continue
        for j in range(i + 1, count):
            if sigs[j] is None:
                continue
            sim = _jaccard(sigs[i][0], sigs[j][0])
            if sim < DUP_SIMILARITY_THRESHOLD:
                continue
            raw_i, raw_j = sigs[i][1], sigs[j][1]
            name_i = funcs[i]["name"]
            name_j = funcs[j]["name"]
            line_j = funcs[j]["name_line"]
            if raw_i == raw_j:
                findings.append({
                    "id": "COPY_PASTE",
                    "severity": RULE_MAP["COPY_PASTE"]["severity"],
                    "file": file,
                    "line": line_j,
                    "message": "function '%s' body duplicates '%s' verbatim "
                               "(token-identical, similarity %.2f); extract "
                               "shared logic instead of copy-pasting"
                               % (name_j, name_i, sim),
                })
                continue
            sm = difflib.SequenceMatcher(a=raw_i, b=raw_j, autojunk=False)
            value_only = True
            example = None
            for tag, i1, i2, j1, j2 in sm.get_opcodes():
                if tag == "equal":
                    continue
                if tag != "replace":
                    value_only = False  # inserted/deleted statements
                    break
                left = raw_i[i1:i2]
                right = raw_j[j1:j2]
                if (any(k not in _VALUE_KINDS for k, _ in left)
                        or any(k not in _VALUE_KINDS for k, _ in right)):
                    value_only = False  # operator/keyword-level difference
                    break
                if example is None and left and right:
                    example = (left[0][1], right[0][1])
            if value_only:
                detail = ""
                if example:
                    detail = " (e.g. '%s' vs '%s')" % example
                findings.append({
                    "id": "COPY_PASTE_ERROR",
                    "severity": RULE_MAP["COPY_PASTE_ERROR"]["severity"],
                    "file": file,
                    "line": line_j,
                    "message": "'%s' appears copied from '%s' and only "
                               "constants/variables differ%s; a copy-paste "
                               "with a missed update is likely"
                               % (name_j, name_i, detail),
                })
            else:
                findings.append({
                    "id": "ALMOST_DUPLICATED_CODE",
                    "severity": RULE_MAP["ALMOST_DUPLICATED_CODE"]["severity"],
                    "file": file,
                    "line": line_j,
                    "message": "'%s' is a near-duplicate of '%s' (normalized "
                               "similarity %.2f); the copies have drifted - "
                               "refactor into one implementation"
                               % (name_j, name_i, sim),
                })
    return findings


# ---------------------------------------------------------------------------
# entry point
# ---------------------------------------------------------------------------
def scan(source: str, file: str = "<source>") -> List[dict]:
    """Scan one C/C++ source text; returns catalog-attributed findings."""
    masked = _mask(source)
    directives = _directive_line_set(masked)
    tokens = [t for t in _tokenize(source) if (t[2] - 1) not in directives]
    funcs = _extract_functions(tokens)

    findings: List[dict] = []
    findings.extend(_r_blocking_while_locked(tokens, file))
    findings.extend(_r_thread_killed(tokens, file))
    for fn in funcs:
        findings.extend(_r_atomic_rules(fn, file))
    findings.extend(_r_thread_mem_leak(tokens, funcs, file))
    findings.extend(_r_multi_mutex_one_cond(tokens, file))
    findings.extend(_r_multi_stmt_macro(masked, file))
    findings.extend(_r_duplicates(funcs, file))

    findings.sort(key=lambda f: (f["line"], f["id"]))
    return findings


__all__ = ["CATALOG_IDS", "RULE_MAP", "scan",
           "DUP_SIMILARITY_THRESHOLD", "NGRAM"]
