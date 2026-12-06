"""
Interprocedural, path-sensitive taint engine (Coverity-gap closure #1+#3, unified).

Ties the first-class CallGraph (callgraph.py) and the guard lattice (path_guard.py)
to the existing source/sink/sanitizer tables (tools/taint_scanner.py — one source of
truth) into a summary-based analysis in the shape a Coverity-class tool uses:

  1. build the call graph;
  2. compute FUNCTION SUMMARIES bottom-up (reverse-topological, fixpoint over
     recursion SCCs): for each function, which parameters flow to its return value,
     and which parameters reach a dangerous sink UNGUARDED inside it;
  3. re-walk every function with the completed summaries, propagating taint across
     call boundaries via those summaries and suppressing any sink DOMINATED by a
     validating / bounding / null / sanitizing guard on its path.

Labeled taint (origins are ("src", fn, line) or ("param", idx)) gives precise,
readable dataflow traces and lets a param-only flow become a reusable summary rather
than a premature finding. Conservative by construction — a guarded or sanitized flow
is not reported, and nothing is invented.
"""
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from misra_guard.dataflow.callgraph import (
    CallGraph, ParsedFunction, _canonical_template, _split_top_commas)
from misra_guard.dataflow.path_guard import GuardKind, GuardState, guards_from_condition
from misra_guard.frontend import cst_ir

try:
    from misra_guard.tools.taint_scanner import (
        _SOURCE_RETURNS, _SOURCE_OUTPARAMS, _SOURCE_SCANF, _SANITIZERS, _SINKS)
except Exception:                          # pragma: no cover - defensive fallback
    _SOURCE_RETURNS = {"getenv"}
    _SOURCE_OUTPARAMS = {"fgets": 0, "read": 1, "recv": 1}
    _SOURCE_SCANF = {"scanf": 1, "sscanf": 2}
    _SANITIZERS = {"escape", "sanitize"}
    _SINKS = {"system": [(0, "CWE-78", "Tainted data reaches system().")]}

# functions that copy taint from source arg(s) into a destination arg
_COPY_TAINT: Dict[str, Tuple[int, Optional[List[int]]]] = {
    "strcpy": (0, [1]), "strncpy": (0, [1]), "memcpy": (0, [1]), "memmove": (0, [1]),
    "strcat": (0, [1]), "strncat": (0, [1]), "stpcpy": (0, [1]),
    "sprintf": (0, None), "snprintf": (0, None), "vsprintf": (0, None),
    # vsnprintf(dst, size, fmt, ap) and vasprintf(&strp, fmt, ap) — copy taint from
    # format/args into the destination buffer (dst = arg 0 in both cases).
    "vsnprintf": (0, None), "vasprintf": (0, None),
}
_IDENT = re.compile(r"[A-Za-z_]\w*")
_CFLOW = {"if", "for", "while", "switch", "return", "sizeof", "else", "do"}
# allocators that return NULL on failure — a value from one is "maybe-null".
_ALLOC_MAYNULL = {"malloc", "calloc", "realloc", "strdup", "strndup", "aligned_alloc"}
_NULL_LIT = re.compile(r"^\(?\s*(?:NULL|0|nullptr|\([^)]*\)\s*0)\s*\)?$")
# A failed pointer dynamic_cast evaluates to nullptr. Reference casts are excluded:
# they throw std::bad_cast instead and are not nullable values.
_DYNAMIC_PTR_CAST = re.compile(
    r"^\s*dynamic_cast\s*<\s*[^<>]*\*\s*>\s*\(\s*(.*?)\s*\)\s*$", re.S)
_DYNAMIC_REF_CAST = re.compile(
    r"dynamic_cast\s*<\s*[^<>]*&\s*>\s*\(", re.S)
# unambiguous dereferences of a base pointer: p->f , p[i] , and a leading *p (a '*'
# NOT preceded by an identifier/paren/bracket, so a multiplication n*p is excluded).
_DEREF_MEMBER = re.compile(r"([A-Za-z_]\w*)\s*(?:->|\[)")
_DEREF_STAR = re.compile(r"(?<![\w)\]])\*\s*([A-Za-z_]\w*)")
# deallocators — freeing one of these frees the passed pointer.
_FREE_FUNCS = {"free", "kfree", "vfree", "g_free", "cJSON_Delete", "OPENSSL_free"}
_CALL_ARGS = re.compile(r"[A-Za-z_]\w*\s*\(([^()]*)\)")
# an access path: base identifier followed by any chain of .field / ->field / [idx].
# `cfg->opts.cmd` and `s.name` become single taint keys, so distinct struct fields
# (cfg.cmd vs cfg.safe) are tracked separately — FIELD-sensitive precision.
_PATH = re.compile(r"[A-Za-z_]\w*(?:\s*(?:\.|->)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])*")

# CWE-190 interprocedural integer-overflow detection (interproc-intovf)
# Bottom-up: patterns that mark a function as returning a potentially-overflowed value.
_RET_STRLEN  = re.compile(r'return\s+\w*strlen\w*\s*\(')          # strlen result returned raw
_RET_MUL     = re.compile(r'return\s+\w+\s*\*\s*\w+')             # product (may wrap before malloc)
_RET_ATOI    = re.compile(r'return\s+(?:atoi|atol|strtol|strtoul)\s*\(')  # unchecked string-to-int
# Forward: range-guard within 5 lines suppresses the finding.
_GUARD_RANGE = re.compile(r'if\s*\(.*[<>]=?\s*(?:0x[0-9A-Fa-f]+|\d+)')


def _idents(expr: str) -> List[str]:
    return [t for t in _IDENT.findall(expr) if t not in _CFLOW]


def _paths(expr: str) -> List[str]:
    """Maximal access paths in `expr`, canonicalized (`->`==`.`, subscripts dropped).
    For plain identifiers this equals _idents; for member access it keeps the whole
    path as one key (field sensitivity)."""
    out: List[str] = []
    for m in _PATH.finditer(expr):
        norm = re.sub(r"\[[^\]]*\]", "", m.group(0))
        norm = re.sub(r"\s*->\s*", ".", norm)
        norm = re.sub(r"\s*\.\s*", ".", norm).strip()
        if norm and norm.split(".")[0] not in _CFLOW:
            out.append(norm)
    return out


def _base(path: str) -> str:
    return path.split(".")[0]


def _labels_for(paths: List[str], taint: Dict[str, Set[tuple]]) -> Set[tuple]:
    """Taint of each path, unioned with its BASE variable's taint — so tainting a
    whole struct/pointer still covers its fields (soundness), while tainting one field
    does not leak to its siblings (precision)."""
    lbls: Set[tuple] = set()
    for p in paths:
        lbls |= taint.get(p, set())
        b = _base(p)
        if b != p:
            lbls |= taint.get(b, set())
    return lbls


def _assign_eq(stmt: str) -> Optional[int]:
    """Index of the first top-level '=' that is a plain assignment (not ==/!=/<=/>=/
    +=/-=/… and not inside parens/brackets)."""
    depth = 0
    for i, ch in enumerate(stmt):
        if ch in "([":
            depth += 1
        elif ch in ")]":
            depth -= 1
        elif ch == "=" and depth == 0:
            prev = stmt[i - 1] if i else " "
            nxt = stmt[i + 1] if i + 1 < len(stmt) else " "
            if prev not in "=!<>+-*/%&|^~" and nxt != "=":
                return i
    return None


def _first_call(expr: str) -> Optional[Tuple[str, List[str]]]:
    m = re.search(r"([A-Za-z_]\w*)(\s*<[^;{}()]*>)?\s*\(", expr)
    if not m:
        return None
    base_name = m.group(1)
    if base_name in _CFLOW:
        return None
    name = base_name + _canonical_template(m.group(2) or "")
    op = m.end() - 1
    depth, j = 0, op
    while j < len(expr):
        if expr[j] == "(":
            depth += 1
        elif expr[j] == ")":
            depth -= 1
            if depth == 0:
                break
        j += 1
    args = [a.strip() for a in _split_top_commas(expr[op + 1:j]) if a.strip()]
    return name, args


class _Summary:
    __slots__ = ("return_tainted_by", "sink_by_param", "may_return_null", "frees_param", "returns_alloc",
                 "may_overflow_on_return", "returns_source_taint", "source_sinks",
                 "may_throw", "may_terminate", "always_throws")

    def __init__(self):
        self.return_tainted_by: Set[int] = set()
        # pidx -> list of (cwe, msg, line[, via_callee, callee]) — a parameter can
        # reach MULTIPLE distinct sinks (e.g., both CWE-78 via system() and
        # CWE-120 via strcpy()).  Using a list instead of a single tuple means
        # all of them are propagated to callers.  The optional 4th/5th elements
        # (S3 FN closure) mark callee-mediated flows; older cached summaries
        # store 3-tuples and are read as not-callee-mediated.
        self.sink_by_param: Dict[int, List[tuple]] = {}
        self.may_return_null: bool = False                          # can return NULL to a caller
        self.frees_param: Set[int] = set()                          # frees these parameters
        self.returns_alloc: bool = False                            # returns a heap allocation
        self.may_overflow_on_return: bool = False                   # return value may overflow (CWE-190)
        # SA-4: track source-tainted returns (e.g. return getenv("x")) so callers
        # can propagate taint even when the callee takes NO parameters.
        self.returns_source_taint: bool = False                    # returns a value from a taint source
        # SA-4: direct source→sink flows INSIDE this function — reported when the
        # function is itself walked with emit=True, but we also record them here so
        # a chain can surface the sink location in a 3-hop trace.
        self.source_sinks: List[Tuple[str, str, int]] = []        # (cwe, msg, line) sinks already hit
        self.may_throw: Set[str] = set()                           # uncaught exception types
        self.may_terminate: bool = False                            # uncaught exception in noexcept
        self.always_throws: bool = False                           # no normal return/fallthrough

    def snapshot(self):
        sink_snap = tuple(
            (k, tuple(sorted(v)))
            for k, v in sorted(self.sink_by_param.items())
        )
        return (frozenset(self.return_tainted_by),
                sink_snap,
                self.may_return_null,
                frozenset(self.frees_param),
                self.returns_alloc,
                self.may_overflow_on_return,
                self.returns_source_taint,
                frozenset(self.may_throw),
                self.may_terminate,
                self.always_throws)

    def to_cache(self) -> Dict[str, Any]:
        return {
            "return_tainted_by": sorted(self.return_tainted_by),
            "sink_by_param": {str(k): [list(item) for item in values]
                              for k, values in self.sink_by_param.items()},
            "may_return_null": self.may_return_null,
            "frees_param": sorted(self.frees_param),
            "returns_alloc": self.returns_alloc,
            "may_overflow_on_return": self.may_overflow_on_return,
            "returns_source_taint": self.returns_source_taint,
            "source_sinks": [list(item) for item in self.source_sinks],
            "may_throw": sorted(self.may_throw),
            "may_terminate": self.may_terminate,
            "always_throws": self.always_throws,
        }

    @classmethod
    def from_cache(cls, value: Dict[str, Any]) -> "_Summary":
        summary = cls()
        summary.return_tainted_by = {int(v) for v in value.get("return_tainted_by", [])}
        summary.sink_by_param = {
            int(k): [tuple(item) for item in values]
            for k, values in dict(value.get("sink_by_param", {})).items()
        }
        summary.may_return_null = bool(value.get("may_return_null"))
        summary.frees_param = {int(v) for v in value.get("frees_param", [])}
        summary.returns_alloc = bool(value.get("returns_alloc"))
        summary.may_overflow_on_return = bool(value.get("may_overflow_on_return"))
        summary.returns_source_taint = bool(value.get("returns_source_taint"))
        summary.source_sinks = [tuple(item) for item in value.get("source_sinks", [])]
        summary.may_throw = {str(item) for item in value.get("may_throw", [])}
        summary.may_terminate = bool(value.get("may_terminate"))
        summary.always_throws = bool(value.get("always_throws"))
        return summary


class InterprocTaintEngine:
    def __init__(self, filename: str = "<source>", use_ir: Optional[bool] = None):
        self.filename = filename
        # use_ir: None -> auto (use the CST/IR statement stream when tree-sitter is
        # available); True/False -> force. Forcing False reproduces the exact regex
        # fallback (the roadmap's "tree-sitter OFF == prior behavior" contract).
        self.use_ir = use_ir
        self._ir_index = None
        self._ir_by_start = {}
        self.cache_stats = {"hits": 0, "memory_hits": 0, "persistent_hits": 0,
                            "misses": 0, "invalidated": 0}

    def _ir_on(self) -> bool:
        if self.use_ir is None:
            try:
                return cst_ir.available()
            except Exception:
                return False
        return bool(self.use_ir)

    def analyze(self, code: str) -> List[Dict[str, Any]]:
        cg = CallGraph.from_source(code)
        self._ir_index = None
        self._ir_by_start = {}
        if self._ir_on():
            try:
                cpp_suffixes = (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")
                language = "cpp" if str(self.filename).lower().endswith(cpp_suffixes) else "c"
                self._ir_index = cst_ir.index_by_name(code, language)
                if self._ir_index:
                    self._ir_by_start = {
                        ir_fn.start_line: ir_fn for ir_fn in self._ir_index.values()
                    }
            except Exception:
                self._ir_index = None
                self._ir_by_start = {}
        from misra_guard.dataflow.summary_cache import SUMMARY_CACHE
        namespace = str(self.filename)
        invalidated = SUMMARY_CACHE.prepare(namespace, cg)
        self.cache_stats = {"hits": 0, "memory_hits": 0, "persistent_hits": 0,
                            "misses": 0, "invalidated": len(invalidated)}
        summaries: Dict[str, _Summary] = {}
        dirty: Set[str] = set()
        for name in cg.functions:
            cached, cache_tier = SUMMARY_CACHE.get_with_tier(namespace, name)
            if cached is None:
                summaries[name] = _Summary()
                dirty.add(name)
                self.cache_stats["misses"] += 1
            else:
                summaries[name] = _Summary.from_cache(cached)
                self.cache_stats["hits"] += 1
                self.cache_stats[f"{cache_tier}_hits"] += 1
        # Seed nullable-return facts from the structured CFG before the summary
        # fixpoint. The flattened walk cannot distinguish `if (p) { ... }` from a
        # dominating guard and could otherwise erase a dynamic_cast null return path.
        for name, function in cg.functions.items():
            control = self._control_flow(function)
            if control is not None:
                self._rtti_cfg_findings(
                    function, control, summary=summaries[name], emit=False,
                    cg=cg, summaries=summaries)
        # 1+2. bottom-up summary fixpoint (repeat over the whole set until stable so
        #      recursion / mutual recursion SCCs converge)
        order = cg.reverse_topo()
        for _ in range(len(cg.functions) + 2):
            changed = False
            for name in order:
                if name not in dirty:
                    continue
                before = summaries[name].snapshot()
                self._walk(cg.functions[name], cg, summaries, emit=False)
                control = self._control_flow(cg.functions[name])
                if control is not None:
                    self._rtti_cfg_findings(
                        cg.functions[name], control, summary=summaries[name],
                        emit=False, cg=cg, summaries=summaries)
                if summaries[name].snapshot() != before:
                    changed = True
            if not changed:
                break
        for name, summary in summaries.items():
            SUMMARY_CACHE.put(namespace, name, summary.to_cache())
        # 3. emit findings with completed summaries
        # Names called anywhere in the TU — an entry function is one no other
        # function calls, so its parameters ARE external input.
        called_targets: Set[str] = set()
        for other in cg.functions.values():
            for site in other.calls:
                try:
                    called_targets.update(cg.resolve(site))
                except Exception:
                    continue
        findings: List[Dict[str, Any]] = []
        for name in cg.functions:
            findings.extend(self._walk(cg.functions[name], cg, summaries, emit=True,
                                       called_targets=called_targets))
            control = self._control_flow(cg.functions[name])
            if control is not None:
                findings.extend(self._rtti_cfg_findings(
                    cg.functions[name], control, emit=True,
                    cg=cg, summaries=summaries))
        # dedupe by (line, cwe)
        seen, out = set(), []
        for f in findings:
            key = (f["line"], f["cwe"])
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out

    # ── the shared walk (computes summary; emits findings when emit=True) ────────
    def _walk(self, fn: ParsedFunction, cg: CallGraph, summaries: Dict[str, "_Summary"],
              emit: bool, called_targets: Optional[Set[str]] = None) -> List[Dict[str, Any]]:
        taint: Dict[str, Set[tuple]] = {}
        guard = GuardState()
        # vars holding a possibly-NULL pointer: var -> (origin_fn, line, is_interproc)
        nullable: Dict[str, Tuple[str, int, bool]] = {}
        # pointers freed via a callee: var -> (origin_fn, line, is_interproc)
        freed: Dict[str, Tuple[str, int, bool]] = {}
        # heap allocations returned by callees, not yet freed: var -> (origin_fn, lineno)
        interproc_allocated: Dict[str, Tuple[str, int]] = {}
        findings: List[Dict[str, Any]] = []
        summ = summaries[fn.name]
        for idx, p in enumerate(fn.params):
            taint[p] = {("param", idx)}

        last_lineno = fn.start_line
        stream = self._statement_stream(fn)
        for stream_index, (lineno, line) in enumerate(stream):
            last_lineno = lineno
            if not line:
                continue
            mif = re.match(r"(?:\}\s*)?(?:else\s+)?if\s*\((.*)\)", line)
            if mif:
                cond = mif.group(1)
                tg, fg = guards_from_condition(cond)
                # After a terminating true arm (`if (!p) return;`) execution continues
                # on the false path. Ordinary if bodies use their true-path facts.
                # A variable is no longer proven non-null merely by appearing in a
                # condition such as `if (!p) p->member()`.
                active = fg if self._true_branch_exits(stream, stream_index, mif) else tg
                guard.apply(active)
                for var, kinds in active.items():
                    if GuardKind.NONNULL in kinds:
                        nullable.pop(var, None)
            for stmt in line.split(";"):
                stmt = stmt.strip()
                if stmt:
                    # The physical-line fallback may contain several statements on
                    # one line, so an if is not necessarily at the beginning of
                    # ``line``. Interpret that logical statement here as well. The
                    # CST/IR path already exposes the if as its own stream entry.
                    if mif is None:
                        stmt_if = re.match(r"(?:\}\s*)?(?:else\s+)?if\s*\((.*)\)", stmt)
                        if stmt_if:
                            true_guards, false_guards = guards_from_condition(
                                stmt_if.group(1))
                            tail = stmt[stmt_if.end():].lstrip(" \t{")
                            exits = bool(re.match(
                                r"^(?:return\b|throw\b|continue\b|break\b)", tail))
                            active = false_guards if exits else true_guards
                            guard.apply(active)
                            for var, kinds in active.items():
                                if GuardKind.NONNULL in kinds:
                                    nullable.pop(var, None)
                    self._stmt(stmt, lineno, fn, cg, summaries, summ, taint, guard,
                               nullable, freed, interproc_allocated, emit, findings)
        # At function exit: interproc-allocated pointers not freed/returned → resource leak.
        if emit:
            for var, (origin_fn, origin_line) in list(interproc_allocated.items()):
                findings.append(self._leak_finding(var, last_lineno, origin_fn, origin_line))
            # Cross-function integer overflow: completed summaries now available (forward pass).
            findings.extend(self._detect_interproc_overflow(fn, cg, summaries))
            # S3 FN closure: an ENTRY function whose unvalidated parameter
            # reaches OS command execution through a callee.
            findings.extend(self._param_sink_findings(fn, cg, summ, called_targets))
        return findings

    def _param_sink_findings(self, fn: ParsedFunction, cg: CallGraph, summ: "_Summary",
                             called_targets: Optional[Set[str]]) -> List[Dict[str, Any]]:
        """Entry-point parameter → command-execution sink through a callee.

        The summary pass records `sink_by_param` for parameter-origin taint but
        never surfaces it (no concrete ("src", ...) label exists).  For an ENTRY
        function — one no other function in the TU calls — the parameter IS the
        external input, so an unguarded param→system() flow through a callee is
        a real command injection (CWE-78).  Direct sinks inside the function
        itself (via_callee False) stay summary-only: flagging every helper that
        system()s its own argument is the caller's decision, not this pass's."""
        if not summ.sink_by_param:
            return []
        if called_targets is not None and fn.name in called_targets:
            return []                       # not an entry point
        out: List[Dict[str, Any]] = []
        for pidx in sorted(summ.sink_by_param):
            if pidx >= len(fn.params):
                continue
            pname = fn.params[pidx]
            for (cwe, msg, sline, *rest) in summ.sink_by_param[pidx]:
                if cwe != "CWE-78":
                    continue                # high-signal injection sinks only
                via_callee = bool(rest and rest[0])
                hop_fn = str(rest[1]) if len(rest) > 1 and rest[1] else ""
                if not via_callee:
                    continue
                flow = [
                    {"line": fn.start_line,
                     "desc": f"parameter '{pname}' of entry '{fn.name}()' is caller-controlled"},
                    {"line": sline,
                     "desc": (f"'{pname}' reaches OS command execution unvalidated "
                              f"inside {hop_fn or 'callee'}() [CWE-78]")},
                ]
                out.append({
                    "file": self.filename, "line": sline, "cwe": "CWE-78",
                    "severity": "Required", "engine": "interproc-param-sink",
                    "finding_type": "security", "security_category": "taint",
                    "standard": "CWE",
                    "description": (
                        f"Command injection: unvalidated parameter '{pname}' of entry "
                        f"function '{fn.name}()' reaches OS command execution via "
                        f"{hop_fn or 'a callee'} without sanitization — a "
                        f"caller-supplied string is run by the shell (CWE-78). "
                        f"Validate against an allowlist before executing."),
                    "flow": flow,
                    "flow_text": " -> ".join(f"L{s['line']}: {s['desc']}" for s in flow),
                })
        return out

    @staticmethod
    def _true_branch_exits(stream: List[Tuple[int, str]], index: int,
                           match: re.Match) -> bool:
        """Return True only when an if's true arm immediately terminates the path.

        The check supports both the CST/IR stream, where ``if`` and ``return`` are
        separate logical statements, and the physical-line fallback. It deliberately
        does not guess across an intervening statement.
        """
        line = stream[index][1]
        tail = line[match.end():].lstrip(" \t{")
        terminator = re.compile(r"^(?:return\b|throw\b|continue\b|break\b)")
        if terminator.match(tail):
            return True
        for _lineno, following in stream[index + 1:]:
            candidate = following.strip().lstrip("{").strip()
            if not candidate:
                continue
            return bool(terminator.match(candidate))
        return False

    def _rtti_cfg_findings(self, fn: ParsedFunction, root,
                           summary: Optional[_Summary] = None,
                           emit: bool = True,
                           cg: Optional[CallGraph] = None,
                           summaries: Optional[Dict[str, _Summary]] = None
                           ) -> List[Dict[str, Any]]:
        """Branch/exception-sensitive forward-null analysis for C++ RTTI results."""
        findings: List[Dict[str, Any]] = []
        reported: Set[Tuple[str, int, int]] = set()

        def dedupe(states):
            unique = {}
            for state in states:
                key = tuple(sorted(state.items()))
                unique[key] = state
            return list(unique.values())

        def dedupe_transfers(transfers):
            unique = {}
            for kind, state in transfers:
                key = (kind, tuple(sorted(state.items())))
                unique[key] = (kind, state)
            return list(unique.values())

        def guarded(states, facts):
            out = []
            for state in states:
                copy = dict(state)
                for var, kinds in facts.items():
                    if GuardKind.NONNULL in kinds:
                        copy.pop(var, None)
                out.append(copy)
            return dedupe(out)

        def report_derefs(text, lineno, states):
            if not emit:
                return
            for var in self._deref_bases(text):
                origins = sorted({state[var] for state in states if var in state})
                for origin_line in origins:
                    key = (var, lineno, origin_line)
                    if key not in reported:
                        reported.add(key)
                        findings.append(self._null_finding(
                            var, lineno, "dynamic_cast", origin_line))

        def thrown_type(text):
            expression = re.sub(r"^throw\b", "", text).strip()
            if not expression:
                return "..."
            match = re.match(r"((?:[A-Za-z_]\w*::)*[A-Za-z_]\w*)\s*[({]", expression)
            return match.group(1) if match else "unknown"

        def catches(spec, exception_type):
            if exception_type.startswith("__control_"):
                return False
            if "..." in spec:
                return True
            compact = re.sub(r"\b(?:const|volatile|class|struct)\b|[&*]", " ", spec)
            tokens = re.findall(r"(?:[A-Za-z_]\w*::)*[A-Za-z_]\w*", compact)
            types = [token for token in tokens
                     if token not in {"catch", "const", "volatile"}]
            if not types:
                return False
            caught_type = types[0]
            if caught_type == exception_type:
                return True
            # Resolve user-defined nominal exception inheritance through the same
            # class model used by virtual dispatch. Namespace spelling is retained
            # when available and simple-name equality is accepted as a fallback.
            if cg is not None:
                thrown_simple = exception_type.split("::")[-1]
                caught_simple = caught_type.split("::")[-1]
                candidate = next((name for name in cg.class_model
                                  if name == exception_type
                                  or name.split("::")[-1] == thrown_simple), None)
                if candidate:
                    ancestors = cg._ancestors(candidate)
                    if any(base == caught_type or base.split("::")[-1] == caught_simple
                           for base in ancestors):
                        return True
            # Standard RTTI relation retained where the source does not contain the
            # library class definitions needed by the nominal hierarchy.
            return (exception_type.endswith("bad_cast")
                    and caught_type.endswith("exception"))

        def statement(node, states):
            text = node.text.strip().rstrip(";").strip()
            report_derefs(text, node.lineno, states)
            exceptions = []
            eq = _assign_eq(text)
            if eq is not None:
                lhs_paths = _paths(text[:eq])
                lhs = lhs_paths[-1] if lhs_paths else None
                rhs = text[eq + 1:].strip()
                if lhs:
                    cast = _DYNAMIC_PTR_CAST.match(rhs)
                    updated = []
                    for state in states:
                        copy = dict(state)
                        if cast:
                            copy[lhs] = node.lineno
                        else:
                            rhs_id = rhs.strip()
                            if rhs_id in copy:
                                copy[lhs] = copy[rhs_id]
                            else:
                                copy.pop(lhs, None)
                        updated.append(copy)
                    states = dedupe(updated)
            if _DYNAMIC_REF_CAST.search(text):
                exceptions.extend(("std::bad_cast", dict(state)) for state in states)
            call = _first_call(text)
            if call and cg is not None and summaries is not None:
                call_name, call_args = call
                targets = [target for target in cg.resolve(
                    _FakeSite(call_name, call_args, fn.name))
                           if target in summaries]
                callees = [summaries[target] for target in targets]
                for callee in callees:
                    for exception_type in callee.may_throw:
                        exceptions.extend((exception_type, dict(state))
                                          for state in states)
                    if callee.may_terminate:
                        exceptions.extend(("__control_terminate__", dict(state))
                                          for state in states)
                if callees and all(callee.always_throws for callee in callees):
                    states = []
            returned = re.match(r"^return\b(.*)", text)
            if returned and summary is not None:
                expression = returned.group(1).strip()
                if (_DYNAMIC_PTR_CAST.match(expression)
                        or any(expression in state for state in states)):
                    summary.may_return_null = True
            explicit_throw = re.match(r"^throw\b", text)
            if explicit_throw:
                expression = re.sub(r"^throw\b", "", text).strip()
                for state in states:
                    exception_type = (str(state.get("__active_exception__", "..."))
                                      if not expression else thrown_type(text))
                    copy = dict(state)
                    copy.pop("__active_exception__", None)
                    exceptions.append((exception_type, copy))
                return [], exceptions
            if re.match(r"^break\b", text):
                return [], [("__control_break__", dict(state)) for state in states]
            if re.match(r"^continue\b", text):
                return [], [("__control_continue__", dict(state)) for state in states]
            goto = re.match(r"^goto\s+([A-Za-z_]\w*)\b", text)
            if goto:
                marker = f"__control_goto__:{goto.group(1)}"
                return [], [(marker, dict(state)) for state in states]
            if returned:
                exceptions.extend(("__control_return__", dict(state)) for state in states)
                return [], exceptions
            return states, exceptions

        def visit_sequence(nodes, states):
            if not nodes or not states:
                return states, []
            labels = {node.condition: index for index, node in enumerate(nodes)
                      if node.kind == "label" and node.condition}
            pending = [(0, state) for state in states]
            seen = {index: set() for index in range(len(nodes))}
            exits = []
            propagated = []
            while pending:
                index, state = pending.pop(0)
                if index >= len(nodes):
                    exits.append(state)
                    continue
                signature = tuple(sorted(state.items()))
                if signature in seen[index]:
                    continue
                seen[index].add(signature)
                normal, transfers = visit(nodes[index], [state])
                pending.extend((index + 1, item) for item in normal)
                for kind, item in transfers:
                    if kind.startswith("__control_goto__:"):
                        target = kind.split(":", 1)[1]
                        if target in labels:
                            pending.append((labels[target], item))
                        else:
                            propagated.append((kind, item))
                    else:
                        propagated.append((kind, item))
            return dedupe(exits), dedupe_transfers(propagated)

        def visit(node, states):
            if not states:
                return [], []
            if node.kind == "statement":
                return statement(node, states)
            if node.kind == "block":
                return visit_sequence(node.children, states)
            if node.kind == "if":
                report_derefs(node.condition, node.lineno, states)
                true_facts, false_facts = guards_from_condition(node.condition)
                true_states = guarded(states, true_facts)
                true_states, true_exceptions = visit_sequence(
                    node.children, true_states)
                false_states = guarded(states, false_facts)
                if node.alternative:
                    false_states, false_exceptions = visit_sequence(
                        node.alternative, false_states)
                else:
                    false_exceptions = []
                return (dedupe(true_states + false_states),
                        true_exceptions + false_exceptions)
            if node.kind == "loop":
                # Least fixpoint over the finite nullable-state lattice. Normal body
                # exits and continue edges return to the loop head; break edges join
                # after the loop. Other exceptions propagate outward.
                report_derefs(node.condition, node.lineno, states)
                true_facts, false_facts = guards_from_condition(node.condition)
                head_states = dedupe(states)
                break_states = []
                propagated = []
                previous = None
                # Assignments only add/remove a finite set of nullable variables, so
                # this converges quickly. The bound is a defensive guard for malformed
                # frontend trees, not the precision mechanism.
                for _iteration in range(16):
                    signature = tuple(sorted(tuple(sorted(s.items())) for s in head_states))
                    if signature == previous:
                        break
                    previous = signature
                    body_entry = guarded(head_states, true_facts)
                    body_normal, transfers = visit_sequence(node.children, body_entry)
                    continues = [state for kind, state in transfers
                                 if kind == "__control_continue__"]
                    break_states.extend(state for kind, state in transfers
                                        if kind == "__control_break__")
                    propagated.extend((kind, state) for kind, state in transfers
                                      if kind not in {"__control_continue__",
                                                      "__control_break__"})
                    head_states = dedupe(head_states + body_normal + continues)
                infinite_for = node.text.lstrip().startswith("for") and not node.condition
                natural_exit = [] if infinite_for else guarded(head_states, false_facts)
                return (dedupe(natural_exit + break_states),
                        dedupe_transfers(propagated))
            if node.kind == "switch":
                # The selector is intentionally value-agnostic here: each case is a
                # feasible entry, while normal completion also falls through into the
                # following case. A switch-local break joins after the switch;
                # continue and exceptions remain owned by an enclosing construct.
                report_derefs(node.condition, node.lineno, states)
                exits = []
                propagated = []
                fallthrough = []
                has_default = any(case.condition == "default"
                                  for case in node.children)
                for case in node.children:
                    case_entry = dedupe(states + fallthrough)
                    case_normal, transfers = visit_sequence(
                        case.children, case_entry)
                    exits.extend(state for kind, state in transfers
                                 if kind == "__control_break__")
                    propagated.extend((kind, state) for kind, state in transfers
                                      if kind != "__control_break__")
                    fallthrough = case_normal
                exits.extend(fallthrough)
                if not has_default:
                    exits.extend(states)  # selector may match no case
                return dedupe(exits), dedupe_transfers(propagated)
            if node.kind == "case":
                return visit_sequence(node.children, states)
            if node.kind == "label":
                return visit_sequence(node.children, states)
            if node.kind == "try":
                normal, pending = visit_sequence(node.children, states)
                caught_normal = []
                propagated = []
                for handler in node.alternative:
                    matching = []
                    for exc, state in pending:
                        if catches(handler.condition, exc):
                            caught_state = dict(state)
                            caught_state["__active_exception__"] = exc
                            matching.append(caught_state)
                    pending = [(exc, state) for exc, state in pending
                               if not catches(handler.condition, exc)]
                    if matching:
                        handler_normal, handler_exceptions = visit_sequence(
                            handler.children, dedupe(matching))
                        for caught_state in handler_normal:
                            caught_state = dict(caught_state)
                            caught_state.pop("__active_exception__", None)
                            caught_normal.append(caught_state)
                        propagated.extend(handler_exceptions)
                propagated.extend(pending)
                return (dedupe(normal + caught_normal),
                        dedupe_transfers(propagated))
            if node.kind == "catch":
                return visit_sequence(node.children, states)
            return states, []

        normal, transfers = visit(root, [{}])
        if summary is not None:
            uncaught = {
                kind for kind, _state in transfers
                if not kind.startswith("__control_")
            }
            returned_normally = bool(normal) or any(
                kind == "__control_return__" for kind, _state in transfers)
            exception_paths = set(uncaught)
            may_terminate = any(
                kind == "__control_terminate__" for kind, _state in transfers)
            normal_possible = returned_normally
            # Automatic objects are destroyed in reverse construction order on
            # normal return and exception unwinding. A second exception emitted by
            # a destructor while another is active terminates the program.
            if summaries is not None:
                for destructor, _line, guaranteed in reversed(
                        getattr(fn, "automatic_destructors", []) or []):
                    destructor_summary = summaries.get(destructor)
                    if destructor_summary is None:
                        continue
                    prior_exceptions = set(exception_paths)
                    if destructor_summary.may_terminate:
                        may_terminate = True
                    if prior_exceptions and (
                            destructor_summary.may_throw
                            or destructor_summary.may_terminate):
                        may_terminate = True
                    if normal_possible:
                        exception_paths.update(destructor_summary.may_throw)
                    if guaranteed and destructor_summary.always_throws:
                        if prior_exceptions:
                            exception_paths.difference_update(prior_exceptions)
                        normal_possible = False
            if fn.noexcept and exception_paths:
                may_terminate = True
                exception_paths.clear()
            summary.may_throw = exception_paths
            summary.may_terminate = may_terminate
            abnormal = bool(exception_paths) or may_terminate
            summary.always_throws = abnormal and not normal_possible
        return findings

    def _statement_stream(self, fn) -> List[Tuple[int, str]]:
        """(lineno, logical_line) pairs for a function body.

        IR mode (tree-sitter available) joins a statement that spans several physical
        lines into ONE logical line, so a call split across lines is no longer missed.
        Fallback is the EXACT physical-line stream the engine always used — so with
        the IR path off, results are byte-for-byte identical (regression 0)."""
        ir_fn = self._ir_function(fn)
        if ir_fn is not None:
            # simple_statement_lines() also hoists a call nested in another call's
            # arguments (`system(getenv(x))`) into a temp so the inner source/sink is
            # seen — the nested-call miss the regex walk structurally can't handle.
            return ir_fn.simple_statement_lines()
        return [(fn.start_line + li, raw.strip())
                for li, raw in enumerate(fn.body.split("\n"))]

    def _ir_function(self, fn):
        if not self._ir_index:
            return None
        return self._ir_index.get(fn.name) or self._ir_by_start.get(fn.start_line)

    def _control_flow(self, fn):
        ir_fn = self._ir_function(fn)
        return getattr(ir_fn, "control_flow", None) if ir_fn is not None else None

    def _stmt(self, stmt, lineno, fn, cg, summaries, summ, taint, guard, nullable,
              freed, interproc_allocated, emit, findings):
        # forward-NULL: a maybe-null pointer (from an interprocedural return) is
        # dereferenced without a NULL check on this path → CWE-476. Checked FIRST so
        # `p[0]=x` is seen as a deref before the '=' is read as a re-assignment.
        if nullable:
            _deref_vars = self._deref_bases(stmt)
            # Filter out star-matches that are pointer-type modifiers rather than
            # real dereferences.  In a declaration like 'char *p = func()' the '*p'
            # in the LHS is a type annotation — if 'p' happens to already be in the
            # nullable map (e.g. from an outer scope or a prior assignment in the
            # same scope), treating it as a dereference produces a false CWE-476.
            # Detection heuristic: if a _DEREF_STAR match appears on the LHS of an
            # assignment AND the text immediately before the '*' (after stripping
            # trailing spaces) ends with an alphanumeric character (i.e. the tail of
            # a type keyword such as 'int', 'char', 'uint8_t', …), then the '*' is
            # a type qualifier, not a dereference operator, and the variable is
            # excluded from the null-check.
            if _deref_vars:
                _eq_pos = _assign_eq(stmt)
                if _eq_pos is not None:
                    _lhs_text = stmt[:_eq_pos]
                    for _m in _DEREF_STAR.finditer(_lhs_text):
                        _pre = _lhs_text[:_m.start()].rstrip()
                        if _pre and (_pre[-1].isalnum() or _pre[-1] == "_"):
                            _deref_vars.discard(_m.group(1))
            for var in _deref_vars:
                info = nullable.get(var)
                if info and info[2] and not guard.is_guarded(var):
                    if emit:
                        findings.append(self._null_finding(var, lineno, info[0], info[1]))
                    nullable.pop(var, None)           # one report per pointer

        # interprocedural USE-AFTER-FREE: a pointer freed inside a callee is then used
        # (dereferenced or passed on) in the caller → CWE-416. Checked before the
        # assignment logic so `p[0]=x` counts as a USE, not a re-definition.
        # Computed unconditionally: also used to clear interproc_allocated for freed vars.
        freeing_now = self._frees_in_stmt(stmt, cg, summaries, fn.name)
        for bv in freeing_now:
            interproc_allocated.pop(bv, None)   # freed → no longer heap-owned by caller
        if freed:
            # a var this statement itself frees is a (possible) double-free, not a use —
            # exclude it so it is classified by the double-free path, not reported as UAF.
            used = (self._deref_bases(stmt) | self._arg_uses(stmt)) - freeing_now
            for var in used:
                info = freed.get(var)
                if info and info[2]:
                    if emit:
                        findings.append(self._uaf_finding(var, lineno, info[0], info[1]))
                    freed.pop(var, None)              # one report per pointer

        # return propagation → summary (taint + may-return-null + returns_alloc)
        mret = re.match(r"return\b(.*)", stmt)
        if mret:
            rexpr = mret.group(1).strip()
            for lab in _labels_for(_paths(rexpr), taint):
                if lab[0] == "param":
                    summ.return_tainted_by.add(lab[1])
                elif lab[0] == "src":
                    # SA-4: source-tainted return (e.g. `return getenv(...)`) — record
                    # so callers know the return value is tainted even with no params.
                    summ.returns_source_taint = True
            # also catch direct `return getenv("x")` or `return source_fn(args)`
            # where the call itself is the source (not yet in taint map at this point
            # because we check the call before entering the return branch).
            # SA-4: also follow callee summaries for N-hop chains:
            #   relay() { return fetch_env(); }  where fetch_env.returns_source_taint
            rcall = _first_call(rexpr)
            if rcall:
                rcname, rcargs = rcall
                if rcname in _SOURCE_RETURNS:
                    summ.returns_source_taint = True
                else:
                    # callee chain — propagate returns_source_taint up the call stack
                    try:
                        for _rtgt in cg.resolve(_FakeSite(rcname, rcargs, fn.name)):
                            _rs = summaries.get(_rtgt)
                            if _rs and _rs.returns_source_taint:
                                summ.returns_source_taint = True
                                break
                    except Exception:
                        pass
            if self._expr_maybe_null(rexpr, cg, summaries, nullable, fn.name):
                summ.may_return_null = True
            # returns_alloc: returning an interproc-allocated var, a local malloc, or
            # a callee that itself returns an allocation → propagate the chain up.
            rexpr_id = rexpr.strip()
            if rexpr_id in interproc_allocated:
                summ.returns_alloc = True
                interproc_allocated.pop(rexpr_id, None)   # returned, not leaked here
            elif rexpr_id in nullable and nullable[rexpr_id][0] in _ALLOC_MAYNULL:
                summ.returns_alloc = True                  # returning a locally-malloc'd ptr
            else:
                rcall = _first_call(rexpr)
                if rcall:
                    rname, rargs = rcall
                    if rname in _ALLOC_MAYNULL:
                        summ.returns_alloc = True          # return malloc(n) directly
                    elif self._callee_returns_alloc(rname, rargs, cg, summaries, fn.name):
                        summ.returns_alloc = True          # return callee() that allocates
            # may-overflow-on-return: flag functions that return a value that may overflow
            # before the caller uses it as an allocation size (CWE-190, bottom-up phase).
            if (_RET_STRLEN.search(stmt) or _RET_MUL.search(stmt) or _RET_ATOI.search(stmt)):
                summ.may_overflow_on_return = True
            return

        eq = _assign_eq(stmt)
        if eq is not None:
            lhs_paths = _paths(stmt[:eq])            # decl type / *ptr / s.field / a->b
            lhs = lhs_paths[-1] if lhs_paths else None   # the assigned lvalue path
            rhs = stmt[eq + 1:].strip()
        else:
            lhs, rhs = None, stmt
        call = _first_call(rhs)

        # Pointer dynamic_cast has a first-class failure value: nullptr. It does not
        # use ordinary call syntax, so the generic call-return model cannot see it.
        # Preserve taint carried by the source pointer, mark the result nullable, and
        # let the normal dereference/guard machinery prove or report the path.
        dynamic_cast = _DYNAMIC_PTR_CAST.match(rhs) if lhs else None
        if lhs and dynamic_cast:
            source_expr = dynamic_cast.group(1)
            source_labels = _labels_for(_paths(source_expr), taint)
            if source_labels:
                taint[lhs] = source_labels
            else:
                taint.pop(lhs, None)
            # The structured CFG pass emits direct RTTI null findings when present;
            # the linear fallback remains responsible when no CST is available.
            nullable[lhs] = ("dynamic_cast", lineno, self._control_flow(fn) is None)
            freed.pop(lhs, None)
            interproc_allocated.pop(lhs, None)
            return

        # --- assignment whose RHS is a call ---
        if lhs and call:
            name, args = call
            if name in _SOURCE_RETURNS:
                taint[lhs] = {("src", name, lineno)}
                return
            if name in _SANITIZERS:
                # clean = escape(tainted): lhs is neutralised and marked sanitized so a
                # later sink on lhs is suppressed (path-sensitive).
                from misra_guard.dataflow.path_guard import GuardKind
                taint.pop(lhs, None)
                guard.apply({lhs: {GuardKind.SANITIZED}})
                return
            labels = self._call_effect(name, args, lineno, fn, cg, summaries, summ,
                                       taint, guard, freed, emit, findings)
            if labels:
                taint[lhs] = labels
            else:
                taint.pop(lhs, None)
            # maybe-null tracking: a direct allocator (intraproc — left to native engines)
            # or an interprocedural callee whose summary says it may return NULL.
            interproc_null = self._callee_may_return_null(name, args, cg, summaries, fn.name)
            if name in _ALLOC_MAYNULL:
                nullable[lhs] = (name, lineno, False)     # tracked for summaries; not emitted
            elif interproc_null:
                nullable[lhs] = (interproc_null, lineno, True)   # cross-function → emit on deref
            else:
                nullable.pop(lhs, None)
            freed.pop(lhs, None)                  # re-defined → no longer a freed pointer
            # interproc-alloc: callee that returns a heap allocation → lhs owns it.
            interproc_fn = self._callee_returns_alloc(name, args, cg, summaries, fn.name)
            if interproc_fn:
                interproc_allocated[lhs] = (interproc_fn, lineno)
            else:
                interproc_allocated.pop(lhs, None)
            # Unknown callees receiving interproc-allocated args may store or free them
            # — conservatively clear to avoid FP (we can't track across opaque boundaries).
            if name not in cg.functions and name not in _FREE_FUNCS \
                    and name not in _ALLOC_MAYNULL:
                for a in args:
                    for v in _paths(a):
                        bv = _base(v)
                        if bv != lhs:
                            interproc_allocated.pop(bv, None)
            return

        # --- plain assignment (copy / expression / alias) ---
        if lhs:
            src_labels = _labels_for(_paths(rhs), taint)
            if src_labels:
                taint[lhs] = src_labels           # q = p / dst.f = src.g  → alias taint
            else:
                taint.pop(lhs, None)
            # nullability alias: q = p carries p's maybe-null; any other RHS clears it.
            rhs_id = rhs.strip()
            if rhs_id in nullable:
                nullable[lhs] = nullable[rhs_id]
            elif _NULL_LIT.match(rhs_id):
                nullable[lhs] = ("assignment", lineno, False)   # explicit NULL; not emitted
            else:
                nullable.pop(lhs, None)
            # freed alias: q = p (p freed) makes q a dangling alias; any other RHS clears.
            if rhs_id in freed:
                freed[lhs] = freed[rhs_id]
            else:
                freed.pop(lhs, None)
            # interproc-alloc alias: q = p transfers ownership; original var is consumed.
            if rhs_id in interproc_allocated:
                interproc_allocated[lhs] = interproc_allocated[rhs_id]
                if lhs != rhs_id:
                    interproc_allocated.pop(rhs_id, None)   # ownership moved to lhs
            else:
                interproc_allocated.pop(lhs, None)
            return

        # --- statement-level call (source out-param / sink / propagation / free) ---
        if call:
            cname, cargs = call
            # Unknown callees receiving interproc-allocated args: conservatively clear.
            if cname not in cg.functions and cname not in _FREE_FUNCS:
                for a in cargs:
                    for v in _paths(a):
                        interproc_allocated.pop(_base(v), None)
            self._call_effect(cname, cargs, lineno, fn, cg, summaries, summ,
                              taint, guard, freed, emit, findings)

    # ── forward-NULL (interprocedural NULL-return) helpers ───────────────────────
    @staticmethod
    def _deref_bases(stmt: str) -> Set[str]:
        """Base identifiers unambiguously dereferenced in `stmt` (p->f, p[i], *p)."""
        bases = {m.group(1) for m in _DEREF_MEMBER.finditer(stmt)}
        bases |= {m.group(1) for m in _DEREF_STAR.finditer(stmt)}
        return bases

    @staticmethod
    def _arg_uses(stmt: str) -> Set[str]:
        """Base identifiers passed as an argument to any call in `stmt` — a USE of the
        value (so passing a freed pointer onward counts as a use-after-free)."""
        uses: Set[str] = set()
        for m in _CALL_ARGS.finditer(stmt):
            for a in _split_top_commas(m.group(1)):
                for pth in _paths(a):
                    uses.add(_base(pth))
        return uses

    def _frees_in_stmt(self, stmt, cg, summaries, caller="") -> Set[str]:
        """Base vars this statement frees — via a direct deallocator or a resolved user
        callee whose summary frees the passed parameter. These are excluded from the
        use-after-free check so freeing an already-freed pointer is classified as a
        double-free (CWE-415), not a use-after-free (CWE-416)."""
        out: Set[str] = set()
        for m in re.finditer(r"([A-Za-z_]\w*)\s*\(([^()]*)\)", stmt):
            name = m.group(1)
            args = [a.strip() for a in _split_top_commas(m.group(2)) if a.strip()]
            if name in _FREE_FUNCS and args:
                for v in _paths(args[0]):
                    out.add(_base(v))
            else:
                for tgt in cg.resolve(_FakeSite(name, args, caller)):
                    s = summaries.get(tgt)
                    if not s:
                        continue
                    for pidx in s.frees_param:
                        if pidx < len(args):
                            for v in _paths(args[pidx]):
                                out.add(_base(v))
        return out

    def _doublefree_finding(self, var, lineno, first_fn, first_line, second_via):
        first = "free()" if first_fn == "free" else f"{first_fn}()"
        flow = [
            {"line": first_line, "desc": f"'{var}' freed via {first}"},
            {"line": lineno, "desc": f"'{var}' freed a second time via {second_via} [CWE-415]"},
        ]
        return {
            "file": self.filename, "line": lineno, "cwe": "CWE-415", "severity": "Required",
            "engine": "interproc-doublefree", "finding_type": "security",
            "security_category": "double-free",
            "description": (f"Double-free: '{var}' is freed via {first} and then freed again via "
                            f"{second_via} on the same path — interprocedural double-free (CWE-415). "
                            f"Free '{var}' exactly once and set it to NULL afterward."),
            "flow": flow,
            "flow_text": " -> ".join(f"L{s['line']}: {s['desc']}" for s in flow),
        }

    def _uaf_finding(self, var, lineno, origin_fn, origin_line):
        flow = [
            {"line": origin_line, "desc": f"'{var}' freed inside {origin_fn}()"},
            {"line": lineno, "desc": f"'{var}' used after it was freed [CWE-416]"},
        ]
        return {
            "file": self.filename, "line": lineno, "cwe": "CWE-416", "severity": "Required",
            "engine": "interproc-uaf", "finding_type": "security",
            "security_category": "use-after-free",
            "description": (f"Use-after-free: '{var}' is freed inside {origin_fn}() and then used "
                            f"in the caller — interprocedural dangling-pointer access (CWE-416). "
                            f"Set '{var}' = NULL after freeing, or do not free through the callee."),
            "flow": flow,
            "flow_text": " -> ".join(f"L{s['line']}: {s['desc']}" for s in flow),
        }

    def _callee_may_return_null(self, name, args, cg, summaries,
                                caller="") -> Optional[str]:
        """Name of a resolved USER callee whose summary says it may return NULL (so a
        caller's unchecked deref of the result is an interprocedural forward-null)."""
        for tgt in cg.resolve(_FakeSite(name, args, caller)):
            s = summaries.get(tgt)
            if s is not None and s.may_return_null:
                return tgt
        return None

    def _callee_returns_alloc(self, name, args, cg, summaries,
                              caller="") -> Optional[str]:
        """Name of a resolved USER callee whose summary says it returns a heap allocation
        (so the caller owns the returned pointer and must free it)."""
        for tgt in cg.resolve(_FakeSite(name, args, caller)):
            s = summaries.get(tgt)
            if s is not None and s.returns_alloc:
                return tgt
        return None

    def _expr_maybe_null(self, expr, cg, summaries, nullable, caller="") -> bool:
        """Does a returned expression carry a possibly-NULL value? (an allocator, a
        NULL literal, a maybe-null local, or a may-return-null callee)."""
        expr = expr.strip()
        if not expr:
            return False
        if _NULL_LIT.match(expr):
            return True
        if expr in nullable:
            return True
        if _DYNAMIC_PTR_CAST.match(expr):
            return True
        call = _first_call(expr)
        if call:
            name, args = call
            if name in _ALLOC_MAYNULL:
                return True
            if self._callee_may_return_null(name, args, cg, summaries, caller):
                return True
        return False

    def _leak_finding(self, var, lineno, origin_fn, origin_line):
        flow = [
            {"line": origin_line, "desc": f"'{var}' allocated by {origin_fn}() — caller takes ownership"},
            {"line": lineno,      "desc": f"'{var}' not freed before function returns — resource leak [CWE-401]"},
        ]
        return {
            "file": self.filename, "line": lineno, "cwe": "CWE-401", "severity": "Required",
            "engine": "interproc-leak", "finding_type": "security",
            "security_category": "resource-leak",
            "description": (f"Resource leak: '{var}' is allocated inside {origin_fn}() and "
                            f"returned to this caller, but is never freed — "
                            f"interprocedural resource leak (CWE-401). "
                            f"Ensure '{var}' is freed on all exit paths."),
            "flow": flow,
            "flow_text": " -> ".join(f"L{s['line']}: {s['desc']}" for s in flow),
        }

    def _detect_interproc_overflow(self, fn: ParsedFunction, cg: CallGraph,
                                   summaries: Dict[str, "_Summary"]) -> List[Dict[str, Any]]:
        """Forward pass: detect variables holding may-overflow returns then used as allocation
        sizes or array indices without a bounding guard (CWE-190, interproc-intovf).

        Uses the physical-line stream (no tree-sitter dependency) so it is always active
        and does not disturb the IR-mode path used by the taint engine proper."""
        findings: List[Dict[str, Any]] = []
        lines: List[Tuple[int, str]] = [
            (fn.start_line + li, raw.strip())
            for li, raw in enumerate(fn.body.split("\n"))
        ]
        raw_lines = [raw for _, raw in lines]
        # var -> callee name, for local variables holding a may-overflow return value
        overflow_vars: Dict[str, str] = {}

        for idx, (lineno, line) in enumerate(lines):
            if not line:
                continue

            # -- Update overflow_vars from any assignment on this line ----------------
            eq = _assign_eq(line)
            if eq is not None:
                lhs_paths = _paths(line[:eq])
                lhs = lhs_paths[-1] if lhs_paths else None
                rhs = line[eq + 1:].strip()
                call_rhs = _first_call(rhs)
                if lhs and call_rhs:
                    cname_rhs, cargs_rhs = call_rhs
                    found_overflow = False
                    for tgt in cg.resolve(_FakeSite(cname_rhs, cargs_rhs, fn.name)):
                        s = summaries.get(tgt)
                        if s and s.may_overflow_on_return:
                            overflow_vars[lhs] = tgt
                            found_overflow = True
                            break
                    if not found_overflow:
                        overflow_vars.pop(lhs, None)
                elif lhs:
                    overflow_vars.pop(lhs, None)

            if not overflow_vars:
                continue

            # -- Check whether any overflow-tainted var is used dangerously -----------
            triggered_var: Optional[str] = None
            triggered_callee: Optional[str] = None
            call = _first_call(line)
            if call:
                cname, cargs = call
                if cname == "malloc" and cargs:
                    # malloc(ret): size arg is the tainted return
                    for v in _paths(cargs[0]):
                        bv = _base(v)
                        if bv in overflow_vars:
                            triggered_var, triggered_callee = bv, overflow_vars[bv]
                            break
                elif cname == "calloc" and len(cargs) >= 2:
                    # calloc(N, ret) or calloc(ret, M): either size arg may be tainted
                    for a in cargs:
                        for v in _paths(a):
                            bv = _base(v)
                            if bv in overflow_vars:
                                triggered_var, triggered_callee = bv, overflow_vars[bv]
                                break
                        if triggered_var:
                            break
                elif cname == "memcpy" and len(cargs) >= 3:
                    # memcpy(dst, src, ret): length arg (index 2) is the tainted return
                    for v in _paths(cargs[2]):
                        bv = _base(v)
                        if bv in overflow_vars:
                            triggered_var, triggered_callee = bv, overflow_vars[bv]
                            break
            if triggered_callee is None:
                # array subscript: overflow-tainted var used inside [...] as an index
                for var, callee in overflow_vars.items():
                    if re.search(r'\[\s*[^\]]*\b' + re.escape(var) + r'\b[^\]]*\]', line):
                        triggered_var, triggered_callee = var, callee
                        break

            if triggered_callee is not None:
                # Suppress if a range guard appears within 5 physical lines in EITHER
                # direction.  The common coding pattern places the guard BEFORE the
                # dangerous use (e.g., `if (n > MAX) return;` then `malloc(n)`), so
                # checking only the following lines (the previous behaviour) missed the
                # most frequent case entirely.
                guarded = any(
                    _GUARD_RANGE.search(raw_lines[j])
                    for j in range(max(0, idx - 5), min(idx + 6, len(raw_lines)))
                    if j != idx
                )
                if not guarded:
                    findings.append({
                        "file": self.filename,
                        "line": lineno,
                        "rule_id": "INTOVF-INTERPROC-01",
                        "cwe": "CWE-190",
                        "severity": "high",
                        "message": (
                            f"Cross-function integer overflow: return value of "
                            f"'{triggered_callee}' (may overflow) used as allocation "
                            f"size without range check."
                        ),
                        "engine": "interproc-intovf",
                    })
        return findings

    def _null_finding(self, var, lineno, origin_fn, origin_line):
        if origin_fn == "dynamic_cast":
            origin_desc = (f"'{var}' assigned from pointer dynamic_cast; a failed RTTI "
                           "match yields nullptr")
            description = (f"Pointer '{var}' is the result of dynamic_cast (which is nullptr "
                           f"when the runtime type does not match) and is dereferenced without "
                           f"a dominating non-null check — RTTI forward-null.")
            engine = "cpp-rtti-null"
        else:
            origin_desc = f"'{var}' assigned from {origin_fn}() which may return NULL"
            description = (f"Pointer '{var}' comes from {origin_fn}() (which may return NULL) and "
                           f"is dereferenced without a NULL check — interprocedural forward-null.")
            engine = "interproc-nullreturn"
        flow = [
            {"line": origin_line, "desc": origin_desc},
            {"line": lineno, "desc": f"'{var}' dereferenced with no NULL check on this path [CWE-476]"},
        ]
        return {
            "file": self.filename, "line": lineno, "cwe": "CWE-476", "severity": "Required",
            "engine": engine, "finding_type": "security",
            "security_category": "null-deref",
            "description": description,
            "flow": flow,
            "flow_text": " -> ".join(f"L{s['line']}: {s['desc']}" for s in flow),
        }

    def _call_effect(self, name, args, lineno, fn, cg, summaries, summ,
                     taint, guard, freed, emit, findings) -> Set[tuple]:
        """Apply a call's taint effects + sink/summary checks. Returns the taint labels
        of the call's RETURN value (for assignment propagation)."""
        ret_labels: Set[tuple] = set()

        # free(x): mark x freed (direct free is intraproc — not emitted, but a param it
        # frees becomes part of THIS function's summary so callers detect the UAF).
        # If x was ALREADY freed interprocedurally, freeing it again is a double-free
        # (CWE-415); a purely intra-proc double-free is left to the typestate engine.
        if name in _FREE_FUNCS and args:
            for v in _paths(args[0]):
                bv = _base(v)
                prev = freed.get(bv)
                if emit and prev is not None and prev[2]:
                    findings.append(self._doublefree_finding(bv, lineno, prev[0], prev[1], "free()"))
                freed[bv] = ("free", lineno, False)
                for lab in taint.get(bv, set()):
                    if lab[0] == "param":
                        summ.frees_param.add(lab[1])

        # source out-params: fgets(buf,...), read(fd,buf,...), scanf(fmt,&v,...)
        if name in _SOURCE_OUTPARAMS:
            bi = _SOURCE_OUTPARAMS[name]
            if bi < len(args):
                for v in _paths(args[bi]):
                    taint.setdefault(v, set()).add(("src", name, lineno))
        if name in _SOURCE_SCANF:
            for a in args[_SOURCE_SCANF[name]:]:
                for v in _paths(a):
                    taint.setdefault(v, set()).add(("src", name, lineno))

        # copy-taint: dest gets the source args' taint
        if name in _COPY_TAINT:
            di, sidx = _COPY_TAINT[name]
            src_args = args[di + 1:] if sidx is None else [args[i] for i in sidx if i < len(args)]
            lbls: Set[tuple] = set()
            for a in src_args:
                lbls |= _labels_for(_paths(a), taint)
            if lbls and di < len(args):
                for v in _paths(args[di]):
                    taint.setdefault(v, set()).update(lbls)

        # direct dangerous sinks
        for (argidx, cwe, msg) in _SINKS.get(name, []):
            targets = args if argidx == -1 else ([args[argidx]] if argidx < len(args) else [])
            for a in targets:
                for v in _paths(a):
                    self._hit(v, lineno, cwe, msg, name, taint, guard, summ, emit,
                              findings, hop=None)

        # interprocedural: propagate summary of a resolved callee
        for tgt in cg.resolve(_FakeSite(name, args, fn.name)):
            s = summaries.get(tgt)
            if not s:
                continue
            # return taint (parameter-origin paths)
            for pidx in s.return_tainted_by:
                if pidx < len(args):
                    ret_labels |= _labels_for(_paths(args[pidx]), taint)
            # SA-4: return taint (source-origin path) — callee returns getenv/recv/etc.
            # result directly; propagate as a fresh source label so the caller treats
            # the assigned lhs as tainted (enabling 2-level and N-level taint chains).
            if s.returns_source_taint:
                ret_labels.add(("src", tgt, lineno))
            # sink reachable through the callee's parameter — iterate ALL recorded
            # sinks for this parameter (a single param can reach multiple distinct sinks).
            for pidx, sinks in s.sink_by_param.items():
                if pidx < len(args):
                    for (cwe, msg, sline, *_rest) in sinks:
                        for v in _paths(args[pidx]):
                            self._hit(v, lineno, cwe, msg, tgt, taint, guard, summ, emit,
                                      findings, hop=(tgt, sline))
            # a callee that frees a parameter → the passed pointer is now dangling in
            # the caller (interprocedural free); a later use is a use-after-free.
            # If the pointer was already freed on this path, this second (interproc)
            # free is a double-free (CWE-415).
            for pidx in s.frees_param:
                if pidx < len(args):
                    for v in _paths(args[pidx]):
                        bv = _base(v)
                        prev = freed.get(bv)
                        if emit and prev is not None:
                            findings.append(self._doublefree_finding(
                                bv, lineno, prev[0], prev[1], f"{tgt}()"))
                        freed[bv] = (tgt, lineno, True)      # cross-function → emit on use
                        for lab in taint.get(bv, set()):     # freeing OUR param → summary
                            if lab[0] == "param":
                                summ.frees_param.add(lab[1])
        return ret_labels

    def _hit(self, var, lineno, cwe, msg, sink_name, taint, guard, summ, emit,
             findings, hop):
        base = _base(var)
        labels = taint.get(var, set())
        if base != var:
            labels = labels | taint.get(base, set())  # struct taint covers its fields
        if not labels:
            return
        if guard.is_guarded(var) or (base != var and guard.is_guarded(base)):
            return                                    # path-sensitive suppression
        srcs = [l for l in labels if l[0] == "src"]
        params = [l for l in labels if l[0] == "param"]
        for l in params:                              # param flow → function summary
            # 5-tuple: (cwe, msg, line, reached_through_a_callee, callee name).
            # Older cached summaries store 3-tuples; readers treat a short
            # tuple as "not callee-mediated" (backward compatible).
            entry = (cwe, msg, lineno, 1 if hop else 0, hop[0] if hop else "")
            bucket = summ.sink_by_param.setdefault(l[1], [])
            if entry not in bucket:
                bucket.append(entry)
        if emit and srcs:                             # concrete source → real finding
            findings.append(self._finding(var, lineno, cwe, msg, sink_name, srcs[0], hop))

    def _finding(self, var, lineno, cwe, msg, sink_name, src_label, hop):
        _, sfn, sline = src_label
        flow = [{"line": sline, "desc": f"'{var}' tainted by {sfn}() (attacker-controlled source)"}]
        if hop:
            tgt, hopline = hop
            flow.append({"line": lineno, "desc": f"passed across call to {tgt}()"})
            flow.append({"line": hopline, "desc": f"reaches dangerous sink inside {tgt}() [{cwe}]"})
        else:
            flow.append({"line": lineno, "desc": f"reaches {sink_name}() sink [{cwe}]"})
        flow_text = " -> ".join(f"L{s['line']}: {s['desc']}" for s in flow)
        return {
            "file": self.filename, "line": lineno, "cwe": cwe, "severity": "Required",
            "engine": "interproc-taint", "finding_type": "security",
            "security_category": "taint", "description": msg,
            "flow": flow, "flow_text": flow_text,
        }


# All function names whose semantics the engine already models explicitly.
# When resolve() is called for one of these and the name is NOT in cg.functions
# (i.e. it is a well-known external), indirect=False tells resolve() to return []
# rather than matching address-taken candidates by arity alone.  Without this
# guard, e.g. printf(fmt, a, b) (arity 3) would resolve to any address-taken
# user function that also takes 3 parameters, producing spurious summary matches.
_ALL_KNOWN_EXTERNALS: frozenset = frozenset(
    _FREE_FUNCS
    | _ALLOC_MAYNULL
    | set(_COPY_TAINT)
    | _SOURCE_RETURNS
    | set(_SINKS)
    | set(_SOURCE_OUTPARAMS)
    | set(_SOURCE_SCANF)
    | _SANITIZERS
)


class _FakeSite:
    """Adapter so CallGraph.resolve() can be reused for an in-body call."""
    __slots__ = ("callee", "args", "indirect", "caller")

    def __init__(self, callee: str, args, caller: str = ""):
        self.callee = callee
        self.args = args
        self.caller = caller
        # indirect=True only for names NOT already modelled by the engine.
        # Known external library calls (malloc, printf, strcpy, system, …) must
        # NOT fall through to the address-taken arity-match path — that would
        # resolve printf(fmt, a, b) against any user function with 3 params.
        self.indirect = callee not in _ALL_KNOWN_EXTERNALS


def analyze_source(code: str, filename: str = "<source>") -> List[Dict[str, Any]]:
    """Convenience entry: interprocedural, path-sensitive taint findings for one TU."""
    return InterprocTaintEngine(filename).analyze(code)


class InterprocTaintScanner:
    """Runner-shaped wrapper (`.run(file_path) -> [finding dict]`) so the engine slots
    into the static-analyzer pipeline exactly like the other built-in dataflow
    scanners. Adds `rule_id` (the CWE) expected by the finding normalizer."""

    def __init__(self):
        self.last_cache_stats = {"hits": 0, "memory_hits": 0,
                                 "persistent_hits": 0, "misses": 0,
                                 "invalidated": 0}

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        self.last_cache_stats = {"hits": 0, "memory_hits": 0,
                                 "persistent_hits": 0, "misses": 0,
                                 "invalidated": 0}
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as fh:
                code = fh.read()
        except OSError:
            return []
        engine = InterprocTaintEngine(file_path)
        findings = engine.analyze(code)
        self.last_cache_stats = dict(engine.cache_stats)
        out: List[Dict[str, Any]] = []
        for f in findings:
            f = dict(f)
            f["rule_id"] = f["cwe"]
            f.setdefault("standard", "CWE")
            out.append(f)
        return out
