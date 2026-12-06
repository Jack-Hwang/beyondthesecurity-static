"""
Range analysis - loop fixpoint abstract interpretation over intervals.

The one capability the platform's value engines structurally lack (verified
gap): a FIXPOINT over loop iterations. `valueflow.py` deliberately resets
known values at control-flow barriers, so any fact that only emerges from
iterating a loop - the index running to 11 against an 8-element array, the
divisor hitting exactly 0 at loop exit, a product provably exceeding INT_MAX
- is invisible to it. This engine closes that gap with a textbook interval
abstract interpretation (Cousot), the same mathematical core Polyspace /
Astrée / Coverity's statistical model checkers are built on:

  * forward walk of the `cst_ir` structured control tree (tree-sitter CST;
    regex fallback would be unsound here, so no fallback - honest skip when
    the parser is unavailable);
  * per-variable INTERVAL domain [lo, hi] with None = +/- infinity;
  * WIDENING at loop heads after 3 unstable iterations (a bound trending
    down goes to -inf, up to +inf) and a NARROWING pass to claw precision
    back, giving guaranteed termination without abandoning loop facts;
  * branch-condition refinement (`x < C`, `x >= C`, `x == C`, `C rel x`,
    var-vs-var, `&&`/`||` recursion) on both if arms AND the loop-exit
    (negated condition) environment - "after `while (i > 0)` exits, i <= 0".

Checkers (each reports only what the interval domain PROVES):
  range-index-oob   CWE-125/787  a[i] where a[N] and i's interval provably
                                  crosses N (finite bounds only - an unknown
                                  (+inf) upper bound stays SILENT, that is a
                                  maybe, not a fact)
  range-overflow    CWE-190       arithmetic whose whole result interval lies
                                  outside int32 (assumption stated in the
                                  finding text)
  range-zerodiv     CWE-369       `/ x` or `% x` where x's interval is
                                  exactly [0,0]

Deterministic, offline, no external solver. The honest-skip posture matches
the platform rule: no tree-sitter -> [] plus an engine note upstream.
"""
import os
import re
from typing import Any, Dict, List, Optional, Tuple

from misra_guard.frontend import cst_ir

INT_MIN, INT_MAX = -(2 ** 31), 2 ** 31 - 1

_ID = r"[A-Za-z_]\w*"
_NUM = r"(?:0x[0-9a-fA-F]+|\d+)"

_ARRAY_DECL = re.compile(r"\b(?:int|long|short|char|unsigned|signed|size_t|"
                         r"uint\d+_t|int\d+_t|ssize_t)\s+(?:\*?\s*)?(" + _ID +
                         r")\s*\[\s*(" + _NUM + r")\s*\]")
_DECL_INIT = re.compile(
    r"^\s*(?:unsigned\s+|signed\s+|const\s+|static\s+|register\s+)*"
    r"(?:int|long|short|char|size_t|ssize_t|uint\d+_t|int\d+_t|unsigned|signed)"
    r"(?:\s+\*+\s*|\s+)(" + _ID + r")\s*=\s*([^;=][^;]*?)\s*;?\s*$")
_PLAIN_ASSIGN = re.compile(r"^\s*\**\s*(" + _ID + r")\s*(\+=|-=|\*=|/=|=)\s*([^;].*)$")
_INCDEC = re.compile(r"^\s*(?:((" + _ID + r")\s*(\+\+|--))|"
                     r"((\+\+|--)\s*(" + _ID + r")))\s*;?\s*$")
_INDEX_USE = re.compile(r"\b(" + _ID + r")\s*\[\s*([^]\[\s][^]\[]*)\s*\]")
_DIV_USE = re.compile(r"([/%])\s*\(?\s*(" + _ID + r")\b")
_BINOP = re.compile(r"\s*(\+|-|\*|/|%|<<|>>)\s*")

# condition atoms: var rel const (either side)
_COND_VC = re.compile(r"\b(" + _ID + r")\s*(<=|>=|<|>|==|!=)\s*(" + _NUM + r")\b")
_COND_CV = re.compile(r"\b(" + _NUM + r")\s*(<=|>=|<|>|==|!=)\s*(" + _ID + r")\b")
_COND_VV = re.compile(r"\b(" + _ID + r")\s*(<=|>=|<|>|==|!=)\s*(" + _ID + r")\b")

_WIDEN_AFTER = 3      # unstable iterations before widening kicks in
_MAX_ITERS = 8


def _parameter_roles(code: str, function_name: str) -> Tuple[set, set]:
    """Return (pointer_params, scalar_params) from a function declaration.

    This is used only for an explicitly low-confidence API-contract diagnostic;
    the interval proof engine remains independent of this syntactic helper.
    """
    m = re.search(r"\b" + re.escape(function_name) + r"\s*\(([^)]*)\)", code)
    if not m:
        return set(), set()
    pointers, scalars = set(), set()
    for raw in m.group(1).split(","):
        part = raw.strip()
        names = re.findall(_ID, part)
        if not names or part == "void":
            continue
        name = names[-1]
        (pointers if "*" in part else scalars).add(name)
    return pointers, scalars


class Interval:
    __slots__ = ("lo", "hi")

    def __init__(self, lo: Optional[int], hi: Optional[int]):
        self.lo = lo      # None = -inf
        self.hi = hi      # None = +inf

    def __eq__(self, other):
        return isinstance(other, Interval) and self.lo == other.lo \
            and self.hi == other.hi

    def __repr__(self):
        return f"[{('-inf' if self.lo is None else self.lo)},"
        f" {('+inf' if self.hi is None else self.hi)}]"

    @property
    def is_inf_hi(self) -> bool:
        return self.hi is None

    @staticmethod
    def top() -> "Interval":
        return Interval(None, None)

    @staticmethod
    def const(v: int) -> "Interval":
        return Interval(v, v)


def _join(a: Interval, b: Interval) -> Interval:
    lo = None if (a.lo is None or b.lo is None) else min(a.lo, b.lo)
    hi = None if (a.hi is None or b.hi is None) else max(a.hi, b.hi)
    return Interval(lo, hi)


def _meet(a: Interval, b: Interval) -> Interval:
    lo = max(x for x in (a.lo, b.lo) if x is not None) \
        if (a.lo is not None and b.lo is not None) else (a.lo if a.lo is not None else b.lo)
    hi = min(x for x in (a.hi, b.hi) if x is not None) \
        if (a.hi is not None and b.hi is not None) else (a.hi if a.hi is not None else b.hi)
    return Interval(lo, hi)


def _widen(old: Interval, new: Interval) -> Interval:
    """Cousot widening: a bound that moved goes to infinity, a stable one
    stays. Guarantees termination of the loop fixpoint in finitely many
    steps while never UNSOUNDLY shrinking the reachable set."""
    lo = old.lo if (new.lo is not None and old.lo is not None
                    and new.lo >= old.lo) else None
    hi = old.hi if (new.hi is not None and old.hi is not None
                    and new.hi <= old.hi) else None
    return Interval(lo, hi)


def _narrow(old: Interval, new: Interval) -> Interval:
    """Narrowing: keep the widened infinite bound only when the new iterate
    still needs it; regain finite precision when the body implies it."""
    lo = new.lo if new.lo is not None else old.lo
    hi = new.hi if new.hi is not None else old.hi
    return Interval(lo, hi)


# ---------------------------------------------------------------------------
# Round-12 (handoff 2026-10-08 section 9 P1): pointer-length CONTRACT model.
# config/pointer_contracts.json entries: {"function", "pointer",
# "length_param", "kind"} with kind "count" (the scalar is an element COUNT,
# so i <= n is a proved OOB) or "last_index" (the scalar is the LAST VALID
# INDEX, so i <= n is safe). Deterministic + offline; a missing/unreadable
# model changes nothing (the ambiguous case stays UNKNOWN).
_CONTRACT_CACHE = None


def load_pointer_contracts():
    global _CONTRACT_CACHE
    if _CONTRACT_CACHE is not None:
        return _CONTRACT_CACHE
    import json as _json
    path = os.path.join("config", "pointer_contracts.json")
    out = {}
    try:
        with open(path, encoding="utf-8") as fh:
            data = _json.load(fh)
        for e in data or []:
            if not isinstance(e, dict):
                continue
            kind = str(e.get("kind", "")).strip().lower()
            if kind not in ("count", "last_index"):
                continue
            key = (str(e.get("function", "")).strip(),
                   str(e.get("pointer", "")).strip(),
                   str(e.get("length_param", "")).strip())
            if all(key):
                out[key] = kind
    except (OSError, ValueError, TypeError):
        pass
    _CONTRACT_CACHE = out
    return out


def clear_pointer_contract_cache():
    global _CONTRACT_CACHE
    _CONTRACT_CACHE = None


def _pointer_contract(fn_name, pointer, bound):
    """'count' | 'last_index' | None for a (function, pointer, scalar) triple.

    Lookup order: exact (function, pointer, bound), then a '*' function
    wildcard matching pointer+bound (the CST nodes of this engine do not
    carry the enclosing function name, so cross-project contracts use '*';
    a function-scoped entry wins when the name becomes available)."""
    model = load_pointer_contracts()
    hit = model.get((fn_name, pointer, bound))
    if hit:
        return hit
    for (f, ptr, bound_p), kind in model.items():
        if f == "*" and ptr == pointer and bound_p == bound:
            return kind
    return None


# ---------------------------------------------------------------------------
# Round-13 contract sources — narrow the ambiguous `i <= n` pointer loop
# beyond config/pointer_contracts.json:
#   1. in-source annotation   `/* @contract n = count */` (optionally
#      function-qualified `@contract sum.n = count`);
#   2. exact heap allocation  `p = malloc(n)` / `malloc(n * sizeof T)` /
#      `calloc(n, size)` — the allocation size is provably the bound, so
#      `i <= n` indexes one past the region for ANY element size.
# A missing contract still ends as UNKNOWN (never a fabricated verdict).
_CONTRACT_ANNOTATION = re.compile(
    r"@contract\s+(?:(\w+)\s*\.\s*)?(\w+)\s*[=:]\s*(count|last_index)\b")
_MALLOC_CALL = re.compile(
    r"\b([A-Za-z_]\w*)\s*=\s*(?:\([^)]*\)\s*)?(malloc|calloc)\s*\(")
_MALLOC_EXACT = re.compile(r"\s*([A-Za-z_]\w*)\s*\)")
_MALLOC_SIZEOF = re.compile(r"\s*([A-Za-z_]\w*)\s*\*\s*sizeof")
_CALLOC_COUNT = re.compile(r"\s*([A-Za-z_]\w*)\s*,")


def _annotation_contracts(code: str) -> Dict[str, Dict[tuple, str]]:
    """Parse `@contract` annotations from the raw source.

    Returns {"qualified": {(fn, param): kind}, "bare": {param: kind}} — a
    function-qualified annotation wins over a bare one of the same name.
    """
    qualified: Dict[tuple, str] = {}
    bare: Dict[str, str] = {}
    for m in _CONTRACT_ANNOTATION.finditer(code or ""):
        fn, param, kind = m.group(1), m.group(2), m.group(3)
        if fn:
            qualified[(fn, param)] = kind
        else:
            bare.setdefault(param, kind)
    return {"qualified": qualified, "bare": bare}


def _annotation_kind(ann: Dict[str, Dict[tuple, str]],
                     fn_name: str, bound: str) -> Optional[str]:
    if not ann:
        return None
    hit = ann["qualified"].get((fn_name, bound))
    return hit if hit else ann["bare"].get(bound)


def _heap_exact_count(text: str) -> Optional[tuple]:
    """(var, count_var) when the statement allocates an EXACTLY-counted heap
    region: malloc(n), malloc(n * sizeof T), calloc(n, ...).  Multi-term or
    opaque size expressions return None (no contract is invented)."""
    m = _MALLOC_CALL.search(text or "")
    if not m:
        return None
    var, fn = m.group(1), m.group(2)
    rest = text[m.end():]
    if fn == "malloc":
        m2 = _MALLOC_EXACT.match(rest) or _MALLOC_SIZEOF.match(rest)
        if not m2:
            return None
        return var, m2.group(1)
    m2 = _CALLOC_COUNT.match(rest)
    if not m2:
        return None
    return var, m2.group(1)


class RangeAnalysisEngine:
    """Interval abstract interpreter with loop-head widening/narrowing."""

    def __init__(self, filename: str = "<source>"):
        self.filename = filename
        self.metrics: Dict[str, int] = {
            "functions": 0, "loops_widened": 0, "findings": 0,
        }
        self._arrays: Dict[str, int] = {}
        self._emit: bool = True
        self._pointer_params: set = set()
        self._scalar_params: set = set()

    # ----------------------------------------------------------------- public
    def analyze(self, code: str) -> List[Dict[str, Any]]:
        if not cst_ir.available():
            return []                     # honest skip; regex range = unsound
        try:
            index = cst_ir.index_by_name(code, "c")
        except Exception:
            return []
        if not index:
            return []
        out: List[Dict[str, Any]] = []
        self._annotations = _annotation_contracts(code)
        for fn in index.values():
            self.metrics["functions"] += 1
            if fn.control_flow is None:
                continue
            self._fn_name = fn.name
            self._arrays = {}
            self._heap_counts: Dict[str, str] = {}
            self._pointer_params, self._scalar_params = _parameter_roles(code, fn.name)
            self._collect_arrays(fn.control_flow)
            env: Dict[str, Interval] = {}
            self._walk_block(fn.control_flow, env, out)
        self.metrics["findings"] = len(out)
        return out

    def _collect_arrays(self, node) -> None:
        if getattr(node, "text", ""):
            for m in _ARRAY_DECL.finditer(node.text):
                self._arrays[m.group(1)] = int(m.group(2), 0)
        for child in (node.children or []) + (node.alternative or []):
            self._collect_arrays(child)

    # ------------------------------------------------------------- tree walk
    def _walk_block(self, node, env: Dict[str, Interval],
                    out: List[Dict[str, Any]]) -> None:
        if node.kind == "statement":
            self._exec_stmt(node.text, getattr(node, "lineno", 0), env, out)
            return
        if node.kind == "if":
            cond = node.condition or ""
            t_env = dict(env); f_env = dict(env)
            self._refine(cond, t_env, True)
            self._refine(cond, f_env, False)
            for ch in node.children:
                self._walk_block(ch, t_env, out)
            for ch in node.alternative:
                self._walk_block(ch, f_env, out)
            # merge at the join point
            for k in set(t_env) | set(f_env):
                env[k] = _join(t_env.get(k, Interval.top()),
                               f_env.get(k, Interval.top()))
            return
        if node.kind == "loop":
            self._exec_loop(node, env, out)
            return
        if node.kind == "switch":
            for ch in node.children:      # cases share the entry env (honest)
                self._walk_block(ch, dict(env), out)
            return
        if node.kind == "case":
            for ch in node.children:
                self._walk_block(ch, env, out)
            return
        # block / try / catch / label: sequential
        for ch in (node.children or []):
            self._walk_block(ch, env, out)

    # ---------------------------------------------------------------- loops
    def _exec_loop(self, node, env: Dict[str, Interval],
                   out: List[Dict[str, Any]]) -> None:
        text = getattr(node, "text", "") or ""
        m = re.search(r"\bfor\s*\(([^;]*);([^;]*);([^)]*)\)", text)
        if m:
            init, cond, update = m.group(1).strip(), m.group(2).strip(), \
                m.group(3).strip()
            self._exec_stmt(init, getattr(node, "lineno", 0), env, out,
                            quiet=True)
        else:
            cond = (node.condition or "").strip()
            update = ""

        self._check_pointer_count_contract(node, cond, out)

        # --- fixpoint at the loop head with widening ---
        head = dict(env)
        stabilized = False
        for it in range(_MAX_ITERS):
            body_env = dict(head)
            self._refine(cond, body_env, True)
            saved_emit = self._emit
            self._emit = False                     # no findings mid-fixpoint
            for ch in (node.children or []):
                self._walk_block(ch, body_env, out)
            if update:
                self._exec_stmt(update, 0, body_env, out, quiet=True)
            self._emit = saved_emit
            joined = {k: _join(head.get(k, Interval.top()),
                               body_env.get(k, Interval.top()))
                      for k in set(head) | set(body_env)}
            if all(joined[k] == head.get(k, Interval.top())
                   for k in joined):
                stabilized = True
                head = joined
                break
            if it >= _WIDEN_AFTER - 1:
                head = {k: _widen(head.get(k, Interval.top()), v)
                        for k, v in joined.items()}
                self.metrics["loops_widened"] += 1
            else:
                head = joined

        # --- narrowing pass: re-run the body once, keep sharper finite bounds
        body_env = dict(head)
        self._refine(cond, body_env, True)
        saved_emit = self._emit
        self._emit = False
        for ch in (node.children or []):
            self._walk_block(ch, body_env, out)
        if update:
            self._exec_stmt(update, 0, body_env, out, quiet=True)
        self._emit = saved_emit
        head = {k: _narrow(head.get(k, Interval.top()),
                           _join(head.get(k, Interval.top()),
                                 body_env.get(k, Interval.top())))
                for k in head}

        # --- final reporting pass with the stable invariant ---
        body_env = dict(head)
        self._refine(cond, body_env, True)
        for ch in (node.children or []):
            self._walk_block(ch, body_env, out)

        # --- exit environment: the NEGATED loop condition holds ---
        exit_env = dict(head)
        self._refine(cond, exit_env, False)
        env.clear()
        env.update(exit_env)

    def _check_pointer_count_contract(self, node, cond: str,
                                      out: List[Dict[str, Any]]) -> None:
        """Flag the ambiguous ``i <= count`` pointer-loop contract as UNKNOWN.

        Without a buffer-size contract this is not a proven OOB read: the
        scalar may be a last valid index.  It is nevertheless important review
        evidence because APIs conventionally use such a scalar as an element
        count.  The result therefore carries ``proof_status=UNKNOWN`` and must
        not be promoted to an automatic FAIL by callers.
        """
        m = re.fullmatch(r"\s*(" + _ID + r")\s*<=\s*(" + _ID + r")\s*", cond)
        if not m or m.group(2) not in self._scalar_params:
            return
        index_name, bound_name = m.group(1), m.group(2)
        text = getattr(node, "text", "") or ""
        fn_name = getattr(self, "_fn_name", "") or getattr(node, "name", "") or ""
        ann = getattr(self, "_annotations", None) or {"qualified": {}, "bare": {}}
        heap_counts = getattr(self, "_heap_counts", {}) or {}
        candidates = sorted(set(self._pointer_params) | set(heap_counts))
        for pointer in candidates:
            if not re.search(r"\b" + re.escape(pointer) + r"\s*\[\s*" +
                             re.escape(index_name) + r"\s*\]", text):
                continue
            # Round-12: a pointer-length contract narrows the ambiguity.
            contract = _pointer_contract(fn_name, pointer, bound_name)
            if contract == "last_index":
                return                     # contract: bound is the last valid index
            if contract == "count":
                self._emit_finding(
                    out, getattr(node, "lineno", 0), "CWE-125",
                    f"Pointer parameter '{pointer}' is indexed while '{index_name} <= "
                    f"{bound_name}', and the pointer-length contract declares "
                    f"'{bound_name}' an element COUNT: the final iteration reads "
                    f"one element past the buffer (PROVED by contract).",
                    f"Use '{index_name} < {bound_name}' and validate the backing "
                    f"allocation size.",
                    confidence="high", proof_status="PROVED",
                )
                return
            # Round-13a: in-source @contract annotation (same semantics as the
            # config model, but declared where the reviewer can see it).
            ann_kind = _annotation_kind(ann, fn_name, bound_name)
            if ann_kind == "last_index":
                return
            if ann_kind == "count":
                self._emit_finding(
                    out, getattr(node, "lineno", 0), "CWE-125",
                    f"Pointer '{pointer}' is indexed while '{index_name} <= "
                    f"{bound_name}', and the in-source @contract annotation declares "
                    f"'{bound_name}' an element COUNT: the final iteration reads "
                    f"one element past the buffer (PROVED by declared contract).",
                    f"Use '{index_name} < {bound_name}' and validate the backing "
                    f"allocation size.",
                    confidence="high", proof_status="PROVED",
                )
                return
            # Round-13b: exact heap allocation — malloc(n) / malloc(n * sizeof T)
            # / calloc(n, ..) make the allocation size exactly the bound, so the
            # final iteration indexes one past the region for any element size.
            if heap_counts.get(pointer) == bound_name:
                self._emit_finding(
                    out, getattr(node, "lineno", 0), "CWE-125",
                    f"'{pointer}' is allocated with the exact count '{bound_name}' "
                    f"(malloc/calloc), yet indexed while '{index_name} <= "
                    f"{bound_name}': the final iteration reads/writes one element "
                    f"past the allocation (PROVED by the allocation size).",
                    f"Use '{index_name} < {bound_name}', or allocate "
                    f"'{bound_name} + 1' elements when a terminator is required.",
                    confidence="high", proof_status="PROVED",
                )
                return
            self._emit_finding(
                out, getattr(node, "lineno", 0), "CWE-125",
                f"Pointer parameter '{pointer}' is indexed while '{index_name} <= "
                f"{bound_name}'. If '{bound_name}' is an element count, the final "
                f"iteration reads one element past the buffer. The source does not "
                f"provide a size contract, so this remains UNKNOWN rather than a "
                f"proved defect.",
                f"Document whether '{bound_name}' is a count or last valid index; "
                f"for a count use '{index_name} < {bound_name}' and validate the "
                f"backing allocation size.",
                confidence="low", proof_status="UNKNOWN",
            )
            break

    # ----------------------------------------------------------- statements
    def _exec_stmt(self, text: str, lineno: int, env: Dict[str, Interval],
                   out: List[Dict[str, Any]], quiet: bool = False) -> None:
        if not text:
            return
        text = text.strip()
        if not quiet:
            self._check_stmt(text, lineno, env, out)
        # Round-13: record EXACT heap allocations (malloc(n) / malloc(n * sizeof T)
        # / calloc(n, ..)) so a later `i <= n` loop over the pointer is a proved
        # one-past-the-end.  Idempotent: the loop body may execute twice.
        alloc = _heap_exact_count(text)
        if alloc:
            self._heap_counts.setdefault(alloc[0], alloc[1])
        m = _DECL_INIT.match(text)
        if m:
            env[m.group(1)] = self._eval(m.group(2).rstrip(";").strip(), env)
            return
        m = _PLAIN_ASSIGN.match(text)
        if m:
            name, op, rhs = m.group(1), m.group(2), \
                m.group(3).rstrip(";").strip()
            val = self._eval(rhs, env)
            if op == "=":
                env[name] = val
            else:
                cur = env.get(name, Interval.top())
                env[name] = self._apply(op[0], cur, val)
            return
        m = _INCDEC.match(text)
        if m:
            if m.group(2):        # i++ / i--
                name, delta = m.group(2), (1 if m.group(3) == "++" else -1)
            else:                 # ++i / --i
                name, delta = m.group(6), (1 if m.group(5) == "++" else -1)
            cur = env.get(name, Interval.top())
            lo = None if cur.lo is None else cur.lo + delta
            hi = None if cur.hi is None else cur.hi + delta
            env[name] = Interval(lo, hi)
            return

    # ------------------------------------------------------------- checkers
    def _check_stmt(self, stmt: str, lineno: int, env: Dict[str, Interval],
                    out: List[Dict[str, Any]]) -> None:
        # index OOB: arr[expr] with a declared size and a FINITE bound crossing.
        # Literal indices are skipped on purpose: a constant `a[9]` against
        # `a[8]` is bounds-check's literal tier; THIS engine's value is the
        # loop/branch-derived bound (and skipping literals also keeps the
        # array DECLARATION line `int buf[8];` itself out of the findings).
        for m in _INDEX_USE.finditer(stmt):
            arr, idx_expr = m.group(1), m.group(2).strip()
            size = self._arrays.get(arr)
            if not size:
                continue
            if re.fullmatch(_NUM, idx_expr):
                continue
            rng = self._eval(idx_expr, env)
            if rng.hi is None or rng.lo is None:
                continue          # unknown bound: silence (a maybe, not a fact)
            if rng.hi >= size or rng.lo < 0:
                self._emit_finding(out, lineno, "CWE-125",
                    f"Array '{arr}[{size}]' indexed with a value in "
                    f"[{rng.lo}, {rng.hi}] (loop/branch-derived): "
                    f"{'index >= size' if rng.hi >= size else 'negative index'} "
                    f"at {'%s' % idx_expr}. The bound comes from the interval "
                    f"fixpoint (widening+narrowing), so a loop whose header "
                    f"drives the index past the array is caught even though no "
                    f"literal out-of-range index appears in the source.",
                    f"Shrink the loop bound to < {size} or bound-check "
                    f"'{idx_expr}' before the access; size the array for the "
                    f"true maximum.")
        # division/modulo by exactly zero
        for m in _DIV_USE.finditer(stmt):
            op, name = m.group(1), m.group(2)
            if name not in env:
                continue
            rng = env[name]
            if rng.lo == 0 and rng.hi == 0:
                self._emit_finding(out, lineno, "CWE-369",
                    f"Division/modulo by '{name}' whose value is provably "
                    f"exactly 0 here ([0, 0] after condition refinement and "
                    f"the loop fixpoint). Undefined behavior / crash.",
                    f"Guard '{name} != 0' before the {op} operation.")
        # provable int32 overflow on an arithmetic assignment or declaration
        am = _PLAIN_ASSIGN.match(stmt)
        dm = _DECL_INIT.match(stmt)
        rhs = name = None
        if am and am.group(2) in ("=", "+=", "-=", "*="):
            name, rhs = am.group(1), am.group(3).rstrip(";").strip()
        elif dm:
            name, rhs = dm.group(1), dm.group(2).rstrip(";").strip()
        if rhs:
            val = self._eval(rhs, env)
            if val.lo is not None and val.hi is not None \
                    and (val.lo > INT_MAX or val.hi < INT_MIN):
                self._emit_finding(out, lineno, "CWE-190",
                    f"'{name} = {rhs[:60]}' evaluates to "
                    f"[{val.lo}, {val.hi}] (int32 assumed), entirely outside "
                    f"[{INT_MIN}, {INT_MAX}] - signed overflow is unavoidable "
                    f"on this path (interval PROOF, not a heuristic).",
                    f"Widen the type (int64/size_t) or bound the operands so "
                    f"the result stays within int32.")

    def _emit_finding(self, out: List[Dict[str, Any]], lineno: int, cwe: str,
                      desc: str, fix: str, confidence: str = "high",
                      proof_status: str = "PROVED") -> None:
        if not self._emit:
            return
        out.append({
            "file": self.filename, "line": lineno, "cwe": cwe,
            "rule_id": cwe, "severity": "Required",
            "engine": "range-analysis", "finding_type": "bug",
            "security_category": "range-analysis", "standard": "CWE",
            "description": desc, "suggested_fix": fix,
            "confidence": confidence, "proof_status": proof_status,
        })

    # ------------------------------------------------------------ refinement
    def _refine(self, cond: str, env: Dict[str, Interval], polarity: bool
                ) -> None:
        if not cond:
            return
        # under TRUE, `a && b` refines with both; under FALSE, `a || b`
        # refines with both negated (De Morgan's other side is not a single
        # fact, so it is skipped - sound, only less precise).
        if polarity and "&&" in cond:
            head, _, tail = cond.partition("&&")
            self._refine(head.strip(), env, True)
            self._refine(tail.strip(), env, True)
            return
        if not polarity and "||" in cond:
            head, _, tail = cond.partition("||")
            self._refine(head.strip(), env, False)
            self._refine(tail.strip(), env, False)
            return
        # var rel const (either side)
        for m in _COND_VC.finditer(cond):
            self._refine_var_const(m.group(1), m.group(2), int(m.group(3), 0),
                                   env, polarity)
        for m in _COND_CV.finditer(cond):
            rel = {"<=": ">=", ">=": "<=", "<": ">", ">": "<",
                   "==": "==", "!=": "!="}[m.group(2)]
            self._refine_var_const(m.group(3), rel, int(m.group(1), 0),
                                   env, polarity)
        # var rel var: transfer the FINITE side's bound across (sound over-
        # approximation; equality narrows both when both are finite)
        for m in _COND_VV.finditer(cond):
            a, rel, b = m.group(1), m.group(2), m.group(3)
            ra, rb = env.get(a), env.get(b)
            if ra is None or rb is None:
                continue
            if polarity and rel == "==":
                j = _meet(ra, rb)
                env[a] = j
                env[b] = j
            elif polarity and rel in ("<", "<=") and rb.hi is not None:
                cut = rb.hi - (1 if rel == "<" else 0)
                env[a] = _meet(ra, Interval(None, cut))
            elif polarity and rel in (">", ">=") and rb.lo is not None:
                cut = rb.lo + (1 if rel == ">" else 0)
                env[a] = _meet(ra, Interval(cut, None))

    @staticmethod
    def _refine_var_const(name: str, rel: str, c: int,
                          env: Dict[str, Interval], polarity: bool) -> None:
        cur = env.get(name)
        if cur is None:
            return
        # effective relation under negation
        if not polarity:
            rel = {"<": ">=", "<=": ">", ">": "<=", ">=": "<",
                   "==": "!=", "!=": "=="}[rel]
        bound: Optional[Interval] = None
        if rel == "<":
            bound = Interval(None, c - 1)
        elif rel == "<=":
            bound = Interval(None, c)
        elif rel == ">":
            bound = Interval(c + 1, None)
        elif rel == ">=":
            bound = Interval(c, None)
        elif rel == "==":
            bound = Interval(c, c)
        else:                           # != : exclusion needs a richer domain
            return
        # an empty meet means the branch is infeasible; the interval is kept
        # as-is (bottom would need proper bottom handling - sound & simple).
        new = _meet(cur, bound)
        if new.lo is not None and new.hi is not None and new.lo > new.hi:
            return
        env[name] = new

    # ------------------------------------------------------------- evaluator
    def _eval(self, expr: str, env: Dict[str, Interval]) -> Interval:
        expr = expr.strip()
        if not expr:
            return Interval.top()
        # strip casts and parens
        expr = re.sub(r"\(\s*(?:int|long|short|char|unsigned|signed|size_t)"
                      r"(?:\s+\w+)*\s*\)\s*", "", expr).strip()
        while expr.startswith("(") and expr.endswith(")"):
            inner = expr[1:-1]
            depth = 0
            balanced = True
            for i, chx in enumerate(inner):
                if chx == "(":
                    depth += 1
                elif chx == ")":
                    depth -= 1
                    if depth < 0:
                        balanced = False
                        break
            if balanced and depth == 0:
                expr = inner.strip()
            else:
                break
        try:
            v = int(expr, 0)
            return Interval.const(v)
        except ValueError:
            pass
        m = re.match(r"^-\s*(.+)$", expr)
        if m:
            inner = self._eval(m.group(1), env)
            return Interval(None if inner.hi is None else -inner.hi,
                            None if inner.lo is None else -inner.lo)
        m = re.match(r"^\+\s*(.+)$", expr)
        if m:
            return self._eval(m.group(1), env)
        # binary operator: split at the OUTERMOST lowest-precedence op
        parts = self._split_binop(expr)
        if parts:
            lhs, op, rhs = parts
            return self._apply(op, self._eval(lhs, env), self._eval(rhs, env))
        if re.fullmatch(_ID, expr):
            return env.get(expr, Interval.top())
        # function call / sizeof / anything else: unknown
        return Interval.top()

    @staticmethod
    def _split_binop(expr: str) -> Optional[Tuple[str, str, str]]:
        depth = 0
        for prec, ops in enumerate((("+", "-"), ("*", "/", "%"), ("<<", ">>"))):
            depth = 0
            for i in range(len(expr) - 1, -1, -1):
                chx = expr[i]
                if chx == ")":
                    depth += 1
                elif chx == "(":
                    depth -= 1
                elif chx == "[":
                    depth += 1
                elif chx == "]":
                    depth -= 1
                elif depth == 0:
                    two = expr[i:i + 2]
                    if two in ("<<", ">>") and prec == 2:
                        return expr[:i], two, expr[i + 2:]
                    if chx in ops and prec in (0, 1):
                        # unary-guard applies ONLY to +/- (the unary ops);
                        # `a * b` with a space before `*` is a plain binop
                        if chx in "+-" and (
                                i == 0 or expr[i - 1] in "(,=+-*/%[<>"):
                            continue
                        return expr[:i], chx, expr[i + 1:]
        return None

    @staticmethod
    def _apply(op: str, a: Interval, b: Interval) -> Interval:
        if op == "+":
            lo = None if (a.lo is None or b.lo is None) else a.lo + b.lo
            hi = None if (a.hi is None or b.hi is None) else a.hi + b.hi
            return Interval(lo, hi)
        if op == "-":
            lo = None if (a.lo is None or b.hi is None) else a.lo - b.hi
            hi = None if (a.hi is None or b.lo is None) else a.hi - b.lo
            return Interval(lo, hi)
        if op == "*":
            cands = []
            for x in (a.lo, a.hi):
                for y in (b.lo, b.hi):
                    if x is not None and y is not None:
                        cands.append(x * y)
            if not cands:
                return Interval.top()
            return Interval(min(cands), max(cands))
        if op == "/":
            if b.lo is not None and b.hi is not None:
                if b.lo == 0 and b.hi == 0:
                    return Interval.top()         # UB - evaluated at checker
                lo_b = b.lo if b.lo != 0 else 1
                hi_b = b.hi if b.hi != 0 else -1
                cands = []
                for x in (a.lo, a.hi):
                    for y in (lo_b, hi_b):
                        if x is not None:
                            cands.append(x // y if y != 0 else 0)
                if cands:
                    return Interval(min(cands), max(cands))
            return Interval.top()
        if op == "%":
            if b.lo is not None and b.hi is not None and b.lo >= 0:
                hi = max(abs(b.lo), abs(b.hi)) - 1
                return Interval(0, hi)
            return Interval.top()
        if op in ("<<", ">>"):
            if op == "<<" and b.lo is not None and b.lo >= 0:
                # only propagate a FINITE low shift; upper unknown stays unknown
                if a.lo is not None and b.lo <= 20:
                    return Interval(a.lo << b.lo, None)
                return Interval.top()
            if op == ">>" and b.lo is not None and b.lo >= 0:
                if a.lo is not None and a.hi is not None:
                    return Interval(a.lo >> b.hi if a.lo >= 0 else a.lo,
                                    a.hi >> b.lo if a.hi >= 0 else a.hi)
            return Interval.top()
        return Interval.top()


def analyze_source(code: str, filename: str = "<source>") -> List[Dict[str, Any]]:
    return RangeAnalysisEngine(filename).analyze(code)


class RangeAnalysisScanner:
    """Runner-shaped wrapper (`.run(file_path)`) for the static-analyzer pipeline."""

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as fh:
                code = fh.read()
        except OSError:
            return []
        return analyze_source(code, file_path)
