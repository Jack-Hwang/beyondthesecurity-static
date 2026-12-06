"""
ValueFlow analysis — Cppcheck's signature engine, re-implemented.

Cppcheck's power is ValueFlow: it propagates each variable's KNOWN values through the
code and then lets checkers ask "what value can this token hold here?". A division whose
divisor is known-zero, a dereference of a known-null pointer, a subscript with a known
out-of-range index, a condition that always folds to the same truth value — these are
found not by pattern-matching text but by tracking values. This module brings that model
to the platform (complementing the taint + typestate engines):

  * zerodiv                (CWE-369)  x/d or x%d where d is known 0
  * nullPointer            (CWE-476)  *p / p->f / p[i] where p is known NULL
  * arrayIndexOutOfBounds  (CWE-788)  a[k] where a[N] and k is known >= N (or < 0)
  * knownConditionTrueFalse(CWE-570/571) a condition that always folds to true/false
  * duplicateExpression    (CWE-571)  a && a, a || a, a == a, x = x (self-ops)
  * uninitvar              (CWE-457)  a scalar read before it is ever assigned

Forward, straight-line known-value propagation, RESET at control-flow barriers (like
Cppcheck's conservative "known" values on merge) so only high-confidence, path-stable
defects are reported. On misra_guard's C parser; deterministic, offline.
"""
import re
from typing import Any, Dict, List, Optional, Set

from misra_guard.dataflow.callgraph import strip_noncode, parse_functions
from misra_guard.frontend import cst_ir

_ID = r"[A-Za-z_]\w*"
# control-flow MERGE points reset known values (avoid path-merge false positives).
# `return` is a terminator, not a merge — its own expression must still be checked with
# the current values, so it is deliberately NOT a barrier.
_BARRIER = re.compile(r"\b(if|else|for|while|switch|case|default|do|goto)\b|[{}]")
_DECL_INIT = re.compile(r"^(?:unsigned\s+|signed\s+|const\s+)*"
                        r"(?:int|long|short|char|size_t|ssize_t|uint\w*|int\w*)\b[^;=]*?"
                        r"\b(" + _ID + r")\s*=\s*(-?\d+|NULL|0x[0-9a-fA-F]+)\s*$")
_DECL_UNINIT = re.compile(r"^(?:unsigned\s+|signed\s+|const\s+)*"
                          r"(?:int|long|short|char|size_t|ssize_t|uint\w*|int\w*)\s+(" + _ID + r")\s*$")
_ARRAY_DECL = re.compile(r"\b(?:int|long|short|char|unsigned|size_t|float|double)\s+(" + _ID +
                         r")\s*\[\s*(\d+)\s*\]")
_ASSIGN = re.compile(r"^\**\s*(" + _ID + r")\s*=\s*([^=].*)$")
_PTR_ASSIGN_NULL = re.compile(r"^(?:\w[\w ]*\*+\s*)?(" + _ID + r")\s*=\s*(NULL|0)\s*$")
# S3 FN closure (2026-10-26): use-after-free tracking.  free(p) / free of an
# alias, then a dereference — the deref is a use-after-free (CWE-476 write or
# read).  A pointer-declaration alias `int *q = p;` needs the optional type
# prefix handled (the plain _ASSIGN anchor cannot see through "int *").
_FREE_CALL = re.compile(r"^free\s*\(\s*(" + _ID + r")\s*\)$")
_PTR_DECL_ALIAS = re.compile(r"^(?:[A-Za-z_][\w\s\*]*[\s\*])?(" + _ID + r")"
                             r"\s*=\s*(" + _ID + r")\s*$")
# An opaque single-argument call through a function-pointer PARAMETER:
# `rel(p);` — whether the callee releases p cannot be decided locally.
_FP_PARAM_CALL = re.compile(r"^(" + _ID + r")\s*\(\s*(" + _ID + r")\s*\)$")
# Round-13 (real-codebase cjson CWE-457 @ cJSON.c:1769/1833): the assigned
# target of a for-loop init-clause once isolated from its "for (" prefix —
# `i = 0` (bare) or `size_t i = 0` (C99 declare-in-init), mirroring the same
# type-keyword list `_DECL_INIT`/`_DECL_UNINIT` already use. Unlike
# `_DECL_INIT` the RHS is not restricted to a compile-time constant: this is
# used only to clear use-before-assignment state, not to propagate a known
# value (see `_for_init_clause_from_source`'s docstring for why no known
# value is propagated here).
_FOR_INIT_ASSIGN = re.compile(
    r"^(?:(?:unsigned\s+|signed\s+|const\s+)*"
    r"(?:int|long|short|char|size_t|ssize_t|uint\w*|int\w*)\s+)?"
    r"\**\s*(" + _ID + r")\s*=(?!=)\s*.+$")


def _int(tok: str) -> Optional[int]:
    try:
        return int(tok, 0)
    except (TypeError, ValueError):
        return None


class ValueFlowEngine:
    def __init__(self, filename: str = "<source>", use_ir: Optional[bool] = None):
        self.filename = filename
        # use_ir: None -> auto (CST/IR structured stream when tree-sitter present);
        # True/False -> force. False reproduces the exact regex fallback.
        self.use_ir = use_ir
        self._ir_index = None

    def _ir_on(self) -> bool:
        if self.use_ir is None:
            try:
                return cst_ir.available()
            except Exception:
                return False
        return bool(self.use_ir)

    def _scan_stream(self, fn):
        """(lineno, line) with control-flow barrier markers (IR) or physical lines.
        ValueFlow is barrier-reset (known values drop at control-flow merges), so it
        uses the barrier-FAITHFUL structured stream — multi-line statements joined,
        `{`/`}`/`else`/`case` markers preserved so resets happen at the same points."""
        ir_fn = self._ir_index.get(fn.name) if self._ir_index else None
        if ir_fn is not None:
            return ir_fn.structured_statement_lines()
        return [(fn.start_line + li, raw.strip())
                for li, raw in enumerate(fn.body.split("\n"))]

    def analyze(self, code: str) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        self._ir_index = None
        self._src = code
        # Round-13 (real-codebase cjson CWE-457 @ cJSON.c:1769/1833): kept so
        # `_for_init_clause_from_source` can re-read a `for(...)` header's
        # true init-clause text by absolute line number — see its use in
        # `_check_uninit` for why.
        self._src_lines = strip_noncode(code).splitlines()
        if self._ir_on():
            try:
                self._ir_index = cst_ir.index_by_name(code, "c")
            except Exception:
                self._ir_index = None
        for fn in parse_functions(code):
            out.extend(self._scan(fn))
        seen, uniq = set(), []
        for f in out:
            k = (f["line"], f["rule_id"])
            if k not in seen:
                seen.add(k)
                uniq.append(f)
        return uniq

    def _scan(self, fn) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        known: Dict[str, int] = {}          # var -> known integer value
        nullptrs: Set[str] = set()          # vars known to be NULL
        arrays: Dict[str, int] = {}         # array var -> declared size
        uninit: Set[str] = set()            # declared, not yet assigned
        # S3 FN closure: freed owners (canonical names) and alias->owner map.
        # Both are path knowledge: dropped at control-flow barriers so only a
        # certain, same-straight-line-region use-after-free is reported.
        freed: Set[str] = set()             # canonical owners known to be freed
        aliases: Dict[str, str] = {}        # alias name -> canonical owner
        maybe_freed: Dict[str, int] = {}    # name -> line of an opaque fp release
        defined = {f.name for f in parse_functions(self._src) if f.name != fn.name}
        self._fp_params = set(getattr(fn, "params", []) or [])
        # arrays persist across barriers (declarations are stable); values do not.
        for lineno, line in self._scan_stream(fn):
            if not line:
                continue
            # collect array declarations first (needed for OOB regardless of flow)
            for m in _ARRAY_DECL.finditer(strip_noncode(line)):
                arrays[m.group(1)] = int(m.group(2))
            if _BARRIER.search(line):
                # a condition can still be a known-true/false BEFORE we drop values
                self._check_condition(line, lineno, known, out)
                # Drop only path-SPECIFIC knowledge (known integer values and null
                # status).  `uninit` must NOT be cleared here: a variable declared
                # before the barrier is still uninitialised inside the branch body,
                # and clearing it here caused CWE-457 reads inside conditionals to
                # be silently missed (false negatives).
                known.clear()
                nullptrs.clear()
                freed.clear()
                aliases.clear()
                maybe_freed.clear()
            for stmt in strip_noncode(line).split(";"):
                stmt = stmt.strip()
                if stmt:
                    self._stmt(stmt, lineno, known, nullptrs, arrays, uninit, out,
                               freed, aliases, maybe_freed, defined)
        return out

    def _canonical(self, name: str, aliases: Dict[str, str]) -> str:
        seen = set()
        while name in aliases and name not in seen:
            seen.add(name)
            name = aliases[name]
        return name

    def _stmt(self, stmt, lineno, known, nullptrs, arrays, uninit, out,
              freed=None, aliases=None, maybe_freed=None, defined=None):
        # checks that read the CURRENT value state (before this stmt mutates it)
        self._check_zerodiv(stmt, lineno, known, out)
        self._check_nullptr(stmt, lineno, nullptrs, arrays, out)
        self._check_oob(stmt, lineno, known, arrays, out)
        self._check_duplicate(stmt, lineno, out)
        self._check_uninit(stmt, lineno, uninit, out)
        if freed is not None:
            self._check_uaf(stmt, lineno, freed, aliases, maybe_freed or {}, out)

        # address-of clears value knowledge (aliased / filled by callee)
        for v in re.findall(r"&\s*(" + _ID + r")\b", stmt):
            known.pop(v, None)
            nullptrs.discard(v)
            uninit.discard(v)

        # Round-13 (real-codebase cjson CWE-457 @ cJSON.c:1769/1833): a
        # `for (VAR = EXPR; ...)` / `for (TYPE VAR = EXPR; ...)` header's
        # init-clause assigns VAR before the condition/body run. Only clear
        # the use-before-assignment state here — do NOT propagate a known
        # integer value: the loop body can execute more than once with a
        # different counter value each time, so claiming the loop variable is
        # "known" to be the init value for the whole body would be unsound
        # (the same reasoning `_BARRIER` already applies to `for`/`{}`).
        if re.match(r"^\s*for\s*\(", stmt):
            init_clause = self._for_init_clause_from_source(lineno)
            if init_clause:
                fm = _FOR_INIT_ASSIGN.match(init_clause)
                if fm:
                    uninit.discard(fm.group(1))

        # value updates
        mi = _DECL_INIT.match(stmt)
        if mi:
            name, raw = mi.group(1), mi.group(2)
            if raw == "NULL":
                nullptrs.add(name)
                known[name] = 0
            else:
                val = _int(raw)
                if val is not None:
                    known[name] = val
                    if val == 0:
                        nullptrs.add(name)
            uninit.discard(name)
            return
        mu = _DECL_UNINIT.match(stmt)
        if mu:
            uninit.add(mu.group(1))
            known.pop(mu.group(1), None)
            return
        mp = _PTR_ASSIGN_NULL.match(stmt)
        if mp:
            nullptrs.add(mp.group(1))
            known[mp.group(1)] = 0
            uninit.discard(mp.group(1))
            return

        # ---- S3 FN closure: release / alias / opaque-release state ----------
        if freed is not None:
            aliases = aliases if aliases is not None else {}
            maybe_freed = maybe_freed if maybe_freed is not None else {}
            defined = defined if defined is not None else set()
            # free(p): the canonical owner of p is freed.  Only a standalone,
            # barrier-free statement marks the state (a free nested in a line
            # with control-flow tokens is path-specific and skipped).
            fm = _FREE_CALL.match(stmt)
            if fm and not _BARRIER.search(stmt):
                owner = self._canonical(fm.group(1), aliases)
                freed.add(owner)
                maybe_freed.pop(fm.group(1), None)
                maybe_freed.pop(owner, None)
                return
            # opaque release through a function-pointer parameter: cannot be
            # decided locally — surfaced as UNKNOWN evidence on a later deref.
            fpm = _FP_PARAM_CALL.match(stmt)
            if (fpm and not _BARRIER.search(stmt)
                    and fpm.group(1) in self._fp_params
                    and fpm.group(1) not in defined
                    and fpm.group(1) != "free"):
                maybe_freed[fpm.group(2)] = lineno
                return
            # ANY plain assignment redefines its lvalue: redefining an alias
            # detaches it (the owner stays freed); redefining an owner revives
            # it.  Run BEFORE the decl/NULL branches so `p = NULL` after a free
            # clears the freed state like any other redefinition.
            am = _PTR_DECL_ALIAS.match(stmt)
            if am is not None and am.group(1) != am.group(2):
                lhs_a, rhs_a = am.group(1), am.group(2)
                # redefinition of a plain owner revives it; redefining a name
                # that WAS an alias just detaches it (the owner stays freed)
                freed.discard(lhs_a)
                maybe_freed.pop(lhs_a, None)
                if self._looks_pointerish(stmt, rhs_a):
                    aliases[lhs_a] = self._canonical(rhs_a, aliases)
                else:
                    aliases.pop(lhs_a, None)

        # value updates
        mi = _DECL_INIT.match(stmt)
        if mi:
            name, raw = mi.group(1), mi.group(2)
            if raw == "NULL":
                nullptrs.add(name)
                known[name] = 0
            else:
                val = _int(raw)
                if val is not None:
                    known[name] = val
                    if val == 0:
                        nullptrs.add(name)
            uninit.discard(name)
            return
        mu = _DECL_UNINIT.match(stmt)
        if mu:
            uninit.add(mu.group(1))
            known.pop(mu.group(1), None)
            return
        mp = _PTR_ASSIGN_NULL.match(stmt)
        if mp:
            nullptrs.add(mp.group(1))
            known[mp.group(1)] = 0
            uninit.discard(mp.group(1))
            return
        ma = _ASSIGN.match(stmt)
        if ma:
            lhs, rhs = ma.group(1), ma.group(2).strip()
            uninit.discard(lhs)
            val = _int(rhs)
            if val is not None:
                known[lhs] = val
                nullptrs.discard(lhs) if val != 0 else nullptrs.add(lhs)
            else:
                known.pop(lhs, None)
                nullptrs.discard(lhs)     # assigned something non-constant → unknown

    @staticmethod
    def _looks_pointerish(stmt: str, rhs: str) -> bool:
        """Heuristic for alias tracking: the statement's declared/copied right
        side is a bare identifier (q = p / int *q = p).  `=` present and the
        whole statement is that assignment — anything else is not an alias."""
        return bool(re.fullmatch(
            r"(?:[A-Za-z_][\w\s\*]*[\s\*])?[A-Za-z_]\w*\s*=\s*[A-Za-z_]\w*", stmt))

    # ── checkers ─────────────────────────────────────────────────────────────
    def _check_zerodiv(self, stmt, lineno, known, out):
        for m in re.finditer(r"[/%]\s*(" + _ID + r"|0)\b", stmt):
            tok = m.group(1)
            if tok == "0" or known.get(tok) == 0:
                self._emit(out, lineno, "CWE-369", "zerodiv", "Division/modulo by zero"
                           + (f" ('{tok}' is known to be 0)" if tok != "0" else " (literal)"))
                return

    def _check_nullptr(self, stmt, lineno, nullptrs, arrays, out):
        for v in nullptrs:
            if v in arrays:
                continue
            if re.search(r"(?<![\w])\*\s*" + re.escape(v) + r"\b", stmt) or \
                    re.search(r"\b" + re.escape(v) + r"\s*(->|\[)", stmt):
                self._emit(out, lineno, "CWE-476", "nullPointer",
                           f"Null pointer dereference: '{v}' is known to be NULL")
                return

    @staticmethod
    def _derefs_var(stmt: str, v: str) -> Optional[re.Match]:
        """How `stmt` dereferences `v` (*v, v->, v[i]), or None."""
        m = re.search(r"(?<![\w])\*\s*" + re.escape(v) + r"\b", stmt)
        if m:
            return m
        return re.search(r"\b" + re.escape(v) + r"\s*(->|\[)", stmt)

    def _check_uaf(self, stmt, lineno, freed, aliases, maybe_freed, out):
        """S3 FN closure: use-after-free.  A dereference of a pointer whose
        canonical owner was freed earlier in this straight-line region is a
        certain UAF (CWE-476).  A dereference of a pointer passed to an opaque
        function-pointer release is NOT decidable — emitted as low-confidence
        UNKNOWN evidence, never as a defect verdict."""
        if not freed and not maybe_freed:
            return
        # names whose canonical owner is in the freed set (the owner itself,
        # plus live aliases), and names with undecided free state
        suspects = {n for n in list(freed) if n}
        suspects |= {n for n, owner in aliases.items() if owner in freed}
        for name in sorted(suspects):
            if not self._derefs_var(stmt, name):
                continue
            owner = self._canonical(name, aliases)
            eq = stmt.find("=")
            is_write = False
            if eq > 0 and stmt[eq + 1: eq + 2] != "=" and \
                    stmt[eq - 1: eq] not in "=!<>+-*/%&|^":
                is_write = bool(self._derefs_var(stmt[:eq], name))
            self._emit(out, lineno, "CWE-476", "useAfterFree",
                       f"Use after free: '{name}' is dereferenced after the "
                       f"allocation was released (owner '{owner}'); this is "
                       f"a {'write' if is_write else 'read'} through freed memory")
            return
        for name, _sline in sorted(maybe_freed.items(), key=lambda kv: kv[1]):
            if name in suspects or self._canonical(name, aliases) in freed:
                continue
            if self._derefs_var(stmt, name):
                finding = self._emit(
                    out, lineno, "CWE-476", "useAfterFreeUnknown",
                    f"Cannot decide whether '{name}' was freed by an earlier "
                    f"function-pointer release call — this dereference MAY be "
                    f"a use-after-free; unresolved indirect release needs "
                    f"manual review")
                finding["proof_status"] = "UNKNOWN"
                finding["confidence"] = "low"
                return

    _TYPE_KW = re.compile(r"\b(?:int|long|short|char|unsigned|signed|size_t|float|double|void)\s*\**\s*$")

    def _check_oob(self, stmt, lineno, known, arrays, out):
        for m in re.finditer(r"\b(" + _ID + r")\s*\[\s*(-?\d+|" + _ID + r")\s*\]", stmt):
            name, idx_tok = m.group(1), m.group(2)
            if name not in arrays:
                continue
            if self._TYPE_KW.search(stmt[:m.start()]):
                continue                       # this is the DECLARATION, not an access
            idx = _int(idx_tok)
            if idx is None:
                idx = known.get(idx_tok)
            if idx is None:
                continue
            size = arrays[name]
            if idx >= size or idx < 0:
                self._emit(out, lineno, "CWE-788", "arrayIndexOutOfBounds",
                           f"Array '{name}[{size}]' accessed at index {idx} (out of bounds)")
                return

    def _check_condition(self, line, lineno, known, out):
        m = re.search(r"\b(?:if|while)\s*\((.+)\)", line)
        if not m:
            return
        cond = m.group(1)
        # self-comparison
        sc = re.search(r"\b(" + _ID + r")\s*(==|!=)\s*\1\b", cond)
        if sc:
            always = "true" if sc.group(2) == "==" else "false"
            self._emit(out, lineno, "CWE-571" if always == "true" else "CWE-570",
                       "knownConditionTrueFalse",
                       f"Condition '{sc.group(1)} {sc.group(2)} {sc.group(1)}' is always {always}")
            return
        # known-value or literal comparison → constant fold
        cf = re.fullmatch(r"\s*(" + _ID + r"|-?\d+)\s*(==|!=|<=|>=|<|>)\s*(-?\d+)\s*", cond)
        if cf:
            left = _int(cf.group(1))
            if left is None:
                left = known.get(cf.group(1))
            if left is None:
                return
            right = _int(cf.group(3))
            op = cf.group(2)
            res = {"==": left == right, "!=": left != right, "<": left < right,
                   ">": left > right, "<=": left <= right, ">=": left >= right}[op]
            self._emit(out, lineno, "CWE-571" if res else "CWE-570",
                       "knownConditionTrueFalse",
                       f"Condition '{cond.strip()}' is always {'true' if res else 'false'}")

    def _check_duplicate(self, stmt, lineno, out):
        # '==' / '!=' self-compares are reported as knownConditionTrueFalse (no double
        # report); duplicateExpression covers the logical-operator duplicates.
        dup = re.search(r"\b(" + _ID + r")\s*(&&|\|\|)\s*\1\b", stmt)
        if dup and not re.search(r"\+\+|\-\-", stmt):
            self._emit(out, lineno, "CWE-571", "duplicateExpression",
                       f"Both operands of '{dup.group(2)}' are the same ('{dup.group(1)}')")
            return
        selfassign = re.fullmatch(r"\**\s*(" + _ID + r")\s*=\s*\1\s*", stmt)
        if selfassign:
            self._emit(out, lineno, "CWE-571", "selfAssignment",
                       f"Redundant self-assignment of '{selfassign.group(1)}'")

    def _for_init_clause_from_source(self, lineno: int) -> Optional[str]:
        """Return a `for (<init>; <cond>; <incr>)` header's <init> clause text,
        read directly from the ORIGINAL (comment/string-cleaned) source lines
        by absolute line number (`self._src_lines`, cached per `analyze()`
        call).

        Why this can't just be regexed off the `stmt` text `_check_uninit`
        already receives: when the CST/IR frontend is available
        (`misra_guard/frontend/cst_ir.py`, `_header_text`), a for-header's
        emitted statement text is only `for (<condition>)` — the
        initializer/update clauses are deliberately dropped (only the
        function CALLS inside them survive, attached elsewhere) — so
        `i = 0` in `for (i = 0; i < n; i++)` is simply never present in
        `stmt`. Without the CST/IR frontend, `_scan`'s `stmt.split(";")`
        naive split DOES carry the init-clause text, but still prefixed with
        the literal `for (` that breaks a plain `^VAR\\s*=` anchor the same
        way. Re-reading straight from the source by line number fixes both
        the same way.
        """
        lines = getattr(self, "_src_lines", None)
        if not lines or lineno < 1 or lineno > len(lines):
            return None
        # A for-header spans at most a handful of physical lines in practice;
        # join a bounded lookahead window so a multi-line header reads whole.
        joined = " ".join(l.strip() for l in lines[lineno - 1: lineno + 10])
        m = re.match(r"^\s*for\s*\(", joined)
        if not m:
            return None
        depth, buf = 0, []
        for ch in joined[m.end():]:
            if ch in "([{":
                depth += 1
                buf.append(ch)
            elif ch in ")]}":
                if depth == 0:
                    return None   # for(;;)-like: closed before any top-level ';'
                depth -= 1
                buf.append(ch)
            elif ch == ";" and depth == 0:
                clause = "".join(buf).strip()
                return clause or None
            else:
                buf.append(ch)
        return None

    def _check_uninit(self, stmt, lineno, uninit, out):
        if not uninit:
            return
        # Round-13 (real-codebase cjson CWE-457 @ cJSON.c:1769/1833): a
        # `for (VAR = EXPR; ...)` / `for (TYPE VAR = EXPR; ...)` header's
        # init-clause assigns VAR before the condition/body are evaluated —
        # recover it from the original source (see
        # `_for_init_clause_from_source`) since `stmt` itself never carries
        # it. The actual `uninit.discard()` happens in `_stmt`'s value-update
        # section below, mirroring `_ASSIGN`/`_DECL_INIT`; here we only need
        # to avoid flagging VAR as "used" in this same statement.
        for_init_var = None
        if re.match(r"^\s*for\s*\(", stmt):
            init_clause = self._for_init_clause_from_source(lineno)
            if init_clause:
                fm = _FOR_INIT_ASSIGN.match(init_clause)
                if fm:
                    for_init_var = fm.group(1)
        for v in list(uninit):
            if v == for_init_var:
                continue      # this for-header's init-clause assigns v (write)
            # a read is: v used on the RHS of an assignment, in a call arg, or a return,
            # but NOT as the assignment target and NOT with its address taken.
            if re.search(r"&\s*" + re.escape(v) + r"\b", stmt):
                continue
            if re.match(r"\**\s*" + re.escape(v) + r"\s*=[^=]", stmt):
                continue      # this statement assigns v (write)
            used = (re.search(r"=\s*[^=].*\b" + re.escape(v) + r"\b", stmt)
                    or re.search(r"\b\w+\s*\([^)]*\b" + re.escape(v) + r"\b", stmt)
                    or re.match(r"return\b.*\b" + re.escape(v) + r"\b", stmt))
            if used:
                self._emit(out, lineno, "CWE-457", "uninitvar",
                           f"Uninitialized variable '{v}' is read before assignment")

    def _emit(self, out, lineno, cwe, rule, desc):
        finding = {
            "file": self.filename, "line": lineno, "cwe": cwe, "rule_id": rule,
            "severity": "Required", "engine": "valueflow", "finding_type": "bug",
            "security_category": "valueflow", "standard": "CWE", "description": desc,
        }
        out.append(finding)
        return finding


def analyze_source(code: str, filename: str = "<source>") -> List[Dict[str, Any]]:
    return ValueFlowEngine(filename).analyze(code)


class ValueFlowScanner:
    """Runner-shaped wrapper (`.run(file_path)`) for the static-analyzer pipeline."""

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as fh:
                code = fh.read()
        except OSError:
            return []
        return analyze_source(code, file_path)
