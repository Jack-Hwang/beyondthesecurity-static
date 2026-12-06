"""
Typestate / value-state analysis (Coverity-gap closure #4): the resource-state
checker FAMILIES that taint analysis structurally cannot express.

Taint answers "does attacker data reach a sink?". It says nothing about a pointer's
*lifecycle*. The iconic Coverity checkers — USE_AFTER_FREE, DOUBLE_FREE,
RESOURCE_LEAK, FORWARD_NULL — are value-state (typestate) problems: they track, per
variable, an abstract state (allocated / freed / maybe-null) and flag an operation
that is illegal in that state:

  * use-after-free  (CWE-416)  — a pointer dereferenced / passed after free()
  * double-free     (CWE-415)  — free() on an already-freed pointer
  * resource leak   (CWE-401)  — an allocation that is never freed and never escapes
  * forward NULL    (CWE-476)  — malloc() result dereferenced before a NULL check

INTERPROCEDURAL. Function SUMMARIES (bottom-up, fixpoint over the call graph) carry
ownership across call boundaries, so the analysis catches defects that a single
function cannot see:
  * frees_param[i]  — the callee free()s its i-th parameter → the caller's pointer is
                      dead after the call (use ⇒ UAF; free ⇒ double-free);
  * returns_owned   — the callee returns a freshly-acquired resource → the caller now
                      owns it (never released & not escaping ⇒ leak).

Flow model is deliberately CONSERVATIVE: control-flow constructs (if/else/loops,
block braces) reset a variable's transient state, so only clear straight-line defects
are reported — high precision over recall (a value-state checker that fires on
`if (a) free(p); else free(p);` gets disabled by developers). Leaks are decided by a
whole-function escape analysis (freed or escaping on ANY path ⇒ not reported).

Offline (reuses callgraph's C/C++ parser + call graph); no external toolchain.
"""
import os
import re
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Set

from misra_guard.dataflow.callgraph import parse_functions, ParsedFunction, CallGraph
from misra_guard.frontend import cst_ir

# allocator -> resource kind; a value from one of these owns a resource to release.
_ALLOC = {
    "malloc": "heap", "calloc": "heap", "realloc": "heap", "strdup": "heap",
    "strndup": "heap", "aligned_alloc": "heap", "valloc": "heap",
    "fopen": "file", "fdopen": "file", "freopen": "file", "tmpfile": "file",
    "opendir": "dir",
}
# deallocator -> resource kind it releases.
_FREE = {"free": "heap", "fclose": "file", "closedir": "dir"}
_KIND_FREE = {"heap": "free()", "file": "fclose()", "dir": "closedir()"}

_ID = r"[A-Za-z_]\w*"
_BARRIER = re.compile(r"\b(if|else|for|while|switch|case|default|do|goto)\b|}")
# Optional type prefix: handles "T *v =", "T1 T2 *v =", "struct T *v =",
# "const T *v =" (up to two type-name tokens before the variable name).
_ASSIGN_CALL = re.compile(
    r"^\**\s*"
    r"(?:(?:" + _ID + r")[ \t*]+(?:(?:" + _ID + r")[ \t*]+)?)?"
    r"(" + _ID + r")\s*=\s*(?:\([^)]*\)\s*)*(" + _ID + r")\s*\("
)
_FREE_CALL = re.compile(r"\b(" + "|".join(_FREE) + r")\s*\(\s*&?\s*(" + _ID + r")\b")
_CALL = re.compile(r"(" + _ID + r")\s*\(([^()]*)\)")
_RETURN = re.compile(r"return\b(.*)")
_KEYWORDS = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}


def _args(arg_str: str) -> List[str]:
    return [a.strip() for a in arg_str.split(",") if a.strip()]


class _Var:
    __slots__ = ("state", "kind", "alloc_line", "maybe_null", "escaped")

    def __init__(self, kind: str, line: int, maybe_null: bool = True):
        self.state = "alloc"          # alloc | freed | unknown
        self.kind = kind
        self.alloc_line = line
        self.maybe_null = maybe_null
        self.escaped = False

    def clone(self):
        other = _Var(self.kind, self.alloc_line, self.maybe_null)
        other.state = self.state
        other.escaped = self.escaped
        return other


@dataclass
class _Flow:
    vars: Dict[str, _Var]
    control: str = "normal"       # normal | return | throw | break | continue | goto:name

    def clone(self):
        return _Flow({name: value.clone() for name, value in self.vars.items()}, self.control)


class _Summary:
    __slots__ = ("frees_param", "returns_owned", "returns_maybe_null", "may_throw")

    def __init__(self):
        self.frees_param: Set[int] = set()
        self.returns_owned: bool = False
        self.returns_maybe_null: bool = False   # has an explicit `return NULL` path
        self.may_throw: bool = False            # has an uncaught explicit/callee throw path

    def snap(self):
        return (frozenset(self.frees_param), self.returns_owned,
                self.returns_maybe_null, self.may_throw)


def _deref(var: str, stmt: str) -> bool:
    """True if `stmt` DEREFERENCES var: *var, var->f, var[i]."""
    return bool(re.search(r"(?<![\w])\*\s*" + re.escape(var) + r"\b", stmt)
                or re.search(r"\b" + re.escape(var) + r"\s*(?:->|\[)", stmt))


def _passed_to_call(var: str, stmt: str, exclude: Set[str]) -> bool:
    for m in _CALL.finditer(stmt):
        if m.group(1) in exclude:
            continue
        if re.search(r"\b" + re.escape(var) + r"\b", m.group(2)):
            return True
    return False


class TypestateEngine:
    def __init__(self, filename: str = "<source>", use_ir: Optional[bool] = None):
        self.filename = filename
        # use_ir: None -> auto (CST/IR when tree-sitter present); True/False -> force.
        # False reproduces the exact regex fallback (regression contract).
        self.use_ir = use_ir
        self._ir_index = None

    def _ir_on(self) -> bool:
        if self.use_ir is None:
            try:
                return cst_ir.available()
            except Exception:
                return False
        return bool(self.use_ir)

    # ── statement sources: IR (multi-line joined, barrier-faithful) or physical ────
    def _stmts_for(self, fn) -> List[str]:
        """Flat list of leaf statements (for summary + leak passes). IR joins multi-line
        statements so a `free(\\n p\\n)` / `p = malloc(\\n n\\n)` is seen as one."""
        ir_fn = self._ir_index.get(fn.name) if self._ir_index else None
        if ir_fn is not None:
            out: List[str] = []
            for t in ir_fn.leaf_statement_texts():
                out += [s.strip() for s in t.split(";") if s.strip()]
            return out
        return [s.strip() for ln in fn.body.split("\n") for s in ln.split(";") if s.strip()]

    def _alloc_iter(self, fn):
        """(lineno, stmt) pairs for allocation-site discovery (leak pass line numbers)."""
        ir_fn = self._ir_index.get(fn.name) if self._ir_index else None
        if ir_fn is not None:
            for s in ir_fn.statements:
                for sub in s.text.split(";"):
                    yield s.lineno, sub.strip()
        else:
            for li, raw in enumerate(fn.body.split("\n")):
                for sub in raw.split(";"):
                    yield fn.start_line + li, sub.strip()

    def _scan_stream(self, fn):
        """(lineno, line) with control-flow barrier markers preserved (IR) or physical."""
        ir_fn = self._ir_index.get(fn.name) if self._ir_index else None
        if ir_fn is not None:
            return ir_fn.structured_statement_lines()
        return [(fn.start_line + li, raw.strip())
                for li, raw in enumerate(fn.body.split("\n"))]

    def analyze(self, code: str) -> List[Dict[str, Any]]:
        funcs = parse_functions(code)
        self._ir_index = None
        if self._ir_on():
            try:
                extension = os.path.splitext(self.filename)[1].lower()
                language = "cpp" if extension in {
                    ".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx"
                } else "c"
                self._ir_index = cst_ir.index_by_name(code, language)
            except Exception:
                self._ir_index = None
        cg = CallGraph(funcs)
        summaries: Dict[str, _Summary] = {f.name: _Summary() for f in funcs}
        # bottom-up summary fixpoint (returns_owned can chain through callees)
        order = [n for n in cg.reverse_topo() if n in cg.functions]
        for _ in range(len(funcs) + 2):
            changed = False
            for name in order:
                before = summaries[name].snap()
                self._summarize(cg.functions[name], summaries)
                if summaries[name].snap() != before:
                    changed = True
            if not changed:
                break

        findings: List[Dict[str, Any]] = []
        for fn in funcs:
            findings.extend(self._scan(fn, summaries))
        seen, out = set(), []
        for f in findings:
            key = (f["line"], f["cwe"], f.get("var"))
            if key not in seen:
                seen.add(key)
                out.append(f)
        return out

    # ── function summary: what a call to this function does to caller resources ──
    def _summarize(self, fn: ParsedFunction, summaries: Dict[str, _Summary]) -> None:
        summ = summaries[fn.name]
        params = fn.params
        stmts = self._stmts_for(fn)
        local_allocs: Set[str] = set()
        for s in stmts:
            ma = _ASSIGN_CALL.match(s)
            if ma and (ma.group(2) in _ALLOC
                       or (ma.group(2) in summaries and summaries[ma.group(2)].returns_owned)):
                local_allocs.add(ma.group(1))
        # frees_param: this function releases one of its parameters
        for s in stmts:
            mf = _FREE_CALL.search(s)
            if mf and mf.group(2) in params:
                summ.frees_param.add(params.index(mf.group(2)))
            for m in _CALL.finditer(s):
                cs = summaries.get(m.group(1))
                if cs and cs.frees_param:
                    for i, a in enumerate(_args(m.group(2))):
                        if i in cs.frees_param and a in params:
                            summ.frees_param.add(params.index(a))
        # returns_maybe_null: has an explicit `return NULL / 0 / nullptr` path anywhere
        # (incl. inside a guard like `if (!x) return NULL;`) — Coverity FORWARD_NULL.
        for s in stmts:
            if re.search(r"\breturn\s+(NULL|0|nullptr)\b", s) \
                    or re.search(r"\breturn\s*\(\s*\w+\s*\*\s*\)\s*0\b", s):
                summ.returns_maybe_null = True
            mc = _CALL.search(s)  # returns_maybe_null propagates through a callee
            if re.search(r"\breturn\b", s) and mc and mc.group(1) in summaries \
                    and summaries[mc.group(1)].returns_maybe_null:
                summ.returns_maybe_null = True
        # returns_owned: returns a freshly-acquired (and un-released) resource.
        for s in stmts:
            mr = _RETURN.match(s)
            if not mr:
                continue
            expr = mr.group(1).strip()
            first = re.match(r"\**\s*(" + _ID + r")\s*\(", expr)
            if first and first.group(1) in summaries and summaries[first.group(1)].returns_maybe_null:
                summ.returns_maybe_null = True
            if first and (first.group(1) in _ALLOC
                          or (first.group(1) in summaries and summaries[first.group(1)].returns_owned)):
                summ.returns_owned = True
                continue
            ids = [t for t in re.findall(_ID, expr) if t not in _KEYWORDS]
            for v in ids:
                if v in local_allocs and not self._freed_anywhere(v, stmts):
                    summ.returns_owned = True

        # Exception effects are part of ownership: a caller must retain the state
        # from immediately before a potentially-throwing call on the exceptional
        # edge.  Compute the effect over the structured tree so locally caught
        # throws do not escape, while rethrows and nested callee effects do.
        ir_fn = self._ir_index.get(fn.name) if self._ir_index else None
        if ir_fn is not None and ir_fn.control_flow is not None:
            summ.may_throw = "throw" in self._exception_controls(
                ir_fn.control_flow.children, summaries)
        else:
            has_call_throw = any(
                summaries.get(match.group(1)) is not None
                and summaries[match.group(1)].may_throw
                for statement in stmts for match in _CALL.finditer(statement))
            summ.may_throw = ((bool(re.search(r"\bthrow\b", fn.body))
                               and "catch" not in fn.body) or has_call_throw)

    def _exception_controls(self, nodes, summaries: Dict[str, _Summary],
                            incoming: Optional[Set[str]] = None) -> Set[str]:
        """Return reachable completion kinds for a structured C++ node sequence.

        This is a deliberately small exception CFG used during the summary
        fixpoint.  Ownership values are handled by `_walk_node`; here only control
        kinds are needed.  A handler is considered potentially matching because
        the CST IR currently carries spelling but not compiler-resolved exception
        type relations.  That is conservative for catch-join reachability.
        """
        states = set(incoming or {"normal"})
        for node in nodes:
            carried = {state for state in states if state != "normal"}
            if "normal" not in states:
                return carried
            if node.kind in ("block", "label", "catch", "case"):
                produced = self._exception_controls(node.children, summaries)
            elif node.kind == "statement":
                text = node.text.strip()
                if re.match(r"throw\b", text):
                    produced = {"throw"}
                elif re.match(r"return\b", text):
                    produced = {"return"}
                else:
                    can_throw = any(
                        summaries.get(match.group(1)) is not None
                        and summaries[match.group(1)].may_throw
                        for match in _CALL.finditer(text))
                    produced = {"normal", "throw"} if can_throw else {"normal"}
            elif node.kind == "if":
                produced = (self._exception_controls(node.children, summaries)
                            | self._exception_controls(node.alternative, summaries))
            elif node.kind in ("loop", "switch"):
                produced = {"normal"} | self._exception_controls(
                    node.children, summaries)
            elif node.kind == "try":
                tried = self._exception_controls(node.children, summaries)
                produced = set(tried) - {"throw"}
                if "throw" in tried:
                    if node.alternative:
                        for handler in node.alternative:
                            produced |= self._exception_controls(
                                handler.children, summaries)
                    else:
                        produced.add("throw")
            else:
                produced = {"normal"}
            states = carried | produced
        return states

    # ── per-function straight-line typestate scan + whole-function leak pass ──────
    def _scan(self, fn: ParsedFunction, summaries: Dict[str, _Summary]) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        reported: Set[tuple] = set()

        ir_fn = self._ir_index.get(fn.name) if self._ir_index else None
        if ir_fn is not None and ir_fn.control_flow is not None:
            exits = self._walk_nodes(
                ir_fn.control_flow.children, [_Flow({})], summaries, reported, out)
            self._emit_path_leaks(exits, reported, out)
            return out

        vs: Dict[str, _Var] = {}

        for lineno, line in self._scan_stream(fn):
            if not line:
                continue
            if _BARRIER.search(line):
                for v in vs.values():
                    if v.state == "freed":
                        v.state = "unknown"
                    v.maybe_null = False
            for stmt in line.split(";"):
                stmt = stmt.strip()
                if stmt:
                    self._stmt(stmt, lineno, vs, summaries, reported, out)

        out.extend(self._leaks(fn, summaries, reported))
        return out

    @staticmethod
    def _flow_key(flow: _Flow):
        return (flow.control, tuple(sorted(
            (name, value.state, value.kind, value.alloc_line,
             value.maybe_null, value.escaped)
            for name, value in flow.vars.items())))

    def _dedup_flows(self, flows: List[_Flow], limit: int = 64) -> List[_Flow]:
        unique: Dict[tuple, _Flow] = {}
        for flow in flows:
            unique.setdefault(self._flow_key(flow), flow)
            if len(unique) >= limit:
                break
        return list(unique.values())

    def _walk_nodes(self, nodes, flows: List[_Flow], summaries, reported, out) -> List[_Flow]:
        """Execute a structured IR sequence with bounded label/goto worklist."""
        if not nodes:
            return flows
        labels = {str(node.condition or node.text): index
                  for index, node in enumerate(nodes) if node.kind == "label"}
        work = [(0, flow) for flow in flows]
        finished: List[_Flow] = []
        seen = set()
        steps = 0
        while work and steps < 4096:
            index, flow = work.pop(0)
            steps += 1
            marker = (index, self._flow_key(flow))
            if marker in seen:
                continue
            seen.add(marker)
            if index >= len(nodes) or flow.control != "normal":
                if flow.control.startswith("goto:"):
                    target = flow.control.split(":", 1)[1]
                    if target in labels:
                        routed = flow.clone()
                        routed.control = "normal"
                        work.append((labels[target], routed))
                        continue
                finished.append(flow)
                continue
            produced = self._walk_node(nodes[index], flow, summaries, reported, out)
            for successor in produced:
                if successor.control == "normal":
                    work.append((index + 1, successor))
                elif successor.control.startswith("goto:"):
                    target = successor.control.split(":", 1)[1]
                    if target in labels:
                        routed = successor.clone()
                        routed.control = "normal"
                        work.append((labels[target], routed))
                    else:
                        finished.append(successor)
                else:
                    finished.append(successor)
        # A bounded traversal that reaches its cap remains conservative: preserve the
        # pending states as exits rather than silently discarding ownership evidence.
        finished.extend(flow for _index, flow in work)
        return self._dedup_flows(finished)

    def _walk_node(self, node, flow: _Flow, summaries, reported, out) -> List[_Flow]:
        if node.kind in ("block", "label", "catch", "case"):
            return self._walk_nodes(node.children, [flow], summaries, reported, out)
        if node.kind == "statement":
            current = flow.clone()
            exceptional: List[_Flow] = []
            for statement in [part.strip() for part in node.text.split(";") if part.strip()]:
                if current.control != "normal":
                    break
                goto_match = re.match(r"goto\s+(" + _ID + r")\b", statement)
                if goto_match:
                    current.control = "goto:" + goto_match.group(1)
                    break
                if re.match(r"break\b", statement):
                    current.control = "break"
                    break
                if re.match(r"continue\b", statement):
                    current.control = "continue"
                    break
                if re.match(r"throw\b", statement):
                    current.control = "throw"
                    break
                return_match = re.match(r"return\b(.*)", statement)
                if return_match:
                    expression = return_match.group(1)
                    for name, value in current.vars.items():
                        if re.search(r"\b" + re.escape(name) + r"\b", expression):
                            value.escaped = True
                    current.control = "return"
                    break
                # The exceptional successor observes ownership exactly as it was
                # before entering a callee.  Normal callee effects (free/escape/
                # assignment) are then applied only to the normal successor.
                if any(summaries.get(match.group(1)) is not None
                       and summaries[match.group(1)].may_throw
                       for match in _CALL.finditer(statement)):
                    thrown = current.clone()
                    thrown.control = "throw"
                    exceptional.append(thrown)
                self._stmt(statement, node.lineno, current.vars, summaries,
                           reported, out)
            return [current] + exceptional
        if node.kind == "if":
            true_flow = flow.clone()
            false_flow = flow.clone()
            self._refine_condition(node.condition, true_flow.vars, True)
            self._refine_condition(node.condition, false_flow.vars, False)
            true_out = self._walk_nodes(node.children, [true_flow], summaries, reported, out)
            false_out = self._walk_nodes(
                node.alternative, [false_flow], summaries, reported, out)
            return self._dedup_flows(true_out + false_out)
        if node.kind == "loop":
            return self._walk_loop(node, flow, summaries, reported, out)
        if node.kind == "switch":
            cases = list(node.children)
            results: List[_Flow] = []
            has_default = any(str(case.condition).strip() == "default" for case in cases)
            # Each label is a legal direct entry. Execute later cases as fallthrough
            # until a break, matching C/C++ switch control.
            for start in range(len(cases)):
                branch = flow.clone()
                branch_out = self._walk_nodes(cases[start:], [branch], summaries,
                                              reported, out)
                for item in branch_out:
                    if item.control == "break":
                        item.control = "normal"
                results.extend(branch_out)
            if not has_default:
                results.append(flow.clone())
            return self._dedup_flows(results)
        if node.kind == "try":
            tried = self._walk_nodes(node.children, [flow.clone()], summaries, reported, out)
            results = [item for item in tried if item.control != "throw"]
            thrown = [item for item in tried if item.control == "throw"]
            if not thrown:
                return self._dedup_flows(results)
            if not node.alternative:
                return self._dedup_flows(results + thrown)
            for thrown_flow in thrown:
                for handler in node.alternative:
                    caught = thrown_flow.clone()
                    caught.control = "normal"
                    results.extend(self._walk_nodes(handler.children, [caught], summaries,
                                                    reported, out))
            return self._dedup_flows(results)
        return [flow]

    def _walk_loop(self, node, entry: _Flow, summaries, reported, out) -> List[_Flow]:
        # Zero iterations are possible unless proven otherwise; subsequent frontiers
        # model repeated iterations and expose double-release/UAF on later iterations.
        exits = [entry.clone()]
        frontier = [entry.clone()]
        seen = {self._flow_key(entry)}
        for _iteration in range(8):
            body_out = self._walk_nodes(node.children, frontier, summaries, reported, out)
            next_frontier: List[_Flow] = []
            for item in body_out:
                if item.control == "break":
                    item.control = "normal"
                    exits.append(item)
                elif item.control in ("return", "throw") or item.control.startswith("goto:"):
                    exits.append(item)
                else:
                    item.control = "normal"  # normal/continue advances to the next iteration
                    exits.append(item.clone())
                    key = self._flow_key(item)
                    if key not in seen:
                        seen.add(key)
                        next_frontier.append(item)
            if not next_frontier:
                break
            frontier = self._dedup_flows(next_frontier)
        return self._dedup_flows(exits)

    @staticmethod
    def _refine_condition(condition: str, variables: Dict[str, _Var], truth: bool) -> None:
        for name, value in variables.items():
            escaped = re.escape(name)
            nonnull_when_true = bool(
                re.search(r"\b" + escaped + r"\s*!=\s*(?:NULL|0|nullptr)\b", condition)
                or re.fullmatch(r"\s*" + escaped + r"\s*", condition))
            null_when_true = bool(
                re.search(r"\b" + escaped + r"\s*==\s*(?:NULL|0|nullptr)\b", condition)
                or re.fullmatch(r"\s*!\s*" + escaped + r"\s*", condition))
            if (truth and nonnull_when_true) or (not truth and null_when_true):
                value.maybe_null = False
            elif ((truth and null_when_true) or (not truth and nonnull_when_true)) \
                    and value.state == "alloc":
                # A failed allocator result owns no object.  Keeping it as `alloc`
                # would fabricate a leak on the conventional `if (!p) return;` path.
                value.state = "null"
                value.maybe_null = True

    def _emit_path_leaks(self, flows: List[_Flow], reported, out) -> None:
        for flow in flows:
            for name, value in flow.vars.items():
                if value.kind == "borrowed" or value.state != "alloc" or value.escaped:
                    continue
                self._emit(
                    out, reported, "CWE-401", "resource-leak", name,
                    value.alloc_line, value.alloc_line,
                    f"'{name}' allocated at L{value.alloc_line} remains owned on a "
                    f"reachable {flow.control} path ({_KIND_FREE.get(value.kind, 'free')})")

    def _stmt(self, stmt, lineno, vs, summaries, reported, out):
        # allocation: p = malloc(...) / fp = fopen(...) / p = make_owned(...)
        ma = _ASSIGN_CALL.match(stmt)
        if ma:
            lhs, fname = ma.group(1), ma.group(2)
            if fname in _ALLOC:
                vs[lhs] = _Var(_ALLOC[fname], lineno)
                return
            cs = summaries.get(fname)
            if cs and cs.returns_owned:
                vs[lhs] = _Var("heap", lineno, maybe_null=False)   # ownership from callee
                # fall through so this call's frees_param (rare on a maker) still applies
            elif cs and cs.returns_maybe_null:
                # callee can return NULL → track for a forward-null deref, but it is NOT
                # an owned allocation, so leak analysis must ignore it (kind 'borrowed').
                w = _Var("borrowed", lineno, maybe_null=True)
                w.state = "unknown"
                vs[lhs] = w
            elif lhs in vs:
                vs.pop(lhs, None)                                   # reassigned to non-owning

        # deref / null-check consumption (uses the state BEFORE this stmt frees anything)
        for var, v in list(vs.items()):
            if v.state == "freed":
                if _deref(var, stmt) or _passed_to_call(var, stmt, exclude=set(_FREE)):
                    self._emit(out, reported, "CWE-416", "use-after-free", var, lineno,
                               v.alloc_line, f"'{var}' used after it was freed")
            elif v.maybe_null and _deref(var, stmt):
                origin = ("a function that can return NULL" if v.kind == "borrowed"
                          else f"allocation at L{v.alloc_line}")
                self._emit(out, reported, "CWE-476", "forward-null", var, lineno,
                           v.alloc_line,
                           f"'{var}' (from {origin}) dereferenced before a NULL check")
            if re.search(r"\b" + re.escape(var) + r"\b\s*(==|!=)\s*(NULL|0)\b", stmt) \
                    or re.search(r"!\s*" + re.escape(var) + r"\b", stmt):
                v.maybe_null = False

            # escape marking (mirror of _leaks._escapes, applied to the flow
            # state so _emit_path_leaks stays precise): ownership leaves via a
            # call argument (may be stored/freed by the callee) or via an
            # assignment into another location (*out = p / q = p).
            if v.state == "alloc" and not v.escaped:
                if _passed_to_call(var, stmt, exclude=set(_FREE)):
                    v.escaped = True
                else:
                    eq = stmt.find("=")
                    if eq > 0 and stmt[eq - 1] not in "=!<>+-*/%&|^~" \
                            and (eq + 1 >= len(stmt) or stmt[eq + 1] != "="):
                        lhs, rhs = stmt[:eq], stmt[eq + 1:]
                        if re.search(r"\b" + re.escape(var) + r"\b", rhs) \
                                and not re.match(r"\**\s*" + re.escape(var)
                                                 + r"\s*$", lhs.strip()):
                            v.escaped = True

        # direct free / fclose
        mf = _FREE_CALL.search(stmt)
        if mf:
            self._release(mf.group(2), mf.group(1) + "()", lineno, vs, reported, out)

        # interprocedural free: a callee that releases its parameter
        for m in _CALL.finditer(stmt):
            cs = summaries.get(m.group(1))
            if not cs or not cs.frees_param:
                continue
            for i, a in enumerate(_args(m.group(2))):
                if i in cs.frees_param:
                    mv = re.match(r"&?\s*(" + _ID + r")", a)
                    if mv:
                        self._release(mv.group(1), m.group(1) + "()", lineno, vs, reported, out,
                                      note=f"(released inside {m.group(1)}())")

    def _release(self, var, how, lineno, vs, reported, out, note=""):
        v = vs.get(var)
        if v is None:
            return
        if v.state == "freed":
            self._emit(out, reported, "CWE-415", "double-free", var, lineno, v.alloc_line,
                       f"'{var}' freed again ({how}) after an earlier free {note}".strip())
        else:
            v.state = "freed"

    # ── whole-function leak analysis (escape-based, precision-preserving) ─────────
    def _leaks(self, fn, summaries, reported) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        stmts = self._stmts_for(fn)
        allocs: Dict[str, tuple] = {}       # var -> (kind, line)
        for lineno, stmt in self._alloc_iter(fn):
            ma = _ASSIGN_CALL.match(stmt)
            if not ma:
                continue
            if ma.group(2) in _ALLOC:
                allocs[ma.group(1)] = (_ALLOC[ma.group(2)], lineno)
            else:
                cs = summaries.get(ma.group(2))
                if cs and cs.returns_owned:
                    allocs[ma.group(1)] = ("heap", lineno)
        for var, (kind, line) in allocs.items():
            if self._freed_anywhere(var, stmts) or self._escapes(var, stmts):
                continue
            self._emit(out, reported, "CWE-401", "resource-leak", var, line, line,
                       f"'{var}' allocated at L{line} is never released "
                       f"({_KIND_FREE.get(kind, 'free')}) and does not escape the function")
        return out

    @staticmethod
    def _freed_anywhere(var: str, stmts: List[str]) -> bool:
        for s in stmts:
            m = _FREE_CALL.search(s)
            if m and m.group(2) == var:
                return True
        return False

    @staticmethod
    def _escapes(var: str, stmts: List[str]) -> bool:
        vre = r"\b" + re.escape(var) + r"\b"
        for s in stmts:
            if re.match(r"return\b", s) and re.search(vre, s):
                return True
            if re.search(r"&\s*" + re.escape(var) + r"\b", s):
                return True
            if _passed_to_call(var, s, exclude=set(_ALLOC)):
                return True                              # may be stored / freed by callee
            eq = s.find("=")
            if eq > 0 and s[eq - 1] not in "=!<>+-*/%&|^~" and \
                    (eq + 1 >= len(s) or s[eq + 1] != "="):
                lhs, rhs = s[:eq], s[eq + 1:]
                if re.search(vre, rhs) and not re.match(r"\**\s*" + vre + r"\s*$", lhs.strip()):
                    return True
        return False

    def _emit(self, out, reported, cwe, name, var, lineno, alloc_line, desc):
        key = (cwe, var, lineno)
        if key in reported:
            return
        reported.add(key)
        flow_text = f"L{alloc_line}: '{var}' resource acquired -> L{lineno}: {desc} [{cwe}]"
        out.append({
            "file": self.filename, "line": lineno, "cwe": cwe, "severity": "Required",
            "engine": "typestate", "finding_type": "security", "security_category": "resource",
            "name": name, "var": var, "description": desc, "flow_text": flow_text,
        })


def analyze_source(code: str, filename: str = "<source>") -> List[Dict[str, Any]]:
    """Convenience entry: value-state (resource lifecycle) findings for one TU."""
    return TypestateEngine(filename).analyze(code)


class TypestateScanner:
    """Runner-shaped wrapper (`.run(file_path) -> [finding dict]`) matching the other
    built-in dataflow scanners; adds `rule_id` (the CWE) for the finding normalizer."""

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as fh:
                code = fh.read()
        except OSError:
            return []
        out: List[Dict[str, Any]] = []
        for f in analyze_source(code, file_path):
            f = dict(f)
            f["rule_id"] = f["cwe"]
            f.setdefault("standard", "CWE")
            out.append(f)
        return out
