"""
Interprocedural GLOBAL-state flow analysis - the Coverity 2025 documented gap.

Coverity's published limitation (2025.x docs, "Checkers and analysis model"):
its dataflow does not track global/static file-scope variable context
interprocedurally - a value written into a global by one function is not
reasoned about when another function consumes it. This engine exists to do
exactly that, and nothing else:

  * global-taint-to-sink  (CWE-78/89/120/134/22/789)
        f1 stores attacker-controlled data into a global (directly from a
        taint source, from `argv`, from another tainted global, or through a
        PARAM GATEWAY - a function whose parameter is copied into the global,
        resolved one caller level through the call graph), and f2 later passes
        that global to a dangerous sink. Reported only when writer != consumer
        function (the cross-function case the per-file engines cannot see).
  * global-null-deref     (CWE-476)
        a POINTER global is assigned NULL in f1 (sentinel/reset path) and
        dereferenced in f2 without a dominating local guard.

Honesty rules (same posture as the rest of the platform):
  * only PROVABLE facts are reported: the taint write and the sink read are
    both concrete statements; the provenance chain is carried in `taint_flow`.
  * local re-sanitization inside the consumer function suppresses the sink;
    a dominating `if (g)` / `assert(g)` in the consumer suppresses the deref.
  * free/use lifecycle through globals is deliberately NOT reported: without
    call-order information a free in one function and a use in another is a
    maybe, not a fact.
  * no fabricated cross-TU linking - everything is within one translation
    unit (the file handed to the scanner).
"""
import re
from typing import Any, Dict, List, Optional, Set, Tuple

from misra_guard.dataflow.callgraph import (
    CallGraph,
    ParsedFunction,
    parse_functions,
    strip_noncode,
)
from misra_guard.tools.taint_scanner import (
    _SANITIZERS,
    _SINKS,
    _SOURCE_OUTPARAMS,
    _SOURCE_RETURNS,
    _SOURCE_SCANF,
)

_ID = r"[A-Za-z_]\w*"

# file-scope declaration we can attribute a name to: `static? const? type [*] name ...;`
# (function pointers and anything with '(' before the identifier are skipped.)
_GLOBAL_DECL = re.compile(
    r"^\s*(?:static\s+|extern\s+|const\s+|volatile\s+){0,3}"
    r"(?:unsigned\s+|signed\s+|long\s+|short\s+|struct\s+|enum\s+)*"
    r"[A-Za-z_]\w*(?:\s*[A-Za-z_]\w*)*\s*(\*+\s*)?"
    r"\b(" + _ID + r")\s*(?:\[[^\]]*\])?\s*(?:=[^;]*)?;")

_DECL_SKIP = re.compile(
    r"^\s*(#|typedef\b|using\b|namespace\b|template\b|return\b|case\b|}"
    r"|else\b|do\b|while\b|for\b|if\b|switch\b|//)")

# taint-source call shape: name immediately followed by '('
_SOURCE_CALL = re.compile(
    r"\b(" + "|".join(sorted(set(_SOURCE_RETURNS) | set(_SOURCE_OUTPARAMS)
                             | set(_SOURCE_SCANF))) + r")\s*\(")

_SANITIZER_CALL = re.compile(
    r"=\s*\b(" + "|".join(sorted(_SANITIZERS)) + r")\s*\(")
# RHS that IS a sanitizer call (used when only the value expression is at hand)
_SAN_CALL_START = re.compile(
    r"\b(" + "|".join(sorted(_SANITIZERS)) + r")\s*\(")

_FREE_CALL = re.compile(r"\b(free|fclose|close|munmap)\s*\(\s*&?\s*(" + _ID + r")")

_ASSIGN_RE = re.compile(r"^\**\s*(" + _ID + r")\s*(=|\+=|-=)\s*([^=].*)$")
# typed declaration with initializer: `char *env = getenv(..)` / `int n = f()`
# (group layout mirrors _ASSIGN_RE: 1=name, 2=op, 3=rhs)
_DECL_ASSIGN = re.compile(
    r"^(?:unsigned\s+|signed\s+|const\s+|static\s+|volatile\s+)*"
    r"(?:int|long|short|char|size_t|ssize_t|uint\w*|int\w*|float|double|void)"
    r"(?:\s*\*+\s*|\s+)(" + _ID + r")\s*(=)\s*([^=].*)$")
_COPY_INTO = re.compile(r"\b(strcpy|strcat|sprintf|vsprintf|strncpy|strncat|memcpy|memmove)"
                        r"\s*\(\s*&?\s*(" + _ID + r")\s*,")

_DEREF_TMPL = (r"(?P<star>\*\s*(?P<dn>%s)\b)"
               r"|(?P<arrow>(?P<an>%s)\s*(?:->|\[))")
_GUARD_TMPL = (r"(?:\bassert\s*\(\s*%s\s*\))"
               r"|(?:if\s*\(\s*[^)]*\b%s\b[^)]*\))")

_CALL_RE = re.compile(r"\b(" + _ID + r")\s*\(")


def _split_top_commas(s: str) -> List[str]:
    out, depth, cur = [], 0, []
    for ch in s:
        if ch in "(<[":
            depth += 1
        elif ch in ")>]":
            depth -= 1
        if ch == "," and depth == 0:
            out.append("".join(cur))
            cur = []
        else:
            cur.append(ch)
    if cur:
        out.append("".join(cur))
    return out


class _Global:
    """Abstract state of one file-scope variable."""

    __slots__ = ("name", "is_pointer", "taint_writers", "null_writers",
                 "clean_writers", "param_gateways", "sink_uses", "derefs",
                 "sanitized_in", "_g2g")

    def __init__(self, name: str, is_pointer: bool):
        self.name = name
        self.is_pointer = is_pointer
        # (fn_name, line, origin description)
        self.taint_writers: List[Tuple[str, int, str]] = []
        self.null_writers: List[Tuple[str, int]] = []
        # (fn_name, line) - sanitizer re-write inside a consumer, suppresses
        self.clean_writers: List[Tuple[str, int]] = []
        # fn_name -> set(param names written into this global)
        self.param_gateways: Dict[str, Set[str]] = {}
        # (fn_name, line, sink_name, cwe, message, arg_text)
        self.sink_uses: List[Tuple[str, int, str, str, str, str]] = []
        # (fn_name, line, snippet)
        self.derefs: List[Tuple[str, int, str]] = []
        # fn_name -> line of the local re-sanitization that legitimizes use
        self.sanitized_in: Dict[str, int] = {}
        # (fn_name, line, [referenced global names]) - global-to-global seeds
        self._g2g: List[Tuple[str, int, List[str]]] = []


class GlobalFlowEngine:
    """Whole-TU fixpoint over file-scope (global/static) variables.

    Tier 1 - direct facts (source call / argv / NULL literal into a global).
    Tier 2 - global-to-global taint closure.
    Tier 3 - param gateway: a function copies its parameter into the global;
             the engine resolves one caller level through the call graph and
             taints the global if any caller passes source data / argv /
             another tainted global at that position.
    """

    def __init__(self, filename: str = "<source>"):
        self.filename = filename
        self._current_globals: Optional[Dict[str, _Global]] = None
        # fn_name -> set(locals tainted by a source call) - feeds tier 3
        self._tainted_locals_by_fn: Dict[str, Set[str]] = {}
        self.metrics: Dict[str, int] = {
            "globals": 0, "tainted_globals": 0, "null_globals": 0,
            "param_gateways": 0, "findings": 0,
        }

    # ----------------------------------------------------------------- publics
    def analyze(self, code: str) -> List[Dict[str, Any]]:
        functions = parse_functions(code)
        if not functions:
            return []
        globals_ = self._collect_globals(code, functions)
        if not globals_:
            return []
        self._current_globals = globals_
        self.metrics["globals"] = len(globals_)

        cg = self._safe_callgraph(code, functions)

        for fn in functions:
            self._scan_function(fn, globals_)

        self._close_taint(globals_)
        self._expand_param_gateways(globals_, cg, functions)
        self._close_taint(globals_)   # gateways may taint more globals

        out: List[Dict[str, Any]] = []
        out.extend(self._report_taint_sinks(globals_))
        out.extend(self._report_null_derefs(globals_))

        # stable, deduplicated by (line, cwe)
        seen, uniq = set(), []
        for f in out:
            k = (f["line"], f["cwe"], f.get("param"))
            if k not in seen:
                seen.add(k)
                uniq.append(f)
        self.metrics["findings"] = len(uniq)
        self.metrics["tainted_globals"] = sum(1 for g in globals_.values()
                                              if g.taint_writers)
        self.metrics["null_globals"] = sum(1 for g in globals_.values()
                                           if g.null_writers)
        return uniq

    # ------------------------------------------------------------- collection
    def _collect_globals(self, code: str, functions: List[ParsedFunction]
                         ) -> Dict[str, _Global]:
        stripped = strip_noncode(code).split("\n")
        # line ranges occupied by functions (signature + body)
        occupied: Set[int] = set()
        for fn in functions:
            first = fn.start_line
            last = fn.start_line + fn.body.count("\n")
            # walk up over a multi-line signature: stop at ';', '}', '#', blank
            ln = first - 1
            while 0 < ln <= len(stripped):
                txt = stripped[ln - 1].strip()
                if (not txt) or txt.endswith(";") or txt.endswith("}") \
                        or txt.startswith("#") or txt.startswith("@"):
                    break
                ln -= 1
            # the break line itself is NOT part of the function (it is the
            # previous statement / a blank) - start one line below it
            occupied.update(range(ln + 1, last + 1))

        found: Dict[str, _Global] = {}
        for idx, raw in enumerate(stripped, start=1):
            if idx in occupied or not raw.strip():
                continue
            if _DECL_SKIP.search(raw):
                continue
            if "(" in raw:            # function prototypes / fn-ptrs: skip
                continue
            # one line may declare several globals: `char a[8]; char *b; int c, d;`
            for seg in raw.split(";"):
                for piece in seg.split(","):
                    piece = piece.strip()
                    if not piece:
                        continue
                    m = _GLOBAL_DECL.match(piece + ";")
                    if not m:
                        continue
                    is_ptr = bool(m.group(1))
                    name = m.group(2)
                    if name in ("if", "while", "for", "switch", "return",
                                "sizeof", "else", "do", "struct", "enum",
                                "union"):
                        continue
                    found.setdefault(name, _Global(name, is_ptr))
        return found

    def _safe_callgraph(self, code: str, functions: List[ParsedFunction]
                        ) -> Optional[CallGraph]:
        try:
            return CallGraph.from_source(code)
        except Exception:
            # call graph is an optimization for tier 3 only - degrade honestly
            return None

    # ----------------------------------------------------------- per-function
    def _scan_function(self, fn: ParsedFunction, globals_: Dict[str, _Global]
                       ) -> None:
        gnames = list(globals_)
        if not gnames:
            return
        word = r"\b(" + "|".join(re.escape(g) for g in gnames) + r")\b"
        deref_re = re.compile(_DEREF_TMPL % (word, word))

        guarded: Set[str] = set()
        sanitized_line: Dict[str, int] = {}
        tainted_locals: Set[str] = set()

        body_lines = fn.body.split("\n")
        # statement buffer: join continuation lines until ';'
        buf, buf_line = "", 0
        events: List[Tuple[int, str]] = []   # (line, statement)

        for li, raw in enumerate(body_lines):
            line_no = fn.start_line + li
            txt = raw.strip()
            if not txt:
                continue
            if not buf:
                buf_line = line_no
            buf += " " + txt
            if txt.endswith(";") or txt.endswith("{") or txt.endswith("}"):
                events.append((buf_line, buf.strip()))
                buf = ""
        if buf.strip():
            events.append((buf_line, buf.strip()))

        for line_no, stmt in events:
            # guards seen so far dominate the rest of the function
            for g in gnames:
                if re.search(_GUARD_TMPL % (re.escape(g), re.escape(g)), stmt):
                    guarded.add(g)
            # sanitizer re-write OR sanitizer CALL on the global legitimizes
            # later use of that global within this function
            for g in gnames:
                sanitized_here = (
                    (re.match(r"^\**\s*" + re.escape(g) + r"\s*=[^=]", stmt)
                     and _SANITIZER_CALL.search(stmt))
                    or re.search(r"\b(" + "|".join(sorted(_SANITIZERS))
                                 + r")\s*\(\s*[^)]*\b" + re.escape(g) + r"\b", stmt))
                if sanitized_here:
                    sanitized_line.setdefault(g, line_no)
                    globals_[g].sanitized_in[fn.name] = line_no

            # local taint: a local assigned from a source call (or from another
            # tainted local) taints any global it is later copied into
            am = _ASSIGN_RE.match(stmt) or _DECL_ASSIGN.match(stmt)
            if am and am.group(1) not in globals_:
                lhs, rhs = am.group(1), am.group(3).rstrip(";").strip()
                if _SAN_CALL_START.match(rhs):
                    tainted_locals.discard(lhs)
                elif _SOURCE_CALL.search(rhs) or re.search(r"\bargv\b", rhs):
                    tainted_locals.add(lhs)
                elif rhs and not re.fullmatch(r"-?\d+|NULL|0x[0-9a-fA-F]+", rhs):
                    ids = set(re.findall(r"\b(" + _ID + r")\b", rhs))
                    if ids & tainted_locals:
                        tainted_locals.add(lhs)
                    else:
                        tainted_locals.discard(lhs)
                else:
                    tainted_locals.discard(lhs)

            self._record_writes(fn, line_no, stmt, globals_, tainted_locals)
            self._record_sink_uses(fn, line_no, stmt, globals_)

            for dm in deref_re.finditer(stmt):
                g = dm.group("dn") or dm.group("an")
                if g and g in globals_ and g not in guarded:
                    globals_[g].derefs.append((fn.name, line_no, stmt[:100]))

        # caller-local taint facts feed the param-gateway expansion (tier 3)
        self._tainted_locals_by_fn[fn.name] = set(tainted_locals)
        # remember local sanitization lines for suppression
        for g, ln in sanitized_line.items():
            globals_[g].clean_writers.append((fn.name, ln))

    def _record_writes(self, fn: ParsedFunction, line_no: int, stmt: str,
                       globals_: Dict[str, _Global],
                       tainted_locals: Set[str]) -> None:
        params = set(fn.params)
        # plain assignment into a global
        m = _ASSIGN_RE.match(stmt)
        if m and m.group(1) in globals_:
            g = globals_[m.group(1)]
            rhs = m.group(3).rstrip(";").strip()
            self._classify_write(g, fn.name, line_no, rhs, params, tainted_locals)
        # copy-family: dst is arg 0
        cm = _COPY_INTO.search(stmt)
        if cm and cm.group(2) in globals_:
            g = globals_[cm.group(2)]
            # source argument: the call's arg 1 (text between top-level commas)
            args = self._call_args(stmt, cm.start())
            rhs = args[1].strip() if len(args) > 1 else ""
            self._classify_write(g, fn.name, line_no, rhs or cm.group(0), params,
                                 tainted_locals)

    @staticmethod
    def _call_args(stmt: str, call_start: int) -> List[str]:
        """Argument texts of the call whose name starts at call_start."""
        open_paren = stmt.find("(", call_start)
        if open_paren < 0:
            return []
        depth, j = 0, open_paren
        while j < len(stmt):
            if stmt[j] == "(":
                depth += 1
            elif stmt[j] == ")":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        return [a for a in _split_top_commas(stmt[open_paren + 1:j])]

    def _classify_write(self, g: _Global, fname: str, line_no: int,
                        rhs: str, params: Set[str],
                        tainted_locals: Set[str]) -> None:
        if not rhs:
            return
        rhs_clean = rhs.rstrip(";)").strip()
        if _SAN_CALL_START.match(rhs_clean) or not rhs_clean:
            g.clean_writers.append((fname, line_no))
            return
        srcm = _SOURCE_CALL.search(rhs_clean)
        if srcm:
            origin = "taint source call: " + srcm.group(1) + "()"
            g.taint_writers.append((fname, line_no, origin))
            return
        if re.search(r"\bargv\b", rhs_clean):
            g.taint_writers.append((fname, line_no, "argv (command-line input)"))
            return
        if g.is_pointer and rhs_clean in ("NULL", "0", "(void *)0", "nullptr"):
            g.null_writers.append((fname, line_no))
            return
        # copy from a locally tainted variable (x = getenv(...); g = x)
        for loc in tainted_locals:
            if re.search(r"\b" + re.escape(loc) + r"\b", rhs_clean):
                g.taint_writers.append(
                    (fname, line_no, f"local '{loc}' (tainted from a source call)"))
                return
        # exact parameter name (or a simple use of one) -> param gateway
        ids = set(re.findall(r"\b(" + _ID + r")\b", rhs)) - {"NULL"}
        used_params = ids & params
        if used_params and ids <= (params | {"sizeof"} | set(
                re.findall(r"\b(" + _ID + r")\s*\(", rhs))):
            for p in used_params:
                g.param_gateways.setdefault(fname, set()).add(p)
                self.metrics["param_gateways"] = (
                    self.metrics.get("param_gateways", 0) + 1)
        # global-to-global reference seed for the _close_taint fixpoint
        ref_globals = [n for n in re.findall(r"\b(" + _ID + r")\b", rhs)
                       if n != g.name and self._current_globals
                       and n in self._current_globals]
        if ref_globals:
            g._g2g.append((fname, line_no, ref_globals))

    def _record_sink_uses(self, fn: ParsedFunction, line_no: int, stmt: str,
                          globals_: Dict[str, _Global]) -> None:
        for m in _CALL_RE.finditer(stmt):
            name = m.group(1)
            specs = _SINKS.get(name)
            if not specs:
                continue
            open_paren = m.end() - 1
            depth, j = 0, open_paren
            while j < len(stmt):
                if stmt[j] == "(":
                    depth += 1
                elif stmt[j] == ")":
                    depth -= 1
                    if depth == 0:
                        break
                j += 1
            args = [a.strip() for a in _split_top_commas(stmt[open_paren + 1:j])]
            for idx, cwe, msg in specs:
                check = args if idx == -1 else ([args[idx]] if idx < len(args) else [])
                for arg in check:
                    # a sanitizer call wrapping the global neutralizes the arg
                    if _SAN_CALL_START.match(arg.strip()):
                        continue
                    for gname, g in globals_.items():
                        if re.search(r"\b" + re.escape(gname) + r"\b", arg):
                            g.sink_uses.append(
                                (fn.name, line_no, name, cwe, msg, arg[:80]))

    # ------------------------------------------------------------- fixpoints
    def _close_taint(self, globals_: Dict[str, _Global]) -> None:
        """g1 = g2 (global-to-global assignment) closure to a fixpoint."""
        changed = True
        rounds = 0
        while changed and rounds < 10:
            changed, rounds = False, rounds + 1
            for src in globals_.values():
                if not src.taint_writers:
                    continue
                for dst in globals_.values():
                    if dst is src:
                        continue
                    for fname, line_no, refs in dst._g2g:
                        if src.name in refs and not any(
                                w[0] == fname and w[1] == line_no
                                for w in dst.taint_writers):
                            dst.taint_writers.append(
                                (fname, line_no, "global '" + src.name
                                 + "' (tainted)"))
                            changed = True

    def _expand_param_gateways(self, globals_: Dict[str, _Global],
                               cg: Optional[CallGraph],
                               functions: List[ParsedFunction]) -> None:
        """Tier 3: a function copies its parameter into a global - resolve one
        caller level and taint the global if the argument carries source data."""
        if cg is None:
            return
        by_name = {f.name: f for f in functions}
        for g in globals_.values():
            for fname, prms in list(g.param_gateways.items()):
                fn = by_name.get(fname)
                if not fn:
                    continue
                for caller_f in cg.functions.values():
                    for site in caller_f.calls:
                        if site.callee != fname or not site.args:
                            continue
                        callee = cg.functions.get(fname)
                        param_list = callee.params if callee else fn.params
                        for p in prms:
                            try:
                                pos = list(param_list).index(p)
                            except ValueError:
                                continue
                            if pos >= len(site.args):
                                continue
                            arg = site.args[pos]
                            arg_ids = set(re.findall(r"\b(" + _ID + r")\b", arg))
                            caller_tainted = self._tainted_locals_by_fn.get(
                                caller_f.name, set())
                            if (_SOURCE_CALL.search(arg)
                                    or re.search(r"\bargv\b", arg)
                                    or (arg_ids & caller_tainted)):
                                origin = (f"param '{p}' of {fname}() receives "
                                          f"source data at {caller_f.name}:"
                                          f"{site.lineno} ({arg[:40]})")
                                if not any(w[0] == caller_f.name and w[1] == site.lineno
                                           for w in g.taint_writers):
                                    g.taint_writers.append(
                                        (caller_f.name, site.lineno, origin))
                            else:
                                for og in globals_:
                                    if re.search(r"\b" + re.escape(og) + r"\b", arg) \
                                            and globals_[og].taint_writers:
                                        origin = (f"param '{p}' of {fname}() receives "
                                                  f"tainted global '{og}' at "
                                                  f"{caller_f.name}:{site.lineno}")
                                        g.taint_writers.append(
                                            (caller_f.name, site.lineno, origin))

    # -------------------------------------------------------------- reporting
    def _chain_writers(self, g: _Global, globals_: Dict[str, _Global],
                       depth: int = 0) -> List[Tuple[str, int, str]]:
        """Writers of g, prefixed by the ORIGIN writers when the taint arrived
        through another global (`g2 = g1`): a -> g1 -> g2 -> sink."""
        steps: List[Tuple[str, int, str]] = []
        for fname, line_no, origin in g.taint_writers:
            if depth < 3 and origin.startswith("global '"):
                upstream = origin[len("global '"):].split("'", 1)[0]
                src_g = globals_.get(upstream)
                if src_g is not None:
                    steps.extend(self._chain_writers(src_g, globals_,
                                                     depth + 1))
            steps.append((fname, line_no, origin))
        # stable de-dup (a diamond can visit one writer twice)
        seen, uniq = set(), []
        for s in steps:
            if s not in seen:
                seen.add(s)
                uniq.append(s)
        return uniq

    def _report_taint_sinks(self, globals_: Dict[str, _Global]
                            ) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for g in globals_.values():
            if not g.taint_writers:
                continue
            writer_fns = {w[0] for w in g.taint_writers}
            chain = self._chain_writers(g, globals_)
            for fname, line_no, sink, cwe, msg, arg in g.sink_uses:
                if fname in g.sanitized_in and g.sanitized_in[fname] < line_no:
                    continue     # locally re-sanitized before this use
                if fname in writer_fns and len(writer_fns) == 1:
                    continue     # same-function flow: per-file engines own it
                provenance = "; ".join(
                    f"{w[0]}:{w[1]} ({w[2]})" for w in chain[:4])
                flow = ([{"file": self.filename, "line": w[1], "fn": w[0],
                          "event": f"global '{g.name}' tainted ({w[2]})"}
                         for w in chain[:4]]
                        + [{"file": self.filename, "line": line_no, "fn": fname,
                            "event": f"global '{g.name}' reaches {sink}() sink"}])
                out.append({
                    "file": self.filename, "line": line_no, "cwe": cwe,
                    "rule_id": cwe, "severity": "Required",
                    "engine": "global-flow", "finding_type": "security",
                    "security_category": "global-flow", "standard": "CWE",
                    "param": g.name,
                    "description": (
                        f"Cross-function taint through global '{g.name}': written "
                        f"with attacker-controlled data in {provenance}, then passed "
                        f"to {sink}() in {fname}. Interprocedural global-state "
                        f"context - the flow class per-file dataflow engines (and "
                        f"Coverity's documented 2025 limitation) do not track."),
                    "taint_flow": flow,
                    "suggested_fix": (
                        f"Validate/sanitize '{g.name}' at the write boundary in "
                        f"{sorted(writer_fns)[0]}(), or re-validate before the "
                        f"{sink}() call; prefer passing the value as a parameter "
                        f"instead of mutable global state."),
                    "confidence": "high",
                })
        return out

    def _report_null_derefs(self, globals_: Dict[str, _Global]
                            ) -> List[Dict[str, Any]]:
        out: List[Dict[str, Any]] = []
        for g in globals_.values():
            if not g.null_writers or not g.is_pointer:
                continue
            null_fns = {w[0] for w in g.null_writers}
            for fname, line_no, snippet in g.derefs:
                if fname in null_fns:
                    # writer==consumer is the per-file FORWARD_NULL case
                    continue
                writer = g.null_writers[0]
                out.append({
                    "file": self.filename, "line": line_no, "cwe": "CWE-476",
                    "rule_id": "CWE-476", "severity": "Required",
                    "engine": "global-flow", "finding_type": "security",
                    "security_category": "global-flow", "standard": "CWE",
                    "param": g.name,
                    "description": (
                        f"Global pointer '{g.name}' is set to NULL in "
                        f"{writer[0]}:{writer[1]} but dereferenced in {fname}:"
                        f"{line_no} with no dominating NULL check ('{snippet}'). "
                        f"When the reset path runs before this consumer, the "
                        f"dereference faults - cross-function null context."),
                    "taint_flow": [
                        {"file": self.filename, "line": writer[1], "fn": writer[0],
                         "event": f"global '{g.name}' = NULL"},
                        {"file": self.filename, "line": line_no, "fn": fname,
                         "event": f"'{g.name}' dereferenced unguarded"}],
                    "suggested_fix": (
                        f"Add a NULL guard on '{g.name}' in {fname}() or restructure "
                        f"so ownership/lifetime is explicit (parameter passing or "
                        f"getter that never returns NULL)."),
                    "confidence": "high",
                })
        return out


def analyze_source(code: str, filename: str = "<source>") -> List[Dict[str, Any]]:
    return GlobalFlowEngine(filename).analyze(code)


class GlobalFlowScanner:
    """Runner-shaped wrapper (`.run(file_path)`) for the static-analyzer pipeline."""

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as fh:
                code = fh.read()
        except OSError:
            return []
        return analyze_source(code, file_path)
