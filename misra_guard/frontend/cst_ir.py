"""
CST -> IR lowering gateway (roadmap G1 — the multiplier for every dataflow engine).

The dataflow engines historically re-invented C/C++ parsing with regex + brace
counting (15-19 regexes per engine). That caps recall: a call split across lines, a
nested call, a macro-wrapped sink, a multi-line signature — all leak silently. This
gateway lowers the REAL tree-sitter concrete syntax tree into a small, engine-facing
IR so the engines share one accurate view instead of each guessing with regex.

What it produces per function (`IRFunction`):
  * name, params, the body's opening-brace line (matches callgraph's start_line);
  * a FLATTENED statement stream in source order (`IRStatement`), where a statement
    that spans several physical lines is joined into ONE logical, comment/string-
    cleaned line — this is what fixes the multi-line-call miss;
  * for each statement, its call sites INNER-FIRST (`IRCall`), so an engine can see
    `taint(x)` inside `sink(taint(x))` (the nested-call miss).

`if`/`while`/`for`/`switch` headers are emitted as their own statement lines (so an
engine's guard detection still fires) followed by their body statements, preserving
the linear order the regex walk produced.

HONESTY (mirrors the frontend contract): `available()` is True only when tree-sitter
is installed. `lower_functions()` returns None when unavailable, so every caller keeps
its regex path and reports `engine_health["frontend:cst-ir"] = False`. The IR result
is never simulated.
"""
import re
from dataclasses import dataclass, field
from typing import List, Optional, Tuple

from misra_guard.dataflow.callgraph import strip_noncode

# statement node types we emit as leaves (their text is one logical statement)
_LEAF_STMTS = {
    "expression_statement", "declaration", "return_statement", "break_statement",
    "continue_statement", "goto_statement", "labeled_statement", "case_statement",
    "do_statement",
}
# compound / control nodes we descend into, emitting a header line first
_HEADER_STMTS = {"if_statement", "while_statement", "for_statement", "for_range_loop",
                 "switch_statement"}


@dataclass
class IRCall:
    callee: str
    args: List[str]
    lineno: int


@dataclass
class IRStatement:
    lineno: int                 # 1-based, absolute in the source
    text: str                   # cleaned, single logical statement (newlines -> spaces)
    calls: List[IRCall] = field(default_factory=list)   # inner-first
    # three-address decomposition: a statement with a call nested in another call's
    # arguments (`sink(src(x))`) is rewritten to `[t = src(x), sink(t)]` so a
    # downstream engine sees the inner call's effect. No nesting -> [text].
    simple_lines: List[str] = field(default_factory=list)


@dataclass
class IRControlNode:
    """Minimal structured control tree for branch-sensitive consumers.

    ``kind`` is block, statement, if, loop, try, or catch. Unlike the legacy flattened
    statement stream, an if keeps its consequence and alternative separate so a
    dataflow engine can merge only the paths that actually reach the join point.
    """
    kind: str
    lineno: int
    text: str = ""
    condition: str = ""
    children: List["IRControlNode"] = field(default_factory=list)
    alternative: List["IRControlNode"] = field(default_factory=list)


@dataclass
class IRFunction:
    name: str
    params: List[str]
    start_line: int             # line of the body '{' (== callgraph ParsedFunction.start_line)
    statements: List[IRStatement] = field(default_factory=list)
    # barrier-faithful stream: like `statements` but WITH control-flow structure markers
    # ('{','}','else','case') so a barrier-reset engine (typestate/memory-safety) sees the
    # same control boundaries the physical-line walk did. No temp decomposition (that
    # would create never-freed temporaries -> leak false positives).
    structured: List[IRStatement] = field(default_factory=list)
    control_flow: Optional[IRControlNode] = None

    def leaf_statement_texts(self) -> List[str]:
        """Flat list of every leaf statement's joined text (headers included), for
        passes that scan all statements without needing control-flow barriers
        (summary + leak analysis)."""
        return [s.text for s in self.statements]

    def structured_statement_lines(self) -> List[Tuple[int, str]]:
        """(lineno, text) with control-flow barrier markers, multi-line statements
        joined. For barrier-reset engines."""
        return [(s.lineno, s.text) for s in self.structured]

    def statement_lines(self) -> List[Tuple[int, str]]:
        """One logical line per statement (multi-line joined). Nested calls NOT
        decomposed — use `simple_statement_lines()` for that."""
        return [(s.lineno, s.text) for s in self.statements]

    def simple_statement_lines(self) -> List[Tuple[int, str]]:
        """Statement stream with nested calls hoisted into temporaries (three-address).
        Multi-line joining + nested-call decomposition both applied."""
        out: List[Tuple[int, str]] = []
        for s in self.statements:
            for line in (s.simple_lines or [s.text]):
                out.append((s.lineno, line))
        return out


def available() -> bool:
    try:
        from misra_guard.frontend import treesitter_backend as ts
        return ts.available()
    except Exception:
        return False


def _parse(source_text: str, language: str):
    try:
        from misra_guard.frontend import treesitter_backend as ts
        return ts.parse(source_text, language)
    except Exception:
        return None


# ── name / param / call helpers ───────────────────────────────────────────────
def _last_identifier(node) -> Optional[str]:
    if node is None:
        return None
    if node.type in ("identifier", "field_identifier", "type_identifier"):
        return node.text.decode("utf-8", "ignore")
    found = None
    for ch in node.named_children:
        r = _last_identifier(ch)
        if r:
            found = r
    return found


def _function_declarator(node):
    d = node.child_by_field_name("declarator")
    seen = 0
    while d is not None and d.type != "function_declarator" and seen < 12:
        nd = d.child_by_field_name("declarator")
        if nd is None:
            break
        d, seen = nd, seen + 1
    return d if (d is not None and d.type == "function_declarator") else None


def _name_and_params(fdef) -> Tuple[str, List[str]]:
    fdecl = _function_declarator(fdef)
    if fdecl is None:
        return "?", []
    nm = fdecl.child_by_field_name("declarator")
    name = "?"
    if nm is not None:
        txt = nm.text.decode("utf-8", "ignore").strip()
        name = txt.split("::")[-1].strip() if "::" in txt else (txt or "?")
    params: List[str] = []
    plist = fdecl.child_by_field_name("parameters")
    if plist is not None:
        for ch in plist.named_children:
            if ch.type in ("parameter_declaration", "optional_parameter_declaration"):
                ident = _last_identifier(ch.child_by_field_name("declarator"))
                if ident:
                    params.append(ident)
    return name, params


def _clean_join(text: str) -> str:
    """Comment/string-strip then collapse newlines+runs of spaces to single spaces —
    turning a multi-line statement into ONE logical line the engines can regex."""
    cleaned = strip_noncode(text)
    return " ".join(cleaned.split()).strip()


def _collect_calls(node, out: List[IRCall]):
    """Post-order (inner-first) collection of call_expression nodes."""
    for ch in node.named_children:
        _collect_calls(ch, out)
    if node.type == "call_expression":
        fn = node.child_by_field_name("function")
        callee = _last_identifier(fn) or "?"
        args: List[str] = []
        al = node.child_by_field_name("arguments")
        if al is not None:
            for a in al.named_children:
                args.append(_clean_join(a.text.decode("utf-8", "ignore")))
        out.append(IRCall(callee=callee, args=args, lineno=node.start_point[0] + 1))


def _contains_call(node) -> bool:
    if node.type == "call_expression":
        return True
    return any(_contains_call(c) for c in node.named_children)


def _all_calls(node, acc: List):
    if node.type == "call_expression":
        acc.append(node)
    for c in node.named_children:
        _all_calls(c, acc)


def _has_call_ancestor(node, stmt_node) -> bool:
    p = node.parent
    while p is not None and p is not stmt_node:
        if p.type == "call_expression":
            return True
        p = p.parent
    return False


def _lower_call(node, pre: List[str], ctr: List[int]) -> str:
    """Return the call's text with each call-typed ARGUMENT hoisted into a temp
    (appended to `pre` as `__ir_tN = <inner>`), inner-first. Non-call args keep their
    original text; a call buried inside a non-call expression is left as-is
    (conservative — no decomposition rather than a risky rewrite)."""
    fn = _last_identifier(node.child_by_field_name("function")) or "?"
    al = node.child_by_field_name("arguments")
    parts: List[str] = []
    if al is not None:
        for a in al.named_children:
            if a.type == "call_expression":
                inner = _lower_call(a, pre, ctr)
                t = f"__ir_t{ctr[0]}"
                ctr[0] += 1
                pre.append(f"{t} = {inner}")
                parts.append(t)
            else:
                parts.append(a.text.decode("utf-8", "ignore"))
    return f"{fn}({', '.join(parts)})"


def _decompose(node) -> List[str]:
    """Three-address decomposition of a statement whose text has a call nested inside
    another call's arguments. Returns the pre-temp assignments followed by the rewritten
    statement (all cleaned). Returns [] when there is no such nesting (caller uses the
    single joined text unchanged -> no behavioral change on non-nested statements)."""
    calls: List = []
    _all_calls(node, calls)
    if len(calls) < 2:
        return []
    top = [c for c in calls if not _has_call_ancestor(c, node)]
    if len(top) != 1:
        return []                       # 0 or >1 top-level calls: stay conservative
    c = top[0]
    if not any(a.type == "call_expression"
               for a in (c.child_by_field_name("arguments").named_children
                         if c.child_by_field_name("arguments") else [])) \
            and not any(_contains_call(a)
                        for a in (c.child_by_field_name("arguments").named_children
                                  if c.child_by_field_name("arguments") else [])):
        return []                       # top call has no call-typed argument
    stmt_bytes = node.text
    s = c.start_byte - node.start_byte
    e = c.end_byte - node.start_byte
    prefix = stmt_bytes[:s].decode("utf-8", "ignore")
    suffix = stmt_bytes[e:].decode("utf-8", "ignore")
    pre: List[str] = []
    lowered = _lower_call(c, pre, [0])
    if not pre:
        return []                       # nothing actually hoisted
    lines = [_clean_join(p) for p in pre]
    lines.append(_clean_join(prefix + lowered + suffix))
    return lines


def _stmt_of(node) -> IRStatement:
    calls: List[IRCall] = []
    _collect_calls(node, calls)
    text = _clean_join(node.text.decode("utf-8", "ignore"))
    simple = _decompose(node) or [text]
    return IRStatement(lineno=node.start_point[0] + 1, text=text, calls=calls,
                       simple_lines=simple)


def _header_text(node) -> Optional[IRStatement]:
    """Emit the control header ('if (cond)', 'while (cond)', ...) as its own statement
    so guard/condition detection in the engines still fires."""
    kw = {"if_statement": "if", "while_statement": "while", "for_statement": "for",
          "for_range_loop": "for", "switch_statement": "switch"}.get(node.type)
    if kw is None:
        return None
    cond = node.child_by_field_name("condition")
    cond_txt = _clean_join(cond.text.decode("utf-8", "ignore")) if cond is not None else ""
    if cond_txt and not cond_txt.startswith("("):
        cond_txt = f"({cond_txt})"
    # headers are NOT decomposed (guard/condition detection reads the header text as-is)
    htext = f"{kw} {cond_txt}".strip()
    return IRStatement(lineno=node.start_point[0] + 1, text=htext, calls=[],
                       simple_lines=[htext])


def _flatten(node, out: List[IRStatement]):
    """Pre-order flatten of a body into a linear statement stream (headers then bodies),
    matching the order the physical-line regex walk produced."""
    t = node.type
    if t == "compound_statement":
        for ch in node.named_children:
            _flatten(ch, out)
        return
    # else_clause is the tree-sitter wrapper around `else <body>`. Descend into its
    # named children directly so the else branch is included in the flat stream.
    if t == "else_clause":
        for ch in node.named_children:
            _flatten(ch, out)
        return
    if t in _HEADER_STMTS:
        h = _header_text(node)
        if h is not None:
            out.append(h)
        # descend into the substatements (consequence/alternative/body), skipping the
        # condition (already emitted) — but still capture any calls inside the condition.
        cond = node.child_by_field_name("condition")
        if cond is not None:
            ccalls: List[IRCall] = []
            _collect_calls(cond, ccalls)
            if ccalls and out:
                out[-1].calls.extend(ccalls)
        # for_statement / for_range_loop: also attach calls from the initializer and
        # update expressions (they are not emitted as body statements but may contain
        # taint sources / sinks the downstream engines need to see).
        if t in ("for_statement", "for_range_loop"):
            for _field in ("initializer", "update"):
                sub = node.child_by_field_name(_field)
                if sub is not None:
                    _fcalls: List[IRCall] = []
                    _collect_calls(sub, _fcalls)
                    if _fcalls and out:
                        out[-1].calls.extend(_fcalls)
        for ch in node.named_children:
            if ch is cond:
                continue
            # else_clause added: tree-sitter wraps `else <body>` in this node type
            if ch.type in ("compound_statement", "else_clause") \
                    or ch.type.endswith("_statement") \
                    or ch.type == "for_range_loop":
                _flatten(ch, out)
        return
    if t in _LEAF_STMTS:
        out.append(_stmt_of(node))
        # a do/labeled/case statement can wrap a compound body — descend for inner stmts
        for ch in node.named_children:
            if ch.type == "compound_statement":
                _flatten(ch, out)
        return
    # anything else with a compound body (e.g. nested block) — descend
    for ch in node.named_children:
        if ch.type == "compound_statement":
            _flatten(ch, out)


def _marker(text: str, node, at_start: bool = True) -> IRStatement:
    ln = (node.start_point[0] if at_start else node.end_point[0]) + 1
    return IRStatement(lineno=ln, text=text, calls=[], simple_lines=[text])


def _flatten_structured(node, out: List[IRStatement]):
    """Flatten preserving control-flow barriers as explicit marker statements so a
    barrier-reset engine (typestate) resets state at the same points the physical-line
    walk did — while multi-line statements are still joined into one logical line."""
    t = node.type
    if t == "compound_statement":
        out.append(_marker("{", node, True))
        for ch in node.named_children:
            _flatten_structured(ch, out)
        out.append(_marker("}", node, False))
        return
    if t == "if_statement":
        h = _header_text(node)
        if h is not None:
            out.append(h)
        cons = node.child_by_field_name("consequence")
        if cons is not None:
            _flatten_structured(cons, out)
        alt = node.child_by_field_name("alternative")
        if alt is not None:
            out.append(_marker("else", alt, True))
            # alt is an else_clause node (tree-sitter wraps `else <body>` in it).
            # Descend into its named children rather than emitting the whole clause
            # as a single leaf — otherwise the else body is invisible to barrier
            # engines and its statements never appear in the structured stream.
            for ch in alt.named_children:
                _flatten_structured(ch, out)
        return
    if t in ("while_statement", "for_statement", "for_range_loop", "switch_statement",
             "do_statement"):
        h = _header_text(node)
        if h is not None:
            out.append(h)
        body = node.child_by_field_name("body")
        if body is not None:
            _flatten_structured(body, out)
        else:
            for ch in node.named_children:
                if ch.type == "compound_statement":
                    _flatten_structured(ch, out)
        return
    if t == "case_statement":
        out.append(_marker("case", node, True))     # 'case'/'default' -> barrier
        for ch in node.named_children:
            if ch.type == "compound_statement" or ch.type.endswith("_statement"):
                _flatten_structured(ch, out)
        return
    if t == "labeled_statement":
        for ch in node.named_children:
            if ch.type.endswith("_statement") or ch.type == "compound_statement":
                _flatten_structured(ch, out)
        return
    out.append(_stmt_of(node))


def _condition_text(node) -> str:
    cond = node.child_by_field_name("condition")
    if cond is None:
        return ""
    text = _clean_join(cond.text.decode("utf-8", "ignore"))
    if text.startswith("(") and text.endswith(")"):
        text = text[1:-1].strip()
    return text


def _control_nodes(node) -> List[IRControlNode]:
    """Lower a tree-sitter statement subtree without flattening branch ownership."""
    kind = node.type
    lineno = node.start_point[0] + 1
    if kind == "compound_statement":
        children: List[IRControlNode] = []
        for child in node.named_children:
            children.extend(_control_nodes(child))
        return [IRControlNode("block", lineno, children=children)]
    if kind == "else_clause":
        children: List[IRControlNode] = []
        for child in node.named_children:
            children.extend(_control_nodes(child))
        return children
    if kind == "try_statement":
        body = node.child_by_field_name("body")
        try_nodes = _control_nodes(body) if body is not None else []
        handlers: List[IRControlNode] = []
        for child in node.named_children:
            if child.type != "catch_clause":
                continue
            catch_body = child.child_by_field_name("body")
            catch_nodes = _control_nodes(catch_body) if catch_body is not None else []
            raw = _clean_join(child.text.decode("utf-8", "ignore"))
            header = raw.split("{", 1)[0].strip()
            match = re.search(r"catch\s*\((.*)\)", header)
            caught = match.group(1).strip() if match else "..."
            handlers.append(IRControlNode(
                "catch", child.start_point[0] + 1, text=header,
                condition=caught, children=catch_nodes,
            ))
        return [IRControlNode(
            "try", lineno, text="try", children=try_nodes, alternative=handlers)]
    if kind == "if_statement":
        consequence = node.child_by_field_name("consequence")
        alternative = node.child_by_field_name("alternative")
        true_nodes = _control_nodes(consequence) if consequence is not None else []
        false_nodes = _control_nodes(alternative) if alternative is not None else []
        return [IRControlNode(
            "if", lineno, text=_clean_join(node.text.decode("utf-8", "ignore")),
            condition=_condition_text(node), children=true_nodes,
            alternative=false_nodes,
        )]
    if kind == "switch_statement":
        body = node.child_by_field_name("body")
        cases: List[IRControlNode] = []
        if body is not None:
            for child in body.named_children:
                cases.extend(_control_nodes(child))
        return [IRControlNode(
            "switch", lineno,
            text=_clean_join(node.text.decode("utf-8", "ignore")),
            condition=_condition_text(node), children=cases,
        )]
    if kind == "case_statement":
        value = node.child_by_field_name("value")
        label = (_clean_join(value.text.decode("utf-8", "ignore"))
                 if value is not None else "default")
        children: List[IRControlNode] = []
        for child in node.named_children:
            if child is value:
                continue
            children.extend(_control_nodes(child))
        return [IRControlNode(
            "case", lineno, text=label, condition=label, children=children)]
    if kind == "labeled_statement":
        label_node = node.child_by_field_name("label")
        label = (_clean_join(label_node.text.decode("utf-8", "ignore"))
                 if label_node is not None else "?")
        children: List[IRControlNode] = []
        for child in node.named_children:
            if child is label_node:
                continue
            children.extend(_control_nodes(child))
        return [IRControlNode(
            "label", lineno, text=label, condition=label, children=children)]
    if kind in ("while_statement", "for_statement", "for_range_loop", "do_statement"):
        body = node.child_by_field_name("body")
        body_nodes = _control_nodes(body) if body is not None else []
        return [IRControlNode(
            "loop", lineno, text=_clean_join(node.text.decode("utf-8", "ignore")),
            condition=_condition_text(node), children=body_nodes,
        )]
    if kind in _LEAF_STMTS or kind in ("declaration", "expression_statement",
                                        "throw_statement"):
        return [IRControlNode(
            "statement", lineno, text=_clean_join(node.text.decode("utf-8", "ignore")))]
    children: List[IRControlNode] = []
    for child in node.named_children:
        children.extend(_control_nodes(child))
    return children


def _collect_defs(node, out):
    if node.type == "function_definition":
        body = node.child_by_field_name("body")
        if body is not None and body.type == "compound_statement":
            out.append(node)
    for ch in node.children:
        _collect_defs(ch, out)


def lower_functions(source_text: str, language: str = "c") -> Optional[List[IRFunction]]:
    """Lower a translation unit into IRFunctions, or None if no real parser is
    available (caller then uses its regex fallback — honest, never simulated)."""
    tree = _parse(source_text, language)
    if tree is None:
        return None
    defs: List = []
    _collect_defs(tree.root_node, defs)
    funcs: List[IRFunction] = []
    for fd in defs:
        body = fd.child_by_field_name("body")
        name, params = _name_and_params(fd)
        stmts: List[IRStatement] = []
        _flatten(body, stmts)
        structured: List[IRStatement] = []
        _flatten_structured(body, structured)
        controls = _control_nodes(body)
        control_flow = controls[0] if controls else None
        funcs.append(IRFunction(name=name, params=params,
                                start_line=body.start_point[0] + 1, statements=stmts,
                                structured=structured, control_flow=control_flow))
    return funcs


def index_by_name(source_text: str, language: str = "c"):
    """Return {name: IRFunction} (last wins on duplicate names), or None if unavailable."""
    fns = lower_functions(source_text, language)
    if fns is None:
        return None
    return {f.name: f for f in fns}
