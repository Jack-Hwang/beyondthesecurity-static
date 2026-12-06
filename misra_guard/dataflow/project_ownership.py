"""Cross-translation-unit ownership, escape, and lifetime analysis.

The per-TU typestate engine cannot see that a factory, destructor wrapper, and
eventual use live in different source files.  This linker computes symbolic
ownership effects for every function and instantiates them at project call sites.
It intentionally reports only flows whose evidence spans translation units, so it
complements rather than duplicates the single-file typestate engine.
"""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from misra_guard.dataflow.callgraph import CallGraph


_ALLOCATORS = {
    "malloc": "heap", "calloc": "heap", "realloc": "heap",
    "aligned_alloc": "heap", "strdup": "heap", "strndup": "heap",
    "fopen": "file", "fdopen": "file", "freopen": "file", "tmpfile": "file",
    "opendir": "dir",
}
_DEALLOCATORS = {"free": "heap", "fclose": "file", "closedir": "dir"}
_IDENT = r"[A-Za-z_]\w*"
_ASSIGN_CALL = re.compile(
    r"(?:^|[;{}])\s*(?:[A-Za-z_]\w*(?:\s*<[^;=]+>)?[\s*&]+)*"
    r"(" + _IDENT + r")\s*=\s*(?:\([^;=]*\)\s*)*(" + _IDENT + r")\s*\(")
_ASSIGN_NEW = re.compile(
    r"(?:^|[;{}])\s*(?:[A-Za-z_]\w*(?:\s*<[^;=]+>)?[\s*&]+)*"
    r"(" + _IDENT + r")\s*=\s*new\s*(\[)?")
_RETURN = re.compile(r"\breturn\s+([^;]+)")


def _norm(expression: str) -> str:
    value = re.sub(r"\s+", "", expression or "")
    value = re.sub(r"^(?:\([^)]*\))+", "", value)
    return value.lstrip("&*")


def _event(filepath: str, line: int, desc: str) -> Dict[str, Any]:
    return {"file": filepath, "line": line, "desc": desc}


def _statements(fn) -> List[Tuple[int, str]]:
    statements: List[Tuple[int, str]] = []
    buffer = ""
    start_line = fn.start_line
    parens = 0
    line = fn.start_line
    for char in fn.body:
        if not buffer.strip() and not char.isspace():
            start_line = line
        if char == "\n":
            line += 1
        if char == "(":
            parens += 1
        elif char == ")":
            parens = max(0, parens - 1)
        if char in ";{}" and parens == 0:
            if buffer.strip():
                statements.append((start_line, buffer.strip()))
            buffer = ""
        else:
            buffer += char
    if buffer.strip():
        statements.append((start_line, buffer.strip()))
    return statements


def _locals(fn) -> Set[str]:
    return set(re.findall(
        r"(?:^|[;{}])\s*(?:(?:const|volatile|static|struct|class|typename)\s+)*"
        r"[A-Za-z_]\w*(?:\s*<[^;{}]+>)?(?:\s*[*&])?\s+([A-Za-z_]\w*)\b",
        fn.body, re.M))


def _deref(name: str, statement: str) -> bool:
    escaped = re.escape(name)
    return bool(re.search(rf"(?<![\w])\*\s*{escaped}\b", statement)
                or re.search(rf"\b{escaped}\s*(?:->|\[)", statement))


def _direct_deallocation(statement: str) -> Optional[Tuple[str, str, str]]:
    for function, kind in _DEALLOCATORS.items():
        match = re.search(rf"\b{function}\s*\(\s*&?\s*({_IDENT})\b", statement)
        if match:
            return match.group(1), kind, function
    delete = re.search(r"\bdelete\s*(\[\s*\])?\s*([A-Za-z_]\w*)\b", statement)
    if delete:
        return delete.group(2), "new[]" if delete.group(1) else "new", "delete"
    return None


@dataclass
class _Unit:
    key: str
    name: str
    file: str
    fn: Any
    params: List[str]
    locals: Set[str]


@dataclass
class _Summary:
    returns_owned: Set[str] = field(default_factory=set)
    returns_alias: Set[int] = field(default_factory=set)
    returns_borrowed: bool = False
    returns_stack: List[Dict[str, Any]] = field(default_factory=list)
    frees_param: Dict[int, Tuple[str, List[Dict[str, Any]]]] = field(default_factory=dict)
    consumes_param: Set[int] = field(default_factory=set)
    escapes_param: Set[int] = field(default_factory=set)
    stores_param_heap: Set[int] = field(default_factory=set)
    uses_param: Dict[int, List[Dict[str, Any]]] = field(default_factory=dict)
    return_flow: List[Dict[str, Any]] = field(default_factory=list)

    def signature(self):
        return (
            frozenset(self.returns_owned), frozenset(self.returns_alias),
            self.returns_borrowed, bool(self.returns_stack),
            frozenset((index, value[0]) for index, value in self.frees_param.items()),
            frozenset(self.consumes_param), frozenset(self.escapes_param),
            frozenset(self.stores_param_heap), frozenset(self.uses_param),
        )


@dataclass
class _CppSummary:
    resets_shared_param: Dict[int, List[Dict[str, Any]]] = field(default_factory=dict)
    may_reset_shared_param: Dict[int, List[Dict[str, Any]]] = field(default_factory=dict)
    invalidates_unique_container: Dict[int, List[Dict[str, Any]]] = field(default_factory=dict)
    may_invalidate_unique_container: Dict[int, List[Dict[str, Any]]] = field(
        default_factory=dict)
    returns_get_param: Dict[int, List[Dict[str, Any]]] = field(default_factory=dict)
    throw_before_consume: Dict[int, List[Dict[str, Any]]] = field(default_factory=dict)
    may_throw: bool = False
    throw_flow: List[Dict[str, Any]] = field(default_factory=list)

    def signature(self):
        return (
            frozenset(self.resets_shared_param),
            frozenset(self.may_reset_shared_param),
            frozenset(self.invalidates_unique_container),
            frozenset(self.may_invalidate_unique_container),
            frozenset(self.returns_get_param),
            frozenset(self.throw_before_consume),
            self.may_throw,
        )


@dataclass
class _Object:
    kind: str
    flow: List[Dict[str, Any]]
    state: str = "owned"       # owned | freed | escaped | invalid-stack | unknown
    free_event: Optional[Dict[str, Any]] = None


class ProjectOwnershipLinker:
    MAX_ITERATIONS = 64

    def __init__(self):
        self.metrics: Dict[str, int] = {
            "files_analyzed": 0, "functions": 0, "call_edges": 0,
            "summary_iterations": 0, "returns_owned": 0,
            "returns_alias": 0, "frees_parameter": 0,
            "escapes_parameter": 0, "stores_parameter_heap": 0,
            "uses_parameter": 0, "ambiguous_calls": 0,
            "cross_tu_findings": 0, "use_after_free": 0,
            "double_free": 0, "resource_leak": 0,
            "mismatched_release": 0, "escaped_stack": 0,
            "shared_ref_resets": 0, "dangling_shared_borrow": 0,
            "container_invalidations": 0, "custom_deleter_mismatch": 0,
            "exception_transfer_leak": 0,
            "conditional_ownership_effects": 0,
            "guarded_effect_suppressions": 0,
        }
        self.notes: List[str] = []

    def run_project(self, filepaths: Iterable[str]) -> List[Dict[str, Any]]:
        units: Dict[str, _Unit] = {}
        by_name: Dict[str, List[str]] = {}
        for filepath in sorted({os.path.abspath(path) for path in filepaths}):
            try:
                with open(filepath, encoding="utf-8", errors="ignore") as handle:
                    source = handle.read()
            except OSError:
                continue
            graph = CallGraph.from_source(source)
            self.metrics["files_analyzed"] += 1
            for name, function in graph.functions.items():
                key = f"{filepath}::{name}"
                units[key] = _Unit(key, name, filepath, function,
                                   list(function.params), _locals(function))
                by_name.setdefault(name, []).append(key)
        self.metrics["functions"] = len(units)
        self.metrics["call_edges"] = sum(
            1 for unit in units.values() for site in unit.fn.calls
            if self._resolve(unit, site.callee, by_name, count=False))

        summaries = {key: _Summary() for key in units}
        for iteration in range(self.MAX_ITERATIONS):
            changed = False
            for key in sorted(units):
                updated = self._summarize(units[key], units, by_name, summaries)
                if updated.signature() != summaries[key].signature():
                    summaries[key] = updated
                    changed = True
            self.metrics["summary_iterations"] = iteration + 1
            if not changed:
                break
        else:
            self.notes.append("ownership summary reached defensive iteration bound")

        self.metrics["returns_owned"] = sum(bool(item.returns_owned)
                                             for item in summaries.values())
        self.metrics["returns_alias"] = sum(len(item.returns_alias)
                                             for item in summaries.values())
        self.metrics["frees_parameter"] = sum(len(item.frees_param)
                                               for item in summaries.values())
        self.metrics["escapes_parameter"] = sum(len(item.escapes_param)
                                                 for item in summaries.values())
        self.metrics["stores_parameter_heap"] = sum(len(item.stores_param_heap)
                                                     for item in summaries.values())
        self.metrics["uses_parameter"] = sum(len(item.uses_param)
                                              for item in summaries.values())

        cpp_summaries = {key: _CppSummary() for key in units}
        for _iteration in range(self.MAX_ITERATIONS):
            cpp_changed = False
            for key in sorted(units):
                updated = self._summarize_cpp(
                    units[key], units, by_name, summaries, cpp_summaries)
                if updated.signature() != cpp_summaries[key].signature():
                    cpp_summaries[key] = updated
                    cpp_changed = True
            if not cpp_changed:
                break
        else:
            self.notes.append("C++ ownership summary reached defensive iteration bound")
        self.metrics["conditional_ownership_effects"] = sum(
            len(summary.may_reset_shared_param)
            + len(summary.may_invalidate_unique_container)
            for summary in cpp_summaries.values())

        findings: List[Dict[str, Any]] = []
        for key in sorted(units):
            findings.extend(self._scan(units[key], units, by_name, summaries))
            findings.extend(self._scan_cpp(
                units[key], units, by_name, summaries, cpp_summaries))
        deduped: Dict[Tuple[str, int, str, str], Dict[str, Any]] = {}
        for finding in findings:
            identity = (finding["file"], finding["line"], finding["cwe"],
                        str(finding.get("var", "")))
            deduped.setdefault(identity, finding)
        out = list(deduped.values())
        self.metrics["cross_tu_findings"] = len(out)
        return out

    def _resolve(self, caller: _Unit, callee: str,
                 by_name: Dict[str, List[str]], count: bool = True) -> List[str]:
        candidates = by_name.get(callee, [])
        local = [key for key in candidates if key.startswith(caller.file + "::")]
        if local:
            return local
        if count and len(candidates) > 1:
            self.metrics["ambiguous_calls"] += 1
            note = f"ambiguous ownership call {callee} from {caller.name}; effects joined"
            if note not in self.notes:
                self.notes.append(note)
        return candidates

    @staticmethod
    def _site_at(unit: _Unit, line: int, callee: str):
        bare = callee.split("::")[-1]
        return next((site for site in unit.fn.calls
                     if site.lineno == line and site.callee.split("::")[-1] == bare), None)

    def _summarize(self, unit: _Unit, units: Dict[str, _Unit],
                   by_name: Dict[str, List[str]],
                   summaries: Dict[str, _Summary]) -> _Summary:
        out = _Summary()
        local_owned: Dict[str, Tuple[str, List[Dict[str, Any]]]] = {}
        local_freed: Set[str] = set()
        statements = _statements(unit.fn)
        for line, statement in statements:
            assign = _ASSIGN_CALL.search(";" + statement)
            if assign:
                variable, function = assign.groups()
                if function in _ALLOCATORS:
                    flow = [_event(unit.file, line,
                                   f"{unit.name}: '{variable}' acquired by {function}()")]
                    local_owned[variable] = (_ALLOCATORS[function], flow)
                else:
                    site = self._site_at(unit, line, function)
                    args = list(site.args) if site else []
                    targets = self._resolve(unit, function, by_name)
                    kinds = {kind for target in targets
                             for kind in summaries[target].returns_owned}
                    if kinds and all(summaries[target].returns_owned for target in targets):
                        flow = next((summaries[target].return_flow for target in targets
                                     if summaries[target].return_flow), [])
                        local_owned[variable] = (sorted(kinds)[0], list(flow))
                    for target in targets:
                        for index in summaries[target].returns_alias:
                            if index < len(args) and _norm(args[index]) in unit.params:
                                out.returns_alias.add(unit.params.index(_norm(args[index])))
            new = _ASSIGN_NEW.search(";" + statement)
            if new:
                variable, array = new.groups()
                local_owned[variable] = (
                    "new[]" if array else "new",
                    [_event(unit.file, line, f"{unit.name}: '{variable}' acquired by new")])

            release = _direct_deallocation(statement)
            if release:
                variable, _kind, function = release
                local_freed.add(variable)
                if variable in unit.params:
                    index = unit.params.index(variable)
                    out.frees_param[index] = (
                        _kind, [_event(unit.file, line,
                                      f"{unit.name}: parameter '{variable}' released by {function}")])
                    out.consumes_param.add(index)

            for param_index, parameter in enumerate(unit.params):
                if _deref(parameter, statement):
                    out.uses_param.setdefault(param_index, [_event(
                        unit.file, line,
                        f"{unit.name}: parameter '{parameter}' dereferenced")])
                if re.search(rf"\b{_IDENT}\s*(?:->|\.)\s*{_IDENT}\s*=\s*{re.escape(parameter)}\b",
                             statement):
                    out.stores_param_heap.add(param_index)
                    out.escapes_param.add(param_index)
                assignment = re.search(
                    rf"\b({_IDENT})\s*=\s*&?\s*{re.escape(parameter)}\b", statement)
                if assignment and assignment.group(1) not in unit.locals \
                        and assignment.group(1) not in unit.params:
                    out.escapes_param.add(param_index)

            for site in [site for site in unit.fn.calls if site.lineno == line]:
                targets = self._resolve(unit, site.callee, by_name)
                if not targets:
                    continue
                args = list(site.args)
                for index, argument in enumerate(args):
                    normalized = _norm(argument)
                    if normalized not in unit.params:
                        continue
                    caller_index = unit.params.index(normalized)
                    target_summaries = [summaries[target] for target in targets]
                    if target_summaries and all(index in item.frees_param
                                                for item in target_summaries):
                        selected = target_summaries[0].frees_param[index]
                        out.frees_param[caller_index] = selected
                        out.consumes_param.add(caller_index)
                    if any(index in item.uses_param for item in target_summaries):
                        flow = next(item.uses_param[index] for item in target_summaries
                                    if index in item.uses_param)
                        out.uses_param.setdefault(caller_index, flow)
                    if any(index in item.escapes_param for item in target_summaries):
                        out.escapes_param.add(caller_index)
                    if any(index in item.stores_param_heap for item in target_summaries):
                        out.stores_param_heap.add(caller_index)

            returned = _RETURN.search(statement)
            if not returned:
                continue
            expression = returned.group(1).strip()
            normalized = _norm(expression)
            if normalized in unit.params:
                out.returns_alias.add(unit.params.index(normalized))
            stack = re.match(r"&\s*([A-Za-z_]\w*)", expression)
            if stack and stack.group(1) in unit.locals:
                out.returns_stack = [_event(
                    unit.file, line,
                    f"{unit.name}: address of local '{stack.group(1)}' escapes")]
            direct_call = re.match(r"(?:\([^)]*\)\s*)*([A-Za-z_]\w*)\s*\(", expression)
            direct_new = re.match(r"new\s+(?:[A-Za-z_]\w*(?:\s*<[^>]+>)?)\s*(\[)?",
                                  expression)
            if direct_new:
                kind = "new[]" if direct_new.group(1) else "new"
                out.returns_owned.add(kind)
                out.return_flow = [_event(
                    unit.file, line, f"{unit.name}: returns owned {kind} result")]
            if direct_call:
                function = direct_call.group(1)
                if function in _ALLOCATORS:
                    out.returns_owned.add(_ALLOCATORS[function])
                    out.return_flow = [_event(
                        unit.file, line, f"{unit.name}: returns owned {function}() result")]
                else:
                    for target in self._resolve(unit, function, by_name):
                        if summaries[target].returns_owned:
                            out.returns_owned.update(summaries[target].returns_owned)
                            out.return_flow = list(summaries[target].return_flow) + [_event(
                                unit.file, line, f"{unit.name}: forwards owned result")]
                        if summaries[target].returns_stack:
                            out.returns_stack = list(summaries[target].returns_stack)
            if normalized in local_owned and normalized not in local_freed:
                kind, flow = local_owned[normalized]
                out.returns_owned.add(kind)
                out.return_flow = list(flow) + [_event(
                    unit.file, line, f"{unit.name}: transfers ownership to caller")]
            if (normalized and normalized not in local_owned and normalized not in unit.locals
                    and normalized not in unit.params and direct_call is None
                    and direct_new is None):
                out.returns_borrowed = True
        return out

    @staticmethod
    def _top_level_matches(fn, pattern: re.Pattern):
        """Yield body matches not nested in a braced or single-statement branch."""
        for match in pattern.finditer(fn.body):
            prefix = fn.body[:match.start()]
            if prefix.count("{") != prefix.count("}"):
                continue
            boundary = max(prefix.rfind(";"), prefix.rfind("{"), prefix.rfind("}"))
            if re.search(r"\b(?:if|for|while|switch)\b", prefix[boundary + 1:]):
                continue
            line = fn.start_line + prefix.count("\n")
            yield match, line

    def _summarize_cpp(self, unit: _Unit, units: Dict[str, _Unit],
                       by_name: Dict[str, List[str]],
                       summaries: Dict[str, _Summary],
                       cpp_summaries: Dict[str, _CppSummary]) -> _CppSummary:
        out = _CppSummary()
        decls = getattr(unit.fn, "param_decls", {})

        for index, parameter in enumerate(unit.params):
            declaration = re.sub(r"\s+", "", decls.get(parameter, ""))
            is_mutable_ref = "&" in declaration and "const" not in declaration
            if "shared_ptr<" in declaration and is_mutable_ref:
                reset_pattern = re.compile(
                    rf"\b{re.escape(parameter)}\s*(?:\.\s*reset\s*\(\s*\)|"
                    rf"=\s*(?:nullptr|NULL|\{{\}}))")
                all_resets = list(reset_pattern.finditer(unit.fn.body))
                for _match, line in self._top_level_matches(unit.fn, reset_pattern):
                    out.resets_shared_param[index] = [_event(
                        unit.file, line,
                        f"{unit.name}: mutable shared_ptr parameter '{parameter}' reset")]
                    break
                if all_resets and index not in out.resets_shared_param:
                    match = all_resets[0]
                    line = unit.fn.start_line + unit.fn.body[:match.start()].count("\n")
                    out.may_reset_shared_param[index] = [_event(
                        unit.file, line,
                        f"{unit.name}: mutable shared_ptr parameter '{parameter}' may reset "
                        f"on a conditional path")]

            compact = declaration.replace("std::", "")
            is_unique_container = (
                any(f"{container}<unique_ptr<" in compact
                    for container in ("vector", "deque", "list"))
                and is_mutable_ref)
            if is_unique_container:
                clear_pattern = re.compile(
                    rf"\b{re.escape(parameter)}\s*(?:\.\s*clear\s*\(\s*\)|=\s*\{{\s*\}})")
                all_clears = list(clear_pattern.finditer(unit.fn.body))
                for _match, line in self._top_level_matches(unit.fn, clear_pattern):
                    out.invalidates_unique_container[index] = [_event(
                        unit.file, line,
                        f"{unit.name}: clears unique_ptr container parameter '{parameter}'")]
                    break
                if all_clears and index not in out.invalidates_unique_container:
                    match = all_clears[0]
                    line = unit.fn.start_line + unit.fn.body[:match.start()].count("\n")
                    out.may_invalidate_unique_container[index] = [_event(
                        unit.file, line,
                        f"{unit.name}: unique_ptr container parameter '{parameter}' may be "
                        f"cleared on a conditional path")]

            if "shared_ptr<" in declaration:
                returned_get = re.search(
                    rf"\breturn\s+{re.escape(parameter)}\s*\.\s*get\s*\(\s*\)",
                    unit.fn.body)
                if returned_get:
                    line = unit.fn.start_line + unit.fn.body[:returned_get.start()].count("\n")
                    out.returns_get_param[index] = [_event(
                        unit.file, line,
                        f"{unit.name}: returns raw borrow from shared_ptr parameter "
                        f"'{parameter}'")]

        # Preserve may-throw effects across translation units. Explicit throws in a
        # function containing a catch are left to the structured exception engine;
        # this ownership tier refuses to guess whether that catch rethrows.
        exceptional: List[Tuple[int, List[Dict[str, Any]]]] = []
        if "catch" not in unit.fn.body:
            thrown = re.search(r"\bthrow\b", unit.fn.body)
            if thrown:
                line = unit.fn.start_line + unit.fn.body[:thrown.start()].count("\n")
                exceptional.append((line, [_event(
                    unit.file, line, f"{unit.name}: exception thrown before return")]))
        for site in unit.fn.calls:
            for target in self._resolve(unit, site.callee, by_name, count=False):
                target_cpp = cpp_summaries[target]
                if target_cpp.may_throw:
                    exceptional.append((site.lineno, list(target_cpp.throw_flow) + [_event(
                        unit.file, site.lineno,
                        f"{unit.name}: calls throwing function '{site.callee}'")]))
        if exceptional:
            first_line, flow = min(exceptional, key=lambda item: item[0])
            out.may_throw = True
            out.throw_flow = flow
        else:
            first_line = None

        # A raw ownership parameter consumed only after an exceptional operation has
        # a path on which the caller's release() is never adopted or destroyed.
        if first_line is not None:
            for index, parameter in enumerate(unit.params):
                consume_lines: List[int] = []
                for line, statement in _statements(unit.fn):
                    direct = _direct_deallocation(statement)
                    if direct and direct[0] == parameter:
                        consume_lines.append(line)
                    if re.search(
                            rf"\b{_IDENT}\s*(?:->|\.)\s*{_IDENT}\s*=\s*"
                            rf"{re.escape(parameter)}\b", statement):
                        consume_lines.append(line)
                if consume_lines and first_line < min(consume_lines):
                    out.throw_before_consume[index] = list(out.throw_flow) + [_event(
                        unit.file, min(consume_lines),
                        f"{unit.name}: would adopt/release parameter '{parameter}' later")]

        # Propagate a callee's throw-before-consume contract through wrappers.
        for site in unit.fn.calls:
            targets = self._resolve(unit, site.callee, by_name, count=False)
            for target in targets:
                target_cpp = cpp_summaries[target]
                for callee_index, flow in target_cpp.throw_before_consume.items():
                    if callee_index >= len(site.args):
                        continue
                    argument = _norm(site.args[callee_index])
                    if argument in unit.params:
                        out.throw_before_consume[unit.params.index(argument)] = list(flow)

            # Propagate smart/container effects through cross-TU wrappers. A must
            # effect remains must only when every target has it and the wrapper call
            # itself is top-level; otherwise it is retained as a may effect.
            if not targets:
                continue
            target_cpp = [cpp_summaries[target] for target in targets]
            top_level = self._line_is_top_level(unit.fn, site.lineno)
            for callee_index, argument in enumerate(site.args):
                normalized = _norm(argument)
                if normalized not in unit.params:
                    continue
                caller_index = unit.params.index(normalized)
                any_reset = any(
                    callee_index in summary.resets_shared_param
                    or callee_index in summary.may_reset_shared_param
                    for summary in target_cpp)
                all_reset = all(
                    callee_index in summary.resets_shared_param
                    for summary in target_cpp)
                if any_reset:
                    flow = next(
                        (summary.resets_shared_param.get(callee_index)
                         or summary.may_reset_shared_param.get(callee_index))
                        for summary in target_cpp
                        if (callee_index in summary.resets_shared_param
                            or callee_index in summary.may_reset_shared_param))
                    wrapped = list(flow) + [_event(
                        unit.file, site.lineno,
                        f"{unit.name}: forwards shared_ptr ownership effect")]
                    if all_reset and top_level:
                        out.resets_shared_param[caller_index] = wrapped
                    else:
                        out.may_reset_shared_param[caller_index] = wrapped

                any_clear = any(
                    callee_index in summary.invalidates_unique_container
                    or callee_index in summary.may_invalidate_unique_container
                    for summary in target_cpp)
                all_clear = all(
                    callee_index in summary.invalidates_unique_container
                    for summary in target_cpp)
                if any_clear:
                    flow = next(
                        (summary.invalidates_unique_container.get(callee_index)
                         or summary.may_invalidate_unique_container.get(callee_index))
                        for summary in target_cpp
                        if (callee_index in summary.invalidates_unique_container
                            or callee_index in summary.may_invalidate_unique_container))
                    wrapped = list(flow) + [_event(
                        unit.file, site.lineno,
                        f"{unit.name}: forwards container invalidation effect")]
                    if all_clear and top_level:
                        out.invalidates_unique_container[caller_index] = wrapped
                    else:
                        out.may_invalidate_unique_container[caller_index] = wrapped
        return out

    @staticmethod
    def _line_is_top_level(fn, absolute_line: int) -> bool:
        relative = max(0, absolute_line - fn.start_line)
        lines = fn.body.splitlines(keepends=True)
        prefix = "".join(lines[:relative])
        if prefix.count("{") != prefix.count("}"):
            return False
        current = lines[relative] if relative < len(lines) else ""
        return not bool(re.search(r"\b(?:if|for|while|switch)\b.*\b[A-Za-z_]\w*\s*\(",
                                  current))

    @staticmethod
    def _guard_proves_nonnull(fn, variable: str, absolute_line: int) -> bool:
        """Lexical proof for positive scopes and dominating failure-exit guards."""
        escaped = re.escape(variable)
        relative = max(0, absolute_line - fn.start_line)
        target_offset = sum(len(line) for line in fn.body.splitlines(keepends=True)[:relative])
        positive = re.compile(
            rf"\bif\s*\(\s*(?:{escaped}\b(?:\s*!=\s*(?:nullptr|NULL))?|"
            rf"(?:nullptr|NULL)\s*!=\s*{escaped}\b)\s*\)\s*\{{")
        for match in positive.finditer(fn.body):
            depth = 0
            end = match.end() - 1
            while end < len(fn.body):
                if fn.body[end] == "{":
                    depth += 1
                elif fn.body[end] == "}":
                    depth -= 1
                    if depth == 0:
                        break
                end += 1
            if match.end() <= target_offset <= end:
                return True
        prefix = fn.body[:target_offset]
        failure_exit = re.compile(
            rf"\bif\s*\(\s*(?:!\s*{escaped}\b|{escaped}\s*==\s*(?:nullptr|NULL))"
            rf"\s*\)\s*(?:\{{\s*)?(?:return\b|throw\b|continue\b|break\b)")
        return any(True for _match in failure_exit.finditer(prefix))

    def _scan_cpp(self, unit: _Unit, units: Dict[str, _Unit],
                  by_name: Dict[str, List[str]],
                  summaries: Dict[str, _Summary],
                  cpp_summaries: Dict[str, _CppSummary]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        empty_shared: Dict[str, List[Dict[str, Any]]] = {}
        maybe_empty_shared: Dict[str, List[Dict[str, Any]]] = {}
        dangling_borrows: Dict[str, List[Dict[str, Any]]] = {}
        invalid_container_aliases: Dict[
            str, Tuple[str, List[Dict[str, Any]], bool]] = {}

        shared_names = set(re.findall(
            r"\bstd\s*::\s*shared_ptr\s*<[^;{}]+?>\s*([A-Za-z_]\w*)\b",
            unit.fn.body))
        shared_names.update(re.findall(
            r"\bauto\s+([A-Za-z_]\w*)\s*=\s*std\s*::\s*make_shared\s*<",
            unit.fn.body))
        container_names = set(re.findall(
            r"\bstd\s*::\s*(?:vector|deque|list)\s*<\s*std\s*::\s*unique_ptr\s*<"
            r"[^;{}]+?>\s*>\s*([A-Za-z_]\w*)\b", unit.fn.body))
        for parameter, declaration in getattr(unit.fn, "param_decls", {}).items():
            compact = re.sub(r"\s+", "", declaration).replace("std::", "")
            if "shared_ptr<" in compact:
                shared_names.add(parameter)
            if any(f"{container}<unique_ptr<" in compact
                   for container in ("vector", "deque", "list")):
                container_names.add(parameter)

        for line, statement in _statements(unit.fn):
            # Reinitialization proves a previously reset shared_ptr usable again.
            for variable in list(empty_shared):
                if (re.search(rf"\b{re.escape(variable)}\s*=\s*std\s*::\s*make_shared\b",
                              statement)
                        or re.search(rf"\b{re.escape(variable)}\s*\.\s*reset\s*\([^)]",
                                     statement)):
                    empty_shared.pop(variable, None)
                    maybe_empty_shared.pop(variable, None)
            for variable in list(maybe_empty_shared):
                if (re.search(rf"\b{re.escape(variable)}\s*=\s*std\s*::\s*make_shared\b",
                              statement)
                        or re.search(rf"\b{re.escape(variable)}\s*\.\s*reset\s*\([^)]",
                                     statement)):
                    maybe_empty_shared.pop(variable, None)

            alias = re.search(
                r"(?:\bauto\b|[A-Za-z_]\w*(?:\s*[*&])+)\s+([A-Za-z_]\w*)\s*=\s*"
                r"([A-Za-z_]\w*)\s*\[[^\]]+\]\s*\.\s*get\s*\(\s*\)",
                statement)
            if alias and alias.group(2) in container_names:
                invalid_container_aliases[alias.group(1)] = (alias.group(2), [], False)

            for site in [item for item in unit.fn.calls if item.lineno == line]:
                targets = self._resolve(unit, site.callee, by_name)
                if not targets:
                    continue
                target_cpp = [cpp_summaries[target] for target in targets]
                result = site.result

                # A raw get() borrow returned from a temporary shared_ptr expires at
                # the end of the call's full expression.
                if result:
                    for summary in target_cpp:
                        for index, flow in summary.returns_get_param.items():
                            if index < len(site.args) and re.search(
                                    r"\b(?:std\s*::\s*)?make_shared\s*<", site.args[index]):
                                dangling_borrows[result] = list(flow) + [_event(
                                    unit.file, line,
                                    f"{unit.name}: temporary shared_ptr dies after call; "
                                    f"raw result '{result}' dangles")]

                for index, argument in enumerate(site.args):
                    name = _norm(argument)
                    if name in shared_names and target_cpp and all(
                            index in summary.resets_shared_param for summary in target_cpp):
                        flow = next(summary.resets_shared_param[index]
                                    for summary in target_cpp
                                    if index in summary.resets_shared_param)
                        empty_shared[name] = list(flow)
                        maybe_empty_shared.pop(name, None)
                    elif name in shared_names and any(
                            index in summary.resets_shared_param
                            or index in summary.may_reset_shared_param
                            for summary in target_cpp):
                        flow = next(
                            (summary.resets_shared_param.get(index)
                             or summary.may_reset_shared_param.get(index))
                            for summary in target_cpp
                            if (index in summary.resets_shared_param
                                or index in summary.may_reset_shared_param))
                        maybe_empty_shared[name] = list(flow)

                    must_clear = (name in container_names and target_cpp and all(
                        index in summary.invalidates_unique_container
                        for summary in target_cpp))
                    may_clear = (name in container_names and any(
                        index in summary.invalidates_unique_container
                        or index in summary.may_invalidate_unique_container
                        for summary in target_cpp))
                    if may_clear:
                        flow = next(
                            (summary.invalidates_unique_container.get(index)
                             or summary.may_invalidate_unique_container.get(index))
                            for summary in target_cpp
                            if (index in summary.invalidates_unique_container
                                or index in summary.may_invalidate_unique_container))
                        for raw, (container, _old_flow, _old_possible) in list(
                                invalid_container_aliases.items()):
                            if container == name:
                                invalid_container_aliases[raw] = (
                                    container, list(flow) + [_event(
                                        unit.file, line,
                                        f"{unit.name}: cross-TU call "
                                        f"{'invalidates' if must_clear else 'may invalidate'} "
                                        f"aliases into '{name}'")], not must_clear)

                    if ".release" in argument:
                        for summary in target_cpp:
                            if index in summary.throw_before_consume:
                                owner_match = re.search(r"\b([A-Za-z_]\w*)\s*\.\s*release", argument)
                                owner = owner_match.group(1) if owner_match else name
                                flow = [_event(
                                    unit.file, line,
                                    f"{unit.name}: '{owner}.release()' abandons RAII before call")]
                                flow += summary.throw_before_consume[index]
                                self._emit_cpp_cross_tu(
                                    findings, unit, line, "CWE-401",
                                    "exception-ownership-leak", owner, flow,
                                    "exception_transfer_leak")

            for variable, flow in list(empty_shared.items()):
                if _deref(variable, statement):
                    if self._guard_proves_nonnull(unit.fn, variable, line):
                        self.metrics["guarded_effect_suppressions"] += 1
                        continue
                    self._emit_cpp_cross_tu(
                        findings, unit, line, "CWE-476", "cross-tu-reset-null-deref",
                        variable, flow + [_event(
                            unit.file, line,
                            f"{unit.name}: reset shared_ptr '{variable}' dereferenced")],
                        "shared_ref_resets")
                    empty_shared.pop(variable, None)
            for variable, flow in list(maybe_empty_shared.items()):
                if _deref(variable, statement):
                    if self._guard_proves_nonnull(unit.fn, variable, line):
                        self.metrics["guarded_effect_suppressions"] += 1
                        continue
                    self._emit_cpp_cross_tu(
                        findings, unit, line, "CWE-476",
                        "possible-cross-tu-reset-null-deref", variable,
                        flow + [_event(
                            unit.file, line,
                            f"{unit.name}: possibly-reset shared_ptr '{variable}' "
                            f"dereferenced without a dominating guard")],
                        "shared_ref_resets")
                    maybe_empty_shared.pop(variable, None)
            for raw, flow in list(dangling_borrows.items()):
                if _deref(raw, statement):
                    self._emit_cpp_cross_tu(
                        findings, unit, line, "CWE-416", "dangling-shared-borrow",
                        raw, flow + [_event(
                            unit.file, line,
                            f"{unit.name}: expired shared_ptr borrow '{raw}' dereferenced")],
                        "dangling_shared_borrow")
                    dangling_borrows.pop(raw, None)
            for raw, (_container, flow, possible) in list(
                    invalid_container_aliases.items()):
                if flow and _deref(raw, statement):
                    self._emit_cpp_cross_tu(
                        findings, unit, line, "CWE-416",
                        ("possible-stl-container-alias-invalidated" if possible
                         else "stl-container-alias-invalidated"),
                        raw, flow + [_event(
                            unit.file, line,
                            f"{unit.name}: invalidated container alias '{raw}' dereferenced")],
                        "container_invalidations")
                    invalid_container_aliases.pop(raw, None)

        # Validate smart-pointer custom deleters against allocation contracts.
        custom_owner = re.compile(
            r"\bstd\s*::\s*(?:shared_ptr|unique_ptr)\s*<[^;{}]+?>\s*"
            r"([A-Za-z_]\w*)\s*[({]\s*(.+)\s*,\s*&?([A-Za-z_]\w*)\s*[)}]\s*$")
        for line, statement in _statements(unit.fn):
            match = custom_owner.search(statement)
            if not match:
                continue
            variable, allocation, deleter = match.groups()
            allocation = allocation.strip()
            allocation_kind: Optional[str] = None
            allocation_flow: List[Dict[str, Any]] = []
            if re.match(r"new\s+", allocation):
                allocation_kind = "new[]" if re.match(r"new\s+[^\[]+\[", allocation) else "new"
                allocation_flow = [_event(
                    unit.file, line, f"{unit.name}: '{variable}' adopts {allocation_kind} object")]
            elif re.match(r"(?:std\s*::\s*)?(?:malloc|calloc|realloc)\s*\(", allocation):
                allocation_kind = "heap"
                allocation_flow = [_event(
                    unit.file, line, f"{unit.name}: '{variable}' adopts C heap object")]
            else:
                factory = re.match(r"([A-Za-z_]\w*)\s*\(", allocation)
                if factory:
                    factory_targets = self._resolve(unit, factory.group(1), by_name)
                    kinds = {kind for target in factory_targets
                             for kind in summaries[target].returns_owned}
                    if len(kinds) == 1:
                        allocation_kind = next(iter(kinds))
                        allocation_flow = next((list(summaries[target].return_flow)
                                                for target in factory_targets
                                                if summaries[target].return_flow), [])
            deleter_targets = self._resolve(unit, deleter, by_name)
            release_kinds = {
                summaries[target].frees_param[0][0]
                for target in deleter_targets if 0 in summaries[target].frees_param}
            if allocation_kind and len(release_kinds) == 1:
                release_kind = next(iter(release_kinds))
                if release_kind != allocation_kind:
                    release_flow = next((summaries[target].frees_param[0][1]
                                         for target in deleter_targets
                                         if 0 in summaries[target].frees_param), [])
                    self._emit_cpp_cross_tu(
                        findings, unit, line, "CWE-762", "custom-deleter-mismatch",
                        variable, allocation_flow + list(release_flow),
                        "custom_deleter_mismatch")
        return findings

    def _emit_cpp_cross_tu(self, out: List[Dict[str, Any]], unit: _Unit, line: int,
                           cwe: str, category: str, variable: str,
                           flow: List[Dict[str, Any]], metric: str) -> None:
        if len({os.path.abspath(str(step["file"])) for step in flow}) < 2:
            return
        descriptions = {
            "cross-tu-reset-null-deref":
                f"shared_ptr '{variable}' is reset through a cross-TU mutable reference "
                f"and then dereferenced.",
            "possible-cross-tu-reset-null-deref":
                f"shared_ptr '{variable}' may be reset through a cross-TU conditional "
                f"effect and is dereferenced without a dominating non-null guard.",
            "dangling-shared-borrow":
                f"Raw pointer '{variable}' outlives the temporary shared_ptr control block.",
            "stl-container-alias-invalidated":
                f"Raw alias '{variable}' is used after a cross-TU unique_ptr container clear.",
            "possible-stl-container-alias-invalidated":
                f"Raw alias '{variable}' may be used after a conditional cross-TU "
                f"unique_ptr container clear.",
            "custom-deleter-mismatch":
                f"Smart pointer '{variable}' uses a deleter incompatible with its allocator.",
            "exception-ownership-leak":
                f"Ownership released from '{variable}' leaks if the cross-TU callee throws "
                f"before consuming it.",
        }
        self.metrics[metric] += 1
        out.append({
            "file": unit.file, "line": line, "rule_id": cwe,
            "standard": "CWE", "severity": "Required", "cwe": cwe,
            "engine": "project-ownership", "finding_type": "security",
            "security_category": category, "var": variable,
            "description": descriptions[category], "flow": flow,
            "flow_text": " -> ".join(
                f"{os.path.basename(str(step['file']))}:L{step['line']}: {step['desc']}"
                for step in flow),
            "analysis_scope": "cross-tu-cpp-ownership",
        })

    def _scan(self, unit: _Unit, units: Dict[str, _Unit],
              by_name: Dict[str, List[str]],
              summaries: Dict[str, _Summary]) -> List[Dict[str, Any]]:
        objects: Dict[str, _Object] = {}
        findings: List[Dict[str, Any]] = []
        for line, statement in _statements(unit.fn):
            assign = _ASSIGN_CALL.search(";" + statement)
            assigned_variable = assign.group(1) if assign else None
            assigned_call = assign.group(2) if assign else None
            if assign and assigned_call in _ALLOCATORS:
                objects[assigned_variable] = _Object(
                    _ALLOCATORS[assigned_call], [_event(
                        unit.file, line,
                        f"{unit.name}: '{assigned_variable}' acquired by {assigned_call}()")])
            new = _ASSIGN_NEW.search(";" + statement)
            if new:
                variable, array = new.groups()
                objects[variable] = _Object(
                    "new[]" if array else "new",
                    [_event(unit.file, line,
                            f"{unit.name}: '{variable}' acquired by new")])

            sites = [site for site in unit.fn.calls if site.lineno == line]
            for site in sites:
                targets = self._resolve(unit, site.callee, by_name)
                if not targets:
                    if site.callee in _ALLOCATORS or site.callee in _DEALLOCATORS:
                        continue
                    for argument in site.args:
                        name = _norm(argument)
                        if name in objects and objects[name].state == "owned":
                            objects[name].state = "unknown"
                    continue
                target_summaries = [summaries[target] for target in targets]
                result_variable = site.result
                if (result_variable is None and assigned_call is not None
                        and site.callee.split("::")[-1] == assigned_call):
                    result_variable = assigned_variable
                if result_variable:
                    if target_summaries and all(item.returns_owned for item in target_summaries):
                        kinds = {kind for item in target_summaries for kind in item.returns_owned}
                        flow = next((item.return_flow for item in target_summaries
                                     if item.return_flow), [])
                        objects[result_variable] = _Object(sorted(kinds)[0], list(flow))
                    elif any(item.returns_stack for item in target_summaries):
                        flow = next(item.returns_stack for item in target_summaries
                                    if item.returns_stack)
                        objects[result_variable] = _Object("stack", list(flow), "invalid-stack")
                        self._emit_cross_tu(
                            findings, unit, line, "CWE-562", "escaped-stack-address",
                            result_variable, list(flow) + [_event(
                                unit.file, line,
                                f"{unit.name}: receives pointer to expired stack object")])
                    else:
                        for item in target_summaries:
                            for index in item.returns_alias:
                                if index < len(site.args):
                                    source = _norm(site.args[index])
                                    if source in objects:
                                        objects[result_variable] = objects[source]

                for index, argument in enumerate(site.args):
                    name = _norm(argument)
                    if name not in objects:
                        continue
                    obj = objects[name]
                    for summary in target_summaries:
                        if index in summary.uses_param and obj.state in {"freed", "invalid-stack"}:
                            self._emit_cross_tu(
                                findings, unit, line,
                                "CWE-416" if obj.state == "freed" else "CWE-562",
                                "use-after-free" if obj.state == "freed" else "escaped-stack-address",
                                name, obj.flow + ([obj.free_event] if obj.free_event else [])
                                + summary.uses_param[index])
                    if target_summaries and all(index in item.frees_param
                                                for item in target_summaries):
                        release_kind, release_flow = target_summaries[0].frees_param[index]
                        if obj.state == "freed":
                            self._emit_cross_tu(
                                findings, unit, line, "CWE-415", "double-free", name,
                                obj.flow + ([obj.free_event] if obj.free_event else [])
                                + release_flow)
                        elif obj.state == "owned":
                            if obj.kind != release_kind:
                                self._emit_cross_tu(
                                    findings, unit, line, "CWE-762", "mismatched-release",
                                    name, obj.flow + release_flow)
                            obj.state = "freed"
                            obj.free_event = release_flow[-1]
                    if any(index in item.escapes_param for item in target_summaries):
                        obj.state = "escaped"

            release = _direct_deallocation(statement)
            if release:
                name, release_kind, function = release
                obj = objects.get(name)
                if obj:
                    release_event = _event(
                        unit.file, line, f"{unit.name}: '{name}' released by {function}")
                    if obj.state == "freed":
                        self._emit_cross_tu(
                            findings, unit, line, "CWE-415", "double-free", name,
                            obj.flow + ([obj.free_event] if obj.free_event else [])
                            + [release_event])
                    elif obj.state == "owned":
                        if obj.kind != release_kind:
                            self._emit_cross_tu(
                                findings, unit, line, "CWE-762", "mismatched-release",
                                name, obj.flow + [release_event])
                        obj.state = "freed"
                        obj.free_event = release_event

            for name, obj in list(objects.items()):
                if assigned_variable == name or release and release[0] == name:
                    continue
                if _deref(name, statement) and obj.state in {"freed", "invalid-stack"}:
                    sink = _event(unit.file, line,
                                  f"{unit.name}: '{name}' dereferenced after lifetime ended")
                    self._emit_cross_tu(
                        findings, unit, line,
                        "CWE-416" if obj.state == "freed" else "CWE-562",
                        "use-after-free" if obj.state == "freed" else "escaped-stack-address",
                        name, obj.flow + ([obj.free_event] if obj.free_event else []) + [sink])

            returned = _RETURN.search(statement)
            if returned:
                for name, obj in objects.items():
                    if re.search(rf"\b{re.escape(name)}\b", returned.group(1)):
                        obj.state = "escaped"
            for name, obj in objects.items():
                if obj.state != "owned":
                    continue
                if re.search(rf"\b{_IDENT}\s*(?:->|\.)\s*{_IDENT}\s*=\s*{re.escape(name)}\b",
                             statement):
                    obj.state = "escaped"
                assignment_escape = re.search(
                    rf"\b({_IDENT})\s*=\s*&?\s*{re.escape(name)}\b", statement)
                if assignment_escape and assignment_escape.group(1) not in unit.locals:
                    obj.state = "escaped"

        for name, obj in objects.items():
            if obj.state != "owned":
                continue
            sink = _event(unit.file, unit.fn.start_line,
                          f"{unit.name}: owned '{name}' reaches function exit unreleased")
            self._emit_cross_tu(
                findings, unit, unit.fn.start_line, "CWE-401", "resource-leak",
                name, obj.flow + [sink])
        return findings

    def _emit_cross_tu(self, out: List[Dict[str, Any]], unit: _Unit, line: int,
                       cwe: str, category: str, variable: str,
                       flow: List[Optional[Dict[str, Any]]]) -> None:
        clean_flow = [step for step in flow if step]
        if len({os.path.abspath(str(step["file"])) for step in clean_flow}) < 2:
            return
        descriptions = {
            "CWE-416": f"Owned object '{variable}' is used after a cross-TU release.",
            "CWE-415": f"Owned object '{variable}' is released more than once across calls.",
            "CWE-401": f"Ownership of '{variable}' crosses a TU boundary and is lost at exit.",
            "CWE-762": f"Object '{variable}' is released by an incompatible deallocator.",
            "CWE-562": f"Pointer '{variable}' refers to stack storage whose lifetime ended.",
        }
        metric = {
            "CWE-416": "use_after_free", "CWE-415": "double_free",
            "CWE-401": "resource_leak", "CWE-762": "mismatched_release",
            "CWE-562": "escaped_stack",
        }[cwe]
        self.metrics[metric] += 1
        out.append({
            "file": unit.file, "line": line, "rule_id": cwe,
            "standard": "CWE", "severity": "Required", "cwe": cwe,
            "engine": "project-ownership", "finding_type": "security",
            "security_category": category, "var": variable,
            "description": descriptions[cwe], "flow": clean_flow,
            "flow_text": " -> ".join(
                f"{os.path.basename(str(step['file']))}:L{step['line']}: {step['desc']}"
                for step in clean_flow),
            "analysis_scope": "cross-tu-ownership",
        })


__all__ = ["ProjectOwnershipLinker"]
