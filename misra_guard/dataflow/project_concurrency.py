"""Whole-project lock, thread-entry, and shared-memory race analysis."""
from __future__ import annotations

import os
import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from misra_guard.dataflow.callgraph import CallGraph
from misra_guard.dataflow.concurrency import _LOCKERS, _UNLOCKERS, _call_arg, _norm


_CALL_NAME = re.compile(r"\b([A-Za-z_]\w*)\s*\(")
_IDENT = re.compile(r"^[A-Za-z_]\w*$")


@dataclass
class _Unit:
    key: str
    name: str
    file: str
    fn: Any
    params: List[str]
    locals: Set[str]
    static_globals: Set[str]
    known_globals: Set[str]
    atomic_globals: Set[str]
    heap_locals: Set[str]


@dataclass
class _Summary:
    acquired: Set[str] = field(default_factory=set)
    released: Set[str] = field(default_factory=set)
    orders: Dict[Tuple[str, str], List[Dict[str, Any]]] = field(default_factory=dict)
    doubles: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = field(default_factory=list)

    def signature(self):
        return (frozenset(self.acquired), frozenset(self.released),
                frozenset(self.orders),
                frozenset((token, first.get("file"), first.get("line"),
                           second.get("file"), second.get("line"))
                          for token, first, second in self.doubles))


@dataclass(frozen=True)
class _MemoryAccess:
    token: str
    mode: str
    file: str
    line: int
    function: str
    locks: frozenset
    atomic: bool = False
    schedule_line: int = 0

    def translated(self, translate, schedule_line: int,
                   inherited_locks: Set[str]) -> "_MemoryAccess":
        return _MemoryAccess(
            translate(self.token), self.mode, self.file, self.line, self.function,
            frozenset(inherited_locks | {translate(lock) for lock in self.locks}),
            self.atomic, schedule_line)


@dataclass
class _AccessSummary:
    accesses: List[_MemoryAccess] = field(default_factory=list)

    def signature(self):
        return frozenset(self.accesses)


@dataclass(frozen=True)
class _Spawn:
    creator: str
    handler: str
    line: int
    end_line: Optional[int]
    thread: str
    argument: str = ""


@dataclass(frozen=True)
class _SyncEvent:
    token: str
    kind: str
    file: str
    line: int
    function: str
    schedule_line: int

    def translated(self, translate, schedule_line: int) -> "_SyncEvent":
        return _SyncEvent(translate(self.token), self.kind, self.file, self.line,
                          self.function, schedule_line)


@dataclass
class _SyncSummary:
    events: List[_SyncEvent] = field(default_factory=list)

    def signature(self):
        return frozenset(self.events)


def _static_globals(source: str) -> Set[str]:
    out: Set[str] = set()
    depth = 0
    for line in source.splitlines():
        if depth == 0:
            match = re.match(
                r"\s*static\s+(?!.*\()(?:(?:const|volatile)\s+)*"
                r"(?:struct\s+)?[A-Za-z_]\w*(?:\s*[*&])?\s+([A-Za-z_]\w*)\b", line)
            if match:
                out.add(match.group(1))
        depth += line.count("{") - line.count("}")
    return out


def _global_variables(source: str) -> Dict[str, Tuple[bool, bool]]:
    """Return file-scope variable -> (internal linkage, atomic storage).

    Only ordinary one-declarator declarations are accepted. Function prototypes
    and typedefs are deliberately not guessed into the shared-object universe.
    """
    out: Dict[str, Tuple[bool, bool]] = {}
    depth = 0
    for raw in source.splitlines():
        line = re.sub(r"//.*$", "", raw).strip()
        if depth == 0 and line.endswith(";") and "typedef" not in line:
            prefix = line[:-1].strip()
            if "(" not in prefix and not re.match(r"^(?:using|return)\b", prefix):
                match = re.search(
                    r"\b([A-Za-z_]\w*)\s*(?:=\s*[^;]*|\{[^;]*\})?$", prefix)
                if match:
                    name = match.group(1)
                    declaration = prefix[:match.start(1)]
                    if declaration.strip() and not declaration.rstrip().endswith((".", "->")):
                        is_static = bool(re.search(r"\bstatic\b", declaration))
                        is_atomic = bool(re.search(
                            r"\b(?:_Atomic|atomic_[A-Za-z_]\w*)\b|\b(?:std::)?atomic\s*<",
                            declaration))
                        out[name] = (is_static, is_atomic)
        depth += raw.count("{") - raw.count("}")
    return out


def _local_names(body: str) -> Set[str]:
    return set(re.findall(
        r"(?:^|[;{}])\s*(?:(?:const|volatile|static)\s+)*"
        r"(?:struct\s+)?[A-Za-z_]\w*(?:\s*[*&])?\s+([A-Za-z_]\w*)\s*(?:[;=])",
        body, re.M))


def _local_heap_names(body: str) -> Set[str]:
    """Allocation-backed locals whose pointee fields can escape to a thread."""
    out = set()
    allocation = re.compile(
        r"(?:^|[;{}])\s*(?:auto|[A-Za-z_:][\w:<>, ]*)\s*\*?\s*"
        r"([A-Za-z_]\w*)\s*=\s*(?:new\b|(?:std\s*::\s*)?"
        r"(?:malloc|calloc|realloc|make_shared|make_unique)\s*[<(])", re.M)
    for match in allocation.finditer(body):
        out.add(match.group(1))
    return out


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


class ProjectConcurrencyLinker:
    MAX_ITERATIONS = 64

    def __init__(self):
        self.metrics: Dict[str, int] = {
            "files_analyzed": 0, "functions": 0, "call_edges": 0,
            "summary_iterations": 0, "lock_order_edges": 0,
            "cross_tu_inversions": 0, "interproc_double_locks": 0,
            "ambiguous_calls": 0,
            "thread_entries": 0, "thread_spawns": 0, "joins": 0,
            "shared_accesses": 0, "atomic_accesses": 0,
            "happens_before_edges": 0, "data_races": 0,
            "cross_tu_data_races": 0,
            "double_fetches": 0, "cross_tu_double_fetches": 0,
            "condition_waits": 0, "condition_protocol_defects": 0,
            "atomic_releases": 0, "atomic_acquires": 0,
            "atomic_happens_before_edges": 0,
            "wrapper_thread_spawns": 0, "thread_escape_edges": 0,
            "heap_shared_accesses": 0, "atomic_fences": 0,
            "fence_happens_before_edges": 0,
        }
        self.notes: List[str] = []

    def run_project(self, filepaths: Iterable[str]) -> List[Dict[str, Any]]:
        units: Dict[str, _Unit] = {}
        by_name: Dict[str, List[str]] = {}
        documents: Dict[str, str] = {}
        for filepath in sorted({os.path.abspath(path) for path in filepaths}):
            try:
                source = open(filepath, encoding="utf-8", errors="ignore").read()
            except OSError:
                continue
            documents[filepath] = source
        declarations = {path: _global_variables(source)
                        for path, source in documents.items()}
        external_globals = {
            name for variables in declarations.values()
            for name, (is_static, _is_atomic) in variables.items() if not is_static}
        external_atomics = {
            name for variables in declarations.values()
            for name, (is_static, is_atomic) in variables.items()
            if not is_static and is_atomic}
        for filepath, source in documents.items():
            graph = CallGraph.from_source(source)
            static_globals = _static_globals(source)
            self.metrics["files_analyzed"] += 1
            for name, fn in graph.functions.items():
                key = f"{filepath}::{name}"
                local_declarations = declarations.get(filepath, {})
                known_globals = external_globals | set(local_declarations)
                atomic_globals = external_atomics | {
                    variable for variable, (_is_static, is_atomic)
                    in local_declarations.items() if is_atomic}
                unit = _Unit(key, name, filepath, fn, list(fn.params),
                             _local_names(fn.body), static_globals,
                             known_globals, atomic_globals,
                             _local_heap_names(fn.body))
                units[key] = unit
                by_name.setdefault(name, []).append(key)
        self.metrics["functions"] = len(units)
        self.metrics["call_edges"] = sum(
            1 for unit in units.values() for site in unit.fn.calls
            if site.callee in by_name)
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
            self.notes.append("lock summary fixpoint reached defensive iteration bound")

        all_orders: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        doubles = []
        for summary in summaries.values():
            for edge, provenance in summary.orders.items():
                all_orders.setdefault(edge, provenance)
            doubles.extend(summary.doubles)
        self.metrics["lock_order_edges"] = len(all_orders)

        findings: List[Dict[str, Any]] = []
        reported = set()
        for (left, right), first_flow in sorted(all_orders.items()):
            if left == right or (right, left) not in all_orders:
                continue
            pair = tuple(sorted((left, right)))
            if pair in reported:
                continue
            reported.add(pair)
            reverse_flow = all_orders[(right, left)]
            cross_tu = {step["file"] for step in first_flow + reverse_flow}
            if len(cross_tu) > 1:
                self.metrics["cross_tu_inversions"] += 1
            sink = reverse_flow[-1]
            findings.append(self._finding(
                sink["file"], sink["line"], "CWE-833", "project-lock-order",
                f"Project lock-order inversion: '{left}' precedes '{right}' on one "
                f"call path, while '{right}' precedes '{left}' on another. This "
                f"{'cross-TU ' if len(cross_tu) > 1 else ''}ABBA cycle can deadlock.",
                first_flow + reverse_flow))

        seen_double = set()
        for token, first, second in doubles:
            identity = (token, first["file"], first["line"], second["file"], second["line"])
            if identity in seen_double:
                continue
            seen_double.add(identity)
            self.metrics["interproc_double_locks"] += 1
            findings.append(self._finding(
                second["file"], second["line"], "CWE-667", "project-double-lock",
                f"Lock '{token}' is acquired while already held across a function "
                "summary edge; a non-recursive mutex can self-deadlock.", [first, second]))
        findings.extend(self._condition_findings(units))
        findings.extend(self._analyze_data_races(units, by_name, summaries))
        return findings

    def _resolve(self, caller: _Unit, callee: str,
                 by_name: Dict[str, List[str]]) -> List[str]:
        candidates = by_name.get(callee, [])
        local = [key for key in candidates if key.startswith(caller.file + "::")]
        if local:
            return local
        if len(candidates) > 1:
            self.metrics["ambiguous_calls"] += 1
            self.notes.append(f"ambiguous call {callee} from {caller.name}; all targets joined")
        return candidates

    def _token(self, unit: _Unit, expression: str) -> str:
        normalized = _norm(expression)
        member = re.fullmatch(r"([A-Za-z_]\w*)(?:->|\.)([A-Za-z_]\w*)", normalized)
        base = member.group(1) if member else normalized
        suffix = "." + member.group(2) if member else ""
        if base in unit.params:
            return f"param:{unit.params.index(base)}{suffix}"
        if base in unit.locals:
            return f"local:{unit.key}:{base}{suffix}"
        if base in unit.static_globals:
            return f"static:{unit.file}:{base}{suffix}"
        return f"global:{base}{suffix}"

    def _translate(self, token: str, caller: _Unit, args: List[str]) -> str:
        if not token.startswith("param:"):
            return token
        match = re.match(r"param:(\d+)(.*)$", token)
        if not match:
            return token
        index = int(match.group(1))
        suffix = match.group(2)
        return (self._token(caller, args[index]) + suffix
                if index < len(args) else token)


    def _summarize(self, unit: _Unit, units: Dict[str, _Unit],
                   by_name: Dict[str, List[str]], summaries: Dict[str, _Summary]) -> _Summary:
        held: Dict[str, Dict[str, Any]] = {}
        released: Set[str] = set()
        orders: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
        doubles: List[Tuple[str, Dict[str, Any], Dict[str, Any]]] = []

        def acquire(token: str, event: Dict[str, Any]) -> None:
            if token in held:
                doubles.append((token, held[token], event))
                return
            for prior, prior_event in held.items():
                if prior != token:
                    orders.setdefault((prior, token), [prior_event, event])
            held[token] = event

        for line, statement in _statements(unit.fn):
            operations: List[Tuple[int, str, str, List[str]]] = []
            for name in _LOCKERS | _UNLOCKERS:
                argument = _call_arg(statement, name, 0)
                if argument is not None:
                    position = statement.find(name)
                    operations.append((position, "lock" if name in _LOCKERS else "unlock",
                                       name, [argument]))
            for match in _CALL_NAME.finditer(statement):
                name = match.group(1)
                if name in _LOCKERS or name in _UNLOCKERS:
                    continue
                site = next((site for site in unit.fn.calls
                             if site.callee.split("::")[-1] == name and site.lineno == line), None)
                if site is not None:
                    operations.append((match.start(), "call", site.callee, list(site.args)))
            for _position, kind, name, args in sorted(operations):
                event = {"file": unit.file, "line": line,
                         "desc": f"{unit.name}: {name}({', '.join(args)})"}
                if kind == "lock":
                    acquire(self._token(unit, args[0]), event)
                elif kind == "unlock":
                    token = self._token(unit, args[0])
                    if token in held:
                        held.pop(token, None)
                    else:
                        released.add(token)
                else:
                    for target in self._resolve(unit, name, by_name):
                        callee = summaries[target]
                        translated_releases = {
                            self._translate(token, unit, args) for token in callee.released}
                        for token in translated_releases:
                            if token in held:
                                held.pop(token, None)
                            else:
                                released.add(token)
                        for (left, right), provenance in callee.orders.items():
                            edge = (self._translate(left, unit, args),
                                    self._translate(right, unit, args))
                            orders.setdefault(edge, provenance)
                        for token in callee.acquired:
                            acquire(self._translate(token, unit, args), event)
                        for token, first, second in callee.doubles:
                            doubles.append((self._translate(token, unit, args), first, second))
        return _Summary(set(held), released, orders, doubles)

    @staticmethod
    def _access_mode(statement: str, name: str) -> Optional[str]:
        """Classify a direct object occurrence as read or write/RMW."""
        escaped = re.escape(name)
        if not re.search(rf"\b{escaped}\b", statement):
            return None
        increment = re.search(
            rf"(?:\+\+|--)\s*{escaped}\b|\b{escaped}\s*(?:\+\+|--)", statement)
        compound = re.search(rf"\b{escaped}\s*(?:\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=)",
                             statement)
        assignment = re.search(rf"\b{escaped}\s*=(?!=)", statement)
        return "write" if increment or compound or assignment else "read"

    @staticmethod
    def _thread_control_statement(statement: str) -> bool:
        return bool(re.search(
            r"\b(?:pthread_create|pthread_join|thrd_create|thrd_join|xTaskCreate|"
            r"osThreadNew)\s*\(|\b(?:std::)?thread\s+\w+\s*\(|\b\w+\s*\.\s*join\s*\(",
            statement))

    def _direct_accesses(self, unit: _Unit, line: int, statement: str,
                         held: Set[str]) -> List[Tuple[int, _MemoryAccess]]:
        if self._thread_control_statement(statement):
            return []
        lock_arguments = set()
        for name in _LOCKERS | _UNLOCKERS:
            argument = _call_arg(statement, name, 0)
            if argument is not None:
                lock_arguments.add(_norm(argument))
        out: List[Tuple[int, _MemoryAccess]] = []
        member_bases = unit.known_globals | unit.heap_locals | set(unit.params)
        member_spans = set()
        for match in re.finditer(
                r"\b([A-Za-z_]\w*)\s*(->|\.)\s*([A-Za-z_]\w*)\b", statement):
            base, operator, field = match.groups()
            if base not in member_bases:
                continue
            expression = base + operator + field
            tail = statement[match.end():]
            head = statement[:match.start()]
            write = bool(
                re.match(r"\s*(?:=(?!=)|\+=|-=|\*=|/=|%=|&=|\|=|\^=|<<=|>>=|\+\+|--)", tail)
                or re.search(r"(?:\+\+|--)\s*$", head))
            token = self._token(unit, expression)
            out.append((match.start(), _MemoryAccess(
                token, "write" if write else "read", unit.file, line, unit.name,
                frozenset(held), False, line)))
            member_spans.add(base)
        for name in sorted(unit.known_globals):
            if name in unit.locals or name in unit.params or name in lock_arguments:
                continue
            if name in member_spans:
                continue
            match = re.search(rf"\b{re.escape(name)}\b", statement)
            mode = self._access_mode(statement, name)
            if match is None or mode is None:
                continue
            out.append((match.start(), _MemoryAccess(
                self._token(unit, name), mode, unit.file, line, unit.name,
                frozenset(held), name in unit.atomic_globals, line)))
        return out

    def _summarize_memory(self, unit: _Unit, units: Dict[str, _Unit],
                          by_name: Dict[str, List[str]],
                          lock_summaries: Dict[str, _Summary],
                          access_summaries: Dict[str, _AccessSummary]) -> _AccessSummary:
        held: Set[str] = set()
        accesses: List[_MemoryAccess] = []
        for line, statement in _statements(unit.fn):
            operations: List[Tuple[int, str, Any]] = []
            for name in _LOCKERS | _UNLOCKERS:
                argument = _call_arg(statement, name, 0)
                if argument is not None:
                    operations.append((statement.find(name),
                                       "lock" if name in _LOCKERS else "unlock",
                                       argument))
            for position, access in self._direct_accesses(unit, line, statement, held):
                operations.append((position, "access", access))
            for site in unit.fn.calls:
                if site.lineno != line or site.callee.split("::")[-1] in _LOCKERS | _UNLOCKERS:
                    continue
                position = statement.find(site.callee.split("::")[-1])
                if position >= 0:
                    operations.append((position, "call", site))

            for _position, kind, payload in sorted(operations, key=lambda item: item[0]):
                if kind == "lock":
                    held.add(self._token(unit, payload))
                elif kind == "unlock":
                    held.discard(self._token(unit, payload))
                elif kind == "access":
                    access = payload
                    accesses.append(_MemoryAccess(
                        access.token, access.mode, access.file, access.line,
                        access.function, frozenset(held), access.atomic,
                        access.schedule_line))
                else:
                    site = payload
                    args = list(site.args)
                    for target in self._resolve(unit, site.callee, by_name):
                        translate = lambda token, a=args: self._translate(token, unit, a)
                        for access in access_summaries[target].accesses:
                            accesses.append(access.translated(translate, line, held))
                        effects = lock_summaries[target]
                        for token in effects.released:
                            held.discard(translate(token))
                        held.update(translate(token) for token in effects.acquired)
        return _AccessSummary(list(dict.fromkeys(accesses)))

    @staticmethod
    def _order_has_acquire(order: str) -> bool:
        return not order or any(name in order for name in (
            "memory_order_acquire", "memory_order_consume",
            "memory_order_acq_rel", "memory_order_seq_cst"))

    @staticmethod
    def _order_has_release(order: str) -> bool:
        return not order or any(name in order for name in (
            "memory_order_release", "memory_order_acq_rel", "memory_order_seq_cst"))

    def _atomic_sync_events(self, unit: _Unit, line: int,
                            statement: str) -> List[_SyncEvent]:
        """Extract C11/C++ atomic synchronization events.

        Default-order operations are sequentially consistent. Explicit relaxed
        operations remain atomic but intentionally create no inter-thread HB edge.
        """
        events: List[_SyncEvent] = []

        def add(expression: Optional[str], kind: str) -> None:
            name = _norm(expression)
            if name.startswith("*"):
                name = name[1:]
            if name not in unit.atomic_globals:
                return
            events.append(_SyncEvent(self._token(unit, name), kind, unit.file,
                                     line, unit.name, line))

        c_operations = (
            ("atomic_store_explicit", "store", 2),
            ("atomic_store", "store", None),
            ("atomic_load_explicit", "load", 1),
            ("atomic_load", "load", None),
            ("atomic_exchange_explicit", "rmw", 2),
            ("atomic_exchange", "rmw", None),
        )
        for function, operation, order_index in c_operations:
            target = _call_arg(statement, function, 0)
            if target is None:
                continue
            order = _call_arg(statement, function, order_index) if order_index is not None else ""
            if operation in {"load", "rmw"}:
                add(target, "load" if operation == "load" else "rmw")
            if operation in {"store", "rmw"}:
                add(target, "store" if operation == "store" else "rmw")
            if operation in {"load", "rmw"} and self._order_has_acquire(order or ""):
                add(target, "acquire")
            if operation in {"store", "rmw"} and self._order_has_release(order or ""):
                add(target, "release")
        fetch = re.search(r"\batomic_fetch_[A-Za-z_]\w*(?:_explicit)?\s*\(", statement)
        if fetch:
            function = fetch.group(0).split("(", 1)[0].strip()
            target = _call_arg(statement, function, 0)
            explicit = function.endswith("_explicit")
            order = _call_arg(statement, function, 2) if explicit else ""
            add(target, "rmw")
            if self._order_has_acquire(order or ""):
                add(target, "acquire")
            if self._order_has_release(order or ""):
                add(target, "release")

        member = re.search(
            r"\b([A-Za-z_]\w*)\s*\.\s*(store|load|exchange|fetch_[A-Za-z_]\w*)\s*\(",
            statement)
        if member and member.group(1) in unit.atomic_globals:
            name, operation = member.groups()
            order_index = 1 if operation in {"store", "exchange"} or operation.startswith("fetch_") else 0
            order = _call_arg(statement, operation, order_index) or ""
            if operation == "load":
                add(name, "load")
            elif operation == "store":
                add(name, "store")
            else:
                add(name, "rmw")
            if operation in {"load", "exchange"} or operation.startswith("fetch_"):
                if self._order_has_acquire(order):
                    add(name, "acquire")
            if operation in {"store", "exchange"} or operation.startswith("fetch_"):
                if self._order_has_release(order):
                    add(name, "release")
        fence = re.search(
            r"\b(?:std\s*::\s*)?atomic_thread_fence\s*\(\s*([^)]*)\)", statement)
        if fence:
            order = fence.group(1)
            if self._order_has_release(order):
                events.append(_SyncEvent("fence:*", "release_fence", unit.file,
                                         line, unit.name, line))
            if self._order_has_acquire(order):
                events.append(_SyncEvent("fence:*", "acquire_fence", unit.file,
                                         line, unit.name, line))
        return list(dict.fromkeys(events))

    def _summarize_sync(self, unit: _Unit, units: Dict[str, _Unit],
                        by_name: Dict[str, List[str]],
                        sync_summaries: Dict[str, _SyncSummary]) -> _SyncSummary:
        events: List[_SyncEvent] = []
        for line, statement in _statements(unit.fn):
            events.extend(self._atomic_sync_events(unit, line, statement))
            for site in unit.fn.calls:
                if site.lineno != line:
                    continue
                for target in self._resolve(unit, site.callee, by_name):
                    args = list(site.args)
                    translate = lambda token, a=args: self._translate(token, unit, a)
                    events.extend(event.translated(translate, line)
                                  for event in sync_summaries[target].events)
        return _SyncSummary(list(dict.fromkeys(events)))

    @staticmethod
    def _wait_is_loop_guarded(body: str, call_offset: int) -> bool:
        """Return whether a wait call is lexically controlled by a while loop."""
        for match in reversed(list(re.finditer(r"\bwhile\s*\([^)]*\)", body[:call_offset]))):
            cursor = match.end()
            while cursor < len(body) and body[cursor].isspace():
                cursor += 1
            if cursor < len(body) and body[cursor] == "{":
                depth = 1
                end = cursor + 1
                while end < len(body) and depth:
                    depth += (body[end] == "{") - (body[end] == "}")
                    end += 1
                if cursor < call_offset < end:
                    return True
            else:
                end = body.find(";", cursor)
                if end >= call_offset:
                    return True
        return False

    def _condition_findings(self, units: Dict[str, _Unit]) -> List[Dict[str, Any]]:
        findings: List[Dict[str, Any]] = []
        seen = set()
        for unit in units.values():
            held: Set[str] = set()
            body_lines = unit.fn.body.splitlines(keepends=True)
            for line, statement in _statements(unit.fn):
                for name in _LOCKERS:
                    argument = _call_arg(statement, name, 0)
                    if argument is not None:
                        held.add(self._token(unit, argument))
                wait_mutex = _call_arg(statement, "pthread_cond_wait", 1)
                timed_mutex = _call_arg(statement, "pthread_cond_timedwait", 1)
                if wait_mutex is not None or timed_mutex is not None:
                    self.metrics["condition_waits"] += 1
                    mutex = self._token(unit, wait_mutex or timed_mutex or "")
                    if mutex not in held:
                        identity = (unit.file, line, "lock")
                        if identity not in seen:
                            seen.add(identity)
                            self.metrics["condition_protocol_defects"] += 1
                            findings.append(self._finding(
                                unit.file, line, "CWE-662", "condition-wait-without-lock",
                                "Condition wait is invoked without proving that its mutex is held; "
                                "the atomic unlock-and-wait contract is violated.", [{
                                    "file": unit.file, "line": line,
                                    "desc": f"{unit.name}: wait with unheld mutex '{mutex}'"}],
                                "condition-protocol"))
                    relative_line = max(0, line - unit.fn.start_line)
                    call_offset = sum(len(item) for item in body_lines[:relative_line])
                    call_offset = unit.fn.body.find("pthread_cond_", call_offset)
                    guarded = call_offset >= 0 and self._wait_is_loop_guarded(
                        unit.fn.body, call_offset)
                    if not guarded:
                        identity = (unit.file, line, "predicate")
                        if identity not in seen:
                            seen.add(identity)
                            self.metrics["condition_protocol_defects"] += 1
                            findings.append(self._finding(
                                unit.file, line, "CWE-662", "condition-wait-without-predicate-loop",
                                "Condition wait is not guarded by a predicate loop; a spurious "
                                "wake-up can expose shared state before its invariant holds.", [{
                                    "file": unit.file, "line": line,
                                    "desc": f"{unit.name}: unguarded condition wait"}],
                                "condition-protocol"))

                member_wait = re.search(
                    r"\b([A-Za-z_]\w*)\s*\.\s*(wait|wait_for|wait_until)\s*\(", statement)
                if member_wait:
                    self.metrics["condition_waits"] += 1
                    method = member_wait.group(2)
                    predicate_index = 1 if method == "wait" else 2
                    has_predicate = _call_arg(statement, method, predicate_index) is not None
                    relative_line = max(0, line - unit.fn.start_line)
                    call_offset = sum(len(item) for item in body_lines[:relative_line])
                    call_offset = unit.fn.body.find(member_wait.group(0), call_offset)
                    guarded = has_predicate or (call_offset >= 0 and self._wait_is_loop_guarded(
                        unit.fn.body, call_offset))
                    if not guarded:
                        self.metrics["condition_protocol_defects"] += 1
                        findings.append(self._finding(
                            unit.file, line, "CWE-662", "condition-wait-without-predicate-loop",
                            "C++ condition-variable wait has neither a predicate overload nor "
                            "an enclosing predicate loop; spurious wake-ups are not handled.", [{
                                "file": unit.file, "line": line,
                                "desc": f"{unit.name}: {member_wait.group(1)}.{method} without predicate"}],
                            "condition-protocol"))
                for name in _UNLOCKERS:
                    argument = _call_arg(statement, name, 0)
                    if argument is not None:
                        held.discard(self._token(unit, argument))
        return findings

    @staticmethod
    def _handler_name(expression: Optional[str]) -> str:
        if not expression:
            return ""
        identifiers = re.findall(r"[A-Za-z_]\w*", expression)
        ignored = {"void", "NULL", "nullptr", "reinterpret_cast", "static_cast"}
        candidates = [name for name in identifiers if name not in ignored]
        return candidates[-1] if candidates else ""

    def _discover_spawns(self, units: Dict[str, _Unit],
                         by_name: Dict[str, List[str]]) -> List[_Spawn]:
        spawns: List[_Spawn] = []
        spawn_sites = 0
        joined_sites = 0
        joins_by_unit: Dict[str, List[Tuple[int, str]]] = {}
        raw_by_unit: Dict[str, List[Tuple[int, str, str, str]]] = {}
        for unit in units.values():
            raw_spawns: List[Tuple[int, str, str, str]] = []
            joins: List[Tuple[int, str]] = []
            for line, statement in _statements(unit.fn):
                if _call_arg(statement, "pthread_create", 0) is not None:
                    raw_spawns.append((line, _norm(_call_arg(statement, "pthread_create", 0)),
                                       self._handler_name(_call_arg(statement, "pthread_create", 2)),
                                       _norm(_call_arg(statement, "pthread_create", 3))))
                elif _call_arg(statement, "thrd_create", 0) is not None:
                    raw_spawns.append((line, _norm(_call_arg(statement, "thrd_create", 0)),
                                       self._handler_name(_call_arg(statement, "thrd_create", 1)),
                                       _norm(_call_arg(statement, "thrd_create", 2))))
                elif _call_arg(statement, "xTaskCreate", 0) is not None:
                    raw_spawns.append((line, f"rtos:{unit.key}:{line}",
                                       self._handler_name(_call_arg(statement, "xTaskCreate", 0)),
                                       _norm(_call_arg(statement, "xTaskCreate", 2))))
                elif _call_arg(statement, "osThreadNew", 0) is not None:
                    raw_spawns.append((line, f"rtos:{unit.key}:{line}",
                                       self._handler_name(_call_arg(statement, "osThreadNew", 0)),
                                       _norm(_call_arg(statement, "osThreadNew", 1))))
                cpp = re.search(
                    r"\b(?:std::)?thread\s+([A-Za-z_]\w*)\s*[({]\s*&?([A-Za-z_]\w*)",
                    statement)
                if cpp:
                    raw_spawns.append((line, cpp.group(1), cpp.group(2), ""))
                pthread_join = _call_arg(statement, "pthread_join", 0)
                c11_join = _call_arg(statement, "thrd_join", 0)
                member_join = re.search(r"\b([A-Za-z_]\w*)\s*\.\s*join\s*\(", statement)
                if pthread_join is not None or c11_join is not None or member_join:
                    thread = _norm(pthread_join or c11_join or member_join.group(1))
                    joins.append((line, thread))
            spawn_sites += len(raw_spawns)
            joined_sites += len(joins)
            joins_by_unit[unit.key] = joins
            raw_by_unit[unit.key] = raw_spawns

        callers: Dict[str, List[Tuple[_Unit, Any]]] = {key: [] for key in units}
        for caller in units.values():
            for site in caller.fn.calls:
                for target in self._resolve(caller, site.callee, by_name):
                    if target in callers:
                        callers[target].append((caller, site))

        def substitute(expression: str, wrapper: _Unit, args: List[str]) -> str:
            normalized = _norm(expression)
            if normalized in wrapper.params:
                index = wrapper.params.index(normalized)
                return args[index] if index < len(args) else expression
            return expression

        def materialize(owner_key: str, line: int, thread: str,
                        handler_expression: str, argument: str,
                        escaped: bool, trail: Set[Tuple[str, str]]) -> None:
            owner = units[owner_key]
            handler_name = self._handler_name(handler_expression)
            targets = self._resolve(owner, handler_name, by_name)
            if targets:
                end_line = next((join_line for join_line, joined_thread
                                 in joins_by_unit.get(owner_key, [])
                                 if joined_thread == _norm(thread) and join_line > line), None)
                if end_line is not None:
                    self.metrics["happens_before_edges"] += 1
                for handler in targets:
                    spawn = _Spawn(owner_key, handler, line, end_line,
                                   _norm(thread), _norm(argument))
                    if spawn not in spawns:
                        spawns.append(spawn)
                        if escaped:
                            self.metrics["wrapper_thread_spawns"] += 1
                return
            normalized_handler = _norm(handler_expression)
            if normalized_handler not in owner.params:
                return
            parameter = owner.params.index(normalized_handler)
            marker = (owner_key, normalized_handler)
            if marker in trail:
                self.notes.append(
                    f"recursive thread-wrapper escape at {owner.name}; expansion bounded")
                return
            for caller, site in callers.get(owner_key, []):
                if parameter >= len(site.args):
                    continue
                self.metrics["thread_escape_edges"] += 1
                materialize(
                    caller.key, site.lineno,
                    substitute(thread, owner, list(site.args)),
                    site.args[parameter],
                    substitute(argument, owner, list(site.args)),
                    True, trail | {marker})

        for owner_key, raw_spawns in raw_by_unit.items():
            for line, thread, handler_name, argument in raw_spawns:
                materialize(owner_key, line, thread, handler_name, argument,
                            False, set())
        self.metrics["thread_spawns"] = spawn_sites
        self.metrics["joins"] = joined_sites
        self.metrics["thread_entries"] = len({spawn.handler for spawn in spawns})
        return spawns

    @staticmethod
    def _overlap(left: _Spawn, right: _Spawn) -> bool:
        infinity = 2 ** 63 - 1
        return left.line < (right.end_line or infinity) and right.line < (left.end_line or infinity)

    def _analyze_data_races(self, units: Dict[str, _Unit],
                            by_name: Dict[str, List[str]],
                            lock_summaries: Dict[str, _Summary]) -> List[Dict[str, Any]]:
        access_summaries = {key: _AccessSummary() for key in units}
        for _iteration in range(self.MAX_ITERATIONS):
            changed = False
            for key in sorted(units):
                updated = self._summarize_memory(
                    units[key], units, by_name, lock_summaries, access_summaries)
                if updated.signature() != access_summaries[key].signature():
                    access_summaries[key] = updated
                    changed = True
            if not changed:
                break

        sync_summaries = {key: _SyncSummary() for key in units}
        for _iteration in range(self.MAX_ITERATIONS):
            changed = False
            for key in sorted(units):
                updated = self._summarize_sync(
                    units[key], units, by_name, sync_summaries)
                if updated.signature() != sync_summaries[key].signature():
                    sync_summaries[key] = updated
                    changed = True
            if not changed:
                break
        unique_sync = {
            (event.file, event.line, event.token, event.kind)
            for summary in sync_summaries.values() for event in summary.events}
        self.metrics["atomic_releases"] = sum(event[-1] == "release" for event in unique_sync)
        self.metrics["atomic_acquires"] = sum(event[-1] == "acquire" for event in unique_sync)
        self.metrics["atomic_fences"] = sum(
            event[-1] in {"release_fence", "acquire_fence"} for event in unique_sync)

        unique_accesses = {
            (access.file, access.line, access.token, access.mode, access.atomic)
            for summary in access_summaries.values() for access in summary.accesses}
        self.metrics["shared_accesses"] = sum(not access[-1] for access in unique_accesses)
        self.metrics["atomic_accesses"] = sum(access[-1] for access in unique_accesses)
        self.metrics["heap_shared_accesses"] = sum(
            token.startswith(("local:", "param:")) and "." in token
            for _file, _line, token, _mode, _atomic in unique_accesses)
        spawns = self._discover_spawns(units, by_name)
        findings: List[Dict[str, Any]] = []
        findings.extend(self._double_fetch_findings(access_summaries, spawns))
        reported = set()
        hb_reported = set()

        def atomically_ordered(left: _MemoryAccess, right: _MemoryAccess,
                               left_sync: _SyncSummary,
                               right_sync: _SyncSummary) -> bool:
            releases = [event for event in left_sync.events
                        if event.kind == "release"
                        and event.schedule_line >= left.schedule_line]
            acquires = [event for event in right_sync.events
                        if event.kind == "acquire"
                        and event.schedule_line <= right.schedule_line]
            for release in releases:
                for acquire in acquires:
                    if release.token != acquire.token:
                        continue
                    identity = (release.token, release.file, release.line,
                                acquire.file, acquire.line)
                    if identity not in hb_reported:
                        hb_reported.add(identity)
                        self.metrics["atomic_happens_before_edges"] += 1
                        self.metrics["happens_before_edges"] += 1
                    return True
            # C/C++ fence synchronization: ordinary writes; release fence;
            # relaxed atomic store -- relaxed atomic load; acquire fence; reads.
            release_fences = [event for event in left_sync.events
                              if event.kind == "release_fence"
                              and event.schedule_line >= left.schedule_line]
            acquire_fences = [event for event in right_sync.events
                              if event.kind == "acquire_fence"
                              and event.schedule_line <= right.schedule_line]
            for release_fence in release_fences:
                stores = [event for event in left_sync.events
                          if event.kind in {"store", "rmw"}
                          and event.schedule_line >= release_fence.schedule_line]
                for acquire_fence in acquire_fences:
                    loads = [event for event in right_sync.events
                             if event.kind in {"load", "rmw"}
                             and event.schedule_line <= acquire_fence.schedule_line]
                    carriers = {event.token for event in stores}.intersection(
                        event.token for event in loads)
                    if not carriers:
                        continue
                    identity = (sorted(carriers)[0], release_fence.file,
                                release_fence.line, acquire_fence.file,
                                acquire_fence.line, "fence")
                    if identity not in hb_reported:
                        hb_reported.add(identity)
                        self.metrics["fence_happens_before_edges"] += 1
                        self.metrics["happens_before_edges"] += 1
                    return True
            return False

        def compare(left: _MemoryAccess, right: _MemoryAccess,
                    left_sync: _SyncSummary, right_sync: _SyncSummary) -> None:
            if (left.token != right.token or (left.mode != "write" and right.mode != "write")
                    or left.atomic or right.atomic or left.locks.intersection(right.locks)):
                return
            if (atomically_ordered(left, right, left_sync, right_sync)
                    or atomically_ordered(right, left, right_sync, left_sync)):
                return
            identity = (left.token,) + tuple(sorted(
                ((left.file, left.line, left.mode), (right.file, right.line, right.mode))))
            if identity in reported or (left.file, left.line) == (right.file, right.line):
                return
            reported.add(identity)
            cross_tu = left.file != right.file
            self.metrics["data_races"] += 1
            if cross_tu:
                self.metrics["cross_tu_data_races"] += 1
            display = left.token.rsplit(":", 1)[-1]
            flow = [
                {"file": left.file, "line": left.line,
                 "desc": f"{left.function}: {left.mode} '{display}' with locks {sorted(left.locks)}"},
                {"file": right.file, "line": right.line,
                 "desc": f"{right.function}: {right.mode} '{display}' with locks {sorted(right.locks)}"},
            ]
            findings.append(self._finding(
                right.file, right.line, "CWE-362", "shared-memory-data-race",
                f"Unsynchronized {'cross-TU ' if cross_tu else ''}accesses to shared "
                f"object '{display}' can execute concurrently; at least one access writes "
                "and the two paths have no common lock or atomic storage.", flow,
                "cross-tu-happens-before"))

        def spawn_accesses(spawn: _Spawn) -> List[_MemoryAccess]:
            creator = units[spawn.creator]
            arguments = [spawn.argument]
            translate = lambda token: self._translate(token, creator, arguments)
            return [_MemoryAccess(
                translate(access.token), access.mode, access.file, access.line,
                access.function, frozenset(translate(lock) for lock in access.locks),
                access.atomic, access.schedule_line)
                for access in access_summaries[spawn.handler].accesses]

        def spawn_sync(spawn: _Spawn) -> _SyncSummary:
            creator = units[spawn.creator]
            arguments = [spawn.argument]
            translate = lambda token: self._translate(token, creator, arguments)
            return _SyncSummary([_SyncEvent(
                translate(event.token), event.kind, event.file, event.line,
                event.function, event.schedule_line)
                for event in sync_summaries[spawn.handler].events])

        for spawn in spawns:
            worker_accesses = spawn_accesses(spawn)
            creator_accesses = access_summaries[spawn.creator].accesses
            worker_sync = spawn_sync(spawn)
            for worker in worker_accesses:
                for creator in creator_accesses:
                    if creator.schedule_line <= spawn.line:
                        continue
                    if spawn.end_line is not None and creator.schedule_line >= spawn.end_line:
                        continue
                    compare(worker, creator, worker_sync,
                            sync_summaries[spawn.creator])

        for index, left_spawn in enumerate(spawns):
            for right_spawn in spawns[index + 1:]:
                if left_spawn.creator != right_spawn.creator or not self._overlap(left_spawn, right_spawn):
                    continue
                left_sync, right_sync = spawn_sync(left_spawn), spawn_sync(right_spawn)
                for left in spawn_accesses(left_spawn):
                    for right in spawn_accesses(right_spawn):
                        compare(left, right, left_sync, right_sync)
        return findings

    def _double_fetch_findings(
            self, access_summaries: Dict[str, _AccessSummary],
            spawns: List[_Spawn]) -> List[Dict[str, Any]]:
        """Coverity DOUBLE_FETCH analog (CWE-367, TOCTOU on shared memory).

        The same shared object is fetched twice inside one function with no
        common lock, non-atomic storage, and no intervening write, while the
        object is also touched by a spawn-reachable thread — so the second
        fetch can observe a different value than the first (the classic
        check-then-use on memory shared with a worker thread or ISR).
        Remedy: fetch once into a local and validate/use the copy.
        """
        threaded = {spawn.handler for spawn in spawns} | {
            spawn.creator for spawn in spawns}
        async_tokens: Set[str] = set()
        for function in threaded:
            for access in access_summaries.get(function, _AccessSummary()).accesses:
                async_tokens.add(access.token)

        seen: Set[Tuple[str, str, int, str, int]] = set()
        found: List[Dict[str, Any]] = []
        for key in sorted(access_summaries):
            reads: Dict[str, List[_MemoryAccess]] = {}
            writes: Dict[str, List[int]] = {}
            for access in access_summaries[key].accesses:
                if access.token.startswith("local:"):
                    continue
                if access.mode == "read":
                    reads.setdefault(access.token, []).append(access)
                else:
                    writes.setdefault(access.token, []).append(access.line)
            for token, fetches in reads.items():
                if token not in async_tokens or len(fetches) < 2:
                    continue
                ordered = sorted(set(fetches), key=lambda a: (a.file, a.line))
                for first, second in zip(ordered, ordered[1:]):
                    if (first.file, first.line) == (second.file, second.line):
                        continue
                    # A write on either fetch line may execute BETWEEN the two
                    # fetches (statement order within a line is unknown) —
                    # refuse the finding conservatively rather than guess.
                    if any(first.line <= line <= second.line
                           for line in writes.get(token, [])):
                        continue
                    if first.atomic or second.atomic or \
                            first.locks.intersection(second.locks):
                        continue
                    identity = (key, first.file, first.line,
                                second.file, second.line)
                    if identity in seen:
                        continue
                    seen.add(identity)
                    self.metrics["double_fetches"] += 1
                    if first.file != second.file:
                        self.metrics["cross_tu_double_fetches"] += 1
                    display = token.rsplit(":", 1)[-1]
                    flow = [
                        {"file": first.file, "line": first.line,
                         "desc": f"{first.function}: first fetch of '{display}' "
                                 f"(locks {sorted(first.locks)})"},
                        {"file": second.file, "line": second.line,
                         "desc": f"{second.function}: second fetch of '{display}' can "
                                 f"observe a different value (locks {sorted(second.locks)})"},
                    ]
                    found.append(self._finding(
                        second.file, second.line, "CWE-367", "double-fetch",
                        f"Shared object '{display}' is fetched twice with no common "
                        f"lock and no intervening write, and it is also accessed by a "
                        f"concurrent thread; the check and the use can disagree. "
                        f"Fetch it once into a local and validate the copy.", flow))
        return found

    @staticmethod
    def _finding(filepath: str, line: int, cwe: str, category: str,
                 description: str, flow: List[Dict[str, Any]],
                 analysis_scope: str = "cross-tu-lock-summary") -> Dict[str, Any]:
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}",
                "standard": "CWE", "severity": "Required", "cwe": cwe,
                "engine": "project-concurrency", "finding_type": "security",
                "security_category": category, "description": description,
                "flow": flow, "flow_text": " -> ".join(
                    f"{os.path.basename(step['file'])}:L{step['line']}: {step['desc']}"
                    for step in flow), "analysis_scope": analysis_scope}


__all__ = ["ProjectConcurrencyLinker"]
