"""
C++ resource / smart-pointer misuse — the RAII-ownership defects clang-tidy's
`bugprone-use-after-move`, `bugprone-unique-ptr-array-mismatch` and the C++ Core
Guidelines flag, but that the C-oriented memory/alloc engines never look for.
C++ only (.cpp/.cc/.cxx/.hpp); each check is intra-procedural and high-precision.

  CWE-416  Use-after-move
    An object explicitly moved-from and then used again:
        auto q = std::move(p);
        p->work();                 // <- p is in a moved-from (valid but unspecified) state
    Precision: only a variable moved via `std::move(x)` and then dereferenced
    (`x->`, `*x`, `x.method()`) LATER in the same function is flagged; a
    reassignment (`x = ...`) or `x.reset(...)` between clears the state.

  CWE-762 / CWE-415  Deleting a smart pointer's owned raw pointer
    `delete p.get();` hands the managed object to delete while the smart pointer
    still owns it -> double free at scope exit. Precision: only `delete <expr>.get()`.

  CWE-401  Leaked ownership from an ignored release()
    `p.release();` as a bare statement discards the returned owning raw pointer:
    the object is now un-managed and leaks. Precision: only a release() call whose
    result is not assigned, returned, or passed to something.

  CWE-415 / CWE-416  Smart-pointer ownership and borrowed lifetime
    Detects a second shared_ptr control block for one raw allocation, a new owner
    built from another smart pointer's get(), shared_ptr(this), and a get() alias
    dereferenced after its owner resets or replaces the pointee.

  CWE-476  Unchecked weak_ptr::lock()
    A possibly-empty lock result dereferenced without a successful-lock guard.
    Early-exit failure guards and positive guarded scopes are recognized.

  CWE-562  Dangling return from a local smart pointer
    Returning get() from a smart pointer created in the current function exposes
    a raw pointer whose owner is destroyed on return. Explicit release() transfer
    is not reported.

  CWE-416  STL iterator/reference invalidation
    Tracks vector/string/deque/list/ordered/unordered container invalidation
    families. clear() is definite; reallocating/rehashing operations are potential;
    a proven reserve() capacity suppresses bounded vector-growth false positives.

  CWE-477  Obsolete std::auto_ptr
    `std::auto_ptr<T>` was deprecated in C++11 and removed in C++17 (surprising
    move-on-copy semantics). Use std::unique_ptr.

  CWE-1041  Missing virtual destructor (Coverity VIRTUAL_DTOR / MISRA C++ A12-0-1)
    A class that declares virtual member functions but whose destructor is not
    virtual: deleting a derived object through a base-class pointer invokes only
    the base destructor, leaving derived resources unreleased (undefined behaviour).
    Precision: only flags classes that (a) have at least one virtual method AND
    (b) have no virtual/pure-virtual destructor AND (c) do not delete the destructor.

  CWE-703  Throw in destructor (Coverity THROW_IN_DESTRUCTOR / AUTOSAR A15-1-2)
    A destructor that emits an uncaught exception: if another exception is already
    active when the destructor runs, std::terminate() is called — a hard crash that
    cannot be caught by the caller. Precision: a try{…throw…} inside the dtor is
    safe; only an unwrapped `throw` is flagged. `noexcept(false)` means the author
    opted in intentionally — not flagged.

Offline, no toolchain; findings carry structured acquisition→invalidation→use flow.
"""
import os
import re
import logging
from typing import List, Dict, Any, Set, Tuple

logger = logging.getLogger("CppResource")

_ID = r"[A-Za-z_]\w*"
_CONTROL_KW = {"if", "for", "while", "switch", "return", "sizeof", "do", "else"}
_HEADER_RE = re.compile(r"^\s*[A-Za-z_][\w\s\*\&:<>,]*?\b(" + _ID + r")\s*\(([^;{}]*)\)\s*(\{.*)?$")

# class/struct definition: captures class name, optional final, optional base-list, then '{'
# Group 1: class/struct name.  Group 2: 'final' keyword (present → cannot be subclassed).
_CLASS_RE = re.compile(
    r'\b(?:class|struct)\s+([A-Za-z_]\w*)\b'
    r'(\s+final\b\s*)?'
    r'(?:\s*:(?P<bases>[^{]+?))?'
    r'\s*\{'
)
# destructor signature: ~Name() [noexcept[…]] {
_DTOR_RE = re.compile(
    r'~\s*([A-Za-z_]\w*)\s*\(\s*\)'
    r'(?:\s*noexcept(?:\s*\(\s*(?:true|false)\s*\))?)?\s*\{'
)


def _brace_block(source: str, ob: int) -> int:
    """Return the index ONE PAST the closing '}' of the block opening at ob."""
    depth, i = 0, ob
    while i < len(source):
        if source[i] == '{':
            depth += 1
        elif source[i] == '}':
            depth -= 1
            if depth == 0:
                return i + 1
        i += 1
    return len(source)


def _clean_lines(raw_lines: List[str]) -> List[str]:
    out, in_block = [], False
    for raw in raw_lines:
        code = raw.rstrip("\n")
        if in_block:
            end = code.find("*/")
            if end == -1:
                out.append("")
                continue
            code = code[end + 2:]
            in_block = False
        code = re.sub(r"/\*.*?\*/", "", code)
        if "/*" in code:
            code = code[:code.find("/*")]
            in_block = True
        code = code.split("//", 1)[0]
        code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
        code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
        out.append(code)
    return out


class _Func:
    __slots__ = ("name", "body")

    def __init__(self, name, body):
        self.name, self.body = name, body


def _parse_functions(clean: List[str], raw_text=None, language: str = "c") -> List[_Func]:
    # Prefer the real tree-sitter frontend when raw source is available (finds
    # multi-line signatures, trailing-return types, ctor init-lists, complex
    # declarators and C++ methods the regex header match below misses); else fall back.
    if raw_text is not None:
        try:
            from misra_guard import frontend
            _lang = "cpp" if language in ("cpp", "c++", "cxx", "cc", "hpp", "hh", "hxx") else "c"
            fr = frontend.functions(raw_text, clean, _lang)
            if fr is not None:
                return [_Func(name, body) for (name, _params, body) in fr]
        except Exception:
            pass
    funcs, i, n = [], 0, len(clean)
    while i < n:
        line = clean[i]
        m = _HEADER_RE.match(line)
        if m and ("{" in line or (i + 1 < n and clean[i + 1].strip().startswith("{"))):
            name = m.group(1)
            if name in _CONTROL_KW:
                i += 1
                continue
            depth, started, body, j = 0, False, [], i
            while j < n:
                cj = clean[j]
                depth += cj.count("{") - cj.count("}")
                if "{" in cj:
                    started = True
                if started:
                    seg = cj[cj.find("{") + 1:] if (j == i and "{" in cj) else cj
                    body.append((j + 1, seg))
                if started and depth <= 0:
                    break
                j += 1
            funcs.append(_Func(name, body))
            i = j + 1
            continue
        i += 1
    return funcs


def _stmts(body: List[Tuple[int, str]]) -> List[Tuple[int, str]]:
    """(lineno, statement) split on ';' at paren/brace depth 0."""
    out, depth, cur, ln0 = [], 0, [], None
    for lineno, code in body:
        for ch in code:
            if ch in "([{":
                depth += 1
                cur.append(ch)
            elif ch in ")]}":
                depth -= 1
                cur.append(ch)
            elif ch == ";" and depth == 0:
                s = "".join(cur).strip()
                if s:
                    out.append((ln0 or lineno, s))
                cur, ln0 = [], None
            else:
                if ln0 is None and ch.strip():
                    ln0 = lineno
                cur.append(ch)
    s = "".join(cur).strip()
    if s:
        out.append((ln0 or (body[-1][0] if body else 0), s))
    return out


def _has_protecting_try(body: str, throw_pos: int) -> bool:
    """Return True if the throw at *throw_pos* (byte offset into *body*) is
    lexically inside an open ``try { }`` block.

    The naive ``re.search(r'\\btry\\b', body[:throw_pos])`` check matched
    any prior try block, even ones already closed before the throw, causing
    false negatives.  This version tracks brace depth to confirm the try
    block's scope actually contains the throw site.
    """
    for m in re.finditer(r'\btry\s*\{', body):
        if m.start() >= throw_pos:
            break
        ob = m.end() - 1   # position of '{'
        depth, i = 0, ob
        while i < len(body):
            if body[i] == '{':
                depth += 1
            elif body[i] == '}':
                depth -= 1
                if depth == 0:
                    if i > throw_pos:
                        return True  # throw is inside this try block
                    break            # try block closed before the throw
            i += 1
    return False


class CppResourceScanner:
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        ext = os.path.splitext(filepath)[1].lower()
        if ext not in (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx"):
            return []
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                raw = f.readlines()
        except Exception:
            return []
        clean = _clean_lines(raw)
        source_text = "".join(raw)
        deleter_contracts, allocator_contracts = self._local_ownership_contracts(source_text)
        findings: List[Dict[str, Any]] = []
        # auto_ptr is file-scoped (declarations may sit outside functions too).
        for lineno, code in enumerate(clean, 1):
            if re.search(r"\bstd\s*::\s*auto_ptr\b|\bauto_ptr\s*<", code):
                findings.append(self._mk(filepath, lineno, "CWE-477", "Required",
                    "obsolete-auto-ptr",
                    "std::auto_ptr is deprecated (C++11) and removed (C++17) — its "
                    "move-on-copy semantics silently transfer ownership. Replace with "
                    "std::unique_ptr.",
                    [{"line": lineno, "desc": "std::auto_ptr used"}]))
        for fn in _parse_functions(clean, source_text, ext.lstrip(".")):
            stmts = _stmts(fn.body)
            self._use_after_move(filepath, stmts, findings)
            self._delete_get(filepath, stmts, findings)
            self._ignored_release(filepath, stmts, findings)
            self._smart_pointer_lifetime(
                filepath, stmts, findings, deleter_contracts, allocator_contracts)
            self._stl_iterator_lifetime(filepath, stmts, findings)
            self._borrowed_view_lifetime(filepath, stmts, findings)
        # class-level checks (virtual dtor + throw-in-dtor) work on the full source
        self._class_scan(filepath, "\n".join(clean), findings)
        self._allocator_resource_lifetime(
            filepath, source_text, clean, findings)
        seen, out = set(), []
        for f in sorted(findings, key=lambda x: (x["line"], x["cwe"])):
            k = (f["line"], f["cwe"], f["_k"])
            if k not in seen:
                seen.add(k)
                f.pop("_k", None)
                out.append(f)
        if out:
            logger.info("cpp-resource: %d finding(s) in %s.", len(out), os.path.basename(filepath))
        return out

    # ── class-level checks ────────────────────────────────────────────────────

    def _class_scan(self, filepath: str, source: str, findings: List) -> None:
        """VIRTUAL_DTOR and THROW_IN_DESTRUCTOR — file-level class-body scanner."""
        self._throw_in_dtor(filepath, source, findings)
        classes = []
        for cm in _CLASS_RE.finditer(source):
            cls_name = cm.group(1)
            is_final = cm.group(2) is not None   # group 2 present → 'final' class
            line_no = source[:cm.start()].count('\n') + 1
            ob = cm.end() - 1          # the '{' that ended the regex match
            end = _brace_block(source, ob)
            body = source[ob:end]
            header = source[cm.start():ob]
            kind = "struct" if re.match(r"\s*struct\b", header) else "class"
            classes.append({
                "name": cls_name, "line": line_no, "body": body,
                "body_offset": ob, "header": header, "kind": kind,
                "bases": cm.groupdict().get("bases") or "",
            })
            self._virtual_dtor(filepath, cls_name, body, line_no, findings, is_final)
        self._shared_ownership_classes(filepath, source, classes, findings)

    @staticmethod
    def _class_field_statements(body: str):
        """Yield class-scope statements, excluding inline member-function bodies."""
        depth, current, start = 0, [], 0
        for index, char in enumerate(body):
            if char == "{":
                depth += 1
                if depth == 2:
                    # A nested block at class scope is normally an inline method,
                    # initializer, or nested type. None is a direct data member stmt.
                    current = []
                    start = index + 1
                continue
            if char == "}":
                if depth == 2:
                    current = []
                    start = index + 1
                depth -= 1
                continue
            if depth != 1:
                continue
            if not current and not char.isspace():
                start = index
            current.append(char)
            if char == ";":
                statement = "".join(current).strip()
                if statement:
                    yield start, statement
                current = []
                start = index + 1

    def _shared_ownership_classes(self, filepath, source, classes, findings):
        """Model class-level shared ownership graphs and shared_from_this rules."""
        if not classes:
            return
        names = {item["name"] for item in classes}
        by_name = {item["name"]: item for item in classes}
        graph: Dict[str, Set[str]] = {name: set() for name in names}
        edge_lines: Dict[Tuple[str, str], int] = {}
        enabled: Set[str] = set()

        strong_field = re.compile(
            r"\bstd\s*::\s*shared_ptr\s*<\s*([A-Za-z_]\w*(?:\s*::\s*[A-Za-z_]\w*)*)"
            r"\s*>\s*(?:const\s+)?(?:[A-Za-z_]\w*)\b")
        enable_base = re.compile(
            r"(?:(public|protected|private)\s+)?(?:std\s*::\s*)?"
            r"enable_shared_from_this\s*<\s*([A-Za-z_]\w*)\s*>")

        for item in classes:
            name = item["name"]
            base = enable_base.search(item["bases"])
            if base:
                enabled.add(name)
                access, argument = base.groups()
                effective_access = access or (
                    "public" if item["kind"] == "struct" else "private")
                if effective_access != "public":
                    findings.append(self._mk(
                        filepath, item["line"], "CWE-665", "Mandatory",
                        "inaccessible-enable-shared-from-this",
                        f"'{name}' inherits enable_shared_from_this non-publicly. "
                        f"shared_ptr cannot initialize the hidden weak ownership hook; "
                        f"shared_from_this() can throw std::bad_weak_ptr.",
                        [{"line": item["line"],
                          "desc": f"{effective_access} enable_shared_from_this base"}],
                        k=f"esft-access:{name}"))
                if argument != name:
                    findings.append(self._mk(
                        filepath, item["line"], "CWE-843", "Mandatory",
                        "mismatched-enable-shared-from-this-type",
                        f"'{name}' inherits enable_shared_from_this<{argument}> instead "
                        f"of enable_shared_from_this<{name}>. The control-block hook "
                        f"does not describe this most-derived object type.",
                        [{"line": item["line"],
                          "desc": f"enable_shared_from_this template argument is '{argument}'"}],
                        k=f"esft-type:{name}:{argument}"))

            for relative, statement in self._class_field_statements(item["body"]):
                field = strong_field.search(statement)
                if not field:
                    continue
                target = field.group(1).replace(" ", "").split("::")[-1]
                if target not in names:
                    continue
                graph[name].add(target)
                edge_lines[(name, target)] = (
                    source[:item["body_offset"] + relative].count("\n") + 1)

            # shared_from_this() in a constructor or destructor runs before the
            # shared control-block hook exists (or while it is being torn down).
            special = re.compile(
                r"(?<![~\w])(~?" + re.escape(name) +
                r")\s*\([^;{}]*\)[^{;]*\{")
            for method in special.finditer(item["body"]):
                block_end = _brace_block(item["body"], method.end() - 1)
                method_body = item["body"][method.end() - 1:block_end]
                call = re.search(r"\b(?:this\s*->\s*)?shared_from_this\s*\(", method_body)
                if not call:
                    continue
                line = (source[:item["body_offset"] + method.start()].count("\n") + 1)
                phase = "destructor" if method.group(1).startswith("~") else "constructor"
                findings.append(self._mk(
                    filepath, line, "CWE-755", "Mandatory",
                    "shared-from-this-outside-owned-lifetime",
                    f"'{name}' calls shared_from_this() in its {phase}. The shared "
                    f"control block is not safely established during construction or "
                    f"is already being released during destruction.",
                    [{"line": line,
                      "desc": f"shared_from_this() called from {phase}"}],
                    k=f"esft-{phase}:{name}:{line}"))

        # Tarjan SCCs: an SCC with multiple types, or a self edge, is a possible
        # permanently-live strong-reference cycle. weak_ptr edges are intentionally
        # absent from graph and therefore break the cycle.
        index = 0
        stack: List[str] = []
        on_stack: Set[str] = set()
        indices: Dict[str, int] = {}
        low: Dict[str, int] = {}
        components: List[List[str]] = []

        def visit(node):
            nonlocal index
            indices[node] = low[node] = index
            index += 1
            stack.append(node)
            on_stack.add(node)
            for target in graph[node]:
                if target not in indices:
                    visit(target)
                    low[node] = min(low[node], low[target])
                elif target in on_stack:
                    low[node] = min(low[node], indices[target])
            if low[node] == indices[node]:
                component = []
                while stack:
                    target = stack.pop()
                    on_stack.remove(target)
                    component.append(target)
                    if target == node:
                        break
                components.append(component)

        for name in sorted(names):
            if name not in indices:
                visit(name)
        for component in components:
            members = set(component)
            if len(component) == 1 and component[0] not in graph[component[0]]:
                continue
            cycle_edges = sorted(
                (source_name, target)
                for source_name in members for target in graph[source_name]
                if target in members)
            line = min(edge_lines[edge] for edge in cycle_edges)
            chain = " -> ".join(sorted(members))
            flow = [{"line": edge_lines[edge],
                     "desc": f"'{edge[0]}' strongly owns '{edge[1]}'"}
                    for edge in cycle_edges]
            findings.append(self._mk(
                filepath, line, "CWE-401", "Required", "shared-ptr-cycle",
                f"Potential shared_ptr ownership cycle among {chain}. If these "
                f"members point to one another, reference counts never reach zero. "
                f"Make at least one back edge std::weak_ptr.", flow,
                k="shared-cycle:" + ":".join(sorted(members))))

        self._shared_from_this_local_use(
            filepath, source, enabled, by_name, findings)

    def _shared_from_this_local_use(self, filepath, source, enabled, by_name, findings):
        """Catch calls on stack- and unique_ptr-owned enable_shared_from_this objects."""
        if not enabled:
            return
        clean = _clean_lines(source.splitlines(True))
        for function in _parse_functions(clean, source, "cpp"):
            stack_objects: Dict[str, Tuple[str, int]] = {}
            unique_objects: Dict[str, Tuple[str, int]] = {}
            for lineno, statement in _stmts(function.body):
                s = statement.strip()
                for cls_name in enabled:
                    stack = re.search(
                        r"(?:^|[;{}])\s*" + re.escape(cls_name) +
                        r"\s+([A-Za-z_]\w*)\s*(?:[;({=]|$)", ";" + s)
                    if stack and not re.search(r"\b(?:shared_ptr|unique_ptr)\s*<", s):
                        stack_objects[stack.group(1)] = (cls_name, lineno)
                    unique = re.search(
                        r"\bauto\s+([A-Za-z_]\w*)\s*=\s*std\s*::\s*make_unique\s*<\s*" +
                        re.escape(cls_name) + r"\s*>", s)
                    if unique:
                        unique_objects[unique.group(1)] = (cls_name, lineno)
                for variable, (cls_name, created) in {
                        **stack_objects, **unique_objects}.items():
                    call = re.search(
                        r"\b" + re.escape(variable) +
                        r"\s*(?:\.|->)\s*shared_from_this\s*\(", s)
                    if not call:
                        continue
                    ownership = "stack" if variable in stack_objects else "unique_ptr"
                    findings.append(self._mk(
                        filepath, lineno, "CWE-755", "Mandatory",
                        "shared-from-this-without-shared-owner",
                        f"'{variable}' calls shared_from_this() while owned by "
                        f"{ownership}, so no shared_ptr control block initialized its "
                        f"enable_shared_from_this hook. The call throws std::bad_weak_ptr.",
                        [{"line": created,
                          "desc": f"'{variable}' created with {ownership} ownership"},
                         {"line": lineno,
                          "desc": "shared_from_this() called without shared ownership"}],
                        k=f"esft-local:{variable}:{lineno}"))

    def _virtual_dtor(self, filepath, cls_name, body, line_no, findings, is_final=False):
        # A final class cannot be subclassed, so there is no derived-class pointer
        # that could be deleted through a base-class pointer — no virtual dtor needed.
        if is_final:
            return
        # Only flag if the class declares at least one virtual method
        if not re.search(r'\bvirtual\b', body):
            return
        # Already has a virtual destructor?
        if re.search(r'\bvirtual\s*~\s*' + re.escape(cls_name) + r'\s*\(', body):
            return
        # Pure virtual destructor (= 0) counts as explicitly virtual
        if re.search(r'~\s*' + re.escape(cls_name) + r'\s*\([^)]*\)\s*=\s*0', body):
            return
        # Deleted destructor → class not designed to be subclassed through this interface
        if re.search(r'~\s*' + re.escape(cls_name) + r'\s*\([^)]*\)\s*=\s*delete', body):
            return
        findings.append(self._mk(filepath, line_no, "CWE-1041", "Required",
            "missing-virtual-dtor",
            f"Class '{cls_name}' declares virtual member functions but its destructor "
            f"is not virtual. Deleting a derived object through a base-class pointer "
            f"invokes only the base destructor — derived resources are leaked and "
            f"behaviour is undefined (MISRA C++ A12-0-1 / Coverity VIRTUAL_DTOR). "
            f"Declare 'virtual ~{cls_name}() = default;'.",
            [{"line": line_no, "desc": f"'{cls_name}' has virtual methods but no virtual destructor"}],
            k="vdtor:" + cls_name))

    def _throw_in_dtor(self, filepath, source, findings):
        for dm in _DTOR_RE.finditer(source):
            cls_name = dm.group(1)
            line_no = source[:dm.start()].count('\n') + 1
            ob = dm.end() - 1          # the '{' that ended the regex match
            end = _brace_block(source, ob)
            body = source[ob:end]
            if not re.search(r'\bthrow\b', body):
                continue
            throw_m = re.search(r'\bthrow\b', body)
            throw_pos = throw_m.start()  # non-None: re.search above confirmed match
            # FP: only suppress when the throw is INSIDE an open try{} block.
            # Checking for any '\btry\b' before the throw was incorrect — a try
            # block that opened and CLOSED before the throw still suppressed the
            # finding (false negative).  _has_protecting_try tracks brace depth to
            # confirm the try block's scope actually contains the throw site.
            if _has_protecting_try(body, throw_pos):
                continue
            # FP: noexcept(false) on the signature signals intentional throwing
            sig = source[dm.start():ob]
            if 'noexcept(false)' in sig:
                continue
            findings.append(self._mk(filepath, line_no, "CWE-703", "Required",
                "throw-in-destructor",
                f"Destructor '~{cls_name}' may throw an uncaught exception. "
                f"If another exception is already in flight, this calls "
                f"std::terminate() — a crash no caller can catch "
                f"(AUTOSAR A15-1-2 / Coverity THROW_IN_DESTRUCTOR). "
                f"Catch all exceptions inside the destructor and handle them "
                f"without re-throwing.",
                [{"line": line_no, "desc": f"~{cls_name}: unguarded throw in destructor"}],
                k="throwdtor:" + cls_name))

    def _use_after_move(self, filepath, stmts, findings):
        moved: Dict[str, int] = {}          # var -> line it was moved
        reported = set()
        for lineno, s in stmts:
            # a reassignment / reset clears the moved-from state
            for v in list(moved):
                if re.search(r"(?:^|[;{(,]|\breturn\b)\s*" + re.escape(v) +
                             r"\s*(?<![=!<>])=(?!=)", s) or \
                   re.search(r"\b" + re.escape(v) + r"\s*\.\s*reset\s*\(", s):
                    moved.pop(v, None)
            # a later use of a moved-from variable (deref / member / call)
            for v, mline in list(moved.items()):
                if v in reported:
                    continue
                if re.search(r"\b" + re.escape(v) + r"\s*(?:->|\.)", s) or \
                   re.search(r"\*\s*" + re.escape(v) + r"\b", s):
                    findings.append(self._mk(filepath, lineno, "CWE-416", "Required",
                        "use-after-move",
                        f"Use-after-move: '{v}' was moved-from at line {mline} and is "
                        f"used again here. A moved-from object holds a valid but "
                        f"unspecified state — reading it is a latent bug. Reinitialize "
                        f"'{v}' before use.",
                        [{"line": mline, "desc": f"'{v}' moved via std::move"},
                         {"line": lineno, "desc": f"'{v}' used after the move"}],
                        k=v))
                    reported.add(v)
                    moved.pop(v, None)
            # record new moves last (a move + use on the same statement is not UAM)
            for m in re.finditer(r"\bstd\s*::\s*move\s*\(\s*(" + _ID + r")\s*\)", s):
                v = m.group(1)
                if v not in reported:
                    moved[v] = lineno

    def _delete_get(self, filepath, stmts, findings):
        for lineno, s in stmts:
            m = re.search(r"\bdelete\s*(?:\[\s*\])?\s*(" + _ID + r")\s*\.\s*get\s*\(\s*\)", s)
            if m:
                findings.append(self._mk(filepath, lineno, "CWE-762", "Mandatory",
                    "delete-smartptr-get",
                    f"Double free: 'delete {m.group(1)}.get()' deletes the object still "
                    f"owned by the smart pointer '{m.group(1)}' — it is freed again when "
                    f"'{m.group(1)}' goes out of scope. Let RAII own it; do not delete "
                    f"the result of get().",
                    [{"line": lineno, "desc": f"delete {m.group(1)}.get() double-frees"}],
                    k=m.group(1)))

    def _ignored_release(self, filepath, stmts, findings):
        for lineno, s in stmts:
            # a bare `x.release();` — the returned owning pointer is discarded.
            m = re.match(r"^(" + _ID + r")\s*\.\s*release\s*\(\s*\)$", s.strip())
            if m:
                findings.append(self._mk(filepath, lineno, "CWE-401", "Required",
                    "leaked-release",
                    f"Memory leak: '{m.group(1)}.release()' returns the owning raw "
                    f"pointer but the result is discarded — the object is no longer "
                    f"managed and never freed. Capture it (and delete/adopt it) or use "
                    f"reset() to free in place.",
                    [{"line": lineno, "desc": f"{m.group(1)}.release() result discarded"}],
                    k=m.group(1)))

    @staticmethod
    def _local_ownership_contracts(source: str):
        """Infer direct allocator/deleter contracts for functions in this TU."""
        deleters: Dict[str, Tuple[str, int]] = {}
        allocators: Dict[str, Tuple[str, int]] = {}
        try:
            from misra_guard.dataflow.callgraph import CallGraph
            graph = CallGraph.from_source(source)
        except Exception:
            return deleters, allocators
        for name, function in graph.functions.items():
            if function.params:
                parameter = re.escape(function.params[0])
                free = re.search(r"\bfree\s*\(\s*" + parameter + r"\s*\)", function.body)
                delete = re.search(r"\bdelete\s*(\[\s*\])?\s*" + parameter + r"\b",
                                   function.body)
                if free:
                    line = function.start_line + function.body[:free.start()].count("\n")
                    deleters[name.split("::")[-1]] = ("heap", line)
                elif delete:
                    line = function.start_line + function.body[:delete.start()].count("\n")
                    deleters[name.split("::")[-1]] = (
                        "new[]" if delete.group(1) else "new", line)
            returned = re.search(r"\breturn\s+(?:\([^;]+\)\s*)?(.+?)\s*;", function.body)
            if returned:
                expression = returned.group(1).strip()
                if re.match(r"(?:std\s*::\s*)?(?:malloc|calloc|realloc)\s*\(", expression):
                    kind = "heap"
                elif re.match(r"new\s+[^\[]+\[", expression):
                    kind = "new[]"
                elif re.match(r"new\s+", expression):
                    kind = "new"
                else:
                    continue
                line = function.start_line + function.body[:returned.start()].count("\n")
                allocators[name.split("::")[-1]] = (kind, line)

        # Stateful deleter functors are as important as function pointers. Infer the
        # release contract of operator() and map both its type and named instances.
        deleter_types: Dict[str, Tuple[str, int]] = {}
        for cls in _CLASS_RE.finditer(source):
            cls_name = cls.group(1)
            ob = cls.end() - 1
            body = source[ob:_brace_block(source, ob)]
            call = re.search(r"\boperator\s*\(\s*\)\s*\([^)]*\)[^{;]*\{", body)
            if not call:
                continue
            call_body = body[call.end() - 1:_brace_block(body, call.end() - 1)]
            free = re.search(r"\bfree\s*\(", call_body)
            delete = re.search(r"\bdelete\s*(\[\s*\])?", call_body)
            if free:
                line = source[:ob + call.start() + free.start()].count("\n") + 1
                deleter_types[cls_name] = ("heap", line)
            elif delete:
                line = source[:ob + call.start() + delete.start()].count("\n") + 1
                deleter_types[cls_name] = (
                    "new[]" if delete.group(1) else "new", line)
        deleters.update(deleter_types)
        for type_name, contract in deleter_types.items():
            for declaration in re.finditer(
                    r"\b" + re.escape(type_name) + r"\s+([A-Za-z_]\w*)\b", source):
                deleters[declaration.group(1)] = contract
        return deleters, allocators

    def _smart_pointer_lifetime(self, filepath, stmts, findings,
                                deleter_contracts=None, allocator_contracts=None):
        """High-confidence, intra-function C++ smart-pointer lifetime checks.

        This deliberately models only facts visible in the current function.  It does
        not guess about custom deleters, aliasing constructors, or reference counts.
        """
        kinds: Dict[str, str] = {}
        locally_owned: Dict[str, int] = {}
        control_blocks: Dict[str, Tuple[str, int]] = {}
        raw_aliases: Dict[str, Tuple[str, int, int]] = {}
        weak_locks: Dict[str, Tuple[str, int]] = {}
        container_aliases: Dict[str, Tuple[str, int, int]] = {}
        unique_containers: Set[str] = set()
        shared_groups: Dict[str, int] = {}
        active_shared: Set[str] = set()
        empty_shared: Set[str] = set()
        nonowning_local_aliases: Dict[str, Tuple[str, int]] = {}
        local_objects: Set[str] = set()
        next_group = 1
        reported = set()
        deleter_contracts = deleter_contracts or {}
        allocator_contracts = allocator_contracts or {}

        smart_decl = re.compile(
            r"\bstd\s*::\s*(unique_ptr|shared_ptr|weak_ptr)\s*<[^;{}]+?>\s*(" +
            _ID + r")\b(.*)$")
        make_decl = re.compile(
            r"\bauto\s+(" + _ID + r")\s*=\s*std\s*::\s*make_(unique|shared)\s*<")
        auto_smart_ctor = re.compile(
            r"\bauto\s+(" + _ID + r")\s*=\s*std\s*::\s*(unique_ptr|shared_ptr)"
            r"\s*<[^;{}]+?>\s*[({]\s*(.+)\s*[)}]\s*$")
        lock_assign = re.compile(
            r"(?:\bauto\b|\bstd\s*::\s*shared_ptr\s*<[^;{}]+?>)\s+(" + _ID +
            r")\s*=\s*(" + _ID + r")\s*\.\s*lock\s*\(\s*\)")
        get_assign = re.compile(
            r"(?:\bauto\b|[A-Za-z_]\w*(?:::\w+)*(?:\s*[*&])+)\s+(" + _ID +
            r")\s*=\s*(" + _ID + r")\s*\.\s*get\s*\(\s*\)")

        for lineno, statement in stmts:
            s = statement.strip()
            local_decl = re.search(
                r"(?:^|[;{}])\s*(?:const\s+)?[A-Za-z_:][\w:<>, ]*"
                r"(?:\s*[*&])?\s+(" + _ID + r")\s*(?:[=({]|$)", ";" + s)
            if local_decl:
                local_objects.add(local_decl.group(1))

            # A later reassignment ends the tracked relationship. Do this before
            # learning aliases/locks from the current statement so declarations are
            # not immediately erased.
            for raw in list(raw_aliases):
                if re.search(r"\b" + re.escape(raw) +
                             r"\s*(?<![=!<>])=(?!=)\s*(?!.*\.\s*get\s*\()", s):
                    raw_aliases.pop(raw, None)
            for raw in list(container_aliases):
                if re.search(r"\b" + re.escape(raw) +
                             r"\s*(?<![=!<>])=(?!=)\s*(?!.*\.\s*get\s*\()", s):
                    container_aliases.pop(raw, None)
            for strong in list(weak_locks):
                if re.search(r"\b" + re.escape(strong) +
                             r"\s*(?<![=!<>])=(?!=)", s):
                    weak_locks.pop(strong, None)
            for raw in list(control_blocks):
                if re.search(r"\b" + re.escape(raw) +
                             r"\s*(?<![=!<>])=(?!=)", s):
                    control_blocks.pop(raw, None)

            # Learn explicitly typed smart pointers and locally-created owners.
            declaration = smart_decl.search(s)
            if declaration:
                kind, variable, tail = declaration.groups()
                kinds[variable] = kind
                if kind == "shared_ptr":
                    copy_source = re.search(
                        r"(?:=|\(|\{)\s*(" + _ID + r")\s*(?:[,)}]|$)", tail)
                    source = copy_source.group(1) if copy_source else ""
                    if source in shared_groups and source in active_shared:
                        shared_groups[variable] = shared_groups[source]
                        active_shared.add(variable)
                    else:
                        shared_groups[variable] = next_group
                        next_group += 1
                        if tail.strip() in {"", "()", "{}", "= nullptr", "= NULL"}:
                            empty_shared.add(variable)
                        else:
                            active_shared.add(variable)

                    aliasing = re.search(
                        r"[({]\s*(" + _ID + r")\s*,\s*&\s*(" + _ID + r")\b", tail)
                    if aliasing and aliasing.group(2) in local_objects:
                        nonowning_local_aliases[variable] = (
                            aliasing.group(2), lineno)
                if kind in ("unique_ptr", "shared_ptr") and (
                        re.search(r"\bnew\b", tail) or
                        re.search(r"\bmake_(?:unique|shared)\s*<", tail)):
                    locally_owned[variable] = lineno

                # Constructing a second owner from owner.get() creates an unrelated
                # control block and therefore a deterministic double delete.
                get_owner = re.search(
                    r"(?:\(|\{)\s*(" + _ID + r")\s*\.\s*get\s*\(\s*\)\s*(?:\)|\})",
                    tail)
                if kind in ("unique_ptr", "shared_ptr") and get_owner:
                    source = get_owner.group(1)
                    if source in kinds and kinds[source] in ("unique_ptr", "shared_ptr"):
                        findings.append(self._mk(
                            filepath, lineno, "CWE-415", "Mandatory",
                            "duplicate-smartptr-owner",
                            f"'{variable}' takes ownership of '{source}.get()'. The two smart "
                            f"pointers have independent ownership state and will delete the "
                            f"same object. Move/copy the smart pointer itself instead.",
                            [{"line": locally_owned.get(source, lineno),
                              "desc": f"'{source}' owns the allocation"},
                             {"line": lineno,
                              "desc": f"'{variable}' creates another owner from {source}.get()"}],
                            k=f"get-owner:{variable}:{source}"))

                # Two direct shared_ptr(raw) constructions create two control blocks.
                raw_ctor = re.search(
                    r"(?:\(|\{)\s*(" + _ID + r")\s*(?:\)|\})", tail)
                if kind == "shared_ptr" and raw_ctor:
                    raw = raw_ctor.group(1)
                    if raw not in kinds:
                        if raw in control_blocks:
                            first_owner, first_line = control_blocks[raw]
                            findings.append(self._mk(
                                filepath, lineno, "CWE-415", "Mandatory",
                                "duplicate-smartptr-control-block",
                                f"'{variable}' creates a second shared_ptr control block for "
                                f"raw pointer '{raw}', already owned by '{first_owner}'. Both "
                                f"control blocks will delete the same allocation.",
                                [{"line": first_line,
                                  "desc": f"'{first_owner}' first adopts '{raw}'"},
                                 {"line": lineno,
                                  "desc": f"'{variable}' adopts '{raw}' again"}],
                                k=f"control-block:{raw}"))
                        else:
                            control_blocks[raw] = (variable, lineno)

            made = make_decl.search(s)
            if made:
                variable, kind = made.groups()
                kinds[variable] = kind + "_ptr"
                locally_owned[variable] = lineno
                if kind == "shared":
                    shared_groups[variable] = next_group
                    next_group += 1
                    active_shared.add(variable)

            container_decl = re.search(
                r"\bstd\s*::\s*(?:vector|deque|list)\s*<\s*std\s*::\s*unique_ptr\s*<"
                r"[^;{}]+?>\s*>\s*(" + _ID + r")\b", s)
            if container_decl:
                unique_containers.add(container_decl.group(1))

            container_get = re.search(
                r"(?:\bauto\b|[A-Za-z_]\w*(?:\s*[*&])+)\s+(" + _ID + r")\s*=\s*"
                r"(" + _ID + r")\s*\[[^\]]+\]\s*\.\s*get\s*\(\s*\)", s)
            if container_get and container_get.group(2) in unique_containers:
                raw, container = container_get.groups()
                container_aliases[raw] = (container, lineno, 0)

            # The equivalent `auto p = std::shared_ptr<T>(raw)` spelling carries
            # the same ownership semantics as an explicitly typed declaration.
            auto_ctor = auto_smart_ctor.search(s)
            if auto_ctor:
                variable, kind, argument = auto_ctor.groups()
                kinds[variable] = kind
                if kind == "shared_ptr":
                    alias_owner = re.match(r"\s*(" + _ID + r")\s*,", argument)
                    if alias_owner and alias_owner.group(1) in shared_groups:
                        owner = alias_owner.group(1)
                        shared_groups[variable] = shared_groups[owner]
                        if owner in active_shared:
                            active_shared.add(variable)
                        else:
                            empty_shared.add(variable)
                        local_target = re.match(
                            r"\s*" + re.escape(owner) + r"\s*,\s*&\s*(" +
                            _ID + r")\b", argument)
                        if local_target and local_target.group(1) in local_objects:
                            nonowning_local_aliases[variable] = (
                                local_target.group(1), lineno)
                    else:
                        shared_groups[variable] = next_group
                        next_group += 1
                        active_shared.add(variable)
                argument = argument.strip()
                if re.search(r"\bnew\b", argument):
                    locally_owned[variable] = lineno
                get_owner = re.fullmatch(
                    r"(" + _ID + r")\s*\.\s*get\s*\(\s*\)", argument)
                if get_owner and get_owner.group(1) in kinds:
                    source = get_owner.group(1)
                    findings.append(self._mk(
                        filepath, lineno, "CWE-415", "Mandatory",
                        "duplicate-smartptr-owner",
                        f"'{variable}' takes ownership of '{source}.get()'. The two "
                        f"smart pointers will delete the same object independently.",
                        [{"line": locally_owned.get(source, lineno),
                          "desc": f"'{source}' owns the allocation"},
                         {"line": lineno,
                          "desc": f"'{variable}' creates another owner from {source}.get()"}],
                        k=f"auto-get-owner:{variable}:{source}"))
                raw_arg = re.fullmatch(_ID, argument)
                if kind == "shared_ptr" and raw_arg and argument not in kinds:
                    if argument in control_blocks:
                        first_owner, first_line = control_blocks[argument]
                        findings.append(self._mk(
                            filepath, lineno, "CWE-415", "Mandatory",
                            "duplicate-smartptr-control-block",
                            f"'{variable}' creates a second shared_ptr control block for "
                            f"raw pointer '{argument}', already owned by '{first_owner}'.",
                            [{"line": first_line,
                              "desc": f"'{first_owner}' first adopts '{argument}'"},
                             {"line": lineno,
                              "desc": f"'{variable}' adopts '{argument}' again"}],
                            k=f"auto-control-block:{argument}"))
                    else:
                        control_blocks[argument] = (variable, lineno)

            # `auto copy = shared;` preserves the control block and contributes a
            # strong reference. It is not a new owner/control block.
            shared_copy = re.search(
                r"\bauto\s+(" + _ID + r")\s*=\s*(" + _ID + r")\s*$", s)
            if shared_copy and shared_copy.group(2) in shared_groups:
                variable, source = shared_copy.groups()
                kinds[variable] = "shared_ptr"
                shared_groups[variable] = shared_groups[source]
                if source in active_shared:
                    active_shared.add(variable)
                else:
                    empty_shared.add(variable)

            # reset(raw) is also an adoption operation; reset(other.get()) creates
            # duplicate ownership just like the constructor spelling.
            reset_adopt = re.search(
                r"\b(" + _ID + r")\s*\.\s*reset\s*\(\s*(" + _ID +
                r")(\s*\.\s*get\s*\(\s*\))?\s*\)", s)
            if reset_adopt:
                owner, source, from_get = reset_adopt.groups()
                if owner in kinds and kinds[owner] in ("unique_ptr", "shared_ptr"):
                    if from_get and source in kinds:
                        findings.append(self._mk(
                            filepath, lineno, "CWE-415", "Mandatory",
                            "duplicate-smartptr-owner",
                            f"'{owner}.reset({source}.get())' creates a second owner for "
                            f"the object managed by '{source}'.",
                            [{"line": locally_owned.get(source, lineno),
                              "desc": f"'{source}' owns the allocation"},
                             {"line": lineno,
                              "desc": f"'{owner}' adopts the same raw pointer"}],
                            k=f"reset-get-owner:{owner}:{source}"))
                    elif kinds[owner] == "shared_ptr" and source not in kinds:
                        if source in control_blocks:
                            first_owner, first_line = control_blocks[source]
                            findings.append(self._mk(
                                filepath, lineno, "CWE-415", "Mandatory",
                                "duplicate-smartptr-control-block",
                                f"'{owner}.reset({source})' creates another shared_ptr "
                                f"control block for raw pointer '{source}', already owned "
                                f"by '{first_owner}'.",
                                [{"line": first_line,
                                  "desc": f"'{first_owner}' first adopts '{source}'"},
                                 {"line": lineno,
                                  "desc": f"'{owner}' adopts '{source}' again"}],
                                k=f"reset-control-block:{source}"))
                        else:
                            control_blocks[source] = (owner, lineno)

            # shared_ptr<T>(this) creates a control block unrelated to the object's
            # existing owner. Keep this exact: a custom-deleter form is not inferred.
            if re.search(r"\bstd\s*::\s*shared_ptr\s*<[^;{}]+?>\s*[({]\s*this\s*[)}]", s):
                key = (lineno, "this")
                if key not in reported:
                    findings.append(self._mk(
                        filepath, lineno, "CWE-415", "Mandatory",
                        "shared-ptr-from-this",
                        "Constructing shared_ptr directly from 'this' creates a new control "
                        "block and can double-delete the object. In a shared-owned type, "
                        "inherit enable_shared_from_this and call shared_from_this().",
                        [{"line": lineno,
                          "desc": "independent shared_ptr control block created from this"}],
                        k="shared-this"))
                    reported.add(key)

            # Validate direct or locally inferred factory allocation against a
            # function-pointer custom deleter in this translation unit.
            custom_owner = re.search(
                r"\bstd\s*::\s*(?:shared_ptr|unique_ptr)\s*<[^;{}]+?>\s*(" + _ID +
                r")\s*[({]\s*(.+)\s*,\s*&?(" + _ID +
                r")(?:\s*[({]\s*[)}])?\s*[)}]\s*$", s)
            if custom_owner:
                variable, allocation, deleter = custom_owner.groups()
                allocation = allocation.strip()
                allocation_kind = None
                allocation_line = lineno
                if re.match(r"new\s+[^\[]+\[", allocation):
                    allocation_kind = "new[]"
                elif re.match(r"new\s+", allocation):
                    allocation_kind = "new"
                elif re.match(r"(?:std\s*::\s*)?(?:malloc|calloc|realloc)\s*\(", allocation):
                    allocation_kind = "heap"
                else:
                    factory = re.match(r"(" + _ID + r")\s*\(", allocation)
                    if factory and factory.group(1) in allocator_contracts:
                        allocation_kind, allocation_line = allocator_contracts[factory.group(1)]
                if allocation_kind and deleter in deleter_contracts:
                    release_kind, release_line = deleter_contracts[deleter]
                    if release_kind != allocation_kind:
                        findings.append(self._mk(
                            filepath, lineno, "CWE-762", "Mandatory",
                            "custom-deleter-mismatch",
                            f"Smart pointer '{variable}' adopts a {allocation_kind} object "
                            f"but custom deleter '{deleter}' releases it as {release_kind}. "
                            f"Use the allocator's matching release operation.",
                            [{"line": allocation_line,
                              "desc": f"allocation contract is {allocation_kind}"},
                             {"line": release_line,
                              "desc": f"'{deleter}' releases as {release_kind}"},
                             {"line": lineno,
                              "desc": f"'{variable}' binds incompatible custom deleter"}],
                            k=f"custom-deleter:{variable}:{deleter}"))

            # A raw pointer returned by get() is valid only while its smart owner keeps
            # the pointee. Record invalidation by reset/rebind and report later use.
            alias = get_assign.search(s)
            if alias and alias.group(2) in kinds:
                raw, owner = alias.groups()
                raw_aliases[raw] = (owner, lineno, 0)

            for raw, (owner, alias_line, invalid_line) in list(raw_aliases.items()):
                if invalid_line and self._deref(raw, s):
                    key = ("raw-after-reset", raw)
                    if key not in reported:
                        findings.append(self._mk(
                            filepath, lineno, "CWE-416", "Mandatory",
                            "raw-alias-after-smartptr-reset",
                            f"Raw alias '{raw}' is dereferenced after smart pointer "
                            f"'{owner}' released/replaced its pointee.",
                            [{"line": alias_line,
                              "desc": f"'{raw}' borrows {owner}.get()"},
                             {"line": invalid_line,
                              "desc": f"'{owner}' invalidates the borrowed pointee"},
                             {"line": lineno,
                              "desc": f"'{raw}' is dereferenced after invalidation"}],
                            k=f"raw-after-reset:{raw}"))
                        reported.add(key)

            for raw, (container, alias_line, invalid_line) in list(container_aliases.items()):
                if invalid_line and self._deref(raw, s):
                    key = ("container-alias", raw)
                    if key not in reported:
                        findings.append(self._mk(
                            filepath, lineno, "CWE-416", "Mandatory",
                            "stl-container-alias-invalidated",
                            f"Raw alias '{raw}' is dereferenced after unique_ptr container "
                            f"'{container}' destroyed its elements.",
                            [{"line": alias_line,
                              "desc": f"'{raw}' borrows pointee from '{container}'"},
                             {"line": invalid_line,
                              "desc": f"'{container}' destroys all owned elements"},
                             {"line": lineno,
                              "desc": f"'{raw}' dereferenced after container invalidation"}],
                            k=f"container-alias:{raw}"))
                        reported.add(key)

            # Returning get() from a smart pointer created in this function exports a
            # dangling pointer when the local owner is destroyed at return.
            returned = re.search(
                r"\breturn\s+(" + _ID + r")\s*\.\s*get\s*\(\s*\)", s)
            if returned:
                owner = returned.group(1)
                if owner in locally_owned:
                    findings.append(self._mk(
                        filepath, lineno, "CWE-562", "Mandatory",
                        "return-smartptr-get",
                        f"Returning '{owner}.get()' exposes a raw pointer to an object "
                        f"owned by local smart pointer '{owner}'. The owner is destroyed "
                        f"at return, so the caller receives a dangling pointer.",
                        [{"line": locally_owned[owner],
                          "desc": f"local smart pointer '{owner}' owns the object"},
                         {"line": lineno,
                          "desc": f"{owner}.get() escapes as a dangling return value"}],
                        k=f"return-get:{owner}"))

            returned_owner = re.search(r"\breturn\s+(" + _ID + r")\s*$", s)
            if returned_owner and returned_owner.group(1) in nonowning_local_aliases:
                alias = returned_owner.group(1)
                target, alias_line = nonowning_local_aliases[alias]
                findings.append(self._mk(
                    filepath, lineno, "CWE-562", "Mandatory",
                    "return-aliasing-sharedptr-local",
                    f"Aliasing shared_ptr '{alias}' is returned with its stored pointer "
                    f"targeting local object '{target}'. Its control block may remain "
                    f"alive, but the stack object is destroyed at return.",
                    [{"line": alias_line,
                      "desc": f"'{alias}' aliases address of local '{target}'"},
                     {"line": lineno,
                      "desc": f"'{alias}' escapes after '{target}' lifetime ends"}],
                    k=f"return-alias-local:{alias}:{target}"))

            # weak_ptr::lock() can fail. A separate guard that exits on failure proves
            # later dereferences safe; an if-initializer is scoped and safe in its body.
            for strong, (weak, lock_line) in list(weak_locks.items()):
                guarded_exit = re.search(
                    r"\bif\s*\(\s*(?:!\s*" + re.escape(strong) +
                    r"\b|" + re.escape(strong) +
                    r"\s*==\s*(?:nullptr|NULL))\s*\)\s*"
                    r"(?:\{\s*)?(?:return\b|throw\b|continue\b|break\b)", s)
                if guarded_exit:
                    weak_locks.pop(strong, None)
                    continue
                if self._deref_outside_positive_guard(strong, s):
                    key = ("weak-lock", strong)
                    if key not in reported:
                        findings.append(self._mk(
                            filepath, lineno, "CWE-476", "Mandatory",
                            "unchecked-weak-lock",
                            f"Result '{strong}' of '{weak}.lock()' is dereferenced without "
                            f"proving the weak pointer was not expired. Test the returned "
                            f"shared_ptr before use.",
                            [{"line": lock_line,
                              "desc": f"'{strong}' receives possibly-empty {weak}.lock()"},
                             {"line": lineno,
                              "desc": f"'{strong}' dereferenced without a successful-lock guard"}],
                            k=f"weak-lock:{strong}"))
                        reported.add(key)

            direct_lock = re.search(
                r"\b(" + _ID + r")\s*\.\s*lock\s*\(\s*\)\s*->", s)
            if direct_lock:
                weak = direct_lock.group(1)
                findings.append(self._mk(
                    filepath, lineno, "CWE-476", "Mandatory",
                    "unchecked-weak-lock",
                    f"Temporary result of '{weak}.lock()' is dereferenced without checking "
                    f"whether the weak pointer expired.",
                    [{"line": lineno,
                      "desc": f"possibly-empty {weak}.lock() dereferenced directly"}],
                    k=f"direct-weak-lock:{weak}"))

            locked = lock_assign.search(s)
            if locked and not re.match(r"^\s*if\s*\(", s):
                strong, weak = locked.groups()
                weak_locks[strong] = (weak, lineno)

            # Apply owner invalidation after checking uses on this statement. Shared
            # ownership is decided by the control-block group rather than by one
            # variable: resetting one copy does not destroy a pointee kept alive by
            # another strong owner in the same group.
            owner_events: Dict[str, Tuple[str, str]] = {}
            for owner in list(kinds):
                reset = re.search(
                    r"\b" + re.escape(owner) + r"\s*\.\s*reset\s*\((.*?)\)", s)
                assign = re.match(
                    r"^\s*" + re.escape(owner) +
                    r"\s*=\s*(?![=])(.+?)\s*$", s)
                if reset:
                    owner_events[owner] = ("reset", reset.group(1).strip())
                elif assign:
                    owner_events[owner] = ("assign", assign.group(1).strip())

            for owner, (event, replacement) in owner_events.items():
                if kinds.get(owner) != "shared_ptr":
                    for raw, (raw_owner, alias_line, invalid_line) in list(
                            raw_aliases.items()):
                        if not invalid_line and raw_owner == owner:
                            raw_aliases[raw] = (owner, alias_line, lineno)
                    continue

                old_group = shared_groups.get(owner)
                survivors = sorted(
                    candidate for candidate in active_shared
                    if candidate != owner and shared_groups.get(candidate) == old_group)
                for raw, (raw_owner, alias_line, invalid_line) in list(
                        raw_aliases.items()):
                    if invalid_line or raw_owner != owner:
                        continue
                    if survivors:
                        # Re-anchor the borrow to a surviving strong reference. This
                        # lets later reset of that last owner invalidate the raw alias.
                        raw_aliases[raw] = (survivors[0], alias_line, 0)
                    else:
                        raw_aliases[raw] = (owner, alias_line, lineno)

                active_shared.discard(owner)
                empty_shared.discard(owner)
                null_replacement = replacement in {"", "nullptr", "NULL", "{}"}
                copied = re.fullmatch(_ID, replacement)
                made_shared = re.search(r"\b(?:std\s*::\s*)?make_shared\s*<", replacement)
                if event == "assign" and copied and copied.group(0) in shared_groups:
                    source = copied.group(0)
                    shared_groups[owner] = shared_groups[source]
                    if source in active_shared:
                        active_shared.add(owner)
                    else:
                        empty_shared.add(owner)
                elif not null_replacement:
                    # reset(raw/new T), assignment from make_shared, or another
                    # construction expression creates/replaces the strong group.
                    shared_groups[owner] = next_group
                    next_group += 1
                    active_shared.add(owner)
                else:
                    empty_shared.add(owner)
            for raw, (container, alias_line, invalid_line) in list(container_aliases.items()):
                if invalid_line:
                    continue
                if (re.search(r"\b" + re.escape(container) +
                              r"\s*\.\s*clear\s*\(\s*\)", s) or
                        re.search(r"\b" + re.escape(container) +
                                  r"\s*=\s*\{\s*\}", s)):
                    container_aliases[raw] = (container, alias_line, lineno)

    def _allocator_resource_lifetime(self, filepath, source, clean, findings):
        """Stateful allocator, allocator_traits, pool, and PMR lifetime checks."""
        allocator_traits: Dict[str, Dict[str, bool]] = {}
        for cls in _CLASS_RE.finditer(source):
            name = cls.group(1)
            ob = cls.end() - 1
            body = source[ob:_brace_block(source, ob)]
            traits = {}
            for trait in ("is_always_equal", "propagate_on_container_swap",
                          "propagate_on_container_move_assignment"):
                value = re.search(
                    r"(?:using|typedef)[^;\n]*\b" + trait +
                    r"\b[^;\n]*std\s*::\s*(true_type|false_type)", body)
                if not value:
                    value = re.search(
                        r"\b" + trait +
                        r"\b\s*(?:=|\{)\s*(true|false)\b", body)
                if value:
                    traits[trait] = value.group(1) in {"true", "true_type"}
            if traits:
                allocator_traits[name] = traits

        resource_type = re.compile(
            r"(?:std\s*::\s*)?(?:pmr\s*::\s*)?"
            r"(?:monotonic_buffer_resource|unsynchronized_pool_resource|"
            r"synchronized_pool_resource|memory_resource)\b")
        generic_decl = re.compile(
            r"(?:^|[;{}])\s*([A-Za-z_:][\w:<>, ]*)\s+([A-Za-z_]\w*)\s*"
            r"(?:[=({;]|$)")
        traits_allocate = re.compile(
            r"(?:\bauto\b|[A-Za-z_:][\w:<>, ]*\s*[*&])\s+([A-Za-z_]\w*)\s*=\s*"
            r"std\s*::\s*allocator_traits\s*<\s*([^>]+)>\s*::\s*allocate\s*"
            r"\(\s*([A-Za-z_]\w*)\s*,\s*([^,)]+)")
        direct_allocate = re.compile(
            r"(?:\bauto\b|[A-Za-z_:][\w:<>, ]*\s*[*&])\s+([A-Za-z_]\w*)\s*=\s*"
            r"([A-Za-z_]\w*)\s*\.\s*allocate\s*\(\s*([^,)]+)")
        traits_deallocate = re.compile(
            r"std\s*::\s*allocator_traits\s*<\s*([^>]+)>\s*::\s*deallocate\s*"
            r"\(\s*([A-Za-z_]\w*)\s*,\s*([A-Za-z_]\w*)\s*,\s*([^,)]+)")
        direct_deallocate = re.compile(
            r"\b([A-Za-z_]\w*)\s*\.\s*deallocate\s*\(\s*"
            r"([A-Za-z_]\w*)\s*(?:,\s*([^,)]+))?")

        for function in _parse_functions(clean, source, "cpp"):
            variables: Dict[str, str] = {}
            local_resources: Set[str] = set()
            allocations: Dict[str, Dict[str, Any]] = {}
            pmr_containers: Dict[str, Dict[str, Any]] = {}
            containers: Dict[str, Dict[str, str]] = {}
            reported: Set[Tuple[str, str]] = set()

            for lineno, statement in _stmts(function.body):
                s = statement.strip()
                declaration = generic_decl.search(";" + s)
                if declaration:
                    declared_type = re.sub(r"\s+", "", declaration.group(1))
                    variable = declaration.group(2)
                    variables[variable] = declared_type
                    if resource_type.search(declared_type):
                        local_resources.add(variable)

                pmr = re.search(
                    r"\bstd\s*::\s*pmr\s*::\s*(?:vector|string|deque|list|map|set)"
                    r"(?:\s*<[^;{}]+>)?\s+([A-Za-z_]\w*)\s*[({]\s*&?"
                    r"([A-Za-z_]\w*)", s)
                if pmr and pmr.group(2) in local_resources:
                    pmr_containers[pmr.group(1)] = {
                        "resource": pmr.group(2), "line": lineno, "invalid": 0}

                # Track containers carrying an explicitly stateful allocator so the
                # allocator_traits swap precondition can be checked.
                container = re.search(
                    r"\bstd\s*::\s*(?:vector|deque|list|map|set)\s*<(.+)>\s+"
                    r"([A-Za-z_]\w*)\s*[({]\s*(.+)\s*[)}]\s*$", s)
                if container:
                    template_args, variable, initializer = container.groups()
                    for allocator_name in allocator_traits:
                        if re.search(r"\b" + re.escape(allocator_name) + r"\b",
                                     template_args):
                            containers[variable] = {
                                "allocator": allocator_name,
                                "initializer": re.sub(r"\s+", "", initializer),
                            }
                            break

                acquired = traits_allocate.search(s)
                if acquired:
                    pointer, allocator_type, owner, count = acquired.groups()
                    variables.setdefault(owner, re.sub(r"\s+", "", allocator_type))
                    allocations[pointer] = {
                        "owner": owner, "type": variables[owner], "line": lineno,
                        "count": count.strip(), "invalid": 0,
                        "resource": owner in local_resources,
                    }
                else:
                    acquired = direct_allocate.search(s)
                    if acquired:
                        pointer, owner, count = acquired.groups()
                        allocations[pointer] = {
                            "owner": owner, "type": variables.get(owner, ""),
                            "line": lineno, "count": count.strip(), "invalid": 0,
                            "resource": owner in local_resources,
                        }

                # Uses are checked before release/deallocation on this statement.
                for pointer, state in allocations.items():
                    if (state["invalid"] and (pointer, "use") not in reported and
                            self._deref(pointer, s)):
                        findings.append(self._mk(
                            filepath, lineno, "CWE-416", "Mandatory",
                            "allocator-storage-after-release",
                            f"Storage '{pointer}' is used after allocator/resource "
                            f"'{state['owner']}' released it.",
                            [{"line": state["line"],
                              "desc": f"'{pointer}' allocated by '{state['owner']}'"},
                             {"line": state["invalid"],
                              "desc": "allocation storage released"},
                             {"line": lineno,
                              "desc": f"'{pointer}' used after release"}],
                            k=f"allocator-uaf:{pointer}"))
                        reported.add((pointer, "use"))
                for variable, state in pmr_containers.items():
                    if (state["invalid"] and (variable, "use") not in reported and
                            self._view_use(variable, s)):
                        findings.append(self._mk(
                            filepath, lineno, "CWE-416", "Mandatory",
                            "pmr-container-after-resource-release",
                            f"PMR container '{variable}' is used after memory resource "
                            f"'{state['resource']}' was released.",
                            [{"line": state["line"],
                              "desc": f"'{variable}' uses '{state['resource']}'"},
                             {"line": state["invalid"],
                              "desc": f"'{state['resource']}.release() invalidates storage"},
                             {"line": lineno,
                              "desc": f"'{variable}' accesses released storage"}],
                            k=f"pmr-release:{variable}"))
                        reported.add((variable, "use"))

                deallocation = traits_deallocate.search(s)
                if deallocation:
                    allocator_type, owner, pointer, count = deallocation.groups()
                    variables.setdefault(owner, re.sub(r"\s+", "", allocator_type))
                    self._check_allocator_deallocation(
                        filepath, lineno, pointer, owner, count.strip(), variables,
                        allocator_traits, allocations, findings, reported)
                else:
                    deallocation = direct_deallocate.search(s)
                    if deallocation:
                        owner, pointer, count = deallocation.groups()
                        self._check_allocator_deallocation(
                            filepath, lineno, pointer, owner,
                            count.strip() if count else "", variables,
                            allocator_traits, allocations, findings, reported)

                released = re.search(
                    r"\b([A-Za-z_]\w*)\s*\.\s*release\s*\(\s*\)", s)
                if released and released.group(1) in local_resources:
                    resource = released.group(1)
                    for state in allocations.values():
                        if state["owner"] == resource and not state["invalid"]:
                            state["invalid"] = lineno
                    for state in pmr_containers.values():
                        if state["resource"] == resource and not state["invalid"]:
                            state["invalid"] = lineno

                returned = re.search(r"\breturn\s+([A-Za-z_]\w*)\s*$", s)
                if returned:
                    value = returned.group(1)
                    if value in allocations and allocations[value]["resource"]:
                        state = allocations[value]
                        findings.append(self._mk(
                            filepath, lineno, "CWE-562", "Mandatory",
                            "return-local-memory-resource-storage",
                            f"Pointer '{value}' escapes storage owned by local memory "
                            f"resource '{state['owner']}', which is destroyed at return.",
                            [{"line": state["line"], "desc": "resource allocation"},
                             {"line": lineno, "desc": "pointer escapes local resource"}],
                            k=f"return-resource:{value}"))
                    if value in pmr_containers:
                        state = pmr_containers[value]
                        findings.append(self._mk(
                            filepath, lineno, "CWE-562", "Mandatory",
                            "return-pmr-container-with-local-resource",
                            f"PMR container '{value}' is returned while its allocator "
                            f"points to local resource '{state['resource']}'.",
                            [{"line": state["line"],
                              "desc": "container binds local memory resource"},
                             {"line": lineno,
                              "desc": "container outlives memory resource"}],
                            k=f"return-pmr:{value}"))

                swap = re.search(
                    r"\b([A-Za-z_]\w*)\s*\.\s*swap\s*\(\s*([A-Za-z_]\w*)\s*\)", s)
                if swap and all(name in containers for name in swap.groups()):
                    left, right = swap.groups()
                    left_state, right_state = containers[left], containers[right]
                    allocator = left_state["allocator"]
                    traits = allocator_traits.get(allocator, {})
                    if (allocator == right_state["allocator"] and
                            traits.get("propagate_on_container_swap") is False and
                            traits.get("is_always_equal") is False and
                            left_state["initializer"] != right_state["initializer"]):
                        findings.append(self._mk(
                            filepath, lineno, "CWE-758", "Mandatory",
                            "unequal-nonpropagating-allocator-swap",
                            f"Containers '{left}' and '{right}' are swapped with unequal "
                            f"stateful allocators while propagate_on_container_swap and "
                            f"is_always_equal are false. Standard container swap has "
                            f"undefined behavior.",
                            [{"line": lineno,
                              "desc": "swap violates allocator_traits precondition"}],
                            k=f"allocator-swap:{left}:{right}"))

    def _check_allocator_deallocation(
            self, filepath, lineno, pointer, owner, count, variables,
            allocator_traits, allocations, findings, reported):
        state = allocations.get(pointer)
        if not state:
            return
        if state["invalid"]:
            key = (pointer, "double-free")
            if key not in reported:
                findings.append(self._mk(
                    filepath, lineno, "CWE-415", "Mandatory",
                    "allocator-double-deallocate",
                    f"Storage '{pointer}' is deallocated more than once.",
                    [{"line": state["line"], "desc": "storage allocated"},
                     {"line": state["invalid"], "desc": "first release"},
                     {"line": lineno, "desc": "second deallocation"}],
                    k=f"allocator-double:{pointer}"))
                reported.add(key)
            return
        source_owner = state["owner"]
        source_type = re.sub(r"<.*", "", state["type"].split("::")[-1])
        target_type_text = variables.get(owner, "")
        target_type = re.sub(r"<.*", "", target_type_text.split("::")[-1])
        compatible_equal = (
            source_type and source_type == target_type and
            allocator_traits.get(source_type, {}).get("is_always_equal") is True)
        if owner != source_owner and not compatible_equal:
            definite = bool(source_type and target_type and source_type != target_type) or state["resource"]
            category = ("allocator-type-mismatch" if definite
                        else "stateful-allocator-instance-mismatch")
            findings.append(self._mk(
                filepath, lineno, "CWE-762", "Mandatory" if definite else "Required",
                category,
                f"Storage '{pointer}' allocated by '{source_owner}' is deallocated by "
                f"'{owner}'. Stateful allocators/resources must use a compatible "
                f"instance for deallocation.",
                [{"line": state["line"],
                  "desc": f"'{source_owner}' allocates '{pointer}'"},
                 {"line": lineno,
                  "desc": f"different allocator '{owner}' deallocates it"}],
                k=f"allocator-owner:{pointer}:{owner}"))
        if (count and count.isdigit() and state["count"].isdigit() and
                count != state["count"]):
            findings.append(self._mk(
                filepath, lineno, "CWE-131", "Mandatory",
                "allocator-deallocation-count-mismatch",
                f"Storage '{pointer}' was allocated for {state['count']} element(s) "
                f"but deallocated with count {count}.",
                [{"line": state["line"], "desc": f"allocated count {state['count']}"},
                 {"line": lineno, "desc": f"deallocated count {count}"}],
                k=f"allocator-count:{pointer}"))
        state["invalid"] = lineno

    def _stl_iterator_lifetime(self, filepath, stmts, findings):
        """Container-aware iterator/reference invalidation with bounded capacity facts."""
        containers: Dict[str, Dict[str, Any]] = {}
        aliases: Dict[str, Dict[str, Any]] = {}
        reported: Set[str] = set()

        declaration = re.compile(
            r"\bstd\s*::\s*(vector|deque|list|map|set|unordered_map|unordered_set)"
            r"\s*<[^;{}]+>\s*(" + _ID + r")\s*(?:\(\s*(\d+)\s*\))?")
        string_declaration = re.compile(r"\bstd\s*::\s*string\s+(" + _ID + r")\b")
        iterator_alias = re.compile(
            r"(?:\bauto\b|\b[A-Za-z_:][\w:<>, ]*iterator)\s+(" + _ID + r")\s*=\s*"
            r"(" + _ID + r")\s*\.\s*(?:begin|cbegin|end|cend|find)\s*\(")
        reference_alias = re.compile(
            r"\bauto\s*&\s*(" + _ID + r")\s*=\s*(" + _ID +
            r")\s*(?:\[[^\]]+\]|\.\s*(?:front|back)\s*\(\s*\))")
        pointer_alias = re.compile(
            r"\bauto\s*\*?\s+(" + _ID + r")\s*=\s*&\s*(" + _ID +
            r")\s*(?:\[[^\]]+\]|\.\s*(?:front|back)\s*\(\s*\))")

        for lineno, statement in stmts:
            s = statement.strip()
            declared = declaration.search(s)
            if declared:
                kind, name, initial_size = declared.groups()
                size = int(initial_size) if initial_size is not None else 0
                containers[name] = {
                    "kind": kind, "size": size,
                    "capacity": size if initial_size is not None else 0,
                }
            string = string_declaration.search(s)
            if string:
                containers[string.group(1)] = {
                    "kind": "string", "size": None, "capacity": None,
                }

            # Rebinding an iterator/pointer/reference ends the old invalidation fact.
            for alias_name in list(aliases):
                if re.search(r"\b" + re.escape(alias_name) +
                             r"\s*(?<![=!<>])=(?!=)", s):
                    aliases.pop(alias_name, None)

            acquired = iterator_alias.search(s)
            if acquired and acquired.group(2) in containers:
                alias_name, container = acquired.groups()
                aliases[alias_name] = {
                    "container": container, "kind": "iterator", "line": lineno,
                    "invalid_line": 0, "possible": False, "reason": "",
                }
            for pattern, alias_kind in ((reference_alias, "reference"),
                                        (pointer_alias, "pointer")):
                acquired = pattern.search(s)
                if acquired and acquired.group(2) in containers:
                    alias_name, container = acquired.groups()
                    aliases[alias_name] = {
                        "container": container, "kind": alias_kind, "line": lineno,
                        "invalid_line": 0, "possible": False, "reason": "",
                    }

            # Report uses before applying mutations on this statement.
            for alias_name, state in list(aliases.items()):
                if not state["invalid_line"] or alias_name in reported:
                    continue
                if not self._iterator_use(alias_name, state["kind"], s):
                    continue
                category = ("stl-iterator-may-be-invalidated" if state["possible"]
                            else "stl-iterator-invalidated")
                qualifier = "may have been" if state["possible"] else "was"
                findings.append(self._mk(
                    filepath, lineno, "CWE-416",
                    "Required" if state["possible"] else "Mandatory", category,
                    f"STL {state['kind']} '{alias_name}' {qualifier} invalidated by "
                    f"{state['reason']} on container '{state['container']}' and is used "
                    f"afterward. Reacquire it after the mutation.",
                    [{"line": state["line"],
                      "desc": f"'{alias_name}' acquired from '{state['container']}'"},
                     {"line": state["invalid_line"], "desc": state["reason"]},
                     {"line": lineno,
                      "desc": f"invalidated {state['kind']} '{alias_name}' used"}],
                    k=f"stl-invalid:{alias_name}"))
                reported.add(alias_name)

            # Mutations are classified by the standard container invalidation family.
            for container, facts in containers.items():
                escaped = re.escape(container)
                mutation = re.search(
                    rf"\b{escaped}\s*\.\s*([A-Za-z_]\w*)\s*\((.*)\)", s)
                assigned_empty = re.search(rf"\b{escaped}\s*=\s*\{{\s*\}}", s)
                if not mutation and not assigned_empty:
                    continue
                operation = "assignment" if assigned_empty else mutation.group(1)
                args = "" if assigned_empty else mutation.group(2)

                kind = facts["kind"]
                if operation == "reserve" and kind in {"vector", "string"}:
                    amount = re.fullmatch(r"\s*(\d+)\s*", args)
                    new_capacity = int(amount.group(1)) if amount else None
                    old_capacity = facts["capacity"]
                    invalidates = new_capacity is None or old_capacity is None \
                        or new_capacity > old_capacity
                    if new_capacity is not None:
                        facts["capacity"] = max(old_capacity or 0, new_capacity)
                    if invalidates:
                        self._invalidate_stl_aliases(
                            aliases, container, lineno, True,
                            f"{container}.reserve() may reallocate storage")
                    continue

                if operation in {"clear", "assignment"}:
                    self._invalidate_stl_aliases(
                        aliases, container, lineno, False,
                        f"{container}.{operation} destroys/invalidates all elements")
                    facts["size"] = 0
                    continue

                vector_growth = operation in {
                    "push_back", "emplace_back", "insert", "emplace", "resize",
                    "append", "replace", "shrink_to_fit", "erase", "pop_back"}
                if kind in {"vector", "string"} and vector_growth:
                    possible = True
                    invalidates = True
                    if operation in {"push_back", "emplace_back"}:
                        size, capacity = facts["size"], facts["capacity"]
                        if size is not None and capacity is not None and size + 1 <= capacity:
                            invalidates = False
                        facts["size"] = None if size is None else size + 1
                    else:
                        facts["size"] = None
                    if invalidates:
                        self._invalidate_stl_aliases(
                            aliases, container, lineno, possible,
                            f"{container}.{operation}() may reallocate storage")
                    continue

                if kind == "deque" and operation in {
                        "push_back", "push_front", "emplace_back", "emplace_front",
                        "insert", "emplace", "erase", "pop_back", "pop_front"}:
                    self._invalidate_stl_aliases(
                        aliases, container, lineno, True,
                        f"{container}.{operation}() may invalidate deque iterators",
                        iterator_only=True)
                    continue

                if kind in {"list", "map", "set"} and operation == "erase":
                    self._invalidate_stl_aliases(
                        aliases, container, lineno, True,
                        f"{container}.erase() may remove the aliased element")
                    continue

                if kind in {"unordered_map", "unordered_set"}:
                    if operation in {"rehash", "reserve", "insert", "emplace"}:
                        self._invalidate_stl_aliases(
                            aliases, container, lineno, True,
                            f"{container}.{operation}() may rehash and invalidate iterators",
                            iterator_only=True)
                    elif operation == "erase":
                        self._invalidate_stl_aliases(
                            aliases, container, lineno, True,
                            f"{container}.erase() may remove the aliased element")

                # merge transfers only selected source nodes. Iterators to transferred
                # nodes are invalid while references/pointers remain valid.
                merge = re.search(
                    rf"\b{escaped}\s*\.\s*merge\s*\(\s*([A-Za-z_]\w*)", s)
                if merge:
                    self._invalidate_stl_aliases(
                        aliases, merge.group(1), lineno, True,
                        f"{container}.merge({merge.group(1)}) may transfer the iterated node",
                        iterator_only=True)

    def _borrowed_view_lifetime(self, filepath, stmts, findings):
        """Borrowed-range/view and node-handle lifetime checks for modern C++."""
        owners: Dict[str, Tuple[str, int]] = {}
        views: Dict[str, Dict[str, Any]] = {}
        node_handles: Dict[str, Dict[str, Any]] = {}
        locals_: Set[str] = set()
        reported: Set[Tuple[str, str]] = set()

        owner_decl = re.compile(
            r"\b(?:std\s*::\s*)?(string|vector|array|deque|list|map|set|"
            r"unordered_map|unordered_set)\s*(?:<[^;{}]+>)?\s+(" + _ID + r")\b")
        generic_local = re.compile(
            r"(?:^|[;{}])\s*(?:const\s+)?[A-Za-z_:][\w:<>, ]*(?:\s*[*&])?\s+(" +
            _ID + r")\s*(?:[=({]|$)")
        c_array_decl = re.compile(
            r"(?:^|[;{}])\s*(?:const\s+)?[A-Za-z_:][\w:<>, ]*\s+(" + _ID +
            r")\s*\[[^\]]+\]")

        for lineno, statement in stmts:
            s = statement.strip()
            declaration = owner_decl.search(s)
            if declaration:
                kind, owner = declaration.groups()
                owners[owner] = (kind, lineno)
                locals_.add(owner)
            local = generic_local.search(";" + s)
            if local:
                locals_.add(local.group(1))
            c_array = c_array_decl.search(";" + s)
            if c_array:
                owner = c_array.group(1)
                owners[owner] = ("c-array", lineno)
                locals_.add(owner)

            # Rebinding a view proves subsequent uses refer to the new source.
            for view in list(views):
                if re.search(r"\b" + re.escape(view) +
                             r"\s*(?<![=!<>])=(?!=)", s):
                    views.pop(view, None)

            # string_view/span directly backed by a named local owner.
            typed_view = re.search(
                r"\bstd\s*::\s*(string_view|span)\s*(?:<[^;{}]+>)?\s+(" + _ID +
                r")\s*(?:=|[({])\s*(" + _ID + r")\b", s)
            auto_view = re.search(
                r"\bauto\s+(" + _ID + r")\s*=\s*std\s*::\s*(string_view|span)"
                r"\s*(?:<[^;{}]+>)?\s*[({]\s*(" + _ID + r")\b", s)
            if typed_view:
                kind, view, owner = typed_view.groups()
                if owner in owners:
                    views[view] = self._view_state(kind, owner, lineno)
            if auto_view:
                view, kind, owner = auto_view.groups()
                if owner in owners:
                    views[view] = self._view_state(kind, owner, lineno)

            # Range adaptor pipelines over an lvalue are non-owning ref_views.
            pipeline = re.search(
                r"\bauto\s+(" + _ID + r")\s*=\s*(" + _ID +
                r")\s*\|\s*std\s*::\s*views\s*::", s)
            adaptor = re.search(
                r"\bauto\s+(" + _ID + r")\s*=\s*std\s*::\s*views\s*::"
                r"(?:all|filter|transform|take|drop|reverse)\s*\(\s*(" + _ID + r")\b", s)
            ref_view = re.search(
                r"\bauto\s+(" + _ID + r")\s*=\s*std\s*::\s*ranges\s*::"
                r"(?:ref_view|subrange)\s*(?:<[^;{}]+>)?\s*[({]\s*(" + _ID + r")\b", s)
            for match in (pipeline, adaptor, ref_view):
                if match and match.group(2) in owners:
                    views[match.group(1)] = self._view_state(
                        "ranges-view", match.group(2), lineno)

            # Temporary string/vector backing dies at the end of this declaration.
            temporary = re.search(
                r"\bstd\s*::\s*(?:string_view|span)\s*(?:<[^;{}]+>)?\s+(" + _ID +
                r")\s*(?:=|[({])\s*std\s*::\s*(string|vector)\s*(?:<[^;{}]+>)?\s*[({]", s)
            if temporary:
                view, owner_kind = temporary.groups()
                views[view] = {
                    "kind": "string_view" if owner_kind == "string" else "span",
                    "owner": f"temporary {owner_kind}", "line": lineno,
                    "invalid_line": lineno, "possible": False,
                    "reason": f"temporary std::{owner_kind} destroyed at full-expression end",
                }

            # Node extraction by key may produce an empty node handle. Extraction by
            # an iterator expression is treated as non-empty only for exact iterator IDs.
            extracted = re.search(
                r"\bauto\s+(" + _ID + r")\s*=\s*(" + _ID +
                r")\s*\.\s*extract\s*\(\s*([^)]*)\)", s)
            if extracted:
                node, container, argument = extracted.groups()
                node_handles[node] = {
                    "container": container, "line": lineno,
                    "maybe_empty": not bool(re.fullmatch(_ID, argument.strip())
                                             and argument.strip().lower().endswith("it")),
                }

            # A dominating empty check establishes that mapped/key/value access is valid.
            for node in list(node_handles):
                if re.search(
                        r"\bif\s*\(\s*(?:!\s*" + re.escape(node) + r"\b|" +
                        re.escape(node) + r"\s*\.\s*empty\s*\(\s*\))\s*\)\s*"
                        r"(?:\{\s*)?(?:return\b|throw\b|continue\b|break\b)", s):
                    node_handles[node]["maybe_empty"] = False
                if (node_handles[node]["maybe_empty"] and re.search(
                        r"\b" + re.escape(node) +
                        r"\s*\.\s*(?:mapped|key|value)\s*\(", s)):
                    key = ("node-empty", node)
                    if key not in reported:
                        findings.append(self._mk(
                            filepath, lineno, "CWE-476", "Required",
                            "unchecked-empty-node-handle",
                            f"Node handle '{node}' may be empty after extract(); accessing "
                            f"its key/mapped/value member requires a non-empty check.",
                            [{"line": node_handles[node]["line"],
                              "desc": f"'{node}' receives possibly-empty extracted node"},
                             {"line": lineno,
                              "desc": f"'{node}' accessed without an empty check"}],
                            k=f"empty-node:{node}"))
                        reported.add(key)

            # Uses after a backing owner mutation or temporary destruction.
            for view, state in list(views.items()):
                if state["invalid_line"] and self._view_use(view, s):
                    key = ("view-use", view)
                    if key not in reported:
                        findings.append(self._mk(
                            filepath, lineno, "CWE-416",
                            "Required" if state["possible"] else "Mandatory",
                            "borrowed-view-invalidated",
                            f"Borrowed {state['kind']} '{view}' references "
                            f"'{state['owner']}' after {state['reason']}.",
                            [{"line": state["line"],
                              "desc": f"'{view}' borrows from '{state['owner']}'"},
                             {"line": state["invalid_line"], "desc": state["reason"]},
                             {"line": lineno, "desc": f"invalid borrowed view '{view}' used"}],
                            k=f"borrowed-view:{view}"))
                        reported.add(key)

            # Returning a local-backed view or ranges adaptor exports a dangling borrow.
            returned = re.search(r"\breturn\s+(" + _ID + r")\b", s)
            if returned and returned.group(1) in views:
                view = returned.group(1)
                state = views[view]
                if state["owner"] in locals_:
                    findings.append(self._mk(
                        filepath, lineno, "CWE-562", "Mandatory",
                        "return-local-borrowed-view",
                        f"Returning '{view}' exports a {state['kind']} backed by local "
                        f"object '{state['owner']}', which is destroyed at return.",
                        [{"line": state["line"],
                          "desc": f"'{view}' borrows local '{state['owner']}'"},
                         {"line": lineno, "desc": "borrowed view escapes local lifetime"}],
                        k=f"return-view:{view}"))

            direct_return = re.search(
                r"\breturn\s+std\s*::\s*(string_view|span)\s*(?:<[^;{}]+>)?"
                r"\s*[({]\s*(" + _ID + r")\b", s)
            if direct_return and direct_return.group(2) in locals_:
                kind, owner = direct_return.groups()
                findings.append(self._mk(
                    filepath, lineno, "CWE-562", "Mandatory",
                    "return-local-borrowed-view",
                    f"Returning std::{kind} directly over local object '{owner}' exports "
                    f"a dangling borrowed view.",
                    [{"line": owners.get(owner, ("local", lineno))[1],
                      "desc": f"local backing object '{owner}' created"},
                     {"line": lineno, "desc": "borrowed view escapes local lifetime"}],
                    k=f"direct-return-view:{owner}"))

            # Returning a lambda with an explicit reference capture of a local stores
            # a dangling reference in the closure after this function returns.
            returned_lambda = re.search(r"\breturn\s*\[([^\]]*)\]", s)
            if returned_lambda:
                capture = returned_lambda.group(1)
                explicit = set(re.findall(r"&\s*(" + _ID + r")", capture))
                captured_locals = explicit & locals_
                if "&" in capture.split(",") or capture.strip().startswith("&"):
                    tail = s[returned_lambda.end():]
                    captured_locals.update(
                        name for name in locals_ if re.search(r"\b" + re.escape(name) + r"\b", tail))
                if captured_locals:
                    names = ", ".join(sorted(captured_locals))
                    findings.append(self._mk(
                        filepath, lineno, "CWE-562", "Mandatory",
                        "return-reference-capturing-lambda",
                        f"Returned lambda captures local object(s) {names} by reference. "
                        f"The closure outlives those stack objects.",
                        [{"line": lineno,
                          "desc": f"lambda returns with dangling reference capture(s): {names}"}],
                        k=f"lambda-ref:{names}"))

            # Apply owner mutations after checking uses in this statement.
            for view, state in views.items():
                if state["invalid_line"]:
                    continue
                owner = re.escape(state["owner"])
                mutation = re.search(
                    rf"\b{owner}\s*\.\s*(clear|reserve|shrink_to_fit|append|push_back|"
                    rf"emplace_back|insert|erase|replace|resize|assign)\s*\(", s)
                assignment = re.search(rf"\b{owner}\s*(?<![=!<>])=(?!=)", s)
                if mutation or assignment:
                    operation = mutation.group(1) if mutation else "assignment"
                    state["invalid_line"] = lineno
                    state["possible"] = operation not in {"clear", "assignment"}
                    state["reason"] = f"backing owner '{state['owner']}' {operation} may invalidate storage"

    @staticmethod
    def _view_state(kind: str, owner: str, line: int):
        return {"kind": kind, "owner": owner, "line": line,
                "invalid_line": 0, "possible": False, "reason": ""}

    @staticmethod
    def _view_use(variable: str, statement: str) -> bool:
        escaped = re.escape(variable)
        return bool(
            re.search(rf"\b{escaped}\s*(?:\[|\.|->)", statement)
            or re.search(rf"(?:^|[=(,{{;])\s*\*\s*{escaped}\b", statement))

    @staticmethod
    def _invalidate_stl_aliases(aliases, container, line, possible, reason,
                                iterator_only=False):
        for state in aliases.values():
            if state["container"] != container or state["invalid_line"]:
                continue
            if iterator_only and state["kind"] != "iterator":
                continue
            state["invalid_line"] = line
            state["possible"] = possible
            state["reason"] = reason

    @staticmethod
    def _iterator_use(variable: str, kind: str, statement: str) -> bool:
        escaped = re.escape(variable)
        if kind == "iterator":
            return bool(
                re.search(rf"\b{escaped}\s*(?:->|\[)", statement)
                or re.search(rf"(?:\+\+|--)\s*{escaped}\b|\b{escaped}\s*(?:\+\+|--)",
                             statement)
                or re.search(rf"(?:^|[=(,{{;])\s*\*\s*{escaped}\b", statement))
        if kind == "pointer":
            return CppResourceScanner._deref(variable, statement)
        return bool(re.search(rf"\b{escaped}\s*(?:\.|\[)", statement))

    @staticmethod
    def _deref(variable: str, statement: str) -> bool:
        return bool(
            re.search(r"\b" + re.escape(variable) + r"\s*(?:->|\[)", statement) or
            re.search(r"(?:^|[=(,{;])\s*\*\s*" + re.escape(variable) + r"\b", statement))

    @classmethod
    def _deref_outside_positive_guard(cls, variable: str, statement: str) -> bool:
        """Ignore dereferences lexically protected by ``if (shared)``.

        `_stmts` intentionally keeps a braced control statement together, and may
        append the following statement. Mask only the balanced guarded body so a
        dereference after the closing brace is still reported.
        """
        name = re.escape(variable)
        condition = re.compile(
            r"\bif\s*\(\s*(?:" + name +
            r"\b(?:\s*!=\s*(?:nullptr|NULL))?|(?:nullptr|NULL)\s*!=\s*" +
            name + r"\b)\s*\)")
        masked = statement
        offset = 0
        for match in list(condition.finditer(statement)):
            start = match.start() + offset
            pos = match.end() + offset
            while pos < len(masked) and masked[pos].isspace():
                pos += 1
            if pos < len(masked) and masked[pos] == "{":
                depth = 0
                end = pos
                while end < len(masked):
                    if masked[end] == "{":
                        depth += 1
                    elif masked[end] == "}":
                        depth -= 1
                        if depth == 0:
                            end += 1
                            break
                    end += 1
            else:
                semi = masked.find(";", pos)
                end = len(masked) if semi < 0 else semi + 1
            masked = masked[:start] + (" " * (end - start)) + masked[end:]
        return cls._deref(variable, masked)

    @staticmethod
    def _mk(filepath, line, cwe, sev, cat, desc, flow, k=""):
        return {"file": filepath, "line": line, "rule_id": f"Rule {cwe}", "standard": "CWE",
                "severity": sev, "cwe": cwe, "engine": "cpp-resource",
                "finding_type": "security", "security_category": cat, "description": desc,
                "flow": flow, "flow_text": "  →  ".join(f"line {s['line']}: {s['desc']}" for s in flow),
                "_k": k}
