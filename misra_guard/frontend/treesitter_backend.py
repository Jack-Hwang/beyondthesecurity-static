"""
tree-sitter backend — real C/C++ parsing for function discovery.

Walks the concrete syntax tree, collects every `function_definition` (free
functions, C++ methods, constructors/destructors, operator overloads, templated and
multi-line signatures alike), and returns each one's name, parameter names, and body
line range mapped onto the engine's already-cleaned lines.

Only the standard library `tree_sitter` runtime plus a grammar provider
(`tree_sitter_language_pack`, else the individual `tree_sitter_c`/`tree_sitter_cpp`
modules) are required; if none import, `available()` is False and the frontend
degrades to the heuristic parser.
"""
from typing import List, Tuple, Optional, Any

_PARSERS: dict = {}
_PROVIDER = None


def _provider():
    """Return a callable lang->Parser, or None. Tries the language pack first, then
    the standalone grammar modules."""
    global _PROVIDER
    if _PROVIDER is not None:
        return _PROVIDER if _PROVIDER is not False else None
    # 1) tree_sitter_language_pack (bundles many grammars)
    try:
        from tree_sitter_language_pack import get_parser
        _PROVIDER = lambda lang: get_parser("cpp" if lang == "cpp" else "c")
        return _PROVIDER
    except Exception:
        pass
    # 2) standalone grammar modules + Language/Parser
    try:
        from tree_sitter import Language, Parser
        import tree_sitter_c as tsc
        try:
            import tree_sitter_cpp as tscpp
        except Exception:
            tscpp = None

        def make(lang):
            mod = tscpp if (lang == "cpp" and tscpp) else tsc
            p = Parser()
            p.language = Language(mod.language())
            return p
        _PROVIDER = make
        return _PROVIDER
    except Exception:
        _PROVIDER = False
        return None


def available() -> bool:
    return _provider() is not None


def languages() -> List[str]:
    return ["c", "cpp"] if available() else []


def _parser(language: str):
    lang = "cpp" if language in ("cpp", "c++", "cxx", "cc", "hpp", "hh", "hxx") else "c"
    if lang not in _PARSERS:
        prov = _provider()
        if prov is None:
            return None
        _PARSERS[lang] = prov(lang)
    return _PARSERS[lang]


def parse(source_text: str, language: str = "c"):
    """Public: parse a translation unit into a tree-sitter tree, or None if no real
    backend is available / parsing fails. Shared by the frontend function-discovery
    API and the CST->IR lowering gateway (cst_ir), so both use one parser instance."""
    p = _parser(language) if available() else None
    if p is None:
        return None
    try:
        return p.parse(source_text.encode("utf-8", "ignore"))
    except Exception:
        return None


_NAME_LEAVES = {"identifier", "field_identifier", "type_identifier",
                "destructor_name", "operator_name", "qualified_identifier"}


def _function_declarator(node):
    """Descend a definition's declarator (through pointer/reference/parenthesized
    wrappers) to the innermost function_declarator."""
    d = node.child_by_field_name("declarator")
    seen = 0
    while d is not None and d.type != "function_declarator" and seen < 12:
        nd = d.child_by_field_name("declarator")
        if nd is None:
            break
        d, seen = nd, seen + 1
    return d if (d is not None and d.type == "function_declarator") else None


def _name_of(fdecl) -> str:
    if fdecl is None:
        return "?"
    nm = fdecl.child_by_field_name("declarator")
    if nm is None:
        return "?"
    text = nm.text.decode("utf-8", "ignore").strip()
    # qualified (Ns::Class::method / Class::~Class / operator==) → last segment
    if "::" in text:
        text = text.split("::")[-1].strip()
    return text or "?"


def _params_of(fdecl) -> List[str]:
    if fdecl is None:
        return []
    plist = fdecl.child_by_field_name("parameters")
    if plist is None:
        return []
    names: List[str] = []
    for ch in plist.named_children:
        if ch.type not in ("parameter_declaration", "optional_parameter_declaration"):
            continue
        d = ch.child_by_field_name("declarator")
        ident = _last_identifier(d) if d is not None else None
        if ident:
            names.append(ident)
    return names


def _last_identifier(node) -> Optional[str]:
    """Rightmost identifier leaf under a declarator (the parameter/variable name)."""
    if node is None:
        return None
    if node.type in ("identifier", "field_identifier"):
        return node.text.decode("utf-8", "ignore")
    found = None
    for ch in node.named_children:
        r = _last_identifier(ch)
        if r:
            found = r
    return found


def _collect(node, out):
    if node.type == "function_definition":
        body = node.child_by_field_name("body")
        if body is not None and body.type == "compound_statement":
            out.append(node)
    for ch in node.children:
        _collect(ch, out)


def functions(source_text: str, clean_lines: List[str], language: str = "c"
              ) -> Optional[List[Tuple[str, List[str], List[Tuple[int, str]]]]]:
    if not available():
        return None
    parser = _parser(language)
    if parser is None:
        return None
    try:
        tree = parser.parse(source_text.encode("utf-8", "ignore"))
    except Exception:
        return None
    defs: List[Any] = []
    _collect(tree.root_node, defs)
    n = len(clean_lines)
    results: List[Tuple[str, List[str], List[Tuple[int, str]]]] = []
    for fd in defs:
        body = fd.child_by_field_name("body")
        fdecl = _function_declarator(fd)
        name = _name_of(fdecl)
        params = _params_of(fdecl)
        o_line = body.start_point[0] + 1          # 1-based line of '{'
        c_line = body.end_point[0] + 1            # 1-based line of '}'
        if o_line < 1 or c_line > n or o_line > c_line:
            continue
        body_lines: List[Tuple[int, str]] = []
        for ln in range(o_line, c_line + 1):
            code = clean_lines[ln - 1]
            if ln == o_line:
                # strip the signature up to and including the body '{' (the signature
                # never contains a '{', so the first '{' on this cleaned line is it).
                seg = code.partition("{")[2]
            else:
                seg = code
            body_lines.append((ln, seg))
        results.append((name, params, body_lines))
    return results
