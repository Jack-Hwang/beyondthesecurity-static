"""
Real parsing frontend for the static-analysis engines — the first step in retiring
regex/brace-counting function discovery.

The engines historically found functions with a regex header match plus manual brace
counting (`_parse_functions`). That is brittle: it misses multi-line signatures,
trailing-return types (`auto f() -> int`), constructor init-lists (`C() : x_(0) {`),
complex declarators (function-pointer returns), and most C++ member/operator/template
definitions — a missed function means the engine analyses nothing there (a silent
false negative).

This package provides a REAL parser (tree-sitter, a full C/C++ grammar) behind a
small, engine-agnostic API:

    from misra_guard import frontend
    if frontend.available():
        funcs = frontend.functions(source_text, clean_lines, language="c")

`functions()` returns `[(name, params, body_lines)]` where `body_lines` is the same
`(lineno, cleaned_code)` shape the engines' splitters already consume — so an engine
swaps its `_parse_functions` for `frontend.functions(...)` and keeps the rest.

HONESTY: when tree-sitter is not installed, `available()` is False and `functions()`
returns None, so the caller falls back to the heuristic parser and reports
`frontend="heuristic-fallback"` in engine_health — the real-frontend result is never
simulated.
"""
from typing import List, Tuple, Optional, Any

_BACKEND = None
_TRIED = False


def _load():
    global _BACKEND, _TRIED
    if _TRIED:
        return _BACKEND
    _TRIED = True
    try:
        from misra_guard.frontend import treesitter_backend as ts
        if ts.available():
            _BACKEND = ts
    except Exception:
        _BACKEND = None
    return _BACKEND


def available() -> bool:
    return _load() is not None


def backend_name() -> str:
    return "tree-sitter" if available() else "heuristic-fallback"


def capability() -> dict:
    b = _load()
    return {"frontend": backend_name(), "available": b is not None,
            "languages": (b.languages() if b else []),
            "note": ("real C/C++ grammar (tree-sitter)" if b else
                     "tree-sitter not installed — engines use the heuristic parser "
                     "(pip install tree-sitter tree-sitter-language-pack to enable)")}


def functions(source_text: str, clean_lines: List[str], language: str = "c"
              ) -> Optional[List[Tuple[str, List[str], List[Tuple[int, str]]]]]:
    """Return [(name, params, body_lines)] parsed from a REAL grammar, or None if no
    real backend is available. `clean_lines` are the engine's comment-stripped/
    string-blanked lines; body_lines reuse them so column/cleaning conventions match."""
    b = _load()
    if b is None:
        return None
    return b.functions(source_text, clean_lines, language)
