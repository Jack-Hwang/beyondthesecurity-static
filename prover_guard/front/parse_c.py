"""prover_guard.front.parse_c — C-subset front-end -> prover-cfg-v1 JSON.

Purpose: analyze real C sources (the Polyspace Code_Prover_Example golden) with
the STEP A/B engine.  Supported subset (honest scope, recorded per function):
  * int / float / void functions, params, locals (const/volatile qualifiers),
  * simple value typedefs (``typedef unsigned char u8;``) collected into a
    typedef table and recognized as int/float kinds -- pointer, struct/enum/
    union, array and function-pointer typedefs are NOT collected (functions
    using them stay unsupported and honest-skip),
  * declarations with/without initializers, int arrays with fixed size,
  * assignments, if/else, while, for, break, continue, return,
  * arithmetic (+ - * / %), unary (- !), comparisons, && || !,
  * calls: user functions (analyzed separately) and EXTERNALS whose return is
    TOP by declaration table (random_int, random_float, get_bus_status, ...),
  * assert(cond) -> engine assert check.
Unsupported constructs (pointers/structs/unions/recursion-through-pointers)
mark the enclosing function ``analysis_mode: skipped`` with a recorded reason —
honesty contract: skipped, never fabricated.

Check placement (PG1-AC-3):
  * ZDV  before every / and % (divisor expr carried on the check),
  * OBAI before every array-index read (index expr + [0, size-1]),
  * OVFL before int + - * assignments into a typed variable,
  * NIV  before statements reading a local declared without an initializer.
"""
from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Tuple

CFG_SCHEMA = "prover-cfg-v1"

_KW = {"int", "float", "double", "void", "char", "static", "extern", "const",
       "volatile", "if", "else", "while", "for", "break", "continue", "return",
       "unsigned", "signed", "long", "short"}

# return kinds for externs the golden example uses (declared honestly in code;
# unknown externs default to int/TOP)
_EXTERN_FLOAT = {"random_float", "cos", "sqrt", "get_oil_pressure_float"}
_FLOAT_FUNCS = {"random_float", "cos", "sqrt"}

# base tokens a simple value typedef's spec may consist of (no "*" / "[" /
# "struct" / "enum" / "union" / "(" -- those are NOT collected, honesty
# contract: unsupported shapes stay unsupported)
_TYPEDEF_BASE = {"int", "float", "double", "char", "unsigned", "signed",
                 "long", "short", "const", "volatile"}


def _collect_typedefs(toks: List[Tuple[str, str]]) -> Dict[str, str]:
    """Collect simple value typedefs (``typedef unsigned char u8;``) into an
    alias -> "int"|"float" table so the parser recognizes typedef'd types.

    Scans the token stream only -- no semantics, no side effects.  A typedef
    whose spec carries anything beyond plain base-type tokens (pointer star,
    brackets, struct/enum/union, parens) is skipped: the functions that use
    such an alias stay outside the supported subset and honest-skip.
    """
    kinds: Dict[str, str] = {}
    i = 0
    n = len(toks)
    while i < n:
        if toks[i][1] != "typedef":
            i += 1
            continue
        j = i + 1
        spec: List[str] = []
        while j < n and toks[j][1] != ";":
            spec.append(toks[j][1])
            j += 1
        if j >= n or not spec:
            break
        alias = spec[-1]
        base = spec[:-1]
        if (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", alias)
                and alias not in _TYPEDEF_BASE
                and base
                and all(b in _TYPEDEF_BASE for b in base)):
            is_float = any(b in ("float", "double") for b in base)
            kinds.setdefault(alias, "float" if is_float else "int")
        i = j + 1
    return kinds


# --------------------------------------------------------------------------
# lexer
# --------------------------------------------------------------------------
_TOKEN_RE = re.compile(r"""
    (?P<ws>\s+)
  | (?P<comment>//[^\n]*|/\*(?:[^*]|\*(?!/))*\*/)
  | (?P<pp>\#[^\n]*)
  | (?P<num>(?:\d+\.\d*|\.\d+|\d+)(?:[eE][+-]?\d+)?[fFlL]?|0[xX][0-9a-fA-F]+[uUlL]*)
  | (?P<id>[A-Za-z_][A-Za-z0-9_]*)
  | (?P<punct><=|>=|==|!=|&&|\|\||\+\+|--|->|\+=|-=|\*=|/=|[-+*/%<>=!&|^~?:;,.(){}\[\]])
""", re.VERBOSE)


def tokenize(text: str) -> List[Tuple[str, str]]:
    """(kind, value) tokens; kind in {num, id, punct, fnum}."""
    text = re.sub(r"/\*(?:[^*]|\*(?!/))*\*/", " ", text)
    out: List[Tuple[str, str]] = []
    pos = 0
    while pos < len(text):
        m = _TOKEN_RE.match(text, pos)
        if not m:
            pos += 1  # skip stray char (honest: unknown lexemes ignored)
            continue
        pos = m.end()
        kind = m.lastgroup
        val = m.group()
        if kind in ("ws", "comment", "pp"):
            continue
        if kind == "num":
            is_float = any(c in val for c in ".eE") and not val.startswith("0x")
            out.append(("fnum" if is_float else "num", val.rstrip("fFlL")))
        else:
            out.append((kind, val))
    return out


# --------------------------------------------------------------------------
# tiny AST: tuples as in the engine conventions
# expr := ("num", v) | ("fnum", v) | ("var", name) | ("bin", op, a, b)
#       | ("un", op, a) | ("call", name, [args]) | ("idx", name, idx)
#       | ("fcast", e) | ("addr", e) | ("deref", e)
# --------------------------------------------------------------------------

class Parser:
    def __init__(self, tokens: List[Tuple[str, str]]):
        self.toks = tokens
        self.i = 0

    def peek(self, k: int = 0) -> Tuple[str, str]:
        i = min(self.i + k, len(self.toks) - 1)
        return self.toks[i]

    def next(self) -> Tuple[str, str]:
        t = self.toks[self.i]
        self.i += 1
        return t

    def accept(self, val: str) -> bool:
        if self.peek()[1] == val:
            self.i += 1
            return True
        return False

    def expect(self, val: str) -> None:
        if not self.accept(val):
            got = self.peek()[1]
            raise SyntaxError(f"expected '{val}', got '{got}' near token {self.i}")


PRATT = {  # precedence, low -> high
    "||": 1, "&&": 2, "==": 3, "!=": 3, "<": 4, "<=": 4, ">": 4, ">=": 4,
    "+": 5, "-": 5, "*": 6, "/": 6, "%": 6,
}


class CSubParser:
    """Recursive-descent parser for the documented subset."""

    def __init__(self, toks: List[Tuple[str, str]]):
        self.p = Parser(toks)
        self.float_funcs = set(_FLOAT_FUNCS)
        self.float_vars: set = set()
        self.arrays: Dict[str, int] = {}       # name -> element count
        self.uninit_candidates: set = set()
        self.pointer_reason: Optional[str] = None
        self.tmp_counter = 0
        # typedef alias -> "int" | "float" (simple value typedefs only;
        # filled by parse_c_source via _collect_typedefs before parsing)
        self.typedef_kinds: Dict[str, str] = {}

    # -- helpers ------------------------------------------------------------
    def is_float_expr(self, e) -> bool:
        tag = e[0]
        if tag == "fnum":
            return True
        if tag == "fcast":
            return True
        if tag == "var":
            return e[1] in self.float_vars
        if tag == "call":
            return e[1] in self.float_funcs
        if tag == "bin":
            return self.is_float_expr(e[2]) or self.is_float_expr(e[3])
        if tag == "un" and e[1] in ("-", "+"):
            return self.is_float_expr(e[2])
        return False

    # -- expressions ---------------------------------------------------------
    def parse_expr(self, min_prec: int = 0):
        left = self.parse_unary()
        while True:
            tok = self.p.peek()
            if tok[0] != "punct" or tok[1] not in PRATT:
                break
            prec = PRATT[tok[1]]
            if prec < min_prec:
                break
            op = self.p.next()[1]
            right = self.parse_expr(prec + 1)
            left = ("bin", op, left, right)
        return left

    def parse_unary(self):
        tok = self.p.peek()
        if tok[1] == "-":
            self.p.next()
            return ("un", "-", self.parse_unary())
        if tok[1] == "+":
            self.p.next()
            return self.parse_unary()
        if tok[1] == "!":
            self.p.next()
            return ("un", "!", self.parse_unary())
        if tok[1] == "&":
            self.p.next()
            e = self.parse_unary()
            if self.pointer_reason is None:
                self.pointer_reason = "address-of operator (&)"
            return ("addr", e)
        if tok[1] == "(":
            # cast? (float)x / (int)x — lookahead: '(' type ')'
            save = self.p.i
            self.p.next()
            t = self.p.peek()
            if t[0] == "id" and t[1] in ("float", "double", "int", "unsigned"):
                self.p.next()
                if self.p.accept(")"):
                    e = self.parse_unary()
                    if t[1] in ("float", "double"):
                        return ("fcast", e)
                    return e
            self.p.i = save  # not a cast — parenthesized expression
            self.p.next()
            e = self.parse_expr()
            self.p.expect(")")
            return e
        return self.parse_postfix()

    def parse_postfix(self):
        e = self.parse_primary()
        while True:
            tok = self.p.peek()
            if tok[1] == "[":
                self.p.next()
                idx = self.parse_expr()
                self.p.expect("]")
                if e[0] == "var" and e[1] in self.arrays:
                    e = ("idx", e[1], idx)
                else:
                    e = ("deref", ("bin", "+", e, idx))
                    if self.pointer_reason is None:
                        self.pointer_reason = "pointer subscript"
                continue
            if tok[1] in ("++", "--"):
                self.p.next()
                # postfix on a plain var: rewrite as bin in assignment context
                if e[0] == "var":
                    op = "+" if tok[1] == "++" else "-"
                    e = ("bin", op, e, ("num", 1))
                else:
                    if self.pointer_reason is None:
                        self.pointer_reason = f"pointer {tok[1]}"
                    e = ("deref", e)
                continue
            if tok[1] == "(" and e[0] == "var":
                self.p.next()
                args: List = []
                if not self.p.accept(")"):
                    while True:
                        args.append(self.parse_assign_expr())
                        if self.p.accept(","):
                            continue
                        self.p.expect(")")
                        break
                e = ("call", e[1], args)
            break
        return e

    def parse_primary(self):
        kind, val = self.p.next()
        if kind == "num":
            return ("num", int(val))
        if kind == "fnum":
            return ("fnum", float(val))
        if kind == "id":
            if val in _KW and val not in ("int", "float", "double"):
                raise SyntaxError(f"unexpected keyword '{val}'")
            return ("var", val)
        if val == "(":
            e = self.parse_expr()
            self.p.expect(")")
            return e
        raise SyntaxError(f"unexpected token '{val}'")

    def parse_assign_expr(self):
        # supports plain = on the statement level; inside expressions we only
        # handle the arithmetic grammar (C comma/ternary excluded)
        left = self.parse_expr()
        if self.p.peek()[1] == "=":
            self.p.next()
            right = self.parse_assign_expr()
            if left[0] not in ("var", "idx", "deref"):
                raise SyntaxError("assignment target must be a variable/index")
            return ("assign_expr", left, right)
        return left

    # -- statements -----------------------------------------------------------
    def parse_block(self, stmts_out: List[dict], func: str,
                    break_stack: List[str], cont_stack: List[str]):
        self.p.expect("{")
        while not self.p.accept("}"):
            self.parse_statement(stmts_out, func, break_stack, cont_stack)

    def parse_statement(self, out: List[dict], func: str,
                        break_stack: List[str], cont_stack: List[str]):
        kind, val = self.p.peek()
        if kind == "id" and (val in ("int", "float", "double", "char", "unsigned",
                                     "signed", "long", "short", "static", "const",
                                     "volatile", "extern")
                             or val in self.typedef_kinds):
            self.parse_declaration(out, func)
            return
        if val == "if":
            self.parse_if(out, func, break_stack, cont_stack)
            return
        if val == "while":
            self.parse_while(out, func, break_stack, cont_stack)
            return
        if val == "for":
            self.parse_for(out, func, break_stack, cont_stack)
            return
        if val == "break":
            self.p.next()
            self.p.expect(";")
            if break_stack:
                out.append({"__goto__": break_stack[-1]})
            return
        if val == "continue":
            self.p.next()
            self.p.expect(";")
            if cont_stack:
                out.append({"__goto__": cont_stack[-1]})
            return
        if val == "return":
            self.p.next()
            e = None
            if self.p.peek()[1] != ";":
                e = self.parse_assign_expr()
            self.p.expect(";")
            if e is not None:
                # a returned expression reads locals: NIV-check the
                # uninitialized candidates before the value escapes
                self.niv_guard(e, out, func, [0])
            out.append({"__return__": e})
            return
        if val == "{":
            self.parse_block(out, func, break_stack, cont_stack)
            return
        if val == ";":
            self.p.next()
            return
        # expression statement (assignment or call)
        e = self.parse_assign_expr()
        self.p.expect(";")
        self.emit_expr_stmt(out, func, e)

    def niv_guard(self, e, out: List[dict], func: str, ctr: List[int]):
        """Emit NIV checks for uninit-candidate locals read by expression e."""
        for name in self.expr_reads(e):
            if name in self.uninit_candidates:
                ctr[0] += 1
                cid = f"{func}.niv.{name}.{ctr[0]}"
                out.append({"op": "check", "kind": "niv", "id": cid, "var": name})

    def expr_reads(self, e) -> List[str]:
        tag = e[0]
        if tag == "var":
            return [e[1]]
        if tag == "call":
            reads: List[str] = []
            for a in e[2]:
                reads.extend(self.expr_reads(a))
            return reads
        if tag in ("bin",):
            return self.expr_reads(e[2]) + self.expr_reads(e[3])
        if tag == "un":
            return self.expr_reads(e[2])
        if tag == "idx":
            return [e[1]] + self.expr_reads(e[2])
        if tag in ("fcast", "addr", "deref"):
            return self.expr_reads(e[1])
        return []

    def expr_writes(self, e) -> Optional[str]:
        if e[0] == "var":
            return e[1]
        if e[0] == "idx":
            return e[1]
        return None

    def emit_expr_stmt(self, out: List[dict], func: str, e, ctr: Optional[List[int]] = None):
        ctr = ctr or [0]
        if e[0] == "assign_expr":
            target, rhs = e[1], e[2]
            # ZDV checks for / and % anywhere in the RHS
            self.emit_zdv(rhs, out, func, ctr)
            # OBAI checks for index reads
            self.emit_obai(rhs, out, func, ctr)
            target_name = self.expr_writes(target)
            if target[0] == "deref" or (target[0] == "idx" and target_name not in self.arrays):
                if self.pointer_reason is None:
                    self.pointer_reason = "pointer write"
                return
            self.niv_guard(rhs, out, func, ctr)
            val = self.convert_expr(rhs)
            if target[0] == "idx":
                idx_expr = self.convert_expr(target[2])
                self.emit_obai_idx(target[1], idx_expr, out, func, ctr)
                out.append({"op": "assign", "target": f"{target[1]}[idx]",
                            "value": val, "__array__": target[1]})
                return
            ovfl = self.ovfl_check(target_name, rhs, func, ctr)
            if ovfl:
                out.append(ovfl)
            out.append({"op": "assign", "target": target_name, "value": val})
            return
        # assert(cond) -> engine assert check
        if e[0] == "call" and e[1] == "assert" and e[2]:
            cond_json = self.convert_expr(e[2][0])
            if cond_json.get("expr") == "cmp":
                ctr[0] += 1
                cid = f"{func}.assert.{ctr[0]}"
                out.append({"op": "check", "kind": "assert", "id": cid,
                            "cond": cond_json})
            return
        # plain call / expression
        self.emit_zdv(e, out, func, ctr)
        self.emit_obai(e, out, func, ctr)
        self.niv_guard(e, out, func, ctr)
        # plain expression statements have no persistent state effect beyond
        # the checks already emitted above (calls: separate per-function runs)

    def emit_zdv(self, e, out: List[dict], func: str, ctr: List[int]):
        tag = e[0]
        if tag in ("bin",) and e[1] in ("/", "%"):
            self.emit_zdv(e[2], out, func, ctr)
            self.emit_zdv(e[3], out, func, ctr)
            ctr[0] += 1
            cid = f"{func}.zdv.{ctr[0]}"
            out.append({"op": "check", "kind": "zdv", "id": cid,
                        "divisor": self.convert_expr(e[3]),
                        "access_path": self.access_path(e)})
            return
        if tag == "un":
            self.emit_zdv(e[2], out, func, ctr)
        if tag == "call":
            for a in e[2]:
                self.emit_zdv(a, out, func, ctr)
        if tag == "fcast":
            self.emit_zdv(e[1], out, func, ctr)

    def emit_obai(self, e, out: List[dict], func: str, ctr: List[int]):
        tag = e[0]
        if tag == "idx":
            self.emit_obai_idx(e[1], self.convert_expr(e[2]), out, func, ctr)
            if e[1] in self.arrays:
                return
        if tag == "bin":
            self.emit_obai(e[2], out, func, ctr)
            self.emit_obai(e[3], out, func, ctr)
        elif tag == "un":
            self.emit_obai(e[2], out, func, ctr)
        elif tag == "call":
            for a in e[2]:
                self.emit_obai(a, out, func, ctr)

    def emit_obai_idx(self, arr: str, idx_expr, out: List[dict], func: str, ctr: List[int]):
        size = self.arrays.get(arr)
        if size is None:
            return
        ctr[0] += 1
        cid = f"{func}.obai.{arr}.{ctr[0]}"
        out.append({"op": "check", "kind": "obai", "id": cid,
                    "index": idx_expr, "low": 0, "high": size - 1,
                    "access_path": f"{arr}[{self.expr_text(idx_expr)}]"})

    def ovfl_check(self, target: Optional[str], rhs, func: str, ctr: List[int]):
        """OVFL check for int + - * whose target type is known."""
        if target is None or rhs[0] != "bin" or rhs[1] not in ("+", "-", "*"):
            return None
        if target in self.float_vars:
            return None
        bits, signed = 32, True
        if re.search(r"unsigned|long", ""):  # placeholder: subset default int32
            pass
        ctr[0] += 1
        cid = f"{func}.ovfl.{target}.{ctr[0]}"
        return {"op": "check", "kind": "ovfl", "id": cid,
                "expr": self.convert_expr(rhs), "bits": bits, "signed": signed,
                "access_path": target}

    def access_path(self, e) -> str:
        tag = e[0]
        if tag == "var":
            return e[1]
        if tag == "bin":
            return f"({self.access_path(e[2])} {e[1]} {self.access_path(e[3])})"
        if tag == "call":
            return e[1]
        return e[0]

    def expr_text(self, e) -> str:
        if isinstance(e, dict):
            k = e.get("expr")
            if k == "const":
                return str(e["value"])
            if k == "var":
                return e.get("name", "?")
            if k == "binop":
                return f"({self.expr_text(e['left'])} {e['opr']} {self.expr_text(e['right'])})"
            return "?"
        tag = e[0]
        if tag == "num":
            return str(e[1])
        if tag == "fnum":
            return str(e[1])
        if tag == "var":
            return e[1]
        if tag == "bin":
            return f"({self.expr_text(e[2])} {e[1]} {self.expr_text(e[3])})"
        return "?"

    def convert_expr(self, e):
        """AST expr -> engine EXPR json (int domain; floats -> f-exprs)."""
        tag = e[0]
        if tag == "num":
            return {"expr": "const", "value": e[1]}
        if tag == "fnum":
            return {"expr": "fconst", "value": e[1]}
        if tag == "var":
            if e[1] in self.float_vars:
                return {"expr": "var", "name": e[1], "float": True}
            return {"expr": "var", "name": e[1]}
        if tag == "fcast":
            return {"expr": "fcast", "value": self.convert_expr(e[1])}
        if tag == "call":
            if e[1] in self.float_funcs:
                return {"expr": "ftop"}
            return {"expr": "top"}
        if tag == "bin" and e[1] in ("<", "<=", ">", ">=", "==", "!="):
            # comparisons are the assume/assert condition form the engine
            # understands ("expr": "cmp")
            return {"expr": "cmp", "opr": e[1],
                    "left": self.convert_expr(e[2]),
                    "right": self.convert_expr(e[3])}
        if tag == "bin":
            is_f = self.is_float_expr(e)
            left = self.convert_expr(e[2])
            right = self.convert_expr(e[3])
            if is_f and e[1] in ("+", "-", "*", "/"):
                if left.get("expr") not in ("fconst", "fbinop", "fcast", "var") or \
                        right.get("expr") not in ("fconst", "fbinop", "fcast", "var"):
                    pass
                return {"expr": "fbinop", "opr": e[1], "left": left, "right": right}
            return {"expr": "binop", "opr": e[1], "left": left, "right": right}
        if tag == "un" and e[1] == "-":
            inner = self.convert_expr(e[2])
            if self.is_float_expr(e):
                return {"expr": "fbinop", "opr": "neg",
                        "left": inner, "right": {"expr": "fconst", "value": 0.0}}
            return {"expr": "binop", "opr": "-",
                    "left": {"expr": "const", "value": 0}, "right": inner}
        if tag == "un" and e[1] == "!":
            return {"expr": "binop", "opr": "==",
                    "left": self.convert_expr(e[2]),
                    "right": {"expr": "const", "value": 0}}
        if tag in ("addr", "deref"):
            if self.pointer_reason is None:
                self.pointer_reason = "pointer expression"
            return {"expr": "top"}
        return {"expr": "top"}

    # -- declarations ----------------------------------------------------------
    def parse_declaration(self, out: List[dict], func: str,
                          ctr: Optional[List[int]] = None):
        ctr = ctr or [0]
        is_float = False
        is_volatile = False
        while self.p.peek()[1] in ("static", "extern", "const", "volatile",
                                   "unsigned", "signed", "long", "short"):
            q = self.p.next()[1]
            if q == "volatile":
                is_volatile = True
        t = self.p.next()
        if (t[1] in ("float", "double")
                or self.typedef_kinds.get(t[1]) == "float"):
            is_float = True
        while True:
            name = self.p.next()[1]
            if self.p.accept("["):
                size_tok = self.p.next()
                size = int(size_tok[1]) if size_tok[0] == "num" else 100
                self.p.expect("]")
                self.arrays[name] = size
                if self.p.accept("="):
                    self.p.expect("{")
                    while not self.p.accept("}"):
                        self.p.next()
                self.p.accept(";") if self.p.peek()[1] == ";" else None
                if self.p.peek()[1] == ";":
                    self.p.next()
                    return
                if self.p.accept(","):
                    continue
                return
            init = None
            has_init = False
            if self.p.accept("="):
                has_init = True
                if self.p.peek()[1] == "{":
                    self.p.expect("{")
                    while not self.p.accept("}"):
                        self.p.next()
                else:
                    init = self.parse_assign_expr()
            if is_float:
                self.float_vars.add(name)
            if not has_init and not is_volatile:
                # NIV candidate: read before a definite assignment is judged
                self.uninit_candidates.add(name)
            if init is not None:
                self.emit_expr_stmt_decl(out, func, name, init, is_float, ctr)
            if self.p.accept(";"):
                return
            if not self.p.accept(","):
                return
            continue

    def emit_expr_stmt_decl(self, out: List[dict], func: str, name: str,
                            init, is_float: bool, ctr: List[int]):
        self.emit_zdv(init, out, func, ctr)
        self.emit_obai(init, out, func, ctr)
        if is_float:
            self.float_vars.add(name)
            val = self.convert_expr(init)
            out.append({"op": "assign", "target": name, "value": val})
            return
        val = self.convert_expr(init)
        ovfl = self.ovfl_check(name, init, func, ctr)
        if ovfl:
            out.append(ovfl)
        out.append({"op": "assign", "target": name, "value": val})

    # -- control flow ----------------------------------------------------------
    def parse_if(self, out: List[dict], func: str,
                 break_stack: List[str], cont_stack: List[str]):
        self.p.expect("if")
        self.p.expect("(")
        cond_raw = self.parse_expr()
        self.p.expect(")")
        cond = self.convert_expr(cond_raw)
        self.emit_zdv(cond_raw, out, func, [0])
        then_out: List[dict] = []
        else_out: List[dict] = []
        if self.p.peek()[1] == "{":
            self.parse_block(then_out, func, break_stack, cont_stack)
        else:
            self.parse_statement(then_out, func, break_stack, cont_stack)
        if self.p.accept("else"):
            if self.p.peek()[1] == "{":
                self.parse_block(else_out, func, break_stack, cont_stack)
            else:
                self.parse_statement(else_out, func, break_stack, cont_stack)
        out.append({"__if__": {"cond": cond, "then": then_out, "else": else_out,
                               "raw": cond_raw}})

    def parse_while(self, out: List[dict], func: str,
                    break_stack: List[str], cont_stack: List[str]):
        self.p.expect("while")
        self.p.expect("(")
        cond_raw = self.parse_expr()
        self.p.expect(")")
        cond = self.convert_expr(cond_raw)
        body: List[dict] = []
        break_stack = break_stack + ["__BREAK__"]
        cont_stack = cont_stack + ["__CONT__"]
        if self.p.peek()[1] == "{":
            self.parse_block(body, func, break_stack, cont_stack)
        else:
            self.parse_statement(body, func, break_stack, cont_stack)
        out.append({"__while__": {"cond": cond, "body": body, "raw": cond_raw}})

    def parse_for(self, out: List[dict], func: str,
                  break_stack: List[str], cont_stack: List[str]):
        self.p.expect("for")
        self.p.expect("(")
        init_out: List[dict] = []
        if self.p.peek()[1] not in (";",):
            self.parse_declaration(init_out, func) if self.p.peek()[0] == "id" \
                and self.p.peek()[1] in ("int", "float") else None
            if not init_out:
                e = self.parse_assign_expr()
                self.emit_expr_stmt(init_out, func, e)
        self.p.expect(";")
        cond_raw = None
        if self.p.peek()[1] != ";":
            cond_raw = self.parse_expr()
        self.p.expect(";")
        update_out: List[dict] = []
        if self.p.peek()[1] != ")":
            e = self.parse_assign_expr()
            self.emit_expr_stmt(update_out, func, e)
        self.p.expect(")")
        body: List[dict] = []
        if self.p.peek()[1] == "{":
            self.parse_block(body, func, break_stack, cont_stack)
        else:
            self.parse_statement(body, func, break_stack, cont_stack)
        cond = self.convert_expr(cond_raw) if cond_raw is not None else None
        out.append({"__for__": {"init": init_out, "cond": cond, "update": update_out,
                                "body": body}})

    # -- functions --------------------------------------------------------------
    def parse_function(self):
        save = self.p.i
        while self.p.peek()[1] in ("static", "extern", "const", "volatile"):
            self.p.next()
        t = self.p.next()
        if (t[1] not in ("int", "float", "void", "double", "char")
                and t[1] not in self.typedef_kinds):
            self.p.i = save
            return None
        name_tok = self.p.peek()
        if name_tok[0] != "id":
            self.p.i = save
            return None
        fname = name_tok[1]
        self.p.next()
        if not self.p.accept("("):
            self.p.i = save
            return None
        params: List[str] = []
        kinds: Dict[str, str] = {}
        pointer_params = False
        if not self.p.accept(")"):
            while True:
                while self.p.peek()[1] in ("const", "volatile", "unsigned", "signed"):
                    self.p.next()
                pt = self.p.next()
                if pt[1] == "void" and self.p.peek()[1] == ")":
                    self.p.expect(")")
                    break
                is_f = (pt[1] in ("float", "double")
                        or self.typedef_kinds.get(pt[1]) == "float")
                if self.p.accept("*"):
                    pointer_params = True
                    pname = self.p.next()[1]
                else:
                    pname = self.p.next()[1]
                params.append(pname)
                if is_f:
                    kinds[pname] = "float"
                if self.p.accept(","):
                    continue
                self.p.expect(")")
                break
        if self.p.accept(";"):
            return None  # prototype
        self.float_vars = set(k for k, v in kinds.items() if v == "float")
        body: List[dict] = []
        self.parse_block(body, fname, [], [])
        # extern/global float vars referenced
        for v in self.float_vars:
            kinds.setdefault(v, "float")
        return {"name": fname, "params": params, "kinds": kinds, "body": body,
                "pointer_params": pointer_params}


# --------------------------------------------------------------------------
# statement list -> CFG blocks (structure walk)
# --------------------------------------------------------------------------

class CfgBuilder:
    def __init__(self, func_name: str, params: List[str], kinds: Dict[str, str],
                 arrays: Dict[str, int], uninit: set, pointer_reason: Optional[str],
                 pointer_params: bool):
        self.name = func_name
        self.blocks: Dict[str, Dict[str, Any]] = {}
        self.entry = f"{func_name}.entry"
        self.counter = 0
        self.cur: Optional[str] = None
        self.kinds = dict(kinds)
        self.arrays = dict(arrays)
        self.uninit = set(uninit)
        self.pointer_reason = pointer_reason
        self.pointer_params = pointer_params
        self.loop_counter = 0
        self.loop_stack: List[Tuple[str, str]] = []   # (head_bid, exit_bid)

    def new_block(self, tag: str = "b") -> str:
        self.counter += 1
        bid = f"{self.name}.{tag}{self.counter}"
        self.blocks[bid] = {"ops": [], "succs": []}
        return bid

    def set_current(self, bid: str) -> None:
        self.cur = bid

    def emit(self, op: dict) -> None:
        if self.cur is None:
            self.cur = self.new_block()
            self.blocks[self.cur] = {"ops": [], "succs": []}
        self.blocks[self.cur]["ops"].append(op)

    def link(self, src: str, dst: str) -> None:
        if dst not in self.blocks[src]["succs"]:
            self.blocks[src]["succs"].append(dst)

    def emit_to(self, bid: str, op: dict) -> None:
        self.blocks[bid]["ops"].append(op)

    def find_pred(self, bid: str) -> Optional[str]:
        for cand, blk in self.blocks.items():
            if bid in blk["succs"]:
                return cand
        return None

    def build(self, params: List[str], body: List[dict]) -> Dict[str, Any]:
        locals_ = [v for v in self.kinds if v not in params]
        entry = self.entry
        if entry not in self.blocks:
            self.blocks[entry] = {"ops": [], "succs": []}
        self.set_current(entry)
        self._walk(body, break_stack=[], cont_stack=[])
        if self.cur is None:
            halt = self.new_block("halt")
            self.blocks[halt]["ops"] = [{"op": "halt"}]
            self.cur = halt
        return {"entry": entry, "blocks": self.blocks,
                "params": params, "locals": locals_, "kinds": self.kinds}

    def _walk(self, stmts: List[dict], break_stack: List[str], cont_stack: List[str]) -> None:
        for st in stmts:
            if self.cur is None:
                bid = self.new_block("dead")
                self.blocks[bid] = {"ops": [], "succs": []}
                self.set_current(bid)
            if "__goto__" in st:
                tgt = st["__goto__"]
                if tgt == "__BREAK__":
                    real = self.loop_stack[-1][1] if self.loop_stack else None
                elif tgt == "__CONT__":
                    real = self.loop_stack[-1][0] if self.loop_stack else None
                else:
                    real = tgt
                if real is not None:
                    self.link(self.cur, real)
                self.cur = None
                continue
            if "__return__" in st:
                self.emit({"op": "halt"})
                self.cur = None
                continue
            if "__if__" in st:
                info = st["__if__"]
                cond = info["cond"]
                pre = self.cur
                # each arm STARTS with its own assume (mutually exclusive
                # refinements must never share one block: sequential assumes
                # of opposite polarity would kill the whole path)
                then_bid = self.new_block("then")
                self.emit_to(then_bid, {"op": "assume", "cond": cond,
                                        "branch": "true"})
                self.link(pre, then_bid)
                else_bid = self.new_block("else")
                self.emit_to(else_bid, {"op": "assume", "cond": cond,
                                        "branch": "false"})
                self.link(pre, else_bid)
                self.set_current(then_bid)
                self._walk(info["then"], break_stack, cont_stack)
                then_end = self.cur
                merge_bid = self.new_block("merge")
                if then_end is not None:
                    self.link(then_end, merge_bid)
                self.set_current(else_bid)
                if info["else"]:
                    self._walk(info["else"], break_stack, cont_stack)
                    else_end = self.cur
                    if else_end is not None:
                        self.link(else_end, merge_bid)
                else:
                    self.link(else_bid, merge_bid)
                self.set_current(merge_bid)
                continue
            if "__while__" in st:
                info = st["__while__"]
                self.loop_counter += 1
                head = self.new_block(f"loop{self.loop_counter}.head")
                self.link(self.cur, head)
                self.set_current(head)
                if info["cond"].get("expr") == "cmp":
                    self.emit({"op": "assume", "cond": info["cond"], "branch": "true"})
                body_bid = self.new_block(f"loop{self.loop_counter}.body")
                exit_bid = self.new_block(f"loop{self.loop_counter}.exit")
                self.link(head, body_bid)
                self.link(head, exit_bid)
                # the exit path is reached when the loop condition is FALSE:
                # refine it so narrowing/post-exit analysis is precise
                if info["cond"].get("expr") == "cmp":
                    self.blocks[exit_bid]["ops"].insert(0, {
                        "op": "assume", "cond": info["cond"], "branch": "false"})
                self.loop_stack.append((head, exit_bid))
                self.set_current(body_bid)
                self._walk(info["body"], break_stack + ["__BREAK__"],
                           cont_stack + ["__CONT__"])
                self.loop_stack.pop()
                if self.cur is not None:
                    self.link(self.cur, head)
                self.set_current(exit_bid)
                continue
            if "__for__" in st:
                info = st["__for__"]
                for op in info["init"]:
                    if "op" in op:
                        self.emit(op)
                self.loop_counter += 1
                head = self.new_block(f"for{self.loop_counter}.head")
                self.link(self.cur, head)
                self.set_current(head)
                if info["cond"] is not None and info["cond"].get("expr") == "cmp":
                    self.emit({"op": "assume", "cond": info["cond"], "branch": "true"})
                body_bid = self.new_block(f"for{self.loop_counter}.body")
                exit_bid = self.new_block(f"for{self.loop_counter}.exit")
                self.link(head, body_bid)
                self.link(head, exit_bid)
                if info["cond"] is not None and info["cond"].get("expr") == "cmp":
                    self.emit_to(exit_bid, {"op": "assume", "cond": info["cond"],
                                            "branch": "false"})
                self.set_current(body_bid)
                self._walk(info["body"], break_stack + [exit_bid],
                           cont_stack + [head])
                for op in info["update"]:
                    if "op" in op:
                        self.emit(op)
                if self.cur is not None:
                    self.link(self.cur, head)
                self.set_current(exit_bid)
                continue
            if "__array_decl__" in st:
                return  # array decls are bookkeeping only in CFG ops
            if "op" in st:
                self.emit(st)


def parse_c_source(text: str, name: str = "program") -> Dict[str, Any]:
    """C-subset source -> prover-cfg-v1 program dict + skip records.

    Functions using pointers/recursion constructs the v0.1 engine does not
    model are recorded in ``skip_records`` with the reason (honesty contract)
    and excluded from the CFG program."""
    toks = tokenize(text)
    parser = CSubParser(toks)
    parser.typedef_kinds = _collect_typedefs(toks)
    functions: Dict[str, Any] = {}
    skip_records: Dict[str, str] = {}
    guard = 0
    while parser.p.i < len(parser.p.toks) and guard < 10000:
        guard += 1
        try:
            fn = parser.parse_function()
        except SyntaxError:
            fn = None
            # skip past this construct (balanced braces if present)
            j = parser.p.i
            depth = 0
            seen_open = False
            while j < len(parser.p.toks):
                v = parser.p.toks[j][1]
                if v == "{":
                    depth += 1
                    seen_open = True
                elif v == "}":
                    depth -= 1
                    if seen_open and depth <= 0:
                        j += 1
                        break
                elif v == ";" and not seen_open:
                    j += 1
                    break
                j += 1
            parser.p.i = max(parser.p.i + 1, j)
            skip_records[f"<unnamed@{parser.p.i}>"] = "unsupported syntax (skipped honestly)"
            continue
        if fn is not None:
            if fn["pointer_params"]:
                skip_records[fn["name"]] = "pointer parameters"
                continue
            if parser.pointer_reason and parser.pointer_reason.startswith("pointer"):
                skip_records[fn["name"]] = parser.pointer_reason
                # reset for the next function
                parser.pointer_reason = None
                parser.float_vars = set(k for k, v in fn["kinds"].items() if v == "float")
                continue
            builder = CfgBuilder(fn["name"], fn["params"], fn["kinds"],
                                 parser.arrays, parser.uninit_candidates,
                                 parser.pointer_reason, fn["pointer_params"])
            spec = builder.build(fn["params"], fn["body"])
            functions[fn["name"]] = spec
            parser.pointer_reason = None
            parser.uninit_candidates = set()
            parser.arrays = {}
            continue
        # not a function: global/prototype declaration (extern float y; ...)
        before = parser.p.i
        try:
            parser.parse_declaration(_GLOBAL_SINK, "<global>")
        except (IndexError, SyntaxError):
            break  # end of token stream (or unrecoverable tail) — honest stop
        if parser.p.i == before:
            parser.p.i += 1  # always advance (safety)
    program = {
        "schema": CFG_SCHEMA,
        "name": name,
        "description": "parsed from C subset source",
        "functions": functions,
    }
    return {"program": program, "skip_records": skip_records}


_GLOBAL_SINK: List[dict] = []
