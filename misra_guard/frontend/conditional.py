"""Compilation-context aware conditional-preprocessor lowering.

This is deliberately not a C preprocessor replacement.  It provides the safe,
deterministic subset needed before the native semantic engines run: command-line
``-D``/``-U`` definitions, in-file object-like ``#define``/``#undef`` directives,
and nested conditional groups.  Inactive text is replaced by blank lines so every
diagnostic keeps its original source line.

No compiler command is executed and expressions are never passed to ``eval``.
Unsupported expressions are recorded as partial evidence instead of being silently
reported as compiler-accurate.
"""
from __future__ import annotations

import re
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple


_DIRECTIVE = re.compile(r"^\s*#\s*([A-Za-z_]\w*)\b(.*)$")
_IDENT = re.compile(r"^[A-Za-z_]\w*$")
_DEFINE = re.compile(r"^\s*([A-Za-z_]\w*)(.*)$", re.S)
_TOKEN = re.compile(
    r"\s*(?:(0[xX][0-9A-Fa-f]+(?:[uUlL]+)?)|"
    r"(0[bB][01]+(?:[uUlL]+)?)|(0[0-7]+(?:[uUlL]+)?)|"
    r"([1-9][0-9]*[uUlL]*|0[uUlL]*)|([A-Za-z_]\w*)|"
    r"(\|\||&&|==|!=|<=|>=|<<|>>|[()!~+\-*/%<>&^|?:]))"
)


class _ExpressionError(ValueError):
    pass


def _strip_integer_suffix(token: str) -> str:
    return re.sub(r"[uUlL]+$", "", token)


class _ExpressionParser:
    """Small integer constant-expression parser using C-like precedence."""

    def __init__(self, expression: str, macros: Mapping[str, str],
                 resolving: Optional[set[str]] = None):
        self.macros = macros
        self.resolving = set(resolving or ())
        self.tokens: List[Tuple[str, str]] = []
        position = 0
        while position < len(expression):
            match = _TOKEN.match(expression, position)
            if not match:
                if expression[position:].strip() == "":
                    position = len(expression)
                    break
                raise _ExpressionError(
                    f"unsupported token near {expression[position:position + 20]!r}")
            groups = match.groups()
            if groups[0] is not None:
                self.tokens.append(("int", groups[0]))
            elif groups[1] is not None:
                self.tokens.append(("int", groups[1]))
            elif groups[2] is not None:
                self.tokens.append(("int", groups[2]))
            elif groups[3] is not None:
                self.tokens.append(("int", groups[3]))
            elif groups[4] is not None:
                self.tokens.append(("ident", groups[4]))
            else:
                self.tokens.append(("op", groups[5]))
            position = match.end()
        self.index = 0

    def parse(self) -> int:
        if not self.tokens:
            raise _ExpressionError("empty expression")
        value = self._conditional()
        if self.index != len(self.tokens):
            raise _ExpressionError(f"unexpected token {self.tokens[self.index][1]!r}")
        return int(value)

    def _peek(self, value: Optional[str] = None) -> bool:
        if self.index >= len(self.tokens):
            return False
        return value is None or self.tokens[self.index][1] == value

    def _take(self, value: Optional[str] = None) -> Tuple[str, str]:
        if not self._peek(value):
            expected = value or "token"
            raise _ExpressionError(f"expected {expected}")
        token = self.tokens[self.index]
        self.index += 1
        return token

    def _conditional(self) -> int:
        condition = self._logical_or()
        if self._peek("?"):
            self._take("?")
            when_true = self._conditional()
            self._take(":")
            when_false = self._conditional()
            return when_true if condition else when_false
        return condition

    def _binary(self, lower, operators: Sequence[str], apply) -> int:
        left = lower()
        while self._peek() and self.tokens[self.index][1] in operators:
            operator = self._take()[1]
            right = lower()
            left = apply(operator, left, right)
        return left

    def _logical_or(self) -> int:
        return self._binary(self._logical_and, ("||",),
                            lambda _o, a, b: int(bool(a) or bool(b)))

    def _logical_and(self) -> int:
        return self._binary(self._bit_or, ("&&",),
                            lambda _o, a, b: int(bool(a) and bool(b)))

    def _bit_or(self) -> int:
        return self._binary(self._bit_xor, ("|",), lambda _o, a, b: a | b)

    def _bit_xor(self) -> int:
        return self._binary(self._bit_and, ("^",), lambda _o, a, b: a ^ b)

    def _bit_and(self) -> int:
        return self._binary(self._equality, ("&",), lambda _o, a, b: a & b)

    def _equality(self) -> int:
        return self._binary(
            self._relational, ("==", "!="),
            lambda op, a, b: int(a == b) if op == "==" else int(a != b))

    def _relational(self) -> int:
        def compare(op: str, left: int, right: int) -> int:
            return int({"<": left < right, "<=": left <= right,
                        ">": left > right, ">=": left >= right}[op])
        return self._binary(self._shift, ("<", "<=", ">", ">="), compare)

    def _shift(self) -> int:
        def shift(op: str, left: int, right: int) -> int:
            if right < 0:
                raise _ExpressionError("negative shift")
            return left << right if op == "<<" else left >> right
        return self._binary(self._add, ("<<", ">>"), shift)

    def _add(self) -> int:
        return self._binary(self._multiply, ("+", "-"),
                            lambda op, a, b: a + b if op == "+" else a - b)

    def _multiply(self) -> int:
        def arithmetic(op: str, left: int, right: int) -> int:
            if op in ("/", "%") and right == 0:
                raise _ExpressionError("division by zero")
            if op == "*":
                return left * right
            if op == "/":
                return int(left / right)
            return left - int(left / right) * right
        return self._binary(self._unary, ("*", "/", "%"), arithmetic)

    def _unary(self) -> int:
        if self._peek("!"):
            self._take()
            return int(not self._unary())
        if self._peek("~"):
            self._take()
            return ~self._unary()
        if self._peek("+"):
            self._take()
            return +self._unary()
        if self._peek("-"):
            self._take()
            return -self._unary()
        if self._peek() and self.tokens[self.index] == ("ident", "defined"):
            self._take()
            if self._peek("("):
                self._take("(")
                kind, name = self._take()
                self._take(")")
            else:
                kind, name = self._take()
            if kind != "ident" or not _IDENT.match(name):
                raise _ExpressionError("defined expects an identifier")
            return int(name in self.macros)
        return self._primary()

    def _primary(self) -> int:
        if self._peek("("):
            self._take("(")
            value = self._conditional()
            self._take(")")
            return value
        kind, value = self._take()
        if kind == "int":
            literal = _strip_integer_suffix(value)
            if literal.lower().startswith("0b"):
                return int(literal[2:], 2)
            if literal.lower().startswith("0x"):
                return int(literal[2:], 16)
            if len(literal) > 1 and literal.startswith("0"):
                return int(literal, 8)
            return int(literal, 10)
        if kind != "ident":
            raise _ExpressionError(f"expected primary expression, got {value!r}")
        # The C preprocessor replaces an undefined identifier with zero.
        if value not in self.macros:
            return 0
        if value in self.resolving:
            raise _ExpressionError(f"recursive macro {value}")
        replacement = self.macros[value].strip() or "1"
        return _ExpressionParser(
            replacement, self.macros, self.resolving | {value}).parse()


def evaluate_expression(expression: str, macros: Mapping[str, str]) -> Tuple[bool, bool, str]:
    """Return ``(truth, exact, reason)`` for a preprocessor condition."""
    try:
        value = _ExpressionParser(expression, macros).parse()
        return bool(value), True, ""
    except (ArithmeticError, ValueError) as exc:
        # Keep the first branch for recall, but explicitly mark the lowering partial.
        return True, False, str(exc)


def macro_environment(defines: Iterable[str] = (), undefines: Iterable[str] = (),
                      language: str = "", standard: str = "") -> Dict[str, str]:
    macros: Dict[str, str] = {}
    lang = language.lower()
    std = standard.lower()
    if "++" in lang or std.startswith(("c++", "gnu++")):
        cpp_versions = {"98": "199711L", "03": "199711L", "11": "201103L",
                        "14": "201402L", "17": "201703L", "20": "202002L",
                        "23": "202302L", "26": "202400L"}
        version = next((value for key, value in cpp_versions.items() if key in std),
                       "202002L")
        macros["__cplusplus"] = version
    elif lang:
        macros["__STDC__"] = "1"
        c_versions = {"90": "199409L", "99": "199901L", "11": "201112L",
                      "17": "201710L", "18": "201710L", "23": "202311L"}
        version = next((value for key, value in c_versions.items() if key in std), "")
        if version:
            macros["__STDC_VERSION__"] = version
    for item in defines:
        name, separator, value = str(item).partition("=")
        name = name.strip()
        if _IDENT.match(name):
            macros[name] = value if separator else "1"
    for item in undefines:
        macros.pop(str(item).strip(), None)
    return macros


@dataclass
class LoweringResult:
    source: str
    exact: bool
    metrics: Dict[str, int] = field(default_factory=dict)
    notes: List[str] = field(default_factory=list)


def _blank(line: str) -> str:
    if line.endswith("\r\n"):
        return "\r\n"
    if line.endswith("\n") or line.endswith("\r"):
        return line[-1]
    return ""


def lower_source(source: str, defines: Iterable[str] = (),
                 undefines: Iterable[str] = (), language: str = "",
                 standard: str = "") -> LoweringResult:
    """Lower conditional groups while preserving the physical line map."""
    macros = macro_environment(defines, undefines, language, standard)
    lines = source.splitlines(keepends=True)
    output = list(lines)
    stack: List[Dict[str, Any]] = []
    active = True
    exact = True
    notes: List[str] = []
    metrics = {"conditional_blocks": 0, "directive_lines": 0,
               "inactive_lines": 0, "unknown_expressions": 0,
               "malformed_directives": 0, "macro_definitions": 0}
    index = 0
    while index < len(lines):
        line = lines[index]
        match = _DIRECTIVE.match(line)
        if not match:
            if not active:
                output[index] = _blank(line)
                metrics["inactive_lines"] += 1
            index += 1
            continue

        # Join backslash-continued directives for expression parsing while blanking
        # every physical directive line independently.
        directive_lines = [index]
        logical = line.rstrip("\r\n")
        while logical.endswith("\\") and index + 1 < len(lines):
            logical = logical[:-1] + lines[index + 1].rstrip("\r\n")
            index += 1
            directive_lines.append(index)
        rematch = _DIRECTIVE.match(logical)
        keyword = (rematch.group(1) if rematch else match.group(1)).lower()
        argument = (rematch.group(2) if rematch else match.group(2)).strip()
        for line_index in directive_lines:
            output[line_index] = _blank(lines[line_index])
        metrics["directive_lines"] += len(directive_lines)

        if keyword in ("if", "ifdef", "ifndef"):
            metrics["conditional_blocks"] += 1
            parent_active = active
            if keyword == "ifdef":
                condition, condition_exact, reason = argument in macros, True, ""
            elif keyword == "ifndef":
                condition, condition_exact, reason = argument not in macros, True, ""
            else:
                condition, condition_exact, reason = evaluate_expression(argument, macros)
            if not condition_exact and parent_active:
                exact = False
                metrics["unknown_expressions"] += 1
                notes.append(f"line {directive_lines[0] + 1}: {reason}")
            current = bool(parent_active and condition)
            stack.append({"parent": parent_active, "taken": current,
                          "active": current, "else": False})
            active = current
        elif keyword == "elif":
            if not stack or stack[-1]["else"]:
                exact = False
                metrics["malformed_directives"] += 1
                notes.append(f"line {directive_lines[0] + 1}: unmatched #elif")
            else:
                frame = stack[-1]
                condition, condition_exact, reason = evaluate_expression(argument, macros)
                if not condition_exact and frame["parent"] and not frame["taken"]:
                    exact = False
                    metrics["unknown_expressions"] += 1
                    notes.append(f"line {directive_lines[0] + 1}: {reason}")
                current = bool(frame["parent"] and not frame["taken"] and condition)
                frame["active"] = current
                frame["taken"] = bool(frame["taken"] or current)
                active = current
        elif keyword == "else":
            if not stack or stack[-1]["else"]:
                exact = False
                metrics["malformed_directives"] += 1
                notes.append(f"line {directive_lines[0] + 1}: unmatched #else")
            else:
                frame = stack[-1]
                frame["else"] = True
                current = bool(frame["parent"] and not frame["taken"])
                frame["active"] = current
                frame["taken"] = bool(frame["taken"] or current)
                active = current
        elif keyword == "endif":
            if not stack:
                exact = False
                metrics["malformed_directives"] += 1
                notes.append(f"line {directive_lines[0] + 1}: unmatched #endif")
            else:
                stack.pop()
                active = bool(stack[-1]["active"]) if stack else True
        elif keyword == "define" and active:
            define_match = _DEFINE.match(argument)
            if define_match:
                name, tail = define_match.groups()
                # Function-like macros need a real macro expander.  Recording them as
                # defined is still correct for #ifdef/defined(NAME), but their value
                # cannot safely participate in an integer expression.
                if tail.startswith("("):
                    macros[name] = "1"
                else:
                    macros[name] = tail.strip() or "1"
                metrics["macro_definitions"] += 1
        elif keyword == "undef" and active:
            macros.pop(argument.split()[0] if argument else "", None)

        index += 1

    if stack:
        exact = False
        metrics["malformed_directives"] += len(stack)
        notes.append(f"end of file: {len(stack)} unterminated conditional group(s)")
    return LoweringResult("".join(output), exact, metrics, notes)


__all__ = ["LoweringResult", "evaluate_expression", "lower_source",
           "macro_environment"]
