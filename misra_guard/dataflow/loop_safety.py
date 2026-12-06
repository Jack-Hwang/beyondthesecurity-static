"""
Loop safety analysis — CWE-193, CWE-484, and CWE-835.

Three patterns that cause subtle bugs in C/C++ loop and switch constructs:

  CWE-193  Off-by-one error in loop bound
    A for-loop whose termination condition uses '<=' compares an index against
    a bound variable that also appears as an array subscript.  When the array
    is sized exactly 'bound', the final iteration at 'idx == bound' accesses
    one element past the end:
        for (i = 0; i <= SIZE; i++)   // last valid index is SIZE-1 -> CWE-193
            buf[i] = 0;
    Safe pattern: use '<' for zero-based array traversal.

  CWE-484  Omitted break statement in switch
    A case block that contains executable statements but lacks a
    break/return/goto falls through silently into the next case.  This is
    almost always unintentional and can produce data corruption or wrong
    control flow:
        switch (cmd) {
            case CMD_A:
                do_a();          // falls through to CMD_B! -> CWE-484
            case CMD_B:
                do_b();
                break;
        }
    Safe pattern: terminate every non-empty case with break / return / goto,
    or add an explicit '/* fall-through */' comment to signal intent.

  CWE-835  Infinite loop with no exit path
    while(1) / for(;;) constructs whose bodies contain no break, return,
    exit(), abort(), goto, longjmp(), or throw will never terminate.  In
    embedded / RTOS firmware this causes a watchdog reset or full system hang:
        while (1) { process(); }  // no exit -> CWE-835
    Safe pattern: ensure at least one reachable exit statement inside the body.

FP guards:
  CWE-193: only flagged when the bound variable also appears as an array
           subscript within the same line or the next 10 lines.
  CWE-484: empty cases (case X: case Y:) with no code between them are OK.
           Intentional fall-through annotated with /* fall */ or // fall is OK.
           Nested switch case labels (inside an inner block) are not counted.
  CWE-835: loop bodies longer than 150 lines are skipped — too complex to
           reason about without full control-flow analysis.
"""
import os
import re
import logging
from typing import Any, Dict, List, Optional, Tuple

__all__ = ["LoopSafetyScanner"]

logger = logging.getLogger("LoopSafety")

_C_EXTENSIONS = {".c", ".cpp", ".cc", ".cxx", ".h"}


# ── line cleaner ─────────────────────────────────────────────────────────────

def _clean(raw: str) -> str:
    """Strip block/line comments and blank out string/char literal contents."""
    code = re.sub(r"/\*.*?\*/", "", raw)
    code = code.split("//", 1)[0]
    code = re.sub(r'"(?:[^"\\]|\\.)*"', '""', code)
    code = re.sub(r"'(?:[^'\\]|\\.)*'", "''", code)
    return code


# ── brace-body extractor (shared by LOOP-02 and LOOP-03) ─────────────────────

def _extract_brace_body(lines: List[str], start: int,
                        char_offset: int = 0) -> Optional[Tuple[int, int]]:
    """
    Starting from line index *start* (0-based), locate the '{' that opens the
    associated block and return (open_idx, close_idx) as 0-based inclusive
    indices, or None when the body cannot be determined.

    *char_offset* allows callers to skip characters at the beginning of the
    start line (e.g. to avoid picking up an outer function brace that sits
    before the ``while(1)`` or ``switch`` keyword on the same line).

    Cleaned lines are used for brace counting to avoid false positives from
    braces inside string literals or comments.
    """
    depth = 0
    open_idx: Optional[int] = None
    for i in range(start, len(lines)):
        cl = _clean(lines[i])
        # On the first line honour char_offset so we skip characters that
        # belong to an enclosing scope (e.g. a function opening brace).
        text = cl[char_offset:] if i == start else cl
        for ch in text:
            if ch == "{":
                if depth == 0:
                    open_idx = i
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0 and open_idx is not None:
                    return (open_idx, i)
    return None


# ── LOOP-01: off-by-one in for-loop bound (CWE-193) ──────────────────────────

# Matches: for ( <var> = 0 ; <idx_var> <= <bound_var> ;
# group 1 = idx_var   (the loop counter used in the condition)
# group 2 = bound_var (the upper bound)
# The optional type prefix uses (?:(?:\w+\s+)+)? so that multi-word qualifiers
# such as "unsigned int", "const long", etc. are handled correctly (previously
# only a single-word type like "int" matched, missing "unsigned int i = 0").
_FOR_LE_RE = re.compile(
    r"for\s*\(\s*(?:(?:\w+\s+)+)?(\w+)\s*=\s*0\s*;\s*\1\s*<=\s*(\w+)\s*;")


def _check_loop01(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    """
    CWE-193: detect for-loops with '<=' whose bound variable also appears as
    an array subscript within the same or next 10 lines.
    """
    findings: List[Dict[str, Any]] = []
    for i, raw in enumerate(lines):
        cl = _clean(raw)
        m = _FOR_LE_RE.search(cl)
        if not m:
            continue
        idx_var = m.group(1)   # noqa: F841 — captured per spec, used for context
        bound_var = m.group(2)
        # Pattern: bound_var appears as an array subscript.  The dangerous forms
        # are buf[N] and buf[N+offset] (both access at or past the last valid
        # element).  buf[N-offset] is NOT flagged — it stays within bounds.
        # The previous pattern "[+\-\]]?" was broken: it would accidentally match
        # the closing ']' as part of the optional char-class, causing buf[N+1]
        # (genuinely dangerous) to silently fail to match.
        arr_re = re.compile(
            r"\[\s*" + re.escape(bound_var) + r"(?:\s*\+\s*\w+)?\s*\]")
        window = lines[i: i + 11]   # same line + next 10
        for wline in window:
            if arr_re.search(_clean(wline)):
                findings.append({
                    "file": filename,
                    "line": i + 1,
                    "rule_id": "LOOP-01",
                    "cwe": "CWE-193",
                    "severity": "high",
                    "message": (
                        f"Loop condition uses '<=' with bound '{bound_var}' that "
                        f"appears as array index: likely off-by-one (CWE-193)."),
                    "engine": "loop-safety",
                })
                break
    return findings


# ── LOOP-02: missing break in switch (CWE-484) ───────────────────────────────

_SWITCH_RE = re.compile(r"\bswitch\s*\(")

# Matches a case or default label at the start of a (possibly indented) line.
_CASE_RE = re.compile(r"^\s*(?:case\s+[^:]+|default)\s*:")

# Transfer keywords that prevent fall-through (checked on *cleaned* lines).
_KEYWORD_TRANSFER_RE = re.compile(
    r"\b(?:break|return|goto|continue)\b|"
    r"\bexit\s*\(|\babort\s*\(")

# Intentional fall-through comment markers (checked on *raw* lines because
# _clean() strips comments before we can inspect them).
_FALL_COMMENT_RE = re.compile(r"/\*\s*fall|//\s*fall", re.IGNORECASE)


def _has_transfer(between_lines: List[str]) -> bool:
    """
    Return True if any line in *between_lines* contains a transfer statement
    (break/return/goto/continue/exit/abort) or an explicit fall-through
    annotation comment.
    """
    for raw in between_lines:
        if _FALL_COMMENT_RE.search(raw):
            return True
        if _KEYWORD_TRANSFER_RE.search(_clean(raw)):
            return True
    return False


def _check_loop02(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    """
    CWE-484: flag switch cases that have code but no break/return/goto before
    the next case label.  Empty cases (consecutive labels with no code between
    them) are accepted as intentional.  Nested switch case labels are excluded
    by tracking brace depth inside the outer switch body.
    """
    findings: List[Dict[str, Any]] = []
    i = 0
    while i < len(lines):
        cl = _clean(lines[i])
        if not _SWITCH_RE.search(cl):
            i += 1
            continue

        span = _extract_brace_body(lines, i)
        if span is None:
            i += 1
            continue
        open_idx, close_idx = span

        # body_lines[j] corresponds to lines[open_idx + 1 + j]
        # 1-based line number of body_lines[j] = open_idx + j + 2
        body_lines = lines[open_idx + 1: close_idx]

        # Collect 0-based body indices of top-level case/default labels only.
        # Depth > 0 means we are inside a nested block (e.g. an inner switch or
        # an if-body), so we skip case labels encountered there.
        #
        # The brace scan runs BEFORE the case detection so that a closing brace
        # on the same line as a case label (} case B:) and a closing brace that
        # returns depth to 0 before the label on that line are both accounted
        # for.  Case detection uses depth_before (the depth entering this line)
        # rather than the depth after brace processing, which ensures a label
        # like `case X: {` is correctly recorded at depth 0 even though the
        # trailing `{` immediately raises the depth to 1.
        case_positions: List[int] = []
        depth = 0
        for j, braw in enumerate(body_lines):
            bcl = _clean(braw)
            depth_before = depth
            for ch in bcl:
                if ch == "{":
                    depth += 1
                elif ch == "}":
                    depth -= 1
            if depth_before == 0 and _CASE_RE.match(bcl):
                case_positions.append(j)

        # Examine each consecutive pair of case labels.
        for k in range(len(case_positions) - 1):
            case_j = case_positions[k]
            next_j = case_positions[k + 1]
            between = body_lines[case_j + 1: next_j]

            # Only flag when there IS actual code between the labels.
            code_between = [ln for ln in between if _clean(ln).strip()]
            if not code_between:
                continue   # empty case — intentional grouping, OK

            if not _has_transfer(between):
                flag_line = open_idx + next_j + 2   # 1-based
                findings.append({
                    "file": filename,
                    "line": flag_line,
                    "rule_id": "LOOP-02",
                    "cwe": "CWE-484",
                    "severity": "medium",
                    "message": (
                        f"Possible fall-through in switch: case at line "
                        f"{flag_line} has no break/return before next case "
                        f"(CWE-484)."),
                    "engine": "loop-safety",
                })

        i = close_idx + 1

    return findings


# ── LOOP-03: infinite loop with no exit path (CWE-835) ───────────────────────

_INF_LOOP_RE = re.compile(
    r"(?:while\s*\(\s*(?:1|true)\s*\)|for\s*\(\s*;\s*;\s*\))")

_EXIT_RE = re.compile(
    r"\bbreak\b|\breturn\b|\bexit\s*\(|\babort\s*\("
    r"|\bgoto\b|\blongjmp\s*\(|\bthrow\b")

# Non-break exits are valid at any nesting depth; used by _has_loop_exit().
_EXIT_NOBREAK_RE = re.compile(
    r"\breturn\b|\bexit\s*\(|\babort\s*\("
    r"|\bgoto\b|\blongjmp\s*\(|\bthrow\b"
)
_BREAK_RE = re.compile(r"\bbreak\b")
_SWITCH_KW_RE_L3 = re.compile(r"\bswitch\s*\(")
# Matches for/while/do keywords that open inner loop blocks inside the outer
# infinite loop body.  A break inside these inner loops exits the inner loop,
# not the outer one, so they must be excluded from LOOP-03 exit detection.
_INNER_LOOP_KW_RE_L3 = re.compile(r"\b(?:for|while|do)\b")


def _has_loop_exit(body_lines: List[str]) -> bool:
    """Return True when the loop body contains a reachable exit statement.

    Tracking strategy
    -----------------
    _loop_depth (int, starts at 1)
        1 = we are directly inside the outer infinite-loop body.
        Incremented at the opening brace of every inner for/while/do block;
        decremented at the matching closing brace.  A break at depth 1 exits
        the outer loop; a break at depth >1 exits only the inner loop.

    _switch_depth (int, starts at 0)
        Counts nested switch blocks.  A break inside a switch exits the switch
        case, NOT the enclosing loop.

    block_stack (list of str)
        One entry per open brace: "loop", "switch", or "other".  Used to
        decide which counter to decrement when the matching '}' is reached.
        This correctly handles braces from if/struct/union/anonymous blocks
        without misattributing them to loops or switches.

    Exit conditions
    ---------------
    * return / exit / abort / goto / longjmp / throw at any depth -> True.
    * break when _loop_depth == 1 AND _switch_depth == 0 -> exits the outer
      infinite loop -> True.
    * break when _switch_depth > 0 -> exits a switch case; outer loop
      continues -> not counted.
    * break when _loop_depth > 1 -> exits an inner for/while/do; outer loop
      continues -> not counted.
    """
    _loop_depth: int = 1          # 1 = inside the outer infinite-loop body
    _switch_depth: int = 0
    block_stack: List[str] = []   # "loop" | "switch" | "other" per open brace
    expecting_switch: bool = False
    expecting_loop: bool = False

    for ln in body_lines:
        cl = _clean(ln)

        # Non-break exits are valid at any nesting depth.
        if _EXIT_NOBREAK_RE.search(cl):
            return True

        # Walk the line split at each brace boundary so keyword detection and
        # break-checking are ordered consistently with the nesting structure.
        # The text segment BEFORE each '{' determines what kind of block it
        # opens; switch takes priority over inner-loop when both appear in the
        # same segment.
        for seg in re.split(r"([{}])", cl):
            if seg == "{":
                if expecting_switch:
                    _switch_depth += 1
                    block_stack.append("switch")
                elif expecting_loop:
                    _loop_depth += 1
                    block_stack.append("loop")
                else:
                    block_stack.append("other")
                # Consume both flags regardless of which branch fired.
                expecting_switch = False
                expecting_loop = False
            elif seg == "}":
                if block_stack:
                    kind = block_stack.pop()
                    if kind == "switch":
                        _switch_depth = max(0, _switch_depth - 1)
                    elif kind == "loop":
                        # Never go below 1: we are always inside the outer loop.
                        _loop_depth = max(1, _loop_depth - 1)
            else:
                # Text segment: update pending-open flags for the next '{'.
                # switch takes priority: if 'switch(' is seen, the next '{'
                # opens a switch block regardless of any loop keyword present.
                if _SWITCH_KW_RE_L3.search(seg):
                    expecting_switch = True
                    expecting_loop = False
                elif _INNER_LOOP_KW_RE_L3.search(seg):
                    expecting_loop = True
                    expecting_switch = False
                # break exits the outer infinite loop only when we are
                # directly inside it (_loop_depth == 1) and not currently
                # inside a switch block (_switch_depth == 0).
                if (_BREAK_RE.search(seg)
                        and _loop_depth == 1
                        and _switch_depth == 0):
                    return True

    return False


def _check_loop03(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    """
    CWE-835: flag while(1)/for(;;) loops whose bodies contain no reachable
    exit statement.  Bodies longer than 150 lines are skipped.
    """
    findings: List[Dict[str, Any]] = []
    i = 0
    while i < len(lines):
        cl = _clean(lines[i])
        m = _INF_LOOP_RE.search(cl)
        if not m:
            i += 1
            continue

        loop_line = i   # 0-based
        # Start brace scanning from the end of the loop keyword so that an
        # enclosing function's opening brace (on the same line before the
        # while/for keyword) is not mistaken for the loop body's brace.
        span = _extract_brace_body(lines, i, m.end())
        if span is None:
            i += 1
            continue
        open_idx, close_idx = span
        body_lines = lines[open_idx + 1: close_idx]

        # FP guard: skip bodies that are too large to analyse safely.
        if len(body_lines) > 150:
            i = close_idx + 1
            continue

        has_exit = _has_loop_exit(body_lines)
        if not has_exit:
            findings.append({
                "file": filename,
                "line": loop_line + 1,
                "rule_id": "LOOP-03",
                "cwe": "CWE-835",
                "severity": "low",
                "message": (
                    "Infinite loop (while(1)/for(;;)) with no reachable "
                    "exit: CWE-835."),
                "engine": "loop-safety",
            })

        i = close_idx + 1

    return findings


# ── LOOP-04: do-while body array access before post-condition guard (CWE-193) ─

_DO_RE = re.compile(r"\bdo\b")

# Keywords that cannot be a loop-condition variable name.
_DO_CFLOW = frozenset({
    "if", "for", "while", "do", "switch", "return", "sizeof", "else",
    "case", "default", "break", "continue", "goto", "true", "false",
    "null", "NULL", "nullptr",
})


def _extract_while_postcond(line: str) -> Optional[str]:
    """Extract the condition from a '} while(cond);' line using brace-balanced
    parenthesis matching so conditions with nested calls are handled correctly."""
    m = re.search(r"\}\s*while\s*\(", line)
    if not m:
        return None
    start = line.index("(", m.start())   # position of the opening '('
    depth, j = 0, start
    while j < len(line):
        if line[j] == "(":
            depth += 1
        elif line[j] == ")":
            depth -= 1
            if depth == 0:
                return line[start + 1: j]
        j += 1
    return None


def _check_loop04(lines: List[str], filename: str) -> List[Dict[str, Any]]:
    """
    CWE-193 (do-while variant): the do-while body executes BEFORE the
    post-condition is evaluated.  When a variable that appears in the
    while(cond) guard is also used as an array subscript inside the body,
    the first iteration may access the array out of bounds because the guard
    has not yet been applied.

    Example triggering pattern:
        do { buf[i++] = src[i]; } while (i < len);
    Here `i` and `len` appear in the post-condition; `src[i]` is accessed
    on every iteration *before* `i < len` is checked.
    """
    findings: List[Dict[str, Any]] = []
    i = 0
    while i < len(lines):
        cl = _clean(lines[i])
        if not _DO_RE.search(cl):
            i += 1
            continue

        m_do = _DO_RE.search(cl)
        # Find the '{' that opens the do-body, starting from after 'do'.
        span = _extract_brace_body(lines, i, m_do.end())
        if span is None:
            i += 1
            continue
        open_idx, close_idx = span

        # Single-line do-while: `do { ... } while(cond);` places the open and
        # close braces on the same physical line.  Slice the body text from
        # between the first '{' and the last '}' on that line so the pattern
        # check can inspect it without the outer braces.
        if open_idx == close_idx:
            raw_sl = _clean(lines[open_idx])
            ob = raw_sl.find("{")
            cb = raw_sl.rfind("}")
            body_lines = [raw_sl[ob + 1: cb]] if ob != -1 and cb > ob else []
        else:
            body_lines = lines[open_idx + 1: close_idx]

        # Find the while(cond); on the closing-brace line or the very next line.
        post_cond: Optional[str] = None
        for check_idx in (close_idx, close_idx + 1):
            if check_idx >= len(lines):
                break
            post_cond = _extract_while_postcond(_clean(lines[check_idx]))
            if post_cond is not None:
                break

        if not post_cond:
            i = close_idx + 1
            continue

        cond_vars = {
            v for v in re.findall(r"[A-Za-z_]\w*", post_cond)
            if v not in _DO_CFLOW
        }
        if not cond_vars:
            i = close_idx + 1
            continue

        # Detect condition variables that are both subscripted AND modified
        # *inside the subscript expression* (e.g. src[i++] or dst[++i]).
        # A plain `arr[i]` where the increment is a separate statement is a
        # common and often correct pattern — only the in-place-modify form
        # (var++ / --var inside [...]) is unambiguously dangerous because the
        # mutation happens before the post-condition is evaluated.
        #
        # Pattern explanation:
        #   \[  [^\]]*          — open bracket, optional prefix content
        #   (VAR)               — condition variable
        #   \s*(\+\+|--)        — post-increment/decrement immediately after
        #   OR
        #   (\+\+|--)\s*(VAR)   — pre-increment/decrement immediately before
        var_alt = "|".join(re.escape(v) for v in cond_vars)
        arr_pat = re.compile(
            r"\[[^\]]*\b(?:" + var_alt + r")\s*(?:\+\+|--)[^\]]*\]"
            r"|"
            r"\[[^\]]*(?:\+\+|--)\s*\b(?:" + var_alt + r")\b[^\]]*\]"
        )
        for braw in body_lines:
            if arr_pat.search(_clean(braw)):
                findings.append({
                    "file": filename,
                    "line": i + 1,
                    "rule_id": "LOOP-04",
                    "cwe": "CWE-193",
                    "severity": "medium",
                    "message": (
                        "do-while body modifies post-condition variable(s) ("
                        + ", ".join(sorted(cond_vars)) +
                        ") inside an array subscript; first iteration runs "
                        "before the while-guard is applied — potential "
                        "out-of-bounds on initial pass (CWE-193)."),
                    "engine": "loop-safety",
                })
                break   # one finding per do-while construct

        i = close_idx + 1

    return findings


# ── scanner ───────────────────────────────────────────────────────────────────

class LoopSafetyScanner:
    """
    Intra-procedural loop and switch safety checker.

    Detects three CWE families purely through lexical / structural analysis —
    no AST required:

    * LOOP-01  Off-by-one in for-loop bound        (CWE-193, high)
    * LOOP-02  Missing break in switch statement   (CWE-484, medium)
    * LOOP-03  Infinite loop with no exit path     (CWE-835, low)

    Usage::

        scanner = LoopSafetyScanner()
        source = open("ecu_ctrl.c").read()
        for finding in scanner.check(source, "ecu_ctrl.c"):
            print(finding)
    """

    def check(self, source: str, filename: str) -> list:
        """
        Scan *source* (raw C/C++ text already loaded by the caller) for loop
        safety issues.  *filename* is used for extension filtering and for the
        ``file`` field in returned findings — no file I/O is performed here.

        Parameters
        ----------
        source:
            Full text of the source file.
        filename:
            Path or basename used for extension filtering and finding metadata.

        Returns
        -------
        list of dict
            Each finding contains:
            ``{file, line, rule_id, cwe, severity, message, engine}``
            Sorted by ascending line number.  Returns ``[]`` for non-C/C++
            files or when no issues are found.
        """
        ext = os.path.splitext(filename)[1].lower()
        if ext not in _C_EXTENSIONS:
            return []

        lines = source.splitlines()
        out: List[Dict[str, Any]] = []
        out.extend(_check_loop01(lines, filename))
        out.extend(_check_loop02(lines, filename))
        out.extend(_check_loop03(lines, filename))
        out.extend(_check_loop04(lines, filename))
        out.sort(key=lambda f: f["line"])
        return out
