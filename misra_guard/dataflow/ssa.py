"""
SSA Builder (Tier 1-8).
Constructs CFG and converts variables to SSA form (Phi node insertion & version renaming)
using a robust regex/lexer C parser as a compiler-like backend fallback.
"""
import os
import re
import logging
from typing import Dict, List, Set, Any, Optional, Tuple

from misra_guard.dataflow.ir import FunctionIR, BasicBlock, Assign, Call, Phi

logger = logging.getLogger("SSABuilder")

# Regex patterns for C parsing
_FUNC_PATTERN = re.compile(
    r'(?:inline\s+|static\s+)?(?:[A-Za-z_]\w*(?:\s*\*+)?\s+)+([A-Za-z_]\w*)\s*\(([^)]*)\)\s*\{',
    re.MULTILINE
)
_ASSIGN_PATTERN = re.compile(r'^\s*([A-Za-z_]\w*)\s*=\s*([^;]+);')
_DECL_ASSIGN_PATTERN = re.compile(r'^\s*(?:[A-Za-z_]\w*\s+)+(?:\*+\s*)*([A-Za-z_]\w*)\s*=\s*([^;]+);')
_CALL_PATTERN = re.compile(r'^\s*(?:([A-Za-z_]\w*)\s*=\s*)?([A-Za-z_]\w*)\s*\(([^)]*)\);')
_DECL_CALL_PATTERN = re.compile(r'^\s*(?:[A-Za-z_]\w*\s+)+(?:\*+\s*)*([A-Za-z_]\w*)\s*=\s*([A-Za-z_]\w*)\s*\(([^)]*)\);')
# Matches `return expr;` so taint can track which SSA variable is returned.
# Must be applied BEFORE the generic assign patterns (which require `=`).
_RETURN_PATTERN = re.compile(r'^\s*return\s+([^;]+)\s*;')


def parse_params(params_str: str) -> List[str]:
    """Parse parameter names from parameter declaration string."""
    params = []
    if not params_str.strip():
        return params
    for p in params_str.split(","):
        p = p.strip()
        parts = re.split(r'\s+|\*', p)
        name = parts[-1].strip()
        if name:
            params.append(name)
    return params


def split_statements(body_code: str) -> List[Tuple[int, str]]:
    """Split body code into statements with line numbers."""
    statements = []
    # Simple line-by-line split. Semicolons denote end of statements.
    # Track original line numbers (1-indexed).
    lines = body_code.splitlines()
    for idx, l in enumerate(lines):
        l = l.strip()
        l = re.sub(r'//.*', '', l)
        l = re.sub(r'/\*.*?\*/', '', l)
        l = l.strip()
        if l:
            statements.append((idx + 1, l))
    return statements


class SSABuilder:
    def __init__(self):
        # Variable versioning state
        self.var_versions: Dict[str, int] = {}
        self.var_stacks: Dict[str, List[str]] = {}

    def _next_version(self, var: str) -> str:
        ver = self.var_versions.get(var, 0) + 1
        self.var_versions[var] = ver
        ver_name = f"{var}_{ver}"
        self.var_stacks.setdefault(var, []).append(ver_name)
        return ver_name

    def _curr_version(self, var: str) -> str:
        stack = self.var_stacks.get(var)
        if stack:
            return stack[-1]
        return f"{var}_0"

    def _insert_phis(self, join_block: BasicBlock, variables: Set[str],
                     then_last_ver: Dict[str, str], else_last_ver: Dict[str, str],
                     before_if_ver: Dict[str, str], lineno: int,
                     then_block_name: str = "then", else_block_name: str = "else"):
        """Insert Phi nodes at `join_block` for every variable in `variables`.

        For each variable the phi merges the then-branch version (from
        `then_last_ver`) with the else/not-taken-branch version (from
        `else_last_ver`), falling back to `before_if_ver` if either is absent.
        """
        for var in variables:
            t_ver = then_last_ver.get(var, before_if_ver.get(var, f"{var}_0"))
            e_ver = else_last_ver.get(var, before_if_ver.get(var, f"{var}_0"))
            phi_res = self._next_version(var)
            sources = {
                then_block_name: t_ver,
                else_block_name: e_ver,
            }
            join_block.instructions.append(Phi(lineno, phi_res, sources))

    def build_ssa_function(self, func_name: str, params_str: str, body_code: str, start_line: int) -> FunctionIR:
        """Parses a function and converts it into SSA IR form.

        Uses a context stack so that nested constructs (e.g. a while loop
        inside an if-branch) are all handled correctly.  Each stack entry is a
        dict with key 'kind' == 'branch' or 'loop' and the per-construct state
        needed for Phi-node insertion.
        """
        params = parse_params(params_str)
        func_ir = FunctionIR(func_name, params)

        # Reset version stacks
        self.var_versions = {}
        self.var_stacks = {}

        # Set parameters as version 1
        for p in params:
            self._next_version(p)

        entry = BasicBlock("entry")
        func_ir.cfg.add_block(entry)
        func_ir.cfg.entry = entry

        curr_block = entry

        # ── Context stack ────────────────────────────────────────────────────
        # Each entry is a dict:
        #   kind == 'branch':
        #     before_if_ver, then_block, else_block, join_block,
        #     in_phase ('then'|'else'),
        #     then_writes (set), else_writes (set),
        #     then_last_ver (dict), else_last_ver (dict)
        #   kind == 'loop':
        #     before_loop_ver, loop_block, loop_exit_block, pre_loop_block,
        #     loop_writes (set), loop_last_ver (dict)
        _ctx_stack: List[Dict[str, Any]] = []

        block_counter = 1
        statements = split_statements(body_code)

        for local_line, stmt in statements:
            lineno = start_line + local_line - 1

            # ── Control-flow keyword detection ────────────────────────────────
            if stmt.startswith("if"):
                before_if_ver = {var: self._curr_version(var) for var in self.var_stacks}
                then_block = BasicBlock(f"then_{block_counter}")
                else_block = BasicBlock(f"else_{block_counter}")
                join_block = BasicBlock(f"join_{block_counter}")
                block_counter += 1

                func_ir.cfg.add_block(then_block)
                func_ir.cfg.add_block(else_block)
                func_ir.cfg.add_block(join_block)

                func_ir.cfg.add_edge(curr_block, then_block)
                func_ir.cfg.add_edge(curr_block, else_block)

                curr_block = then_block
                _ctx_stack.append({
                    'kind': 'branch',
                    'before_if_ver': before_if_ver,
                    'then_block': then_block,
                    'else_block': else_block,
                    'join_block': join_block,
                    'in_phase': 'then',
                    'then_writes': set(),
                    'else_writes': set(),
                    'then_last_ver': {},
                    'else_last_ver': {},
                })
                continue

            elif stmt.startswith("else"):
                # Transition from then → else in the innermost branch context.
                top = _ctx_stack[-1] if _ctx_stack and _ctx_stack[-1]['kind'] == 'branch' else None
                if top:
                    for var in top['then_writes']:
                        top['then_last_ver'][var] = self._curr_version(var)
                    top['in_phase'] = 'else'
                    curr_block = top['else_block']
                continue

            # ── Loop keywords (while / for / do) ─────────────────────────────
            # The stack-based approach supports loops at any nesting depth,
            # including while-inside-if-branch which the flat-flag version missed.
            elif re.match(r'(while|for|do)\b', stmt.lstrip()):
                before_loop_ver = {var: self._curr_version(var) for var in self.var_stacks}
                pre_loop_blk = curr_block
                loop_block = BasicBlock(f"loop_body_{block_counter}")
                loop_exit_block = BasicBlock(f"loop_exit_{block_counter}")
                block_counter += 1

                func_ir.cfg.add_block(loop_block)
                func_ir.cfg.add_block(loop_exit_block)

                # Taken path (loop condition is true)
                func_ir.cfg.add_edge(curr_block, loop_block)
                # Not-taken path (condition false on entry, or after last iter)
                func_ir.cfg.add_edge(curr_block, loop_exit_block)

                curr_block = loop_block
                _ctx_stack.append({
                    'kind': 'loop',
                    'before_loop_ver': before_loop_ver,
                    'loop_block': loop_block,
                    'loop_exit_block': loop_exit_block,
                    'pre_loop_block': pre_loop_blk,
                    'loop_writes': set(),
                    'loop_last_ver': {},
                })
                continue

            # ── Closing brace ─────────────────────────────────────────────────
            elif stmt.startswith("}") or stmt == "} else {":
                if not _ctx_stack:
                    continue  # unmatched brace — skip safely

                top = _ctx_stack[-1]

                if top['kind'] == 'branch' and top['in_phase'] == 'then':
                    for var in top['then_writes']:
                        top['then_last_ver'][var] = self._curr_version(var)

                    if "else" in stmt:
                        # "} else {" — transition to else phase
                        top['in_phase'] = 'else'
                        curr_block = top['else_block']
                    else:
                        # No-else path: the else_block is the not-taken edge.
                        _ctx_stack.pop()
                        tb = top['then_block']
                        eb = top['else_block']
                        jb = top['join_block']
                        func_ir.cfg.add_edge(tb, jb)
                        func_ir.cfg.add_edge(eb, jb)
                        self._insert_phis(
                            jb, top['then_writes'], top['then_last_ver'], {},
                            top['before_if_ver'], lineno,
                            then_block_name=tb.name,
                            else_block_name=eb.name,
                        )
                        # Variables written in the then-branch are now also
                        # visible to any enclosing loop (the phi result is the
                        # new current version, captured by _curr_version below).
                        for ctx in _ctx_stack:
                            if ctx['kind'] == 'loop':
                                ctx['loop_writes'] |= top['then_writes']
                        # Propagate to immediately enclosing branch phase tracking
                        for ctx in reversed(_ctx_stack):
                            if ctx['kind'] == 'branch':
                                if ctx['in_phase'] == 'then':
                                    ctx['then_writes'] |= top['then_writes']
                                else:
                                    ctx['else_writes'] |= top['then_writes']
                                break
                        curr_block = jb

                elif top['kind'] == 'branch' and top['in_phase'] == 'else':
                    for var in top['else_writes']:
                        top['else_last_ver'][var] = self._curr_version(var)

                    _ctx_stack.pop()
                    tb = top['then_block']
                    eb = top['else_block']
                    jb = top['join_block']
                    func_ir.cfg.add_edge(tb, jb)
                    func_ir.cfg.add_edge(eb, jb)

                    all_mutations = top['then_writes'] | top['else_writes']
                    self._insert_phis(
                        jb, all_mutations, top['then_last_ver'], top['else_last_ver'],
                        top['before_if_ver'], lineno,
                        then_block_name=tb.name,
                        else_block_name=eb.name,
                    )
                    # Propagate to enclosing contexts
                    for ctx in _ctx_stack:
                        if ctx['kind'] == 'loop':
                            ctx['loop_writes'] |= all_mutations
                    for ctx in reversed(_ctx_stack):
                        if ctx['kind'] == 'branch':
                            if ctx['in_phase'] == 'then':
                                ctx['then_writes'] |= all_mutations
                            else:
                                ctx['else_writes'] |= all_mutations
                            break
                    curr_block = jb

                elif top['kind'] == 'loop':
                    # ── Close the loop body ───────────────────────────────────
                    for var in top['loop_writes']:
                        top['loop_last_ver'][var] = self._curr_version(var)

                    _ctx_stack.pop()
                    lb = top['loop_block']
                    leb = top['loop_exit_block']
                    pre_blk = top['pre_loop_block']

                    # Back-edge: loop body can iterate back (CFG completeness).
                    func_ir.cfg.add_edge(curr_block, lb)
                    # Fall-through to the exit block after the last iteration.
                    func_ir.cfg.add_edge(curr_block, leb)

                    # Phi nodes at loop_exit merge the pre-loop value with the
                    # value produced by the loop body so taint propagates out.
                    pre_name = pre_blk.name if pre_blk else "pre_loop"
                    for var in top['loop_writes']:
                        before_ver = top['before_loop_ver'].get(var, f"{var}_0")
                        body_ver = top['loop_last_ver'].get(var, before_ver)
                        phi_res = self._next_version(var)
                        sources = {
                            lb.name: body_ver,
                            pre_name: before_ver,
                        }
                        leb.instructions.append(Phi(lineno, phi_res, sources))

                    # Propagate the loop's modified variables to any enclosing
                    # loops and to the immediately enclosing branch phase.
                    for ctx in _ctx_stack:
                        if ctx['kind'] == 'loop':
                            ctx['loop_writes'] |= top['loop_writes']
                    for ctx in reversed(_ctx_stack):
                        if ctx['kind'] == 'branch':
                            if ctx['in_phase'] == 'then':
                                ctx['then_writes'] |= top['loop_writes']
                            else:
                                ctx['else_writes'] |= top['loop_writes']
                            break
                    curr_block = leb
                continue

            # ── Statement-level instruction parsing ───────────────────────────
            # Determine the current branch and loop contexts once per statement.
            branch_ctx: Optional[Dict[str, Any]] = None
            for ctx in reversed(_ctx_stack):
                if ctx['kind'] == 'branch':
                    branch_ctx = ctx
                    break

            def _track_write(var: str) -> None:
                """Record a write to `var` in the innermost branch and every enclosing loop."""
                if branch_ctx is not None:
                    if branch_ctx['in_phase'] == 'then':
                        branch_ctx['then_writes'].add(var)
                    else:
                        branch_ctx['else_writes'].add(var)
                for ctx in _ctx_stack:
                    if ctx['kind'] == 'loop':
                        ctx['loop_writes'].add(var)

            # 1a. Function call with declaration: int result = func(args);
            decl_call_match = _DECL_CALL_PATTERN.match(stmt)
            if decl_call_match:
                res_var, callee, args_str = decl_call_match.groups()
                args = [a.strip() for a in args_str.split(",") if a.strip()]
                renamed_args = [self._curr_version(a) for a in args]
                renamed_res = self._next_version(res_var)
                _track_write(res_var)
                curr_block.instructions.append(Call(lineno, renamed_res, callee, renamed_args))
                continue

            # 1. Function call: result = func(args);
            call_match = _CALL_PATTERN.match(stmt)
            if call_match:
                res_var, callee, args_str = call_match.groups()
                args = [a.strip() for a in args_str.split(",") if a.strip()]
                renamed_args = [self._curr_version(a) for a in args]
                renamed_res = None
                if res_var:
                    renamed_res = self._next_version(res_var)
                    _track_write(res_var)
                curr_block.instructions.append(Call(lineno, renamed_res, callee, renamed_args))
                continue

            # 2. Assignment with declaration: int x = y;
            decl_match = _DECL_ASSIGN_PATTERN.match(stmt)
            if decl_match:
                lhs, rhs = decl_match.groups()
                rhs_vars = re.findall(r'\b[A-Za-z_]\w*\b', rhs)
                renamed_rhs = rhs
                for rv in rhs_vars:
                    if rv in self.var_stacks:
                        renamed_rhs = re.sub(rf'\b{rv}\b', self._curr_version(rv), renamed_rhs)
                renamed_lhs = self._next_version(lhs)
                _track_write(lhs)
                curr_block.instructions.append(Assign(lineno, renamed_lhs, renamed_rhs))
                continue

            # 3. Simple Assignment: x = y;
            assign_match = _ASSIGN_PATTERN.match(stmt)
            if assign_match:
                lhs, rhs = assign_match.groups()
                rhs_vars = re.findall(r'\b[A-Za-z_]\w*\b', rhs)
                renamed_rhs = rhs
                for rv in rhs_vars:
                    if rv in self.var_stacks:
                        renamed_rhs = re.sub(rf'\b{rv}\b', self._curr_version(rv), renamed_rhs)
                renamed_lhs = self._next_version(lhs)
                _track_write(lhs)
                curr_block.instructions.append(Assign(lineno, renamed_lhs, renamed_rhs))
                continue

            # 4. Return statement: return expr;
            # Emit a synthetic `return_val = <expr>` assignment so the taint engine
            # can detect when a function returns a tainted value (interprocedural
            # return-taint propagation).  The check must come after call/assign
            # patterns to avoid shadowing them — `return` never starts a valid
            # assignment or call in well-formed C.
            return_match = _RETURN_PATTERN.match(stmt)
            if return_match:
                rhs = return_match.group(1).strip()
                rhs_vars = re.findall(r'\b[A-Za-z_]\w*\b', rhs)
                renamed_rhs = rhs
                for rv in rhs_vars:
                    if rv in self.var_stacks:
                        renamed_rhs = re.sub(rf'\b{rv}\b', self._curr_version(rv), renamed_rhs)
                curr_block.instructions.append(Assign(lineno, "return_val", renamed_rhs))
                continue

        func_ir.cfg.exit = curr_block
        return func_ir


def build_file_ir(filepath: str) -> List[FunctionIR]:
    """Reads a C source file, identifies functions, and parses them to FunctionIRs."""
    functions = []
    if not os.path.exists(filepath):
        return functions
        
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            content = f.read()
            
        builder = SSABuilder()
        
        for m in _FUNC_PATTERN.finditer(content):
            func_name = m.group(1)
            params_str = m.group(2)
            func_start_idx = m.end()
            
            brace_count = 1
            func_end_idx = func_start_idx
            while brace_count > 0 and func_end_idx < len(content):
                c = content[func_end_idx]
                if c == '{':
                    brace_count += 1
                elif c == '}':
                    brace_count -= 1
                func_end_idx += 1
                
            body_code = content[func_start_idx:func_end_idx-1]
            start_line = content[:m.start()].count("\n") + 1
            
            try:
                func_ir = builder.build_ssa_function(func_name, params_str, body_code, start_line)
                functions.append(func_ir)
            except Exception as e:
                logger.error(f"Failed to build SSA for function {func_name}: {e}")
                
    except Exception as e:
        logger.error(f"Failed to parse file IR for {filepath}: {e}")
        
    return functions
