"""
Interprocedural SSA Taint Engine (Tier 1-8).
Tracks taint propagation from sources to sinks across function boundaries
by traversing SSA CFGs and verifying arguments against security vulnerabilities.
"""
import re
import logging
from typing import Dict, List, Set, Any, Optional, Tuple

from misra_guard.dataflow.ir import FunctionIR, BasicBlock, Instruction, Assign, Call, Phi
from misra_guard.dataflow.ssa import build_file_ir

logger = logging.getLogger("SSATaint")

# Sources definitions
_SOURCE_RETURNS = {"getenv", "getlogin", "readline"}
_SOURCE_OUTPARAMS = {
    "fgets": 0, "gets": 0, "read": 1, "recv": 1, "fread": 0, "recvfrom": 1,
}
_SOURCE_SCANF = {"scanf": 1, "fscanf": 2, "sscanf": 2}

# Sinks definitions: function -> list of (checked_arg_idx, cwe, message)
_SINKS = {
    # OS command injection (CWE-78) — the whole command / program path is attacker-set.
    "system":  [(0, "CWE-78", "Tainted data reaches system(); OS command injection.")],
    "popen":   [(0, "CWE-78", "Tainted data reaches popen(); OS command injection.")],
    "execl":   [(0, "CWE-78", "Tainted program path reaches execl(); command injection.")],
    "execlp":  [(0, "CWE-78", "Tainted program path reaches execlp(); command injection.")],
    "execv":   [(0, "CWE-78", "Tainted program path reaches execv(); command injection.")],
    "execvp":  [(0, "CWE-78", "Tainted program path reaches execvp(); command injection.")],
    # Format string (CWE-134) — a tainted value used AS the format string.
    "printf":  [(0, "CWE-134", "Tainted value used as printf format string.")],
    "fprintf": [(1, "CWE-134", "Tainted value used as fprintf format string.")],
    "sprintf": [(1, "CWE-134", "Tainted value used as sprintf format string.")],
    "snprintf":[(2, "CWE-134", "Tainted value used as snprintf format string.")],
    "syslog":  [(1, "CWE-134", "Tainted value used as syslog format string.")],
    # Unbounded / tainted-length copy (CWE-120).
    "strcpy":  [(1, "CWE-120", "Tainted source copied unbounded via strcpy().")],
    "strcat":  [(1, "CWE-120", "Tainted source concatenated unbounded via strcat().")],
    "memcpy":  [(2, "CWE-120", "Tainted length argument in memcpy().")],
    "strncpy": [(2, "CWE-120", "Tainted length argument in strncpy().")],
    # Path traversal (CWE-22) — tainted path handed to a file open.
    "fopen":   [(0, "CWE-22", "Tainted path in fopen(); possible path traversal.")],
    "open":    [(0, "CWE-22", "Tainted path in open(); possible path traversal.")],
    # SQL injection (CWE-89) — tainted string in a query call.
    "sqlite3_exec": [(1, "CWE-89", "Tainted string in sqlite3_exec(); SQL injection.")],
    "mysql_query":  [(1, "CWE-89", "Tainted string in mysql_query(); SQL injection.")],
    # Uncontrolled memory allocation size (CWE-789) — a tainted value drives the
    # allocation size, enabling attacker-controlled huge/zero allocations (DoS /
    # heap grooming). This is the tainted-scalar-in-alloc family clang-sa/Coverity
    # flag; taint previously stopped at the memcpy length.
    "malloc":  [(0, "CWE-789", "Tainted allocation size in malloc(); uncontrolled allocation.")],
    "alloca":  [(0, "CWE-789", "Tainted allocation size in alloca(); uncontrolled stack allocation.")],
    "calloc":  [(0, "CWE-789", "Tainted element count in calloc(); uncontrolled allocation."),
                (1, "CWE-789", "Tainted element size in calloc(); uncontrolled allocation.")],
    "realloc": [(1, "CWE-789", "Tainted allocation size in realloc(); uncontrolled allocation.")],
}


class TaintState:
    def __init__(self, filename: str):
        self.filename = filename
        # Map: versioned_var_name -> list of steps {"line": int, "desc": str}
        self.tainted_vars: Dict[str, List[Dict[str, Any]]] = {}
        # Map: func_name -> parameter index -> flow trace
        self.func_param_taint: Dict[str, Dict[int, List[Dict[str, Any]]]] = {}
        # Map: func_name -> bool (true if return value is tainted)
        self.func_return_taint: Dict[str, bool] = {}
        # List of findings: each is a dict representing a violation
        self.findings: List[Dict[str, Any]] = []
        # O(1) dedup guard: (line, cwe) pairs already added to findings
        self._seen_findings: Set[Tuple[int, str]] = set()


def run_taint_propagation(functions: List[FunctionIR], state: TaintState):
    """Runs dataflow taint propagation over FunctionIRs until fixpoint."""
    func_map = {f.name: f for f in functions}
    
    for iteration in range(5):
        changes = False
        
        for func in functions:
            visited: Set[str] = set()
            queue = [func.cfg.entry] if func.cfg.entry else []
            
            # Taint parameters if caller tainted them
            param_taints = state.func_param_taint.setdefault(func.name, {})
            for idx, param in enumerate(func.params):
                p_var = f"{param}_1"  # parameter is version 1 in entry block
                if idx in param_taints and p_var not in state.tainted_vars:
                    caller_trace = list(param_taints[idx])
                    caller_trace.append({
                        "line": func.cfg.entry.instructions[0].lineno if func.cfg.entry.instructions else 1,
                        "desc": f"Parameter '{param}' received tainted data from caller"
                    })
                    state.tainted_vars[p_var] = caller_trace
                    changes = True

            while queue:
                block = queue.pop(0)
                if not block or block.name in visited:
                    continue
                visited.add(block.name)
                
                # Process block instructions
                for instr in block.instructions:
                    # 1. Assignment
                    if isinstance(instr, Assign):
                        rhs_vars = re.findall(r'\b[A-Za-z_]\w*_\d+\b', instr.rhs)
                        
                        taint_source = None
                        for rv in rhs_vars:
                            if rv in state.tainted_vars:
                                taint_source = rv
                                break
                                
                        if taint_source:
                            if instr.lhs not in state.tainted_vars:
                                path = list(state.tainted_vars[taint_source])
                                path.append({
                                    "line": instr.lineno,
                                    "desc": f"Taint propagated to '{instr.lhs.split('_')[0]}' via assignment"
                                })
                                state.tainted_vars[instr.lhs] = path
                                changes = True
                                
                    # 2. Phi
                    elif isinstance(instr, Phi):
                        taint_source = None
                        for block_label, src_var in instr.sources.items():
                            if src_var in state.tainted_vars:
                                taint_source = src_var
                                break
                                
                        if taint_source:
                            if instr.result not in state.tainted_vars:
                                path = list(state.tainted_vars[taint_source])
                                path.append({
                                    "line": instr.lineno,
                                    "desc": f"Taint merged at control-flow join into '{instr.result.split('_')[0]}'"
                                })
                                state.tainted_vars[instr.result] = path
                                changes = True
                                
                    # 3. Call
                    elif isinstance(instr, Call):
                        # a. Source return value
                        if instr.func_name in _SOURCE_RETURNS and instr.result:
                            if instr.result not in state.tainted_vars:
                                state.tainted_vars[instr.result] = [{
                                    "line": instr.lineno,
                                    "desc": f"Taint seeded from source function '{instr.func_name}'"
                                }]
                                changes = True
                                
                        # b. Source out parameters
                        elif instr.func_name in _SOURCE_OUTPARAMS:
                            out_idx = _SOURCE_OUTPARAMS[instr.func_name]
                            if out_idx < len(instr.args):
                                target_arg = instr.args[out_idx]
                                if target_arg not in state.tainted_vars:
                                    state.tainted_vars[target_arg] = [{
                                        "line": instr.lineno,
                                        "desc": f"Taint seeded into buffer argument of '{instr.func_name}'"
                                    }]
                                    changes = True
                                    
                        # c. Scanf-family out parameters
                        elif instr.func_name in _SOURCE_SCANF:
                            start_idx = _SOURCE_SCANF[instr.func_name]
                            for arg in instr.args[start_idx:]:
                                if arg not in state.tainted_vars:
                                    state.tainted_vars[arg] = [{
                                        "line": instr.lineno,
                                        "desc": f"Taint seeded via scanf input in '{arg.split('_')[0]}'"
                                    }]
                                    changes = True

                        # d. User-defined function calls (interprocedural)
                        elif instr.func_name in func_map:
                            callee = func_map[instr.func_name]
                            callee_params = state.func_param_taint.setdefault(callee.name, {})
                            for idx, arg in enumerate(instr.args):
                                if arg in state.tainted_vars:
                                    if idx not in callee_params:
                                        callee_params[idx] = list(state.tainted_vars[arg])
                                        changes = True
                                        
                            # If callee returns taint, propagate to result
                            if state.func_return_taint.get(callee.name, False) and instr.result:
                                if instr.result not in state.tainted_vars:
                                    state.tainted_vars[instr.result] = [{
                                        "line": instr.lineno,
                                        "desc": f"Tainted return value received from function '{callee.name}'"
                                    }]
                                    changes = True
                                    
                        # e. Check Sinks
                        if instr.func_name in _SINKS:
                            for idx, cwe, msg in _SINKS[instr.func_name]:
                                if idx < len(instr.args):
                                    arg_var = instr.args[idx]
                                    if arg_var in state.tainted_vars:
                                        path = list(state.tainted_vars[arg_var])
                                        path.append({
                                            "line": instr.lineno,
                                            "desc": f"Tainted value reaches sink '{instr.func_name}'"
                                        })
                                        
                                        _key = (instr.lineno, cwe)
                                        if _key not in state._seen_findings:
                                            state._seen_findings.add(_key)
                                            finding = {
                                                "file": state.filename,
                                                "line": instr.lineno,
                                                "rule_id": f"Rule {cwe}",
                                                "standard": "CWE",
                                                "severity": "Required",
                                                "description": f"{msg} (Flow: " + " -> ".join(f"L{s['line']}" for s in path) + ")",
                                                "cwe": cwe,
                                                "flow": path,
                                                "flow_text": " -> ".join(f"line {s['line']}: {s['desc']}" for s in path),
                                                "engine": "ssa-taint",
                                                "finding_type": "security"
                                            }
                                            state.findings.append(finding)

                for succ in block.successors:
                    if succ.name not in visited:
                        queue.append(succ)
            
            # Check whether any return_val assignment in ANY block is tainted.
            # The SSA builder emits `Assign(lineno, "return_val", ...)` for every
            # `return expr;` statement, which may be in early-return then/else blocks
            # rather than in the dedicated cfg.exit block (which is set to the last
            # join block, not necessarily the block containing the return statement).
            if not state.func_return_taint.get(func.name):
                for blk in func.cfg.blocks.values():
                    for instr in blk.instructions:
                        if isinstance(instr, Assign) and instr.lhs == "return_val":
                            if instr.rhs in state.tainted_vars or \
                                    any(v in state.tainted_vars
                                        for v in re.findall(r'\b[A-Za-z_]\w*_\d+\b', instr.rhs)):
                                state.func_return_taint[func.name] = True
                                changes = True
                                break
                    if state.func_return_taint.get(func.name):
                        break
                                
        if not changes:
            break


class SSATaintScanner:
    """The main interface for the SSA-based Taint Engine."""
    
    def run(self, filepath: str) -> List[Dict[str, Any]]:
        """Parses the C source file into SSA IR and traces taint propagation."""
        functions = build_file_ir(filepath)
        if not functions:
            return []
            
        state = TaintState(filepath)
        run_taint_propagation(functions, state)
        
        return state.findings
