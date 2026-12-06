"""
Dataflow IR Representation (Tier 1-8).
Defines instructions, basic blocks, and CFG structures for SSA-based dataflow analysis.
"""
from typing import Dict, List, Set, Any, Optional, Union

class Instruction:
    def __init__(self, lineno: int):
        self.lineno = lineno
        
    def __repr__(self) -> str:
        return f"Instruction(line={self.lineno})"


class Assign(Instruction):
    def __init__(self, lineno: int, lhs: str, rhs: str):
        super().__init__(lineno)
        self.lhs = lhs  # e.g., "x_1"
        self.rhs = rhs  # e.g., "y_2" or literal
        
    def __repr__(self) -> str:
        return f"{self.lhs} = {self.rhs}  [line {self.lineno}]"


class Call(Instruction):
    def __init__(self, lineno: int, result: Optional[str], func_name: str, args: List[str]):
        super().__init__(lineno)
        self.result = result  # e.g., "p_1"
        self.func_name = func_name  # e.g., "getenv"
        self.args = args  # list of arguments, e.g. ["CMD_2"]
        
    def __repr__(self) -> str:
        res = f"{self.result} = " if self.result else ""
        return f"{res}{self.func_name}({', '.join(self.args)})  [line {self.lineno}]"


class Phi(Instruction):
    def __init__(self, lineno: int, result: str, sources: Dict[str, str]):
        super().__init__(lineno)
        self.result = result  # e.g., "x_3"
        # maps block_name -> variable_version, e.g., {"block_1": "x_1", "block_2": "x_2"}
        self.sources = sources
        
    def __repr__(self) -> str:
        srcs = ", ".join(f"{b}:{v}" for b, v in self.sources.items())
        return f"{self.result} = Phi({srcs})  [line {self.lineno}]"


class BasicBlock:
    def __init__(self, name: str):
        self.name = name
        self.instructions: List[Instruction] = []
        self.predecessors: List['BasicBlock'] = []
        self.successors: List['BasicBlock'] = []
        
    def __repr__(self) -> str:
        return f"Block({self.name}, instrs={len(self.instructions)})"


class CFG:
    def __init__(self):
        self.blocks: Dict[str, BasicBlock] = {}
        self.entry: Optional[BasicBlock] = None
        self.exit: Optional[BasicBlock] = None

    def add_block(self, block: BasicBlock):
        self.blocks[block.name] = block
        
    def add_edge(self, src: BasicBlock, dest: BasicBlock):
        if dest not in src.successors:
            src.successors.append(dest)
        if src not in dest.predecessors:
            dest.predecessors.append(src)


class FunctionIR:
    def __init__(self, name: str, params: List[str]):
        self.name = name
        self.params = params  # parameter names, e.g. ["input_str"]
        self.cfg = CFG()
        
    def __repr__(self) -> str:
        return f"FunctionIR(name={self.name}, params={self.params}, blocks={len(self.cfg.blocks)})"
