import os
import uuid
from typing import List
from config import settings
from common.file_utils import find_files_by_extensions
from misra_guard.agent.state import MisraState
from misra_guard.tools.git_cloner import GitCloner

def code_loader_node(state: MisraState) -> MisraState:
    """
    Loads source files for analysis. If source_type is "git", it clones the repo to a temp folder first.
    Populates state["source_files"] with absolute paths of C/C++ files.
    """
    source_type = state.get("source_type", "local")
    source_path = state.get("source_path", "")
    
    source_files: List[str] = []
    
    if source_type == "git":
        # Generate a temporary path for the repository clone
        run_id = uuid.uuid4().hex[:8]
        clone_dir = os.path.join(settings.TEMP_DIR, f"repo_{run_id}")
        cloner = GitCloner()
        success = cloner.clone_or_pull(source_path, clone_dir)
        if success:
            search_path = clone_dir
        else:
            # Fallback or error out
            search_path = None
    else:
        search_path = source_path

    if search_path and os.path.exists(search_path):
        if os.path.isfile(search_path):
            # Single file analysis
            ext = os.path.splitext(search_path)[1].lower()
            if ext in [".c", ".cpp", ".cc", ".h", ".hpp"]:
                source_files.append(os.path.abspath(search_path))
        else:
            # Recursive directory scan
            source_files = find_files_by_extensions(
                search_path, 
                [".c", ".cpp", ".cc", ".h", ".hpp"]
            )
            
    # Save absolute paths to state
    state["source_files"] = [os.path.abspath(f) for f in source_files]
    return state
