import os
import json
import logging
from typing import Dict, List, Any, Optional
from config import settings

logger = logging.getLogger("RuleLoader")

class RuleLoader:
    _instance = None
    _rules_cache: Dict[str, Dict[str, Any]] = {}  # standard -> {rule_id -> rule_data}

    def __new__(cls, *args, **kwargs):
        if not cls._instance:
            cls._instance = super(RuleLoader, cls).__new__(cls, *args, **kwargs)
            cls._instance._initialized = False
        return cls._instance

    def __init__(self):
        if self._initialized:
            return
        self.rules_dir = settings.RULES_DIR
        self._load_all_rules()
        self._initialized = True

    def _load_all_rules(self):
        standards = {
            "misra_c": "misra_c_2025.json",
            "misra_cpp": "misra_cpp_2023.json"
        }
        for std_key, filename in standards.items():
            path = os.path.join(self.rules_dir, filename)
            if not os.path.exists(path):
                logger.warning(f"Rule file not found: {path}. Using empty rules.")
                self._rules_cache[std_key] = {}
                continue

            try:
                with open(path, "r", encoding="utf-8") as f:
                    data = json.load(f)
                    rules_list = data.get("rules", [])
                    standard_name = data.get("standard", "")
                    
                    std_map = {}
                    for r in rules_list:
                        r_id = r.get("id", "").strip()
                        if r_id:
                            std_map[r_id] = r
                    self._rules_cache[std_key] = std_map
                    logger.info(f"Loaded {len(std_map)} rules for standard {standard_name} ({std_key})")
            except Exception as e:
                logger.error(f"Error loading rule database {path}: {e}")
                self._rules_cache[std_key] = {}

    def get_rule(self, rule_id: str, standard: str) -> Optional[Dict[str, Any]]:
        """
        Retrieves a single rule details.
        standard can be 'misra_c' or 'misra_cpp'.
        """
        std_key = standard.lower().replace("-", "_")
        rules = self._rules_cache.get(std_key, {})
        # Normalization (e.g., "Rule 8.4" or "8.4")
        rule_id_norm = rule_id.strip()
        
        # Try direct match
        if rule_id_norm in rules:
            return rules[rule_id_norm]
            
        # Try prepending "Rule " if not present
        if not rule_id_norm.lower().startswith("rule") and not rule_id_norm.lower().startswith("dir"):
            test_id = f"Rule {rule_id_norm}"
            if test_id in rules:
                return rules[test_id]
                
        return None

    def search_rules(self, keyword: str, standard: Optional[str] = None) -> List[Dict[str, Any]]:
        """
        Searches rules by keyword in their title or description.
        """
        matches = []
        if standard:
            std_key = standard.lower().replace("-", "_")
            target_keys = [std_key]
        else:
            target_keys = ["misra_c", "misra_cpp"]
        
        for std_key in target_keys:
            rules = self._rules_cache.get(std_key, {})
            for r_id, r in rules.items():
                title = r.get("title", "").lower()
                desc = r.get("description", "").lower()
                kw = keyword.lower()
                if kw in title or kw in desc or kw in r_id.lower():
                    matches.append(r)
        return matches

    def get_rules_for_file(self, filepath: str) -> List[Dict[str, Any]]:
        """
        Returns all rules corresponding to file type (C or C++).
        .h headers default to the MISRA C rule set (most embedded projects are C).
        Pure C++ extensions (.cpp/.cc/.cxx/.hpp) use the MISRA C++ rule set.
        """
        ext = os.path.splitext(filepath)[1].lower()
        if ext in (".cpp", ".cc", ".cxx", ".hpp"):
            return list(self._rules_cache.get("misra_cpp", {}).values())
        return list(self._rules_cache.get("misra_c", {}).values())
