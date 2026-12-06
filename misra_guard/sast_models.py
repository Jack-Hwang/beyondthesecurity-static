"""
User-extensible SAST models (Coverity-gap closure: user models + declarative checkers).

Coverity lets an analyst write MODELS for opaque third-party functions (this one is a
taint source, that one sanitizes, this one is a dangerous sink) and add custom
checkers. Everything in this platform's taint engine was previously hard-coded in
`tools/taint_scanner.py`, so a customer could not teach it about their own SDK or
in-house wrappers. This module loads a model file (YAML or JSON) and:

  1. EXTENDS the taint source / sink / sanitizer tables at runtime (so cross-file and
     single-file taint immediately understand the customer's functions), and
  2. runs a DECLARATIVE RULE checker (`ModelRuleScanner`) — regex-over-source rules
     with a CWE, message and severity — which is how new checker FAMILIES are added
     without touching engine code.

Honesty: with no model file, nothing changes (empty, silent). If a YAML file is
present but PyYAML is not installed, it is skipped with a note — never silently
ignored, never faked. Applied additions are reported in `applied_notes` so a run
discloses exactly which models were merged.

Default search order (first found wins):
  * $SAST_MODELS_PATH (env)     * <repo>/config/sast_models.yaml     * .../sast_models.json
"""
import json
import os
import re
from typing import Any, Dict, List, Optional, Tuple

_REPO = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
_DEFAULTS = [
    os.path.join(_REPO, "config", "sast_models.yaml"),
    os.path.join(_REPO, "config", "sast_models.json"),
]
_SEV = {"mandatory", "required", "advisory"}


def find_model_path(explicit: Optional[str] = None) -> Optional[str]:
    for cand in ([explicit] if explicit else []) + [os.environ.get("SAST_MODELS_PATH")] + _DEFAULTS:
        if cand and os.path.isfile(cand):
            return cand
    return None


def load_models(path: Optional[str] = None) -> Dict[str, Any]:
    """Return the parsed model dict, plus a `_notes` list describing load status.
    Never raises: a malformed/absent/unsupported file yields {} + an honest note."""
    p = find_model_path(path)
    if not p:
        return {"_notes": [], "_path": None}
    notes: List[str] = []
    try:
        text = open(p, encoding="utf-8").read()
        if p.lower().endswith((".yaml", ".yml")):
            try:
                import yaml  # optional dependency
            except Exception:
                return {"_notes": [f"model file {os.path.basename(p)} needs PyYAML "
                                   f"(pip install pyyaml) — skipped, not faked"], "_path": p}
            data = yaml.safe_load(text) or {}
        else:
            data = json.loads(text or "{}")
        if not isinstance(data, dict):
            return {"_notes": [f"model file {os.path.basename(p)} is not a mapping — skipped"], "_path": p}
        data["_notes"] = notes
        data["_path"] = p
        return data
    except Exception as e:
        return {"_notes": [f"model file {os.path.basename(p)} failed to parse: {e}"], "_path": p}


def apply_taint_models(models: Dict[str, Any]) -> List[str]:
    """Merge taint source/sink/sanitizer models into the taint_scanner tables in place.
    Returns human-readable notes of what was added (empty when nothing to merge)."""
    taint = (models or {}).get("taint") or {}
    if not taint:
        return []
    from misra_guard.tools import taint_scanner as ts
    notes: List[str] = []

    srcs = taint.get("sources") or {}
    ret = srcs.get("returns") or []
    for name in ret:
        if isinstance(name, str) and name not in ts._SOURCE_RETURNS:
            ts._SOURCE_RETURNS.add(name)
    if ret:
        notes.append(f"+{len(ret)} taint source(s) (return-tainting): {', '.join(map(str, ret))}")

    out = srcs.get("outparams") or {}
    for name, idx in (out.items() if isinstance(out, dict) else []):
        try:
            ts._SOURCE_OUTPARAMS[str(name)] = int(idx)
        except Exception:
            continue
    if out:
        notes.append(f"+{len(out)} taint source(s) (out-parameter): {', '.join(map(str, out))}")

    sans = taint.get("sanitizers") or []
    for name in sans:
        if isinstance(name, str):
            ts._SANITIZERS.add(name)
    if sans:
        notes.append(f"+{len(sans)} sanitizer(s): {', '.join(map(str, sans))}")

    sinks = taint.get("sinks") or []
    added = 0
    for s in sinks:
        if not isinstance(s, dict) or "name" not in s:
            continue
        name = str(s["name"])
        idx = int(s.get("param", 0))
        cwe = str(s.get("cwe", "CWE-20"))
        msg = str(s.get("message", f"Tainted data reaches {name}()."))
        ts._SINKS.setdefault(name, [])
        entry = (idx, cwe, msg)
        if entry not in ts._SINKS[name]:
            ts._SINKS[name].append(entry)
            added += 1
    if added:
        notes.append(f"+{added} sink rule(s): {', '.join(str(s.get('name')) for s in sinks if isinstance(s, dict))}")
    return notes


def statistical_tuning(models: Dict[str, Any]) -> Dict[str, Any]:
    st = (models or {}).get("statistical") or {}
    out: Dict[str, Any] = {}
    if "min_sites" in st:
        try:
            out["min_sites"] = int(st["min_sites"])
        except Exception:
            pass
    if "threshold" in st:
        try:
            out["threshold"] = float(st["threshold"])
        except Exception:
            pass
    return out


class ModelRuleScanner:
    """Declarative regex-over-source checker. Each rule = {id, cwe, pattern, message,
    severity?, category?, standard?}. New checker families are added by editing the
    model file — no engine code changes. Comment-only lines are skipped to cut noise;
    every finding names the rule id so it is auditable and suppressible."""

    def __init__(self, models: Dict[str, Any]):
        self.rules: List[Dict[str, Any]] = []
        self.errors: List[str] = []
        for r in (models or {}).get("rules") or []:
            if not isinstance(r, dict) or "pattern" not in r:
                continue
            try:
                rx = re.compile(r["pattern"])
            except re.error as e:
                self.errors.append(f"rule {r.get('id', '?')}: bad pattern ({e})")
                continue
            sev = str(r.get("severity", "Required")).strip().capitalize()
            self.rules.append({
                "id": str(r.get("id", "MODEL_RULE")),
                "cwe": str(r.get("cwe", "")) or None,
                "rx": rx,
                "message": str(r.get("message", "Model rule matched.")),
                "severity": sev if sev.lower() in _SEV else "Required",
                "category": str(r.get("category", "Model rule")),
                "standard": str(r.get("standard", "CWE")),
            })

    def __bool__(self) -> bool:
        return bool(self.rules)

    def run(self, file_path: str) -> List[Dict[str, Any]]:
        if not self.rules:
            return []
        try:
            with open(file_path, encoding="utf-8", errors="ignore") as f:
                lines = f.readlines()
        except Exception:
            return []
        out: List[Dict[str, Any]] = []
        in_block = False
        for i, raw in enumerate(lines, start=1):
            s = raw.strip()
            # skip comment-only lines to avoid matching examples / disabled code
            if in_block:
                if "*/" in s:
                    in_block = False
                continue
            if s.startswith("/*"):
                if "*/" not in s:
                    in_block = True
                continue
            if s.startswith("//") or s.startswith("*"):
                continue
            for rule in self.rules:
                if rule["rx"].search(raw):
                    out.append({
                        "file": file_path, "line": i,
                        "rule_id": rule["cwe"] or rule["id"],
                        "cwe": rule["cwe"], "standard": rule["standard"],
                        "severity": rule["severity"], "engine": "model-rules",
                        "finding_type": "security", "security_category": rule["category"],
                        "description": f"{rule['message']} [{rule['id']}]",
                    })
        return out
