"""Compiler-backed C++ template selection and target ABI record layouts.

Clang is invoked only with reconstructed semantic flags from the captured compile
unit; arbitrary build commands are never executed.  Failure is an honest partial
result and never replaces the conservative built-in call graph.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Tuple

from config import settings


_CPP_EXT = {".cc", ".cpp", ".cxx", ".c++", ".hpp", ".hh", ".hxx"}
_REGISTRY: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_REGISTRY_LIMIT = 32


def available() -> bool:
    path = Path(settings.CLANGXX_PATH)
    return path.is_file()


def version() -> str:
    if not available():
        return ""
    try:
        result = subprocess.run(
            [settings.CLANGXX_PATH, "--version"], capture_output=True,
            text=True, timeout=10, shell=False)
        return (result.stdout or result.stderr).splitlines()[0].strip()
    except (OSError, subprocess.TimeoutExpired):
        return ""


def _source_key(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8", "replace")).hexdigest()


def register(source: str, report: Dict[str, Any]) -> None:
    key = _source_key(source)
    _REGISTRY[key] = report
    _REGISTRY.move_to_end(key)
    while len(_REGISTRY) > _REGISTRY_LIMIT:
        _REGISTRY.popitem(last=False)


def registered(source: str) -> Dict[str, Any]:
    return _REGISTRY.get(_source_key(source), {})


def _flags(file_path: str, unit: Optional[Mapping[str, Any]]) -> List[str]:
    unit = unit or {}
    language = str(unit.get("language") or "c++")
    standard = str(unit.get("standard") or "c++23")
    flags = ["-x", language, f"-std={standard}", "-Wno-everything"]
    for define in unit.get("defines") or ():
        flags.append("-D" + str(define))
    for undefine in unit.get("undefines") or ():
        flags.append("-U" + str(undefine))
    for include in unit.get("include_dirs") or ():
        flags.extend(["-I", str(include)])
    for include in unit.get("system_include_dirs") or ():
        flags.extend(["-isystem", str(include)])
    for include in unit.get("forced_includes") or ():
        flags.extend(["-include", str(include)])
    target = str(unit.get("target") or "")
    if target:
        flags.append("--target=" + target)
    sysroot = str(unit.get("sysroot") or "")
    if sysroot:
        flags.append("--sysroot=" + sysroot)
    allowed_semantic = {
        "-m32", "-m64", "-fshort-wchar", "-fno-exceptions", "-fno-rtti",
        "/GR-", "/EHs", "/EHsc", "/EHa",
    }
    flags.extend(str(flag) for flag in unit.get("semantic_flags") or ()
                 if str(flag) in allowed_semantic)
    flags.extend(["-I", str(Path(file_path).resolve().parent)])
    return flags


def _line_for_offset(source: str, offset: int) -> int:
    return source.count("\n", 0, max(0, offset)) + 1


def _walk(node: Mapping[str, Any]) -> Iterable[Mapping[str, Any]]:
    yield node
    for child in node.get("inner") or ():
        if isinstance(child, Mapping):
            yield from _walk(child)


def _descendant_function_ref(node: Mapping[str, Any]) -> Optional[Mapping[str, Any]]:
    for descendant in _walk(node):
        reference = descendant.get("referencedDecl")
        if isinstance(reference, Mapping) and reference.get("kind") == "FunctionDecl":
            return reference
    return None


def _template_resolutions(ast: Mapping[str, Any], source: str) -> List[Dict[str, Any]]:
    declarations: Dict[str, Mapping[str, Any]] = {}
    for node in _walk(ast):
        node_id = node.get("id")
        if node_id and node.get("kind") == "FunctionDecl":
            declarations[str(node_id)] = node

    resolutions: List[Dict[str, Any]] = []
    seen = set()
    for node in _walk(ast):
        if node.get("kind") != "CallExpr":
            continue
        reference = _descendant_function_ref(node)
        if not reference:
            continue
        selected = declarations.get(str(reference.get("id")))
        if not selected:
            continue
        pattern_id = selected.get("TemplateInstantiationPattern")
        if not pattern_id:
            continue
        pattern = declarations.get(str(pattern_id))
        if not pattern:
            continue
        call_begin = ((node.get("range") or {}).get("begin") or {})
        definition_loc = pattern.get("loc") or {}
        if "offset" not in call_begin or "offset" not in definition_loc:
            continue
        record = {
            "call_line": _line_for_offset(source, int(call_begin["offset"])),
            "call_column": int(call_begin.get("col") or 0),
            "callee": str(reference.get("name") or selected.get("name") or ""),
            "selected_definition_line": _line_for_offset(
                source, int(definition_loc["offset"])),
            "selected_type": str((selected.get("type") or {}).get("qualType") or ""),
            "mangled_name": str(selected.get("mangledName") or ""),
        }
        key = tuple(record.items())
        if key not in seen:
            seen.add(key)
            resolutions.append(record)
    return sorted(resolutions, key=lambda item: (
        item["call_line"], item["call_column"], item["callee"]))


def _record_layouts(output: str) -> List[Dict[str, Any]]:
    layouts: List[Dict[str, Any]] = []
    for block in output.split("*** Dumping AST Record Layout")[1:]:
        lines = block.splitlines()
        name = ""
        entries = []
        size = align = nvsize = nvalign = None
        for line in lines:
            entry = re.match(r"\s*(\d+)\s*\|\s(.*)$", line)
            if entry:
                description = entry.group(2).rstrip()
                if not name:
                    top = re.match(r"(?:struct|class|union)\s+(.+)$", description.strip())
                    if top:
                        name = top.group(1).strip()
                entries.append({"offset": int(entry.group(1)),
                                "description": description.strip()})
            metrics = re.search(r"\[sizeof=(\d+),\s*align=(\d+),", line)
            if metrics:
                size, align = int(metrics.group(1)), int(metrics.group(2))
            tail = re.search(r"nvsize=(\d+),\s*nvalign=(\d+)\]", line)
            if tail:
                nvsize, nvalign = int(tail.group(1)), int(tail.group(2))
        if not name or size is None:
            continue
        bases = [entry for entry in entries[1:]
                 if re.match(r"(?:struct|class)\s+", entry["description"])]
        layouts.append({
            "name": name, "size": size, "alignment": align,
            "non_virtual_size": nvsize, "non_virtual_alignment": nvalign,
            "entries": entries[1:], "base_offsets": bases,
        })
    return layouts


def analyze(file_path: str, unit: Optional[Mapping[str, Any]] = None,
            timeout: int = 90) -> Dict[str, Any]:
    # Clang runs with the TU directory as cwd. Keep the input absolute so a
    # directory-bearing relative path is not accidentally prefixed twice.
    path = Path(file_path).resolve()
    report: Dict[str, Any] = {
        "file": str(path), "status": "unavailable", "compiler": version(),
        "target": str((unit or {}).get("target") or "default"),
        "command_hash": str((unit or {}).get("command_hash") or ""),
        "template_resolutions": [], "record_layouts": [], "diagnostics": [],
    }
    if path.suffix.lower() not in _CPP_EXT or not available():
        return report
    try:
        source = path.read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        report.update(status="failed", diagnostics=[type(exc).__name__])
        return report

    flags = _flags(str(path), unit)
    ast_file = tempfile.NamedTemporaryFile(prefix="ecu_clang_ast_", suffix=".json",
                                           delete=False)
    ast_name = ast_file.name
    ast_file.close()
    try:
        with open(ast_name, "wb") as output:
            result = subprocess.run(
                [settings.CLANGXX_PATH, *flags, "-fsyntax-only", "-Xclang",
                 "-ast-dump=json", str(path)],
                cwd=str((unit or {}).get("directory") or path.parent),
                stdout=output, stderr=subprocess.PIPE, timeout=timeout,
                shell=False)
        diagnostics = result.stderr.decode("utf-8", "replace").splitlines()
        report["diagnostics"] = diagnostics[-100:]
        if result.returncode != 0:
            report["status"] = "compile_failed"
            register(source, report)
            return report
        if os.path.getsize(ast_name) > 128 * 1024 * 1024:
            report.update(status="partial", diagnostics=report["diagnostics"] +
                          ["AST JSON exceeded 128 MiB parse limit"])
        else:
            with open(ast_name, encoding="utf-8", errors="replace") as handle:
                report["template_resolutions"] = _template_resolutions(
                    json.load(handle), source)

        layout_result = subprocess.run(
            [settings.CLANGXX_PATH, *flags, "-fsyntax-only", "-Xclang",
             "-fdump-record-layouts-complete", str(path)],
            cwd=str((unit or {}).get("directory") or path.parent),
            capture_output=True, timeout=timeout, shell=False)
        layout_output = (layout_result.stdout + layout_result.stderr).decode(
            "utf-8", "replace")
        report["record_layouts"] = _record_layouts(layout_output)
        report["status"] = "ok" if report["status"] != "partial" else "partial"
    except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError) as exc:
        report.update(status="failed", diagnostics=report["diagnostics"] +
                      [f"{type(exc).__name__}: {exc}"])
    finally:
        try:
            os.unlink(ast_name)
        except OSError:
            pass
    register(source, report)
    return report


__all__ = ["analyze", "available", "registered", "register", "version"]
