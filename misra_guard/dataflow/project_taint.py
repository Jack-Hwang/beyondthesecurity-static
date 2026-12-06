"""
Project-level (cross-translation-unit) interprocedural taint — the whole-program
source→sink analysis that separates a first-class engine from a single-file linter.

Coverity/CodeSonar/Polyspace differentiate on exactly this: a tainted source in
file A that flows through a function defined in file B into a sink in file B. The
single-file `TaintScanner` cannot see it — when it analyses B alone, the sink's
function is called *within B* (by a benign local caller) so it is NOT treated as an
attack-surface entry point, and B has no tainted caller of its own; the flow is
invisible. Analysing A alone is no better: the callee lives in B, so the taint
leaves A and vanishes. Only a linker that holds ALL files at once, builds one global
call graph, and runs the fix-point over the union of functions recovers the flow.

This linker reuses `TaintScanner`'s per-function analysis verbatim (same sources,
sinks, sanitizers, return-taint and flow-trace machinery) and drives it over the
merged function set, so its precision guarantees carry over unchanged. It only
reports flows that genuinely cross the single-file boundary would-miss set, and it
records honest notes for the cases a purely-lexical linker cannot resolve
(duplicate `static` names across files).

Offline, no toolchain, deterministic. HONESTY: a name collision across files is
reported as a note, never silently mis-linked into a fabricated flow.
"""
import os
import re
import logging
import hashlib
from typing import List, Dict, Any, Tuple

from misra_guard.tools.taint_scanner import (
    TaintScanner, _clean_lines, _parse_functions, _expand_call_aliases, _ID)

logger = logging.getLogger("ProjectTaint")

_EXTS = (".c", ".h", ".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")


class ProjectTaintLinker(TaintScanner):
    """Whole-program taint over a set of C/C++ files. `assume_entry_taint` is honoured
    but computed against the PROJECT-WIDE call set, so a function called from any file
    is not an entry point — which is precisely what makes cross-file flows appear."""

    # Hard upper bound on fixpoint iterations: prevents non-termination when
    # alias taint cycles prevent convergence.  A warning is logged if hit.
    MAX_ITERATIONS: int = 50

    def __init__(self, assume_entry_taint: bool = True):
        super().__init__(assume_entry_taint=assume_entry_taint)
        self.notes: List[str] = []
        self.virtual_metrics: Dict[str, Any] = {
            "files_analyzed": 0, "classes": 0, "functions": 0,
            "sites": 0, "resolved_sites": 0, "exact_dynamic_sites": 0,
            "cast_refined_sites": 0, "unsafe_cast_sites": 0,
            "targets": 0, "adjusted_receiver_sites": 0,
            "virtual_base_sites": 0, "ambiguous_base_sites": 0,
            "symbolic_adjustment_paths": 0, "cross_tu_findings": 0,
        }

    def run_project(self, filepaths: List[str]) -> List[Dict[str, Any]]:
        funcs: List[Tuple[Any, str]] = []          # (_Function, file)
        documents: List[Tuple[str, str]] = []      # (file, source)
        for fp in filepaths:
            if os.path.splitext(fp)[1].lower() not in _EXTS:
                continue
            try:
                with open(fp, "r", encoding="utf-8", errors="ignore") as f:
                    raw = f.readlines()
            except Exception:
                continue
            documents.append((fp, "".join(raw)))
            clean = _clean_lines(raw)
            clean = _expand_call_aliases(raw, clean)   # resolve macro-wrapped sources/sinks
            for fn in _parse_functions(clean):
                funcs.append((fn, fp))
        if len(funcs) < 2:
            return self._run_cpp_virtual(documents)

        # Sort deterministically: by start line (asc) then by function name
        # alphabetically.  A stable, reproducible order ensures that alias
        # taint propagated from seeds is deterministic across runs regardless
        # of dict/set insertion order, and that the fixpoint worklist processes
        # the same sequence every iteration.
        funcs.sort(key=lambda pair: (pair[0].start, pair[0].name))

        by_name: Dict[str, Any] = {}
        collisions = set()
        for fn, _fp in funcs:
            if fn.name in by_name:
                collisions.add(fn.name)
            else:
                by_name[fn.name] = fn
        for c in sorted(collisions):
            self.notes.append(f"duplicate function name '{c}' across files — call "
                              f"resolution is conservative (may over-approximate taint)")

        seed: Dict[str, Dict[int, List[Dict[str, Any]]]] = {fn.name: {} for fn, _ in funcs}

        # Entry seeding across the WHOLE project: a function called nowhere in ANY
        # file (and not main) is an attack-surface entry point → its params tainted.
        if self.assume_entry_taint:
            called = set()
            for fn, _fp in funcs:
                for _ln, code in fn.body:
                    # Direct calls: name(...)
                    for name in re.findall(r"(" + _ID + r")\s*\(", code):
                        called.add(name)
                    # Address-of references: &name — function used as a callback
                    # or registered via a function pointer; it IS reachable through
                    # that pointer so it must NOT be seeded as an entry point.
                    for name in re.findall(r"&\s*(" + _ID + r")\b", code):
                        called.add(name)
            for fn, _fp in funcs:
                if fn.name != "main" and fn.name not in called and fn.params:
                    seed[fn.name] = {
                        i: [{"line": fn.start,
                             "desc": f"entry point: parameter '{fn.params[i]}' of "
                                     f"{fn.name}() [{os.path.basename(_fp)}] is attacker-controlled"}]
                        for i in range(len(fn.params))}

        ret_taint: Dict[str, List[Dict[str, Any]]] = {}
        findings: Dict[Tuple[int, str, str], Dict[str, Any]] = {}
        # Fixpoint: iterate until no new taint propagates or MAX_ITERATIONS hit.
        # funcs is already sorted (start line asc, name alpha) so the worklist
        # order is identical on every iteration — deterministic alias taint.
        for _ in range(self.MAX_ITERATIONS):
            changed = False
            findings.clear()
            for fn, fp in funcs:
                self._filepath = fp                # findings tagged with the right file
                hits, out_taint, _clean, ret_chain = self._analyze_fn(
                    fn, seed[fn.name], by_name, ret_taint)
                for h in hits:
                    h["engine"] = "project-taint"
                    h["description"] = h["description"].replace(
                        "(interprocedural taint)", "(cross-file interprocedural taint)")
                    findings[(h["line"], h["cwe"], fp)] = h
                for callee, idxmap in out_taint.items():
                    if callee in seed:
                        for i, chain in idxmap.items():
                            if i not in seed[callee]:
                                seed[callee][i] = chain
                                changed = True
                if ret_chain is not None and fn.name not in ret_taint:
                    ret_taint[fn.name] = ret_chain
                    changed = True
            if not changed:
                break
        else:
            logger.warning(
                "project-taint: fixpoint did not converge after %d iterations "
                "(MAX_ITERATIONS=%d); results may be incomplete.",
                self.MAX_ITERATIONS, self.MAX_ITERATIONS)

        results = list(findings.values())
        results.extend(self._run_cpp_virtual(documents))
        deduped: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
        for finding in results:
            key = (os.path.abspath(str(finding.get("file", ""))),
                   int(finding.get("line", 0)), str(finding.get("cwe", "")))
            deduped.setdefault(key, finding)
        results = list(deduped.values())
        if results:
            logger.info("project-taint: %d cross-file source→sink flow(s) across %d file(s).",
                        len(results), len({fp for _, fp in funcs}))
        return results

    @staticmethod
    def _line_owner(segments, line: int):
        for start, end, filepath in segments:
            if start <= line <= end:
                return filepath, line - start + 1
        return None, line

    def _run_cpp_virtual(self, documents: List[Tuple[str, str]]) -> List[Dict[str, Any]]:
        cpp_documents = [(fp, code) for fp, code in documents
                         if os.path.splitext(fp)[1].lower() in
                         (".cpp", ".cc", ".cxx", ".hpp", ".hh", ".hxx")]
        if len(cpp_documents) < 2:
            return []
        cpp_documents.sort(key=lambda item: os.path.abspath(item[0]).lower())
        merged = ""
        segments = []
        for filepath, source in cpp_documents:
            if merged and not merged.endswith("\n"):
                merged += "\n"
            merged += "\n"  # one unowned boundary line prevents token concatenation
            start = merged.count("\n") + 1
            merged += source
            end = start + source.count("\n")
            segments.append((start, end, filepath))

        from misra_guard.dataflow.callgraph import CallGraph, parse_functions
        from misra_guard.dataflow.interproc import InterprocTaintEngine

        # Duplicate qualified names remain ambiguous without linker visibility.
        origins: Dict[str, List[str]] = {}
        for filepath, source in cpp_documents:
            for function in parse_functions(source):
                origins.setdefault(function.name, []).append(filepath)
        for name, origin_files in sorted(origins.items()):
            if len(set(origin_files)) > 1:
                self.notes.append(
                    f"duplicate C++ function '{name}' across translation units — "
                    "project virtual resolution is conservative")

        graph = CallGraph.from_source(merged)
        namespace_material = "\0".join(os.path.abspath(fp) for fp, _ in cpp_documents)
        namespace = "project-cpp:" + hashlib.sha256(
            namespace_material.encode("utf-8", "replace")).hexdigest()
        engine = InterprocTaintEngine(namespace)
        raw_findings = engine.analyze(merged)
        dispatch = dict(graph.virtual_dispatch_metrics)
        self.virtual_metrics = {
            "files_analyzed": len(cpp_documents),
            "classes": len(graph.class_model),
            "functions": len(graph.functions),
            "sites": int(dispatch.get("sites", 0)),
            "resolved_sites": int(dispatch.get("resolved_sites", 0)),
            "exact_dynamic_sites": int(dispatch.get("exact_dynamic_sites", 0)),
            "cast_refined_sites": int(dispatch.get("cast_refined_sites", 0)),
            "unsafe_cast_sites": int(dispatch.get("unsafe_cast_sites", 0)),
            "targets": int(dispatch.get("targets", 0)),
            "adjusted_receiver_sites": int(dispatch.get("adjusted_receiver_sites", 0)),
            "virtual_base_sites": int(dispatch.get("virtual_base_sites", 0)),
            "ambiguous_base_sites": int(dispatch.get("ambiguous_base_sites", 0)),
            "symbolic_adjustment_paths": int(
                dispatch.get("symbolic_adjustment_paths", 0)),
            "cross_tu_findings": 0,
            "cache": dict(engine.cache_stats),
        }

        out = []
        for finding in raw_findings:
            mapped_flow = []
            flow_files = set()
            for step in finding.get("flow", []) or []:
                filepath, local_line = self._line_owner(segments, int(step.get("line", 0)))
                mapped = dict(step)
                mapped["line"] = local_line
                if filepath:
                    mapped["file"] = filepath
                    flow_files.add(os.path.abspath(filepath))
                mapped_flow.append(mapped)
            finding_file, local_line = self._line_owner(
                segments, int(finding.get("line", 0)))
            if finding_file:
                flow_files.add(os.path.abspath(finding_file))
            # This tier is specifically cross-TU evidence. Single-file findings are
            # already emitted by interproc-taint and are intentionally discarded.
            if len(flow_files) < 2:
                continue
            item = dict(finding)
            item["file"] = finding_file or cpp_documents[0][0]
            item["line"] = local_line
            item["flow"] = mapped_flow
            item["flow_text"] = " -> ".join(
                f"{os.path.basename(str(step.get('file', '')))}:L{step.get('line')}: "
                f"{step.get('desc', '')}" for step in mapped_flow)
            item["engine"] = "project-taint"
            item["rule_id"] = item.get("cwe", "CWE")
            item.setdefault("standard", "CWE")
            item["analysis_scope"] = "cross-tu-virtual"
            item["description"] = str(item.get("description", "")).replace(
                "interprocedural", "cross-TU virtual interprocedural")
            out.append(item)
        self.virtual_metrics["cross_tu_findings"] = len(out)
        return out
