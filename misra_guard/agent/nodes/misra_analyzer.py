import os
import json
import logging
from typing import List, Dict, Any, Tuple
from config import settings
from common.claude_client import ClaudeClient
from misra_guard.agent.state import MisraState, MisraViolation
from misra_guard.rules.rule_loader import RuleLoader
from misra_guard import cwe_catalog

logger = logging.getLogger("MisraAnalyzerNode")


def _in_multivote_scope(vuln: MisraViolation) -> bool:
    """Whether a finding qualifies for the (costlier) adversarial multi-vote pass."""
    if not settings.ENABLE_MULTIVOTE:
        return False
    if settings.MULTIVOTE_SCOPE == "all":
        return True
    # default: security findings or Mandatory severity (highest impact)
    return vuln.finding_type == "security" or str(vuln.severity).lower() == "mandatory"


def _adversarial_vote(claude: ClaudeClient, vuln: MisraViolation,
                      context_snippet: str, rule_context_str: str) -> Tuple[bool, str]:
    """Run N skeptics that each try to REFUTE the finding. Majority-refute => FP.

    Returns (is_false_positive, tally_str). Each voter defaults to 'refuted' when
    uncertain, so only findings that survive scrutiny are kept as real.
    """
    n = max(1, settings.VOTE_COUNT)
    system = (
        "You are a skeptical senior reviewer. You are shown a static-analysis finding "
        "and the code. Your job is to REFUTE it: decide whether it is a FALSE POSITIVE "
        "in this concrete context. Be strict — if the reported defect cannot actually "
        "occur on any real execution path here, it is a false positive. Respond with "
        "ONLY a JSON object: {\"refuted\": boolean, \"reason\": \"string\"}."
    )
    user = (
        f"Finding: {vuln.rule_id} ({vuln.finding_type}) — {vuln.description}\n"
        f"{('CWE: ' + vuln.cwe) if vuln.cwe else ''}\n\n"
        f"--- Rule/CWE reference ---\n{rule_context_str}\n"
        f"--- Code context ---\n{context_snippet}\n\n"
        "Is this finding a false positive? Default to refuted=true if you are unsure "
        "it can occur on a real path."
    )
    refuted_votes = 0
    for i in range(n):
        try:
            resp = claude.analyze(system_prompt=system, user_prompt=user,
                                  response_format={"type": "json_object"})
            verdict = json.loads(resp)
            if verdict.get("refuted", True):
                refuted_votes += 1
        except Exception as e:
            logger.warning(f"Vote {i+1}/{n} failed for {vuln.rule_id}: {e}")
            refuted_votes += 1  # conservative: a failed skeptic counts as refuted
    is_fp = refuted_votes > (n // 2)  # strict majority refute => false positive
    confirmed = n - refuted_votes
    return is_fp, f"{confirmed}/{n} confirmed real"

def get_code_context(filepath: str, line: int, context_lines: int = 25) -> Tuple[str, str]:
    """
    Reads the file and returns:
    1. The exact line of code at 'line'.
    2. A snippet containing 'context_lines' before and after the violation line.
    """
    if not os.path.exists(filepath):
        return "", ""
        
    try:
        with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
            lines = f.readlines()
            
        total_lines = len(lines)
        if total_lines == 0:
            return "", ""
            
        line_idx = line - 1
        if line_idx < 0 or line_idx >= total_lines:
            # Out of bounds
            line_idx = min(max(0, line_idx), total_lines - 1)
            
        exact_line = lines[line_idx].strip()
        
        start_idx = max(0, line_idx - context_lines)
        end_idx = min(total_lines, line_idx + context_lines + 1)
        
        snippet_lines = []
        for idx in range(start_idx, end_idx):
            prefix = "--> " if idx == line_idx else "    "
            snippet_lines.append(f"{idx + 1:04d}:{prefix}{lines[idx].rstrip()}")
            
        return exact_line, "\n".join(snippet_lines)
    except Exception as e:
        logger.error(f"Error reading file context for {filepath}:{line} - {e}")
        return "", ""

def misra_analyzer_node(state: MisraState) -> MisraState:
    """
    Refines static analysis results using Claude API.
    For each violation:
      1. Resolves code context and gets the surrounding snippet.
      2. Injects MISRA Rule definition.
      3. Calls Claude to evaluate false positives, suggest fixes, and provide rationale.
    """
    preliminary_violations = state.get("misra_violations", [])
    if not preliminary_violations:
        logger.info("No preliminary violations to analyze.")
        return state

    loader = RuleLoader()
    claude = ClaudeClient()
    
    refined_violations: List[MisraViolation] = []
    
    # System Prompt for Claude — verification layer of the hybrid pipeline.
    # The static engines (cppcheck/clang-tidy/clang-sa/flawfinder/semgrep) are the
    # 1st pass; Claude adversarially verifies each candidate (cutting false
    # positives that pattern tools can't), and for security/CWE findings it judges
    # genuine exploitability — the value commercial SAST under-delivers on.
    system_prompt = """
You are a verification expert for C/C++ safety-critical and secure software. You review candidate
findings produced by static analysis engines (Cppcheck, clang-tidy, clang Static Analyzer,
Flawfinder, Semgrep) covering both MISRA C:2025 / MISRA C++:2023 compliance and CWE security
weaknesses.

For the given code snippet, the reported finding, and any rule/CWE reference:
1. Decide whether this is a TRUE finding or a FALSE POSITIVE in this concrete context
   (e.g. the path is unreachable, the value is already validated, the rule does not apply).
2. If it is a False Positive, set "false_positive": true and explain briefly in "rationale".
3. If it is a true finding:
   - Provide the exact "original_code" causing it.
   - Propose a precise compliant/secure replacement in "suggested_fix" (snippet only, not a full file).
   - Write a clear professional "rationale" (why the fix works, which rule/CWE it satisfies).
4. Always state your "confidence": "high" | "medium" | "low".
5. Output STRICTLY as a JSON object matching this schema:
{
  "false_positive": boolean,
  "confidence": "high|medium|low",
  "original_code": "string",
  "suggested_fix": "string",
  "rationale": "string",
  "description": "refined explanation of the finding in Korean"
}
"""

    for vuln in preliminary_violations:
        rule_info = loader.get_rule(vuln.rule_id, "misra_c" if vuln.standard.startswith("MISRA C:") else "misra_cpp")
        
        # Read code context
        exact_line, context_snippet = get_code_context(vuln.file, vuln.line)
        vuln.original_code = exact_line
        
        # Build rule details context
        rule_context_str = f"Rule ID: {vuln.rule_id}\nStandard: {vuln.standard}\n"
        rule_context_str += f"Detection engine: {vuln.engine}\n"
        if vuln.finding_type == "security" or vuln.cwe:
            rule_context_str += f"Finding type: SECURITY weakness\n"
            if vuln.cwe:
                rule_context_str += f"CWE: {vuln.cwe} ({vuln.security_category or ''})\n"
        if rule_info:
            rule_context_str += f"Title: {rule_info.get('title')}\n"
            rule_context_str += f"Category: {rule_info.get('category')}\n"
            rule_context_str += f"Description: {rule_info.get('description')}\n"
            rule_context_str += f"Rationale: {rule_info.get('rationale')}\n"
            rule_context_str += f"Amplification: {rule_info.get('amplification')}\n"
        else:
            rule_context_str += "Description: Definition not found in rulebook.\n"

        user_prompt = f"""
We have a potential violation reported at:
File: {os.path.basename(vuln.file)}
Line: {vuln.line}
Rule: {vuln.rule_id}
Static Analyzer Message: {vuln.description}

--- MISRA Rule Reference ---
{rule_context_str}

--- Code Context (surrounding line {vuln.line}) ---
{context_snippet}

Please perform the refinement and output the JSON response.
"""

        try:
            logger.info(f"Calling Claude for refinement of {vuln.rule_id} at line {vuln.line}")
            # Format output as JSON
            response_json_str = claude.analyze(
                system_prompt=system_prompt,
                user_prompt=user_prompt,
                response_format={"type": "json_object"}
            )
            
            refinement = json.loads(response_json_str)
            
            is_fp = refinement.get("false_positive", False)
            vuln.confidence = refinement.get("confidence")

            # Adversarial multi-vote: a 2nd, stricter pass for high-impact findings.
            # If the refinement said "real" but a majority of skeptics refute it,
            # downgrade to false positive (and vice-versa is left as-is).
            if not is_fp and _in_multivote_scope(vuln):
                voted_fp, tally = _adversarial_vote(claude, vuln, context_snippet, rule_context_str)
                vuln.vote_detail = tally
                if voted_fp:
                    is_fp = True
                    logger.info(f"Multi-vote overturned {vuln.rule_id} @L{vuln.line} -> FP ({tally})")

            vuln.false_positive = is_fp
            vuln.verified = not is_fp          # confirmed real by the verification layer

            # Enrich security findings with CWE Top25 / CERT C cross-reference.
            if vuln.cwe:
                cwe_catalog.annotate_violation(vuln)

            if is_fp:
                logger.info(f"Claude marked {vuln.rule_id} at line {vuln.line} as FALSE POSITIVE.")
                vuln.rationale = refinement.get("rationale", vuln.rationale)
                # We still keep it in state, but mark it as false_positive so report_generator can filter it
            else:
                vuln.original_code = refinement.get("original_code", vuln.original_code)
                vuln.suggested_fix = refinement.get("suggested_fix", "")
                vuln.rationale = refinement.get("rationale", "")
                # Update description with Claude's refined description if available
                vuln.description = refinement.get("description", vuln.description)

            refined_violations.append(vuln)
            
        except Exception as e:
            logger.error(f"Claude refinement failed for {vuln.rule_id} at line {vuln.line}: {e}")
            # Fallback to keeping it as true violation but with empty suggestions
            vuln.suggested_fix = "// Claude API call failed"
            vuln.rationale = f"Error during analysis: {e}"
            refined_violations.append(vuln)

    state["misra_violations"] = refined_violations
    return state
