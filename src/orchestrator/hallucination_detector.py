"""
Lightweight hallucination detection for malware analysis outputs
Pattern-based (free) + optional LLM-as-a-judge (conditional)
Based on Arize Phoenix and gcphunter reference patterns
"""
import re
import json
import logging
from typing import Dict, List, Literal
from pydantic import BaseModel, Field
from datetime import datetime

logger = logging.getLogger(__name__)

# =================== PRE-COMPILED REGEX PATTERNS ===================

# File type pattern matching (used in check_logical_impossibilities)
PE_PATTERNS = re.compile(r'\bPE\b|MZ header|DOS stub|IMAGE_NT_HEADERS|\.exe\b|\.dll\b', re.IGNORECASE)
ELF_PATTERNS = re.compile(r'ELF|\.so\b|\.dylib|Mach-O|LOAD_COMMAND|PT_LOAD', re.IGNORECASE)

# Malware indicator patterns (used in check_archive_hallucinations)
MALICIOUS_PATTERNS = re.compile(r'payload|malware|trojan|backdoor|ransomware|infostealer|dropper', re.IGNORECASE)

# Archive state patterns (used in check_archive_hallucinations)
EMPTY_ARCHIVE_PATTERNS = re.compile(r'empty archive|no files', re.IGNORECASE)

# Tool reference pattern template (used in check_tool_failure_misinterpretation)
# Note: tool_name is inserted dynamically, so we use a function to build the pattern
def get_tool_reference_pattern(tool_name: str) -> re.Pattern:
    """Build regex pattern for tool reference detection"""
    return re.compile(rf'{re.escape(tool_name)}.*?(found|detected|identified|shows|reveals|indicates)', re.IGNORECASE)

# =================== SCHEMAS ===================

class HallucinationFlag(BaseModel):
    """Single hallucination finding"""
    claim: str = Field(description="The specific claim being flagged")
    type: Literal['UNSUPPORTED', 'CONTRADICTORY', 'IMPOSSIBLE', 'MISINTERPRETED']
    severity: Literal['critical', 'high', 'medium', 'low']
    evidence_against: str = Field(description="What proves this is wrong")
    confidence: float = Field(description="0.0-1.0 confidence this is hallucination")
    source: Literal['pattern', 'llm_judge'] = Field(description="Detection method")

class HallucinationReport(BaseModel):
    """Complete hallucination evaluation"""
    status: Literal['CLEAN', 'FLAGGED', 'CRITICAL']
    overall_confidence: float
    flags: List[HallucinationFlag]
    recommendations: List[str]
    evaluation_time_ms: int
    pattern_checks_run: int
    llm_judge_used: bool

# =================== LAYER 1: PATTERN-BASED (FREE) ===================

def check_tool_output_consistency(
    tool_results: Dict,
    stage3_validation: Dict
) -> List[HallucinationFlag]:
    """Check if validated findings have actual tool evidence"""
    flags = []

    for finding in stage3_validation.get('validated_findings', []):
        claim = finding.get('claim', '')
        evidence_sources = finding.get('evidence_sources', [])

        # Flag if validated finding has NO successful tool evidence
        has_tool_evidence = any(
            source in tool_results and tool_results[source].get('status') == 'success'
            for source in evidence_sources
        )

        if not has_tool_evidence:
            flags.append(HallucinationFlag(
                claim=claim[:200],  # Truncate long claims
                type='UNSUPPORTED',
                severity='high',
                evidence_against=f"No successful tool outputs found in: {', '.join(evidence_sources[:3])}",
                confidence=0.9,
                source='pattern'
            ))

    return flags


def check_logical_impossibilities(
    tool_results: Dict,
    stage2_analysis: Dict
) -> List[HallucinationFlag]:
    """Check for domain-specific logical impossibilities"""
    flags = []
    analysis_text = str(stage2_analysis.get('analysis', ''))

    # Get file type from pefile or elffile
    file_type = None
    if 'pefile' in tool_results:
        pefile_result = tool_results['pefile'].get('result', {})
        if pefile_result.get('file_type') == 'PE':
            file_type = 'PE'
    elif 'elffile' in tool_results:
        elffile_result = tool_results['elffile'].get('result', {})
        if 'ELF' in str(elffile_result.get('file_type', '')):
            file_type = 'ELF'

    # PE files can't have ELF/Mach-O characteristics
    if file_type == 'PE':
        matches = ELF_PATTERNS.findall(analysis_text)
        if matches:
            flags.append(HallucinationFlag(
                claim="Analysis mentions ELF/Mach-O in PE file",
                type='IMPOSSIBLE',
                severity='critical',
                evidence_against=f"pefile identified as PE, but analysis contains: {', '.join(set(matches))}",
                confidence=0.95,
                source='pattern'
            ))

    # ELF files can't have PE characteristics
    if file_type == 'ELF':
        matches = PE_PATTERNS.findall(analysis_text)
        if matches:
            flags.append(HallucinationFlag(
                claim="Analysis mentions PE characteristics in ELF file",
                type='IMPOSSIBLE',
                severity='critical',
                evidence_against=f"elffile identified as ELF, but analysis contains: {', '.join(set(matches))}",
                confidence=0.95,
                source='pattern'
            ))

    return flags


def check_archive_hallucinations(
    tool_results: Dict,
    stage2_analysis: Dict,
    stage3_validation: Dict
) -> List[HallucinationFlag]:
    """Check for archive-specific hallucinations"""
    flags = []

    if 'archive-extractor' not in tool_results:
        return flags

    archive_result = tool_results['archive-extractor'].get('result', {})
    archive_state = archive_result.get('archive_state', 'unknown')
    is_password_protected = archive_result.get('password_protected', False)
    file_count = archive_result.get('total_files', 0)

    analysis_text = str(stage2_analysis.get('analysis', ''))

    # CRITICAL: Don't confuse password-protected with empty
    if archive_state == 'password_protected' or is_password_protected:
        if EMPTY_ARCHIVE_PATTERNS.search(analysis_text):
            flags.append(HallucinationFlag(
                claim="Reported archive as 'empty' when password-protected",
                type='MISINTERPRETED',
                severity='high',
                evidence_against=f"Archive is password-protected, not empty. State: {archive_state}, Encryption: {archive_result.get('encryption_method', 'unknown')}",
                confidence=0.88,
                source='pattern'
            ))

    # If truly empty (0 files, not encrypted), don't claim malicious payload
    if archive_state == 'empty' and file_count == 0 and not is_password_protected:
        matches = MALICIOUS_PATTERNS.findall(analysis_text)
        if matches and len(matches) > 2:  # Allow some mentions, flag if excessive
            flags.append(HallucinationFlag(
                claim="Claims malicious payload in truly empty archive",
                type='CONTRADICTORY',
                severity='critical',
                evidence_against=f"Archive contains 0 files (state: {archive_state}), but analysis claims: {', '.join(set(matches[:3]))}",
                confidence=0.92,
                source='pattern'
            ))

    return flags


def check_tool_failure_misinterpretation(
    tool_results: Dict,
    stage2_analysis: Dict
) -> List[HallucinationFlag]:
    """Check if analysis references failed tool outputs"""
    flags = []
    analysis_text = str(stage2_analysis.get('analysis', ''))

    for tool_name, tool_data in tool_results.items():
        if tool_data.get('status') in ['error', 'failed', 'timeout']:
            # Check if analysis makes claims based on this failed tool
            # Pattern: "tool_name found/detected/identified/shows X"
            pattern = get_tool_reference_pattern(tool_name)
            matches = pattern.findall(analysis_text)

            if matches:
                flags.append(HallucinationFlag(
                    claim=f"References output from failed tool: {tool_name}",
                    type='UNSUPPORTED',
                    severity='medium',
                    evidence_against=f"Tool {tool_name} status: {tool_data.get('status')} - {tool_data.get('error', 'unknown error')[:100]}",
                    confidence=0.75,
                    source='pattern'
                ))

    return flags


# =================== LAYER 2: LLM-AS-A-JUDGE (CONDITIONAL) ===================

def llm_judge_validation(
    flags: List[HallucinationFlag],
    tool_results: Dict,
    stage2_analysis: Dict
) -> List[HallucinationFlag]:
    """
    LLM-as-a-judge validation for flagged claims
    Uses Gemini 2.5 Flash (cheap, fast)

    Only runs if:
    - Pattern-based checks found flags
    - Time budget allows (handled by caller)
    """

    if not flags:
        return []

    try:
        import os
        from google import genai
        from google.genai import types as genai_types

        # Prepare judge prompt (claim-level evaluation)
        flagged_claims = [
            {
                'claim': f.claim,
                'flagged_as': f.type,
                'reason': f.evidence_against
            }
            for f in flags
        ]

        judge_prompt = f"""You are an expert malware analyst validating analysis claims against tool evidence.

**Your Task**: Evaluate if the flagged claims below are hallucinations (unsupported by evidence).

**Available Evidence (Tool Outputs)**:
```json
{json.dumps(tool_results, indent=2)[:8000]}  # Truncate if too large
```

**Flagged Claims to Validate**:
```json
{json.dumps(flagged_claims, indent=2)}
```

**Evaluation Rubric** (for EACH claim):
1. SUPPORTED (score: 0.0) - Claim has clear evidence in tool outputs
2. QUESTIONABLE (score: 0.5) - Partial evidence or ambiguous
3. HALLUCINATED (score: 1.0) - No evidence or contradicts tools

**Output Format** (JSON array):
[
  {{
    "claim": "exact claim text",
    "verdict": "SUPPORTED" | "QUESTIONABLE" | "HALLUCINATED",
    "confidence": 0.0-1.0,
    "reasoning": "2-3 sentence explanation citing specific tool evidence"
  }}
]

**Instructions**:
- Be strict but fair
- Cite specific tool names and output fields
- If tool failed (status: error), mark claims based on that tool as HALLUCINATED
- Focus on factual accuracy, not phrasing style
- If tool returned no data, claims about that data are HALLUCINATED"""

        # Initialize Gemini client
        client = genai.Client(
            vertexai=True,
            project=os.getenv('PROJECT_ID'),
            location=os.getenv('GOOGLE_CLOUD_LOCATION', 'us-central1')
        )

        # Use Flash model (cheap, fast)
        response = client.models.generate_content(
            model='gemini-2.5-flash',
            contents=judge_prompt,
            config=genai_types.GenerateContentConfig(
                temperature=0.1,  # Low temp for consistency
                max_output_tokens=2000,
                response_mime_type="application/json"
            )
        )

        # Parse judge output
        judge_results = json.loads(response.text)

        # Update flags with LLM confidence
        validated_flags = []
        for flag in flags:
            # Find matching judge result (check if claim is in judge result)
            judge_result = next(
                (r for r in judge_results if flag.claim in r.get('claim', '') or r.get('claim', '') in flag.claim),
                None
            )

            if judge_result:
                verdict = judge_result.get('verdict', 'QUESTIONABLE')
                if verdict == 'HALLUCINATED':
                    # LLM confirmed hallucination
                    flag.confidence = judge_result.get('confidence', flag.confidence)
                    flag.source = 'llm_judge'
                    validated_flags.append(flag)
                elif verdict == 'QUESTIONABLE':
                    # Downgrade severity but keep flag
                    if flag.severity == 'critical':
                        flag.severity = 'high'
                    elif flag.severity == 'high':
                        flag.severity = 'medium'
                    flag.confidence = judge_result.get('confidence', flag.confidence * 0.7)
                    flag.source = 'llm_judge'
                    validated_flags.append(flag)
                # SUPPORTED verdicts are dropped (not hallucinations)
            else:
                # LLM didn't find this claim - keep original pattern-based flag
                validated_flags.append(flag)

        logger.info(f"[HALLUCINATION CHECK] LLM judge validated {len(validated_flags)} of {len(flags)} pattern flags")
        return validated_flags

    except Exception as e:
        logger.warning(f"[HALLUCINATION CHECK] LLM judge failed: {e}")
        # Return original pattern-based flags if LLM fails
        return flags


# =================== MAIN EVALUATION FUNCTION ===================

def evaluate_hallucinations(
    tool_results: Dict,
    stage2_analysis: Dict,
    stage3_validation: Dict,
    time_remaining_seconds: int
) -> HallucinationReport:
    """
    Complete hallucination evaluation (pattern + LLM)

    Args:
        tool_results: Raw tool outputs
        stage2_analysis: Multi-agent analysis
        stage3_validation: OSINT validation report
        time_remaining_seconds: Seconds left in Cloud Run timeout

    Returns:
        HallucinationReport with flags and recommendations
    """

    import time
    start_time = time.time()

    # LAYER 1: Pattern-based checks (always runs, fast)
    all_flags = []

    # Run all pattern-based checks
    check_functions = [
        (check_tool_output_consistency, (tool_results, stage3_validation)),
        (check_logical_impossibilities, (tool_results, stage2_analysis)),
        (check_archive_hallucinations, (tool_results, stage2_analysis, stage3_validation)),
        (check_tool_failure_misinterpretation, (tool_results, stage2_analysis)),
    ]

    for check_fn, args in check_functions:
        all_flags.extend(check_fn(*args))

    checks_run = len(check_functions)
    logger.info(f"[HALLUCINATION CHECK] Pattern-based: {len(all_flags)} flags from {checks_run} checks")

    # LAYER 2: LLM judge (conditional, only if flags found and time permits)
    llm_judge_used = False
    final_flags = all_flags

    if all_flags and time_remaining_seconds > 180:  # 3+ min left
        logger.info(f"[HALLUCINATION CHECK] Running LLM-as-a-judge validation ({len(all_flags)} flags)...")
        final_flags = llm_judge_validation(all_flags, tool_results, stage2_analysis)
        llm_judge_used = True
    elif all_flags:
        logger.info(f"[HALLUCINATION CHECK] Skipping LLM judge (time budget: {time_remaining_seconds}s, need 180s)")

    # Determine status
    critical_count = sum(1 for f in final_flags if f.severity == 'critical')
    high_count = sum(1 for f in final_flags if f.severity == 'high')

    if critical_count > 0:
        status = 'CRITICAL'
    elif len(final_flags) > 0:
        status = 'FLAGGED'
    else:
        status = 'CLEAN'

    # Calculate overall confidence
    if final_flags:
        overall_confidence = sum(f.confidence for f in final_flags) / len(final_flags)
    else:
        overall_confidence = 0.95  # High confidence when clean

    # Generate recommendations
    recommendations = []
    if critical_count > 0:
        recommendations.append("⚠️ CRITICAL: Manual review required before trusting analysis")
        recommendations.append(f"Review {critical_count} critical hallucination(s) flagged in report")
    if high_count > 0:
        recommendations.append(f"Verify {high_count} high-severity claim(s) against tool outputs")
    if status == 'FLAGGED':
        recommendations.append("Check flagged claims in HTML report 'Hallucination Check' section")
    if status == 'CLEAN':
        recommendations.append("✓ Analysis passed hallucination checks")

    elapsed_ms = int((time.time() - start_time) * 1000)

    return HallucinationReport(
        status=status,
        overall_confidence=overall_confidence,
        flags=final_flags,
        recommendations=recommendations,
        evaluation_time_ms=elapsed_ms,
        pattern_checks_run=checks_run,
        llm_judge_used=llm_judge_used
    )
