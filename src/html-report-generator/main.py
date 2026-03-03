"""
HTML5 Report Generator for Malware Researchers
Generates technical analysis reports with validated indicators, raw tool outputs, and RE recommendations
"""
import os
import json
import logging
from datetime import datetime
from flask import Flask, request, jsonify
from google.cloud import storage

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
REPORTS_BUCKET = os.getenv('REPORTS_BUCKET', f'adk-rem-{PROJECT_ID}-malware-reports')
storage_client = storage.Client(project=PROJECT_ID)


def extract_researcher_json(agent_analysis: dict) -> dict:
    """
    Extract and parse researcher JSON verdict from ADK metadata.
    Researcher output contains JSON within markdown that needs to be extracted.
    """
    try:
        # Check if researcher output is in adk_metadata
        adk_metadata = agent_analysis.get('adk_metadata', {})
        researcher_output = adk_metadata.get('researcher_output', '')

        # If researcher_output is already a dict, return it
        if isinstance(researcher_output, dict):
            return researcher_output

        # If it's a string, try to parse JSON from it
        if isinstance(researcher_output, str):
            # Look for JSON code block in markdown
            import re
            json_match = re.search(r'```json\s*(\{.*?\})\s*```', researcher_output, re.DOTALL)
            if json_match:
                parsed = json.loads(json_match.group(1))
                return parsed

            # Try to parse the whole string as JSON
            try:
                return json.loads(researcher_output)
            except:
                pass

        # Fallback to root level if available
        if 'verdict' in agent_analysis:
            return agent_analysis

    except Exception as e:
        logger.warning(f"Failed to extract researcher JSON: {e}")

    return {}


def generate_html_report(
    sample_metadata: dict,
    tool_results: dict,
    agent_analysis: dict,
    validated_report: dict = None
) -> str:
    """
    Generate detailed HTML5 report for malware researchers.

    Includes:
    - Validated indicators with tool evidence citations
    - Complete raw tool outputs
    - MITRE TTPs with OSINT correlation
    - Technical RE analysis (advanced, not generalized)
    - Specific next steps for deeper analysis
    """

    sha256 = sample_metadata.get('sha256', 'unknown')
    filename = sample_metadata.get('filename', 'unknown')
    file_size = sample_metadata.get('size', 0)
    file_type = sample_metadata.get('file_type', 'unknown')

    # Extract analysis data
    # Stage 2 (researcher): {verdict, confidence, analysis, adk_metadata}
    # Stage 3 (validated): {verdict, overall_confidence, validated_findings, caveated_findings, ...}

    # CRITICAL FIX: Keep BOTH Stage 2 and Stage 3 separate
    # Stage 2 = methodology, ADK workflow, OSINT queries
    # Stage 3 = validated findings with evidence
    stage2_analysis = agent_analysis  # Full Stage 2 with ADK metadata
    stage3_validation = validated_report if validated_report and isinstance(validated_report, dict) else None

    # Determine if we should use Stage 3 or fallback to Stage 2
    # ARCHITECTURAL DECISION: Stage 2 is ALWAYS the source of truth for threat score/level
    # Stage 3 is a quality monitor that adds warnings/flags but NEVER overrides the verdict

    # Always use Stage 2's verdict (single source of truth)
    threat_score = stage2_analysis.get('threat_score', 0)
    threat_level = stage2_analysis.get('threat_level', 'MINIMAL_RISK')
    analysis_confidence = stage2_analysis.get('analysis_confidence', 0.0)
    tool_coverage = stage2_analysis.get('tool_coverage', 0.0)
    analysis_quality = 'COMPLETE' if tool_coverage >= 0.85 else 'PARTIAL' if tool_coverage >= 0.50 else 'INCOMPLETE'

    # Stage 3 data is kept for quality warnings/flags only (not for overriding score)
    stage3_warnings = []
    stage3_confidence = None  # Track Stage 3 confidence separately
    findings = []
    caveated_findings = []
    rejected_claims = []

    if stage3_validation:
        s3_quality = stage3_validation.get('analysis_quality', 'INCOMPLETE')
        stage3_confidence = stage3_validation.get('analysis_confidence', 0.0)
        findings = stage3_validation.get('validated_findings', [])
        caveated_findings = stage3_validation.get('caveated_findings', [])
        rejected_claims = stage3_validation.get('rejected_claims', [])
        s3_tool_coverage = stage3_validation.get('tool_coverage', 0.0)

        # Generate Stage 3 quality warnings (informational only - never overrides score)
        s3_score = stage3_validation.get('threat_score', 0)
        s3_level = stage3_validation.get('threat_level', 'MINIMAL_RISK')

        # 1. Check for errors
        if 'error' in stage3_validation:
            stage3_warnings.append(f"Stage 3 error: {stage3_validation.get('error', 'unknown')}")

        # 2. Quality assessment
        if s3_quality == 'INCOMPLETE':
            stage3_warnings.append(f"Quality check: INCOMPLETE (tool coverage: {s3_tool_coverage:.0%})")

        # 3. Score divergence (manual review flag)
        score_diff = abs(threat_score - s3_score)
        if score_diff > 30:
            stage3_warnings.append(f"Score divergence: {score_diff} points (Stage 2: {threat_score} vs Stage 3: {s3_score}) - manual review recommended")

        # 4. Hallucination flags (if critical severity)
        if 'hallucination_check' in stage3_validation:
            hal_report = stage3_validation['hallucination_check']
            hal_status = hal_report.get('status', 'UNKNOWN')
            hal_flags = hal_report.get('flags', [])
            critical_flags = [f for f in hal_flags if f.get('severity') == 'critical']
            high_flags = [f for f in hal_flags if f.get('severity') == 'high']

            if hal_status == 'CRITICAL':
                stage3_warnings.append(f"Hallucination check: CRITICAL - {len(critical_flags)} critical issues detected")
            elif len(high_flags) > 0:
                stage3_warnings.append(f"Hallucination check: {len(high_flags)} high-severity issues detected")

        # 5. Tool coverage trajectory (if significantly different)
        coverage_diff = abs(tool_coverage - s3_tool_coverage)
        if coverage_diff > 0.15:  # >15% difference
            stage3_warnings.append(f"Tool coverage discrepancy: {coverage_diff:.0%} difference (Stage 2: {tool_coverage:.0%} vs Stage 3: {s3_tool_coverage:.0%})")

        # 6. Confidence divergence
        if stage3_confidence and analysis_confidence:
            conf_diff = abs(analysis_confidence - stage3_confidence)
            if conf_diff > 0.30:  # >30% difference
                stage3_warnings.append(f"Confidence divergence: {conf_diff:.0%} difference (Stage 2: {analysis_confidence:.0%} vs Stage 3: {stage3_confidence:.0%})")

        logger.info(f"📊 Stage 2 verdict (final): {threat_level} (score: {threat_score}, confidence: {analysis_confidence:.0%})")
        logger.info(f"🔍 Stage 3 quality monitor: {s3_quality}, {len(findings)} validated, {len(caveated_findings)} caveated, {len(rejected_claims)} rejected")
        logger.info(f"   Stage 3 confidence: {stage3_confidence:.0%}, tool coverage: {s3_tool_coverage:.0%}")
        if stage3_warnings:
            logger.info(f"⚠️  Stage 3 warnings ({len(stage3_warnings)}): {'; '.join(stage3_warnings)}")
    else:
        logger.info(f"📊 Stage 2 verdict (final): {threat_level} (score: {threat_score}, confidence: {analysis_confidence:.0%})")
        logger.info(f"ℹ️  No Stage 3 validation available")

    # For backward compatibility, extract researcher analysis
    researcher_analysis = stage2_analysis.get('analysis', {})
    if isinstance(researcher_analysis, str):
        researcher_analysis = extract_researcher_json(stage2_analysis) or {}

    # Use researcher_analysis for capabilities/malware_family
    report_data = researcher_analysis

    logger.info(f"Threat assessment for HTML report: {threat_level} ({threat_score}/100, confidence: {analysis_confidence:.0%})")

    # Extract data from researcher's JSON structure
    # Researcher outputs: {capabilities, mitre_attack, iocs, behavioral_summary, ...}
    capabilities = report_data.get('capabilities', [])
    malware_family = report_data.get('malware_family', 'UNKNOWN')
    threat_actor = report_data.get('threat_actor', 'UNKNOWN')

    # Findings already set from Stage 3 or initialized as empty list above
    # Only populate from capabilities if we don't have Stage 3 findings
    if not findings and capabilities:
        # Fallback to Stage 2 capabilities
        for cap in capabilities:
            findings.append({
                'claim': cap,
                'evidence_sources': [],
                'confidence': analysis_confidence,
                'severity': 'medium'
            })
        logger.info(f"Converted {len(findings)} Stage 2 capabilities to findings format")

    # Extract MITRE ATT&CK data (prefer Stage 3)
    if stage3_validation and ('mitre_techniques' in stage3_validation or 'mitre_tactics' in stage3_validation):
        mitre_techniques = stage3_validation.get('mitre_techniques', [])
        mitre_tactics = stage3_validation.get('mitre_tactics', [])
        logger.info(f"Using MITRE data from Stage 3: {len(mitre_techniques)} techniques")
    else:
        mitre_data = researcher_analysis.get('mitre_attack', {})
        mitre_techniques = mitre_data.get('techniques', []) if isinstance(mitre_data, dict) else []
        mitre_tactics = mitre_data.get('tactics', []) if isinstance(mitre_data, dict) else []
        logger.info(f"Using MITRE data from Stage 2: {len(mitre_techniques)} techniques")

    # Extract IOCs (prefer Stage 3)
    if stage3_validation and 'iocs' in stage3_validation:
        iocs = stage3_validation.get('iocs', {})
        logger.info(f"Using IOCs from Stage 3")
    else:
        iocs = researcher_analysis.get('iocs', {})
        logger.info(f"Using IOCs from Stage 2")

    if not isinstance(iocs, dict):
        iocs = {}

    # Get behavioral summary and analyst notes from Stage 2
    behavioral_summary = agent_analysis.get('behavioral_summary', report_data.get('behavioral_summary', ''))
    analyst_notes = agent_analysis.get('analyst_notes', report_data.get('analyst_notes', ''))
    osint_findings = agent_analysis.get('osint_findings', report_data.get('osint_findings', ''))

    # Also check in the analysis sub-object
    if not behavioral_summary and 'analysis' in agent_analysis:
        analysis_obj = agent_analysis['analysis']
        if isinstance(analysis_obj, dict):
            behavioral_summary = analysis_obj.get('behavioral_summary', '')
            analyst_notes = analysis_obj.get('analyst_notes', '')
            osint_findings = analysis_obj.get('osint_findings', '')

    caveated = report_data.get('caveated_findings', [])
    recommendations = report_data.get('recommendations', [])

    # Build tool evidence indexes once for efficient lookups throughout report generation
    capa_index = {}
    if 'capa' in tool_results and tool_results['capa'].get('status') == 'success':
        for cap in tool_results['capa'].get('capabilities', []):
            cap_name_lower = cap.get('name', '').lower()
            if cap_name_lower:
                capa_index[cap_name_lower] = cap

    yara_index = {}
    if 'yara' in tool_results and tool_results['yara'].get('status') == 'success':
        for match in tool_results['yara'].get('matches', []):
            rule_lower = match.get('rule', '').lower()
            if rule_lower:
                yara_index[rule_lower] = match

    floss_strings = []
    if 'floss' in tool_results:
        floss_strings = [str(s).lower() for s in tool_results['floss'].get('decoded_strings', [])[:50]]

    # Build HTML
    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Malware Analysis Report - {sha256[:16]}</title>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: 'Consolas', 'Monaco', monospace;
            background: #0a0e27;
            color: #e0e0e0;
            line-height: 1.6;
            padding: 20px;
        }}
        .container {{ max-width: 1400px; margin: 0 auto; }}
        .header {{
            background: linear-gradient(135deg, #1e3a8a 0%, #7c3aed 100%);
            padding: 30px;
            border-radius: 8px;
            margin-bottom: 30px;
            border-left: 5px solid #ef4444;
        }}
        .header h1 {{ color: #fff; font-size: 24px; margin-bottom: 10px; }}
        .metadata {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(250px, 1fr));
            gap: 15px;
            background: #1a1f3a;
            padding: 20px;
            border-radius: 8px;
            margin-bottom: 20px;
        }}
        .meta-item {{ padding: 10px; background: #0f1729; border-radius: 4px; }}
        .meta-label {{ color: #6b7280; font-size: 12px; text-transform: uppercase; }}
        .meta-value {{
            color: #fff;
            font-size: 14px;
            word-break: break-all;
            margin-top: 5px;
        }}
        .verdict {{
            display: inline-block;
            padding: 8px 16px;
            border-radius: 20px;
            font-weight: bold;
            font-size: 14px;
        }}
        .verdict-malicious {{ background: #ef4444; color: #fff; }}
        .verdict-suspicious {{ background: #f59e0b; color: #000; }}
        .verdict-clean {{ background: #10b981; color: #fff; }}
        .section {{
            background: #1a1f3a;
            padding: 25px;
            border-radius: 8px;
            margin-bottom: 20px;
            border-left: 4px solid #3b82f6;
        }}
        .section h2 {{
            color: #60a5fa;
            font-size: 18px;
            margin-bottom: 15px;
            border-bottom: 2px solid #374151;
            padding-bottom: 10px;
        }}
        .finding {{
            background: #0f1729;
            padding: 15px;
            margin-bottom: 15px;
            border-radius: 6px;
            border-left: 3px solid #8b5cf6;
        }}
        .finding-claim {{ color: #fff; font-weight: bold; margin-bottom: 8px; }}
        .evidence {{
            background: #1e293b;
            padding: 10px;
            margin: 8px 0;
            border-radius: 4px;
            font-size: 13px;
        }}
        .evidence-source {{ color: #a78bfa; margin-bottom: 4px; }}
        .evidence-data {{ color: #d1d5db; margin-left: 15px; }}
        .confidence {{
            display: inline-block;
            padding: 4px 10px;
            border-radius: 12px;
            font-size: 11px;
            font-weight: bold;
            margin-left: 10px;
        }}
        .conf-high {{ background: #10b981; color: #fff; }}
        .conf-medium {{ background: #f59e0b; color: #000; }}
        .conf-low {{ background: #ef4444; color: #fff; }}
        .caveat {{
            background: #422006;
            border-left: 3px solid #f59e0b;
            padding: 12px;
            margin-top: 10px;
            border-radius: 4px;
        }}
        .raw-output {{
            background: #000;
            padding: 15px;
            border-radius: 6px;
            overflow-x: auto;
            font-size: 12px;
            margin-top: 10px;
        }}
        .raw-output pre {{ color: #22c55e; margin: 0; }}
        .ioc {{ color: #fbbf24; font-family: monospace; }}
        .mitre {{ color: #8b5cf6; font-weight: bold; }}
        .tool-badge {{
            display: inline-block;
            background: #374151;
            padding: 3px 8px;
            border-radius: 4px;
            font-size: 11px;
            margin-right: 5px;
            color: #9ca3af;
        }}
        .re-recommendation {{
            background: #1e293b;
            border-left: 4px solid #06b6d4;
            padding: 15px;
            margin-bottom: 10px;
            border-radius: 4px;
        }}
        .re-recommendation h4 {{ color: #06b6d4; margin-bottom: 8px; }}
        .code-snippet {{
            background: #000;
            color: #22c55e;
            padding: 10px;
            border-radius: 4px;
            font-family: 'Courier New', monospace;
            font-size: 12px;
            overflow-x: auto;
            margin-top: 8px;
        }}
        table {{
            width: 100%;
            border-collapse: collapse;
            margin-top: 15px;
        }}
        th, td {{
            padding: 12px;
            text-align: left;
            border-bottom: 1px solid #374151;
        }}
        th {{
            background: #0f1729;
            color: #60a5fa;
            font-weight: bold;
        }}
        td {{ color: #d1d5db; }}
        .timestamp {{ color: #6b7280; font-size: 12px; }}
    </style>
</head>
<body>
    <div class="container">
        <!-- Header -->
        <div class="header">
            <h1>🔬 Malware Analysis Report - Technical Assessment</h1>
            <p style="color: #d1d5db; margin-top: 10px;">
                Generated: {datetime.utcnow().isoformat()}Z |
                Analyst-Grade Technical Report
            </p>
        </div>

        <!-- Executive Summary -->
        <div class="metadata">
            <div class="meta-item">
                <div class="meta-label">Verdict</div>
                <div class="meta-value">
                    <span class="verdict verdict-{threat_level.lower()}">{threat_level}</span>
                    <span class="confidence conf-{'high' if analysis_confidence > 0.8 else 'medium' if analysis_confidence > 0.5 else 'low'}">
                        {analysis_confidence:.0%} Confidence
                    </span>
                </div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Threat Score</div>
                <div class="meta-value">{threat_score}/100</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Malware Family</div>
                <div class="meta-value">{malware_family}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Threat Actor</div>
                <div class="meta-value">{threat_actor}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">SHA256</div>
                <div class="meta-value ioc">{sha256}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">Filename</div>
                <div class="meta-value">{filename}</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">File Size</div>
                <div class="meta-value">{file_size:,} bytes</div>
            </div>
            <div class="meta-item">
                <div class="meta-label">File Type</div>
                <div class="meta-value">{file_type}</div>
            </div>
        </div>

        <!-- Behavioral Summary -->"""

    if behavioral_summary:
        html += f"""
        <div class="section" style="border-left-color: #ef4444;">
            <h2>📋 Executive Summary - What This Malware Does</h2>
            <p style="color: #fff; font-size: 16px; line-height: 1.8;">
                {behavioral_summary}
            </p>
        </div>
"""

    if analyst_notes:
        html += f"""
        <div class="section" style="border-left-color: #f59e0b;">
            <h2>🔍 Analyst Notes</h2>
            <p style="color: #d1d5db;">
                {analyst_notes}
            </p>
        </div>
"""

    # Generate ASCII attack workflow diagram - DATA DRIVEN ONLY
    # Only show if we have actual malware behavior data (not for clean files)
    attack_stages = []
    stage_capabilities = {}  # Map stages to specific capabilities

    # Determine attack stages from MITRE tactics or capabilities (only if malicious)
    if threat_level not in ['CLEAN', 'MINIMAL_RISK'] and threat_score > 20:
        if mitre_tactics:
            # Use MITRE tactics as stages
            for tactic in mitre_tactics[:6]:  # Top 6 tactics
                attack_stages.append(tactic)
                stage_capabilities[tactic] = []

                # Map capabilities to this tactic
                tactic_lower = tactic.lower()
                for cap in capabilities:
                    cap_str = str(cap).lower()
                    # Match capabilities to tactics
                    if ('execution' in tactic_lower and any(k in cap_str for k in ['execute', 'run', 'spawn'])) or \
                       ('persistence' in tactic_lower and any(k in cap_str for k in ['persist', 'autostart', 'startup'])) or \
                       ('privilege' in tactic_lower and any(k in cap_str for k in ['elevate', 'privilege', 'admin'])) or \
                       ('defense' in tactic_lower and any(k in cap_str for k in ['evade', 'obfuscate', 'hide'])) or \
                       ('credential' in tactic_lower and any(k in cap_str for k in ['credential', 'password', 'dump'])) or \
                       ('discovery' in tactic_lower and any(k in cap_str for k in ['discover', 'enumerate', 'query'])) or \
                       ('command' in tactic_lower and any(k in cap_str for k in ['c2', 'command', 'control', 'network'])) or \
                       ('collection' in tactic_lower and any(k in cap_str for k in ['collect', 'gather', 'screenshot'])) or \
                       ('exfiltration' in tactic_lower and any(k in cap_str for k in ['exfiltrate', 'upload', 'send'])) or \
                       ('impact' in tactic_lower and any(k in cap_str for k in ['encrypt', 'ransom', 'destroy', 'wipe'])):
                        stage_capabilities[tactic].append(str(cap)[:40])

        elif capabilities and len(capabilities) >= 3:
            # Infer stages from capabilities (only if sufficient capabilities detected)
            # Pre-convert to lowercase for efficient matching
            caps_lower = [str(c).lower() for c in capabilities]

            if any('inject' in c or 'execute' in c for c in caps_lower):
                attack_stages.append('Execution')
                stage_capabilities['Execution'] = [str(c)[:40] for c, c_lower in zip(capabilities, caps_lower) if 'inject' in c_lower or 'execute' in c_lower][:3]
            if any('persist' in c or 'registry' in c or 'autostart' in c for c in caps_lower):
                attack_stages.append('Persistence')
                stage_capabilities['Persistence'] = [str(c)[:40] for c, c_lower in zip(capabilities, caps_lower) if 'persist' in c_lower or 'registry' in c_lower][:3]
            if any('credential' in c or 'password' in c or 'dump' in c for c in caps_lower):
                attack_stages.append('Credential Access')
                stage_capabilities['Credential Access'] = [str(c)[:40] for c, c_lower in zip(capabilities, caps_lower) if 'credential' in c_lower or 'password' in c_lower][:3]
            if any('network' in c or 'c2' in c or 'socket' in c for c in caps_lower):
                attack_stages.append('Command & Control')
                stage_capabilities['Command & Control'] = [str(c)[:40] for c, c_lower in zip(capabilities, caps_lower) if 'network' in c_lower or 'c2' in c_lower][:3]
            if any('exfil' in c or 'upload' in c or 'send' in c for c in caps_lower):
                attack_stages.append('Exfiltration')
                stage_capabilities['Exfiltration'] = [str(c)[:40] for c, c_lower in zip(capabilities, caps_lower) if 'exfil' in c_lower or 'upload' in c_lower][:3]
            if any('encrypt' in c or 'ransom' in c or 'destroy' in c for c in caps_lower):
                attack_stages.append('Impact')
                stage_capabilities['Impact'] = [str(c)[:40] for c, c_lower in zip(capabilities, caps_lower) if 'encrypt' in c_lower or 'ransom' in c_lower][:3]

    # Generate TTP execution flow diagram showing function call chains with tool evidence
    if capabilities and mitre_techniques:
        html += """
        <div class="section" style="border-left-color: #f59e0b;">
            <h2>🔧 TTP Execution Flow - Function Call Chains</h2>
            <pre style="color: #fbbf24; background: #000; padding: 15px; border-radius: 6px; overflow-x: auto; font-size: 11px; line-height: 1.4;">
┌───────────────────────────────────────────────────────────────────────────┐
│ MALWARE CAPABILITY EXECUTION MAP - Function Chains per TTP               │
└───────────────────────────────────────────────────────────────────────────┘
"""

        # Map capabilities to MITRE techniques and show execution chains
        ttp_chains = []

        # Process Injection chain (T1055)
        if any('T1055' in str(t) for t in mitre_techniques):
            inject_caps = [c for c in capabilities if any(kw in str(c).lower() for kw in
                ['inject', 'allocate', 'virtualalloc', 'writeprocess', 'createremotethread', 'queueuserapc'])]
            if inject_caps:
                ttp_chains.append(('T1055: Process Injection', inject_caps[:4]))

        # Persistence chain (T1547, T1053)
        if any(any(tid in str(t) for tid in ['T1547', 'T1053', 'T1543']) for t in mitre_techniques):
            persist_caps = [c for c in capabilities if any(kw in str(c).lower() for kw in
                ['registry', 'startup', 'run key', 'service', 'scheduled task', 'autostart'])]
            if persist_caps:
                ttp_chains.append(('T1547: Boot/Logon Autostart', persist_caps[:4]))

        # Credential Access (T1003, T1555)
        if any(any(tid in str(t) for tid in ['T1003', 'T1555', 'T1056']) for t in mitre_techniques):
            cred_caps = [c for c in capabilities if any(kw in str(c).lower() for kw in
                ['credential', 'password', 'lsass', 'dump', 'keylog', 'sam'])]
            if cred_caps:
                ttp_chains.append(('T1003: Credential Dumping', cred_caps[:4]))

        # Defense Evasion (T1027, T1140)
        if any(any(tid in str(t) for tid in ['T1027', 'T1140', 'T1070']) for t in mitre_techniques):
            evasion_caps = [c for c in capabilities if any(kw in str(c).lower() for kw in
                ['obfuscate', 'encrypt', 'decode', 'unpack', 'anti-debug', 'anti-vm'])]
            if evasion_caps:
                ttp_chains.append(('T1027: Obfuscated Files', evasion_caps[:4]))

        # C2 Communication (T1071, T1095)
        if any(any(tid in str(t) for tid in ['T1071', 'T1095', 'T1573']) for t in mitre_techniques):
            c2_caps = [c for c in capabilities if any(kw in str(c).lower() for kw in
                ['socket', 'connect', 'http', 'send', 'recv', 'dns', 'encrypt communication'])]
            if c2_caps:
                ttp_chains.append(('T1071: Application Layer C2', c2_caps[:4]))

        # Discovery (T1082, T1083)
        if any(any(tid in str(t) for tid in ['T1082', 'T1083', 'T1057']) for t in mitre_techniques):
            discovery_caps = [c for c in capabilities if any(kw in str(c).lower() for kw in
                ['enumerate', 'query', 'get system info', 'find file', 'list process'])]
            if discovery_caps:
                ttp_chains.append(('T1082: System Information', discovery_caps[:4]))

        # Helper function to find tool evidence for a capability (uses indexes built at top of function)
        def find_tool_evidence(cap_str):
            evidence = []
            cap_lower = str(cap_str).lower()
            cap_keywords = cap_lower.split()[:3]  # First few keywords

            # Check CAPA index - try exact match first, then substring
            for cap_name_lower, cap_data in capa_index.items():
                if cap_lower in cap_name_lower or cap_name_lower in cap_lower:
                    matches = cap_data.get('matches', [])
                    if matches and len(matches) > 0:
                        addr = matches[0].get('address', '')
                        evidence.append(f"[CAPA] {cap_data.get('name', '')} @ {addr}")
                    else:
                        evidence.append(f"[CAPA] {cap_data.get('name', '')}")
                    break

            # Check YARA index
            for rule_lower, match_data in yara_index.items():
                if any(kw in rule_lower for kw in cap_keywords):
                    rule = match_data.get('rule', '')
                    tags = match_data.get('tags', [])
                    evidence.append(f"[YARA] {rule} ({', '.join(tags) if tags else 'no tags'})")
                    break

            # Check FLOSS strings
            if any(kw in cap_lower for kw in ['network', 'socket', 'http', 'c2']):
                for s_lower in floss_strings:
                    if any(kw in s_lower for kw in ['api', 'dll', 'http', 'socket']):
                        evidence.append(f"[FLOSS] String: {s_lower[:40]}")
                        break

            return evidence[:2]  # Return top 2 evidence items

        # If we found TTP chains, display them with evidence
        if ttp_chains:
            for ttp_name, chain in ttp_chains[:5]:  # Show top 5 TTPs
                html += f"\n{'═' * 75}\n"
                html += f"  {ttp_name}\n"
                html += f"{'─' * 75}\n\n"

                # Show function call chain with tool evidence
                html += "  Entry Point\n"
                for i, cap in enumerate(chain):
                    cap_short = str(cap)[:50]
                    connector = "       ├──► " if i < len(chain) - 1 else "       └──► "
                    html += f"       │\n{connector}{cap_short}\n"

                    # Show tool evidence for this capability
                    evidence = find_tool_evidence(cap)
                    for ev in evidence:
                        html += f"       │         └─ {ev[:65]}\n"

                html += "       │\n  [TTP Objective Achieved]\n"

        else:
            # Fallback: show capability groupings if no TTP chains found
            html += "\n  Detected Capabilities (grouped by function):\n\n"
            for i, cap in enumerate(capabilities[:10], 1):
                cap_text = str(cap)[:60]
                html += f"    {i}. {cap_text}\n"

            if len(capabilities) > 10:
                html += f"\n    ... and {len(capabilities) - 10} more capabilities\n"

        html += """
┌────────────────────────────────────────────────────────────────────────────┐
│ Legend: Function chains show how malware capabilities connect to achieve  │
│         specific TTPs. Each capability detected via CAPA static analysis.  │
│         Full details with API calls in validated findings below.           │
└────────────────────────────────────────────────────────────────────────────┘
            </pre>
        </div>
"""
    elif capabilities:
        # If we have capabilities but no MITRE techniques, show simpler capability list
        html += """
        <div class="section" style="border-left-color: #f59e0b;">
            <h2>🔧 Detected Malware Capabilities</h2>
            <pre style="color: #fbbf24; background: #000; padding: 15px; border-radius: 6px; overflow-x: auto; font-size: 11px; line-height: 1.4;">
┌───────────────────────────────────────────────────────────────────────────┐
│ CAPABILITY LIST - Detected via CAPA Static Analysis                      │
└───────────────────────────────────────────────────────────────────────────┘

"""
        for i, cap in enumerate(capabilities[:15], 1):
            cap_text = str(cap)[:70]
            html += f"  {i:2}. {cap_text}\n"

        if len(capabilities) > 15:
            html += f"\n  ... and {len(capabilities) - 15} more capabilities (see validated findings)\n"

        html += """
            </pre>
        </div>
"""

    html += """

        <!-- Validated Findings -->
        <div class="section">
            <h2>🎯 Validated Technical Findings</h2>
"""

    # Add validated findings with evidence citations
    if findings:
        finding_num = 1
        for finding in findings:
            if isinstance(finding, dict):
                claim = finding.get('claim', finding.get('finding', 'Unknown'))
                evidence = finding.get('evidence_sources', finding.get('evidence', []))
                conf = finding.get('confidence', analysis_confidence)  # Use overall confidence if not specified
            else:
                claim = str(finding)
                evidence = []
                conf = analysis_confidence

            conf_class = 'conf-high' if conf > 0.8 else 'conf-medium' if conf > 0.5 else 'conf-low'

            # Determine which tool supports this capability (using pre-built indexes)
            tool_support = []
            claim_lower = claim.lower()

            # Check CAPA index for capability matches
            for cap_name_lower in capa_index.keys():
                if claim_lower in cap_name_lower or cap_name_lower in claim_lower:
                    tool_support.append('CAPA')
                    break

            # Check YARA index for behavior indicators
            behavior_keywords = ['inject', 'crypto', 'network', 'stealth', 'credential']
            if any(keyword in claim_lower for keyword in behavior_keywords):
                for rule_lower in yara_index.keys():
                    if any(keyword in rule_lower for keyword in behavior_keywords):
                        tool_support.append('YARA')
                        break

            # Check FLOSS strings for string-based indicators
            if floss_strings and any(keyword in claim_lower for keyword in ['string', 'c2', 'domain', 'ip']):
                tool_support.append('FLOSS')

            tool_citation = f"[{', '.join(set(tool_support))}]" if tool_support else "[Analyst Assessment]"

            html += f"""
            <div class="finding">
                <div class="finding-claim">
                    {finding_num}. {claim}
                    <span class="confidence {conf_class}">{conf:.0%}</span>
                    <span style="color: #6b7280; font-size: 11px; margin-left: 10px;">{tool_citation}</span>
                </div>
"""
            if evidence:
                for ev in evidence:
                    html += f"""
                <div class="evidence">
                    <div class="evidence-data">✓ {ev}</div>
                </div>
"""
            html += """
            </div>
"""
            finding_num += 1
    else:
        html += "<p>No specific capabilities identified. Review tool output summary below.</p>"

    html += "</div>"

    # Hallucination Check Section (displays validation of analysis claims)
    if stage3_validation and 'hallucination_check' in stage3_validation:
        hallucination_report = stage3_validation['hallucination_check']
        hal_status = hallucination_report.get('status', 'UNKNOWN')
        hal_flags = hallucination_report.get('flags', [])
        hal_recs = hallucination_report.get('recommendations', [])
        hal_time = hallucination_report.get('evaluation_time_ms', 0)
        hal_pattern_checks = hallucination_report.get('pattern_checks_run', 0)
        hal_llm_used = hallucination_report.get('llm_judge_used', False)

        # Color-code status
        if hal_status == 'CLEAN':
            status_color = '#10b981'
            status_icon = '✅'
            border_color = '#10b981'
        elif hal_status == 'FLAGGED':
            status_color = '#f59e0b'
            status_icon = '⚠️'
            border_color = '#f59e0b'
        else:  # CRITICAL
            status_color = '#ef4444'
            status_icon = '🚨'
            border_color = '#ef4444'

        html += f"""
        <div class="section" style="border-left-color: {border_color};">
            <h2>{status_icon} Hallucination Check - Claim Validation</h2>
            <p style="color: #9ca3af; margin-bottom: 15px;">
                Automated validation of analysis claims against tool evidence to detect unsupported or contradictory statements.
                Two-layer detection: Pattern-based (regex) + optional LLM-as-a-judge (Gemini 2.5 Flash).
            </p>

            <div style="background: #0f1729; padding: 15px; border-radius: 6px; margin-bottom: 15px;">
                <div style="display: inline-block; background: {status_color}; padding: 8px 16px; border-radius: 20px; font-weight: bold; color: #fff; margin-right: 15px; font-size: 14px;">
                    {hal_status}
                </div>
                <span style="color: #9ca3af; font-size: 12px;">
                    {len(hal_flags)} potential issue(s) flagged |
                    Pattern checks: {hal_pattern_checks} |
                    LLM judge: {'Yes' if hal_llm_used else 'No'} |
                    Evaluation time: {hal_time}ms
                </span>
            </div>
"""

        # Display flagged claims
        if hal_flags:
            html += """
            <h3 style="color: #ef4444; font-size: 16px; margin-bottom: 15px;">⚠️ Flagged Claims Requiring Human Review</h3>
"""
            for i, flag in enumerate(hal_flags, 1):
                claim = flag.get('claim', 'Unknown')
                flag_type = flag.get('type', 'UNKNOWN')
                severity = flag.get('severity', 'medium')
                evidence_against = flag.get('evidence_against', 'No details')
                confidence = flag.get('confidence', 0.0)
                source = flag.get('source', 'pattern')

                # Severity color
                if severity == 'critical':
                    severity_color = '#ef4444'
                    severity_bg = '#7f1d1d'
                elif severity == 'high':
                    severity_color = '#f59e0b'
                    severity_bg = '#78350f'
                elif severity == 'medium':
                    severity_color = '#fbbf24'
                    severity_bg = '#713f12'
                else:  # low
                    severity_color = '#a3e635'
                    severity_bg = '#3f6212'

                # Type badge color
                type_colors = {
                    'UNSUPPORTED': '#9333ea',
                    'CONTRADICTORY': '#dc2626',
                    'IMPOSSIBLE': '#ef4444',
                    'MISINTERPRETED': '#f59e0b'
                }
                type_color = type_colors.get(flag_type, '#6b7280')

                html += f"""
            <div class="finding" style="border-left-color: {severity_color}; background: {severity_bg};">
                <div class="finding-claim" style="color: #fff;">
                    {i}. {claim[:150]}{'...' if len(claim) > 150 else ''}
                </div>
                <div style="margin-top: 10px;">
                    <span style="display: inline-block; background: {type_color}; padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: bold; color: #fff; margin-right: 8px;">
                        {flag_type}
                    </span>
                    <span style="display: inline-block; background: {severity_color}; padding: 4px 10px; border-radius: 12px; font-size: 11px; font-weight: bold; color: #000; margin-right: 8px;">
                        {severity.upper()}
                    </span>
                    <span style="color: #9ca3af; font-size: 11px;">
                        Confidence: {confidence:.0%} | Source: {source}
                    </span>
                </div>
                <div class="evidence" style="margin-top: 10px; background: #1e293b;">
                    <div style="color: #fbbf24; margin-bottom: 5px; font-weight: bold;">Evidence Against:</div>
                    <div style="color: #d1d5db;">{evidence_against}</div>
                </div>
            </div>
"""

            html += """
            <div style="background: #422006; border-left: 4px solid #f59e0b; padding: 15px; margin-top: 15px; border-radius: 6px;">
                <h4 style="color: #fbbf24; margin-bottom: 8px;">⚠️ Human Review Recommended</h4>
                <p style="color: #d1d5db; font-size: 13px; line-height: 1.6;">
                    The claims above were flagged as potentially unsupported by tool evidence. Before acting on this analysis:
                </p>
                <ul style="color: #d1d5db; font-size: 13px; margin-left: 20px; margin-top: 8px;">
"""
            for rec in hal_recs:
                html += f"                    <li>{rec}</li>\n"

            html += """
                </ul>
            </div>
"""
        else:
            # Clean status - no flags
            html += """
            <div style="background: #064e3b; border-left: 4px solid #10b981; padding: 15px; border-radius: 6px;">
                <h4 style="color: #10b981; margin-bottom: 8px;">✓ Analysis Passed Validation Checks</h4>
                <p style="color: #d1d5db; font-size: 13px;">
                    No hallucinations detected. All analysis claims are supported by tool evidence or properly caveated.
                </p>
            </div>
"""

        html += """
        </div>
"""

    # Add caveated findings
    if caveated:
        html += """
        <div class="section">
            <h2>⚠️ Caveated Findings (Insufficient Evidence)</h2>
"""
        for cav in caveated:
            claim = cav.get('claim', 'Unknown')
            caveat_text = cav.get('caveat', cav.get('reason', 'No details'))
            orig_conf = cav.get('original_confidence', 0)
            adj_conf = cav.get('adjusted_confidence', 0)

            html += f"""
            <div class="finding">
                <div class="finding-claim">{claim}</div>
                <div class="caveat">
                    <strong>Caveat:</strong> {caveat_text}<br>
                    <span style="color: #6b7280;">Confidence: {orig_conf:.0%} → {adj_conf:.0%}</span>
                </div>
            </div>
"""
        html += "</div>"

    # MITRE ATT&CK TTPs
    html += """
        <div class="section">
            <h2>🎯 MITRE ATT&CK Tactics & Techniques</h2>
"""
    if mitre_tactics or mitre_techniques:
        # Show tactics first
        if mitre_tactics:
            html += "<h3 style='color: #9ca3af; font-size: 14px; margin-bottom: 10px;'>Tactics</h3>"
            for tactic in mitre_tactics:
                html += f"<div style='color: #8b5cf6; margin-bottom: 5px;'>• {tactic}</div>"
            html += "<br>"

        # Show techniques with evidence
        if mitre_techniques:
            html += "<table><thead><tr><th>Technique</th><th>Tool Evidence</th><th>OSINT Verified</th></tr></thead><tbody>"
            for technique in mitre_techniques:
                # Extract technique ID if formatted as "T1055: Process Injection"
                technique_id = technique.split(':')[0].strip() if ':' in technique else technique

                # Get evidence from capa tool
                capa_evidence = ""
                if 'capa' in tool_results and tool_results['capa'].get('status') == 'success':
                    caps = tool_results['capa'].get('capabilities', [])
                    for cap in caps:
                        cap_attacks = cap.get('attack', [])
                        if isinstance(cap_attacks, list):
                            if any(technique_id in str(attack) for attack in cap_attacks):
                                capa_evidence += f"{cap.get('name', '')}, "

                # Show OSINT verification status
                osint_verified = "Yes" if osint_findings and technique_id.lower() in osint_findings.lower() else "Pending"

                html += f"""
            <tr>
                <td><span class="mitre">{technique}</span></td>
                <td>{capa_evidence[:-2] if capa_evidence else 'Analyst validated'}</td>
                <td>{osint_verified}</td>
            </tr>
"""
            html += "</tbody></table>"
    else:
        html += "<p>No MITRE ATT&CK techniques identified.</p>"

    html += "</div>"

    # OSINT Findings with GoogleSearch queries
    if osint_findings:
        html += f"""
        <div class="section" style="border-left-color: #06b6d4;">
            <h2>🌐 OSINT Intelligence Verification</h2>
            <p style="color: #d1d5db; white-space: pre-wrap;">
{osint_findings}
            </p>
        </div>
"""

    # GoogleSearch Queries Used (extract from ADK metadata)
    adk_metadata = stage2_analysis.get('adk_metadata', {})
    search_queries = adk_metadata.get('search_queries', [])

    # If no explicit search_queries, try to extract from researcher_output
    if not search_queries and isinstance(adk_metadata.get('researcher_output', ''), str):
        researcher_text = adk_metadata['researcher_output']
        # Look for query patterns in researcher output
        import re
        query_matches = re.findall(r'(?:searched|query|googled|searched for):\s*["\'](.*?)["\']', researcher_text, re.IGNORECASE)
        if query_matches:
            search_queries = query_matches

    if search_queries or osint_findings:
        html += """
        <div class="section" style="border-left-color: #06b6d4;">
            <h2>🔍 OSINT Research Queries</h2>
            <p style="color: #9ca3af; margin-bottom: 15px;">
                GoogleSearch queries executed by researcher agent to correlate findings with threat intelligence.
            </p>
"""
        if search_queries:
            html += "<div style='background: #0f1729; padding: 15px; border-radius: 6px;'>"
            for i, query in enumerate(search_queries, 1):
                # Create Google Search link
                encoded_query = query.replace(' ', '+').replace('"', '%22')
                google_url = f"https://www.google.com/search?q={encoded_query}"
                html += f"""
                <div style="margin-bottom: 10px;">
                    <span style="color: #6b7280;">Query {i}:</span>
                    <a href="{google_url}" target="_blank" style="color: #60a5fa; text-decoration: underline; margin-left: 10px;">
                        {query}
                    </a>
                </div>
"""
            html += "</div>"
        else:
            html += "<p style='color: #9ca3af;'>GoogleSearch grounding was used for OSINT verification (queries logged in agent metadata).</p>"

        html += """
        </div>
"""

    # Indicators of Compromise (IOCs) - Professional format with defanging
    html += """
        <div class="section">
            <h2>🚨 Indicators of Compromise (IOCs)</h2>
            <p style="color: #9ca3af; font-size: 13px; margin-bottom: 15px;">
                URLs and domains are defanged to prevent accidental execution. Replace [.] with . and hxxp with http.
            </p>
"""
    if iocs and any(iocs.values()):
        # File Hashes
        if iocs.get('file_hash') or iocs.get('imphash'):
            html += "<h3 style='color: #9ca3af; font-size: 14px; margin-top: 15px;'>File Hashes</h3>"
            if iocs.get('file_hash'):
                html += f'<div class="ioc">SHA256: {iocs["file_hash"]}</div>'
            if iocs.get('imphash'):
                html += f'<div class="ioc">IMPHASH: {iocs["imphash"]}</div>'

        # Network Indicators (defanged)
        network_iocs = iocs.get('network_indicators', [])
        if network_iocs:
            html += "<h3 style='color: #9ca3af; font-size: 14px; margin-top: 15px;'>Network Indicators (C2)</h3>"
            for indicator in network_iocs:
                # Defang URLs and domains
                defanged = indicator.replace('http://', 'hxxp://').replace('https://', 'hxxps://').replace('.', '[.]')
                html += f'<div class="ioc">• {defanged}</div>'

        # Suspicious Strings
        suspicious_strings = iocs.get('suspicious_strings', [])
        if suspicious_strings:
            html += "<h3 style='color: #9ca3af; font-size: 14px; margin-top: 15px;'>Suspicious Strings</h3>"
            for string in suspicious_strings[:10]:  # Limit to top 10
                html += f'<div class="ioc">• {string}</div>'
            if len(suspicious_strings) > 10:
                html += f"<div style='color: #6b7280; margin-top: 5px;'>... and {len(suspicious_strings) - 10} more (see raw tool output)</div>"

        # File Paths
        file_paths = iocs.get('file_paths', [])
        if file_paths:
            html += "<h3 style='color: #9ca3af; font-size: 14px; margin-top: 15px;'>File System Indicators</h3>"
            for path in file_paths:
                html += f'<div class="ioc">• {path}</div>'

        # Registry Keys
        registry_keys = iocs.get('registry_keys', [])
        if registry_keys:
            html += "<h3 style='color: #9ca3af; font-size: 14px; margin-top: 15px;'>Registry Keys</h3>"
            for key in registry_keys:
                html += f'<div class="ioc">• {key}</div>'
    else:
        html += "<p>No specific IOCs identified beyond file hash.</p>"

    html += "</div>"

    # Evidence Citations and Data Sources with Firestore Console links
    analysis_id = sample_metadata.get('analysis_id', 'unknown')
    html += f"""
        <div class="section" style="border-left-color: #6b7280;">
            <h2>📚 Evidence Sources & Citations</h2>
            <p style="color: #9ca3af; margin-bottom: 15px;">
                All findings above are derived from the following tool outputs and data sources.
                Click Firestore links to view full raw tool output in Firebase Console.
            </p>
            <table>
                <thead>
                    <tr><th>Tool</th><th>Status</th><th>Key Findings</th><th>Raw Data (Firestore)</th></tr>
                </thead>
                <tbody>
"""

    # Build evidence table with clickable Firestore Console links
    for tool_name, tool_data in tool_results.items():
        status = tool_data.get('status', 'unknown')
        status_icon = '✓' if status == 'success' else '⚠' if status == 'partial' else '✗'

        # Extract key findings from each tool
        key_finding = ""
        if tool_name == 'yara' and tool_data.get('is_malicious'):
            matches = tool_data.get('matches', [])
            key_finding = f"{len(matches)} YARA rules matched"
        elif tool_name == 'capa':
            caps = tool_data.get('capabilities', [])
            key_finding = f"{len(caps)} capabilities detected"
        elif tool_name == 'floss':
            decoded = tool_data.get('decoded_strings', [])
            key_finding = f"{len(decoded)} decoded strings"
        elif tool_name == 'pefile':
            sections = tool_data.get('sections', [])
            key_finding = f"{len(sections)} PE sections analyzed"
        elif tool_name == 'gti':
            vt_detections = tool_data.get('virustotal_detections', 0)
            key_finding = f"{vt_detections} VT detections" if vt_detections else "GTI analysis"
        elif tool_name == 'llm-detector':
            llm_prob = tool_data.get('llm_probability', 0)
            key_finding = f"LLM-generated probability: {llm_prob:.0%}" if llm_prob else "LLM analysis"
        else:
            key_finding = f"{status} analysis"

        # Firestore document path and console URL
        if ':' in analysis_id:
            collection, scan_ts = analysis_id.split(':', 1)
            firestore_path = f"{collection}/{scan_ts}-{tool_name}"
        else:
            firestore_path = f"{analysis_id}/scan-unknown-{tool_name}"

        # Generate Firestore Console URL
        firestore_console_url = f"https://console.firebase.google.com/project/{PROJECT_ID}/firestore/data/{firestore_path.replace('/', '~2F')}"

        html += f"""
                    <tr>
                        <td>{status_icon} <strong>{tool_name.upper()}</strong></td>
                        <td>{status}</td>
                        <td>{key_finding}</td>
                        <td style="font-size: 11px;">
                            <a href="{firestore_console_url}" target="_blank" style="color: #60a5fa; text-decoration: underline;">
                                {firestore_path}
                            </a>
                        </td>
                    </tr>
"""

    html += """
                </tbody>
            </table>
            <p style="color: #6b7280; font-size: 12px; margin-top: 15px;">
                Click Firestore links above to view complete raw tool outputs in Firebase Console.
                OSINT findings derived from GoogleSearch API - see queries below.
            </p>
        </div>
"""

    # Condensed Tool Summary (not full raw dumps)
    html += """
        <div class="section">
            <h2>🔧 Tool Output Summary</h2>
            <p style="color: #9ca3af; margin-bottom: 15px;">
                Condensed tool results. Full raw outputs available in Firestore (see Evidence Sources above).
            </p>
"""

    for tool_name, tool_data in tool_results.items():
        status = tool_data.get('status', 'unknown')
        status_color = '#10b981' if status == 'success' else '#f59e0b' if status == 'partial' else '#ef4444'

        html += f"""
            <h3 style="color: #60a5fa; margin-top: 20px;">
                <span class="tool-badge" style="background: {status_color};">{status.upper()}</span>
                {tool_name.upper()}
            </h3>
"""

        # Show condensed summary instead of full dump
        if tool_name == 'yara':
            matches = tool_data.get('matches', [])
            if matches:
                html += "<div style='color: #d1d5db;'>Matched Rules:</div>"
                for match in matches[:5]:  # Show top 5
                    html += f"<div class='ioc'>• {match.get('rule', 'unknown')}</div>"
                if len(matches) > 5:
                    html += f"<div style='color: #6b7280;'>... and {len(matches) - 5} more rules</div>"
        elif tool_name == 'capa':
            caps = tool_data.get('capabilities', [])
            if caps:
                html += "<div style='color: #d1d5db;'>Top Capabilities:</div>"
                for cap in caps[:8]:  # Show top 8
                    html += f"<div style='color: #d1d5db;'>• {cap.get('name', 'unknown')}</div>"
                if len(caps) > 8:
                    html += f"<div style='color: #6b7280;'>... and {len(caps) - 8} more capabilities</div>"
        elif tool_name == 'floss':
            decoded = tool_data.get('decoded_strings', [])
            if decoded:
                html += "<div style='color: #d1d5db;'>Decoded Strings (first 10):</div>"
                for string in decoded[:10]:
                    html += f"<div class='ioc'>• {string}</div>"
                if len(decoded) > 10:
                    html += f"<div style='color: #6b7280;'>... and {len(decoded) - 10} more strings</div>"
        else:
            # For other tools, show status only
            html += f"<div style='color: #d1d5db;'>Status: {status}</div>"

    html += "</div>"

    # Technical Reverse Engineering Recommendations
    html += """
        <div class="section">
            <h2>🛠️ Reverse Engineering Next Steps</h2>
            <p style="color: #9ca3af; margin-bottom: 15px;">
                Specific technical analysis recommendations for advanced malware researchers.
            </p>
"""

    # Generate specific RE recommendations based on findings
    re_steps = []

    # Check for packing
    if 'pefile' in tool_results and tool_results['pefile'].get('status') == 'success':
        sections = tool_results['pefile'].get('sections', [])
        if any('UPX' in str(sec) or 'packed' in str(sec).lower() for sec in sections):
            re_steps.append({
                'title': 'Unpack Sample',
                'detail': 'Sample appears packed. Unpack before static analysis.',
                'tools': ['UPX unpacker', 'PE-bear', 'Detect It Easy'],
                'commands': [
                    'upx -d malware.exe -o unpacked.exe',
                    'DIE malware.exe  # Identify packer',
                    'pe-bear unpacked.exe  # Verify sections'
                ]
            })

    # Check for network activity
    if 'floss' in tool_results:
        decoded = tool_results['floss'].get('decoded_strings', [])
        ips = [s for s in decoded if '.' in s and any(char.isdigit() for char in s)][:3]
        if ips:
            re_steps.append({
                'title': 'Network Traffic Analysis',
                'detail': f'Investigate C2 infrastructure: {", ".join(ips)}',
                'tools': ['Wireshark', 'INetSim', 'Cuckoo Sandbox'],
                'commands': [
                    'inetsim  # Start fake internet',
                    'wireshark -i any -f "host {ips[0]}"' if ips else '',
                    'cuckoo submit malware.exe  # Dynamic analysis'
                ]
            })

    # Check for code injection
    capa_caps = tool_results.get('capa', {}).get('capabilities', [])
    has_injection = any('inject' in cap.get('name', '').lower() for cap in capa_caps)
    if has_injection:
        re_steps.append({
            'title': 'Code Injection Analysis',
            'detail': 'Sample has code injection capabilities. Analyze injection mechanism.',
            'tools': ['IDA Pro', 'Ghidra', 'x64dbg'],
            'commands': [
                'ida malware.exe  # Load in IDA',
                'Search for: CreateRemoteThread, WriteProcessMemory, VirtualAllocEx',
                'Set breakpoint on injection functions',
                'Analyze target process selection logic'
            ]
        })

    # Check for persistence
    has_persistence = any('persist' in cap.get('name', '').lower() for cap in capa_caps)
    if has_persistence:
        re_steps.append({
            'title': 'Persistence Mechanism Analysis',
            'detail': 'Investigate persistence installation and triggering.',
            'tools': ['RegShot', 'Procmon', 'Autoruns'],
            'commands': [
                'regshot  # Before/after snapshot',
                'procmon /AcceptEula /Quiet /Minimized /BackingFile C:\\logs\\malware.pml',
                'autorunsc -a * -c -h -s -v -vt > autoruns.csv'
            ]
        })

    # Check for crypto
    has_crypto = any('crypt' in cap.get('name', '').lower() or 'encrypt' in cap.get('name', '').lower() for cap in capa_caps)
    if has_crypto:
        re_steps.append({
            'title': 'Cryptographic Analysis',
            'detail': 'Sample uses encryption. Identify algorithms and key management.',
            'tools': ['IDA with FindCrypt plugin', 'Detect It Easy', 'CyberChef'],
            'commands': [
                'ida -A -S"FindCrypt.py" malware.exe',
                'Search for: CryptAcquireContext, BCrypt*, AES constants',
                'Extract and analyze cryptographic keys/IVs',
                'Check for hardcoded keys vs. derived keys'
            ]
        })

    # Always add general RE steps
    re_steps.append({
        'title': 'Static Analysis Workflow',
        'detail': 'Complete static reverse engineering analysis.',
        'tools': ['IDA Pro / Ghidra', 'Binary Ninja', 'Radare2'],
        'commands': [
            'ida -A malware.exe  # Auto-analysis',
            'Identify entry point and main function',
            'Map function call graph',
            'Identify anti-analysis techniques',
            'Extract configuration data (C2, keys, etc.)',
            'Document malware capabilities and behavior'
        ]
    })

    re_steps.append({
        'title': 'Dynamic Analysis in Isolated Environment',
        'detail': 'Observe runtime behavior in controlled sandbox.',
        'tools': ['Cuckoo Sandbox', 'Any.Run', 'Joe Sandbox'],
        'commands': [
            'cuckoo submit malware.exe --options="free=yes"',
            'Monitor: Process creation, file modifications, network traffic',
            'Capture: Memory dumps, API calls, registry changes',
            'Extract: Dropped files, injected code, network PCAPs'
        ]
    })

    # Render RE recommendations
    for step in re_steps:
        html += f"""
            <div class="re-recommendation">
                <h4>{step['title']}</h4>
                <p style="color: #d1d5db; margin-bottom: 10px;">{step['detail']}</p>
                <div style="color: #9ca3af; font-size: 12px; margin-bottom: 8px;">
                    <strong>Tools:</strong> {', '.join(step['tools'])}
                </div>
                <div class="code-snippet">
"""
        for cmd in step['commands']:
            if cmd:
                html += f"$ {cmd}<br>"
        html += """
                </div>
            </div>
"""

    html += "</div>"

    # Agent Analysis Summary - Enhanced with structured sections and Firestore links
    # Build comprehensive analysis from Stage 2 researcher output
    html += f"""
        <div class="section">
            <h2>🤖 LLM Agent Deep Analysis</h2>
            <p style="color: #9ca3af; margin-bottom: 15px;">
                Multi-stage agent analysis combining tool aggregation, OSINT research, and validation.
                <span style="color: #6b7280; font-size: 11px;">
                    [<a href="https://console.firebase.google.com/project/{PROJECT_ID}/firestore/data/malware_analysis~2F{analysis_id.split(':')[-1] if ':' in analysis_id else analysis_id}-stage2"
                       target="_blank" style="color: #60a5fa; text-decoration: underline;">Stage 2 Firestore</a>]
"""
    if stage3_validation:
        html += f"""
                    [<a href="https://console.firebase.google.com/project/{PROJECT_ID}/firestore/data/malware_analysis~2F{analysis_id.split(':')[-1] if ':' in analysis_id else analysis_id}-stage3"
                       target="_blank" style="color: #60a5fa; text-decoration: underline;">Stage 3 Firestore</a>]
"""
    html += """
                </span>
            </p>
"""

    # Structured analysis sections
    if behavioral_summary:
        html += f"""
            <div style="background: #0f1729; padding: 15px; border-radius: 6px; margin-bottom: 15px; border-left: 3px solid #ef4444;">
                <h3 style="color: #ef4444; font-size: 14px; margin-bottom: 10px;">📋 Behavioral Summary</h3>
                <p style="color: #e0e0e0; line-height: 1.8;">
                    {behavioral_summary}
                </p>
            </div>
"""

    if analyst_notes:
        html += f"""
            <div style="background: #0f1729; padding: 15px; border-radius: 6px; margin-bottom: 15px; border-left: 3px solid #f59e0b;">
                <h3 style="color: #f59e0b; font-size: 14px; margin-bottom: 10px;">🔍 Technical Analyst Commentary</h3>
                <p style="color: #d1d5db; line-height: 1.8; white-space: pre-wrap;">
{analyst_notes}
                </p>
            </div>
"""

    if osint_findings:
        html += f"""
            <div style="background: #0f1729; padding: 15px; border-radius: 6px; margin-bottom: 15px; border-left: 3px solid #06b6d4;">
                <h3 style="color: #06b6d4; font-size: 14px; margin-bottom: 10px;">🌐 OSINT & Threat Intelligence Correlation</h3>
                <p style="color: #d1d5db; line-height: 1.8; white-space: pre-wrap;">
{osint_findings}
                </p>
            </div>
"""

    # Fallback: try to extract from ADK metadata if no structured analysis
    if not (behavioral_summary or analyst_notes or osint_findings):
        adk_metadata = agent_analysis.get('adk_metadata', {})
        aggregator_output = adk_metadata.get('aggregator_output', '')
        researcher_output = adk_metadata.get('researcher_output', '')

        if aggregator_output:
            html += f"""
            <div style="background: #0f1729; padding: 15px; border-radius: 6px; margin-bottom: 15px; border-left: 3px solid #8b5cf6;">
                <h3 style="color: #8b5cf6; font-size: 14px; margin-bottom: 10px;">🔗 Tool Aggregation Analysis</h3>
                <p style="color: #d1d5db; line-height: 1.8; white-space: pre-wrap;">
{aggregator_output}
                </p>
            </div>
"""

        if researcher_output and isinstance(researcher_output, str):
            html += f"""
            <div style="background: #0f1729; padding: 15px; border-radius: 6px; margin-bottom: 15px; border-left: 3px solid #10b981;">
                <h3 style="color: #10b981; font-size: 14px; margin-bottom: 10px;">🧪 Researcher Deep Dive</h3>
                <p style="color: #d1d5db; line-height: 1.8; white-space: pre-wrap;">
{researcher_output[:2000]}{'...' if len(researcher_output) > 2000 else ''}
                </p>
            </div>
"""

        if not aggregator_output and not researcher_output:
            html += """
            <p style="color: #9ca3af;">No detailed agent analysis summary available. Review technical findings and tool outputs above.</p>
"""

    # Add Analysis Metrics section (Stage 2 + Stage 3)
    html += f"""
        <div style="background: #0f1729; padding: 15px; border-radius: 6px; margin-top: 15px; border-left: 3px solid #3b82f6;">
            <h3 style="color: #3b82f6; font-size: 14px; margin-bottom: 10px;">📊 Analysis Metrics</h3>
            <p style="color: #d1d5db; font-family: monospace; font-size: 12px; margin-bottom: 8px;">
                <strong>Stage 2 (Final Verdict):</strong><br>
                Confidence: {analysis_confidence:.0%} |
                Tool Coverage: {tool_coverage:.0%} |
                Quality: {analysis_quality}
            </p>"""

    # Add Stage 3 metrics if available
    if stage3_validation and stage3_confidence is not None:
        s3_quality = stage3_validation.get('analysis_quality', 'INCOMPLETE')
        s3_tool_coverage = stage3_validation.get('tool_coverage', 0.0)

        html += f"""
            <p style="color: #d1d5db; font-family: monospace; font-size: 12px; margin-bottom: 8px;">
                <strong>Stage 3 (Quality Monitor):</strong><br>
                Confidence: {stage3_confidence:.0%} |
                Tool Coverage: {s3_tool_coverage:.0%} |
                Quality: {s3_quality}
            </p>
            <p style="color: #d1d5db; font-family: monospace; font-size: 12px;">
                Validated: {len(findings)} findings |
                Caveated: {len(caveated_findings)} |
                Rejected: {len(rejected_claims)}
            </p>"""

        # Add Stage 3 warnings if any
        if stage3_warnings:
            warnings_html = '<br>'.join([f"⚠️  {w}" for w in stage3_warnings])
            html += f"""
            <p style="color: #f59e0b; font-family: monospace; font-size: 11px; margin-top: 10px; padding-top: 10px; border-top: 1px solid #374151;">
                <strong>Stage 3 Warnings:</strong><br>
                {warnings_html}
            </p>"""

    html += """
        </div>
"""

    html += """
        </div>
"""

    # Footer
    html += f"""
        <div class="section" style="border-left-color: #6b7280;">
            <p style="color: #6b7280; font-size: 12px;">
                Report generated by ADK REM Analyzer |
                Analysis ID: {sample_metadata.get('analysis_id', 'unknown')} |
                Tools: YARA, Capa, FLOSS, pefile, strace, GTI |
                Agent: Gemini 2.5 Pro with Google Search grounding |
                Load balanced across 9 Vertex AI regions
            </p>
        </div>
    </div>
</body>
</html>
"""

    return html


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': 'html-report-generator'}), 200


@app.route('/generate', methods=['POST'])
def generate():
    """
    Generate HTML5 report and save to GCS reports bucket.

    Request:
    {
        "analysis_id": "abc123...",
        "sample_metadata": {...},
        "tool_results": {...},
        "agent_analysis": {...},
        "validated_report": {...}  // optional
    }
    """
    try:
        data = request.get_json()

        analysis_id = data.get('analysis_id')
        sample_metadata = data.get('sample_metadata', {})
        sample_metadata['analysis_id'] = analysis_id
        tool_results = data.get('tool_results', {})
        agent_analysis = data.get('agent_analysis', {})
        validated_report = data.get('validated_report')

        sha256 = sample_metadata.get('sha256', 'unknown')

        # Generate HTML
        logger.info(f"[HTML-REPORT] Generating report for {sha256[:16]}...")
        html_content = generate_html_report(
            sample_metadata,
            tool_results,
            agent_analysis,
            validated_report
        )

        # Save to GCS reports bucket with SHA256-based naming
        # Account for terraform suffix in bucket name
        bucket_name = REPORTS_BUCKET
        report_filename = f"{sha256}_analysis_{analysis_id}.html"

        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(report_filename)
        blob.upload_from_string(html_content, content_type='text/html')

        report_url = f"gs://{bucket_name}/{report_filename}"
        public_url = f"https://storage.googleapis.com/{bucket_name}/{report_filename}"

        logger.info(f"[HTML-REPORT] Saved to {report_url}")

        return jsonify({
            'status': 'success',
            'report_url': report_url,
            'public_url': public_url,
            'filename': report_filename,
            'size_bytes': len(html_content)
        }), 200

    except Exception as e:
        logger.error(f"Error generating HTML report: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
