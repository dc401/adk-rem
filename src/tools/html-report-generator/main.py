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

    # Use validated report if available, otherwise extract from agent analysis
    report_data = validated_report if validated_report else agent_analysis

    # Extract verdict from agent_analysis structure
    # orchestrate_analysis() returns: {verdict, confidence, analysis, adk_metadata}
    # verdict is at root level from orchestrator
    verdict = agent_analysis.get('verdict', 'UNKNOWN')
    confidence = agent_analysis.get('confidence', 0)

    # If verdict is UNKNOWN, try extracting from nested analysis or researcher output
    if verdict == 'UNKNOWN':
        # Try nested analysis dict
        analysis_dict = agent_analysis.get('analysis', {})
        if isinstance(analysis_dict, dict):
            verdict = analysis_dict.get('verdict', verdict)
            confidence = analysis_dict.get('confidence', confidence)

        # Try researcher output in adk_metadata
        if verdict == 'UNKNOWN':
            researcher_data = extract_researcher_json(agent_analysis)
            if researcher_data and 'verdict' in researcher_data:
                verdict = researcher_data.get('verdict', verdict)
                confidence = researcher_data.get('confidence', confidence)
                # Merge researcher findings into report_data
                report_data = {**report_data, **researcher_data}

    logger.info(f"Verdict for HTML report: {verdict} (confidence: {confidence})")
    threat_score = report_data.get('threat_score', 0)

    # Extract findings (validated or regular)
    findings = report_data.get('validated_findings', [])
    if not findings:
        findings = report_data.get('key_findings', [])

    caveated = report_data.get('caveated_findings', [])
    iocs = report_data.get('iocs', {})
    mitre_tactics = report_data.get('mitre_tactics', [])
    recommendations = report_data.get('recommendations', [])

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
                    <span class="verdict verdict-{verdict.lower()}">{verdict}</span>
                    <span class="confidence conf-{'high' if confidence > 0.8 else 'medium' if confidence > 0.5 else 'low'}">
                        {confidence:.0%} Confidence
                    </span>
                </div>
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
            <div class="meta-item">
                <div class="meta-label">Threat Score</div>
                <div class="meta-value">{threat_score}/100</div>
            </div>
        </div>

        <!-- Validated Findings -->
        <div class="section">
            <h2>🎯 Validated Technical Findings</h2>
"""

    # Add validated findings
    if findings:
        for finding in findings:
            if isinstance(finding, dict):
                claim = finding.get('claim', finding.get('finding', 'Unknown'))
                evidence = finding.get('evidence_sources', finding.get('evidence', []))
                conf = finding.get('confidence', 0.5)
            else:
                claim = str(finding)
                evidence = []
                conf = 0.5

            conf_class = 'conf-high' if conf > 0.8 else 'conf-medium' if conf > 0.5 else 'conf-low'

            html += f"""
            <div class="finding">
                <div class="finding-claim">
                    {claim}
                    <span class="confidence {conf_class}">{conf:.0%}</span>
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
    else:
        html += "<p>No validated findings available.</p>"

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
    if mitre_tactics:
        html += "<table><thead><tr><th>Technique ID</th><th>Tool Evidence</th><th>OSINT Verification</th></tr></thead><tbody>"
        for ttp in mitre_tactics:
            # Get evidence from capa
            capa_evidence = ""
            if 'capa' in tool_results and tool_results['capa'].get('status') == 'success':
                caps = tool_results['capa'].get('capabilities', [])
                for cap in caps:
                    if ttp in cap.get('attack', []):
                        capa_evidence += f"{cap.get('name', '')}, "

            html += f"""
            <tr>
                <td><span class="mitre">{ttp}</span></td>
                <td>{capa_evidence[:-2] if capa_evidence else 'Detected via analysis'}</td>
                <td><em>Google Search correlation recommended</em></td>
            </tr>
"""
        html += "</tbody></table>"
    else:
        html += "<p>No MITRE ATT&CK techniques identified.</p>"

    html += "</div>"

    # Indicators of Compromise
    html += """
        <div class="section">
            <h2>🚨 Indicators of Compromise (IOCs)</h2>
"""
    if iocs:
        for ioc_type, ioc_list in iocs.items():
            if ioc_list:
                html += f"<h3 style='color: #9ca3af; font-size: 14px; margin-top: 15px;'>{ioc_type.replace('_', ' ').title()}</h3>"
                for ioc in ioc_list:
                    html += f'<div class="ioc">• {ioc}</div>'
    else:
        html += "<p>No IOCs extracted.</p>"

    html += "</div>"

    # Raw Tool Outputs (Technical Data)
    html += """
        <div class="section">
            <h2>🔧 Raw Tool Outputs (Complete Technical Data)</h2>
            <p style="color: #9ca3af; margin-bottom: 15px;">
                Complete unmodified tool outputs for manual reverse engineering analysis.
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
            <div class="raw-output">
                <pre>{json.dumps(tool_data, indent=2, default=str)}</pre>
            </div>
"""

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

    # Agent Analysis Summary
    # Extract from ADK metadata structure
    adk_metadata = report_data.get('adk_metadata', {})
    aggregator_output = adk_metadata.get('aggregator_output', '')
    researcher_output = adk_metadata.get('researcher_output', {})

    # Build comprehensive analysis summary
    analysis_summary = ""
    if aggregator_output:
        analysis_summary += f"### Aggregator Analysis\n\n{aggregator_output}\n\n"

    if researcher_output:
        if isinstance(researcher_output, dict):
            if 'raw' in researcher_output:
                analysis_summary += f"### Researcher Analysis\n\n{researcher_output['raw']}\n"
            elif 'verdict' in researcher_output:
                analysis_summary += f"### Final Verdict\n\n"
                analysis_summary += f"**Verdict:** {researcher_output.get('verdict', 'UNKNOWN')}\n"
                analysis_summary += f"**Confidence:** {researcher_output.get('confidence', 0.0)}\n"
                if 'capabilities' in researcher_output:
                    analysis_summary += f"\n**Capabilities:**\n"
                    for cap in researcher_output.get('capabilities', []):
                        analysis_summary += f"  - {cap}\n"
        else:
            analysis_summary += f"### Analysis\n\n{str(researcher_output)}\n"

    if not analysis_summary:
        analysis_summary = report_data.get('analysis_summary', 'No summary available')

    html += f"""
        <div class="section">
            <h2>🤖 LLM Agent Analysis</h2>
            <div style="color: #d1d5db; white-space: pre-wrap;">
{analysis_summary}
            </div>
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
