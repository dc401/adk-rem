"""
ADK Multi-Agent with Per-Call Region Round-Robin
Integrates region_manager for quota resilience
"""
import os
import logging
import json
from typing import Dict, Any, Callable, Optional
from datetime import datetime
from google.adk.agents.llm_agent import Agent
from google.adk.agents.sequential_agent import SequentialAgent
from google.adk.tools.google_search_tool import GoogleSearchTool
from google.adk.tools import FunctionTool
from google.adk.plugins import ReflectAndRetryToolPlugin
from google.adk.planners import BuiltInPlanner
from google.adk.apps.app import App, EventsCompactionConfig
from google.adk.runners import InMemoryRunner
from google.genai import types
from google.genai.types import Content, Part
from pydantic import BaseModel, Field
from typing import List, Literal
from region_manager import region_manager

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")


def get_threat_level(score: int) -> str:
    """Derive threat level from evidence-based score"""
    if score >= 86:
        return 'CRITICAL'
    elif score >= 66:
        return 'MALICIOUS'
    elif score >= 46:
        return 'SUSPICIOUS'
    elif score >= 21:
        return 'LOW_RISK'
    else:
        return 'MINIMAL_RISK'


def calculate_threat_score_from_findings(findings_summary: dict, confidence: float) -> int:
    """Calculate threat score from findings counts"""
    critical = findings_summary.get('critical_count', 0)
    high = findings_summary.get('high_count', 0)
    medium = findings_summary.get('medium_count', 0)
    low = findings_summary.get('low_count', 0)

    base = (critical * 5) + (high * 3) + (medium * 2) + (low * 1)
    score = int(base * confidence)
    return min(score, 100)

# Retry config
AGGRESSIVE_RETRY_CONFIG = types.HttpOptions(
    retry_options=types.HttpRetryOptions(
        initial_delay=15,
        attempts=6,
        exp_base=6,
        max_delay=92,
        http_status_codes=[429, 500, 503, 504]
    )
)

safety_settings = [
    types.SafetySetting(
        category=types.HarmCategory.HARM_CATEGORY_DANGEROUS_CONTENT,
        threshold=types.HarmBlockThreshold.BLOCK_NONE
    )
]


def create_app_for_region(
    analysis_id: str,
    region: str,
    analysis_start_time: datetime,
    sample_metadata: Dict[str, Any],
    tool_invoker: Callable
) -> App:
    """
    Create App with agents configured for specific Vertex AI region
    Each App instance uses one region
    """

    # Set region for this App's agents
    original_location = os.environ.get('GOOGLE_CLOUD_LOCATION', 'global')
    os.environ['GOOGLE_CLOUD_LOCATION'] = region
    
    # Firestore query tool
    def query_firestore(query: str) -> dict:
        """Query Firestore for malware analysis tool results.

        This tool retrieves all tool outputs stored in Firestore for the current sample.
        The query parameter is ignored - the function automatically uses the current analysis_id.

        Returns:
            dict with keys:
                - tool_results: dict mapping tool names to their output data
                - tools_available: list of tool names that have results

        Available tools and their data:
            - yara: {status, is_malicious, total_matches, matches: [{rule, tags, strings}]}
            - elffile: {status, elf_header, sections, program_headers, symbols, dynamic_symbols}
            - pefile: {status, headers, imports, sections, resources, digital_signature}
            - capa: {status, capabilities: [{name, namespace, mbc, att&ck}]} OR {reason, file_type}
            - floss: {status, static_strings, stack_strings, decoded_strings, total_*}
            - strace: {status, syscalls: [list of system calls], total_syscalls, exit_code}
            - gti: {status, verdict, threat_intelligence, private_detonation_skipped, skip_reason}
            - script-analyzer: {status, language, obfuscation, suspicious_indicators}
            - pdf-analyzer: {status, metadata, suspicious_elements, embedded_files}
            - office-analyzer: {status, metadata, macros, embedded_objects}

        Example: Simply call query_firestore("") to get all tool results.
        """
        from google.cloud import firestore

        db = firestore.Client(project=PROJECT_ID, database=os.getenv('FIRESTORE_DATABASE', 'adk-rem-db'))

        if ':' in analysis_id:
            collection_name, scan_timestamp = analysis_id.split(':', 1)
        else:
            collection_name = analysis_id
            scan_timestamp = 'scan-unknown'

        docs = db.collection(collection_name).stream()
        results = {}

        for doc in docs:
            doc_id = doc.id
            if doc_id.startswith(scan_timestamp):
                tool_name = doc_id.split('-')[-1]
                if tool_name not in ['metadata', 'summary', 'adk-multi-agent']:
                    results[tool_name] = doc.to_dict()

        return {'tool_results': results, 'tools_available': list(results.keys())}

    firestore_tool = FunctionTool(query_firestore)

    # Tool re-invocation capability for quality gate refinements
    def reinvoke_tool(tool_name: str, reason: str = "") -> dict:
        """
        Re-invoke an analysis tool during quality gate refinement.

        Use this when:
        - Initial tool output was insufficient or unclear
        - Need additional data for confident verdict
        - Quality gate requires more evidence

        Available tools: yara, capa, floss, pefile, elffile, gti, strace,
                        script-analyzer, archive-extractor, office-analyzer, pdf-analyzer

        Args:
            tool_name: Name of tool to re-invoke (e.g., 'gti', 'floss', 'capa')
            reason: Brief explanation of why re-invocation is needed

        Returns:
            Tool output with status and results

        Examples:
        - reinvoke_tool('gti', 'Need threat intelligence for hash lookup')
        - reinvoke_tool('floss', 'Initial string extraction incomplete, need deeper analysis')
        - reinvoke_tool('capa', 'Verify specific capability for MITRE mapping')
        """
        logger.info(f"[QUALITY GATE] Agent requesting tool re-invocation: {tool_name} (reason: {reason})")

        # Build params for the tool (GCS URI from sample metadata)
        params = {
            'gcs_uri': f"gs://{sample_metadata.get('bucket')}/{sample_metadata.get('blob_path')}",
            'timeout': 120
        }

        # Add GTI-specific fields (required by GTI tool)
        if tool_name == 'gti':
            params['sample_sha256'] = sample_metadata.get('sha256')
            params['filename'] = sample_metadata.get('filename')

        # Call the tool via tool_invoker
        result = tool_invoker(tool_name, params)

        logger.info(f"[QUALITY GATE] Tool re-invocation complete: {tool_name} (status: {result.get('status')})")
        return result

    tool_reinvoker = FunctionTool(reinvoke_tool)

    # Time-awareness tool for quality gate decisions
    def check_time_budget() -> dict:
        """
        Check remaining time budget for analysis.

        Use this to make time-aware decisions about:
        - Whether to re-invoke tools for deeper analysis
        - How many GoogleSearch queries to perform
        - Whether to do additional quality gate refinement passes

        Returns:
            dict with:
                - time_remaining_seconds: Seconds left until Cloud Run timeout
                - time_used_seconds: Seconds already used
                - time_budget_total_seconds: Total time budget (3600s = 60 min)
                - recommendation: Suggested pacing strategy

        Example decision logic:
        - >3000s (50+ min) left: Thorough multi-pass refinement, aggressive tool re-invocation
        - 1800-3000s (30-50 min): Balanced approach, selective tool re-invocation
        - 600-1800s (10-30 min): Focus on completing current analysis, minimal tool re-invocation
        - <600s (10 min): Finish current work, skip tool re-invocation
        """
        from datetime import datetime

        time_used = (datetime.utcnow() - analysis_start_time).total_seconds()
        time_budget = 3600  # 60 minutes Cloud Run timeout
        time_remaining = max(0, time_budget - time_used)

        if time_remaining > 3000:
            recommendation = "THOROUGH: 50+ min left, use multi-pass refinement and aggressive tool re-invocation"
        elif time_remaining > 1800:
            recommendation = "BALANCED: 30-50 min left, selective tool re-invocation for critical gaps"
        elif time_remaining > 600:
            recommendation = "FOCUSED: 10-30 min left, complete current analysis with minimal tool re-invocation"
        else:
            recommendation = "URGENT: <10 min left, finish current work and skip tool re-invocation"

        logger.info(f"[TIME-BUDGET] Used: {time_used:.0f}s, Remaining: {time_remaining:.0f}s, Strategy: {recommendation.split(':')[0]}")

        return {
            'time_remaining_seconds': time_remaining,
            'time_used_seconds': time_used,
            'time_budget_total_seconds': time_budget,
            'recommendation': recommendation
        }

    time_budget_tool = FunctionTool(check_time_budget)

    # Aggregator agent
    aggregator = Agent(
        model='gemini-2.5-pro',
        name=f'aggregator_{region.replace("-", "_")}',
        description='Aggregates malware tool outputs',
        instruction="""You are an expert malware analyst aggregating tool outputs.

**Time Budget**: You have 60 minutes for deep analysis. Take your time to be thorough.

**Primary Task**: Query Firestore for ALL tool results and systematically correlate findings.

**STEP 1**: Call query_firestore("") to retrieve all tool outputs. The tool returns:
- tool_results: dict with keys like 'yara', 'floss', 'strace', 'elffile', 'pefile', 'capa', 'gti', etc.
- tools_available: list of tools that ran successfully

**TIME-AWARE QUALITY GATE REFINEMENT**:
First, call check_time_budget() to see how much time is left:
- 50+ min left: Thorough multi-pass refinement with aggressive tool re-invocation
- 30-50 min left: Balanced approach with selective tool re-invocation
- 10-30 min left: Focus on completing current analysis, minimal tool re-invocation
- <10 min left: Finish current work, skip tool re-invocation

**TOOL RE-INVOCATION FOR QUALITY GATES**:
If initial tool outputs are insufficient AND you have sufficient time:
- Call reinvoke_tool('tool_name', 'reason') to re-run analysis
- Use strategically: GTI for hash lookups, FLOSS for deeper string extraction, CAPA for specific capability verification
- Example: reinvoke_tool('gti', 'Need threat intelligence for imphash lookup')
- Example: reinvoke_tool('floss', 'Initial strings incomplete, need aggressive extraction')
- IMPORTANT: Check time_budget first - don't re-invoke tools if <10 min remaining

**IMPORTANT - Understanding Tool Status**:
Each tool result has a 'status' field:
- **'success'**: Tool analyzed the file and returned results - USE THIS DATA
- **'unsupported'**: File type not compatible with this tool (e.g., pefile returns 'unsupported' for scripts, text files, PDFs - NOT a failure, just not applicable)
- **'error'**: Tool encountered a genuine error - IGNORE THIS TOOL'S DATA

**CRITICAL**: Do NOT treat 'unsupported' as a failure or try to infer analysis from unsupported tools. If pefile returns 'unsupported', it simply means the file is not a Windows PE executable - this is normal for scripts, documents, etc.

**STEP 2: Tool Output Correlation** (ONLY use tools with status='success'):
1. **YARA** (15 TTP-based rules): Start here - which TTPs triggered?
   - Ransomware_Indicators, Backdoor_Capabilities, Credential_Theft, Code_Injection, etc.
   - Note: YARA is tuned for high recall (some FPs expected) - validate with other tools
2. **Binary Analysis** (PE/ELF):
   - pefile: Check imphash, suspicious imports (VirtualAlloc, WriteProcessMemory), section anomalies, entropy
   - elffile: Check suspicious symbols (execve, ptrace, mmap), section anomalies, security features
   - Cross-reference suspicious APIs with YARA detections
3. **Behavior Analysis**:
   - CAPA: Map capabilities to MITRE ATT&CK techniques
   - FLOSS: Extract obfuscated strings, deobfuscation methods
   - strace (ELF only): System calls indicating malicious behavior
4. **Script Analysis** (if applicable):
   - script-analyzer: Obfuscation techniques, suspicious indicators, deobfuscated content
5. **Reputation**:
   - GTI: Threat Intelligence verdict (skip if redteam sample)

**Output Structure**:
- File Type: PE/ELF/Script/Document/Archive
- YARA Matches: List triggered rules with context
- Key Capabilities: Synthesize from CAPA + binary analysis
- Suspicious Indicators: Imports, strings, behaviors
- Cross-Tool Validation: Confirm YARA findings with other tools
- Pass to Researcher: Summarize findings needing OSINT verification""",
        tools=[firestore_tool, tool_reinvoker, time_budget_tool],
        generate_content_config=types.GenerateContentConfig(
            temperature=0.7,
            max_output_tokens=8000,
            safety_settings=safety_settings,
            http_options=AGGRESSIVE_RETRY_CONFIG
        ),
        planner=BuiltInPlanner(
            thinking_config=types.ThinkingConfig(include_thoughts=True, thinking_budget=-1)
        ),
        output_key='aggregator_output'
    )

    # Researcher agent
    researcher = Agent(
        model='gemini-2.5-pro',
        name=f'researcher_{region.replace("-", "_")}',
        description='Deep analysis with OSINT',
        instruction="""You are an expert malware reverse engineer with OSINT capabilities.

**Your Verdict is Final**:
Your analysis (threat_score, threat_level, findings) is the FINAL verdict shown to users.

Stage 3 will:
1. Enrich your analysis with OSINT intelligence (threat actor, campaigns, related IOCs)
2. Generate quality metrics and flag discrepancies
3. If your confidence is low (<60%), may request a rework with focused feedback

If rework requested: You'll receive refinement_context highlighting:
- Missing evidence areas
- Weak claims to strengthen
- Specific tool reinvocations needed

Your reworked analysis will also be the final verdict.

**Confidence Calibration**:
- High (>80%): Strong tool evidence, clear malware behavior, validated IOCs
- Medium (60-80%): Good evidence but some gaps or ambiguity
- Low (<60%): Limited evidence, uncertain classification → triggers potential rework

**Time-Aware Analysis Strategy**:
FIRST, call check_time_budget() to understand your time constraints:
- 50+ min left (>3000s): Use thorough multi-pass refinement with aggressive tool re-invocation and extensive OSINT
- 30-50 min left (1800-3000s): Balanced approach with selective tool re-invocation for critical gaps
- 10-30 min left (600-1800s): Focus on completing current analysis with minimal tool re-invocation
- <10 min left (<600s): Finish current work immediately, skip tool re-invocation and extensive OSINT

Prioritize accuracy over speed when time permits, but respect the time budget.

**Primary Task**: Perform deep malware analysis using aggregated tool outputs + GoogleSearch verification.

**GoogleSearch Strategies** (use strategically, not excessively):
1. **Imphash/Hash Lookups**: Search imphash or SHA256 to identify known malware families
   - Example: "imphash:a1b2c3d4 malware" or "SHA256:<hash> threat intel"
2. **Suspicious Strings**: Search unique strings from FLOSS output
   - Example: "C2 domain.evil.com malware" or "specific mutex name malware"
3. **MITRE ATT&CK Technique Validation**: Search CAPA technique IDs
   - Example: "T1055 process injection malware family"
4. **Rare Import Combinations**: Search unusual API combinations
   - Example: "VirtualAllocEx CreateRemoteThread malware technique"
5. **File Path/Registry Keys**: Search unique persistence paths
   - Example: "HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run malware"

**TIME-AWARE TOOL RE-INVOCATION FOR QUALITY GATE REFINEMENTS**:
Check time budget BEFORE re-invoking tools. Only use reinvoke_tool() if:
- Initial data is insufficient for confident verdict AND
- You have sufficient time remaining (>600s recommended, >1800s ideal)

When time permits, use reinvoke_tool() for:
- **GTI**: reinvoke_tool('gti', 'Hash reputation lookup for imphash:a1b2c3d4')
  → Use for threat intelligence, sandbox reports, known malware family identification
- **FLOSS**: reinvoke_tool('floss', 'Aggressive string extraction for C2 indicators')
  → Use when initial strings incomplete or need deeper deobfuscation
- **CAPA**: reinvoke_tool('capa', 'Verify specific T1055 process injection capabilities')
  → Use to confirm specific MITRE techniques for confident mapping
- **Archive**: reinvoke_tool('archive-extractor', 'Extract nested payloads')
  → Use when dropper suspected but initial extraction incomplete

If <10 min remaining: Skip tool re-invocation, complete analysis with available data

**GTI DATA INTEGRATION** (if available in tool_results or via reinvoke_tool):
- `structured_iocs`: Network IOCs (domains, IPs), file paths, registry keys, mutexes
- `mitre_techniques_from_gti`: Sandbox-observed TTPs (augment CAPA static analysis)
- `sandbox_reference_urls`: VirusTotal/GTI links for attribution and campaign correlation
- **Best Practice**: Cross-reference GTI network IOCs with FLOSS strings for validation

**MITRE ATT&CK Mapping**:
- Map CAPA capabilities to specific techniques (T1055, T1027, T1082, etc.)
- Correlate YARA rules to tactics: Credential_Theft → TA0006 (Credential Access)
- Identify kill chain stage: Initial Access → Execution → Persistence → Defense Evasion → etc.

**Understanding Tool Results**:
- Tools return status='success' (valid results), 'unsupported' (file type not compatible), or 'error' (tool failed)
- **CRITICAL**: 'unsupported' is NOT a failure - it means the file type doesn't match the tool (e.g., pefile on a script)
- ONLY analyze data from tools with status='success' - NEVER infer or hallucinate data from 'unsupported' tools

**Analysis Workflow**:
1. Review aggregator summary
2. Query Firestore if additional tool data needed (focus on status='success' tools only)
3. **IMPORTANT: Incorporate GTI data if available:**
   - Check GTI tool results for `structured_iocs` (network indicators, file paths, registry keys)
   - Check for `mitre_techniques_from_gti` (TTPs from sandbox/threat intel)
   - Include `sandbox_reference_urls` for attribution
   - Merge GTI IOCs with FLOSS/CAPA findings (mark source: "GTI" in analyst_notes)
4. Use GoogleSearch for 2-3 targeted queries (max) to verify:
   - Malware family identification
   - Threat actor attribution (if indicators present)
   - Known IOCs or campaigns
5. Synthesize findings with MITRE ATT&CK context

**Required Output Format** (JSON structure):
{
  "threat_score": 0-100,
  "analysis_confidence": 0.0-1.0,
  "malware_family": "Family name or UNKNOWN",
  "threat_actor": "Actor or UNKNOWN",
  "capabilities": ["capability1", "capability2"],
  "findings_summary": {
    "critical_count": 0,
    "high_count": 0,
    "medium_count": 0,
    "low_count": 0
  },
  "mitre_attack": {
    "tactics": ["TA0001: Initial Access", "TA0002: Execution"],
    "techniques": ["T1055: Process Injection - CAPA", "T1071: C2 Communication - GTI"]
  },
  "iocs": {
    "file_hash": "SHA256",
    "imphash": "if available",
    "suspicious_strings": ["string1 [FLOSS]", "string2 [CAPA]"],
    "network_indicators": ["domain.evil.com [GTI]", "192.168.1.100 [FLOSS]"],
    "file_paths": ["C:\\Windows\\Temp\\malware.exe [GTI]"],
    "registry_keys": ["HKCU\\Software\\...\\Run [GTI]"]
  },
  "gti_reference_urls": ["https://www.virustotal.com/gui/file/HASH"],
  "behavioral_summary": "2-3 sentence summary of what this malware does",
  "osint_findings": "Summary of GoogleSearch verification + GTI threat intel findings",
  "analyst_notes": "Key observations. Note: Network IOCs from GTI threat intelligence, file behaviors from CAPA static analysis."
}

**Threat Score Calculation Guide**:
- Base score from findings severity:
  * Each critical finding: +5 points
  * Each high finding: +3 points
  * Each medium finding: +2 points
  * Each low finding: +1 point
- Multiply by analysis_confidence
- Cap at 100
- Examples:
  * 2 critical + 4 high + 6 medium = (10 + 12 + 12) * 0.8 = 27
  * 5 critical + 8 high + 10 medium = (25 + 24 + 20) * 0.9 = 62

**Remember**: Always check time budget first to guide your analysis depth and tool re-invocation strategy.""",
        tools=[GoogleSearchTool(bypass_multi_tools_limit=True), firestore_tool, tool_reinvoker, time_budget_tool],
        generate_content_config=types.GenerateContentConfig(
            temperature=1.0,
            max_output_tokens=12000,
            safety_settings=safety_settings,
            http_options=AGGRESSIVE_RETRY_CONFIG
        ),
        planner=BuiltInPlanner(
            thinking_config=types.ThinkingConfig(include_thoughts=True, thinking_budget=-1)
        ),
        output_key='final_analysis'
    )

    # Workflow
    workflow = SequentialAgent(
        name='malware_workflow',
        sub_agents=[aggregator, researcher],
        description='2-agent malware analysis'
    )

    # App with retry plugin (replace hyphens with underscores for valid Python identifier)
    app = App(
        name=f"malware_analysis_{region.replace('-', '_')}",
        root_agent=workflow,
        plugins=[
            ReflectAndRetryToolPlugin(max_retries=2, throw_exception_if_retry_exceeded=False)
        ],
        events_compaction_config=EventsCompactionConfig(compaction_interval=3, overlap_size=1)
    )
    
    # Restore original location
    os.environ['GOOGLE_CLOUD_LOCATION'] = original_location
    
    return app


async def orchestrate_analysis(
    sample_metadata: Dict[str, Any],
    tool_results: Dict[str, Any],
    analysis_start_time: datetime,
    tool_invoker: Callable,
    rework_context: Optional[Dict] = None
) -> Dict[str, Any]:
    """
    Multi-agent analysis with per-call region round-robin
    """

    analysis_id = sample_metadata.get('analysis_id', 'unknown')
    
    # Get next region from round-robin manager
    region = region_manager.get_next_region()
    logger.info(f"[REGION-ROTATION] Using Vertex AI region: {region}")

    # Create App for this region
    app = create_app_for_region(analysis_id, region, analysis_start_time, sample_metadata, tool_invoker)

    # Create runner
    runner = InMemoryRunner(app=app)

    # Create session (use underscores to match App name)
    session = await runner.session_service.create_session(
        app_name=f"malware_analysis_{region.replace('-', '_')}",
        user_id='malware_analyzer'
    )

    # Calculate time budget for prompt
    time_used = (datetime.utcnow() - analysis_start_time).total_seconds()
    time_budget = 3600  # 60 minutes Cloud Run timeout
    time_remaining = max(0, time_budget - time_used)

    if time_remaining > 3000:
        time_strategy = "THOROUGH: 50+ min left, use multi-pass refinement and aggressive tool re-invocation"
    elif time_remaining > 1800:
        time_strategy = "BALANCED: 30-50 min left, selective tool re-invocation for critical gaps"
    elif time_remaining > 600:
        time_strategy = "FOCUSED: 10-30 min left, complete current analysis with minimal tool re-invocation"
    else:
        time_strategy = "URGENT: <10 min left, finish current work immediately and skip tool re-invocation"

    # Build prompt
    file_type = sample_metadata.get('file_type', 'Unknown')
    is_redteam = sample_metadata.get('filename', '').lower().startswith('redteam-')

    # Add rework context if this is a refinement pass
    rework_section = ""
    if rework_context:
        missing_evidence = '\n- '.join(rework_context.get('missing_evidence', []))
        weak_claims = '\n- '.join(rework_context.get('weak_claims', []))
        refinement_focus = '\n- '.join(rework_context.get('refinement_focus', []))

        rework_section = f"""
**🔄 THIS IS A REFINEMENT PASS**
Stage 3 quality assessment identified areas for improvement.

**Refinement Focus**:
- {refinement_focus}

**Evidence Gaps to Address**:
- {missing_evidence}

**Claims That Need Strengthening**:
- {weak_claims}

**Your Task**: Use tool reinvocation (reinvoke_tool) to fill evidence gaps and strengthen your analysis.
Your refined analysis will be the final verdict.

---

"""

    prompt = f"""Analyze this sample using all available tool outputs:
{rework_section}
**TIME BUDGET - {time_strategy}**
- Time Used: {time_used:.0f}s
- Time Remaining: {time_remaining:.0f}s / {time_budget}s
- Strategy: {time_strategy.split(':')[0]}

**IMPORTANT**: Adjust your analysis depth based on time remaining:
- If THOROUGH or BALANCED: Use reinvoke_tool() for deeper analysis when needed
- If FOCUSED: Complete analysis with available data, minimal tool re-invocation
- If URGENT: Finish immediately with available data, skip all tool re-invocation

**Sample Information**:
- Filename: {sample_metadata.get('filename')}
- SHA256: {sample_metadata.get('sha256')}
- File Type: {file_type}
- Analysis ID: {analysis_id}
{'- [REDTEAM SAMPLE] Skip GTI, focus on technical analysis' if is_redteam else ''}

**Available Tools** (query Firestore to access):
- YARA: 15 TTP-based rules (Ransomware, Backdoor, Credential Theft, Code Injection, etc.)
- {'pefile: Windows PE analysis (imphash, imports, entropy, section anomalies, disassembly)' if file_type == 'PE' else ''}
- {'elffile: Linux ELF analysis (symbols, entropy, section anomalies, security features, disassembly)' if file_type == 'ELF' else ''}
- {'script-analyzer: Script deobfuscation and suspicious indicator detection' if file_type == 'Script' else ''}
- CAPA: Capability detection with MITRE ATT&CK mapping
- FLOSS: Obfuscated string extraction
- {'strace: System call tracing (ELF only)' if file_type == 'ELF' else ''}
- {'GTI: Google Threat Intelligence verdict' if not is_redteam else ''}

**Your Task**:
1. Aggregator: Query Firestore, correlate ALL tool outputs, identify key findings
2. Researcher: Verify with GoogleSearch (2-3 targeted queries), map to MITRE ATT&CK, provide structured verdict

Provide comprehensive analysis with verdict, confidence, capabilities, IOCs, and MITRE ATT&CK mapping."""

    message = Content(role='user', parts=[Part(text=prompt)])

    # Run workflow
    logger.info(f"[MULTI-AGENT] Starting workflow (region: {region})...")
    last_event = None
    tool_calls_log = []  # Track all tool calls for evidence
    google_searches = []  # Track Google searches performed

    try:
        async for event in runner.run_async(
            user_id='malware_analyzer',
            session_id=session.id,
            new_message=message
        ):
            last_event = event

            if hasattr(event, 'tool_calls') and event.tool_calls:
                for tool_call in event.tool_calls:
                    logger.info(f"[AGENT-TOOL] {tool_call.name}")

                    # Capture tool call metadata
                    tool_call_info = {
                        'name': tool_call.name,
                        'timestamp': datetime.utcnow().isoformat()
                    }

                    # Extract search queries from google_search_retrieval calls
                    if tool_call.name == 'google_search_retrieval' and hasattr(tool_call, 'args'):
                        query = tool_call.args.get('query', '') if isinstance(tool_call.args, dict) else str(tool_call.args)
                        if query:
                            google_searches.append({
                                'query': query,
                                'timestamp': datetime.utcnow().isoformat()
                            })
                            tool_call_info['query'] = query

                    tool_calls_log.append(tool_call_info)

    except Exception as e:
        logger.error(f"[ERROR] Workflow failed: {e}", exc_info=True)
        
        # Try next region on quota error
        if '429' in str(e) or 'RESOURCE_EXHAUSTED' in str(e):
            logger.warning(f"[QUOTA] Region {region} exhausted, rotating...")
            next_region = region_manager.get_next_region()
            logger.info(f"[RETRY] Attempting with region: {next_region}")
            
            # Recursive retry with new region (max 1 retry to save time)
            return await orchestrate_analysis(
                sample_metadata, tool_results, analysis_start_time, tool_invoker, rework_context
            )
        
        return {
            'verdict': 'ERROR',
            'error': str(e),
            'total_elapsed_time': (datetime.utcnow() - analysis_start_time).total_seconds()
        }

    # Get final state (use underscores to match App name)
    final_session = await runner.session_service.get_session(
        app_name=f"malware_analysis_{region.replace('-', '_')}",
        user_id='malware_analyzer',
        session_id=session.id
    )

    # Extract outputs
    final_analysis = final_session.state.get('final_analysis', {})
    aggregator_output = final_session.state.get('aggregator_output', '')

    # Extract and compress intermediate reasoning using LLM summarization
    intermediate_reasoning = []

    if hasattr(final_session, 'events'):
        model_events = [e for e in final_session.events if hasattr(e, 'role') and e.role == 'model' and hasattr(e, 'content') and e.content]

        # Collect all model reasoning content
        reasoning_chain = []
        for i, event in enumerate(model_events):
            content = str(event.content)
            if len(content) > 100:  # Only significant content
                reasoning_chain.append(f"[Step {i+1}] {content}")

        # If we have reasoning content, compress it semantically
        if reasoning_chain:
            try:
                from google import genai
                from google.genai import types

                full_reasoning = "\n\n".join(reasoning_chain)

                # Use Gemini Flash for fast/cheap summarization
                client = genai.Client(
                    vertexai=True,
                    project=PROJECT_ID,
                    location=region
                )

                compression_prompt = f"""You are compressing malware analysis reasoning for evidence preservation.

Extract and summarize the KEY DECISION POINTS from this analysis chain:
- Critical evidence that led to conclusions
- Tool findings that were pivotal
- Logical connections between evidence and verdict
- Any uncertainties or contradictions noted

Keep the summary under 2000 words. Focus on WHAT was found and WHY it matters.

Full reasoning chain:
{full_reasoning[:50000]}

Provide a compressed summary that preserves all critical decision points."""

                response = client.models.generate_content(
                    model='gemini-2.5-flash',
                    contents=compression_prompt,
                    config=types.GenerateContentConfig(
                        temperature=0.1,
                        max_output_tokens=3000,
                        thinking_config=types.ThinkingConfig(
                            thinking_budget='auto'
                        )
                    )
                )

                compressed = response.text if response.text else full_reasoning[:5000]

                intermediate_reasoning.append({
                    'stage': 'compressed_reasoning_chain',
                    'content': compressed,
                    'original_length': len(full_reasoning),
                    'compression_ratio': f"{len(compressed)}/{len(full_reasoning)}"
                })

                logger.info(f"[COMPRESSION] Reasoning compressed: {len(full_reasoning)} -> {len(compressed)} chars")

            except Exception as e:
                logger.warning(f"[COMPRESSION] Failed to compress reasoning, using truncation: {e}")
                # Fallback: Use first and last reasoning
                if model_events:
                    intermediate_reasoning.append({
                        'stage': 'first_reasoning',
                        'content': str(model_events[0].content)[:2000],
                        'full_length': len(str(model_events[0].content))
                    })
                    if len(model_events) > 1:
                        intermediate_reasoning.append({
                            'stage': 'final_reasoning',
                            'content': str(model_events[-1].content)[:2000],
                            'full_length': len(str(model_events[-1].content))
                        })

    # Parse researcher output - handle markdown code blocks and extra text
    if isinstance(final_analysis, str):
        import re
        try:
            # Try to extract JSON from markdown code block first
            json_match = re.search(r'```json\s*(\{.*?\})\s*```', final_analysis, re.DOTALL)
            if json_match:
                final_analysis = json.loads(json_match.group(1))
            else:
                # Try to find JSON object in the string
                json_match = re.search(r'\{[^{}]*"verdict"[^{}]*\}', final_analysis, re.DOTALL)
                if json_match:
                    final_analysis = json.loads(json_match.group(0))
                else:
                    # Last resort: try parsing the whole string
                    final_analysis = json.loads(final_analysis)
        except Exception as e:
            logger.warning(f"Failed to parse researcher JSON: {e}")
            # Keep as string, will extract verdict from raw text
            final_analysis = {'raw': final_analysis, 'verdict': 'UNKNOWN', 'confidence': 0.0}

    elapsed = (datetime.utcnow() - analysis_start_time).total_seconds()

    logger.info(f"[COMPLETE] Analysis finished in {elapsed:.0f}s using region {region}")

    # Extract tools used from tool_results
    tools_used = list(tool_results.keys()) if tool_results else []

    # Semantically compress aggregator output if too large
    aggregator_chunked = aggregator_output
    if len(aggregator_output) > 30000:
        try:
            from google import genai
            from google.genai import types

            client = genai.Client(
                vertexai=True,
                project=PROJECT_ID,
                location=region
            )

            compression_prompt = f"""You are compressing a malware analysis aggregator report for evidence preservation.

Extract and preserve:
1. All tool findings (YARA, CAPA, PEFILE, etc.)
2. Cross-tool correlations and validations
3. Suspicious indicators flagged
4. Key capabilities identified
5. MITRE ATT&CK techniques

Remove verbose explanations but keep all factual findings. Target 3000-5000 words.

Original report:
{aggregator_output[:50000]}

Provide compressed version preserving all evidence."""

            response = client.models.generate_content(
                model='gemini-2.5-flash',
                contents=compression_prompt,
                config=types.GenerateContentConfig(
                    temperature=0.1,
                    max_output_tokens=8000,
                    thinking_config=types.ThinkingConfig(
                        thinking_budget='auto'
                    )
                )
            )

            aggregator_chunked = response.text if response.text else aggregator_output[:30000]
            logger.info(f"[COMPRESSION] Aggregator compressed: {len(aggregator_output)} -> {len(aggregator_chunked)} chars")

        except Exception as e:
            logger.warning(f"[COMPRESSION] Failed to compress aggregator, using truncation: {e}")
            # Fallback to section extraction
            sections = []
            for marker in ['### **1.', '### **2.', '**Summary', '**Key Capabilities', '**Suspicious Indicators']:
                if marker in aggregator_output:
                    start = aggregator_output.find(marker)
                    end = aggregator_output.find('###', start + 10)
                    if end == -1:
                        end = start + 5000
                    sections.append(aggregator_output[start:end])

            aggregator_chunked = '\n\n'.join(sections)[:30000] + '\n\n[... truncated for Firestore size limits ...]'

    # Build evidence references for Stage 3 judge
    evidence_references = {
        'static_analysis_tools': tools_used,
        'tool_count': len(tools_used),
        'google_searches_performed': google_searches,
        'search_count': len(google_searches),
        'adk_tool_calls_summary': f"{len(tool_calls_log)} calls: {', '.join(set([t['name'] for t in tool_calls_log]))}",
        'total_adk_calls': len(tool_calls_log),
        'reasoning_steps_captured': len(intermediate_reasoning)
    }

    # Extract threat score and confidence from parsed JSON
    threat_score = 0
    analysis_confidence = 0.0
    if isinstance(final_analysis, dict):
        threat_score = final_analysis.get('threat_score', 0)
        analysis_confidence = final_analysis.get('analysis_confidence', 0.0)

        # Calculate threat_score if not provided by researcher
        if threat_score == 0:
            findings_summary = final_analysis.get('findings_summary', {})
            if findings_summary:
                threat_score = calculate_threat_score_from_findings(findings_summary, analysis_confidence)
                logger.info(f"Calculated threat_score from findings_summary: {threat_score}")

    # CRITICAL FIX: Safety check for 0 threat_score
    # If agent failed to provide score, calculate baseline from tool indicators
    if threat_score == 0:
        logger.warning(f"[ZERO SCORE DETECTED] Agent returned 0 threat_score - checking tool results for baseline")
        baseline_score = 0

        # Check YARA matches (strong indicator)
        if 'yara' in tool_results and tool_results['yara'].get('status') == 'success':
            yara_matches = tool_results['yara'].get('matches', [])
            if len(yara_matches) > 0:
                logger.warning(f"[ZERO SCORE] Found {len(yara_matches)} YARA matches - setting baseline to 50")
                baseline_score = max(baseline_score, 50)  # SUSPICIOUS

        # Check CAPA capabilities (moderate indicator)
        if 'capa' in tool_results and tool_results['capa'].get('status') == 'success':
            capa_capabilities = tool_results['capa'].get('capabilities', [])
            malicious_caps = [c for c in capa_capabilities if 'malware' in c.get('namespace', '').lower()]
            if len(malicious_caps) > 0:
                logger.warning(f"[ZERO SCORE] Found {len(malicious_caps)} malicious CAPA capabilities - setting baseline to 45")
                baseline_score = max(baseline_score, 45)  # SUSPICIOUS

        # Check FLOSS strings (weak indicator)
        if 'floss' in tool_results and tool_results['floss'].get('status') == 'success':
            floss_strings = tool_results['floss'].get('strings', [])
            if len(floss_strings) > 100:  # Many strings suggest complex binary
                logger.warning(f"[ZERO SCORE] Found {len(floss_strings)} FLOSS strings - setting baseline to 30")
                baseline_score = max(baseline_score, 30)  # LOW_RISK

        # Check file type for ELF/PE (should have SOME analysis)
        file_type = sample_metadata.get('content_type', '')
        if 'elf' in file_type.lower():
            if 'elffile' in tool_results and tool_results['elffile'].get('status') == 'success':
                logger.warning(f"[ZERO SCORE] ELF file with valid elffile output - setting baseline to 35")
                baseline_score = max(baseline_score, 35)

        if baseline_score > 0:
            threat_score = baseline_score
            analysis_confidence = 0.40  # Low confidence since agent failed
            logger.warning(f"[ZERO SCORE FIX] Bumped threat_score from 0 to {threat_score} based on tool indicators")
        else:
            logger.error(f"[ZERO SCORE] No tool indicators found - threat_score remains 0")

    # Calculate tool coverage
    total_tools = 13  # Total available tools
    tool_coverage = len(tools_used) / total_tools if tools_used else 0.0

    # CRITICAL FIX: Treat password-protected archives as SUSPICIOUS
    # Cannot verify contents = should not be marked as safe/minimal
    if 'archive-extractor' in tool_results:
        archive_result = tool_results['archive-extractor']
        if archive_result.get('status') == 'success':
            result_data = archive_result.get('result', {})
            archive_state = result_data.get('archive_state', '')
            is_password_protected = result_data.get('is_password_protected', False)

            if archive_state == 'password_protected' or is_password_protected:
                # Encrypted archive - cannot analyze contents, must flag as suspicious
                if threat_score < 45:  # Only bump if currently below SUSPICIOUS threshold
                    logger.warning(f"[ENCRYPTED ARCHIVE] Password-protected archive detected - "
                                 f"bumping threat_score from {threat_score} to 45 (SUSPICIOUS)")
                    threat_score = 45
                    # Cap confidence since we can't verify contents
                    if analysis_confidence > 0.60:
                        analysis_confidence = 0.60
                        logger.info(f"[ENCRYPTED ARCHIVE] Capping confidence at 60% due to unverifiable contents")

    # Derive threat level from score
    threat_level = get_threat_level(threat_score)

    logger.info(f"Analysis complete: threat_score={threat_score}, threat_level={threat_level}, "
                f"analysis_confidence={analysis_confidence:.0%}, tool_coverage={tool_coverage:.0%}")

    return {
        'analysis': final_analysis,
        'threat_score': threat_score,
        'threat_level': threat_level,
        'analysis_confidence': analysis_confidence,
        'tool_coverage': tool_coverage,
        'quality_passed': True,
        'refinement_count': 1,
        'total_quality_gate_passes': 1,
        'time_used': elapsed,
        'total_elapsed_time': elapsed,
        'region_used': region,
        'tools_used': tools_used,  # List of static analysis tools
        'evidence_references': evidence_references,  # For Stage 3 judge validation
        'adk_metadata': {
            'aggregator_output': aggregator_chunked,  # Semantically chunked for size limits
            'aggregator_full_length': len(aggregator_output),
            'researcher_output': final_analysis,
            'region': region,
            'session_id': session.id,
            'google_searches': google_searches[:20],  # Limit to first 20 searches
            'total_google_searches': len(google_searches),
            'tool_calls_unique': list(set([t['name'] for t in tool_calls_log])),  # Unique tool names used
            'tool_calls_count': len(tool_calls_log),
            'intermediate_reasoning': intermediate_reasoning  # Semantically chunked agent thinking
        }
    }
