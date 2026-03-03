"""
Stage 3: Data-Driven Validation Agent using Google ADK
Validates claims against evidence, assigns confidence scores, implements rework loop
Uses round-robin region rotation for quota resilience
"""
import os
import json
import logging
from datetime import datetime, timedelta
from typing import Dict, Any, Optional
from google.adk.agents.llm_agent import Agent
from google.adk.tools.google_search_tool import GoogleSearchTool
from google.adk.tools import FunctionTool
from google.adk.planners import BuiltInPlanner
from google.genai import types
from pydantic import BaseModel, Field
from typing import List, Literal
from region_manager import region_manager
from hallucination_detector import evaluate_hallucinations

logger = logging.getLogger(__name__)

PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
DATABASE_NAME = os.getenv('FIRESTORE_DATABASE', 'adk-rem-db')

# ADK retry configuration
VALIDATION_RETRY_CONFIG = types.HttpOptions(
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
        threshold=types.HarmBlockThreshold.BLOCK_NONE  # Allow malware analysis
    )
]


# Pydantic schemas for validation output
class ValidatedFinding(BaseModel):
    claim: str
    evidence_sources: List[str]
    confidence: float = Field(ge=0.0, le=1.0)
    severity: Literal['critical', 'high', 'medium', 'low', 'info']


class CaveatedFinding(BaseModel):
    claim: str
    attempted_verification: List[str]
    caveat: str
    original_confidence: float
    adjusted_confidence: float
    confidence_reduction_reason: str


class RejectedClaim(BaseModel):
    claim: str
    reason: str
    searched: List[str]
    found: str


class ValidationReport(BaseModel):
    threat_score: int = Field(ge=0, le=100)
    threat_level: Literal['MINIMAL_RISK', 'LOW_RISK', 'SUSPICIOUS', 'MALICIOUS', 'CRITICAL']
    analysis_confidence: float = Field(ge=0.0, le=1.0)
    analysis_quality: Literal['COMPLETE', 'PARTIAL', 'INCOMPLETE']
    tool_coverage: float = Field(ge=0.0, le=1.0)
    validated_findings: List[ValidatedFinding]
    caveated_findings: List[CaveatedFinding]
    rejected_claims: List[RejectedClaim]
    mitre_tactics: List[str]
    mitre_techniques: List[str]
    iocs: Dict[str, List[str]]
    recommendations: List[str]
    next_steps_for_re: List[str]
    evidence_attribution: Dict[str, str]


def sanitize_firestore_data(data):
    """Convert Firestore timestamps to RFC3339 strings for JSON serialization

    Uses rfc3339() method for DatetimeWithNanoseconds per Google Cloud best practices.
    Reference: https://googleapis.dev/python/google-api-core/latest/helpers.html
    """
    from google.api_core.datetime_helpers import DatetimeWithNanoseconds
    from datetime import datetime

    if data is None:
        return None
    elif isinstance(data, dict):
        return {k: sanitize_firestore_data(v) for k, v in data.items()}
    elif isinstance(data, list):
        return [sanitize_firestore_data(item) for item in data]
    elif isinstance(data, DatetimeWithNanoseconds):
        # Use rfc3339() for Firestore timestamps (RFC3339 format)
        return data.rfc3339()
    elif isinstance(data, datetime):
        # Standard datetime to ISO format
        return data.isoformat()
    else:
        return data


def read_firestore_data(analysis_id: str) -> dict:
    """Read all tool results and agent analysis from Firestore"""
    from google.cloud import firestore

    if ':' in analysis_id:
        collection_name, scan_timestamp = analysis_id.split(':', 1)
    else:
        collection_name = analysis_id
        scan_timestamp = 'scan-unknown'

    db = firestore.Client(project=PROJECT_ID, database=DATABASE_NAME)
    docs = db.collection(collection_name).stream()

    tool_results = {}
    agent_analysis = {}

    for doc in docs:
        doc_data = doc.to_dict()
        doc_id = doc.id

        if doc_id.startswith(scan_timestamp):
            tool_name = doc_id.split('-')[-1]
            if 'adk-multi-agent' in tool_name or 'adk' in tool_name:
                # Sanitize timestamps before storing
                agent_analysis = sanitize_firestore_data(doc_data)
            elif tool_name not in ['metadata', 'summary']:
                # Sanitize timestamps before storing
                tool_results[tool_name] = sanitize_firestore_data(doc_data)

    return {
        'tool_results': tool_results,
        'agent_analysis': agent_analysis,
        'collection_name': collection_name,
        'scan_timestamp': scan_timestamp
    }


def create_validation_app_for_region(
    region: str,
    sample_metadata: Dict[str, Any],
    tool_results: Dict[str, Any],
    agent_analysis: Dict[str, Any]
):
    """
    Create validation App with agents configured for specific Vertex AI region
    Two-agent workflow: OSINT gathering -> JSON formatting

    Args:
        region: Vertex AI region (e.g., 'us-central1', 'global')
        sample_metadata: File metadata
        tool_results: Raw tool outputs
        agent_analysis: Stage 2 analysis to validate

    Returns:
        App configured for region
    """
    # Set region for this App's agents
    original_location = os.environ.get('GOOGLE_CLOUD_LOCATION', 'global')
    os.environ['GOOGLE_CLOUD_LOCATION'] = region

    try:
        # Two-agent workflow: OSINT gathering (with tools) -> JSON formatting (with output_schema)
        # Reference: _examples/adk-gcphunter-1.4.1/gcphunter_agent/agent.py line 310
        # "ADK has bugs that make tools plus output_schema go into infinite loop"
        from google.adk.plugins import ReflectAndRetryToolPlugin
        from google.adk.agents.sequential_agent import SequentialAgent

        # ReflectAndRetryToolPlugin: Retries if output doesn't match schema or tool fails
        reflect_retry = ReflectAndRetryToolPlugin(
            max_retries=3,
            throw_exception_if_retry_exceeded=False
        )

        # AGENT 1: OSINT Evidence Gatherer (with GoogleSearchTool, no output_schema)
        osint_agent = Agent(
            model='gemini-2.5-pro',
            name=f'osint_evidence_gatherer_{region.replace("-", "_")}',
        description='Gathers OSINT validation evidence using Google Search and tool results',
        instruction=f"""You are a malware analysis quality assurance researcher.

**Your Role**: Enrich Stage 2's analysis with OSINT intelligence and flag potential quality issues.

**IMPORTANT**: You are NOT correcting or overriding Stage 2's verdict. Your job is to:
1. Verify findings against external threat intelligence (OSINT)
2. Enrich the report with additional context (campaigns, threat actors, related IOCs)
3. Flag discrepancies or unsupported claims for manual review
4. Generate quality metrics to help identify if Stage 2 needs refinement

Stage 2's verdict is FINAL unless you detect low confidence (<60%) and trigger a rework request.

**Time-Aware OSINT Strategy**:
The user prompt will include time budget information. Adjust your GoogleSearch usage accordingly:
- THOROUGH (30+ min left): Use extensive GoogleSearch for all OSINT claims
- BALANCED (15-30 min left): Selective GoogleSearch for critical claims only
- FOCUSED (5-15 min left): Minimal GoogleSearch, primarily rely on tool evidence
- URGENT (<5 min left): Skip GoogleSearch, validate against tool evidence only

**Evidence Available**:
1. Primary: Raw tool outputs (YARA, Capa, FLOSS, PEfile, strace, GTI)
2. Secondary: Google Search for OSINT verification (time-dependent)

**Sample Metadata**:
{json.dumps(sample_metadata, indent=2)}

**Raw Tool Outputs (PRIMARY EVIDENCE)**:
{json.dumps(tool_results, indent=2)}

**Agent Analysis to Validate**:
{json.dumps(agent_analysis, indent=2)}

**Research Process**:

For each claim in the analysis:
1. Check if DIRECTLY supported by tool outputs (quote exact evidence)
2. Use GoogleSearch to verify IOCs, malware families, threat actors (ONLY if time budget permits)
3. Document evidence strength and sources
4. Note claims that lack evidence

**Quality Standards**:
- Every IOC must be in tool outputs or verified online
- Malware family must have evidence (YARA rules, GTI, or OSINT)
- Capabilities must match Capa/strace findings
- Threat actor attribution requires strong evidence
- Mark unverified claims clearly

**Output Format**:
Write a detailed validation report in natural language covering:
- Validated findings (with evidence sources)
- Caveated findings (with weaknesses noted)
- Rejected claims (with reasons)
- Confidence assessment for each finding
- Severity ratings (critical/high/medium/low/info)
- MITRE ATT&CK mappings found
- IOCs discovered
- Tool coverage statistics
- Overall threat assessment
- **Specific reverse engineering next steps** based on actual findings:
  * If packer detected: Recommend specific unpacker tool and target sections/RVAs
  * If code injection found: Recommend analyzing specific API call sequences and offsets
  * If IOCs found: Recommend investigating specific hashes/domains/IPs
  * If anti-analysis detected: Recommend specific bypass techniques and tools
  * If embedded files: Recommend extraction method and separate analysis
  * Make each recommendation actionable with tool names, file offsets, or specific techniques

This output will be formatted by the next agent into structured JSON.""",
        tools=[GoogleSearchTool(bypass_multi_tools_limit=True)],
        generate_content_config=types.GenerateContentConfig(
            temperature=0.3,
            max_output_tokens=20000,
            safety_settings=safety_settings,
            http_options=VALIDATION_RETRY_CONFIG
        ),
        planner=BuiltInPlanner(
            thinking_config=types.ThinkingConfig(
                include_thoughts=True,
                thinking_budget=6144
            )
        ),
        output_key='osint_validation_findings'
    )

        # AGENT 2: JSON Formatter (with output_schema, no tools)
        # Formats OSINT findings into ValidationReport structure
        formatter_agent = Agent(
            model='gemini-2.5-flash',  # Faster model for formatting
            name=f'validation_formatter_{region.replace("-", "_")}',
    description='Formats OSINT validation findings into structured ValidationReport JSON',
            output_schema=ValidationReport,  # ADK requires output_schema at Agent level
            instruction=f"""You are a JSON formatter for malware analysis validation reports.

**Your Task**: Convert the OSINT validation findings into a structured ValidationReport JSON.

**CRITICAL - Your Role in the System**:
You are generating a QUALITY ASSESSMENT, not the final verdict.

- Your threat_score and threat_level are for COMPARISON with Stage 2's verdict
- Large divergences (>30 points) will flag the sample for manual review
- You are NOT overriding Stage 2's verdict - you're providing a second opinion
- Stage 2's verdict is ALWAYS the final output shown to users
- Your job: Enrich the report with OSINT context and flag quality concerns

**When to trigger rework**:
- If your confidence is <60% AND Stage 2's confidence is <60%
- This will send focused feedback to Stage 2 for a second pass
- The reworked Stage 2 output will still be the final verdict

**Input**: The previous agent's natural language validation report with evidence.

**Output Schema**: ValidationReport with these exact fields:
- threat_score: 0-100 (sum severity points × average confidence)
- threat_level: "MINIMAL_RISK" | "LOW_RISK" | "SUSPICIOUS" | "MALICIOUS" | "CRITICAL"
- analysis_confidence: 0.0-1.0
- analysis_quality: "COMPLETE" | "PARTIAL" | "INCOMPLETE"
- tool_coverage: {len(tool_results)}/13 = {len(tool_results)/13:.2f}
- validated_findings: array of findings with evidence
- caveated_findings: array of findings with weaknesses
- rejected_claims: array of unsupported claims
- mitre_tactics: array of MITRE tactic names
- mitre_techniques: array of MITRE technique IDs
- iocs: object with sha256, md5, sha1, urls, domains, ips, emails
- recommendations: array of actionable recommendations
- next_steps_for_re: array of SPECIFIC reverse engineering tasks based on actual findings:
  * If packer detected: "Unpack using [tool] targeting section [name] at RVA [address]"
  * If capabilities found: "Analyze [API/function] at offset [address] for [behavior]"
  * If IOCs found: "Investigate [hash/domain/IP] on [platform] for threat intel"
  * If anti-analysis: "Bypass [technique] using [tool/method]"
  * If embedded files: "Extract embedded PE at offset [address] using [tool]"
  * Make each step actionable with tools, offsets, hashes, or specific techniques (NOT generic)
- evidence_attribution: object mapping findings to evidence sources

**Threat Score Calculation**:
- Sum severity points from validated findings only:
  * Critical: +5 points each
  * High: +3 points each
  * Medium: +2 points each
  * Low: +1 point each
- Multiply by average confidence of findings
- Cap at 100

**Threat Level Mapping** (derived from score):
- 0-20: MINIMAL_RISK
- 21-40: LOW_RISK
- 41-60: SUSPICIOUS
- 61-80: MALICIOUS
- 81-100: CRITICAL

**CRITICAL**: Return ONLY valid JSON matching the ValidationReport schema. Do not include markdown, explanations, or any text outside the JSON object.""",
            generate_content_config=types.GenerateContentConfig(
                temperature=0.1,  # Very low temp for strict formatting
                max_output_tokens=20000,
                safety_settings=safety_settings,
                http_options=VALIDATION_RETRY_CONFIG,
                response_mime_type="application/json"
            ),
            output_key='validation_report'
        )

        # Sequential workflow: OSINT gathering -> JSON formatting
        validation_workflow = SequentialAgent(
            name=f'validation_workflow_{region.replace("-", "_")}',
            sub_agents=[osint_agent, formatter_agent],
            description='Validate analysis with OSINT then format to JSON'
        )

        # Create App (proper ADK pattern)
        from google.adk.apps.app import App, EventsCompactionConfig

        app = App(
            name=f'validation_app_{region.replace("-", "_")}',
            root_agent=validation_workflow,  # Use sequential workflow as root
            plugins=[reflect_retry],  # Retry on schema validation failure or tool errors
            events_compaction_config=EventsCompactionConfig(
                compaction_interval=3,  # Compress every 3 invocations
                overlap_size=1  # Include last invocation from previous window
            )
        )

        return app

    finally:
        # Restore original region
        os.environ['GOOGLE_CLOUD_LOCATION'] = original_location


async def validate_and_score_analysis(
    analysis_id: str,
    sample_metadata: Dict[str, Any],
    analysis_start_time: datetime,
    is_rework: bool = False
) -> Dict[str, Any]:
    """
    Stage 3: Validate analysis using ADK Agent with GoogleSearch and round-robin region rotation

    Args:
        analysis_id: {collection}:scan-{timestamp}
        sample_metadata: File info
        analysis_start_time: Cloud Run start time
        is_rework: True if validating reworked analysis

    Returns:
        Validated report with confidence scores
    """

    logger.info(f"[STAGE3] Validating analysis: {analysis_id} (rework={is_rework})")

    # Read data from Firestore
    firestore_data = read_firestore_data(analysis_id)
    tool_results = firestore_data['tool_results']
    agent_analysis = firestore_data['agent_analysis']

    logger.info(f"[STAGE3] Loaded {len(tool_results)} tool results for validation")

    # Get next region from round-robin manager
    region = region_manager.get_next_region()
    logger.info(f"[REGION-ROTATION] Stage 3 using Vertex AI region: {region}")

    # Create App for this region
    app = create_validation_app_for_region(region, sample_metadata, tool_results, agent_analysis)

    from google.adk.runners import InMemoryRunner
    from google.genai.types import Content, Part

    runner = InMemoryRunner(app=app)

    # Create session
    session = await runner.session_service.create_session(
        app_name=f'validation_app_{region.replace("-", "_")}',
        user_id='stage3_validator'
    )

    # Calculate time budget for prompt
    time_used = (datetime.utcnow() - analysis_start_time).total_seconds()
    time_budget = 3600  # 60 minutes Cloud Run timeout
    time_remaining = max(0, time_budget - time_used)

    if time_remaining > 1800:
        time_strategy = "THOROUGH: 30+ min left, use extensive GoogleSearch verification"
    elif time_remaining > 900:
        time_strategy = "BALANCED: 15-30 min left, selective GoogleSearch for critical claims"
    elif time_remaining > 300:
        time_strategy = "FOCUSED: 5-15 min left, minimal GoogleSearch, rely on tool evidence"
    else:
        time_strategy = "URGENT: <5 min left, skip GoogleSearch, validate against tool evidence only"

    # Build validation prompt with all data
    prompt = f"""Validate the malware analysis for sample: {sample_metadata.get('sha256', 'unknown')}

**TIME BUDGET - {time_strategy}**
- Time Used: {time_used:.0f}s
- Time Remaining: {time_remaining:.0f}s / {time_budget}s
- OSINT Strategy: {time_strategy.split(':')[0]}

**IMPORTANT**: Adjust GoogleSearch usage based on time:
- If THOROUGH: Use GoogleSearch extensively to verify all OSINT claims
- If BALANCED: Use GoogleSearch selectively for critical claims only
- If FOCUSED: Minimal GoogleSearch, primarily rely on tool evidence
- If URGENT: Skip GoogleSearch entirely, validate against tool evidence only

**Stage 2 Analysis to Validate:**
{json.dumps(agent_analysis, indent=2, default=str)[:5000]}

**Tool Results Available:**
{', '.join(tool_results.keys())}

**Your Task:**
1. Verify each claim from Stage 2 against actual tool evidence
2. Use GoogleSearch to verify OSINT claims
3. Produce ValidationReport with evidence-backed findings only
4. Reject claims that lack evidence
5. Add caveats for uncertain findings

**IMPORTANT**: Output ONLY a valid JSON object matching this schema:
{{
  "threat_score": 0-100,
  "threat_level": "MINIMAL_RISK" | "LOW_RISK" | "SUSPICIOUS" | "MALICIOUS" | "CRITICAL",
  "analysis_confidence": 0.0-1.0,
  "analysis_quality": "COMPLETE" | "PARTIAL" | "INCOMPLETE",
  "tool_coverage": 0.0-1.0,
  "validated_findings": [...],
  "caveated_findings": [...],
  "rejected_claims": [...],
  "mitre_tactics": [...],
  "mitre_techniques": [...],
  "iocs": {{}},
  "recommendations": [...],
  "next_steps_for_re": [...],
  "evidence_attribution": {{}}
}}

**Threat Score Calculation**:
- Sum severity points from validated findings only:
  * Critical: +5 points each
  * High: +3 points each
  * Medium: +2 points each
  * Low: +1 point each
- Multiply by average confidence of findings
- Cap at 100

**Threat Level** (derived from score):
- CRITICAL: 86-100 (APT/ransomware/destructive)
- MALICIOUS: 66-85 (confirmed malware)
- SUSPICIOUS: 46-65 (likely malicious)
- LOW_RISK: 21-45 (weak signals)
- MINIMAL_RISK: 0-20 (clean or insufficient data)

**Analysis Quality**:
- COMPLETE: 85%+ tools ran, or 70%+ with findings
- PARTIAL: 50-70% tools ran
- INCOMPLETE: <50% tools ran

Do not include any explanatory text before or after the JSON."""

    message = Content(role='user', parts=[Part(text=prompt)])

    logger.info(f"[STAGE3] Starting validation workflow (region: {region})...")

    try:
        # Run validation agent
        last_event = None
        async for event in runner.run_async(
            user_id='stage3_validator',
            session_id=session.id,
            new_message=message
        ):
            last_event = event

        logger.info(f"[STAGE3] Validation workflow complete (region: {region})")

        # Get final session state
        final_session = await runner.session_service.get_session(
            app_name=f'validation_app_{region.replace("-", "_")}',
            user_id='stage3_validator',
            session_id=session.id
        )

    except Exception as e:
        # Check if it's a quota error
        error_str = str(e).lower()
        if 'quota' in error_str or 'resource' in error_str or '429' in error_str:
            logger.warning(f"[QUOTA] Region {region} quota exhausted, rotating to next region...")

            # Try one more time with next region
            next_region = region_manager.get_next_region()
            logger.info(f"[RETRY] Attempting Stage 3 with region: {next_region}")

            # Create new App for next region
            app = create_validation_app_for_region(next_region, sample_metadata, tool_results, agent_analysis)
            runner = InMemoryRunner(app=app)

            # Create new session
            session = await runner.session_service.create_session(
                app_name=f'validation_app_{next_region.replace("-", "_")}',
                user_id='stage3_validator'
            )

            # Retry with new region
            last_event = None
            async for event in runner.run_async(
                user_id='stage3_validator',
                session_id=session.id,
                new_message=message
            ):
                last_event = event

            logger.info(f"[STAGE3] Validation complete after retry (region: {next_region})")
            region = next_region  # Update region for logging

            # Get final session state
            final_session = await runner.session_service.get_session(
                app_name=f'validation_app_{next_region.replace("-", "_")}',
                user_id='stage3_validator',
                session_id=session.id
            )
        else:
            # Not a quota error, re-raise
            logger.error(f"[STAGE3] Validation failed with non-quota error: {e}")
            raise

    # Extract validation report from sequential workflow
    # Reference: _examples/adk-gcphunter-1.4.1/gcphunter_agent/agent.py lines 472-473
    # Sequential workflows store outputs in session.state with output_key
    validation_report = None
    agent_response_text = None

    # APPROACH 1 (PRIMARY): Extract from session.state with output_key
    # The formatter_agent has output_key='validation_report'
    if final_session and hasattr(final_session, 'state') and final_session.state:
        try:
            state_value = final_session.state.get('validation_report')
            if state_value:
                # output_schema produces Pydantic model or dict
                if isinstance(state_value, dict):
                    validation_report = state_value
                    logger.info(f"[STAGE3] Extracted ValidationReport from session.state['validation_report'] (dict)")
                elif isinstance(state_value, str):
                    # Try parsing if it's JSON string
                    try:
                        validation_report = json.loads(state_value)
                        logger.info(f"[STAGE3] Parsed JSON from session.state['validation_report'] (string)")
                    except json.JSONDecodeError:
                        agent_response_text = state_value
                        logger.info(f"[STAGE3] Got text from session.state['validation_report'], will parse")
                elif hasattr(state_value, 'model_dump'):
                    # Pydantic model
                    validation_report = state_value.model_dump()
                    logger.info(f"[STAGE3] Extracted ValidationReport from session.state (Pydantic model)")
        except Exception as e:
            logger.warning(f"[STAGE3] Error extracting from session.state: {e}")

    # APPROACH 2 (FALLBACK): Check last_event.content directly
    if not validation_report and not agent_response_text:
        if last_event and hasattr(last_event, 'content') and last_event.content:
            try:
                if hasattr(last_event.content, 'parts'):
                    for part in last_event.content.parts:
                        if hasattr(part, 'text') and part.text:
                            agent_response_text = part.text
                            logger.info(f"[STAGE3] Extracted response from last_event.content ({len(agent_response_text)} chars)")
                            break
                elif isinstance(last_event.content, str):
                    agent_response_text = last_event.content
                    logger.info(f"[STAGE3] Extracted string content from last_event ({len(agent_response_text)} chars)")
            except Exception as e:
                logger.warning(f"[STAGE3] Error accessing last_event.content: {e}")

    # APPROACH 3: Check session.events for content
    if not validation_report and not agent_response_text:
        if hasattr(final_session, 'events') and final_session.events:
            for event in reversed(final_session.events):
                try:
                    if hasattr(event, 'content') and event.content:
                        if hasattr(event.content, 'parts'):
                            for part in event.content.parts:
                                if hasattr(part, 'text') and part.text:
                                    agent_response_text = part.text
                                    logger.info(f"[STAGE3] Extracted from session.events[].content ({len(agent_response_text)} chars)")
                                    break
                        if agent_response_text:
                            break
                except Exception as e:
                    continue

    # APPROACH 4: Try getting from runner's internal events
    if not validation_report and not agent_response_text:
        try:
            # Check if there's a response in the runner's session
            for event in final_session.events:
                if hasattr(event, 'author') and event.author == 'agent':
                    if hasattr(event, 'content'):
                        if isinstance(event.content, str):
                            agent_response_text = event.content
                            logger.info(f"[STAGE3] Extracted from agent event.content string ({len(agent_response_text)} chars)")
                            break
                        elif hasattr(event.content, 'text'):
                            agent_response_text = event.content.text
                            logger.info(f"[STAGE3] Extracted from agent event.content.text ({len(agent_response_text)} chars)")
                            break
        except Exception as e:
            logger.warning(f"[STAGE3] Error in approach 3: {e}")

    # If we got validation_report from session.state, skip JSON parsing
    if validation_report:
        logger.info(f"[STAGE3] Using validation_report from session.state")
        logger.info(f"[STAGE3] Threat: {validation_report.get('threat_level')} ({validation_report.get('threat_score')}/100)")
        logger.info(f"[STAGE3] Quality: {validation_report.get('analysis_quality')}, Confidence: {validation_report.get('analysis_confidence', 0):.2f}")

    # Otherwise parse from agent_response_text
    elif agent_response_text:
        # Parse JSON from response (should be clean JSON due to response_schema + ReflectRetryPlugin)
        logger.info(f"[STAGE3] Parsing response from content ({len(agent_response_text)} chars)")

        # With response_schema, the output should be clean JSON
        try:
            validation_report = json.loads(agent_response_text)
            logger.info(f"[STAGE3] Successfully parsed JSON response")
            logger.info(f"[STAGE3] Threat: {validation_report.get('threat_level')} ({validation_report.get('threat_score')}/100)")
            logger.info(f"[STAGE3] Quality: {validation_report.get('analysis_quality')}, Confidence: {validation_report.get('analysis_confidence', 0):.2f}")

        except json.JSONDecodeError as e:
            logger.error(f"[STAGE3] JSON parse failed despite response_schema: {e}")
            logger.error(f"[STAGE3] Response sample: {agent_response_text[:500]}")

            # Try extracting JSON object if wrapped in markdown
            import re
            json_match = re.search(r'\{.*\}', agent_response_text, re.DOTALL)
            if json_match:
                try:
                    validation_report = json.loads(json_match.group(0))
                    logger.warning(f"[STAGE3] Extracted JSON from markdown wrapper")
                except:
                    logger.error(f"[STAGE3] Failed to parse extracted JSON")
                    validation_report = None
            else:
                validation_report = None

    # No output found at all
    else:
        logger.error(f"[STAGE3] No validation output found after all attempts")
        logger.error(f"[STAGE3] Final session has state: {hasattr(final_session, 'state') if final_session else False}")
        logger.error(f"[STAGE3] Final session events count: {len(final_session.events) if hasattr(final_session, 'events') else 0}")
        if final_session and hasattr(final_session, 'events') and final_session.events and len(final_session.events) > 0:
            logger.error(f"[STAGE3] Last event sample: {type(final_session.events[-1])}")
            logger.error(f"[STAGE3] Last event has content: {hasattr(final_session.events[-1], 'content')}")
        return {
            'threat_score': 0,
            'threat_level': 'MINIMAL_RISK',
            'analysis_confidence': 0.0,
            'analysis_quality': 'INCOMPLETE',
            'error': 'Validation agent produced no output'
        }

    # If JSON parsing completely failed, return error (should be rare with ReflectRetryPlugin)
    if not validation_report:
        logger.error(f"[STAGE3] All parsing attempts failed - ReflectRetryPlugin should have prevented this")
        return {
            'threat_score': 0,
            'threat_level': 'MINIMAL_RISK',
            'analysis_confidence': 0.0,
            'analysis_quality': 'INCOMPLETE',
            'error': 'JSON parsing failed despite output schema enforcement'
        }

    # ========================================================================
    # CRITICAL FIX: Enforce quality criteria programmatically
    # The formatter agent was marking quality as COMPLETE when tool coverage
    # was only 31-46%, violating the defined criteria. We must override
    # the agent's quality assessment to ensure HTML report fallback works.
    # ========================================================================

    tool_coverage = validation_report.get('tool_coverage', 0.0)
    has_findings = len(validation_report.get('validated_findings', [])) > 0
    agent_quality = validation_report.get('analysis_quality', 'INCOMPLETE')

    # Apply criteria strictly:
    # - COMPLETE: 85%+ tools ran, OR 70%+ with validated findings
    # - PARTIAL: 50-70% tools ran
    # - INCOMPLETE: <50% tools ran
    if tool_coverage >= 0.85 or (tool_coverage >= 0.70 and has_findings):
        enforced_quality = 'COMPLETE'
    elif tool_coverage >= 0.50:
        enforced_quality = 'PARTIAL'
    else:
        enforced_quality = 'INCOMPLETE'

    # Override if agent lied about quality
    if agent_quality != enforced_quality:
        logger.warning(f"[STAGE3] OVERRIDING quality assessment: Agent said '{agent_quality}' "
                      f"but tool coverage is {tool_coverage:.0%} → Enforcing '{enforced_quality}'")
        logger.warning(f"[STAGE3] This ensures HTML report generator will correctly fall back to "
                      f"Stage 2 when validation has insufficient evidence")
        validation_report['analysis_quality'] = enforced_quality
    else:
        logger.info(f"[STAGE3] Quality assessment validated: {enforced_quality} (coverage: {tool_coverage:.0%})")

    # ========================================================================

    # ========================================================================
    # HALLUCINATION DETECTION: Pattern + optional LLM-as-a-judge
    # Flags unsupported claims, logical impossibilities, and misinterpretations
    # Runs after Stage 3 completes to validate both Stage 2 and Stage 3 outputs
    # ========================================================================

    # Calculate time remaining for hallucination check
    time_used = (datetime.utcnow() - analysis_start_time).total_seconds()
    time_remaining = max(0, 3600 - time_used)

    # Run hallucination evaluation
    try:
        hallucination_report = evaluate_hallucinations(
            tool_results=tool_results,
            stage2_analysis=agent_analysis,
            stage3_validation=validation_report,
            time_remaining_seconds=int(time_remaining)
        )

        logger.info(f"[HALLUCINATION CHECK] Status: {hallucination_report.status}, "
                   f"Flags: {len(hallucination_report.flags)}, "
                   f"Time: {hallucination_report.evaluation_time_ms}ms, "
                   f"LLM Judge: {'Yes' if hallucination_report.llm_judge_used else 'No (pattern only)'}")

        # Add to validation_report for HTML report
        validation_report['hallucination_check'] = hallucination_report.model_dump()

        # Log critical flags for immediate visibility
        if hallucination_report.status == 'CRITICAL':
            logger.error(f"[HALLUCINATION CHECK] CRITICAL flags detected:")
            for flag in [f for f in hallucination_report.flags if f.severity == 'critical']:
                logger.error(f"  • {flag.type}: {flag.claim[:100]}")
                logger.error(f"    Evidence: {flag.evidence_against[:150]}")
        elif hallucination_report.status == 'FLAGGED':
            logger.warning(f"[HALLUCINATION CHECK] {len(hallucination_report.flags)} potential hallucinations flagged")
            for flag in hallucination_report.flags[:3]:  # Log first 3
                logger.warning(f"  • {flag.severity.upper()} - {flag.type}: {flag.claim[:80]}")

    except Exception as e:
        logger.error(f"[HALLUCINATION CHECK] Failed: {e}", exc_info=True)
        # Don't fail the whole analysis if hallucination check fails
        validation_report['hallucination_check'] = {
            'status': 'ERROR',
            'error': str(e),
            'flags': [],
            'recommendations': ['Hallucination check failed - manual review recommended']
        }

    # ========================================================================

    # Extract key metrics from validated report
    analysis_confidence = validation_report.get('analysis_confidence', 0.0)
    threat_score = validation_report.get('threat_score', 0)
    threat_level = validation_report.get('threat_level', 'MINIMAL_RISK')

    # Calculate elapsed time for Stage 3
    stage3_elapsed = (datetime.utcnow() - analysis_start_time).total_seconds()

    logger.info(f"[COMPLETE] Stage 3 validation finished in {stage3_elapsed:.0f}s using region {region}")
    logger.info(f"[STAGE3] Validation complete: {threat_level} (score: {threat_score}, "
               f"confidence: {analysis_confidence:.2f})")

    # Get thresholds
    threshold_accept = float(os.getenv('CONFIDENCE_THRESHOLD_ACCEPT', '0.7'))
    threshold_rework = float(os.getenv('CONFIDENCE_THRESHOLD_REWORK', '0.6'))

    # Decision point: Should we request Stage 2 rework?
    if analysis_confidence < threshold_rework and not is_rework:
        time_left = 3600 - (datetime.utcnow() - analysis_start_time).total_seconds()

        if time_left > 600:  # At least 10 min left
            logger.warning(f"[STAGE3] Low confidence ({analysis_confidence:.2f}). Requesting Stage 2 rework.")

            # Generate rework context
            rework_context = {
                'confidence_score': analysis_confidence,
                'missing_evidence': [f['claim'] for f in validation_report.get('rejected_claims', [])],
                'weak_claims': [f['claim'] for f in validation_report.get('caveated_findings', [])],
                'refinement_focus': validation_report.get('recommendations', [])[:5]
            }

            # Import and call Stage 2 again
            from agent_orchestration import orchestrate_analysis
            logger.info("[STAGE3] Invoking Stage 2 rework...")

            # Note: tool_invoker needs to be passed from main.py
            # For now, return rework request
            validation_report['rework_requested'] = True
            validation_report['rework_context'] = rework_context
            return validation_report
        else:
            logger.warning("[STAGE3] Insufficient time for rework. Adding heavy caveats.")
            validation_report['caveated_findings'].append({
                'claim': 'Overall analysis quality',
                'caveat': f'Analysis confidence below threshold ({analysis_confidence:.2f}) but insufficient time for rework',
                'confidence_reduction_reason': 'Time constraint prevented rework cycle',
                'original_confidence': analysis_confidence,
                'adjusted_confidence': analysis_confidence
            })

    elif analysis_confidence >= threshold_rework and analysis_confidence < threshold_accept:
        logger.info(f"[STAGE3] Moderate confidence ({analysis_confidence:.2f}). Accepting with caveats.")
        # Caveats already added by validation agent

    else:  # >= threshold_accept
        logger.info(f"[STAGE3] High confidence ({analysis_confidence:.2f}). Analysis validated.")

    # Add region tracking
    validation_report['region_used'] = region

    return validation_report
