"""
Single-Agent ADK Analysis
Replaces 3-agent orchestration with single comprehensive analysis call.
Reduces API calls from 6 per analysis to 1.

Following gcphunter patterns for quota resilience and retry handling.
"""
import os
import json
import logging
import time
from datetime import datetime
from typing import Dict, Any
from google import genai
from google.genai import types

logger = logging.getLogger(__name__)

# Note: Arize AX tracing removed - not required for system operation
# All observability via Cloud Logging

# Retry configuration for gemini-2.5-pro (30k RPM quota - aggressive retry with long delays)
# Pattern from gcphunter: 15s, 90s, 90s (capped), 90s, 90s, 90s - gives quota time to reset
AGGRESSIVE_RETRY_CONFIG = types.HttpOptions(
    retry_options=types.HttpRetryOptions(
        initial_delay=15,        # 15s initial delay for quota recovery
        attempts=6,              # 6 total attempts with exponential backoff
        exp_base=6,              # Exponential base (15s, 90s, 90s...)
        max_delay=92,            # Cap at 92s for longer recovery window
        http_status_codes=[429, 500, 503, 504]  # Retry on these errors
    )
)


async def analyze_with_single_agent(
    sample_metadata: Dict[str, Any],
    tool_results: Dict[str, Any],
    analysis_start_time: datetime
) -> Dict[str, Any]:
    """
    Single comprehensive agent that performs complete malware analysis.

    This replaces the 3-agent system (Aggregator → Researcher → Judge) with
    a single ADK instance that calls multiple agentic reasoning processes
    internally while receiving all tool results as context upfront.

    Uses round-robin load balancing across all 9 Vertex AI regions.

    Args:
        sample_metadata: Sample file information (hash, size, name, etc.)
        tool_results: Results from all Cloud Run analysis tools
        analysis_start_time: When analysis began

    Returns:
        Complete analysis report with verdict and recommendations
    """

    print("=== SINGLE-AGENT ANALYSIS START ===")
    print(f"Sample: {sample_metadata.get('sha256', 'unknown')[:16]}...")
    logger.info("=== SINGLE-AGENT ANALYSIS START ===")
    logger.info(f"Sample: {sample_metadata.get('sha256', 'unknown')[:16]}...")

    # Extract tool results with defaults
    yara_results = tool_results.get('yara', {})
    pefile_results = tool_results.get('pefile', {})
    capa_results = tool_results.get('capa', {})
    floss_results = tool_results.get('floss', {})
    strace_results = tool_results.get('strace', {})

    # Build comprehensive context prompt
    prompt = f"""You are an expert malware analyst performing comprehensive threat assessment.

=== SAMPLE METADATA ===
{json.dumps(sample_metadata, indent=2)}

=== YARA DETECTION RESULTS ===
{json.dumps(yara_results, indent=2)}

=== PE FILE ANALYSIS ===
{json.dumps(pefile_results, indent=2)}

=== CAPA CAPABILITIES ===
{json.dumps(capa_results, indent=2)}

=== FLOSS STRING ANALYSIS ===
{json.dumps(floss_results, indent=2)}

=== STRACE BEHAVIOR ===
{json.dumps(strace_results, indent=2)}

=== ANALYSIS INSTRUCTIONS ===

You have Google Search available - USE IT extensively for OSINT research:
- Verify any suspicious IPs, domains, or file hashes found in tool outputs
- Research identified malware families or packer signatures
- Cross-reference MITRE ATT&CK techniques
- Search for public analysis reports or threat intelligence
- Validate IOCs against known threat databases

Perform a comprehensive malware analysis following these steps:

1. AGGREGATION PHASE:
   - Correlate findings across all tool results
   - Identify key indicators of compromise (IOCs)
   - Map observed behaviors to MITRE ATT&CK tactics
   - Note any conflicting or suspicious patterns
   - Use Google Search to verify any suspicious indicators

2. RESEARCH PHASE:
   - Deep dive into critical capabilities (network, persistence, evasion)
   - Analyze string artifacts for C2 infrastructure or targeted organizations
   - Assess code complexity and sophistication level
   - Identify known malware families or variants
   - Use Google Search to research malware families, packers, and threat actors

3. JUDGMENT PHASE:
   - Determine threat level: BENIGN, SUSPICIOUS, MALICIOUS, CRITICAL
   - Assign confidence score (0.0-1.0)
   - Provide clear verdict rationale based on evidence
   - Generate actionable recommendations

=== REQUIRED OUTPUT FORMAT ===

Return a JSON object with this exact structure:

{{
    "verdict": "BENIGN|SUSPICIOUS|MALICIOUS|CRITICAL",
    "confidence": 0.85,
    "threat_score": 7.5,
    "malware_family": "APT28 / Sofacy" or null,
    "mitre_tactics": ["TA0002", "TA0003", "TA0005"],
    "key_findings": [
        "Reflective DLL injection capability detected",
        "Network communication to known C2 infrastructure",
        "Keylogging and clipboard monitoring functions"
    ],
    "iocs": {{
        "file_hashes": ["sha256:abc123..."],
        "network": ["192.168.1.100:8080", "malicious.example.com"],
        "registry_keys": ["HKLM\\\\Software\\\\Microsoft\\\\Windows\\\\CurrentVersion\\\\Run"],
        "mutexes": ["Global\\\\MalwareMutex"]
    }},
    "recommendations": [
        "Isolate affected systems immediately",
        "Block network indicators at perimeter",
        "Hunt for additional infections using provided IOCs"
    ],
    "analysis_summary": "Detailed technical summary of findings..."
}}

Focus on accuracy and actionable intelligence. Use evidence from tool results to support all claims.
"""

    # Configure for comprehensive analysis with SDK retry handling
    # SDK retries 6 times per region, THEN we rotate to next region
    config = types.GenerateContentConfig(
        temperature=0.3,  # Balanced creativity for threat assessment
        thinking_config=types.ThinkingConfig(
            include_thoughts=True,
            thinking_budget=32768  # Large budget for deep multi-phase analysis
        ),
        response_mime_type='application/json',
        http_options=AGGRESSIVE_RETRY_CONFIG,  # SDK handles retries per region
        tools=[types.Tool(google_search=types.GoogleSearch())]  # Enable Google Search for OSINT
    )

    # LOAD BALANCING: Round-robin across all 9 regions for EVERY call
    # Each region has its own quota pool
    # SDK retries 6 times per region before we move to next region
    from region_manager import region_manager

    max_regions = 9  # global + 8 US regions
    region_attempt = 0
    PROJECT_ID = os.getenv('PROJECT_ID')
    if not PROJECT_ID:
        raise ValueError("PROJECT_ID environment variable is required")

    # Get next region via round-robin (load balancing, not failover)
    current_region = region_manager.get_next_region()
    logger.info(f"[LOAD-BALANCE] Selected region via round-robin: {current_region}")
    print(f"[LOAD-BALANCE] Selected region via round-robin: {current_region}")

    # Create client with round-robin selected region
    client = genai.Client(vertexai=True, project=PROJECT_ID, location=current_region)

    while region_attempt < max_regions:
        print(f"[LOOP-START] Beginning attempt {region_attempt + 1}/{max_regions}")
        print(f"Region attempt {region_attempt + 1}/{max_regions}: {current_region}")
        print(f"Calling Gemini API (SDK will retry 6x if 429 on this region)")
        logger.info(f"[LOOP-START] Beginning attempt {region_attempt + 1}/{max_regions}")
        logger.info(f"Region attempt {region_attempt + 1}/{max_regions}: {current_region}")
        logger.info(f"Calling Gemini API (SDK will retry 6x if 429 on this region)")
        logger.info(f"ThinkingConfig budget: 32768 tokens")

        try:
            # Track API call timing
            print(f"[DEBUG] About to call generate_content on region {current_region}")
            logger.info(f"[DEBUG] About to call generate_content on region {current_region}")

            start_time = time.time()

            response = client.models.generate_content(
                model='gemini-2.5-pro',
                contents=prompt,
                config=config
            )

            elapsed = time.time() - start_time
            print(f"[DEBUG] SDK call completed in {elapsed:.2f}s")
            logger.info(f"[DEBUG] SDK call completed in {elapsed:.2f}s")

            # Check response structure
            print(f"[DEBUG] Response type: {type(response).__name__}")
            print(f"[DEBUG] Response has text: {hasattr(response, 'text')}")
            logger.info(f"[DEBUG] Response type: {type(response).__name__}")
            logger.info(f"[DEBUG] Response has text: {hasattr(response, 'text')}")

            if hasattr(response, 'text'):
                print(f"[DEBUG] Response text length: {len(response.text)}")
                logger.info(f"[DEBUG] Response text length: {len(response.text)}")
            else:
                print(f"[WARNING] Response has no text attribute!")
                logger.warning(f"Response has no text attribute, available: {dir(response)}")

            # Capture thinking/reasoning traces for analyst review
            thinking_traces = []
            if hasattr(response, 'candidates') and response.candidates:
                for candidate in response.candidates:
                    if hasattr(candidate, 'content') and hasattr(candidate.content, 'parts'):
                        for part in candidate.content.parts:
                            # Capture thinking parts (reasoning process)
                            if hasattr(part, 'thought') and part.thought:
                                thinking_traces.append({
                                    'type': 'thought',
                                    'content': part.thought
                                })
                            # Also capture text parts
                            if hasattr(part, 'text'):
                                thinking_traces.append({
                                    'type': 'text',
                                    'content': part.text
                                })

            print(f"[DEBUG] Captured {len(thinking_traces)} thinking/response parts")
            logger.info(f"[DEBUG] Captured {len(thinking_traces)} thinking/response parts")

            # Parse JSON response
            try:
                analysis_report = json.loads(response.text)
                print(f"[DEBUG] Successfully parsed JSON response")
                logger.info(f"[DEBUG] Successfully parsed JSON response")

                # Add thinking traces to report for analyst review
                analysis_report['agent_reasoning'] = {
                    'thinking_traces': thinking_traces,
                    'thinking_parts_captured': len(thinking_traces),
                    'thinking_budget_allocated': 32768
                }
            except json.JSONDecodeError as e:
                print(f"[ERROR] JSON parse failed: {e}")
                logger.error(f"Failed to parse JSON response: {e}")
                logger.error(f"Raw response: {response.text[:500]}...")
                # Return error report
                return {
                    "verdict": "ERROR",
                    "confidence": 0.0,
                    "error": f"JSON parse error: {str(e)}",
                    "raw_response": response.text[:1000]
                }

            # Success! Add metadata and return
            analysis_report['analysis_time_seconds'] = (
                datetime.now() - analysis_start_time
            ).total_seconds()
            analysis_report['api_calls_used'] = 1
            analysis_report['agent_type'] = 'single-agent'
            analysis_report['endpoint'] = current_region
            analysis_report['region_attempts'] = region_attempt + 1

            logger.info(f"Analysis complete: {analysis_report.get('verdict')} "
                       f"(confidence: {analysis_report.get('confidence', 0)}, "
                       f"region: {current_region}, attempts: {region_attempt + 1})")
            logger.info("=== SINGLE-AGENT ANALYSIS COMPLETE ===")

            return analysis_report

        except Exception as e:
            elapsed = time.time() - start_time
            error_str = str(e)
            error_type = type(e).__name__

            print(f"[EXCEPTION] Caught {error_type} after {elapsed:.2f}s: {error_str[:200]}")
            logger.error(f"[EXCEPTION] Caught {error_type} after {elapsed:.2f}s: {error_str}")

            # Try to identify specific Google API exception types
            is_quota_error = False
            try:
                from google.api_core.exceptions import ResourceExhausted, GoogleAPICallError

                if isinstance(e, ResourceExhausted):
                    print(f"[QUOTA] ResourceExhausted exception (SDK exhausted 6 retries)")
                    logger.error(f"[QUOTA] ResourceExhausted: {e}")
                    is_quota_error = True
                elif isinstance(e, GoogleAPICallError):
                    print(f"[QUOTA] GoogleAPICallError: {e}")
                    logger.error(f"[QUOTA] GoogleAPICallError: {e}")
                    # Check if it's a quota error within GoogleAPICallError
                    if '429' in error_str or 'RESOURCE_EXHAUSTED' in error_str:
                        is_quota_error = True
            except ImportError:
                logger.warning("Could not import google.api_core.exceptions")

            # Also check string-based error detection as fallback
            if not is_quota_error and ('429' in error_str or 'RESOURCE_EXHAUSTED' in error_str or 'quota' in error_str.lower()):
                is_quota_error = True

            # Check if it's a quota exhaustion error (SDK already retried 6x on this region)
            if is_quota_error:
                print(f"[QUOTA] Caught quota error on region {current_region}")
                logger.warning(f"[QUOTA] Caught quota error on region {current_region}")
                region_attempt += 1
                print(f"[QUOTA] Incremented region_attempt to {region_attempt}/{max_regions}")
                logger.info(f"[QUOTA] Incremented region_attempt to {region_attempt}/{max_regions}")

                if region_attempt < max_regions:
                    print(f"[QUOTA] Still have regions left ({region_attempt}/{max_regions})")
                    logger.info(f"[QUOTA] Still have regions left ({region_attempt}/{max_regions})")

                    # SDK exhausted retries on this region, try next region
                    try:
                        next_region = region_manager.get_next_region()
                        print(f"[QUOTA] Got next region from manager: {next_region}")
                        logger.info(f"[QUOTA] Got next region from manager: {next_region}")
                    except Exception as rm_error:
                        print(f"[QUOTA] Error getting next region: {rm_error}")
                        logger.error(f"[QUOTA] Error getting next region: {rm_error}")
                        raise

                    print(f"Region {current_region} quota exhausted (after SDK 6x retry)")
                    print(f"Rotating to next region: {next_region}")
                    logger.warning(f"Region {current_region} quota exhausted (after SDK 6x retry)")
                    logger.info(f"Rotating to next region: {next_region}")

                    # Create new client with next region
                    try:
                        print(f"[QUOTA] Creating new client for region {next_region}")
                        logger.info(f"[QUOTA] Creating new client for region {next_region}")
                        client = genai.Client(
                            vertexai=True,
                            project=PROJECT_ID,
                            location=next_region
                        )
                        # Update current_region to reflect the new client's location
                        current_region = next_region
                        print(f"[QUOTA] Successfully created client for {current_region}")
                        logger.info(f"[QUOTA] Successfully created client for {current_region}")
                    except Exception as client_error:
                        print(f"[QUOTA] Error creating client for {next_region}: {client_error}")
                        logger.error(f"[QUOTA] Error creating client for {next_region}: {client_error}")
                        raise

                    print(f"[QUOTA] About to continue loop for region {next_region}")
                    logger.info(f"[QUOTA] About to continue loop for region {next_region}")
                    continue  # Try again with new region
                else:
                    # Exhausted all 9 regions
                    logger.error(f"EXHAUSTED ALL {max_regions} REGIONS (global + 8 regional endpoints)")
                    logger.error(f"Each region was retried 6x by SDK = {max_regions * 6} total attempts")
                    return {
                        "verdict": "ERROR",
                        "confidence": 0.0,
                        "error": f"Quota exhausted across all {max_regions} regions",
                        "regions_tried": max_regions
                    }
            else:
                # Non-quota error, fail immediately
                print(f"[ERROR] Non-quota error ({error_type}): {error_str[:200]}")
                logger.error(f"Non-quota error ({error_type}): {error_str}")
                return {
                    "verdict": "ERROR",
                    "confidence": 0.0,
                    "error": f"API error ({error_type}): {str(e)}",
                    "error_type": error_type,
                    "elapsed_seconds": elapsed
                }

    # Should not reach here
    return {
        "verdict": "ERROR",
        "confidence": 0.0,
        "error": "Unexpected: exhausted region loop"
    }
