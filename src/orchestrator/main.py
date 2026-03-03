"""
ADK REM Analyzer Orchestrator - Cloud Run Service
Multi-agent orchestration with semantic analysis and LLM-as-a-judge
60-minute timeout for deep malware analysis with ADK refinement loops
"""
import os
import json
import logging
import asyncio
import time
from datetime import datetime
from typing import Dict, Any
from flask import Flask, request, jsonify
from google.cloud import storage
import google.auth
from google.auth.transport import requests as google_requests
import google.oauth2.id_token
import re

# Set environment variables for GenAI SDK (following gcphunter pattern)
os.environ['GOOGLE_GENAI_USE_VERTEXAI'] = 'TRUE'
PROJECT_ID_ENV = os.getenv('PROJECT_ID')
if not PROJECT_ID_ENV:
    raise ValueError("PROJECT_ID environment variable is required")
os.environ['GOOGLE_CLOUD_PROJECT'] = PROJECT_ID_ENV
os.environ['GOOGLE_CLOUD_LOCATION'] = 'global'  # Use global endpoint for quota resilience

# Import ADK multi-agent orchestration
from agent_orchestration import orchestrate_analysis
from google import genai

# Analysis Mode: Multi-agent for malware RE expert depth
# Multi-agent provides:
#   - Agent 1 (Aggregator): Semantic correlation of all tool outputs
#   - Agent 2 (Researcher): Deep reverse engineering analysis with GoogleSearch
#   - Agent 3 (Judge): Evidence validation with quality gates
#   - Tool re-invocation if data insufficient
#   - Self-healing and adaptive analysis with time budgets
#   - Stage 3 LLM-as-judge validation with rework loops

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
REGION = os.getenv('REGION')
if not REGION:
    raise ValueError("REGION environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)

# Initialize Flask app
app = Flask(__name__)

# Expected service account for authentication
ORCHESTRATOR_SA = os.getenv('ORCHESTRATOR_SA', f'adk-rem-orchestrator@{PROJECT_ID}.iam.gserviceaccount.com')

def verify_gcp_auth():
    """
    Verify request is authenticated from GCP services using service account
    Only allow:
    - Eventarc triggers (from Compute SA)
    - Internal GCP service calls
    - Requests with valid ID tokens
    """
    # Check for Authorization header
    auth_header = request.headers.get('Authorization', '')

    if not auth_header:
        logger.warning("No Authorization header present")
        return False

    try:
        # Extract token
        if auth_header.startswith('Bearer '):
            id_token = auth_header.split('Bearer ')[1]
        else:
            logger.warning("Invalid Authorization header format")
            return False

        # Verify the ID token
        auth_req = google_requests.Request()
        claims = google.oauth2.id_token.verify_oauth2_token(
            id_token, auth_req
        )

        # Check if the token is from a GCP service account
        email = claims.get('email', '')

        # Allow our runtime SA, Compute SA (for Eventarc), or Eventarc SA
        runtime_sa = f'adk-rem-runtime@{PROJECT_ID}.iam.gserviceaccount.com'
        eventarc_sa_pattern = '@gcp-sa-eventarc.iam.gserviceaccount.com'

        if (email == ORCHESTRATOR_SA or
            email == runtime_sa or
            email.endswith('-compute@developer.gserviceaccount.com') or
            eventarc_sa_pattern in email):
            logger.info(f"Authenticated request from: {email}")
            return True
        else:
            logger.warning(f"Unauthorized service account: {email}")
            return False

    except Exception as e:
        logger.error(f"Authentication failed: {e}")
        return False

# GCS URI validation pattern (security)
GCS_URI_PATTERN = re.compile(r'^gs://[a-z0-9][a-z0-9_-]{2,62}/[^\x00-\x1f]+$')

def validate_gcs_uri(gcs_uri: str) -> tuple:
    """
    Validate and parse GCS URI securely
    Returns: (bucket_name, blob_path) or raises ValueError
    """
    if not gcs_uri or not isinstance(gcs_uri, str):
        raise ValueError("GCS URI must be a non-empty string")

    # Validate format
    if not GCS_URI_PATTERN.match(gcs_uri):
        raise ValueError(f"Invalid GCS URI format: {gcs_uri}")

    # Parse safely
    parts = gcs_uri.split('/', 3)
    if len(parts) < 4:
        raise ValueError("GCS URI must have bucket and path")

    bucket_name = parts[2]
    blob_path = parts[3]

    # Prevent path traversal
    if '../' in blob_path or blob_path.startswith('/'):
        raise ValueError("Path traversal not allowed in GCS URI")

    # Validate bucket name (GCS requirements)
    if not re.match(r'^[a-z0-9][a-z0-9_-]{2,62}$', bucket_name):
        raise ValueError(f"Invalid GCS bucket name: {bucket_name}")

    return bucket_name, blob_path

# Tool service URLs
TOOL_URLS = {
    'yara': os.getenv('YARA_URL'),
    'capa': os.getenv('CAPA_URL'),
    'floss': os.getenv('FLOSS_URL'),
    'pefile': os.getenv('PEFILE_URL'),
    'elffile': os.getenv('ELFFILE_URL'),  # Phase 2A - Linux/Unix binary analysis
    'script-analyzer': os.getenv('SCRIPT_ANALYZER_URL'),  # Phase 2B - Script-based malware
    'strace': os.getenv('STRACE_URL'),
    'gti': os.getenv('GTI_URL'),
    'llm-detector': os.getenv('LLM_DETECTOR_URL'),
    'pdf-analyzer': os.getenv('PDF_ANALYZER_URL'),
    'office-analyzer': os.getenv('OFFICE_ANALYZER_URL'),
    'archive-extractor': os.getenv('ARCHIVE_EXTRACTOR_URL'),
    'firestore-writer': os.getenv('FIRESTORE_WRITER_URL'),
    'html-report-generator': os.getenv('HTML_REPORT_URL') or os.getenv('HTML_REPORT_GENERATOR_URL'),
}


def get_id_token_for_audience(audience: str) -> str:
    """Get identity token for calling Cloud Run services with proper audience"""
    auth_req = google_requests.Request()
    return google.oauth2.id_token.fetch_id_token(auth_req, audience)


def call_tool(tool_name: str, payload: Dict[str, Any]) -> Dict[str, Any]:
    """Call an analysis tool service with proper Cloud Run authentication"""
    import requests

    try:
        url = TOOL_URLS.get(tool_name)
        if not url:
            logger.warning(f"No URL configured for tool: {tool_name}")
            return {'status': 'error', 'error': 'Tool URL not configured'}

        endpoint = f"{url}/analyze"
        logger.info(f"Calling {tool_name} at {endpoint}")

        # Get identity token with the service URL as audience
        id_token = get_id_token_for_audience(url)
        headers = {
            'Authorization': f'Bearer {id_token}',
            'Content-Type': 'application/json'
        }

        response = requests.post(endpoint, json=payload, headers=headers, timeout=300)
        response.raise_for_status()

        result = response.json()
        logger.info(f"{tool_name} completed: {result.get('status')}")
        return result

    except Exception as e:
        logger.error(f"Error calling {tool_name}: {e}")
        return {'status': 'error', 'error': str(e)}


def detect_file_type_from_magic(bucket_name: str, blob_path: str) -> str:
    """Detect file type from magic bytes (first 512 bytes of file)"""
    try:
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        # Download first 512 bytes for magic detection
        header = blob.download_as_bytes(start=0, end=512)

        # PE files (Windows executables)
        if header[:2] == b'MZ':
            return 'PE'

        # ELF files (Linux/Unix executables)
        if header[:4] == b'\x7fELF':
            return 'ELF'

        # PDF files
        if header[:5] == b'%PDF-':
            return 'PDF'

        # ZIP-based files (Office documents, archives)
        if header[:4] == b'PK\x03\x04' or header[:4] == b'PK\x05\x06':
            # Office documents have specific internal structure
            if b'word/' in header or b'xl/' in header or b'ppt/' in header:
                return 'Office'
            return 'Archive'

        # Scripts with shebang
        if header[:2] == b'#!':
            return 'Script'

        # Other archive formats
        if header[:6] == b'Rar!\x1a\x07\x00':  # RAR
            return 'Archive'
        if header[:6] == b'7z\xbc\xaf\x27\x1c':  # 7z
            return 'Archive'
        if header[:2] == b'\x1f\x8b':  # gzip
            return 'Archive'
        if header[:3] == b'BZh':  # bzip2
            return 'Archive'

        return None  # Unknown magic

    except Exception as e:
        logger.warning(f"Magic byte detection failed: {e}")
        return None


def determine_file_type(filename: str, bucket_name: str = None, blob_path: str = None) -> str:
    """Determine file type from magic bytes first, fallback to filename extension"""

    # Try magic byte detection first if GCS info provided
    if bucket_name and blob_path:
        magic_type = detect_file_type_from_magic(bucket_name, blob_path)
        if magic_type:
            logger.info(f"File type detected from magic bytes: {magic_type}")
            return magic_type
        logger.info("Magic byte detection inconclusive, falling back to extension")

    # Fallback to extension-based detection
    filename_lower = filename.lower()

    # Windows executables
    if filename_lower.endswith(('.exe', '.dll', '.sys', '.scr')):
        return 'PE'

    # Linux/Unix executables (ELF) - Phase 2A
    elif filename_lower.endswith(('.so', '.elf', '.ko')):
        return 'ELF'

    # Documents
    elif filename_lower.endswith('.pdf'):
        return 'PDF'
    elif filename_lower.endswith(('.doc', '.docx', '.xls', '.xlsx', '.ppt', '.pptx')):
        return 'Office'

    # Archives
    elif filename_lower.endswith(('.zip', '.7z', '.tar', '.gz', '.rar', '.bz2')):
        return 'Archive'

    else:
        return 'Unknown'


def select_tools_for_file_type(file_type: str, is_redteam: bool) -> list:
    """Select which tools to run based on file type"""
    tools = ['yara']  # YARA works on all file types

    # Windows executables
    if file_type == 'PE':
        tools.extend(['pefile', 'capa', 'floss'])  # Note: strace removed (Linux-only)

    # Linux/Unix executables - Phase 2A
    elif file_type == 'ELF':
        tools.extend(['elffile', 'capa', 'floss', 'strace'])

    # Documents
    elif file_type == 'PDF':
        tools.append('pdf-analyzer')
    elif file_type == 'Office':
        tools.append('office-analyzer')

    # Archives
    elif file_type == 'Archive':
        tools.append('archive-extractor')

    # Scripts (PS, JS, Python, Bash, etc.) - Phase 2B
    elif file_type == 'Script':
        tools.append('script-analyzer')  # Deobfuscation + raw content for LLM analysis

    # GTI for all (unless redteam)
    if not is_redteam:
        tools.append('gti')

    # LLM-detector for all (detects AI-generated malware)
    tools.append('llm-detector')

    return tools


@app.route('/health', methods=['GET'])
def health():
    """Health check endpoint"""
    return jsonify({
        'status': 'healthy',
        'service': 'adk-rem-orchestrator',
        'agent_mode': 'multi-agent',
        'agents': 'aggregator, researcher, judge',
        'stage3_validation': os.getenv('USE_STAGE3_VALIDATION', 'false'),
        'max_refinements': os.getenv('MAX_REFINEMENTS', '6'),
        'tools_configured': sum(1 for url in TOOL_URLS.values() if url)
    }), 200


@app.route('/', methods=['POST'])
def handle_event():
    """
    Main endpoint for Eventarc CloudEvents and manual triggers
    Handles both:
    - CloudEvents from Eventarc (GCS finalize events)
    - Manual HTTP POST requests

    AUTHENTICATION REQUIRED: Only accepts requests from GCP service accounts
    """
    # Verify authentication
    if not verify_gcp_auth():
        logger.error("Unauthorized request rejected")
        return jsonify({'error': 'Unauthorized'}), 401

    # Capture start time IMMEDIATELY for time budgeting
    global_analysis_start = datetime.utcnow()

    try:
        # Get request body
        event_data = request.get_json(silent=True)
        if not event_data:
            logger.error("No request body received")
            return jsonify({'error': 'Request body required'}), 400

        # Check if this is a CloudEvent from Eventarc (GCS object metadata)
        if 'bucket' in event_data and 'name' in event_data and 'kind' in event_data:
            # CloudEvent from Eventarc - GCS object metadata format
            bucket = event_data.get('bucket')
            name = event_data.get('name')
            size = event_data.get('size', '0')

            gcs_uri = f"gs://{bucket}/{name}"
            sample_name = name.split('/')[-1]
            sample_sha256 = sample_name.split('.')[0] if len(sample_name.split('.')[0]) == 64 else ''

            logger.info(f"CloudEvent received: {gcs_uri} (size: {size} bytes)")

            # Call analysis logic (returns tuple: dict, status_code)
            result, status = analyze_sample_internal(gcs_uri, sample_name, sample_sha256, int(size), global_analysis_start)
            return jsonify(result), status

        # Manual HTTP request (direct call)
        elif 'gcs_uri' in event_data:
            gcs_uri = event_data.get('gcs_uri')
            sample_name = event_data.get('sample_name', 'unknown')
            sample_sha256 = event_data.get('sample_sha256', '')
            file_size = event_data.get('file_size', 0)

            logger.info(f"Manual request received: {gcs_uri}")

            # Call analysis logic (returns tuple: dict, status_code)
            result, status = analyze_sample_internal(gcs_uri, sample_name, sample_sha256, file_size, global_analysis_start)
            return jsonify(result), status

        else:
            logger.error(f"Invalid request format. Event keys: {list(event_data.keys())}")
            logger.error(f"Event data: {event_data}")
            return jsonify({
                'error': 'Invalid request format - expected CloudEvent or gcs_uri',
                'received_keys': list(event_data.keys())
            }), 400

    except Exception as e:
        logger.error(f"Request processing failed: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


def analyze_sample_internal(gcs_uri: str, sample_name: str, sample_sha256: str, file_size: int, start_time: datetime = None):
    """
    Internal analysis logic - called by both HTTP and CloudEvent handlers

    Multi-agent malware analysis workflow:
    1. Calculate TRUE SHA256 from binary
    2. Call analysis tools (YARA, CAPA, FLOSS, etc.)
    3. ADK Stage 2: Multi-agent with Firestore access, GoogleSearch, self-healing
    4. ADK Stage 3: LLM-as-judge validation with rework loop
    5. Write final report to Firestore
    """
    # Use provided start time or capture now
    analysis_start_time = start_time if start_time else datetime.utcnow()

    try:
        import hashlib
        import tempfile

        if not gcs_uri:
            return {'error': 'gcs_uri required'}, 400

        logger.info(f"=== STARTING MULTI-AGENT ANALYSIS: {sample_name} ===")

        # Calculate TRUE SHA256 from binary file
        if not sample_sha256:
            logger.info("Calculating SHA256 from binary...")
            bucket_name = gcs_uri.split('/')[2]
            blob_path = '/'.join(gcs_uri.split('/')[3:])
            bucket = storage_client.bucket(bucket_name)
            blob = bucket.blob(blob_path)

            # Download and hash
            with tempfile.NamedTemporaryFile(delete=True) as tmp:
                blob.download_to_filename(tmp.name)
                with open(tmp.name, 'rb') as f:
                    file_bytes = f.read()
                    sample_sha256 = hashlib.sha256(file_bytes).hexdigest()
                    if not file_size:
                        file_size = len(file_bytes)

            logger.info(f"Calculated SHA256: {sample_sha256[:16]}...")
        else:
            logger.info(f"Using provided SHA256: {sample_sha256[:16]}...")

        # Validate and parse GCS URI (security)
        try:
            bucket_name, blob_path = validate_gcs_uri(gcs_uri)
        except ValueError as e:
            logger.error(f"Invalid GCS URI: {e}")
            return {'error': str(e)}, 400

        # Calculate SHA256 if not in filename
        if not sample_sha256 or len(sample_sha256) != 64:
            logger.info("Calculating SHA256 from file...")
            import hashlib
            bucket = storage_client.bucket(bucket_name)
            blob = bucket.blob(blob_path)
            file_bytes = blob.download_as_bytes()
            sample_sha256 = hashlib.sha256(file_bytes).hexdigest()
            logger.info(f"Calculated SHA256: {sample_sha256[:16]}...")

        # ===== IDEMPOTENCY CHECK: Prevent duplicate processing =====
        # Check if this SHA256 is already being analyzed (Eventarc at-least-once delivery)
        firestore_url = TOOL_URLS.get('firestore-writer')
        if firestore_url:
            try:
                import requests
                id_token = get_id_token_for_audience(firestore_url)
                headers = {'Authorization': f'Bearer {id_token}', 'Content-Type': 'application/json'}

                # Query for existing active analysis
                check_response = requests.post(
                    f"{firestore_url}/check_active_analysis",
                    json={'sha256': sample_sha256},
                    headers=headers,
                    timeout=10
                )

                if check_response.status_code == 200:
                    check_data = check_response.json()
                    if check_data.get('active_analysis_exists'):
                        existing_id = check_data.get('analysis_id', 'unknown')
                        existing_status = check_data.get('status', 'unknown')
                        reason = check_data.get('reason', 'unknown')
                        age_minutes = check_data.get('age_minutes')

                        if reason == 'post_completion_retry':
                            logger.warning(f"[IDEMPOTENCY] Post-completion retry detected - analysis completed {age_minutes}m ago for {sample_sha256[:16]}... (ID: {existing_id})")
                        elif reason == 'concurrent_duplicate':
                            logger.warning(f"[IDEMPOTENCY] Concurrent duplicate detected - analysis {existing_status} for {sample_sha256[:16]}... (ID: {existing_id})")
                        else:
                            logger.warning(f"[IDEMPOTENCY] Duplicate event detected - analysis already exists for {sample_sha256[:16]}... (ID: {existing_id})")

                        logger.warning(f"[IDEMPOTENCY] Returning early to prevent duplicate processing")
                        return {
                            'status': 'duplicate_skipped',
                            'message': 'Analysis already exists for this file',
                            'sha256': sample_sha256,
                            'existing_analysis_id': existing_id,
                            'existing_status': existing_status,
                            'reason': reason,
                            'age_minutes': age_minutes
                        }, 200
                    else:
                        logger.info(f"[IDEMPOTENCY] No active analysis found for {sample_sha256[:16]}... - proceeding")
                else:
                    logger.warning(f"[IDEMPOTENCY] Check failed (HTTP {check_response.status_code}) - proceeding anyway")

            except Exception as e:
                logger.warning(f"[IDEMPOTENCY] Check failed ({e}) - proceeding anyway to avoid blocking legitimate requests")

        # Determine file type and redteam status (magic bytes + extension fallback)
        file_type = determine_file_type(sample_name, bucket_name, blob_path)
        is_redteam = sample_name.lower().startswith('redteam-')

        if is_redteam:
            logger.info(f"Redteam sample detected: {sample_name}")

        # Create analysis in Firestore
        # Collection = sanitized filename
        # analysis_id format: {collection}:scan-{timestamp} for firestore-writer
        analysis_id = ""  # Will be set by firestore-writer response (line 318)
        timestamp = datetime.utcnow().strftime('%Y%m%d%H%M%S')

        firestore_url = TOOL_URLS.get('firestore-writer')
        if firestore_url:
            import requests
            id_token = get_id_token_for_audience(firestore_url)
            headers = {'Authorization': f'Bearer {id_token}', 'Content-Type': 'application/json'}
            create_response = requests.post(
                f"{firestore_url}/create_analysis",
                json={
                    'sample_sha256': sample_sha256,
                    'sample_name': sample_name,
                    'gcs_uri': gcs_uri,
                    'file_size': file_size,
                    'file_type': file_type
                },
                headers=headers,
                timeout=30
            )
            if create_response.status_code == 201:
                analysis_id = create_response.json().get('analysis_id', analysis_id)
                logger.info(f"Created Firestore analysis: {analysis_id}")

        # ===== STEP 1: Run Analysis Tools =====
        print("=== STEP 1: RUNNING ANALYSIS TOOLS ===")
        logger.info("=== STEP 1: RUNNING ANALYSIS TOOLS ===")
        tools_to_run = select_tools_for_file_type(file_type, is_redteam)
        print(f"Tools selected: {tools_to_run}")
        logger.info(f"Tools selected: {tools_to_run}")

        tool_results = {}
        for tool in tools_to_run:
            payload = {'gcs_uri': gcs_uri, 'analysis_id': analysis_id}

            # Special handling for GTI
            if tool == 'gti':
                import requests
                # Use calculated SHA256 for GTI lookup
                if not sample_sha256:
                    logger.warning("No SHA256 for GTI lookup, skipping")
                    result = {'status': 'skipped', 'reason': 'no_sha256'}
                    tool_results[tool] = result
                    continue

                payload = {
                    'sample_sha256': sample_sha256,
                    'filename': sample_name,
                    'gcs_uri': gcs_uri  # For async sandbox submission
                }
                endpoint = f"{TOOL_URLS['gti']}/analyze"
                try:
                    gti_url = TOOL_URLS['gti']
                    id_token = get_id_token_for_audience(gti_url)
                    headers = {'Authorization': f'Bearer {id_token}', 'Content-Type': 'application/json'}
                    response = requests.post(endpoint, json=payload, headers=headers, timeout=90)
                    result = response.json() if response.status_code == 200 else {'status': 'error'}
                except Exception as e:
                    logger.error(f"GTI lookup failed: {e}")
                    result = {'status': 'error', 'error': str(e)}
            else:
                result = call_tool(tool, payload)

            tool_results[tool] = result

            # Write individual tool result to Firestore
            if firestore_url and result.get('status') != 'error':
                try:
                    import requests
                    id_token = get_id_token_for_audience(firestore_url)
                    headers = {'Authorization': f'Bearer {id_token}', 'Content-Type': 'application/json'}
                    requests.post(
                        f"{firestore_url}/write_tool_result",
                        json={
                            'analysis_id': analysis_id,
                            'tool_name': tool,
                            'status': result.get('status', 'unknown'),
                            'result': result
                        },
                        headers=headers,
                        timeout=30
                    )
                except Exception as e:
                    logger.error(f"Failed to write {tool} result: {e}")

        # FIXED: Wait for Firestore HTTP writes to complete before agents query
        import time
        logger.info("Waiting 2s for Firestore writes to complete...")
        time.sleep(2)

        # ===== STEP 2: Multi-Agent Analysis =====
        print("=== STEP 2: RUNNING MULTI-AGENT ANALYSIS ===")
        logger.info("=== STEP 2: RUNNING MULTI-AGENT ANALYSIS ===")

        # Parse GCS URI for tool re-invocation
        gcs_parts = gcs_uri.replace('gs://', '').split('/', 1)
        bucket_name = gcs_parts[0] if len(gcs_parts) > 0 else ''
        blob_path = gcs_parts[1] if len(gcs_parts) > 1 else ''

        sample_metadata = {
            'filename': sample_name,
            'sha256': sample_sha256,
            'size': file_size,
            'file_type': file_type,
            'is_redteam': is_redteam,
            'analysis_id': analysis_id,  # Pass to agents for Firestore queries
            'gcs_uri': gcs_uri,  # For tool re-invocation
            'bucket': bucket_name,  # For tool re-invocation
            'blob_path': blob_path  # For tool re-invocation
        }

        # Multi-agent orchestration with time-adaptive quality gates
        logger.info("Using multi-agent orchestration with time-adaptive quality gates")

        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)

        def tool_invoker_callback(tool_name: str, params: dict) -> dict:
            """Callback for agents to re-invoke tools"""
            logger.info(f"Agent requested tool re-invocation: {tool_name}")
            return call_tool(tool_name, params)

        multi_agent_report = loop.run_until_complete(
            orchestrate_analysis(
                sample_metadata,
                tool_results,
                analysis_start_time,
                tool_invoker_callback
            )
        )

        loop.close()

        logger.info(f"Multi-agent analysis complete: {multi_agent_report.get('threat_level')} "
                   f"(score: {multi_agent_report.get('threat_score', 0)}, "
                   f"confidence: {multi_agent_report.get('analysis_confidence', 0):.2f}, "
                   f"{multi_agent_report.get('total_quality_gate_passes')} passes, "
                   f"{multi_agent_report.get('total_elapsed_time', 0):.0f}s elapsed)")

        # ===== STEP 3: Data-Driven Validation (Quality Gate) =====
        # Feature flag for Stage 3 validation
        USE_STAGE3_VALIDATION = os.getenv('USE_STAGE3_VALIDATION', 'false').lower() == 'true'

        validated_report = None  # Will hold Stage 3 output if enabled

        if USE_STAGE3_VALIDATION:
            print("=== STEP 3: DATA-DRIVEN VALIDATION ===")
            logger.info("=== STEP 3: DATA-DRIVEN VALIDATION ===")

            from data_validation_agent import validate_and_score_analysis

            loop = asyncio.new_event_loop()
            asyncio.set_event_loop(loop)

            validated_report = loop.run_until_complete(
                validate_and_score_analysis(
                    analysis_id=analysis_id,
                    sample_metadata=sample_metadata,
                    analysis_start_time=analysis_start_time,
                    is_rework=False
                )
            )

            loop.close()

            logger.info(f"Validation complete: {validated_report.get('threat_level', 'UNKNOWN')} "
                       f"(score: {validated_report.get('threat_score', 0)}, "
                       f"confidence: {validated_report.get('analysis_confidence', 0):.2f}, "
                       f"quality: {validated_report.get('analysis_quality', 'UNKNOWN')})")
        else:
            logger.info("Stage 3 validation disabled (USE_STAGE3_VALIDATION=false)")
            validated_report = None

        # ===== STEP 4: Write Final Report to Firestore =====
        logger.info("=== STEP 4: WRITING FINAL REPORT TO FIRESTORE ===")

        if firestore_url:
            try:
                import requests
                id_token = get_id_token_for_audience(firestore_url)
                headers = {'Authorization': f'Bearer {id_token}', 'Content-Type': 'application/json'}

                # ALWAYS write Stage 2 (detailed reasoning and analysis)
                requests.post(
                    f"{firestore_url}/write_tool_result",
                    json={
                        'analysis_id': analysis_id,
                        'tool_name': 'adk-multi-agent',  # Stage 2 researcher
                        'status': 'success',
                        'result': multi_agent_report
                    },
                    headers=headers,
                    timeout=30
                )
                logger.info("Stage 2 (adk-multi-agent) written to Firestore")

                # Write Stage 3 validation as separate document (if available)
                if validated_report:
                    requests.post(
                        f"{firestore_url}/write_tool_result",
                        json={
                            'analysis_id': analysis_id,
                            'tool_name': 'adk-validation',  # Stage 3 validation
                            'status': 'success',
                            'result': validated_report
                        },
                        headers=headers,
                        timeout=30
                    )
                    logger.info("Stage 3 (adk-validation) written to Firestore")

                # Complete analysis with threat score and level
                complete_response = requests.post(
                    f"{firestore_url}/complete_analysis",
                    json={'analysis_id': analysis_id},
                    headers=headers,
                    timeout=30
                )

                logger.info("Final report written to Firestore")

            except Exception as e:
                logger.error(f"Failed to write final report: {e}")

        # Wait for Firestore eventual consistency
        time.sleep(2)

        # ===== STEP 5: Generate HTML Report to GCS =====
        logger.info("=== STEP 5: GENERATING HTML REPORT TO GCS ===")

        html_report_url = TOOL_URLS.get('html-report-generator')
        if html_report_url:
            try:
                import requests
                id_token = get_id_token_for_audience(html_report_url)
                headers = {'Authorization': f'Bearer {id_token}', 'Content-Type': 'application/json'}

                # Call HTML generator with all data
                # Pass both Stage 2 (multi_agent_report) for metadata and Stage 3 (validated_report) for findings
                html_response = requests.post(
                    f"{html_report_url}/generate",
                    json={
                        'analysis_id': analysis_id,
                        'sample_metadata': sample_metadata,
                        'tool_results': tool_results,
                        'agent_analysis': multi_agent_report,  # Stage 2: researcher analysis with metadata
                        'validated_report': validated_report    # Stage 3: validated findings with evidence
                    },
                    headers=headers,
                    timeout=60
                )

                if html_response.status_code == 200:
                    report_data = html_response.json()
                    logger.info(f"HTML report generated: {report_data.get('report_url')}")
                else:
                    logger.warning(f"HTML report generation failed: {html_response.status_code}")

            except Exception as e:
                logger.error(f"Failed to generate HTML report: {e}")
        else:
            logger.warning("HTML report generator not configured")

        # Return comprehensive response
        return {
            'status': 'completed',
            'analysis_id': analysis_id,
            'sample_name': sample_name,
            'file_type': file_type,
            'is_redteam': is_redteam,
            'tools_run': list(tool_results.keys()),
            'tool_results': tool_results,
            'multi_agent_analysis': {
                'total_quality_gate_passes': multi_agent_report.get('total_quality_gate_passes'),
                'total_elapsed_time': multi_agent_report.get('total_elapsed_time'),
                'threat_score': multi_agent_report.get('threat_score', 0),
                'threat_level': multi_agent_report.get('threat_level', 'MINIMAL_RISK'),
                'analysis_confidence': multi_agent_report.get('analysis_confidence', 0.0),
                'tool_coverage': multi_agent_report.get('tool_coverage', 0.0),
                'aggregator_summary': multi_agent_report.get('aggregator_analysis', '')[:500] + '...',
                'researcher_insights': multi_agent_report.get('researcher_analysis', '')[:500] + '...',
                'validated_findings': multi_agent_report.get('validated_findings', []),
                'recommended_actions': multi_agent_report.get('recommended_actions', [])
            }
        }, 200

    except Exception as e:
        logger.error(f"Analysis failed: {e}", exc_info=True)
        return {'error': str(e)}, 500


if __name__ == '__main__':
    # Cloud Run provides PORT environment variable
    port = int(os.getenv('PORT', 8080))
    logger.info(f"Starting Cloud Run orchestrator on port {port}")
    app.run(host='0.0.0.0', port=port)
