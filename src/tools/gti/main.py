"""
GTI (Google Threat Intelligence) Service - SDK-Based
Uses Google GenAI SDK with grounding for threat intelligence
Falls back to GoogleSearch if needed, logs properly to Firestore schema
"""
import os
import logging
import hashlib
import re
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from google.cloud import storage, secretmanager
from google import genai
from google.genai import types

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)


def get_gti_api_key():
    """Get GTI API key from Secret Manager (if exists)"""
    try:
        client = secretmanager.SecretManagerServiceClient()
        name = f"projects/{PROJECT_ID}/secrets/adk-rem-gti-key/versions/latest"
        response = client.access_secret_version(request={"name": name})
        key = response.payload.data.decode('UTF-8')
        # Check if it's a placeholder or empty
        if key and key not in ['PLACEHOLDER', 'NONE', '']:
            return key
        return None
    except Exception as e:
        logger.info(f"No GTI API key found: {e}")
        return None


@app.route('/health', methods=['GET'])
def health():
    has_api_key = get_gti_api_key() is not None
    return jsonify({
        'status': 'healthy',
        'service': 'gti',
        'api_key_configured': has_api_key,
        'sdk_version': 'google-genai-1.0.0',
        'modes': ['sdk_grounded_search']
    }), 200


def extract_indicators_from_text(text: str) -> list:
    """Extract IOCs from analysis text"""
    if not text:
        return []

    indicators = []

    # Sandbox/analysis platforms to exclude (these are GTI's own recommendations, not malware IOCs)
    sandbox_platforms = {
        'virustotal.com', 'www.virustotal.com',
        'any.run', 'app.any.run',
        'hybrid-analysis.com', 'www.hybrid-analysis.com',
        'joesandbox.com', 'www.joesandbox.com',
        'tria.ge', 'triage.com',
        'urlscan.io', 'www.urlscan.io'
    }

    # IP addresses (IPv4)
    ips = re.findall(r'\b(?:\d{1,3}\.){3}\d{1,3}\b', text)
    indicators.extend([{'type': 'ip', 'value': ip} for ip in set(ips[:10])])

    # Domains (simple pattern)
    domains = re.findall(r'\b(?:[a-z0-9-]+\.)+[a-z]{2,}\b', text.lower())
    excluded = {'google.com', 'microsoft.com', 'example.com', 'localhost'} | sandbox_platforms
    domains = [d for d in set(domains) if d not in excluded]
    indicators.extend([{'type': 'domain', 'value': d} for d in domains[:10]])

    # URLs
    urls = re.findall(r'https?://[^\s<>"{}|\\^`\[\]]+', text)
    # Filter out sandbox platform URLs
    urls = [u for u in set(urls) if not any(platform in u.lower() for platform in sandbox_platforms)]
    indicators.extend([{'type': 'url', 'value': u} for u in urls[:10]])

    # File hashes (SHA256, MD5)
    hashes = re.findall(r'\b[a-f0-9]{64}\b|\b[a-f0-9]{32}\b', text.lower())
    indicators.extend([{'type': 'hash', 'value': h} for h in set(hashes[:5])])

    return indicators


def query_threat_intelligence_sdk(file_hash: str) -> dict:
    """
    Query threat intelligence using Google GenAI SDK with grounded search
    Uses official SDK - no raw HTTP endpoints
    """
    try:
        # Initialize GenAI client with Vertex AI
        client = genai.Client(
            vertexai=True,
            project=PROJECT_ID,
            location='us-central1'
        )

        # Comprehensive threat intel prompt
        prompt = f"""Analyze this file hash for threat intelligence: {file_hash}

        Provide comprehensive analysis including:
        1. Malware family and variant name
        2. Threat actor or APT group attribution
        3. First and last seen timestamps
        4. Related indicators of compromise (IPs, domains, URLs)
        5. MITRE ATT&CK techniques and tactics
        6. Behavioral characteristics and capabilities
        7. Industry reports and references with URLs
        8. Severity and confidence assessment

        Use authoritative sources like VirusTotal, ANY.RUN, Hybrid Analysis, threat intel vendors, and security research.
        Include specific URLs to sources."""

        # Use GoogleSearch grounding for threat intelligence
        response = client.models.generate_content(
            model='gemini-2.5-pro',
            contents=prompt,
            config=types.GenerateContentConfig(
                tools=[types.Tool(google_search=types.GoogleSearch())],
                response_modalities=['TEXT']
            )
        )

        # Extract grounded search results for source URLs
        search_results = []
        if hasattr(response, 'grounding_metadata') and response.grounding_metadata:
            for chunk in response.grounding_metadata.grounding_chunks:
                if hasattr(chunk, 'web') and chunk.web:
                    search_results.append({
                        'title': chunk.web.title if hasattr(chunk.web, 'title') else '',
                        'uri': chunk.web.uri if hasattr(chunk.web, 'uri') else '',
                        'snippet': chunk.web.snippet if hasattr(chunk.web, 'snippet') else ''
                    })

        analysis_text = response.text if hasattr(response, 'text') else ''
        indicators = extract_indicators_from_text(analysis_text)

        return {
            'tool': 'gti',
            'status': 'success',
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'sample_sha256': file_hash,
            'source': 'google_genai_sdk',
            'source_url': f"https://www.google.com/search?q={file_hash}+malware+threat+intelligence",
            'analysis': analysis_text,
            'search_results': search_results[:15],  # Top 15 sources with URLs
            'indicators': indicators,
            'known_malicious': bool(search_results) or 'malware' in analysis_text.lower(),
            'confidence': 'high' if len(search_results) >= 5 else 'medium' if len(search_results) >= 2 else 'low'
        }

    except Exception as e:
        logger.error(f"GTI SDK query failed: {e}", exc_info=True)
        raise


def submit_to_sandbox_async(file_hash: str, gcs_uri: str = None) -> dict:
    """
    Submit file to GTI sandbox asynchronously (don't wait for results)
    Returns sandbox URL where results will be available later

    Uses vt-py SDK if available, falls back to REST API
    """
    import requests

    api_key = get_gti_api_key()

    if not api_key or not gcs_uri:
        return {
            'sandbox_submitted': False,
            'reason': 'no_api_key' if not api_key else 'no_gcs_uri'
        }

    try:
        # Download file from GCS
        bucket_name = gcs_uri.split('/')[2]
        blob_path = '/'.join(gcs_uri.split('/')[3:])
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)
        file_bytes = blob.download_as_bytes()

        # Submit to VirusTotal/GTI for sandbox analysis
        # Using REST API endpoint (vt-py SDK would be better but requires separate package)
        url = "https://www.virustotal.com/api/v3/files"
        headers = {'x-apikey': api_key}
        files = {'file': (file_hash, file_bytes)}

        logger.info(f"Submitting {file_hash} to GTI sandbox (async)")

        response = requests.post(url, headers=headers, files=files, timeout=30)

        if response.status_code in [200, 201]:
            result = response.json()
            analysis_id = result.get('data', {}).get('id', file_hash)

            # Build sandbox reference URLs
            sandbox_url = f"https://www.virustotal.com/gui/file/{file_hash}"
            api_url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
            results_url = f"https://www.virustotal.com/gui/file/{file_hash}/detection"

            return {
                'sandbox_submitted': True,
                'sandbox_id': analysis_id,
                'estimated_completion': '5-10 minutes',
                'status': 'processing',
                'sandbox_reference_url': sandbox_url,
                'results_url': results_url,
                'api_url': api_url,
                'note': 'Reference URLs for async sandbox analysis'
            }
        else:
            logger.warning(f"GTI sandbox submission failed: {response.status_code}")
            return {
                'sandbox_submitted': False,
                'reason': f'http_{response.status_code}',
                'error': response.text[:200]
            }

    except Exception as e:
        logger.error(f"Sandbox submission error: {e}")
        return {
            'sandbox_submitted': False,
            'reason': 'error',
            'error': str(e)
        }


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Main GTI analysis endpoint
    - Immediate: OSINT via GoogleSearch grounding
    - Async: Submit to sandbox (don't wait, return URL for later)
    - Skips redteam- prefixed files
    """
    try:
        data = request.get_json()
        file_hash = data.get('sample_sha256') or data.get('hash') or data.get('sha256')
        filename = data.get('filename', '')
        gcs_uri = data.get('gcs_uri', '')

        if not file_hash:
            return jsonify({
                'tool': 'gti',
                'status': 'error',
                'error': 'sample_sha256 required',
                'timestamp': datetime.now(timezone.utc).isoformat()
            }), 400

        logger.info(f"GTI analysis request for: {file_hash}")

        # Check if redteam sample (skip sandbox but still do threat intel)
        # Match "redteam-" anywhere in filename (handles prefixed uploads like "test-123-redteam-sample")
        is_redteam = 'redteam-' in filename.lower()
        if is_redteam:
            logger.info(f"Detected redteam file: {filename} - will skip sandbox submission but perform threat intelligence lookup")

        # IMMEDIATE: Query using SDK with GoogleSearch grounding
        result = query_threat_intelligence_sdk(file_hash)

        # ASYNC: Submit to sandbox (skip for redteam samples)
        if is_redteam:
            sandbox_info = {
                'sandbox_submitted': False,
                'reason': 'redteam_prefix_bypass',
                'message': 'Sandbox submission skipped for redteam-prefixed samples'
            }
        else:
            sandbox_info = submit_to_sandbox_async(file_hash, gcs_uri)

        result['sandbox'] = sandbox_info

        if sandbox_info.get('sandbox_submitted'):
            logger.info(f"Sandbox submitted: {sandbox_info.get('sandbox_url')}")
        else:
            logger.info(f"Sandbox not submitted: {sandbox_info.get('reason')}")

        logger.info(f"GTI analysis complete: {result['confidence']} confidence, {len(result.get('search_results', []))} sources")

        return jsonify(result), 200

    except Exception as e:
        logger.error(f"GTI analysis error: {e}", exc_info=True)
        return jsonify({
            'tool': 'gti',
            'status': 'error',
            'error': str(e),
            'timestamp': datetime.now(timezone.utc).isoformat(),
            'sample_sha256': file_hash if 'file_hash' in locals() else None
        }), 200  # FIXED: Return 200 for consistency (not 500)


# Legacy endpoint for backwards compatibility
@app.route('/lookup', methods=['POST'])
def lookup():
    """Legacy endpoint - redirects to /analyze"""
    return analyze()


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
