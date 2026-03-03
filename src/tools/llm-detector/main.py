"""
LLM-Generated Malware Detector
Detects AI-generated code patterns and LLM-assisted malware (2026)
Identifies: PROMPTFLUX, PROMPTSTEAL, VoidLink patterns
"""
import os
import re
import tempfile
import logging
from flask import Flask, request, jsonify
from google.cloud import storage

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)

# LLM-generated code patterns (from 2026 research)
LLM_COMMENT_PATTERNS = [
    r'""".*?This function.*?"""',  # Docstring pattern
    r'#\s*Purpose:',  # Comment style
    r'#\s*Parameters:',
    r'#\s*Returns:',
    r'//\s*Function:',
    r'//\s*Description:',
    r'/\*\*\s*@brief',  # Doxygen style
    r'#\s*TODO:',  # Excessive TODOs
]

# LLM API endpoints (runtime malware calling LLMs)
LLM_API_PATTERNS = [
    r'api\.openai\.com',
    r'generativelanguage\.googleapis\.com',  # Gemini
    r'api\.anthropic\.com',
    r'huggingface\.co/api',
    r'api\.cohere\.ai',
    r'together\.xyz/api',
]

# Suspicious LLM-assisted malware patterns
SUSPICIOUS_LLM_PATTERNS = [
    r'obfuscate.*function',
    r'evade.*detection',
    r'bypass.*security',
    r'generate.*payload',
    r'modify.*code.*runtime',
    r'self\-modifying',
]


def analyze_code_comments(content: str) -> dict:
    """Analyze comment density and LLM patterns"""
    lines = content.split('\n')
    total_lines = len(lines)

    comment_lines = 0
    docstring_blocks = 0
    llm_style_comments = 0

    in_multiline_comment = False

    for line in lines:
        stripped = line.strip()

        # Count comment lines
        if stripped.startswith('#') or stripped.startswith('//'):
            comment_lines += 1

            # Check for LLM-style comments
            if any(pattern in stripped for pattern in ['Purpose:', 'Parameters:', 'Returns:', 'Description:', 'TODO:']):
                llm_style_comments += 1

        # Detect docstrings/multiline comments
        if '"""' in stripped or "'''" in stripped or '/*' in stripped:
            if not in_multiline_comment:
                in_multiline_comment = True
                docstring_blocks += 1
            else:
                in_multiline_comment = False

    comment_density = comment_lines / total_lines if total_lines > 0 else 0

    # LLM-generated code typically has 20-40% comment density
    is_over_commented = comment_density > 0.20

    return {
        'total_lines': total_lines,
        'comment_lines': comment_lines,
        'comment_density': round(comment_density, 3),
        'docstring_blocks': docstring_blocks,
        'llm_style_comments': llm_style_comments,
        'is_over_commented': is_over_commented
    }


def detect_llm_api_calls(content: str) -> list:
    """Detect runtime calls to LLM APIs"""
    api_calls = []

    for pattern in LLM_API_PATTERNS:
        matches = re.findall(pattern, content, re.IGNORECASE)
        if matches:
            api_calls.append({
                'api': pattern.replace('\\', ''),
                'matches': len(matches)
            })

    return api_calls


def detect_suspicious_llm_patterns(content: str) -> list:
    """Detect LLM-assisted malware patterns"""
    suspicious_findings = []

    for pattern in SUSPICIOUS_LLM_PATTERNS:
        matches = re.findall(pattern, content, re.IGNORECASE)
        if matches:
            suspicious_findings.append({
                'pattern': pattern.replace('\\', ''),
                'context': matches[0][:100] if matches else ''
            })

    return suspicious_findings


def calculate_llm_probability(analysis: dict, api_calls: list, suspicious: list) -> float:
    """Calculate probability of LLM-generated malware"""
    score = 0.0

    # Comment density (0-40 points)
    comment_density = analysis['comment_density']
    if comment_density > 0.30:
        score += 40
    elif comment_density > 0.20:
        score += 25
    elif comment_density > 0.15:
        score += 10

    # LLM-style comments (0-20 points)
    llm_comments = analysis['llm_style_comments']
    if llm_comments > 10:
        score += 20
    elif llm_comments > 5:
        score += 10

    # API calls to LLMs (0-30 points) - CRITICAL indicator
    if api_calls:
        score += 30

    # Suspicious patterns (0-10 points)
    if suspicious:
        score += min(len(suspicious) * 5, 10)

    return min(score / 100, 1.0)


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': 'llm-detector'}), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Detect LLM-generated malware patterns

    Request: {"gcs_uri": "gs://bucket/path/to/file", "analysis_id": "..."}
    Response: {"status": "success", "llm_probability": 0.0-1.0, "indicators": [...]}
    """
    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')

        if not gcs_uri or not gcs_uri.startswith('gs://'):
            return jsonify({'error': 'Invalid gcs_uri'}), 400

        # Parse GCS URI
        parts = gcs_uri.replace('gs://', '').split('/', 1)
        bucket_name = parts[0]
        blob_path = parts[1] if len(parts) > 1 else ''

        # Download file
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            blob.download_to_filename(tmp.name)
            tmp_path = tmp.name

        try:
            # Read file content (text-based analysis)
            try:
                with open(tmp_path, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read(1000000)  # First 1MB
            except Exception:
                # Binary file or cannot read
                return jsonify({
                    'status': 'unsupported',
                    'reason': 'File is binary or unreadable'
                }), 200

            # Perform analyses
            comment_analysis = analyze_code_comments(content)
            api_calls = detect_llm_api_calls(content)
            suspicious_patterns = detect_suspicious_llm_patterns(content)

            # Calculate LLM probability
            llm_probability = calculate_llm_probability(
                comment_analysis, api_calls, suspicious_patterns
            )

            # Classify threat level
            if llm_probability >= 0.70:
                threat_level = 'high'
                verdict = 'Likely LLM-generated malware'
            elif llm_probability >= 0.40:
                threat_level = 'medium'
                verdict = 'Possible LLM assistance'
            else:
                threat_level = 'low'
                verdict = 'No strong LLM indicators'

            # Build indicator summary
            indicators = []

            if comment_analysis['is_over_commented']:
                indicators.append(f"Over-commented code ({comment_analysis['comment_density']:.1%} density)")

            if comment_analysis['llm_style_comments'] > 3:
                indicators.append(f"{comment_analysis['llm_style_comments']} LLM-style comments detected")

            if api_calls:
                for api in api_calls:
                    indicators.append(f"Runtime LLM API call: {api['api']}")

            for pattern in suspicious_patterns:
                indicators.append(f"Suspicious pattern: {pattern['pattern']}")

            return jsonify({
                'status': 'success',
                'llm_probability': round(llm_probability, 3),
                'threat_level': threat_level,
                'verdict': verdict,
                'indicators': indicators,
                'comment_analysis': comment_analysis,
                'llm_api_calls': api_calls,
                'suspicious_patterns': suspicious_patterns
            }), 200

        finally:
            # Cleanup
            os.unlink(tmp_path)

    except Exception as e:
        logger.error(f"LLM detection failed: {e}", exc_info=True)
        return jsonify({'status': 'error', 'error': str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 8080)))
