"""
FLOSS obfuscated string extractor
FLARE Obfuscated String Solver - extracts deobfuscated strings from malware
Optimized parameters: --only decoded,stack,tight -n 6 (focus on high-value strings)
"""
import os
import tempfile
import logging
import subprocess
import json
from flask import Flask, request, jsonify
from google.cloud import storage

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': 'floss'}), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Extract obfuscated strings with FLOSS

    Request: {"gcs_uri": "gs://bucket/path/to/file", "analysis_id": "..."}
    Response: {"status": "success", "decoded_strings": [...], "stack_strings": [...]}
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

        with tempfile.NamedTemporaryFile(delete=False, suffix='.bin') as tmp:
            blob.download_to_filename(tmp.name)
            tmp_path = tmp.name

        try:
            # Run FLOSS with optimized parameters
            # --only decoded,stack,tight: Focus on obfuscated strings (skip static)
            # -n 6: Minimum string length 6 (reduce noise)
            # --json: Structured output
            # --quiet: Suppress formatting
            result = subprocess.run(
                [
                    'floss',
                    '--only', 'decoded', 'stack', 'tight',
                    '-n', '6',
                    '--json',
                    '--quiet',
                    tmp_path
                ],
                capture_output=True,
                timeout=180,  # FLOSS can take longer than other tools
                text=True
            )

            if result.returncode != 0:
                stderr = result.stderr.lower()

                # Check for unsupported file types
                if 'unsupported' in stderr or 'invalid' in stderr:
                    return jsonify({
                        'status': 'unsupported',
                        'reason': 'File format not supported by FLOSS'
                    }), 200

                logger.warning(f"FLOSS error: {result.stderr}")
                return jsonify({
                    'status': 'error',
                    'error': result.stderr[:500]
                }), 500

            # Parse FLOSS JSON output
            try:
                floss_output = json.loads(result.stdout)
            except json.JSONDecodeError:
                # If JSON parsing fails, return empty results
                logger.warning("FLOSS returned non-JSON output, returning empty results")
                return jsonify({
                    'status': 'success',
                    'decoded_strings': [],
                    'stack_strings': [],
                    'tight_strings': [],
                    'total_decoded': 0,
                    'total_stack': 0,
                    'total_tight': 0
                }), 200

            # Extract string results
            decoded_strings = []
            stack_strings = []
            tight_strings = []

            # FLOSS JSON structure varies by version, handle both
            if 'strings' in floss_output:
                strings_data = floss_output['strings']

                # Decoded strings (most valuable - encrypted/obfuscated)
                if 'decoded' in strings_data:
                    for s in strings_data['decoded'][:100]:  # Limit to 100
                        decoded_strings.append({
                            'string': s.get('string', ''),
                            'encoding': s.get('encoding', 'ascii'),
                            'offset': s.get('offset', 0)
                        })

                # Stack strings (manually constructed)
                if 'stack' in strings_data:
                    for s in strings_data['stack'][:100]:  # Limit to 100
                        stack_strings.append({
                            'string': s.get('string', ''),
                            'function': s.get('function', ''),
                            'offset': s.get('offset', 0)
                        })

                # Tight strings (stack strings with modifications)
                if 'tight' in strings_data:
                    for s in strings_data['tight'][:100]:  # Limit to 100
                        tight_strings.append({
                            'string': s.get('string', ''),
                            'function': s.get('function', ''),
                            'offset': s.get('offset', 0)
                        })

            # Categorize interesting strings
            interesting_patterns = {
                'urls': [],
                'ips': [],
                'file_paths': [],
                'registry_keys': [],
                'api_calls': [],
                'crypto_related': []
            }

            all_strings = [s['string'] for s in decoded_strings + stack_strings + tight_strings]

            for string in all_strings[:200]:  # Analyze first 200
                s_lower = string.lower()

                # URLs
                if 'http://' in s_lower or 'https://' in s_lower or 'ftp://' in s_lower:
                    interesting_patterns['urls'].append(string)

                # IP addresses (simple pattern)
                if any(char.isdigit() for char in string) and '.' in string:
                    parts = string.split('.')
                    if len(parts) == 4 and all(p.isdigit() and 0 <= int(p) <= 255 for p in parts if p):
                        interesting_patterns['ips'].append(string)

                # File paths
                if '\\' in string or (string.startswith('/') and '/' in string[1:]):
                    interesting_patterns['file_paths'].append(string)

                # Registry keys
                if 'hkey' in s_lower or 'software\\' in s_lower:
                    interesting_patterns['registry_keys'].append(string)

                # API calls (Windows APIs commonly abused)
                api_keywords = ['createprocess', 'virtualalloc', 'writeprocessmemory',
                               'createthread', 'loadlibrary', 'getprocaddress']
                if any(api in s_lower for api in api_keywords):
                    interesting_patterns['api_calls'].append(string)

                # Crypto-related
                crypto_keywords = ['crypt', 'encrypt', 'decrypt', 'aes', 'rsa', 'key', 'cipher']
                if any(kw in s_lower for kw in crypto_keywords):
                    interesting_patterns['crypto_related'].append(string)

            # Limit interesting patterns
            for key in interesting_patterns:
                interesting_patterns[key] = interesting_patterns[key][:20]

            return jsonify({
                'status': 'success',
                'decoded_strings': decoded_strings,
                'stack_strings': stack_strings,
                'tight_strings': tight_strings,
                'total_decoded': len(decoded_strings),
                'total_stack': len(stack_strings),
                'total_tight': len(tight_strings),
                'interesting_patterns': interesting_patterns
            }), 200

        finally:
            # Cleanup
            os.unlink(tmp_path)

    except subprocess.TimeoutExpired:
        logger.error("FLOSS analysis timeout")
        return jsonify({'status': 'error', 'error': 'Analysis timeout (180s)'}), 500
    except Exception as e:
        logger.error(f"FLOSS analysis failed: {e}", exc_info=True)
        return jsonify({'status': 'error', 'error': str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 8080)))
