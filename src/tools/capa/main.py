"""
CAPA malware capability detector
Detects malware capabilities using FLARE CAPA framework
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
    return jsonify({'status': 'healthy', 'service': 'capa'}), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Analyze file with CAPA to detect capabilities

    Request: {"gcs_uri": "gs://bucket/path/to/file", "analysis_id": "..."}
    Response: {"status": "success", "capabilities": [...], "att&ck": [...]}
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
            # Run CAPA with JSON output
            # Using subprocess to call capa CLI
            result = subprocess.run(
                ['capa', '-j', tmp_path],
                capture_output=True,
                timeout=120,
                text=True
            )

            if result.returncode != 0:
                # CAPA returns non-zero for unsupported files
                stderr = result.stderr.lower()

                if ('unsupported file' in stderr or
                    'unsupported format' in stderr or
                    'not a valid pe file' in stderr or
                    'not a valid elf' in stderr or
                    'truncated file' in stderr):
                    return jsonify({
                        'status': 'unsupported',
                        'reason': 'File format not supported by CAPA',
                        'file_type': 'unknown'
                    }), 200

                logger.warning(f"CAPA error: {result.stderr}")
                return jsonify({
                    'status': 'error',
                    'error': result.stderr[:500]
                }), 500

            # Parse CAPA JSON output
            capa_output = json.loads(result.stdout)

            # Extract capabilities
            capabilities = []
            attck_techniques = []
            mbc_objectives = []

            if 'rules' in capa_output:
                for rule_name, rule_data in capa_output['rules'].items():
                    if not isinstance(rule_data, dict):
                        continue

                    meta = rule_data.get('meta', {})
                    capability = {
                        'name': rule_name,
                        'namespace': meta.get('namespace', ''),
                        'description': meta.get('description', ''),
                        'scope': meta.get('scope', '')
                    }

                    # Extract ATT&CK techniques
                    if 'att&ck' in meta:
                        for attck in meta['att&ck']:
                            if isinstance(attck, dict):
                                technique = {
                                    'id': attck.get('id', ''),
                                    'tactic': attck.get('tactic', ''),
                                    'technique': attck.get('technique', ''),
                                    'capability': rule_name
                                }
                                attck_techniques.append(technique)
                                capability['attck'] = attck.get('id', '')

                    # Extract MBC (Malware Behavior Catalog)
                    if 'mbc' in meta:
                        for mbc in meta['mbc']:
                            if isinstance(mbc, dict):
                                mbc_objectives.append({
                                    'objective': mbc.get('objective', ''),
                                    'behavior': mbc.get('behavior', ''),
                                    'id': mbc.get('id', ''),
                                    'capability': rule_name
                                })
                                capability['mbc'] = mbc.get('id', '')

                    capabilities.append(capability)

            # Deduplicate ATT&CK techniques
            seen_attck = set()
            unique_attck = []
            for tech in attck_techniques:
                tech_id = tech['id']
                if tech_id and tech_id not in seen_attck:
                    seen_attck.add(tech_id)
                    unique_attck.append(tech)

            return jsonify({
                'status': 'success',
                'total_capabilities': len(capabilities),
                'capabilities': capabilities,
                'attck_techniques': unique_attck,
                'mbc_objectives': mbc_objectives,
                'capa_version': capa_output.get('meta', {}).get('version', 'unknown')
            }), 200

        finally:
            # Cleanup
            os.unlink(tmp_path)

    except subprocess.TimeoutExpired:
        logger.error("CAPA analysis timeout")
        return jsonify({'status': 'error', 'error': 'Analysis timeout (120s)'}), 500
    except json.JSONDecodeError as e:
        logger.error(f"CAPA JSON parse error: {e}")
        return jsonify({'status': 'error', 'error': 'Failed to parse CAPA output'}), 500
    except Exception as e:
        logger.error(f"CAPA analysis failed: {e}", exc_info=True)
        return jsonify({'status': 'error', 'error': str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 8080)))
