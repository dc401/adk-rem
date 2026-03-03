"""
PDF analyzer service
Extracts JavaScript, embedded files, and detects malicious objects
Uses: peepdf, pdf-parser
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
    # Check if peepdf is available
    try:
        result = subprocess.run(
            ['peepdf', '-h'],
            capture_output=True,
            text=True,
            timeout=5
        )
        status = 'healthy' if result.returncode == 0 else 'degraded'
    except:
        status = 'degraded'

    return jsonify({
        'status': status,
        'tool': 'pdf-analyzer'
    }), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """Analyze PDF for malicious content"""
    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')

        if not gcs_uri:
            return jsonify({'error': 'gcs_uri required'}), 400

        # Download PDF from GCS
        bucket_name = gcs_uri.split('/')[2]
        blob_path = '/'.join(gcs_uri.split('/')[3:])
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        with tempfile.NamedTemporaryFile(delete=False, suffix='.pdf') as tmp:
            blob.download_to_filename(tmp.name)
            pdf_path = tmp.name

        # MIME validation: Check if file is a valid PDF using magic bytes
        with open(pdf_path, 'rb') as f:
            header = f.read(5)

        # PDF files must start with "%PDF-"
        if header != b'%PDF-':
            os.unlink(pdf_path)
            logger.info(f"Not a PDF file: invalid signature (found: {header.hex()})")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a PDF document (invalid PDF signature)',
                'detected_signature': header.hex() if header else 'none'
            }), 200

        # Run peepdf to extract structure
        result = subprocess.run(
            ['peepdf', '-j', pdf_path],
            capture_output=True,
            text=True,
            timeout=60
        )

        # Parse peepdf JSON output
        try:
            peepdf_data = json.loads(result.stdout)
        except json.JSONDecodeError:
            peepdf_data = {'raw_output': result.stdout}

        # Extract JavaScript (if present)
        javascript_found = []
        if '/JS' in result.stdout or '/JavaScript' in result.stdout:
            # Extract JS using pdf-parser
            js_result = subprocess.run(
                ['pdf-parser', '--search', '/JavaScript', pdf_path],
                capture_output=True,
                text=True,
                timeout=30
            )
            if js_result.stdout:
                javascript_found.append({
                    'type': 'javascript',
                    'content': js_result.stdout[:1000]  # Limit size
                })

        # Check for embedded files
        embedded_files = []
        if '/EmbeddedFile' in result.stdout:
            embedded_files.append('PDF contains embedded files')

        # Suspicious objects
        suspicious = []
        dangerous_keywords = [
            '/OpenAction', '/AA', '/JS', '/JavaScript',
            '/Launch', '/SubmitForm', '/ImportData'
        ]
        for keyword in dangerous_keywords:
            if keyword in result.stdout:
                suspicious.append(keyword)

        os.unlink(pdf_path)

        return jsonify({
            'status': 'success',
            'tool': 'pdf-analyzer',
            'javascript_found': len(javascript_found) > 0,
            'javascript_snippets': javascript_found,
            'embedded_files': embedded_files,
            'suspicious_objects': suspicious,
            'is_suspicious': len(suspicious) > 0 or len(javascript_found) > 0,
            'metadata': peepdf_data.get('metadata', {})
        }), 200

    except subprocess.TimeoutExpired:
        # FIXED: Cleanup temp file on timeout
        if 'pdf_path' in locals() and os.path.exists(pdf_path):
            os.unlink(pdf_path)
        return jsonify({
            'status': 'timeout',
            'tool': 'pdf-analyzer',
            'error': 'Analysis exceeded timeout'
        }), 200

    except Exception as e:
        # FIXED: Cleanup temp file on error + return 200 (not 500)
        if 'pdf_path' in locals() and os.path.exists(pdf_path):
            os.unlink(pdf_path)
        logger.error(f"PDF analyzer error: {e}", exc_info=True)
        return jsonify({
            'status': 'error',
            'tool': 'pdf-analyzer',
            'error': str(e)
        }), 200


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
