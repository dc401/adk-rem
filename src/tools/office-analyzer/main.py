"""
Office document analyzer service
Extracts and analyzes VBA macros from Office documents
Uses: oletools (olevba)
"""
import os
import tempfile
import logging
from flask import Flask, request, jsonify
from google.cloud import storage
from oletools.olevba import VBA_Parser, TYPE_OLE, TYPE_OpenXML, TYPE_Word2003_XML

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'tool': 'office-analyzer',
        'supported_formats': ['doc', 'docx', 'xls', 'xlsx', 'ppt', 'pptx']
    }), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """Analyze Office document for macros and malicious content"""
    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')

        if not gcs_uri:
            return jsonify({'error': 'gcs_uri required'}), 400

        # Download document from GCS
        bucket_name = gcs_uri.split('/')[2]
        blob_path = '/'.join(gcs_uri.split('/')[3:])
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            blob.download_to_filename(tmp.name)
            doc_path = tmp.name

        # MIME validation: Check if file is a Microsoft Office document
        # Office files are either ZIP-based (modern .docx/.xlsx/.pptx) or OLE-based (legacy .doc/.xls/.ppt)
        with open(doc_path, 'rb') as f:
            header = f.read(8)

        # Modern Office files (ZIP-based): PK\x03\x04 signature
        # Legacy Office files (OLE-based): D0 CF 11 E0 A1 B1 1A E1 signature
        is_zip = header[:4] == b'PK\x03\x04'
        is_ole = header == b'\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1'

        if not (is_zip or is_ole):
            os.unlink(doc_path)
            logger.info(f"Not an Office file: invalid signature (found: {header.hex()})")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a Microsoft Office document (invalid signature)',
                'detected_signature': header.hex() if header else 'none'
            }), 200

        # Parse with olevba
        try:
            vba = VBA_Parser(doc_path)
        except Exception as parse_error:
            os.unlink(doc_path)
            logger.warning(f"Office parsing failed: {parse_error}")
            return jsonify({
                'status': 'unsupported',
                'reason': f'File appears to be Office format but parsing failed: {str(parse_error)[:200]}'
            }), 200

        result = {
            'status': 'success',
            'tool': 'office-analyzer',
            'has_macros': False,
            'macros': [],
            'suspicious_keywords': [],
            'iocs': [],
            'auto_exec': [],
            'is_suspicious': False
        }

        # Check if macros detected
        if vba.detect_vba_macros():
            result['has_macros'] = True

            # Extract all macros
            for (subfilename, stream_path, vba_filename, vba_code) in vba.extract_macros():
                result['macros'].append({
                    'filename': vba_filename,
                    'stream': stream_path,
                    'code_length': len(vba_code),
                    'code_preview': vba_code[:500]  # First 500 chars
                })

            # Analyze patterns
            patterns = vba.analyze_macros()
            if patterns:
                for kw_type, keyword, description in patterns:
                    if kw_type == 'AutoExec':
                        result['auto_exec'].append({
                            'keyword': keyword,
                            'description': description
                        })
                    elif kw_type == 'Suspicious':
                        result['suspicious_keywords'].append({
                            'keyword': keyword,
                            'description': description
                        })
                    elif kw_type == 'IOC':
                        result['iocs'].append({
                            'value': keyword,
                            'description': description
                        })

        # Determine if suspicious
        result['is_suspicious'] = (
            len(result['auto_exec']) > 0 or
            len(result['suspicious_keywords']) > 0 or
            len(result['iocs']) > 0
        )

        vba.close()
        os.unlink(doc_path)

        return jsonify(result), 200

    except Exception as e:
        # FIXED: Cleanup temp file on error + return 200 (not 500)
        if 'doc_path' in locals() and os.path.exists(doc_path):
            os.unlink(doc_path)
        logger.error(f"Office analyzer error: {e}", exc_info=True)
        return jsonify({
            'status': 'error',
            'tool': 'office-analyzer',
            'error': str(e)
        }), 200


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
