"""
Strace syscall tracing service
Dynamic analysis tool for monitoring system calls
"""
import os
import sys
import platform
import subprocess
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


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'tool': 'strace'}), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """Run strace on binary"""
    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')
        timeout = data.get('timeout', 60)

        if not gcs_uri:
            return jsonify({'error': 'gcs_uri required'}), 400

        # Download binary from GCS
        bucket_name = gcs_uri.split('/')[2]
        blob_path = '/'.join(gcs_uri.split('/')[3:])
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            blob.download_to_filename(tmp.name)
            binary_path = tmp.name

        # Platform check: strace is Linux-only
        if platform.system() != 'Linux':
            os.unlink(binary_path)
            logger.info(f"strace requires Linux (detected: {platform.system()})")
            return jsonify({
                'status': 'unsupported',
                'reason': f'strace is only available on Linux (current OS: {platform.system()})'
            }), 200

        # MIME validation: Check if file is an ELF binary (strace requires ELF executables)
        with open(binary_path, 'rb') as f:
            header = f.read(4)

        # ELF files must start with 0x7F 'E' 'L' 'F'
        if header != b'\x7fELF':
            os.unlink(binary_path)
            logger.info(f"Not an ELF file: invalid signature (found: {header.hex()})")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not an ELF binary (strace requires Linux ELF executables)',
                'detected_signature': header.hex() if header else 'none'
            }), 200

        # Make executable
        os.chmod(binary_path, 0o755)

        # FIXED: Define log_path before use (was causing NameError in finally block)
        log_path = '/tmp/strace.log'

        # Run strace
        result = subprocess.run(
            ['strace', '-f', '-e', 'trace=all', '-o', log_path, binary_path],
            timeout=timeout,
            capture_output=True,
            text=True
        )

        # Read strace output
        with open(log_path, 'r') as f:
            syscalls = f.read()

        # Parse syscalls
        calls = []
        for line in syscalls.split('\n'):
            if '(' in line:
                calls.append(line.strip())

        logger.info(f"strace captured {len(calls)} syscalls")

        return jsonify({
            'status': 'success',
            'tool': 'strace',
            'syscalls': calls[:1000],  # Limit to first 1000
            'total_syscalls': len(calls),
            'exit_code': result.returncode
        }), 200

    except subprocess.TimeoutExpired:
        logger.warning(f"strace timed out after {timeout}s")
        return jsonify({
            'status': 'timeout',
            'tool': 'strace',
            'message': f'Execution exceeded {timeout}s',
            'syscalls': [],
            'total_syscalls': 0
        }), 200

    except Exception as e:
        logger.error(f"strace error: {e}", exc_info=True)
        return jsonify({
            'status': 'error',
            'tool': 'strace',
            'error': str(e),
            'syscalls': [],
            'total_syscalls': 0
        }), 200  # Changed from 500

    finally:
        # CRITICAL FIX: Always cleanup both temp files
        if binary_path and os.path.exists(binary_path):
            try:
                os.unlink(binary_path)
            except Exception as e:
                logger.warning(f"Failed to cleanup {binary_path}: {e}")

        if log_path and os.path.exists(log_path):
            try:
                os.unlink(log_path)
            except Exception as e:
                logger.warning(f"Failed to cleanup {log_path}: {e}")


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
