"""
Archive extractor service
Recursively extracts archives and lists contents for further analysis
Uses: zipfile, py7zr, rarfile
"""
import os
import tempfile
import logging
import zipfile
import shutil
from pathlib import Path
from flask import Flask, request, jsonify
from google.cloud import storage
import py7zr

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)

# Security limits
MAX_EXTRACT_SIZE = 1024 * 1024 * 500  # 500 MB max extracted size
MAX_EXTRACT_DEPTH = 5  # Max recursion depth
MAX_FILES = 1000  # Max files to extract


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'tool': 'archive-extractor',
        'supported_formats': ['zip', '7z', 'tar', 'gz']
    }), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """Extract archive and return file listing"""
    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')
        max_depth = min(data.get('max_depth', 3), MAX_EXTRACT_DEPTH)

        if not gcs_uri:
            return jsonify({'error': 'gcs_uri required'}), 400

        # Download archive from GCS
        bucket_name = gcs_uri.split('/')[2]
        blob_path = '/'.join(gcs_uri.split('/')[3:])
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        with tempfile.NamedTemporaryFile(delete=False) as tmp:
            blob.download_to_filename(tmp.name)
            archive_path = tmp.name

        # MIME validation: Check if file is a supported archive format
        with open(archive_path, 'rb') as f:
            header = f.read(10)

        # Check for known archive signatures
        is_zip = header[:4] == b'PK\x03\x04'  # ZIP
        is_gzip = header[:2] == b'\x1f\x8b'  # GZIP
        is_7z = header[:6] == b'7z\xbc\xaf\x27\x1c'  # 7-Zip
        is_rar = header[:7] == b'Rar!\x1a\x07\x00' or header[:7] == b'Rar!\x1a\x07\x01'  # RAR

        # Check for TAR (ustar signature at offset 257)
        is_tar = False
        if not any([is_zip, is_gzip, is_7z, is_rar]):
            with open(archive_path, 'rb') as f:
                f.seek(257)
                tar_sig = f.read(5)
                is_tar = tar_sig == b'ustar'

        if not any([is_zip, is_gzip, is_tar, is_7z, is_rar]):
            os.unlink(archive_path)
            logger.info(f"Not a supported archive: invalid signature (found: {header.hex()})")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a supported archive format (ZIP, GZIP, TAR, 7z, or RAR)',
                'detected_signature': header.hex() if header else 'none'
            }), 200

        # Create extraction directory
        extract_dir = tempfile.mkdtemp()

        try:
            # Detect archive type and extract
            extracted_files = extract_archive(archive_path, extract_dir, depth=0, max_depth=max_depth)

            # Check for zip bomb
            total_size = sum(f['size'] for f in extracted_files)
            if total_size > MAX_EXTRACT_SIZE:
                return jsonify({
                    'status': 'error',
                    'tool': 'archive-extractor',
                    'error': 'Possible zip bomb detected',
                    'total_extracted_size': total_size,
                    'limit': MAX_EXTRACT_SIZE
                }), 400

            # Categorize files
            file_types = {}
            for f in extracted_files:
                ext = Path(f['name']).suffix.lower()
                file_types[ext] = file_types.get(ext, 0) + 1

            # Determine archive state for better agent interpretation
            # CRITICAL: Distinguish between empty, password-protected, and extraction failure
            # Initialize state variables
            is_password_protected = False
            encryption_method = None

            if len(extracted_files) == 0:
                # Check if archive is actually empty or just password-protected
                try:
                    if is_zip:
                        with zipfile.ZipFile(archive_path, 'r') as check_zf:
                            # ZIP with 0 files is truly empty
                            if len(check_zf.namelist()) == 0:
                                archive_state = 'empty'
                                archive_state_detail = 'Archive contains 0 files'
                            else:
                                # Has files but couldn't extract - likely password issue
                                archive_state = 'password_protected'
                                archive_state_detail = f'Archive contains {len(check_zf.namelist())} file(s) but requires unknown password'
                                is_password_protected = True
                                encryption_method = 'ZIP AES or ZipCrypto'
                    else:
                        # For other formats, if extraction returned 0 files, assume password issue
                        archive_state = 'password_protected'
                        archive_state_detail = 'Archive requires password (common malware passwords failed)'
                        is_password_protected = True
                        encryption_method = 'Unknown (7z/RAR/TAR)'

                except Exception as e:
                    archive_state = 'extraction_failed'
                    archive_state_detail = f'Extraction failed: {str(e)}'
            else:
                archive_state = 'extracted'
                archive_state_detail = f'Successfully extracted {len(extracted_files)} file(s)'

            return jsonify({
                'status': 'success',
                'tool': 'archive-extractor',
                'total_files': len(extracted_files),
                'total_size': total_size,
                'file_types': file_types,
                'files': extracted_files[:100],  # Limit response size
                'nested_archives': [f for f in extracted_files if f.get('is_archive')],
                'is_suspicious': total_size > MAX_EXTRACT_SIZE * 0.8,  # Warn if approaching limit
                'archive_state': archive_state,  # NEW: empty | password_protected | extraction_failed | extracted
                'archive_state_detail': archive_state_detail,  # NEW: Human-readable explanation
                'password_protected': is_password_protected,  # NEW: Boolean flag
                'encryption_method': encryption_method  # NEW: Encryption type
            }), 200

        finally:
            # Cleanup
            shutil.rmtree(extract_dir, ignore_errors=True)
            os.unlink(archive_path)

    except Exception as e:
        logger.error(f"Archive extractor error: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


def extract_archive(archive_path, extract_dir, depth=0, max_depth=3):
    """Recursively extract archive"""
    if depth >= max_depth:
        logger.warning(f"Max extraction depth {max_depth} reached")
        return []

    extracted_files = []
    file_count = 0

    # Detect archive type by extension
    ext = Path(archive_path).suffix.lower()

    # Common malware analysis passwords
    common_passwords = [None, b'infected', b'password', b'malware']

    try:
        if ext == '.zip':
            zf = None
            password_used = None

            # Try to open with different passwords
            for pwd in common_passwords:
                try:
                    zf = zipfile.ZipFile(archive_path, 'r')
                    # Test if encrypted by trying to read first file
                    first_file = zf.namelist()[0] if zf.namelist() else None
                    if first_file:
                        zf.read(first_file, pwd=pwd)
                    password_used = pwd
                    logger.info(f"ZIP opened successfully" + (f" with password: {pwd.decode() if pwd else 'none'}" if pwd else ""))
                    break
                except RuntimeError as e:
                    if 'password' in str(e).lower() or 'encrypted' in str(e).lower():
                        continue  # Try next password
                    else:
                        raise  # Different error, re-raise
                except Exception:
                    if pwd is None:
                        continue  # Try with password
                    raise

            if zf:
                for member in zf.namelist():
                    if file_count >= MAX_FILES:
                        break

                    # Security: prevent path traversal
                    if '..' in member or member.startswith('/'):
                        logger.warning(f"Suspicious path detected: {member}")
                        continue

                    try:
                        info = zf.getinfo(member)
                        zf.extract(member, extract_dir, pwd=password_used)
                        extracted_path = os.path.join(extract_dir, member)

                        file_info = {
                            'name': member,
                            'size': info.file_size,
                            'compressed_size': info.compress_size,
                            'is_archive': member.lower().endswith(('.zip', '.7z', '.tar', '.gz'))
                        }
                        extracted_files.append(file_info)
                        file_count += 1

                        # Recursively extract nested archives
                        if file_info['is_archive'] and os.path.isfile(extracted_path):
                            nested = extract_archive(extracted_path, extract_dir, depth + 1, max_depth)
                            extracted_files.extend(nested)

                    except Exception as e:
                        logger.warning(f"Failed to extract {member}: {e}")

                zf.close()

        elif ext == '.7z':
            # Try common passwords for 7z
            for pwd in common_passwords:
                pwd_str = pwd.decode() if pwd else None
                try:
                    szf = py7zr.SevenZipFile(archive_path, 'r', password=pwd_str)
                    logger.info(f"7Z opened successfully" + (f" with password: {pwd_str}" if pwd_str else ""))
                    break
                except Exception as e:
                    if 'password' in str(e).lower() or 'encrypted' in str(e).lower():
                        continue
                    szf = None
                    break

            if not szf:
                logger.warning(f"Could not open encrypted 7z file with common passwords")
                return []

            for name, info in szf.list():
                if file_count >= MAX_FILES:
                    break

                if '..' in name or name.startswith('/'):
                    continue

                file_info = {
                    'name': name,
                    'size': info.uncompressed,
                    'compressed_size': info.compressed,
                    'is_archive': name.lower().endswith(('.zip', '.7z', '.tar', '.gz'))
                }
                extracted_files.append(file_info)
                file_count += 1

            # Extract all at once for 7z
            szf.extractall(path=extract_dir)
            szf.close()

    except Exception as e:
        logger.error(f"Extraction failed for {archive_path}: {e}")

    return extracted_files


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
