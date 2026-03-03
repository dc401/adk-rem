"""
Script-based malware analyzer
Analyzes PowerShell, JavaScript, Python, VBScript, Bash, Batch, HTA scripts
Provides basic deobfuscation and raw content for LLM analysis
"""
import os
import re
import base64
import tempfile
import logging
from flask import Flask, request, jsonify
from google.cloud import storage
import html

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)


def detect_script_type(content: str, filename: str) -> str:
    """Detect script type from content and filename"""
    content_lower = content[:500].lower()
    filename_lower = filename.lower()

    # HTA files
    if filename_lower.endswith('.hta') or '<hta:application' in content_lower:
        return 'HTA'

    # PowerShell
    if filename_lower.endswith(('.ps1', '.psm1', '.psd1')):
        return 'PowerShell'
    if any(keyword in content_lower for keyword in ['param(', 'invoke-expression', '$env:', 'get-content', 'new-object']):
        return 'PowerShell'

    # VBScript
    if filename_lower.endswith(('.vbs', '.vbe')):
        return 'VBScript'
    if any(keyword in content_lower for keyword in ['wscript.', 'createobject(', 'dim ', 'set ']):
        return 'VBScript'

    # JavaScript
    if filename_lower.endswith(('.js', '.jse')):
        return 'JavaScript'
    if any(keyword in content_lower for keyword in ['function(', 'var ', 'const ', 'eval(', 'activexobject']):
        return 'JavaScript'

    # Python
    if filename_lower.endswith('.py'):
        return 'Python'
    if content.startswith('#!') and 'python' in content_lower:
        return 'Python'
    if any(keyword in content_lower for keyword in ['import ', 'def ', '__name__', 'exec(']):
        return 'Python'

    # Batch
    if filename_lower.endswith(('.bat', '.cmd')):
        return 'Batch'
    if content.startswith('@echo') or 'rem ' in content_lower:
        return 'Batch'

    # Bash
    if content.startswith('#!/bin/bash') or content.startswith('#!/bin/sh'):
        return 'Bash'
    if filename_lower.endswith('.sh'):
        return 'Bash'

    return 'Unknown'


def deobfuscate_powershell(content: str) -> dict:
    """Basic PowerShell deobfuscation"""
    deobfuscated = content
    techniques = []

    # Base64 encoded commands
    b64_pattern = r'frombase64string\([\'"]([A-Za-z0-9+/=]+)[\'"]\)'
    matches = re.findall(b64_pattern, deobfuscated, re.IGNORECASE)
    for match in matches:
        try:
            decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
            deobfuscated = deobfuscated.replace(match, f'\n# DECODED: {decoded}\n')
            techniques.append('Base64 encoding')
        except:
            pass

    # Character substitution (-replace, -join)
    if '-replace' in deobfuscated.lower():
        techniques.append('Character replacement')

    if '-join' in deobfuscated.lower():
        techniques.append('Character joining')

    # String concatenation obfuscation
    if re.search(r'\$\w+\s*\+\s*\$\w+\s*\+', deobfuscated):
        techniques.append('String concatenation')

    # Invoke-Expression / IEX
    if re.search(r'(invoke-expression|iex)\s', deobfuscated, re.IGNORECASE):
        techniques.append('Dynamic execution (IEX)')

    # Invoke-Obfuscation markers
    if re.search(r'\$\{[^}]+\}', deobfuscated):
        techniques.append('Variable obfuscation')

    return {
        'deobfuscated': deobfuscated,
        'techniques': list(set(techniques)),
        'obfuscation_level': 'high' if len(techniques) >= 3 else 'medium' if len(techniques) >= 1 else 'low'
    }


def deobfuscate_javascript(content: str) -> dict:
    """Basic JavaScript deobfuscation"""
    deobfuscated = content
    techniques = []

    # Unescape sequences
    if 'unescape(' in deobfuscated:
        techniques.append('URL encoding (unescape)')
        # Basic unescape pattern
        unescape_pattern = r'unescape\([\'"]([^\'"]+)[\'"]\)'
        matches = re.findall(unescape_pattern, deobfuscated)
        for match in matches:
            try:
                import urllib.parse
                decoded = urllib.parse.unquote(match)
                deobfuscated = deobfuscated.replace(match, f'\n// DECODED: {decoded}\n')
            except:
                pass

    # Hex encoding
    if re.search(r'\\x[0-9a-fA-F]{2}', deobfuscated):
        techniques.append('Hex encoding')

    # Eval obfuscation
    if 'eval(' in deobfuscated:
        techniques.append('Dynamic execution (eval)')

    # String.fromCharCode
    if 'fromCharCode' in deobfuscated:
        techniques.append('Character code obfuscation')

    # Base64
    b64_pattern = r'atob\([\'"]([A-Za-z0-9+/=]+)[\'"]\)'
    matches = re.findall(b64_pattern, deobfuscated)
    for match in matches:
        try:
            decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
            deobfuscated = deobfuscated.replace(match, f'\n// DECODED: {decoded}\n')
            techniques.append('Base64 encoding')
        except:
            pass

    return {
        'deobfuscated': deobfuscated,
        'techniques': list(set(techniques)),
        'obfuscation_level': 'high' if len(techniques) >= 3 else 'medium' if len(techniques) >= 1 else 'low'
    }


def deobfuscate_python(content: str) -> dict:
    """Basic Python deobfuscation"""
    deobfuscated = content
    techniques = []

    # Base64
    b64_pattern = r'base64\.b64decode\([\'"]([A-Za-z0-9+/=]+)[\'"]\)'
    matches = re.findall(b64_pattern, deobfuscated)
    for match in matches:
        try:
            decoded = base64.b64decode(match).decode('utf-8', errors='ignore')
            deobfuscated = deobfuscated.replace(match, f'\n# DECODED: {decoded}\n')
            techniques.append('Base64 encoding')
        except:
            pass

    # exec/eval obfuscation
    if re.search(r'\b(exec|eval)\(', deobfuscated):
        techniques.append('Dynamic execution')

    # Compile obfuscation
    if 'compile(' in deobfuscated:
        techniques.append('Code compilation')

    # Marshal (bytecode)
    if 'marshal.' in deobfuscated:
        techniques.append('Marshal bytecode')

    return {
        'deobfuscated': deobfuscated,
        'techniques': list(set(techniques)),
        'obfuscation_level': 'high' if len(techniques) >= 2 else 'medium' if len(techniques) >= 1 else 'low'
    }


def deobfuscate_vbscript(content: str) -> dict:
    """Basic VBScript deobfuscation"""
    deobfuscated = content
    techniques = []

    # Execute / ExecuteGlobal
    if re.search(r'\b(execute|executeglobal)\s*\(', deobfuscated, re.IGNORECASE):
        techniques.append('Dynamic execution')

    # Chr() obfuscation
    if re.search(r'chr\(\d+\)', deobfuscated, re.IGNORECASE):
        techniques.append('Character code obfuscation')

    # String concatenation
    if re.search(r'&\s*_\s*&', deobfuscated):
        techniques.append('String concatenation')

    return {
        'deobfuscated': deobfuscated,
        'techniques': list(set(techniques)),
        'obfuscation_level': 'medium' if len(techniques) >= 1 else 'low'
    }


def extract_hta_scripts(content: str) -> dict:
    """Extract embedded scripts from HTA file"""
    techniques = []
    embedded_scripts = []

    # Extract VBScript blocks
    vbs_pattern = r'<script[^>]*language=["\']?vbscript["\']?[^>]*>(.*?)</script>'
    vbs_matches = re.findall(vbs_pattern, content, re.IGNORECASE | re.DOTALL)
    for script in vbs_matches:
        embedded_scripts.append({
            'type': 'VBScript',
            'content': html.unescape(script.strip())
        })
        techniques.append('Embedded VBScript')

    # Extract JavaScript blocks
    js_pattern = r'<script[^>]*language=["\']?javascript["\']?[^>]*>(.*?)</script>'
    js_matches = re.findall(js_pattern, content, re.IGNORECASE | re.DOTALL)
    for script in js_matches:
        embedded_scripts.append({
            'type': 'JavaScript',
            'content': html.unescape(script.strip())
        })
        techniques.append('Embedded JavaScript')

    # Generic script blocks
    if not embedded_scripts:
        generic_pattern = r'<script[^>]*>(.*?)</script>'
        generic_matches = re.findall(generic_pattern, content, re.IGNORECASE | re.DOTALL)
        for script in generic_matches:
            embedded_scripts.append({
                'type': 'Unknown',
                'content': html.unescape(script.strip())
            })

    return {
        'embedded_scripts': embedded_scripts,
        'techniques': list(set(techniques)),
        'obfuscation_level': 'medium' if techniques else 'low'
    }


def analyze_script(content: str, filename: str) -> dict:
    """Main script analysis logic"""
    script_type = detect_script_type(content, filename)

    result = {
        'script_type': script_type,
        'raw_content': content,
        'file_size': len(content),
        'line_count': len(content.splitlines())
    }

    # Deobfuscate based on type
    if script_type == 'PowerShell':
        deobf = deobfuscate_powershell(content)
        result.update(deobf)

    elif script_type == 'JavaScript':
        deobf = deobfuscate_javascript(content)
        result.update(deobf)

    elif script_type == 'Python':
        deobf = deobfuscate_python(content)
        result.update(deobf)

    elif script_type == 'VBScript':
        deobf = deobfuscate_vbscript(content)
        result.update(deobf)

    elif script_type == 'HTA':
        hta_result = extract_hta_scripts(content)
        result.update(hta_result)
        result['deobfuscated'] = content  # Keep original HTA

    else:
        # Bash, Batch, Unknown - no deobfuscation, just provide raw content
        result['deobfuscated'] = content
        result['techniques'] = []
        result['obfuscation_level'] = 'unknown'

    # Detect suspicious patterns
    suspicious = []
    content_lower = content.lower()

    if any(cmd in content_lower for cmd in ['downloadfile', 'downloadstring', 'invoke-webrequest', 'wget', 'curl']):
        suspicious.append('Downloads content from web')

    if any(cmd in content_lower for cmd in ['invoke-expression', 'iex', 'eval(', 'exec(', 'execute(', 'executeglobal']):
        suspicious.append('Dynamic code execution')

    if any(cmd in content_lower for cmd in ['wscript.shell', 'shell.application', 'activexobject', 'new-object']):
        suspicious.append('Creates system objects')

    if any(cmd in content_lower for cmd in ['cmd.exe', '/c ', 'powershell.exe', 'mshta.exe', 'regsvr32', 'rundll32']):
        suspicious.append('Executes system commands')

    if re.search(r'(base64|frombase64|atob|b64decode)', content_lower):
        suspicious.append('Uses Base64 encoding')

    result['suspicious_indicators'] = suspicious

    return result


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'tool': 'script-analyzer',
        'supported_types': ['PowerShell', 'JavaScript', 'Python', 'VBScript', 'Bash', 'Batch', 'HTA']
    }), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """Analyze script-based malware"""
    script_path = None

    try:
        data = request.get_json()
        gcs_uri = data.get('gcs_uri')
        timeout = data.get('timeout', 120)

        if not gcs_uri:
            return jsonify({'error': 'gcs_uri required'}), 400

        # Download script from GCS
        bucket_name = gcs_uri.split('/')[2]
        blob_path = '/'.join(gcs_uri.split('/')[3:])
        bucket = storage_client.bucket(bucket_name)
        blob = bucket.blob(blob_path)

        # Get filename
        filename = blob_path.split('/')[-1]

        with tempfile.NamedTemporaryFile(delete=False, mode='w+b') as tmp:
            blob.download_to_filename(tmp.name)
            script_path = tmp.name

        # MIME validation: Check if file is text-based (scripts must be decodable)
        # First check if file appears to be binary (contains null bytes)
        with open(script_path, 'rb') as f:
            raw_data = f.read()

        # Check for binary indicators (null bytes in first 8KB suggest binary file)
        if b'\x00' in raw_data[:8192]:
            os.unlink(script_path)
            logger.info(f"File contains null bytes - appears to be binary, not script")
            return jsonify({
                'status': 'unsupported',
                'reason': 'File is not a text-based script (binary data detected)',
                'file_size': len(raw_data)
            }), 200

        # Read script content (try UTF-8, fallback to latin-1)
        try:
            content = raw_data.decode('utf-8')
        except UnicodeDecodeError:
            try:
                content = raw_data.decode('latin-1')
            except Exception as decode_error:
                os.unlink(script_path)
                logger.info(f"Unable to decode file as text: {decode_error}")
                return jsonify({
                    'status': 'unsupported',
                    'reason': 'File cannot be decoded as text script',
                    'error': str(decode_error)[:100]
                }), 200

        # Analyze
        analysis = analyze_script(content, filename)

        # Cleanup
        os.unlink(script_path)

        result = {
            'status': 'success',
            'tool': 'script-analyzer',
            **analysis
        }

        logger.info(f"Script analysis complete: {analysis['script_type']}, {analysis.get('obfuscation_level', 'unknown')} obfuscation")

        return jsonify(result), 200

    except Exception as e:
        # Cleanup on error
        if script_path and os.path.exists(script_path):
            os.unlink(script_path)

        logger.error(f"Script analysis error: {e}", exc_info=True)
        return jsonify({
            'status': 'error',
            'tool': 'script-analyzer',
            'error': str(e)
        }), 200  # Return 200 for consistency


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
