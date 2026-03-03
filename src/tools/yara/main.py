"""
YARA malware scanner with embedded rules
Scans files with pre-defined YARA signatures for malware detection
"""
import os
import tempfile
import logging
import yara
from flask import Flask, request, jsonify
from google.cloud import storage

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
storage_client = storage.Client(project=PROJECT_ID)

# Embedded YARA rules (simplified with valid syntax)
YARA_RULES = """
rule Ransomware_Indicators {
    meta:
        description = "Detects common ransomware indicators"
        severity = "critical"
    strings:
        $encrypt = "CryptEncrypt" nocase
        $ransom = "bitcoin" nocase
        $locked = ".locked" nocase
        $readme = "README" nocase
    condition:
        any of them
}

rule Backdoor_Capabilities {
    meta:
        description = "Detects backdoor/remote access capabilities"
        severity = "critical"
    strings:
        $net = "socket" nocase
        $connect = "connect" nocase
        $cmd = "cmd.exe" nocase
    condition:
        any of them
}

rule Credential_Theft {
    meta:
        description = "Detects credential theft patterns"
        severity = "high"
    strings:
        $pass = "password" nocase
        $cred = "credential" nocase
        $lsass = "lsass" nocase
    condition:
        any of them
}

rule Code_Injection {
    meta:
        description = "Detects code injection techniques"
        severity = "high"
    strings:
        $inject = "VirtualAllocEx"
        $write = "WriteProcessMemory"
        $create = "CreateRemoteThread"
    condition:
        2 of them
}

rule Persistence_Mechanisms {
    meta:
        description = "Detects persistence mechanisms"
        severity = "medium"
    strings:
        $reg = "RegSetValue" nocase
        $svc = "CreateService" nocase
        $schtask = "schtasks" nocase
    condition:
        any of them
}

rule Anti_Analysis {
    meta:
        description = "Detects anti-analysis/sandbox evasion"
        severity = "medium"
    strings:
        $vm = "VMware" nocase
        $dbg = "IsDebuggerPresent"
        $sleep = "Sleep"
    condition:
        any of them
}

rule Keylogger {
    meta:
        description = "Detects keylogger functionality"
        severity = "high"
    strings:
        $key = "GetAsyncKeyState"
        $hook = "SetWindowsHookEx"
        $log = "log" nocase
    condition:
        any of them
}

rule Network_Scanner {
    meta:
        description = "Detects network scanning capabilities"
        severity = "medium"
    strings:
        $scan = "socket"
        $icmp = "ICMP" nocase
        $port = "port" nocase
    condition:
        2 of them
}

rule Dropper_Loader {
    meta:
        description = "Detects dropper/loader functionality"
        severity = "medium"
    strings:
        $create = "CreateFile"
        $write = "WriteFile"
        $download = "URLDownloadToFile"
    condition:
        2 of them
}

rule Suspicious_Strings {
    meta:
        description = "Detects suspicious system paths and keywords"
        severity = "low"
    strings:
        $admin = "admin" nocase
        $system32 = "system32" nocase
        $temp = "temp" nocase
        $powershell = "powershell" nocase
    condition:
        2 of them
}
"""


@app.route('/health', methods=['GET'])
def health():
    return jsonify({'status': 'healthy', 'service': 'yara'}), 200


@app.route('/analyze', methods=['POST'])
def analyze():
    """
    Scan file with YARA rules

    Request: {"gcs_uri": "gs://bucket/path/to/file", "analysis_id": "..."}
    Response: {"status": "success", "matches": [...]}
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
            # Compile YARA rules
            rules = yara.compile(source=YARA_RULES)

            # Scan file
            matches = rules.match(tmp_path)

            # Format results
            result_matches = []
            is_malicious = False

            for match in matches:
                severity = match.meta.get('severity', 'unknown')

                # Mark as malicious if critical or high severity
                if severity in ['critical', 'high']:
                    is_malicious = True

                # Get matched strings (limited to 10 per rule)
                matched_strings = []
                for string_match in match.strings[:10]:
                    # StringMatch has: identifier, instances (list of tuples)
                    for instance in string_match.instances[:5]:  # Max 5 instances per string
                        matched_strings.append({
                            'offset': instance.offset,
                            'identifier': string_match.identifier,
                            'data': instance.matched_data.decode('utf-8', errors='ignore')[:100]
                        })

                result_matches.append({
                    'rule': match.rule,
                    'tags': match.tags,
                    'meta': match.meta,
                    'strings': matched_strings
                })

            return jsonify({
                'status': 'success',
                'is_malicious': is_malicious,
                'matches': result_matches,
                'total_matches': len(result_matches)
            }), 200

        finally:
            # Cleanup
            os.unlink(tmp_path)

    except Exception as e:
        logger.error(f"YARA analysis failed: {e}", exc_info=True)
        return jsonify({'status': 'error', 'error': str(e)}), 500


if __name__ == '__main__':
    app.run(host='0.0.0.0', port=int(os.environ.get('PORT', 8080)))
