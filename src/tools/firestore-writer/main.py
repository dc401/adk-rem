"""
Firestore Writer Service
SCHEMA: Collection per sample (sanitized_filename), Document per tool/agent with timestamp
Structure: {sanitized_filename}/ -> scan-YYYYMMDD-HH-MM-SS-metadata, scan-YYYYMMDD-HH-MM-SS-yara, etc.
analysis_id format: {sanitized_filename}:scan-YYYYMMDD-HH-MM-SS
"""
import os
import logging
from datetime import datetime, timezone
from flask import Flask, request, jsonify
from google.cloud import firestore

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)

app = Flask(__name__)
PROJECT_ID = os.getenv('PROJECT_ID')
if not PROJECT_ID:
    raise ValueError("PROJECT_ID environment variable is required")
DATABASE_NAME = os.getenv('FIRESTORE_DATABASE', '(default)')

db = firestore.Client(project=PROJECT_ID, database=DATABASE_NAME)
logger.info(f"Connected to Firestore database: {DATABASE_NAME}")

def sanitize_collection_name(filename: str) -> str:
    """
    Sanitize binary filename for use as Firestore collection name
    Prevents command injection via malicious filenames
    """
    import re

    # Remove extension
    name = filename.rsplit('.', 1)[0] if filename else 'unknown'

    # Allow only alphanumeric, hyphens, underscores (no path separators, no special chars)
    # Firestore collection names: must match [a-zA-Z0-9_-]+
    sanitized = re.sub(r'[^a-zA-Z0-9_-]', '_', name)

    # Limit length (Firestore max 1500 chars, but keep reasonable)
    sanitized = sanitized[:200]

    # Must not be empty
    if not sanitized or sanitized == '_':
        sanitized = 'unknown_sample'

    return sanitized


@app.route('/health', methods=['GET'])
def health():
    return jsonify({
        'status': 'healthy',
        'service': 'firestore-writer',
        'schema': 'Collection per sample, document per tool'
    }), 200


@app.route('/create_analysis', methods=['POST'])
def create_analysis():
    """
    Create collection for sample with metadata document
    Collection: {sha256}_{timestamp}
    Document: metadata
    """
    try:
        data = request.get_json()

        # Collection = SANITIZED binary filename
        # Document = scan-YYYYMMDD-HH-MM-SS-{tool}
        sample_name = data.get('sample_name', '')
        sha256 = data.get('sample_sha256', '')

        # Sanitize filename for security (prevent injection via malicious filenames)
        collection_name = sanitize_collection_name(sample_name)

        now = datetime.now(timezone.utc)
        # Document timestamp: scan-20260221-23-45-10
        scan_timestamp = now.strftime('scan-%Y%m%d-%H-%M-%S')

        is_redteam = sample_name.lower().startswith('redteam-') if sample_name else False

        # Create metadata document for this scan
        # Path: {sha256}/scan-YYYYMMDD-HH-MM-SS-metadata
        # Timestamp FIRST for easy sorting (newest first)
        document_name = f"{scan_timestamp}-metadata"
        metadata_doc = {
            'sample_sha256': sha256,
            'sample_name': sample_name,
            'gcs_uri': data.get('gcs_uri'),
            'upload_timestamp': firestore.SERVER_TIMESTAMP,
            'analysis_start': firestore.SERVER_TIMESTAMP,
            'analysis_complete': None,
            'status': 'pending',
            'is_redteam': is_redteam,
            'file_size': data.get('file_size', 0),
            'file_type': data.get('file_type', 'unknown'),
            'scan_timestamp': scan_timestamp
        }

        # Write: {sha256}/metadata-scan-YYYYMMDD-HH-MM-SS
        db.collection(collection_name).document(document_name).set(metadata_doc)

        logger.info(f"Created {collection_name}/{document_name} for {sample_name}")

        # Return scan timestamp for tool writes
        analysis_id = f"{collection_name}:{scan_timestamp}"  # Format: {sha256}:scan-20260221-12-30-45

        return jsonify({
            'status': 'created',
            'analysis_id': analysis_id,  # Format: {sha256}:scan_{timestamp}
            'collection': collection_name,
            'document': document_name,
            'is_redteam': is_redteam
        }), 201

    except Exception as e:
        logger.error(f"Error creating analysis: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/write_tool_result', methods=['POST'])
def write_tool_result():
    """
    Write tool result as document in sample collection
    Path: {sha256}_{timestamp}/{tool_name}
    Document contains complete raw tool output

    Request:
    {
        "analysis_id": "sha256_timestamp",  # Collection name
        "tool_name": "yara",
        "status": "success",
        "result": { ... COMPLETE RAW tool output ... }
    }
    """
    try:
        data = request.get_json()
        analysis_id = data.get('analysis_id')  # Format: {sha256}:scan_{timestamp}
        tool_name = data.get('tool_name')
        status = data.get('status')
        result = data.get('result', {})

        if not analysis_id or not tool_name:
            return jsonify({'error': 'analysis_id and tool_name required'}), 400

        # Parse collection:scan_timestamp from analysis_id
        if ':' in analysis_id:
            collection_name, scan_timestamp = analysis_id.split(':', 1)
        else:
            # Fallback for old format
            collection_name = analysis_id
            scan_timestamp = 'scan-unknown'

        # Create tool-specific document
        # Path: {sha256}/scan-YYYYMMDD-HH-MM-SS-{tool}
        # Timestamp FIRST for easy sorting (newest scans first)
        document_name = f"{scan_timestamp}-{tool_name}"

        tool_doc = {
            **result,  # Unpack all raw tool data first
            'status': status,  # Then override with correct values
            'timestamp': firestore.SERVER_TIMESTAMP,
            'tool': tool_name  # Ensure tool name is correct (after unpacking result)
        }

        db.collection(collection_name).document(document_name).set(tool_doc)

        logger.info(f"Wrote {collection_name}/{document_name}")

        return jsonify({
            'status': 'written',
            'document_path': f"{collection_name}/{document_name}",
            'field': tool_name
        }), 200

    except Exception as e:
        logger.error(f"Error writing tool result: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/complete_analysis', methods=['POST'])
def complete_analysis():
    """
    Mark analysis complete and create summary document
    Updates: {sha256}_{timestamp}/metadata + creates summary document
    """
    try:
        data = request.get_json()
        collection_name = data.get('analysis_id')

        if not collection_name:
            return jsonify({'error': 'analysis_id required'}), 400

        # Parse collection name (might have :scan_timestamp format)
        if ':' in collection_name:
            collection_name, scan_timestamp = collection_name.split(':', 1)
        else:
            scan_timestamp = None

        # Get all documents from collection
        docs = db.collection(collection_name).stream()

        tool_results = {}
        scan_docs = []

        # If scan_timestamp provided, filter to that scan only
        for doc in docs:
            if scan_timestamp and not doc.id.startswith(scan_timestamp):
                continue  # Skip documents from other scans
            if doc.id.endswith('-metadata') or doc.id.endswith('-summary'):
                continue  # Skip metadata and summary
            scan_docs.append(doc)
            tool_name = doc.id.split('-')[-1]  # Extract tool name
            tool_results[tool_name] = doc.to_dict()

        # Calculate summary
        total_tools = len(tool_results)
        successful_tools = sum(1 for r in tool_results.values() if r.get('status') == 'success')

        # Simple threat scoring
        threat_score = 0
        verdict = 'clean'
        key_findings = []

        # YARA
        if 'yara' in tool_results and tool_results['yara'].get('is_malicious'):
            threat_score += 30
            matches = tool_results['yara'].get('matches', [])
            for match in matches[:3]:
                key_findings.append(f"YARA: {match.get('rule')}")

        # CAPA
        if 'capa' in tool_results:
            caps = tool_results['capa'].get('capabilities', [])
            if len(caps) > 0:
                threat_score += min(len(caps) * 10, 40)
                for cap in caps[:2]:
                    key_findings.append(f"CAPA: {cap.get('name', 'Unknown')}")

        # Verdict
        if threat_score >= 60:
            verdict = 'malicious'
        elif threat_score >= 30:
            verdict = 'suspicious'
        else:
            verdict = 'clean'

        # Create summary document for this scan
        # Path: {collection}/scan-{timestamp}-summary
        if not scan_timestamp and scan_docs:
            # Extract scan timestamp from first document
            first_doc_id = scan_docs[0].id
            scan_timestamp = '-'.join(first_doc_id.split('-')[:-1])  # Remove tool name

        summary_doc_name = f"{scan_timestamp}-summary"

        # Write summary document
        db.collection(collection_name).document(summary_doc_name).set({
            'total_tools_run': total_tools,
            'successful_tools': successful_tools,
            'threat_score': threat_score,
            'verdict': verdict,
            'key_findings': key_findings,
            'generated_at': firestore.SERVER_TIMESTAMP,
            'tool': 'summary'
        })

        # Update metadata document status
        if scan_timestamp:
            metadata_doc_name = f"{scan_timestamp}-metadata"
            db.collection(collection_name).document(metadata_doc_name).update({
                'status': 'completed',
                'analysis_complete': firestore.SERVER_TIMESTAMP,
                'verdict': verdict,
                'threat_score': threat_score
            })

        logger.info(f"Completed {collection_name}/{summary_doc_name}: {verdict} (score: {threat_score})")

        return jsonify({
            'status': 'completed',
            'collection': collection_name,
            'summary_document': summary_doc_name,
            'verdict': verdict,
            'threat_score': threat_score
        }), 200

    except Exception as e:
        logger.error(f"Error completing analysis: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


@app.route('/check_active_analysis', methods=['POST'])
def check_active_analysis():
    """
    Check if an active analysis exists for a given SHA256
    Returns: {active_analysis_exists: bool, analysis_id: str, status: str}
    Used for idempotency checking to prevent duplicate processing
    """
    try:
        data = request.get_json()
        sha256 = data.get('sha256', '')

        if not sha256:
            return jsonify({'error': 'sha256 required'}), 400

        logger.info(f"Checking for active analysis: {sha256[:16]}...")

        # Query all collections for metadata documents with this SHA256
        # Look for documents with status 'pending' or 'in_progress'
        # Note: Firestore doesn't support cross-collection queries, so we need to search by SHA256 field

        # Strategy: Check recent collections (sorted by timestamp descending)
        # Active analyses should be in recently created collections
        collections = db.collections()

        for collection in collections:
            # Query for metadata documents in this collection with matching SHA256
            docs = collection.where('sample_sha256', '==', sha256).stream()

            for doc in docs:
                doc_data = doc.to_dict()
                status = doc_data.get('status', '')

                # Check if analysis is still active
                if status in ['pending', 'in_progress', 'running']:
                    analysis_id = f"{collection.id}:{doc_data.get('scan_timestamp', 'unknown')}"
                    logger.info(f"Found active analysis: {analysis_id} (status: {status})")
                    return jsonify({
                        'active_analysis_exists': True,
                        'analysis_id': analysis_id,
                        'status': status,
                        'collection': collection.id,
                        'started': doc_data.get('analysis_start')
                    }), 200

        # No active analysis found
        logger.info(f"No active analysis found for {sha256[:16]}...")
        return jsonify({
            'active_analysis_exists': False,
            'sha256': sha256
        }), 200

    except Exception as e:
        logger.error(f"Error checking active analysis: {e}", exc_info=True)
        return jsonify({
            'error': str(e),
            'active_analysis_exists': False  # Fail open to avoid blocking
        }), 500


@app.route('/get_analysis', methods=['GET'])
def get_analysis():
    """
    Get all documents from sample collection
    Path: {sha256}_{timestamp}/ -> all documents

    Query params:
    - analysis_id: collection name (sha256_timestamp)
    """
    try:
        collection_name = request.args.get('analysis_id')

        if not collection_name:
            return jsonify({'error': 'analysis_id required'}), 400

        # Get all documents from collection
        docs = db.collection(collection_name).stream()

        result = {
            'collection': collection_name,
            'documents': {}
        }

        for doc in docs:
            result['documents'][doc.id] = doc.to_dict()

        if 'metadata' not in result['documents']:
            return jsonify({'error': 'Analysis not found'}), 404

        return jsonify(result), 200

    except Exception as e:
        logger.error(f"Error getting analysis: {e}", exc_info=True)
        return jsonify({'error': str(e)}), 500


if __name__ == '__main__':
    port = int(os.getenv('PORT', 8080))
    app.run(host='0.0.0.0', port=port)
