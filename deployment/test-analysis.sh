#!/bin/bash

# ADK-REM Test Analysis Script
# Copies malware samples to GCS intake bucket to trigger analysis
# Reads bucket name from deployment-state.json

set -e

#==============================================================================
# USER CONFIGURATION - UPDATE THESE VALUES
#==============================================================================
# Path to malware samples folder (change to your sample location)
SAMPLES_FOLDER="../_malware-samples"

# GCP Project ID (change 'xtec-lab' to your project ID)
PROJECT_ID="xtec-lab"
#==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
STATE_FILE="$SCRIPT_DIR/deployment-state.json"
TEST_LOG="$SCRIPT_DIR/test-analysis.log"

# Logging function
log_test() {
    local level=$1
    shift
    local message="$@"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$timestamp] [$level] $message" >> "$TEST_LOG"
    echo "[$level] $message"
}

# Print section header
section() {
    echo ""
    echo "======================================"
    echo "$1"
    echo "======================================"
}

# Print step
step() {
    echo "[STEP] $1"
}

# Print success
success() {
    echo "[SUCCESS] $1"
}

# Print error
error() {
    echo "[ERROR] $1"
}

# Get bucket name from deployment state
get_intake_bucket() {
    if [ ! -f "$STATE_FILE" ]; then
        error "Deployment state file not found: $STATE_FILE"
        error "Please run deploy.sh first to create infrastructure"
        exit 1
    fi

    # Extract malware-samples bucket name
    local bucket=$(python3 -c "
import json
import sys
try:
    with open('$STATE_FILE', 'r') as f:
        state = json.load(f)
    buckets = state.get('resources', {}).get('buckets', {})
    for bucket_name in buckets.keys():
        if 'malware-samples' in bucket_name:
            print(bucket_name)
            sys.exit(0)
    sys.exit(1)
except Exception as e:
    sys.exit(1)
" 2>/dev/null)

    if [ -z "$bucket" ]; then
        error "No malware-samples bucket found in deployment state"
        error "Please run deploy.sh first to create the intake bucket"
        exit 1
    fi

    echo "$bucket"
}

# Upload samples to GCS bucket
upload_samples() {
    local bucket_name=$1

    section "Uploading Malware Samples"

    # Expand tilde in path
    SAMPLES_FOLDER="${SAMPLES_FOLDER/#\~/$HOME}"

    # Check if samples folder exists
    if [ ! -d "$SAMPLES_FOLDER" ]; then
        error "Samples folder not found: $SAMPLES_FOLDER"
        echo ""
        echo "Please update SAMPLES_FOLDER in this script to point to your malware samples."
        echo "Edit: $0"
        echo ""
        exit 1
    fi

    # Count files in folder
    file_count=$(find "$SAMPLES_FOLDER" -type f 2>/dev/null | wc -l | tr -d ' ')

    if [ "$file_count" -eq 0 ]; then
        error "No files found in: $SAMPLES_FOLDER"
        exit 1
    fi

    echo "Found $file_count files in: $SAMPLES_FOLDER"
    echo "Uploading to: gs://$bucket_name/"
    echo ""

    # Upload each file
    local uploaded=0
    local failed=0

    while IFS= read -r file; do
        filename=$(basename "$file")
        step "Uploading: $filename"

        if gcloud storage cp "$file" "gs://$bucket_name/" --project="$PROJECT_ID" >> "$TEST_LOG" 2>&1; then
            success "Uploaded: $filename"
            log_test INFO "Uploaded: $filename to gs://$bucket_name/"
            uploaded=$((uploaded + 1))
        else
            error "Failed to upload: $filename"
            log_test ERROR "Failed to upload: $filename"
            failed=$((failed + 1))
        fi
    done < <(find "$SAMPLES_FOLDER" -type f)

    echo ""
    section "Upload Summary"
    echo "Total files: $file_count"
    echo "Uploaded: $uploaded"
    echo "Failed: $failed"
    echo ""

    if [ $uploaded -gt 0 ]; then
        echo "Malware samples uploaded successfully!"
        echo "Analysis will start automatically via Eventarc trigger."
        echo ""
        echo "Monitor analysis progress:"
        echo "  gcloud run services logs tail adk-rem-orchestrator --region=us-central1"
        echo ""
        echo "Check results in Firestore:"
        echo "  Database: adk-rem-db"
        echo "  Collection: analysis_results"
        echo ""
    fi
}

# Main
main() {
    section "ADK-REM Test Analysis"

    echo "Configuration:"
    echo "  Samples folder: $SAMPLES_FOLDER"
    echo "  Project ID: $PROJECT_ID"
    echo "  State file: $STATE_FILE"
    echo ""

    step "Reading deployment state"
    INTAKE_BUCKET=$(get_intake_bucket)
    success "Found intake bucket: $INTAKE_BUCKET"

    step "Checking gcloud authentication"
    if ! gcloud auth list --filter=status:ACTIVE --format="value(account)" &> /dev/null; then
        error "Not authenticated with gcloud"
        echo "Please run: gcloud auth login"
        exit 1
    fi
    success "Authenticated"

    step "Setting GCP project"
    gcloud config set project "$PROJECT_ID" &> /dev/null
    success "Project set: $PROJECT_ID"

    upload_samples "$INTAKE_BUCKET"

    echo "Test log: $TEST_LOG"
    echo ""
}

main "$@"
