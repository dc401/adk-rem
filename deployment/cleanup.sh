#!/bin/bash

# ADK-REM Cleanup Script
# Safely tears down all adk-rem resources
# Updates deployment-state.json manifest

set -e

#==============================================================================
# USER CONFIGURATION - UPDATE THESE VALUES FOR YOUR GCP PROJECT
#==============================================================================
# Your GCP Project ID (change 'xtec-lab' to your project ID)
PROJECT_ID="xtec-lab"

# GCP Region for all resources (change if needed)
REGION="us-central1"

# Resource name prefix (change if you want different naming)
PROJECT_PREFIX="adk-rem"

# Deletion cooldown settings (macOS gcloud fix)
DELETION_DELAY=2  # seconds between deletions (avoids multithreading issues)
FIRESTORE_COOLDOWN=300  # 5 minutes in seconds
#==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
STATE_FILE="$SCRIPT_DIR/deployment-state.json"
CLEANUP_LOG="$SCRIPT_DIR/cleanup.log"

# Retry configuration
MAX_RETRIES=1
RETRY_DELAY=3  # seconds

# Logging function
log_cleanup() {
    local level=$1
    shift
    local message="$@"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$timestamp] [$level] $message" >> "$CLEANUP_LOG"
    echo "[$level] $message"
}

# Retry wrapper for gcloud deletion commands
retry_delete() {
    local description=$1
    shift
    local cmd="$@"
    local attempt=1

    log_cleanup INFO "Attempting deletion: $description"

    while [ $attempt -le $((MAX_RETRIES + 1)) ]; do
        if [ $attempt -gt 1 ]; then
            log_cleanup WARN "Retry attempt $((attempt-1))/$MAX_RETRIES for: $description"
            sleep $RETRY_DELAY
        fi

        if eval "$cmd" >> "$CLEANUP_LOG" 2>&1; then
            log_cleanup SUCCESS "$description deleted (attempt $attempt)"
            sleep $DELETION_DELAY  # Cooldown between deletions
            return 0
        else
            local exit_code=$?
            log_cleanup WARN "$description deletion attempt $attempt failed (may not exist)"

            if [ $attempt -gt $MAX_RETRIES ]; then
                log_cleanup WARN "Max retries for: $description (continuing cleanup)"
                return $exit_code
            fi
        fi

        attempt=$((attempt + 1))
    done

    return 1
}

# Update state
update_state() {
    local resource_type=$1
    local resource_name=$2
    local status=$3
    local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    if [ ! -f "$STATE_FILE" ]; then
        return
    fi

    python3 -c "
import json
import sys

try:
    with open('$STATE_FILE', 'r') as f:
        state = json.load(f)

    # Ensure resources structure exists
    if 'resources' not in state:
        state['resources'] = {}

    # Ensure resource type exists
    if '$resource_type' not in state['resources']:
        state['resources']['$resource_type'] = {}

    # Update or create resource entry
    state['resources']['$resource_type']['$resource_name'] = {
        'status': '$status',
        'updated_at': '$timestamp'
    }

    with open('$STATE_FILE', 'w') as f:
        json.dump(state, f, indent=2)
except Exception as e:
    # Continue cleanup even if state update fails
    pass
"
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

# Check prerequisites
check_prerequisites() {
    section "Checking Prerequisites"

    # Check gcloud
    if ! command -v gcloud &> /dev/null; then
        error "gcloud CLI not found"
        exit 1
    fi
    success "gcloud CLI found"

    # Get project ID
    if [ -z "$PROJECT_ID" ]; then
        PROJECT_ID=$(gcloud config get-value project 2>/dev/null)
        if [ -z "$PROJECT_ID" ]; then
            error "PROJECT_ID not set. Set with: export PROJECT_ID=your-project-id"
            exit 1
        fi
    fi
    success "Project ID: $PROJECT_ID"

    gcloud config set project "$PROJECT_ID" &> /dev/null

    echo ""
    echo "Configuration:"
    echo "  Project ID: $PROJECT_ID"
    echo "  Region: $REGION"
    echo "  Prefix: $PROJECT_PREFIX"
    echo ""
}

# Delete Eventarc triggers
delete_triggers() {
    section "Deleting Eventarc Triggers"

    TRIGGER_NAME="${PROJECT_PREFIX}-gcs-trigger"

    if gcloud eventarc triggers describe "$TRIGGER_NAME" --location="$REGION" --project="$PROJECT_ID" &> /dev/null; then
        retry_delete "Eventarc trigger: $TRIGGER_NAME" \
            "gcloud eventarc triggers delete '$TRIGGER_NAME' \
                --location='$REGION' \
                --project='$PROJECT_ID' \
                --quiet"

        if [ $? -eq 0 ]; then
            update_state "triggers" "$TRIGGER_NAME" "deleted"
        fi
    else
        echo "Trigger not found (may already be deleted)"
    fi
}

# Delete Cloud Run services
delete_services() {
    section "Deleting Cloud Run Services"

    # Get all adk-rem services
    SERVICES=$(gcloud run services list --region="$REGION" --project="$PROJECT_ID" --format="value(metadata.name)" 2>/dev/null | grep "^${PROJECT_PREFIX}-" || true)

    if [ -z "$SERVICES" ]; then
        echo "No services found with prefix: $PROJECT_PREFIX"
        return
    fi

    # Count services
    service_count=$(echo "$SERVICES" | wc -l | tr -d ' ')
    echo "Found $service_count services to delete"
    echo "Deleting sequentially with retry logic..."
    echo ""

    local count=0
    for service in $SERVICES; do
        count=$((count + 1))
        step "[$count/$service_count] Deleting service: $service"

        retry_delete "Cloud Run service: $service" \
            "gcloud run services delete '$service' \
                --region='$REGION' \
                --project='$PROJECT_ID' \
                --quiet"

        if [ $? -eq 0 ]; then
            update_state "services" "$service" "deleted"
        fi
    done
}

# Delete service account
delete_service_account() {
    local force_mode=$1
    section "Deleting Service Account"

    SERVICE_ACCOUNT_EMAIL="${PROJECT_PREFIX}-runtime@${PROJECT_ID}.iam.gserviceaccount.com"

    step "Deleting service account: $SERVICE_ACCOUNT_EMAIL"

    if gcloud iam service-accounts describe "$SERVICE_ACCOUNT_EMAIL" --project="$PROJECT_ID" &> /dev/null; then
        local confirm="y"
        if ! $force_mode; then
            read -p "Delete service account $SERVICE_ACCOUNT_EMAIL? (y/N): " confirm
        else
            echo "[FORCE MODE] Auto-confirming service account deletion"
        fi

        if [[ $confirm == [yY] ]]; then
            # Remove IAM policy bindings first
            echo "  Removing IAM policy bindings..."
            gcloud projects remove-iam-policy-binding "$PROJECT_ID" \
                --member="serviceAccount:$SERVICE_ACCOUNT_EMAIL" \
                --role="roles/run.invoker" \
                --quiet 2>/dev/null || true

            gcloud projects remove-iam-policy-binding "$PROJECT_ID" \
                --member="serviceAccount:$SERVICE_ACCOUNT_EMAIL" \
                --role="roles/datastore.user" \
                --quiet 2>/dev/null || true

            gcloud projects remove-iam-policy-binding "$PROJECT_ID" \
                --member="serviceAccount:$SERVICE_ACCOUNT_EMAIL" \
                --role="roles/storage.objectAdmin" \
                --quiet 2>/dev/null || true

            gcloud projects remove-iam-policy-binding "$PROJECT_ID" \
                --member="serviceAccount:$SERVICE_ACCOUNT_EMAIL" \
                --role="roles/secretmanager.secretAccessor" \
                --quiet 2>/dev/null || true

            gcloud projects remove-iam-policy-binding "$PROJECT_ID" \
                --member="serviceAccount:$SERVICE_ACCOUNT_EMAIL" \
                --role="roles/aiplatform.user" \
                --quiet 2>/dev/null || true

            gcloud projects remove-iam-policy-binding "$PROJECT_ID" \
                --member="serviceAccount:$SERVICE_ACCOUNT_EMAIL" \
                --role="roles/eventarc.eventReceiver" \
                --quiet 2>/dev/null || true

            # Delete service account
            gcloud iam service-accounts delete "$SERVICE_ACCOUNT_EMAIL" \
                --project="$PROJECT_ID" \
                --quiet 2>/dev/null || {
                error "Failed to delete service account (may already be deleted)"
            }
            success "Deleted service account: $SERVICE_ACCOUNT_EMAIL"

            # Update state file (continue even if this fails)
            update_state "service_accounts" "${PROJECT_PREFIX}-runtime" "deleted" 2>/dev/null || true
        else
            echo "  Skipped: $SERVICE_ACCOUNT_EMAIL"
        fi
    else
        echo "  Service account not found (may already be deleted)"
    fi

    sleep $DELETION_DELAY
}

# Delete secrets
delete_secrets() {
    local force_mode=$1
    section "Deleting Secrets"

    SECRET_NAME="${PROJECT_PREFIX}-gti-key"

    step "Deleting secret: $SECRET_NAME"

    if gcloud secrets describe "$SECRET_NAME" --project="$PROJECT_ID" &> /dev/null; then
        local confirm="y"
        if ! $force_mode; then
            read -p "Delete secret $SECRET_NAME? This cannot be undone. (y/N): " confirm
        fi

        if [[ $confirm == [yY] ]]; then
            gcloud secrets delete "$SECRET_NAME" \
                --project="$PROJECT_ID" \
                --quiet 2>/dev/null || {
                error "Failed to delete secret (may already be deleted)"
            }
            success "Deleted secret: $SECRET_NAME"
            update_state "secrets" "$SECRET_NAME" "deleted"
        else
            echo "  Skipped: $SECRET_NAME"
        fi
    else
        echo "  Secret not found (may already be deleted)"
    fi
}

# Delete Firestore databases
delete_databases() {
    local force_mode=$1
    section "Deleting Firestore Databases"

    DATABASE_NAME="${PROJECT_PREFIX}-db"

    step "Checking database: $DATABASE_NAME"

    if gcloud firestore databases describe --database="$DATABASE_NAME" --project="$PROJECT_ID" &> /dev/null; then
        echo ""
        echo "WARNING: Firestore database deletion is PERMANENT!"
        echo "Database: $DATABASE_NAME"
        echo "Cooldown: ${FIRESTORE_COOLDOWN}s (5 min) before you can recreate"
        echo "Data Loss: All analysis results will be permanently deleted"
        echo ""

        local confirm="DELETE"
        if ! $force_mode; then
            read -p "Type 'DELETE' to confirm database deletion: " confirm
        else
            echo "[FORCE MODE] Auto-confirming database deletion"
        fi

        if [[ $confirm == "DELETE" ]]; then
            retry_delete "Firestore database: $DATABASE_NAME" \
                "gcloud firestore databases delete \
                    --database='$DATABASE_NAME' \
                    --project='$PROJECT_ID' \
                    --quiet"

            if [ $? -eq 0 ]; then
                update_state "databases" "$DATABASE_NAME" "deleted"
                echo ""
                echo "WARNING: Firestore cooldown - Cannot recreate database for ${FIRESTORE_COOLDOWN} seconds (5 minutes)"
                echo "If you redeploy immediately, use a different database name or wait."
                echo ""
            else
                error "Failed to delete database after retries (may already be deleted)"
            fi
        else
            echo "  Skipped: $DATABASE_NAME (you must type 'DELETE' to confirm)"
        fi
    else
        echo "  Database not found (may already be deleted)"
    fi
}

# Delete storage buckets
delete_buckets() {
    local force_mode=$1
    section "Deleting Storage Buckets"

    BUCKETS=$(gcloud storage buckets list --project="$PROJECT_ID" --format="value(name)" 2>/dev/null | grep "^${PROJECT_PREFIX}-" || true)

    if [ -z "$BUCKETS" ]; then
        echo "No buckets found with prefix: $PROJECT_PREFIX"
        return
    fi

    bucket_count=$(echo "$BUCKETS" | wc -l | tr -d ' ')

    echo ""
    echo "WARNING: Bucket deletion is permanent!"
    echo "The following $bucket_count buckets will be deleted:"
    echo "$BUCKETS"
    echo ""

    local confirm="yes"
    if ! $force_mode; then
        read -p "Delete all bucket contents and buckets? (yes/N): " confirm
    else
        echo "[FORCE MODE] Auto-confirming bucket deletion"
    fi

    if [[ ! $confirm == "yes" ]]; then
        echo "Skipping bucket deletion"
        return
    fi

    echo "Deleting buckets sequentially with retry logic..."
    echo ""

    local count=0
    for bucket in $BUCKETS; do
        count=$((count + 1))
        step "[$count/$bucket_count] Deleting bucket: $bucket"

        # Check if bucket has objects
        object_count=$(gcloud storage ls "gs://$bucket" 2>/dev/null | wc -l | tr -d ' ' || echo "0")

        if [ "$object_count" -gt 0 ]; then
            echo "  Deleting $object_count objects..."
            gcloud storage rm -r "gs://$bucket/**" --quiet 2>/dev/null || true
            sleep $DELETION_DELAY  # Pause after object deletion (macOS gcloud fix)
        fi

        retry_delete "Bucket: $bucket" \
            "gcloud storage buckets delete 'gs://$bucket' \
                --project='$PROJECT_ID' \
                --quiet"

        success "Deleted bucket: $bucket"
        update_state "buckets" "$bucket" "deleted"

        # Add delay between bucket deletions
        if [ $count -lt $bucket_count ]; then
            echo "  Waiting ${DELETION_DELAY}s before next deletion..."
            sleep $DELETION_DELAY
        fi
    done
}

# Delete container images
delete_images() {
    local force_mode=$1
    section "Deleting Container Images"

    step "Checking GCR images"

    IMAGES=$(gcloud container images list --repository="gcr.io/$PROJECT_ID" --format="value(name)" 2>/dev/null | grep "${PROJECT_PREFIX}" || true)

    if [ -n "$IMAGES" ]; then
        image_count=$(echo "$IMAGES" | wc -l | tr -d ' ')
        echo "Found $image_count images in GCR:"
        echo "$IMAGES"
        echo ""

        local confirm="y"
        if ! $force_mode; then
            read -p "Delete GCR images? (y/N): " confirm
        else
            echo "[FORCE MODE] Auto-confirming image deletion"
        fi

        if [[ $confirm == [yY] ]]; then
            echo "Deleting images sequentially with ${DELETION_DELAY}s delay..."
            echo ""

            local count=0
            for image in $IMAGES; do
                count=$((count + 1))
                step "[$count/$image_count] Deleting image: $image"

                retry_delete "Container image: $image" \
                    "gcloud container images delete '$image' --quiet"

                if [ $? -eq 0 ]; then
                    success "Deleted: $image"
                fi

                # Add delay between image deletions
                if [ $count -lt $image_count ]; then
                    sleep $DELETION_DELAY
                fi
            done

            success "Deleted all GCR images"
        else
            echo "Skipped GCR image deletion"
        fi
    else
        echo "No GCR images found with prefix: $PROJECT_PREFIX"
    fi
}

# Main cleanup
main() {
    local start_time=$(date +%s)
    local force_mode=false

    # Check for --force flag
    if [[ "$1" == "--force" ]]; then
        force_mode=true
    fi

    echo ""
    echo "==================================="
    echo "   ADK-REM Cleanup Script"
    echo "==================================="
    echo ""
    if $force_mode; then
        echo "[FORCE MODE] All confirmations bypassed"
        echo ""
    fi
    echo "WARNING: This will delete all adk-rem resources!"
    echo ""

    check_prerequisites

    echo "Resources to delete:"
    echo "  - Eventarc triggers"
    echo "  - Cloud Run services (with ${DELETION_DELAY}s delays)"
    echo "  - Service account (ADK-REM Runtime SA)"
    #echo "  - Secrets"
    echo "  - Firestore databases (${FIRESTORE_COOLDOWN}s cooldown)"
    echo "  - Storage buckets (with ${DELETION_DELAY}s delays)"
    echo "  - Container images (with ${DELETION_DELAY}s delays)"
    echo ""

    if ! $force_mode; then
        read -p "Continue with cleanup? (y/N): " confirm
        if [[ ! $confirm == [yY] ]]; then
            echo "Cleanup cancelled."
            exit 0
        fi
    else
        echo "Force mode enabled - proceeding automatically..."
        echo ""
    fi

    # Track if Firestore was deleted
    local firestore_deleted=false
    DATABASE_NAME="${PROJECT_PREFIX}-db"
    if gcloud firestore databases describe "$DATABASE_NAME" --project="$PROJECT_ID" &> /dev/null; then
        # Database exists - will prompt for deletion later
        firestore_deleted=true
    fi

    # Delete in reverse dependency order
    delete_triggers
    delete_services
    delete_service_account $force_mode  # Delete service account after services
    # NOTE: Secrets are NOT deleted to preserve API keys across redeploys (e.g., adk-rem-gti-key)
    # delete_secrets $force_mode

    # Deletions with confirmation (or auto-confirmed in force mode)
    delete_databases $force_mode
    delete_buckets $force_mode
    delete_images $force_mode

    local end_time=$(date +%s)
    local duration=$((end_time - start_time))

    section "Cleanup Complete"
    echo ""
    echo "Duration: ${duration}s"
    echo "State file: $STATE_FILE"
    echo ""

    # Show Firestore cooldown warning if database was deleted
    if $firestore_deleted; then
        if gcloud firestore databases describe "$DATABASE_NAME" --project="$PROJECT_ID" &> /dev/null 2>&1; then
            # Database still exists (user skipped deletion)
            :
        else
            # Database was deleted - show cooldown warning
            echo ""
            echo "======================================================"
            echo "WARNING: FIRESTORE COOLDOWN PERIOD - 5 MINUTES"
            echo "======================================================"
            echo "You cannot recreate the Firestore database '${DATABASE_NAME}'"
            echo "for ${FIRESTORE_COOLDOWN} seconds (5 minutes) after deletion."
            echo ""
            echo "Options:"
            echo "1. Wait 5 minutes before redeploying"
            echo "2. Use a different database name in deploy.sh"
            echo "3. Deploy to a different project"
            echo ""
            local wait_until=$(date -v+5M "+%H:%M:%S" 2>/dev/null || date -d "+5 minutes" "+%H:%M:%S" 2>/dev/null)
            echo "Safe to redeploy after: $wait_until"
            echo "======================================================"
            echo ""
        fi
    fi

    echo "All cleanup tasks completed."
    echo ""
}

main "$@"
