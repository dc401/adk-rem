#!/bin/bash

# ADK-REM Deployment Script
# Deploys complete malware analysis infrastructure to GCP
# Tracks state in deployment-state.json manifest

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
#==============================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PROJECT_ROOT="$(dirname "$SCRIPT_DIR")"
STATE_FILE="$SCRIPT_DIR/deployment-state.json"
DEPLOY_LOG="$SCRIPT_DIR/deployment.log"

# Retry configuration
MAX_RETRIES=1
RETRY_DELAY=3  # seconds
FIRESTORE_COOLDOWN=300  # 5 minutes in seconds (Firestore deletion cooldown)

# Logging function
log_deploy() {
    local level=$1
    shift
    local message="$@"
    local timestamp=$(date '+%Y-%m-%d %H:%M:%S')
    echo "[$timestamp] [$level] $message" >> "$DEPLOY_LOG"
    echo "[$level] $message"
}

# Retry wrapper for gcloud commands
retry_command() {
    local description=$1
    shift
    local cmd="$@"
    local attempt=1

    log_deploy INFO "Attempting: $description"

    while [ $attempt -le $((MAX_RETRIES + 1)) ]; do
        if [ $attempt -gt 1 ]; then
            log_deploy WARN "Retry attempt $((attempt-1))/$MAX_RETRIES for: $description"
            sleep $RETRY_DELAY
        fi

        if eval "$cmd" >> "$DEPLOY_LOG" 2>&1; then
            log_deploy SUCCESS "$description (attempt $attempt)"
            return 0
        else
            local exit_code=$?
            log_deploy ERROR "$description failed (attempt $attempt, exit code: $exit_code)"

            if [ $attempt -gt $MAX_RETRIES ]; then
                log_deploy ERROR "Max retries exceeded for: $description"
                return $exit_code
            fi
        fi

        attempt=$((attempt + 1))
    done

    return 1
}

# Initialize state file
init_state() {
    if [ ! -f "$STATE_FILE" ]; then
        cat > "$STATE_FILE" << EOF
{
  "version": "1.0",
  "deployed_at": "",
  "project_id": "",
  "region": "",
  "resources": {
    "buckets": {},
    "databases": {},
    "service_accounts": {},
    "secrets": {},
    "services": {},
    "triggers": {}
  }
}
EOF
    fi
}

# Update state
update_state() {
    local resource_type=$1
    local resource_name=$2
    local status=$3
    local timestamp=$(date -u +"%Y-%m-%dT%H:%M:%SZ")

    # Use Python to update JSON (more reliable than jq)
    python3 -c "
import json
import sys

with open('$STATE_FILE', 'r') as f:
    state = json.load(f)

# Ensure resources structure exists
if 'resources' not in state:
    state['resources'] = {}

# Ensure resource type exists
if '$resource_type' not in state['resources']:
    state['resources']['$resource_type'] = {}

state['resources']['$resource_type']['$resource_name'] = {
    'status': '$status',
    'updated_at': '$timestamp'
}
state['deployed_at'] = '$timestamp'
state['project_id'] = '$PROJECT_ID'
state['region'] = '$REGION'

with open('$STATE_FILE', 'w') as f:
    json.dump(state, f, indent=2)
"
}

# Get state
get_state() {
    local resource_type=$1
    local resource_name=$2

    python3 -c "
import json
import sys

try:
    with open('$STATE_FILE', 'r') as f:
        state = json.load(f)
    status = state.get('resources', {}).get('$resource_type', {}).get('$resource_name', {}).get('status', 'not_deployed')
    print(status)
except:
    print('not_deployed')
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
        error "gcloud CLI not found. Please install Google Cloud SDK."
        exit 1
    fi
    success "gcloud CLI found"

    # Check authenticated
    if ! gcloud auth list --filter=status:ACTIVE --format="value(account)" &> /dev/null; then
        error "Not authenticated. Run: gcloud auth login"
        exit 1
    fi
    success "Authenticated with gcloud"

    # Get or verify project ID
    if [ -z "$PROJECT_ID" ]; then
        PROJECT_ID=$(gcloud config get-value project 2>/dev/null)
        if [ -z "$PROJECT_ID" ]; then
            error "PROJECT_ID not set. Set with: export PROJECT_ID=your-project-id"
            exit 1
        fi
    fi
    success "Project ID: $PROJECT_ID"

    # Verify project exists
    if ! gcloud projects describe "$PROJECT_ID" &> /dev/null; then
        error "Project $PROJECT_ID not found"
        exit 1
    fi
    success "Project verified"

    # Set project
    gcloud config set project "$PROJECT_ID" &> /dev/null

    echo ""
    echo "Configuration:"
    echo "  Project ID: $PROJECT_ID"
    echo "  Region: $REGION"
    echo "  Prefix: $PROJECT_PREFIX"
    echo ""
}

# Enable required APIs
enable_apis() {
    section "Enabling Required APIs"

    APIS=(
        "run.googleapis.com"
        "cloudbuild.googleapis.com"
        "storage.googleapis.com"
        "firestore.googleapis.com"
        "eventarc.googleapis.com"
        "secretmanager.googleapis.com"
        "artifactregistry.googleapis.com"
    )

    for api in "${APIS[@]}"; do
        step "Enabling $api"
        gcloud services enable "$api" --project="$PROJECT_ID" 2>&1 | grep -v "already enabled" || true
    done

    success "APIs enabled"
}

# Create storage buckets
create_buckets() {
    section "Creating Storage Buckets"

    BUCKETS=(
        "${PROJECT_PREFIX}-${PROJECT_ID}-malware-samples:Sample uploads"
        "${PROJECT_PREFIX}-${PROJECT_ID}-malware-reports:Analysis reports"
        "${PROJECT_PREFIX}-${PROJECT_ID}-orchestrator-source:Source code staging"
    )

    for bucket_def in "${BUCKETS[@]}"; do
        IFS=':' read -r bucket_name description <<< "$bucket_def"

        step "Checking bucket: $bucket_name ($description)"

        # Check actual bucket existence, not just state file
        if gcloud storage buckets describe "gs://$bucket_name" --project="$PROJECT_ID" &> /dev/null; then
            success "Bucket exists: $bucket_name"
            update_state "buckets" "$bucket_name" "deployed"
        else
            # Bucket doesn't exist, create it
            gcloud storage buckets create "gs://$bucket_name" \
                --location="$REGION" \
                --project="$PROJECT_ID" \
                --uniform-bucket-level-access \
                --public-access-prevention
            success "Created bucket: $bucket_name"
            update_state "buckets" "$bucket_name" "deployed"
        fi
    done
}

# Create Firestore databases with cooldown handling
create_databases() {
    section "Creating Firestore Databases"

    DATABASES=(
        "${PROJECT_PREFIX}-db:Main analysis database"
    )

    for db_def in "${DATABASES[@]}"; do
        IFS=':' read -r db_name description <<< "$db_def"

        step "Checking database: $db_name ($description)"

        # Check actual database existence, not just state file
        if gcloud firestore databases describe --database="$db_name" --project="$PROJECT_ID" &> /dev/null 2>&1; then
            success "Database exists: $db_name"
            update_state "databases" "$db_name" "deployed"
        else
            # Database doesn't exist, create it with cooldown retry logic
            local create_attempt=1
            local max_db_attempts=2
            local db_created=false

            while [ $create_attempt -le $max_db_attempts ] && [ "$db_created" = false ]; do
                if [ $create_attempt -gt 1 ]; then
                    log_deploy WARN "Retry attempt $((create_attempt-1)) for database creation: $db_name"
                fi

                # Attempt to create database
                local create_output=$(mktemp)
                if gcloud firestore databases create --database="$db_name" \
                    --location="$REGION" \
                    --type=firestore-native \
                    --project="$PROJECT_ID" 2>&1 | tee "$create_output"; then
                    success "Created database: $db_name"
                    update_state "databases" "$db_name" "deployed"
                    db_created=true
                    rm -f "$create_output"
                else
                    # Check if error is due to recent deletion cooldown
                    if grep -q "FAILED_PRECONDITION\|recently deleted\|cooldown" "$create_output" 2>/dev/null; then
                        echo ""
                        echo "WARNING: Database was recently deleted"
                        echo "Firestore requires a ${FIRESTORE_COOLDOWN}s (5 minute) cooldown before recreating"
                        echo ""

                        if [ $create_attempt -lt $max_db_attempts ]; then
                            echo "Waiting ${FIRESTORE_COOLDOWN}s for Firestore cooldown..."
                            echo "Started at: $(date '+%H:%M:%S')"

                            # Countdown timer
                            local remaining=$FIRESTORE_COOLDOWN
                            while [ $remaining -gt 0 ]; do
                                printf "\rTime remaining: %02d:%02d (will retry at %s)" \
                                    $((remaining/60)) $((remaining%60)) \
                                    "$(date -v+${remaining}S '+%H:%M:%S' 2>/dev/null || date -d "+${remaining} seconds" '+%H:%M:%S' 2>/dev/null)"
                                sleep 10
                                remaining=$((remaining - 10))
                            done
                            echo ""
                            echo "Cooldown complete. Retrying database creation..."
                        else
                            error "Database creation failed after cooldown wait"
                            rm -f "$create_output"
                            return 1
                        fi
                    else
                        # Different error, log and fail
                        cat "$create_output" >> "$DEPLOY_LOG"
                        error "Database creation failed: $db_name"
                        rm -f "$create_output"
                        return 1
                    fi
                    rm -f "$create_output"
                fi

                create_attempt=$((create_attempt + 1))
            done

            if [ "$db_created" = false ]; then
                error "Failed to create database: $db_name"
                return 1
            fi
        fi
    done
}

# Create dedicated service account
create_service_account() {
    section "Creating Service Account"

    SERVICE_ACCOUNT_NAME="${PROJECT_PREFIX}-runtime"
    SERVICE_ACCOUNT_EMAIL="${SERVICE_ACCOUNT_NAME}@${PROJECT_ID}.iam.gserviceaccount.com"

    state=$(get_state "service_accounts" "$SERVICE_ACCOUNT_NAME")
    if [ "$state" == "deployed" ]; then
        success "Service account already exists: $SERVICE_ACCOUNT_EMAIL"
        return
    fi

    step "Creating service account: $SERVICE_ACCOUNT_NAME"

    if gcloud iam service-accounts describe "$SERVICE_ACCOUNT_EMAIL" --project="$PROJECT_ID" &> /dev/null; then
        success "Service account exists: $SERVICE_ACCOUNT_EMAIL"
    else
        gcloud iam service-accounts create "$SERVICE_ACCOUNT_NAME" \
            --display-name="ADK-REM Runtime Service Account" \
            --description="Dedicated service account for ADK-REM malware analysis workload" \
            --project="$PROJECT_ID"

        success "Created service account: $SERVICE_ACCOUNT_EMAIL"
    fi

    update_state "service_accounts" "$SERVICE_ACCOUNT_NAME" "deployed"
}

# Create secrets
create_secrets() {
    local force_mode=$1
    section "Creating Secrets"

    step "Checking secret: ${PROJECT_PREFIX}-gti-key"

    state=$(get_state "secrets" "${PROJECT_PREFIX}-gti-key")
    if [ "$state" == "deployed" ]; then
        success "Secret already exists: ${PROJECT_PREFIX}-gti-key"
        return
    fi

    if gcloud secrets describe "${PROJECT_PREFIX}-gti-key" --project="$PROJECT_ID" &> /dev/null; then
        success "Secret exists: ${PROJECT_PREFIX}-gti-key"
        update_state "secrets" "${PROJECT_PREFIX}-gti-key" "deployed"
    else
        if $force_mode; then
            echo "  [FORCE MODE] Secret not found - skipping creation"
            echo "  GTI tool will not work without it - create manually later if needed"
            return
        fi

        echo ""
        echo "Secret ${PROJECT_PREFIX}-gti-key not found."
        read -p "Do you want to create it now? (y/N): " create_secret

        if [[ $create_secret == [yY] ]]; then
            read -sp "Enter GTI API key: " api_key
            echo ""
            echo "$api_key" | gcloud secrets create "${PROJECT_PREFIX}-gti-key" \
                --data-file=- \
                --replication-policy="automatic" \
                --project="$PROJECT_ID"
            success "Created secret: ${PROJECT_PREFIX}-gti-key"
            update_state "secrets" "${PROJECT_PREFIX}-gti-key" "deployed"
        else
            echo "Skipping secret creation. GTI tool will not work without it."
        fi
    fi
}

# Build and deploy Cloud Run service
deploy_service() {
    local service_name=$1
    local source_dir=$2
    local description=$3

    step "Deploying service: $service_name ($description)"

    state=$(get_state "services" "$service_name")

    # Service account configuration
    SERVICE_ACCOUNT_EMAIL="${PROJECT_PREFIX}-runtime@${PROJECT_ID}.iam.gserviceaccount.com"

    # Delete old container images to prevent caching old code
    IMAGE_NAME="gcr.io/$PROJECT_ID/$service_name"
    if gcloud container images describe "$IMAGE_NAME" &> /dev/null 2>&1; then
        echo "  Deleting old image versions to prevent cache..."
        # Delete all versions of the image
        DIGESTS=$(gcloud container images list-tags "$IMAGE_NAME" --format="value(digest)" 2>/dev/null || true)
        if [ -n "$DIGESTS" ]; then
            for digest in $DIGESTS; do
                gcloud container images delete "${IMAGE_NAME}@${digest}" --quiet --force-delete-tags 2>/dev/null || true
            done
        fi
    fi

    # Build with Cloud Build (with retry)
    # Note: Old images already deleted above to prevent cache issues
    if [ "$FORCE_REBUILD" = true ]; then
        log_deploy INFO "Force rebuild enabled (old images deleted, fresh build ensured)"
    fi

    retry_command "Build image: $service_name" \
        "gcloud builds submit '$source_dir' \
            --tag='$IMAGE_NAME' \
            --project='$PROJECT_ID' \
            --timeout=20m \
            --quiet"

    if [ $? -ne 0 ]; then
        log_deploy ERROR "Build failed for $service_name after retries"
        return 1
    fi

    # Small delay before deployment
    sleep 2

    # Deploy to Cloud Run with SECURE settings (with retry)
    # SECURITY: ALL services are PRIVATE, Eventarc SA is granted invoker permission
    local auth_flag="--no-allow-unauthenticated"  # ALL services require authentication

    if [[ "$service_name" == "${PROJECT_PREFIX}-orchestrator" ]]; then
        log_deploy INFO "Deploying PRIVATE service (Eventarc SA has invoker permission)"
    else
        log_deploy INFO "Deploying PRIVATE service (orchestrator has invoker permission)"
    fi

    retry_command "Deploy service: $service_name" \
        "gcloud run deploy '$service_name' \
            --image='gcr.io/$PROJECT_ID/$service_name' \
            --region='$REGION' \
            --platform=managed \
            $auth_flag \
            --service-account='$SERVICE_ACCOUNT_EMAIL' \
            --timeout=3600 \
            --memory=4Gi \
            --cpu=2 \
            --set-env-vars='PROJECT_ID=$PROJECT_ID,REGION=$REGION,FIRESTORE_DATABASE=${PROJECT_PREFIX}-db' \
            --labels='app=${PROJECT_PREFIX},managed-by=deployment-script,environment=production' \
            --project='$PROJECT_ID' \
            --quiet"

    if [ $? -ne 0 ]; then
        log_deploy ERROR "Deployment failed for $service_name after retries"
        return 1
    fi

    log_deploy SUCCESS "Deployed: $service_name"
    update_state "services" "$service_name" "deployed"
}

# Deploy all services
deploy_services() {
    section "Deploying Cloud Run Services"

    # Deploy orchestrator
    deploy_service \
        "${PROJECT_PREFIX}-orchestrator" \
        "$PROJECT_ROOT/src/orchestrator" \
        "Main orchestrator (Stage 1)"

    # Deploy HTML report generator
    deploy_service \
        "${PROJECT_PREFIX}-html-report-generator" \
        "$PROJECT_ROOT/src/html-report-generator" \
        "Report generator (Stage 3)"

    # Dynamically discover and deploy all tools from src/tools/ directory
    step "Discovering tool services from src/tools/ directory..."
    TOOLS=()
    if [ -d "$PROJECT_ROOT/src/tools" ]; then
        for tool_dir in "$PROJECT_ROOT/src/tools"/*; do
            if [ -d "$tool_dir" ] && [ -f "$tool_dir/Dockerfile" ]; then
                tool_name=$(basename "$tool_dir")
                TOOLS+=("$tool_name")
            fi
        done
    fi

    # Sort tools alphabetically for consistent ordering
    IFS=$'\n' TOOLS=($(sort <<<"${TOOLS[*]}"))
    unset IFS

    echo "  Discovered ${#TOOLS[@]} tool services: ${TOOLS[*]}"
    echo ""

    for tool in "${TOOLS[@]}"; do
        deploy_service \
            "${PROJECT_PREFIX}-tool-${tool}" \
            "$PROJECT_ROOT/src/tools/${tool}" \
            "Tool: ${tool}"
    done
}

# Grant Eventarc permission to invoke orchestrator
grant_eventarc_permission() {
    section "Granting Eventarc Permissions"

    SERVICE_NAME="${PROJECT_PREFIX}-orchestrator"

    # Get project number for Eventarc service account
    PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format="value(projectNumber)")
    EVENTARC_SA="service-${PROJECT_NUMBER}@gcp-sa-eventarc.iam.gserviceaccount.com"

    step "Granting Eventarc SA permission to invoke orchestrator"

    # Grant Cloud Run invoker role to Eventarc service account
    gcloud run services add-iam-policy-binding "$SERVICE_NAME" \
        --member="serviceAccount:$EVENTARC_SA" \
        --role="roles/run.invoker" \
        --region="$REGION" \
        --project="$PROJECT_ID" \
        --quiet

    success "Eventarc SA ($EVENTARC_SA) can invoke $SERVICE_NAME"
}

# Grant ADK-REM Runtime SA minimal required permissions
grant_runtime_sa_permissions() {
    section "Granting ADK-REM Runtime SA Permissions"

    # Use dedicated ADK-REM service account
    RUNTIME_SA="${PROJECT_PREFIX}-runtime@${PROJECT_ID}.iam.gserviceaccount.com"

    step "Granting minimal permissions to: $RUNTIME_SA"

    # Grant Cloud Run invoker role (for orchestrator to call tools)
    echo "  - roles/run.invoker (invoke Cloud Run services)"
    gcloud projects add-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:$RUNTIME_SA" \
        --role="roles/run.invoker" \
        --condition=None \
        --quiet 2>&1 | grep -v "already exists" || true

    # Grant Firestore access
    echo "  - roles/datastore.user (read/write Firestore)"
    gcloud projects add-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:$RUNTIME_SA" \
        --role="roles/datastore.user" \
        --condition=None \
        --quiet 2>&1 | grep -v "already exists" || true

    # Grant GCS access
    echo "  - roles/storage.objectAdmin (read/write Cloud Storage)"
    gcloud projects add-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:$RUNTIME_SA" \
        --role="roles/storage.objectAdmin" \
        --condition=None \
        --quiet 2>&1 | grep -v "already exists" || true

    # Grant Secret Manager access (for GTI API key)
    echo "  - roles/secretmanager.secretAccessor (read secrets)"
    gcloud projects add-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:$RUNTIME_SA" \
        --role="roles/secretmanager.secretAccessor" \
        --condition=None \
        --quiet 2>&1 | grep -v "already exists" || true

    # Grant Vertex AI access (for ADK agents to use Gemini models)
    echo "  - roles/aiplatform.user (Vertex AI / Gemini API access)"
    gcloud projects add-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:$RUNTIME_SA" \
        --role="roles/aiplatform.user" \
        --condition=None \
        --quiet 2>&1 | grep -v "already exists" || true

    # Grant Eventarc event receiver (for GCS trigger to invoke orchestrator)
    echo "  - roles/eventarc.eventReceiver (receive Eventarc events)"
    gcloud projects add-iam-policy-binding "$PROJECT_ID" \
        --member="serviceAccount:$RUNTIME_SA" \
        --role="roles/eventarc.eventReceiver" \
        --condition=None \
        --quiet 2>&1 | grep -v "already exists" || true

    success "ADK-REM Runtime SA has minimal required permissions"
}

# Secure GCS buckets (ensure private, not public)
secure_gcs_buckets() {
    section "Securing GCS Buckets"

    BUCKETS=(
        "${PROJECT_PREFIX}-${PROJECT_ID}-malware-samples"
        "${PROJECT_PREFIX}-${PROJECT_ID}-malware-reports"
        "${PROJECT_PREFIX}-${PROJECT_ID}-orchestrator-source"
    )

    # Use dedicated ADK-REM service account
    RUNTIME_SA="${PROJECT_PREFIX}-runtime@${PROJECT_ID}.iam.gserviceaccount.com"

    for bucket_name in "${BUCKETS[@]}"; do
        step "Securing bucket: $bucket_name"

        # Remove public access (if it exists)
        echo "  Removing public access..."
        gsutil iam ch -d allUsers:objectViewer "gs://$bucket_name" 2>&1 | grep -v "No changes" || true
        gsutil iam ch -d allAuthenticatedUsers:objectViewer "gs://$bucket_name" 2>&1 | grep -v "No changes" || true

        # Grant access only to ADK-REM Runtime SA
        echo "  Granting access to ADK-REM Runtime SA..."
        gsutil iam ch "serviceAccount:${RUNTIME_SA}:objectAdmin" "gs://$bucket_name" 2>&1 | grep -v "No changes" || true

        # Add labels to bucket
        gcloud storage buckets update "gs://$bucket_name" \
            --update-labels="app=${PROJECT_PREFIX},managed-by=deployment-script,environment=production" \
            2>&1 | grep -v "No change" || true

        success "Bucket $bucket_name is PRIVATE"
    done
}

# Configure orchestrator with tool service URLs
configure_orchestrator_urls() {
    section "Configuring Orchestrator Tool URLs"

    step "Getting Cloud Run service URLs..."

    # Build environment variables string with all tool URLs
    ENV_VARS="PROJECT_ID=$PROJECT_ID,REGION=$REGION,FIRESTORE_DATABASE=${PROJECT_PREFIX}-db,USE_STAGE3_VALIDATION=true"

    # Dynamically discover all deployed tool services
    step "Discovering deployed tool services..."

    # Helper function to map tool name to environment variable name
    # Bash 3.2 compatible (macOS default) - no associative arrays
    get_tool_env_var() {
        local tool_name=$1
        case "$tool_name" in
            archive-extractor) echo "ARCHIVE_EXTRACTOR_URL" ;;
            capa) echo "CAPA_URL" ;;
            elffile) echo "ELFFILE_URL" ;;
            firestore-writer) echo "FIRESTORE_WRITER_URL" ;;
            floss) echo "FLOSS_URL" ;;
            gti) echo "GTI_URL" ;;
            html-report-generator) echo "HTML_REPORT_TOOL_URL" ;;
            llm-detector) echo "LLM_DETECTOR_URL" ;;
            office-analyzer) echo "OFFICE_ANALYZER_URL" ;;
            pdf-analyzer) echo "PDF_ANALYZER_URL" ;;
            pefile) echo "PEFILE_URL" ;;
            script-analyzer) echo "SCRIPT_ANALYZER_URL" ;;
            strace) echo "STRACE_URL" ;;
            yara) echo "YARA_URL" ;;
            *) echo "$(echo "$tool_name" | tr '[:lower:]-' '[:upper:]_')_URL" ;;
        esac
    }

    # Get all deployed tool services
    ALL_TOOL_SERVICES=$(gcloud run services list \
        --region="$REGION" \
        --project="$PROJECT_ID" \
        --format="value(metadata.name)" 2>/dev/null | grep "^${PROJECT_PREFIX}-tool-" || true)

    tool_count=0
    for service_name in $ALL_TOOL_SERVICES; do
        # Extract tool name from service name (remove prefix)
        tool_name="${service_name#${PROJECT_PREFIX}-tool-}"

        # Get environment variable name from mapping function
        env_var=$(get_tool_env_var "$tool_name")

        # Get service URL
        SERVICE_URL=$(gcloud run services describe "$service_name" \
            --region="$REGION" \
            --project="$PROJECT_ID" \
            --format="value(status.url)" 2>/dev/null || echo "")

        if [ -n "$SERVICE_URL" ]; then
            ENV_VARS="${ENV_VARS},${env_var}=${SERVICE_URL}"
            echo "  ${env_var}=${SERVICE_URL}"
            tool_count=$((tool_count + 1))
        fi
    done

    # Add HTML report generator URL
    HTML_SERVICE="${PROJECT_PREFIX}-html-report-generator"
    HTML_URL=$(gcloud run services describe "$HTML_SERVICE" \
        --region="$REGION" \
        --project="$PROJECT_ID" \
        --format="value(status.url)" 2>/dev/null || echo "")

    if [ -n "$HTML_URL" ]; then
        ENV_VARS="${ENV_VARS},HTML_REPORT_URL=${HTML_URL}"
        echo "  HTML_REPORT_URL=${HTML_URL}"
    fi

    step "Updating orchestrator service with tool URLs..."

    # Update orchestrator with environment variables
    gcloud run services update "${PROJECT_PREFIX}-orchestrator" \
        --region="$REGION" \
        --project="$PROJECT_ID" \
        --set-env-vars="$ENV_VARS" \
        --quiet

    success "Orchestrator configured with ${tool_count} tool URLs"
}

# Create Eventarc trigger
create_trigger() {
    section "Creating Eventarc Trigger"

    TRIGGER_NAME="${PROJECT_PREFIX}-gcs-trigger"
    BUCKET_NAME="${PROJECT_PREFIX}-${PROJECT_ID}-malware-samples"
    SERVICE_NAME="${PROJECT_PREFIX}-orchestrator"

    state=$(get_state "triggers" "$TRIGGER_NAME")
    if [ "$state" == "deployed" ]; then
        success "Trigger already exists: $TRIGGER_NAME"
        return
    fi

    step "Creating trigger: $TRIGGER_NAME"

    if gcloud eventarc triggers describe "$TRIGGER_NAME" --location="$REGION" --project="$PROJECT_ID" &> /dev/null; then
        success "Trigger exists: $TRIGGER_NAME"
    else
        # Use dedicated ADK-REM service account
        SERVICE_ACCOUNT="${PROJECT_PREFIX}-runtime@${PROJECT_ID}.iam.gserviceaccount.com"

        gcloud eventarc triggers create "$TRIGGER_NAME" \
            --location="$REGION" \
            --destination-run-service="$SERVICE_NAME" \
            --destination-run-region="$REGION" \
            --event-filters="type=google.cloud.storage.object.v1.finalized" \
            --event-filters="bucket=$BUCKET_NAME" \
            --service-account="$SERVICE_ACCOUNT" \
            --project="$PROJECT_ID"

        success "Created trigger: $TRIGGER_NAME"
    fi

    update_state "triggers" "$TRIGGER_NAME" "deployed"
}

# Main deployment
main() {
    local force_mode=false
    FORCE_REBUILD=false  # Global variable for deploy_service

    # Parse command-line flags
    for arg in "$@"; do
        case $arg in
            --force)
                force_mode=true
                ;;
            --force-rebuild)
                FORCE_REBUILD=true
                ;;
            --help)
                echo "ADK-REM Deployment Script"
                echo ""
                echo "Usage: ./deploy.sh [OPTIONS]"
                echo ""
                echo "Options:"
                echo "  --force           Skip confirmation prompts"
                echo "  --force-rebuild   Force fresh Docker build (deletes old images)"
                echo "  --help            Show this help message"
                echo ""
                echo "Examples:"
                echo "  ./deploy.sh                      # Normal deployment with confirmation"
                echo "  ./deploy.sh --force              # Skip confirmation"
                echo "  ./deploy.sh --force-rebuild      # Force fresh build (recommended after code changes)"
                echo "  ./deploy.sh --force --force-rebuild  # Both flags"
                exit 0
                ;;
        esac
    done

    # Initialize deployment log
    echo "==================================" > "$DEPLOY_LOG"
    echo "ADK-REM Deployment Log" >> "$DEPLOY_LOG"
    echo "Started: $(date)" >> "$DEPLOY_LOG"
    echo "==================================" >> "$DEPLOY_LOG"

    echo ""
    echo "==================================="
    echo "   ADK-REM Deployment Script"
    echo "==================================="
    echo ""
    if $force_mode; then
        echo "[FORCE MODE] Confirmation bypassed"
    fi
    if [ "$FORCE_REBUILD" = true ]; then
        echo "[FORCE REBUILD] Docker layer cache disabled"
    fi
    echo "Deployment log: $DEPLOY_LOG"
    echo ""

    init_state
    check_prerequisites

    if ! $force_mode; then
        read -p "Deploy to project $PROJECT_ID in region $REGION? (y/N): " confirm
        if [[ ! $confirm == [yY] ]]; then
            echo "Deployment cancelled."
            exit 0
        fi
    else
        echo "Force mode enabled - proceeding with deployment..."
        echo ""
    fi

    enable_apis
    create_buckets
    create_databases
    create_service_account        # Create dedicated ADK-REM service account
    create_secrets $force_mode
    deploy_services
    grant_runtime_sa_permissions  # Grant permissions to ADK-REM Runtime SA
    secure_gcs_buckets            # Ensure buckets are private
    configure_orchestrator_urls   # Configure tool URLs in orchestrator
    grant_eventarc_permission     # Grant permission before creating trigger
    create_trigger

    section "Deployment Complete"

    # Count deployed services dynamically
    DEPLOYED_SERVICES=$(gcloud run services list \
        --region="$REGION" \
        --project="$PROJECT_ID" \
        --format="value(metadata.name)" 2>/dev/null | grep "^${PROJECT_PREFIX}-" | wc -l | tr -d ' ')

    echo ""
    RUNTIME_SA="${PROJECT_PREFIX}-runtime@${PROJECT_ID}.iam.gserviceaccount.com"

    echo "SECURITY CONFIGURATION:"
    echo "  ALL $DEPLOYED_SERVICES services are PRIVATE (require authentication)"
    echo "  Dedicated Service Account: $RUNTIME_SA"
    echo "  Orchestrator: Eventarc SA has invoker permission"
    echo "  Tools/HTML: ADK-REM Runtime SA identity"
    echo "  ADK-REM Runtime SA has minimal permissions:"
    echo "      - roles/run.invoker (invoke Cloud Run)"
    echo "      - roles/datastore.user (Firestore access)"
    echo "      - roles/storage.objectAdmin (GCS access)"
    echo "      - roles/secretmanager.secretAccessor (Secret Manager)"
    echo "      - roles/aiplatform.user (Vertex AI / Gemini API)"
    echo "  GCS buckets are PRIVATE (no public access)"
    echo "  Service-to-service calls use ID tokens"
    echo "  Labels applied: app=${PROJECT_PREFIX}, managed-by=deployment-script"
    echo ""
    echo ""
    echo "State file: $STATE_FILE"
    echo ""
    echo "Next steps:"
    echo "  1. Upload a malware sample to: gs://${PROJECT_PREFIX}-${PROJECT_ID}-malware-samples/"
    echo "  2. Monitor logs: gcloud run services logs tail ${PROJECT_PREFIX}-orchestrator --region=$REGION"
    echo "  3. Check reports: gcloud storage ls gs://${PROJECT_PREFIX}-${PROJECT_ID}-malware-reports/"
    echo ""
}

main "$@"
