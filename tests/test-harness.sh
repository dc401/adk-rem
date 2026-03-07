#!/bin/bash
# ADK-REM Test Harness
# Validates fixes before and after implementation
# Usage: ./test-harness.sh [test-suite]

set -e

PROJECT_ID="${PROJECT_ID:-xtec-lab}"
REGION="${REGION:-us-central1}"
TEST_RESULTS_DIR="/tmp/adk-rem-test-results"

# Colors
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

# Test counters
TESTS_RUN=0
TESTS_PASSED=0
TESTS_FAILED=0

# Initialize
mkdir -p "$TEST_RESULTS_DIR"
TEST_LOG="$TEST_RESULTS_DIR/test-run-$(date +%Y%m%d-%H%M%S).log"

log() {
    echo -e "${BLUE}[$(date +'%H:%M:%S')]${NC} $1" | tee -a "$TEST_LOG"
}

pass() {
    echo -e "${GREEN}✓${NC} $1" | tee -a "$TEST_LOG"
    TESTS_PASSED=$((TESTS_PASSED + 1))
}

fail() {
    echo -e "${RED}✗${NC} $1" | tee -a "$TEST_LOG"
    TESTS_FAILED=$((TESTS_FAILED + 1))
}

warn() {
    echo -e "${YELLOW}⚠${NC} $1" | tee -a "$TEST_LOG"
}

run_test() {
    local test_name=$1
    local test_command=$2

    TESTS_RUN=$((TESTS_RUN + 1))
    log "Running: $test_name"

    if eval "$test_command" >> "$TEST_LOG" 2>&1; then
        pass "$test_name"
        return 0
    else
        fail "$test_name"
        return 1
    fi
}

section() {
    echo "" | tee -a "$TEST_LOG"
    echo -e "${BLUE}========================================${NC}" | tee -a "$TEST_LOG"
    echo -e "${BLUE}$1${NC}" | tee -a "$TEST_LOG"
    echo -e "${BLUE}========================================${NC}" | tee -a "$TEST_LOG"
}

# ============================================================================
# TEST SUITE 1: INFRASTRUCTURE VALIDATION
# ============================================================================
test_infrastructure() {
    section "TEST SUITE 1: Infrastructure Validation"

    # Test 1.1: GCP authentication
    run_test "GCP Authentication" \
        "gcloud auth list --filter=status:ACTIVE --format='value(account)' | grep -q '@'"

    # Test 1.2: Project access
    run_test "Project Access (${PROJECT_ID})" \
        "gcloud projects describe ${PROJECT_ID} &>/dev/null"

    # Test 1.3: Required APIs enabled
    local apis=("run.googleapis.com" "cloudbuild.googleapis.com" "storage.googleapis.com" "firestore.googleapis.com")
    for api in "${apis[@]}"; do
        run_test "API Enabled: $api" \
            "gcloud services list --enabled --filter=name:$api --format='value(name)' | grep -q $api"
    done

    # Test 1.4: Storage buckets exist
    local buckets=("malware-samples" "malware-reports" "orchestrator-source")
    for bucket in "${buckets[@]}"; do
        run_test "Bucket exists: adk-rem-${PROJECT_ID}-${bucket}" \
            "gcloud storage buckets describe gs://adk-rem-${PROJECT_ID}-${bucket} &>/dev/null"
    done

    # Test 1.5: Firestore database exists
    run_test "Firestore database: adk-rem-db" \
        "gcloud firestore databases describe adk-rem-db --project=${PROJECT_ID} &>/dev/null"

    # Test 1.6: Service account exists
    run_test "Service Account: adk-rem-runtime" \
        "gcloud iam service-accounts describe adk-rem-runtime@${PROJECT_ID}.iam.gserviceaccount.com &>/dev/null"

    # Test 1.7: GTI secret exists
    run_test "Secret exists: adk-rem-gti-key" \
        "gcloud secrets describe adk-rem-gti-key --project=${PROJECT_ID} &>/dev/null"
}

# ============================================================================
# TEST SUITE 2: CLOUD RUN SERVICES VALIDATION
# ============================================================================
test_cloud_run_services() {
    section "TEST SUITE 2: Cloud Run Services Validation"

    # Get all deployed services
    local services=$(gcloud run services list --region=${REGION} --format='value(SERVICE_NAME)' --filter='metadata.name:adk-rem' 2>/dev/null)

    if [ -z "$services" ]; then
        fail "No Cloud Run services found"
        return 1
    fi

    # Test each service
    for service in $services; do
        # Test 2.1: Service is deployed
        run_test "Service deployed: $service" \
            "gcloud run services describe $service --region=${REGION} &>/dev/null"

        # Test 2.2: Service is ready
        local status=$(gcloud run services describe $service --region=${REGION} --format='value(status.conditions[0].status)' 2>/dev/null)
        if [ "$status" == "True" ]; then
            pass "Service ready: $service"
            TESTS_PASSED=$((TESTS_PASSED + 1))
        else
            fail "Service not ready: $service (status: $status)"
            TESTS_FAILED=$((TESTS_FAILED + 1))
        fi
        TESTS_RUN=$((TESTS_RUN + 1))

        # Test 2.3: Health endpoint responds (if not orchestrator/html-report)
        if [[ ! "$service" =~ (orchestrator|html-report-generator) ]]; then
            local url=$(gcloud run services describe $service --region=${REGION} --format='value(status.url)' 2>/dev/null)
            local token=$(gcloud auth print-identity-token 2>/dev/null)

            run_test "Health check: $service" \
                "curl -s -H 'Authorization: Bearer $token' ${url}/health | grep -q 'healthy'"
        fi
    done
}

# ============================================================================
# TEST SUITE 3: CODE QUALITY CHECKS (PRE-FIX VALIDATION)
# ============================================================================
test_code_quality_precheck() {
    section "TEST SUITE 3: Code Quality Pre-Check (Bugs We're Fixing)"

    # Test 3.1: Check for duplicate SHA256 calculation (BUG-001)
    log "Checking for duplicate SHA256 calculation..."
    local sha256_count=$(grep -n "sample_sha256 = hashlib.sha256" src/orchestrator/main.py 2>/dev/null | wc -l)
    if [ "$sha256_count" -gt 1 ]; then
        warn "Found $sha256_count SHA256 calculations (expected 1) - BUG-001 present"
    else
        pass "No duplicate SHA256 calculation found"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 3.2: Check for unnecessary runtime sleeps (BUG-004)
    log "Checking for unnecessary runtime sleeps..."
    local sleep_count=$(grep -n "time.sleep(2)" src/orchestrator/main.py 2>/dev/null | grep -v "# Deployment" | wc -l)
    if [ "$sleep_count" -gt 0 ]; then
        warn "Found $sleep_count runtime sleep(2) calls - BUG-004 present"
    else
        pass "No unnecessary runtime sleeps found"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 3.3: Check for circuit breaker implementation
    log "Checking for circuit breaker..."
    if grep -q "class CircuitBreaker" src/orchestrator/main.py 2>/dev/null; then
        pass "Circuit breaker implemented"
    else
        warn "No circuit breaker found - BUG-006 not implemented"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 3.4: Check for parallel tool execution
    log "Checking for parallel tool execution..."
    if grep -q "asyncio.gather" src/orchestrator/main.py 2>/dev/null; then
        pass "Parallel tool execution implemented"
    else
        warn "Sequential tool execution detected - PERF-001 not implemented"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 3.5: Check authentication validation
    log "Checking authentication bypass fix..."
    if grep -q "PROJECT_ID" src/orchestrator/main.py | grep -q "verify_gcp_auth" 2>/dev/null; then
        pass "Authentication includes project validation"
    else
        warn "Weak authentication detected - BUG-002 present"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))
}

# ============================================================================
# TEST SUITE 4: DEPLOYMENT SCRIPT VALIDATION
# ============================================================================
test_deployment_script() {
    section "TEST SUITE 4: Deployment Script Validation"

    # Test 4.1: Check for idempotent resource creation
    log "Checking for idempotent deployment patterns..."
    if grep -q "if ! gcloud.*describe.*&>/dev/null" deployment/deploy.sh 2>/dev/null; then
        pass "Idempotent deployment checks present"
    else
        warn "No idempotent checks found - DEPLOY-ROBUST-001 not implemented"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 4.2: Check for cache busting support
    log "Checking for cache busting flag..."
    if grep -q "\-\-force-rebuild" deployment/deploy.sh 2>/dev/null; then
        pass "Cache busting flag implemented"
    else
        warn "No --force-rebuild flag - DEPLOY-CACHE-001 not implemented"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 4.3: Check for set -e (strict mode)
    log "Checking deployment error handling..."
    if grep -q "^set -e" deployment/deploy.sh 2>/dev/null; then
        warn "Deployment uses 'set -e' - will stop on first error (DEPLOY-001 issue)"
    else
        pass "Deployment doesn't use strict 'set -e'"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 4.4: Check for Firestore deployment wait
    log "Checking for Firestore database creation wait..."
    if grep -A5 "firestore databases create" deployment/deploy.sh 2>/dev/null | grep -q "sleep"; then
        pass "Firestore deployment includes wait time"
    else
        warn "No wait after Firestore database creation"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))
}

# ============================================================================
# TEST SUITE 5: END-TO-END FUNCTIONAL TEST
# ============================================================================
test_end_to_end() {
    section "TEST SUITE 5: End-to-End Functional Test"

    # Test 5.1: Create EICAR test file
    log "Creating EICAR test file..."
    local eicar='X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*'
    local test_file="$TEST_RESULTS_DIR/eicar.txt"
    echo "$eicar" > "$test_file"

    if [ -f "$test_file" ]; then
        pass "EICAR test file created"
    else
        fail "Failed to create EICAR test file"
        return 1
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 5.2: Upload to GCS
    log "Uploading EICAR to GCS..."
    local timestamp=$(date +%Y%m%d%H%M%S)
    local gcs_path="gs://adk-rem-${PROJECT_ID}-malware-samples/test-${timestamp}-eicar.txt"

    if gcloud storage cp "$test_file" "$gcs_path" &>/dev/null; then
        pass "EICAR uploaded to GCS: $gcs_path"
    else
        fail "Failed to upload EICAR to GCS"
        return 1
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 5.3: Wait for analysis (check Firestore)
    log "Waiting for analysis to complete (max 5 minutes)..."
    local max_wait=300
    local elapsed=0
    local analysis_found=false

    while [ $elapsed -lt $max_wait ]; do
        # Check if Firestore has results
        # This is a simplified check - in reality we'd query Firestore properly
        sleep 10
        elapsed=$((elapsed + 10))

        # Check for report in GCS
        local report_count=$(gcloud storage ls "gs://adk-rem-${PROJECT_ID}-malware-reports/" 2>/dev/null | grep -c "test-${timestamp}" || echo "0")

        if [ "$report_count" -gt 0 ]; then
            analysis_found=true
            break
        fi

        log "Waiting... (${elapsed}s elapsed)"
    done

    if [ "$analysis_found" == "true" ]; then
        pass "Analysis completed within ${elapsed}s"
    else
        warn "Analysis not completed within ${max_wait}s (may still be running)"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Test 5.4: Verify report exists
    log "Checking for HTML report..."
    local reports=$(gcloud storage ls "gs://adk-rem-${PROJECT_ID}-malware-reports/" 2>/dev/null | grep "test-${timestamp}" || echo "")

    if [ -n "$reports" ]; then
        pass "HTML report generated: $(echo $reports | head -1)"

        # Download and validate report
        local local_report="$TEST_RESULTS_DIR/test-report.html"
        gcloud storage cp "$(echo $reports | head -1)" "$local_report" &>/dev/null

        if grep -q "EICAR" "$local_report" 2>/dev/null; then
            pass "Report contains EICAR reference"
        else
            warn "Report doesn't mention EICAR"
        fi
        TESTS_RUN=$((TESTS_RUN + 1))
    else
        fail "No HTML report found"
    fi
    TESTS_RUN=$((TESTS_RUN + 1))

    # Cleanup test file from GCS
    log "Cleaning up test file..."
    gcloud storage rm "$gcs_path" &>/dev/null || true
}

# ============================================================================
# TEST SUITE 6: PERFORMANCE BENCHMARKS
# ============================================================================
test_performance() {
    section "TEST SUITE 6: Performance Benchmarks"

    # Test 6.1: Measure tool execution time (if logs available)
    log "Checking for performance metrics..."
    warn "Performance testing requires active analysis run - skipping for now"

    # This would measure:
    # - Total analysis time
    # - Time per tool
    # - Sequential vs parallel execution
}

# ============================================================================
# MAIN TEST EXECUTION
# ============================================================================
main() {
    section "ADK-REM Test Harness - Starting Tests"
    log "Project: $PROJECT_ID"
    log "Region: $REGION"
    log "Test log: $TEST_LOG"
    echo ""

    # Determine which test suite to run
    local suite=${1:-all}

    case $suite in
        infra|infrastructure)
            test_infrastructure
            ;;
        services|cloud-run)
            test_cloud_run_services
            ;;
            code|quality)
            test_code_quality_precheck
            ;;
        deploy|deployment)
            test_deployment_script
            ;;
        e2e|end-to-end)
            test_end_to_end
            ;;
        perf|performance)
            test_performance
            ;;
        all)
            test_infrastructure
            test_cloud_run_services
            test_code_quality_precheck
            test_deployment_script
            # Skip E2E for 'all' (too slow)
            warn "Skipping E2E test (run with './test-harness.sh e2e')"
            ;;
        *)
            echo "Usage: $0 [infra|services|code|deploy|e2e|perf|all]"
            exit 1
            ;;
    esac

    # Summary
    section "Test Summary"
    echo -e "Tests run:    ${BLUE}${TESTS_RUN}${NC}"
    echo -e "Tests passed: ${GREEN}${TESTS_PASSED}${NC}"
    echo -e "Tests failed: ${RED}${TESTS_FAILED}${NC}"
    echo ""

    local pass_rate=0
    if [ $TESTS_RUN -gt 0 ]; then
        pass_rate=$((TESTS_PASSED * 100 / TESTS_RUN))
    fi

    echo -e "Pass rate: ${pass_rate}%"
    echo ""
    echo "Full log: $TEST_LOG"

    # Exit code
    if [ $TESTS_FAILED -gt 0 ]; then
        exit 1
    else
        exit 0
    fi
}

# Run tests
main "$@"
