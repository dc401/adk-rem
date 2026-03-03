#!/bin/bash

# Security Verification Script
# Checks that ADK-REM deployment follows security best practices

PROJECT_ID="xtec-lab"
REGION="us-central1"
PROJECT_PREFIX="adk-rem"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo "========================================="
echo "   ADK-REM Security Verification"
echo "========================================="
echo ""
echo "Project: $PROJECT_ID"
echo "Region: $REGION"
echo ""

PASS=0
FAIL=0

check_pass() {
    echo -e "${GREEN}✓${NC} $1"
    PASS=$((PASS + 1))
}

check_fail() {
    echo -e "${RED}✗${NC} $1"
    FAIL=$((FAIL + 1))
}

check_warn() {
    echo -e "${YELLOW}⚠${NC} $1"
}

# Check 1: Orchestrator should be PRIVATE (Eventarc uses IAM)
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "1. Checking Orchestrator Access Control"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

ORCHESTRATOR_IAM=$(gcloud run services get-iam-policy "${PROJECT_PREFIX}-orchestrator" \
    --region="$REGION" \
    --project="$PROJECT_ID" \
    --format=json 2>/dev/null)

if echo "$ORCHESTRATOR_IAM" | grep -q "allUsers"; then
    check_fail "Orchestrator is PUBLIC (security risk!)"
else
    check_pass "Orchestrator is PRIVATE (requires authentication)"
fi

# Check 2: All tool services should be PRIVATE
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "2. Checking Tool Services Access Control"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

TOOLS=(
    "archive-extractor"
    "capa"
    "elffile"
    "firestore-writer"
    "floss"
    "gti"
    "html-report-generator"
    "office-analyzer"
    "pdf-analyzer"
    "pefile"
    "script-analyzer"
    "strace"
    "yara"
)

PRIVATE_COUNT=0
PUBLIC_COUNT=0

for tool in "${TOOLS[@]}"; do
    SERVICE_NAME="${PROJECT_PREFIX}-tool-${tool}"

    if gcloud run services describe "$SERVICE_NAME" --region="$REGION" --project="$PROJECT_ID" &> /dev/null; then
        IAM=$(gcloud run services get-iam-policy "$SERVICE_NAME" \
            --region="$REGION" \
            --project="$PROJECT_ID" \
            --format=json 2>/dev/null)

        if echo "$IAM" | grep -q "allUsers"; then
            check_fail "Tool service $SERVICE_NAME is PUBLIC (should be private)"
            PUBLIC_COUNT=$((PUBLIC_COUNT + 1))
        else
            PRIVATE_COUNT=$((PRIVATE_COUNT + 1))
        fi
    fi
done

if [ $PUBLIC_COUNT -eq 0 ]; then
    check_pass "All $PRIVATE_COUNT tool services are PRIVATE ✓"
else
    check_fail "$PUBLIC_COUNT tool services are PUBLIC (security risk!)"
fi

# Check 3: HTML Report Generator should be PRIVATE
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "3. Checking HTML Report Generator"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

HTML_IAM=$(gcloud run services get-iam-policy "${PROJECT_PREFIX}-html-report-generator" \
    --region="$REGION" \
    --project="$PROJECT_ID" \
    --format=json 2>/dev/null)

if echo "$HTML_IAM" | grep -q "allUsers"; then
    check_fail "HTML generator is PUBLIC (should be private)"
else
    check_pass "HTML generator is PRIVATE ✓"
fi

# Check 4: Eventarc service account should have invoker permission
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "4. Checking Eventarc Permissions"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

PROJECT_NUMBER=$(gcloud projects describe "$PROJECT_ID" --format="value(projectNumber)")
EVENTARC_SA="service-${PROJECT_NUMBER}@gcp-sa-eventarc.iam.gserviceaccount.com"

if echo "$ORCHESTRATOR_IAM" | grep -q "$EVENTARC_SA.*run.invoker"; then
    check_pass "Eventarc SA has run.invoker permission on orchestrator"
elif echo "$ORCHESTRATOR_IAM" | grep -q "$EVENTARC_SA"; then
    check_pass "Eventarc SA has permission (role needs verification)"
else
    check_fail "Eventarc SA does NOT have permission to invoke orchestrator"
fi

# Check 5: Compute Engine SA should have project-level permissions
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "5. Checking Compute Engine SA Permissions"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

COMPUTE_SA="${PROJECT_NUMBER}-compute@developer.gserviceaccount.com"

# Check run.invoker
if gcloud projects get-iam-policy "$PROJECT_ID" --flatten="bindings[].members" \
    --filter="bindings.members:serviceAccount:$COMPUTE_SA AND bindings.role:roles/run.invoker" \
    --format="value(bindings.role)" 2>/dev/null | grep -q "run.invoker"; then
    check_pass "Compute Engine SA has roles/run.invoker"
else
    check_fail "Compute Engine SA missing roles/run.invoker"
fi

# Check datastore.user
if gcloud projects get-iam-policy "$PROJECT_ID" --flatten="bindings[].members" \
    --filter="bindings.members:serviceAccount:$COMPUTE_SA AND bindings.role:roles/datastore.user" \
    --format="value(bindings.role)" 2>/dev/null | grep -q "datastore.user"; then
    check_pass "Compute Engine SA has roles/datastore.user"
else
    check_fail "Compute Engine SA missing roles/datastore.user"
fi

# Check storage.objectAdmin
if gcloud projects get-iam-policy "$PROJECT_ID" --flatten="bindings[].members" \
    --filter="bindings.members:serviceAccount:$COMPUTE_SA AND bindings.role:roles/storage.objectAdmin" \
    --format="value(bindings.role)" 2>/dev/null | grep -q "storage.objectAdmin"; then
    check_pass "Compute Engine SA has roles/storage.objectAdmin"
else
    check_fail "Compute Engine SA missing roles/storage.objectAdmin"
fi

# Check secretmanager.secretAccessor
if gcloud projects get-iam-policy "$PROJECT_ID" --flatten="bindings[].members" \
    --filter="bindings.members:serviceAccount:$COMPUTE_SA AND bindings.role:roles/secretmanager.secretAccessor" \
    --format="value(bindings.role)" 2>/dev/null | grep -q "secretmanager.secretAccessor"; then
    check_pass "Compute Engine SA has roles/secretmanager.secretAccessor"
else
    check_fail "Compute Engine SA missing roles/secretmanager.secretAccessor"
fi

# Check 6: Verify GCS buckets are PRIVATE
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "6. Checking GCS Bucket Security"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

MALWARE_BUCKET="${PROJECT_PREFIX}-${PROJECT_ID}-malware-samples"

# Check if bucket is public
if gsutil iam get "gs://$MALWARE_BUCKET" 2>/dev/null | grep -q "allUsers\|allAuthenticatedUsers"; then
    check_fail "Malware samples bucket is PUBLIC (critical security issue!)"
else
    check_pass "Malware samples bucket is PRIVATE"
fi

# Check 7: Verify Eventarc trigger exists
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "7. Checking Eventarc Trigger"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

if gcloud eventarc triggers describe "${PROJECT_PREFIX}-gcs-trigger" \
    --location="$REGION" \
    --project="$PROJECT_ID" &> /dev/null; then
    check_pass "Eventarc trigger exists"
else
    check_fail "Eventarc trigger NOT found"
fi

# Summary
echo ""
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo "Security Verification Summary"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""
echo -e "Passed: ${GREEN}$PASS${NC}"
echo -e "Failed: ${RED}$FAIL${NC}"
echo ""

if [ $FAIL -eq 0 ]; then
    echo -e "${GREEN}✅ Security verification PASSED!${NC}"
    echo ""
    echo "Attack surface:"
    echo "  • Only GCS bucket uploads can trigger analysis"
    echo "  • Internal services cannot be called from internet"
    echo "  • Service-to-service calls require valid ID tokens"
    echo ""
    exit 0
else
    echo -e "${RED}❌ Security verification FAILED!${NC}"
    echo ""
    echo "⚠️  IMMEDIATE ACTION REQUIRED:"
    echo "  1. Redeploy services with --no-allow-unauthenticated"
    echo "  2. Run: ./deployment/cleanup.sh --force && ./deployment/deploy.sh --force"
    echo ""
    exit 1
fi
