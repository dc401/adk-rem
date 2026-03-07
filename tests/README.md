# ADK-REM Testing Guide
**For Students:** How to test the malware analysis platform

---

## Quick Start

```bash
# Run all tests (infrastructure, services, code quality, deployment)
./tests/test-harness.sh all

# Run specific test suite
./tests/test-harness.sh infra      # Infrastructure validation
./tests/test-harness.sh services   # Cloud Run services
./tests/test-harness.sh code       # Code quality checks
./tests/test-harness.sh deploy     # Deployment script validation
./tests/test-harness.sh e2e        # End-to-end with EICAR test file
```

---

## What Gets Tested

### 1. Infrastructure Tests (`infra`)
**Purpose:** Verify GCP project setup is correct

**Tests:**
- ✅ GCP authentication working
- ✅ Project access granted
- ✅ Required APIs enabled (Cloud Run, Firestore, Storage, etc.)
- ✅ Storage buckets exist (malware-samples, reports, orchestrator-source)
- ✅ Firestore database created
- ✅ Service account exists (adk-rem-runtime)
- ✅ GTI secret configured (optional)

**When to run:** Before deployment, after cleanup

**Example:**
```bash
$ ./tests/test-harness.sh infra

========================================
TEST SUITE 1: Infrastructure Validation
========================================
[10:30:15] Running: GCP Authentication
✓ GCP Authentication
[10:30:16] Running: Project Access (xtec-lab)
✓ Project Access (xtec-lab)
...
```

---

### 2. Cloud Run Services Tests (`services`)
**Purpose:** Verify all microservices are deployed and healthy

**Tests:**
- ✅ Each service is deployed
- ✅ Each service is ready (status: True)
- ✅ Health endpoints respond (/health)

**Services checked:**
- adk-rem-orchestrator
- adk-rem-html-report-generator
- adk-rem-tool-yara
- adk-rem-tool-capa
- adk-rem-tool-floss
- ... (all 16 services)

**When to run:** After deployment, before uploading malware

**Example:**
```bash
$ ./tests/test-harness.sh services

========================================
TEST SUITE 2: Cloud Run Services Validation
========================================
[10:30:20] Running: Service deployed: adk-rem-orchestrator
✓ Service deployed: adk-rem-orchestrator
✓ Service ready: adk-rem-orchestrator
[10:30:22] Running: Service deployed: adk-rem-tool-yara
✓ Service deployed: adk-rem-tool-yara
✓ Service ready: adk-rem-tool-yara
✓ Health check: adk-rem-tool-yara
...
```

---

### 3. Code Quality Tests (`code`)
**Purpose:** Detect bugs in the codebase (pre-fix validation)

**Tests:**
- ⚠️ Duplicate SHA256 calculation (BUG-001)
- ⚠️ Unnecessary runtime sleeps (BUG-004)
- ⚠️ Missing circuit breaker (BUG-006)
- ⚠️ Sequential tool execution (PERF-001)
- ⚠️ Weak authentication (BUG-002)

**When to run:**
- Before fixing bugs (baseline)
- After fixing bugs (validation)

**Example:**
```bash
$ ./tests/test-harness.sh code

========================================
TEST SUITE 3: Code Quality Pre-Check
========================================
[10:30:25] Checking for duplicate SHA256 calculation...
⚠ Found 2 SHA256 calculations (expected 1) - BUG-001 present
[10:30:25] Checking for unnecessary runtime sleeps...
⚠ Found 2 runtime sleep(2) calls - BUG-004 present
...
```

**After fixes:**
```bash
$ ./tests/test-harness.sh code

✓ No duplicate SHA256 calculation found
✓ No unnecessary runtime sleeps found
...
```

---

### 4. Deployment Script Tests (`deploy`)
**Purpose:** Verify deployment script follows best practices

**Tests:**
- ⚠️ Idempotent resource creation (can run multiple times)
- ⚠️ Cache busting support (--force-rebuild flag)
- ⚠️ Error handling (doesn't use strict `set -e`)
- ✅ Firestore deployment wait (needed for database creation)

**When to run:** Before/after deployment script changes

**Example:**
```bash
$ ./tests/test-harness.sh deploy

========================================
TEST SUITE 4: Deployment Script Validation
========================================
[10:30:30] Checking for idempotent deployment patterns...
⚠ No idempotent checks found - DEPLOY-ROBUST-001 not implemented
[10:30:30] Checking for cache busting flag...
⚠ No --force-rebuild flag - DEPLOY-CACHE-001 not implemented
...
```

---

### 5. End-to-End Test (`e2e`)
**Purpose:** Full workflow test with real malware analysis

**What it does:**
1. Creates EICAR test file (harmless malware signature)
2. Uploads to GCS malware-samples bucket
3. Waits for analysis to complete (max 5 minutes)
4. Verifies HTML report generated
5. Checks report contains EICAR reference
6. Cleans up test file

**When to run:**
- After deployment (verify everything works)
- After major changes (regression test)
- Before production use

**⚠️ Warning:** Takes 3-5 minutes to complete

**Example:**
```bash
$ ./tests/test-harness.sh e2e

========================================
TEST SUITE 5: End-to-End Functional Test
========================================
[10:30:35] Creating EICAR test file...
✓ EICAR test file created
[10:30:36] Uploading EICAR to GCS...
✓ EICAR uploaded to GCS: gs://adk-rem-xtec-lab-malware-samples/test-20260307103036-eicar.txt
[10:30:40] Waiting for analysis to complete (max 5 minutes)...
[10:30:40] Waiting... (10s elapsed)
[10:30:50] Waiting... (20s elapsed)
...
✓ Analysis completed within 120s
✓ HTML report generated
✓ Report contains EICAR reference
[10:32:40] Cleaning up test file...

========================================
Test Summary
========================================
Tests run:    5
Tests passed: 5
Tests failed: 0

Pass rate: 100%
```

---

## Understanding Test Output

### Status Indicators

- `✓` **PASS** - Test passed, everything working correctly
- `✗` **FAIL** - Test failed, something is broken
- `⚠` **WARN** - Test detected an issue but not critical

### Test Results Location

All test logs are saved to: `/tmp/adk-rem-test-results/`

**Example:**
```bash
$ ls /tmp/adk-rem-test-results/
test-run-20260307-103015.log
test-run-20260307-113220.log
eicar.txt
test-report.html
```

### Viewing Detailed Logs

```bash
# Find latest test log
LATEST_LOG=$(ls -t /tmp/adk-rem-test-results/*.log | head -1)

# View full log
cat $LATEST_LOG

# Search for failures
grep "✗" $LATEST_LOG

# Search for warnings
grep "⚠" $LATEST_LOG
```

---

## Common Test Scenarios

### Scenario 1: Fresh Deployment Validation

**Goal:** Verify everything deployed correctly

```bash
# Step 1: Check infrastructure
./tests/test-harness.sh infra

# Step 2: Check all services
./tests/test-harness.sh services

# Step 3: Run end-to-end test
./tests/test-harness.sh e2e
```

**Expected:** All tests pass ✓

---

### Scenario 2: After Fixing Code Bugs

**Goal:** Verify your fixes worked

```bash
# BEFORE fixing
./tests/test-harness.sh code
# Shows warnings for bugs

# FIX THE CODE
# (e.g., remove duplicate SHA256 calculation)

# AFTER fixing
./tests/test-harness.sh code
# Warnings should be gone, replaced with ✓
```

---

### Scenario 3: Deployment Script Changes

**Goal:** Test deployment improvements

```bash
# Test deployment script
./tests/test-harness.sh deploy

# If warnings appear, fix them in deployment/deploy.sh

# Re-test
./tests/test-harness.sh deploy
```

---

### Scenario 4: Troubleshooting Failed Analysis

**Goal:** Figure out why malware analysis isn't working

```bash
# Step 1: Check services are healthy
./tests/test-harness.sh services
# Look for failed services

# Step 2: Run E2E test with EICAR
./tests/test-harness.sh e2e
# See where it fails (upload, analysis, or report generation)

# Step 3: Check logs
cat /tmp/adk-rem-test-results/test-run-*.log
```

---

## Test Development Guide

### Adding New Tests

Tests are organized in the test harness script:

```bash
# tests/test-harness.sh

# Add new test to existing suite
run_test "My new test name" \
    "command_to_run_that_returns_0_on_success"

# Example:
run_test "Check Python version" \
    "python3 --version | grep -q '3.9'"
```

### Creating New Test Suites

Add a new function to `tests/test-harness.sh`:

```bash
test_my_new_suite() {
    section "TEST SUITE 6: My New Tests"

    run_test "Test 1" "test_command_1"
    run_test "Test 2" "test_command_2"
}

# Add to main() function
case $suite in
    ...
    mynew)
        test_my_new_suite
        ;;
esac
```

Usage:
```bash
./tests/test-harness.sh mynew
```

---

## Unit Tests (Future)

**Coming Soon:** Python pytest suite for unit testing

```bash
# Planned structure
tests/
├── unit/
│   ├── test_orchestrator.py
│   ├── test_firestore_writer.py
│   ├── test_yara.py
│   └── ...
├── integration/
│   ├── test_tool_invocation.py
│   ├── test_firestore_writes.py
│   └── ...
└── fixtures/
    ├── eicar.txt
    ├── sample.exe
    └── mock_responses.json
```

**Run with:**
```bash
# Install pytest
pip install pytest pytest-cov

# Run all unit tests
pytest tests/unit/

# Run with coverage
pytest tests/ --cov=src --cov-report=html
```

---

## Continuous Testing

### Before Every Deployment

**Always run:**
```bash
./tests/test-harness.sh all
```

**This checks:**
- Infrastructure is ready
- Code quality is good
- Deployment script is safe

### After Every Code Change

**Run:**
```bash
./tests/test-harness.sh code
```

**Ensures:**
- No new bugs introduced
- Fixes are working
- Code quality maintained

### Weekly E2E Test

**Schedule:**
```bash
# Add to cron (weekly)
0 2 * * 0 cd /path/to/adk-rem && ./tests/test-harness.sh e2e >> /var/log/adk-rem-weekly-test.log 2>&1
```

---

## Troubleshooting Tests

### Test Fails: "GCP Authentication"

**Problem:** Not logged in to gcloud

**Solution:**
```bash
gcloud auth login
gcloud auth application-default login
gcloud config set project YOUR_PROJECT_ID
```

---

### Test Fails: "Health check timeout"

**Problem:** Service is deployed but not responding

**Solution:**
```bash
# Check service logs
SERVICE_NAME="adk-rem-tool-yara"
gcloud run services logs tail $SERVICE_NAME --region=us-central1

# Redeploy service
cd deployment
./deploy.sh  # Will redeploy all services
```

---

### Test Warns: "Sequential tool execution"

**Problem:** Code hasn't been optimized yet

**This is expected** - it's detecting a performance issue that will be fixed later

**To fix:** Implement parallel tool execution (see `/tmp/adk-rem-code-review.md`)

---

### E2E Test Times Out

**Problem:** Analysis taking > 5 minutes

**Solutions:**
1. **Check quota:** Vertex AI quota may be exhausted
   ```bash
   gcloud compute project-info describe --project=YOUR_PROJECT_ID
   ```

2. **Check orchestrator logs:**
   ```bash
   gcloud run services logs tail adk-rem-orchestrator --region=us-central1 --limit=100
   ```

3. **Increase timeout in test:**
   Edit `tests/test-harness.sh` line ~350:
   ```bash
   local max_wait=600  # Increase from 300 to 600 (10 minutes)
   ```

---

## Learning from Test Failures

### Example: Fixing BUG-001 (Duplicate SHA256)

**1. Run pre-fix test:**
```bash
$ ./tests/test-harness.sh code
⚠ Found 2 SHA256 calculations (expected 1) - BUG-001 present
```

**2. Locate the bug:**
```bash
$ grep -n "sample_sha256 = hashlib.sha256" src/orchestrator/main.py
437:            sample_sha256 = hashlib.sha256(file_bytes).hexdigest()
459:            sample_sha256 = hashlib.sha256(file_bytes).hexdigest()
```

**3. Fix the code:**
Delete lines 452-461 in `src/orchestrator/main.py`

**4. Run post-fix test:**
```bash
$ ./tests/test-harness.sh code
✓ No duplicate SHA256 calculation found
```

**5. Verify with E2E:**
```bash
$ ./tests/test-harness.sh e2e
✓ Analysis completed within 90s  # Faster! (was 120s before)
```

**What you learned:**
- How to detect bugs with automated tests
- How to locate code issues
- How to verify fixes work
- Performance improved as side-effect

---

## Getting Help

**Test harness issues:**
- Check `/tmp/adk-rem-test-results/*.log` for detailed output
- Run with verbose logging: `bash -x ./tests/test-harness.sh infra`

**Analysis issues:**
- Check Cloud Run logs: `gcloud run services logs tail SERVICE_NAME --region=us-central1`
- Check Firestore data: Use GCP Console → Firestore

**General questions:**
- Review `/tmp/REVIEW-SUMMARY.md` for known issues
- Check `README.md` for deployment instructions

---

## Test Summary Cheat Sheet

| Command | Purpose | Time | When to Run |
|---------|---------|------|-------------|
| `./tests/test-harness.sh all` | Run all tests except E2E | 2 min | Before deployment |
| `./tests/test-harness.sh infra` | Check GCP setup | 30 sec | After project setup |
| `./tests/test-harness.sh services` | Check Cloud Run | 1 min | After deployment |
| `./tests/test-harness.sh code` | Check code quality | 10 sec | Before/after fixes |
| `./tests/test-harness.sh deploy` | Check deploy script | 10 sec | After deploy changes |
| `./tests/test-harness.sh e2e` | Full workflow test | 3-5 min | After major changes |

---

**Happy Testing! 🧪**

*Last updated: 2026-03-07*
