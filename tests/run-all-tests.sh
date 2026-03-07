#!/bin/bash
# Quick test runner - runs common test suites

echo "Running ADK-REM test suites..."
echo ""

# Run infrastructure tests
echo "▶ Infrastructure tests..."
./tests/test-harness.sh infra
echo ""

# Run services tests
echo "▶ Cloud Run services tests..."
./tests/test-harness.sh services
echo ""

# Run code quality tests
echo "▶ Code quality tests..."
./tests/test-harness.sh code
echo ""

# Run deployment tests
echo "▶ Deployment script tests..."
./tests/test-harness.sh deploy
echo ""

echo "✓ All test suites complete!"
echo "To run E2E test: ./tests/test-harness.sh e2e"
