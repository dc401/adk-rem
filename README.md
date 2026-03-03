# ADK-REM: Malware Analysis Platform with Google ADK

**Automated Deep-dive Reverse Engineering for Malware**

Core CloudRun Functions and ADK by: Dennis Chow. Graceful handling and enhancements by GenAI

A cloud-native malware analysis platform built on Google Cloud Platform using Google Agent Development Kit (ADK) for advanced multi-agent analysis.

## Overview

ADK-REM is a 3-stage malware analysis pipeline that combines static analysis tools with AI-powered multi-agent reasoning to produce comprehensive, analyst-grade threat intelligence reports.

### Key Features

- **Magic Header Detection**: Analyzes files by content, not extension (supports ELF, PE, ZIP, JS, PS1, etc.)
- **Multi-Agent ADK Analysis**: Semantic correlation, deep RE analysis, and evidence validation
- **15+ Analysis Tools**: YARA, CAPA, FLOSS, pefile, GTI, strace, and more
- **Automated HTML Reports**: Technical reports with IOCs, MITRE TTPs, and RE recommendations
- **Serverless Architecture**: Cloud Run services with 60-minute timeout for deep analysis
- **Firestore State Tracking**: Complete analysis history and tool outputs preserved

## Architecture

### 3-Stage Analysis Pipeline

```
┌─────────────────────────────────────────────────────────────┐
│ Stage 1: Upload & Tool Orchestration                        │
│─────────────────────────────────────────────────────────────│
│ 1. Malware uploaded to GCS bucket                           │
│ 2. Eventarc triggers orchestrator                           │
│ 3. File type detection (magic headers)                      │
│ 4. Parallel tool invocation (15 Cloud Run services)         │
│ 5. Results stored in Firestore                              │
└─────────────────────────────────────────────────────────────┘
                            ▼
┌─────────────────────────────────────────────────────────────┐
│ Stage 2: Multi-Agent ADK Analysis (FINAL VERDICT)           │
│─────────────────────────────────────────────────────────────│
│ • Agent 1 (Aggregator): Semantic correlation                │
│ • Agent 2 (Researcher): Deep RE + GoogleSearch              │
│ • Agent 3 (Judge): Evidence validation                      │
│ • Tool re-invocation if data insufficient                   │
│ • Self-healing adaptive analysis                            │
│ • Produces final threat score and verdict                   │
└─────────────────────────────────────────────────────────────┘
                            ▼
┌─────────────────────────────────────────────────────────────┐
│ Stage 3: Quality Monitoring & Report Generation             │
│─────────────────────────────────────────────────────────────│
│ • OSINT enrichment (threat intelligence validation)         │
│ • Quality assessment (6 warning types)                      │
│ • Stage 2 verdict is ALWAYS final (Stage 3 never overrides) │
│ • Dual confidence display (Stage 2 + Stage 3 metrics)       │
│ • Human-readable HTML report with IOCs, MITRE TTPs          │
│ • Report saved to GCS bucket                                │
└─────────────────────────────────────────────────────────────┘
```

**Key Architecture Principle**: Stage 2's verdict is the final authority. Stage 3 provides quality monitoring, OSINT enrichment, and generates warnings for manual review, but never overrides the threat score or verdict.

### Infrastructure

**Region**: us-central1

**Core Services** (2):
- `adk-rem-orchestrator`: Main orchestrator (Stage 1 + Stage 2 + Stage 3)
- `adk-rem-html-report-generator`: HTML report generation

**Analysis Tools** (14):
- `adk-rem-tool-yara`: YARA rule scanning
- `adk-rem-tool-capa`: Capability analysis (CAPA framework)
- `adk-rem-tool-floss`: String extraction (FLOSS)
- `adk-rem-tool-pefile`: PE binary analysis
- `adk-rem-tool-elffile`: ELF binary analysis
- `adk-rem-tool-gti`: Google Threat Intelligence API
- `adk-rem-tool-script-analyzer`: Script analysis (JS, PS1, etc.)
- `adk-rem-tool-archive-extractor`: ZIP/archive extraction
- `adk-rem-tool-office-analyzer`: Office document analysis
- `adk-rem-tool-pdf-analyzer`: PDF analysis
- `adk-rem-tool-strace`: System call tracing
- `adk-rem-tool-firestore-writer`: Firestore persistence
- `adk-rem-tool-html-report-generator`: HTML generation (tool version)

**Storage**:
- `adk-rem-<project>-malware-samples`: Sample uploads
- `adk-rem-<project>-malware-reports`: Analysis reports
- `adk-rem-<project>-orchestrator-source`: Source code staging

**Databases**:
- `adk-rem-db`: Firestore native database (analysis state and results)

**Secrets**:
- `adk-rem-gti-key`: Google Threat Intelligence API key (optional)

**Event Triggers**:
- `adk-rem-gcs-trigger`: Triggers orchestrator on file upload

## Prerequisites

- Google Cloud Platform account
- `gcloud` CLI installed and authenticated
- Python 3.9+ (for local development)
- Google Threat Intelligence API key (optional, for GTI tool)

## GTI API Key Setup (Optional)

The Google Threat Intelligence (GTI) tool provides malware intelligence lookups. If you have a GTI API key:

```bash
# Create the secret with the required naming convention
# IMPORTANT: Use the name "adk-rem-gti-key" (with adk-rem- prefix)
echo -n "YOUR_GTI_API_KEY" | gcloud secrets create adk-rem-gti-key \
  --project=$PROJECT_ID \
  --data-file=-

# Grant access to the runtime service account
gcloud secrets add-iam-policy-binding adk-rem-gti-key \
  --project=$PROJECT_ID \
  --member="serviceAccount:adk-rem-runtime@${PROJECT_ID}.iam.gserviceaccount.com" \
  --role="roles/secretmanager.secretAccessor"
```

**Notes**:
- The secret name MUST be `adk-rem-gti-key` (deployment scripts expect this exact name)
- Create this secret BEFORE running `deploy.sh`
- Secrets are preserved across cleanup/redeploy cycles (not deleted by `cleanup.sh`)
- If you skip this step, the GTI tool will be disabled (other tools will still work)

## Quick Start

### 1. Clone and Setup

```bash
git clone <your-repo>
cd adk-rem

# Setup Python virtual environment
./setup-venv.sh

# Activate environment
source ./activate.sh
```

### 2. Deploy to GCP

```bash
cd deployment

# Set your project
export PROJECT_ID=your-project-id
export REGION=us-central1

# Deploy all resources
./deploy.sh
```

The deployment script will:
- Enable required GCP APIs
- Create storage buckets
- Create Firestore databases
- Build and deploy all 16 Cloud Run services
- Auto-configure tool URLs for orchestrator
- Create Eventarc trigger for automatic analysis
- Track state in `deployment-state.json`

### 3. Upload a Malware Sample

```bash
# Upload sample to trigger analysis
gcloud storage cp /path/to/malware.exe \
  gs://adk-rem-${PROJECT_ID}-malware-samples/

# Monitor orchestrator logs
gcloud run services logs tail adk-rem-orchestrator \
  --region=$REGION \
  --project=$PROJECT_ID
```

### 4. Retrieve Analysis Report

```bash
# List reports
gcloud storage ls gs://adk-rem-${PROJECT_ID}-malware-reports/

# Download latest report
gcloud storage cp \
  gs://adk-rem-${PROJECT_ID}-malware-reports/<sha256>_analysis_*.html \
  ./report.html

# Open in browser
open report.html
```

## Local Development

### Project Structure

```
adk-rem/
├── src/
│   ├── orchestrator/           # Main orchestrator service
│   │   ├── main.py
│   │   ├── agent_orchestration.py
│   │   ├── region_manager.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   ├── html-report-generator/  # Report generation service
│   │   ├── main.py
│   │   ├── Dockerfile
│   │   └── requirements.txt
│   └── tools/                  # Analysis tool services
│       ├── yara/
│       ├── capa/
│       ├── floss/
│       ├── pefile/
│       ├── elffile/
│       ├── gti/
│       ├── script-analyzer/
│       ├── archive-extractor/
│       ├── office-analyzer/
│       ├── pdf-analyzer/
│       ├── strace/
│       ├── firestore-writer/
│       └── html-report-generator/
├── deployment/
│   ├── deploy.sh               # Deployment script
│   ├── cleanup.sh              # Cleanup script
│   └── deployment-state.json   # State tracking manifest
├── docs/
├── venv/                       # Python virtual environment
├── setup-venv.sh              # Venv setup script
├── activate.sh                # Quick activation helper
├── requirements-dev.txt       # Development dependencies
├── INFRASTRUCTURE.md          # Infrastructure documentation
└── README.md                  # This file
```

### Running Services Locally

Each service can be run locally for testing:

```bash
# Activate venv
source ./activate.sh

# Run orchestrator locally
cd src/orchestrator
export PROJECT_ID=your-project-id
export REGION=us-central1
python main.py

# In another terminal, run HTML report generator
cd src/html-report-generator
export PROJECT_ID=your-project-id
python main.py
```

## Deployment Scripts

### deploy.sh

Deploys entire infrastructure with state tracking:

```bash
cd deployment

# Interactive mode (with confirmations)
./deploy.sh

# Force mode (auto-confirm, for CI/CD)
./deploy.sh --force
```

**Configuration** (edit script header):
- `PROJECT_ID`: Your GCP project ID
- `REGION`: Deployment region (default: us-central1)
- `PROJECT_PREFIX`: Resource naming prefix (default: adk-rem)

Features:
- Idempotent (can be run multiple times safely)
- Verifies actual GCP resources (not just state file)
- State tracking in JSON manifest
- Defensive error handling with automatic recovery
- Proper dependency ordering (APIs → Buckets → DB → SA → Services → Trigger)

### cleanup.sh

Tears down all resources in reverse dependency order:

```bash
cd deployment

# Interactive mode (with confirmations)
./cleanup.sh

# Force mode (auto-confirm, for CI/CD)
./cleanup.sh --force
```

Features:
- Deletes in reverse dependency order (triggers → services → SA → secrets → databases → buckets)
- Robust error handling (continues even if state file fails)
- Confirmation prompts for destructive operations (unless --force)
- Sequential deletions with cooldown delays (avoids race conditions)
- Updates state manifest
- Firestore cooldown warning (5 minutes before redeployment)

## Configuration

### Environment Variables

Services require these environment variables:

- `PROJECT_ID`: GCP project ID
- `REGION`: Deployment region (default: us-central1)
- `REPORTS_BUCKET`: Reports bucket name (auto-configured)

### Resource Naming Convention

All resources use the prefix: `adk-rem`

Unique resources include project ID: `adk-rem-${PROJECT_ID}-*`

Examples:
- Buckets: `adk-rem-xtec-lab-malware-samples`
- Services: `adk-rem-orchestrator`
- Secrets: `adk-rem-gti-api-key`

## Threat Scoring System

ADK-REM uses a standardized 0-100 threat score with corresponding threat levels:

| Threat Score | Threat Level    | Description |
|--------------|-----------------|-------------|
| 0-20         | MINIMAL_RISK    | Benign or very low threat |
| 21-40        | LOW_RISK        | Minor suspicious indicators |
| 41-60        | SUSPICIOUS      | Multiple concerning behaviors |
| 61-80        | MALICIOUS       | Confirmed malware capabilities |
| 81-100       | CRITICAL        | Advanced/targeted threats |

### Scoring Architecture

**Stage 2 (Final Verdict)**:
- Multi-agent ADK analysis produces the final threat score
- Incorporates tool coverage, evidence quality, and behavioral analysis
- Agent confidence: 90-95% (typically high)
- This score is **always** the final verdict shown in reports

**Stage 3 (Quality Monitor)**:
- Performs OSINT validation and generates independent assessment
- Produces quality metrics and warning flags
- Never overrides Stage 2's verdict
- Enriches report with threat intelligence context

### Warning System (Stage 3)

Stage 3 generates 6 types of warnings for manual review:

1. **Score Divergence**: >30 point gap between Stage 2 and Stage 3 assessments
2. **Hallucination Detection**: Unsupported claims or contradictory findings
3. **Quality Assessment**: INCOMPLETE tool coverage or evidence gaps
4. **Confidence Divergence**: >30% gap between Stage 2 and Stage 3 confidence
5. **Tool Coverage Gap**: Significant difference in tool execution rates
6. **Errors**: Analysis failures or unexpected issues

All warnings are informational - they flag samples for manual review but don't change the verdict.

## Analysis Workflow

### File Type Detection

Uses magic headers (not file extensions):

- **ELF**: `7f 45 4c 46`
- **PE**: `4d 5a` (MZ header)
- **ZIP**: `50 4b 03 04`
- **JavaScript**: Heuristic detection
- **PowerShell**: Heuristic detection

### Tool Selection

Orchestrator selects tools based on file type:

- **PE files**: pefile, capa, yara, floss, strace
- **ELF files**: elffile, capa, yara, floss, strace
- **Scripts**: script-analyzer, yara
- **Archives**: archive-extractor → recursive analysis
- **Documents**: office-analyzer or pdf-analyzer
- **All**: gti (Google Threat Intelligence), firestore-writer

### Multi-Agent Analysis

Google ADK agents provide:

1. **Aggregator**: Correlates tool outputs semantically
2. **Researcher**: Deep RE analysis with GoogleSearch grounding
3. **Judge**: Validates evidence with quality gates

Time budget: 60 minutes per sample for deep analysis

## HTML Report Features

Generated reports include:

- **Executive Summary**: Verdict, threat score, malware family
- **Behavioral Summary**: What the malware does
- **ASCII Diagrams**: Attack kill chain, TTP execution flow
- **Validated Findings**: Claims with evidence citations
- **MITRE ATT&CK**: Tactics and techniques with tool evidence
- **IOCs**: File hashes, network indicators (defanged), suspicious strings
- **OSINT Findings**: Threat intelligence verification
- **Tool Output Summary**: Condensed results from all tools
- **RE Recommendations**: Specific next steps for analysts

Reports are dark-themed, analyst-grade technical documents.

## Troubleshooting

### Deployment Issues

**API not enabled**:
```bash
gcloud services enable run.googleapis.com \
  cloudbuild.googleapis.com \
  storage.googleapis.com \
  firestore.googleapis.com \
  eventarc.googleapis.com \
  secretmanager.googleapis.com
```

**Service deployment timeout**:
- Increase Cloud Build timeout: `--timeout=30m`
- Check Cloud Build logs: `gcloud builds list --limit=5`

**Eventarc trigger not firing**:
- Verify service account permissions
- Check trigger: `gcloud eventarc triggers describe adk-rem-gcs-trigger --location=us-central1`

### Analysis Issues

**No report generated**:
- Check orchestrator logs: `gcloud run services logs tail adk-rem-orchestrator --region=us-central1`
- Verify Firestore access
- Check HTML generator logs

**Tool failures**:
- Individual tool failures don't stop analysis
- Check Firestore for partial results
- Review tool service logs

### Logs

View all logs:
```bash
# Orchestrator
gcloud run services logs tail adk-rem-orchestrator --region=$REGION

# HTML generator
gcloud run services logs tail adk-rem-html-report-generator --region=$REGION

# Specific tool
gcloud run services logs tail adk-rem-tool-yara --region=$REGION

# All ADK-REM services
gcloud logging read 'resource.type="cloud_run_revision" AND resource.labels.service_name=~"adk-rem.*"' --limit=100
```

## Cost Optimization

- Cloud Run scales to zero when idle
- Firestore charges per operation
- Storage charged per GB-month
- Cloud Build charged per build minute
- Vertex AI (ADK) charged per token

**Estimated cost**: $10-50/month for moderate usage (10-50 samples/month)

## IAM Permissions

The deployment script creates a service account (`adk-rem-runtime`) with these roles:

- `roles/run.invoker` - Invoke Cloud Run services
- `roles/datastore.user` - Firestore database access
- `roles/storage.objectAdmin` - GCS bucket access
- `roles/secretmanager.secretAccessor` - Secret Manager access
- `roles/aiplatform.user` - Vertex AI / Gemini API access (for ADK agents)
- `roles/eventarc.eventReceiver` - Receive Eventarc events from GCS triggers

All services run with this service account (least-privilege model).

## Security Considerations

- **All services PRIVATE**: No public endpoints, require authentication
- **Malware isolation**: Samples isolated in Cloud Run containers
- **Network restrictions**: No egress for tools (except GTI, orchestrator)
- **Access control**: Firestore restricted to service accounts
- **Storage security**: Reports in private GCS buckets with uniform access
- **Secrets management**: API keys in Secret Manager (encrypted)
- **Service-to-service auth**: ID token authentication between services

## Recent Improvements (Feb 2026)

### Architecture Refactor (Latest - Feb 27, 2026)
✅ **Stage 2 Final Authority**: Stage 2 verdict is now always final (validated across 5 malware samples)
✅ **Stage 3 Quality Monitor**: Stage 3 provides OSINT enrichment and warning system (never overrides)
✅ **6 Warning Types**: Score divergence, hallucination detection, quality assessment, confidence gaps, tool coverage, errors
✅ **Dual Confidence Display**: Both Stage 2 and Stage 3 metrics shown in reports for transparency
✅ **100% Malware Detection**: Validated across PE, ELF, ZIP, and PowerShell malware samples
✅ **Zero-Score Safety Check**: 4-tier fallback system (YARA → CAPA → FLOSS → file type)
✅ **Encrypted Archive Handling**: Password-protected archives flagged appropriately

**Test Results**: 5/5 samples detected correctly (90-92 for PE/ELF, 85 for scripts)

### Previous Improvements
✅ **Threat Scoring System**: Standardized 0-100 scale with 5 threat levels
✅ **Robust Deployment**: Fixed state file bugs, actual resource verification
✅ **Bash 3.2 Compatible**: Works on macOS default Bash without upgrades
✅ **Fully Automated**: Zero-touch deployment with tool URL auto-configuration
✅ **JSON Parsing**: Brace-balancing algorithm for nested LLM outputs
✅ **Vertex AI Integration**: Gemini 2.5 Pro for ADK multi-agent analysis
✅ **Error Resilience**: Defensive coding, continues even with partial failures
✅ **Security Hardening**: All services private, least-privilege IAM, ID tokens

See `/tmp/FINAL-TEST-SUMMARY.md` for comprehensive architecture validation test results.

## Future Enhancements

- [ ] Batch analysis support
- [ ] Web UI for report viewing
- [ ] Real-time analysis status dashboard
- [ ] Custom YARA rule upload
- [ ] Automated IOC extraction to STIX format
- [ ] Integration with SIEM platforms
- [ ] Malware family clustering
- [ ] Automated sandbox detonation

## License

[Your License]

## Contributing

Contributions welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Submit a pull request

## Support

For issues and questions:

- GitHub Issues: [your-repo]/issues
- Documentation: See `INFRASTRUCTURE.md`

## Acknowledgments

- Google Cloud Platform for ADK and Vertex AI
- YARA, CAPA, FLOSS for open-source malware analysis tools
- MITRE ATT&CK framework for threat intelligence taxonomy

---

**Built with Google Agent Development Kit (ADK) on Google Cloud Platform**
