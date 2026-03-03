# ADK-REM Deployment Scripts

Bash scripts with dynamic state tracking for deploying and managing ADK-REM infrastructure on Google Cloud Platform.

## Scripts

### deploy.sh

Deploys complete ADK-REM infrastructure with state tracking.

**Usage**:
```bash
export PROJECT_ID=your-project-id
export REGION=us-central1  # optional, defaults to us-central1
./deploy.sh
```

**What it does**:
1. Checks prerequisites (gcloud, authentication, project)
2. Enables required GCP APIs
3. Creates storage buckets (3)
4. Creates Firestore databases (1)
5. Creates/verifies secrets (1)
6. Builds and deploys Cloud Run services (15)
7. Creates Eventarc trigger
8. Tracks state in `deployment-state.json`

**Features**:
- Idempotent (safe to run multiple times)
- Skips already-deployed resources
- Confirmation prompts
- State tracking with timestamps
- Progress indicators
- Error handling

### cleanup.sh

Safely tears down all ADK-REM resources.

**Usage**:
```bash
export PROJECT_ID=your-project-id
export REGION=us-central1
./cleanup.sh
```

**What it does**:
1. Deletes Eventarc triggers
2. Deletes Cloud Run services
3. Deletes secrets (with confirmation)
4. Deletes Firestore databases (with confirmation)
5. Deletes storage buckets (with confirmation)
6. Deletes container images (optional)
7. Updates state manifest

**Features**:
- Reverse dependency order (safe teardown)
- Multiple confirmation prompts for destructive operations
- Preserves soft-deleted bucket objects
- Updates state tracking
- Detailed progress output

## State Tracking

State is tracked in `deployment-state.json`:

```json
{
  "version": "1.0",
  "deployed_at": "2026-02-24T21:45:00Z",
  "project_id": "xtec-lab",
  "region": "us-central1",
  "resources": {
    "buckets": {
      "adk-rem-xtec-lab-malware-samples": {
        "status": "deployed",
        "updated_at": "2026-02-24T21:45:00Z"
      }
    },
    "databases": {...},
    "secrets": {...},
    "services": {...},
    "triggers": {...}
  }
}
```

**Resource Statuses**:
- `deployed`: Resource successfully created
- `deleted`: Resource removed
- `not_deployed`: Resource never created

## Environment Variables

Both scripts use these environment variables:

| Variable | Required | Default | Description |
|----------|----------|---------|-------------|
| `PROJECT_ID` | Yes | (current gcloud project) | GCP project ID |
| `REGION` | No | `us-central1` | Deployment region |

## Resource Naming

All resources use the `adk-rem` prefix:

**Buckets**:
- `adk-rem-${PROJECT_ID}-malware-samples`
- `adk-rem-${PROJECT_ID}-malware-reports`
- `adk-rem-${PROJECT_ID}-orchestrator-source`

**Databases**:
- `adk-rem-db`

**Secrets**:
- `adk-rem-gti-api-key`

**Services**:
- `adk-rem-orchestrator`
- `adk-rem-html-report-generator`
- `adk-rem-tool-{name}` (13 tools)

**Triggers**:
- `adk-rem-gcs-trigger`

## Common Operations

### Initial Deployment

```bash
cd deployment
export PROJECT_ID=my-gcp-project
./deploy.sh
```

### Redeploy a Single Service

```bash
# Manually build and deploy
cd ../src/orchestrator
gcloud builds submit --tag=gcr.io/$PROJECT_ID/adk-rem-orchestrator
gcloud run deploy adk-rem-orchestrator \
  --image=gcr.io/$PROJECT_ID/adk-rem-orchestrator \
  --region=$REGION \
  --set-env-vars="PROJECT_ID=$PROJECT_ID,REGION=$REGION"
```

### Check Deployment State

```bash
cat deployment-state.json | python3 -m json.tool
```

### Complete Teardown

```bash
cd deployment
export PROJECT_ID=my-gcp-project
./cleanup.sh
# Answer 'yes' to confirmations
```

### Deploy to Different Region

```bash
export PROJECT_ID=my-gcp-project
export REGION=europe-west1
./deploy.sh
```

## Troubleshooting

### Deployment Fails with "API not enabled"

Enable APIs manually:
```bash
gcloud services enable \
  run.googleapis.com \
  cloudbuild.googleapis.com \
  storage.googleapis.com \
  firestore.googleapis.com \
  eventarc.googleapis.com \
  secretmanager.googleapis.com \
  artifactregistry.googleapis.com
```

### "Permission denied" Errors

Ensure your account has required roles:
- `roles/run.admin`
- `roles/storage.admin`
- `roles/firestore.admin`
- `roles/secretmanager.admin`
- `roles/eventarc.admin`
- `roles/cloudbuild.builds.editor`

Grant roles:
```bash
gcloud projects add-iam-policy-binding $PROJECT_ID \
  --member=user:your-email@example.com \
  --role=roles/owner
```

### Service Build Timeout

Increase Cloud Build timeout:
```bash
# Edit deploy.sh line ~230
gcloud builds submit "$source_dir" \
  --tag="gcr.io/$PROJECT_ID/$service_name" \
  --timeout=30m  # Increase from 20m
```

### State File Corrupted

Backup and reset:
```bash
cp deployment-state.json deployment-state.json.bak
# Manually fix JSON or delete to start fresh
rm deployment-state.json
./deploy.sh  # Will create new state file
```

### Cleanup Leaves Resources

Check for remaining resources:
```bash
# List all adk-rem resources
gcloud run services list --filter="metadata.name~adk-rem"
gcloud storage buckets list --filter="name~adk-rem"
gcloud firestore databases list
gcloud secrets list --filter="name~adk-rem"
```

Manually delete:
```bash
gcloud run services delete SERVICE_NAME --region=$REGION
gcloud storage buckets delete gs://BUCKET_NAME
```

## Safety Features

Both scripts include multiple safety checks:

1. **Project Verification**: Confirms project exists before operations
2. **Confirmation Prompts**: Asks before destructive operations
3. **State Tracking**: Prevents duplicate resources
4. **Dependency Ordering**: Creates/deletes in correct order
5. **Error Handling**: Continues on non-critical errors
6. **Idempotency**: Safe to run multiple times

## Customization

### Add New Service

1. Add service code to `src/your-service/`
2. Edit `deploy.sh` around line 260:
   ```bash
   deploy_service \
       "${PROJECT_PREFIX}-your-service" \
       "$PROJECT_ROOT/src/your-service" \
       "Your service description"
   ```

### Change Resource Names

Edit prefix at top of both scripts:
```bash
PROJECT_PREFIX="your-prefix"  # Change from "adk-rem"
```

### Add New Resource Type

1. Create resource in `deploy.sh` (e.g., `create_vpc_networks()`)
2. Add state tracking: `update_state "networks" "name" "deployed"`
3. Add deletion in `cleanup.sh` in reverse order
4. Update state manifest structure

## Best Practices

1. **Always set PROJECT_ID explicitly**: Don't rely on gcloud default
2. **Review state file after deployment**: Verify all resources created
3. **Keep state file in version control**: Track deployment history
4. **Test cleanup in dev environment first**: Before running in production
5. **Use separate projects for dev/prod**: Avoid accidental deletion
6. **Monitor costs**: Check GCP billing after initial deployment
7. **Review logs after deployment**: Ensure services started successfully

## Advanced Usage

### Deploy with Custom Options

Edit service deployment parameters in `deploy.sh`:

```bash
gcloud run deploy "$service_name" \
  --image="gcr.io/$PROJECT_ID/$service_name" \
  --region="$REGION" \
  --platform=managed \
  --allow-unauthenticated \
  --timeout=3600 \          # Adjust timeout
  --memory=4Gi \            # Adjust memory
  --cpu=2 \                 # Adjust CPU
  --concurrency=10 \        # Add concurrency limit
  --max-instances=5 \       # Add scaling limits
  --set-env-vars="PROJECT_ID=$PROJECT_ID,REGION=$REGION"
```

### Parallel Deployment

Services are deployed sequentially by default. For faster deployment, deploy tools in parallel:

```bash
# In deploy_services() function
for tool in "${TOOLS[@]}"; do
  deploy_service \
    "${PROJECT_PREFIX}-tool-${tool}" \
    "$PROJECT_ROOT/src/tools/${tool}" \
    "Tool: ${tool}" &
done
wait  # Wait for all parallel deployments
```

### Conditional Resource Creation

Add logic to skip resources based on conditions:

```bash
if [ "$SKIP_GTI" == "true" ]; then
  echo "Skipping GTI tool deployment"
else
  deploy_service "adk-rem-tool-gti" ...
fi
```

## Files

- `deploy.sh`: Deployment script (~400 lines)
- `cleanup.sh`: Cleanup script (~300 lines)
- `deployment-state.json`: State tracking (auto-generated)
- `README.md`: This file

## License

Same as parent project.
