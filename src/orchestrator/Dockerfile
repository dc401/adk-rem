FROM python:3.12-slim

WORKDIR /app

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Copy requirements and install
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

# Copy application code
COPY *.py ./

# Set environment variables
ENV PYTHONUNBUFFERED=1
ENV PORT=8080

# Expose port
EXPOSE 8080

# Run the application with gunicorn for production
# --bind 0.0.0.0:$PORT: Listen on all interfaces
# --timeout 3600: 60-minute timeout for deep analysis with ADK refinement loops
# --workers 1: Single worker to avoid memory contention during analysis
# --threads 2: Allow some concurrency for I/O-bound tasks (tool calls, Firestore)
# --log-level info: Proper logging for Cloud Run
CMD exec gunicorn --bind 0.0.0.0:$PORT --workers 1 --threads 2 --timeout 3600 --log-level info main:app
