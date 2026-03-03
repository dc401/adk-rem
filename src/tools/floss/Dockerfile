FROM python:3.12-slim

WORKDIR /app

# Install FLOSS
RUN apt-get update && apt-get install -y \
    wget \
    unzip \
    && wget https://github.com/mandiant/flare-floss/releases/download/v3.1.1/floss-v3.1.1-linux.zip \
    && unzip floss-v3.1.1-linux.zip \
    && chmod +x floss \
    && mv floss /usr/local/bin/ \
    && rm floss-v3.1.1-linux.zip \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

ENV PORT=8080
EXPOSE 8080

CMD exec gunicorn --bind :$PORT --workers 1 --threads 2 --timeout 600 main:app
