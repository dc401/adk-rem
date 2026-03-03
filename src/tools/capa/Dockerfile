FROM python:3.12-slim

WORKDIR /app

# Install CAPA
RUN apt-get update && apt-get install -y \
    wget \
    unzip \
    && wget https://github.com/mandiant/capa/releases/download/v7.4.0/capa-v7.4.0-linux.zip \
    && unzip capa-v7.4.0-linux.zip \
    && chmod +x capa \
    && mv capa /usr/local/bin/ \
    && rm capa-v7.4.0-linux.zip \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

ENV PORT=8080
EXPOSE 8080

CMD exec gunicorn --bind :$PORT --workers 1 --threads 2 --timeout 300 main:app
