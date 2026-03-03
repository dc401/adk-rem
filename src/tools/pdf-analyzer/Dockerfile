FROM python:3.12-slim

WORKDIR /app

# Install build dependencies for Pillow (required by peepdf)
RUN apt-get update && apt-get install -y --no-install-recommends \
    wget \
    gcc \
    libjpeg-dev \
    zlib1g-dev \
    && rm -rf /var/lib/apt/lists/*

# Download pdf-parser tool
RUN wget https://raw.githubusercontent.com/DidierStevens/DidierStevensSuite/master/pdf-parser.py -O /usr/local/bin/pdf-parser && \
    chmod +x /usr/local/bin/pdf-parser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY main.py .

ENV PYTHONUNBUFFERED=1
ENV PORT=8080

EXPOSE 8080

CMD ["python", "main.py"]
