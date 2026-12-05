FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget unzip ca-certificates && \
    rm -rf /var/lib/apt/lists/*

RUN mkdir -p /xray && \
    wget -q https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip -O /tmp/xray.zip && \
    unzip -q /tmp/xray.zip -d /xray && \
    rm /tmp/xray.zip && \
    chmod +x /xray/xray

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scanner.py server.py ./

EXPOSE 8080
CMD ["python", "server.py"]
