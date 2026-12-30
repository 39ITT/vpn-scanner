FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    wget unzip ca-certificates && \
    rm -rf /var/lib/apt/lists/*

# Pinned: "latest" broke the scanner when Xray 26.12.22 removed settings.vnext.
ARG XRAY_TAG=v26.12.22
ARG XRAY_SHA256=70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e
RUN mkdir -p /xray && \
    wget -q https://github.com/XTLS/Xray-core/releases/download/${XRAY_TAG}/Xray-linux-64.zip -O /tmp/xray.zip && \
    echo "${XRAY_SHA256}  /tmp/xray.zip" | sha256sum -c - && \
    unzip -q /tmp/xray.zip -d /xray && \
    rm /tmp/xray.zip && \
    chmod +x /xray/xray

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY scanner.py server.py ./

EXPOSE 8080
CMD ["python", "server.py"]
