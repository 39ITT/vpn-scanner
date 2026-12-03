FROM python:3.11-slim

RUN apt-get update && apt-get install -y curl unzip ca-certificates && rm -rf /var/lib/apt/lists/*

WORKDIR /app

RUN curl -L -o xray.zip https://github.com/XTLS/Xray-core/releases/latest/download/Xray-linux-64.zip \
    && unzip xray.zip xray \
        && chmod +x xray \
            && rm xray.zip

            RUN pip install --no-cache-dir aiohttp==3.10.11

            COPY . .

            CMD ["python", "server.py"]
            