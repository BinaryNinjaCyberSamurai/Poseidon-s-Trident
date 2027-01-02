# The web dashboard
FROM node:26-alpine AS dashboard
WORKDIR /src
COPY frontend/package.json frontend/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY frontend/ ./
RUN npm run build

# The Python packages
FROM python:3.13-slim AS packages
COPY requirements*.txt ./
RUN pip install --no-cache-dir --disable-pip-version-check --target /packages \
    -r requirements.txt -r requirements-aws.txt -r requirements-databases.txt

# What runs. pip and the older libraries inside it aren't needed here any more.
FROM python:3.13-slim
LABEL org.opencontainers.image.title="Poseidon's Trident" \
      org.opencontainers.image.description="Detect attacks, block them and keep the record" \
      org.opencontainers.image.source="https://github.com/Cyber-Samurai-Group/Poseidon-s-Trident" \
      org.opencontainers.image.licenses="MIT"
RUN apt-get update \
    && apt-get upgrade -y \
    && apt-get install -y --no-install-recommends nmap \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip uninstall --yes --root-user-action=ignore pip \
    && useradd --uid 10001 --home-dir /data --shell /usr/sbin/nologin trident \
    && mkdir -p /data \
    && chown trident:trident /data
WORKDIR /app
COPY --from=packages /packages /packages
COPY *.py ids_config.yaml logging_config.yaml ./
COPY samples/ samples/
COPY --from=dashboard /src/build frontend/build
ENV PYTHONPATH=/packages \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOME=/tmp \
    DATA_DIR=/data \
    HOST=0.0.0.0 \
    PORT=8080
USER 10001
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD ["python", "-c", "import urllib.request as u; u.urlopen('http://127.0.0.1:8080/health', timeout=4)"]
CMD ["python", "app.py"]
