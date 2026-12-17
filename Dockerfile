# Starling MCP server — isolated/segmented-host execution.
# Transport is stdio only: run it attached to your MCP client's stdio,
# e.g.  docker run --rm -i -v "$PWD/data:/app/data" -v "$PWD/reports:/app/reports" starling
# Optional API keys are NEVER baked into the image: mount a .env file or
# pass STARLING_<SERVICE>_KEY_FILE env vars at runtime (see README).
FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    STARLING_CACHE_DB=/app/data/starling_cache.db \
    STARLING_ENTITIES_DB=/app/data/starling_entities.db \
    STARLING_REPORT_DIR=/app/reports

WORKDIR /app

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY server.py utils.py cache.py correlation.py ./
COPY modules ./modules
COPY scripts ./scripts

RUN useradd --create-home --uid 10001 starling \
    && mkdir -p /app/data /app/reports \
    && chown -R starling:starling /app
USER starling

# No ports are exposed: MCP over stdio only.
ENTRYPOINT ["python", "server.py"]
CMD []
