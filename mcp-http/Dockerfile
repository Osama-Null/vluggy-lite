FROM python:3.11-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    iputils-ping curl jq procps docker-cli build-essential && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/vluggy-http/app

# ============ LAYER CACHING STRATEGY ============
# Layer 1: Heavy dependencies (torch, sentence-transformers ~3GB)
# This layer is cached and won't rebuild unless requirements-base.txt changes
COPY app/requirements-base.txt /opt/vluggy-http/app/requirements-base.txt
RUN pip install --upgrade pip && \
    pip install --no-cache-dir --timeout=600 -r requirements-base.txt

# Pre-download embedding model (cached with heavy deps)
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')"

# Layer 2: Light dependencies (fastapi, etc.)
# Uses BuildKit cache mount - pip packages are cached across builds
COPY app/requirements.txt /opt/vluggy-http/app/requirements.txt
RUN --mount=type=cache,target=/root/.cache/pip \
    pip install --timeout=300 -r requirements.txt

# Layer 3: Application code
COPY app /opt/vluggy-http/app

ENV PYTHONUNBUFFERED=1
EXPOSE 5000
CMD ["uvicorn", "mcp_exec_api:app", "--host", "0.0.0.0", "--port", "5000"]
