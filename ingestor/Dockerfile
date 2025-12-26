FROM python:3.11-slim

# Install system dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    git \
    build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /opt/ingestor/app

# Install Python dependencies
COPY app/requirements.txt requirements.txt
RUN pip install --no-cache-dir --timeout=300 --retries=5 -r requirements.txt

# Pre-download the embedding model
RUN python -c "from sentence_transformers import SentenceTransformer; SentenceTransformer('sentence-transformers/all-MiniLM-L6-v2')"

COPY app/ .

# Create logs directory
RUN mkdir -p /opt/mcp-kali/logs

ENV SUPABASE_URL=${SUPABASE_URL}
ENV SUPABASE_KEY=${SUPABASE_KEY}
ENV SUPABASE_TABLE=ctf_knowledge

# Default: run full ingestion, but can be overridden
CMD ["python", "ingest.py", "--all", "--max-pages", "50"]
