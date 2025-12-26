FROM python:3.11-slim

WORKDIR /app
RUN pip install --no-cache-dir --timeout=300 --retries=5 fastapi uvicorn pydantic

COPY dcipher_app.py .

EXPOSE 5600
CMD ["uvicorn", "dcipher_app:app", "--host", "0.0.0.0", "--port", "5600"]
