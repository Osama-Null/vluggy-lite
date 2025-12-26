FROM python:3.11-slim
WORKDIR /opt/vluggy-planner/app
RUN pip install --no-cache-dir --timeout=300 --retries=5 fastapi uvicorn pydantic
COPY app /opt/vluggy-planner/app
EXPOSE 5100
CMD ["uvicorn", "planner_api:app", "--host", "0.0.0.0", "--port", "5100"]
