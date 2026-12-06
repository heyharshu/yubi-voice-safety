FROM python:3.12.4-slim
WORKDIR /app
COPY src/ ./src/
COPY tests/ ./tests/
COPY README.md SUBMISSION.md ./
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
CMD ["python", "-B", "-m", "src", "demo"]
