FROM python:3.12-slim
WORKDIR /app
COPY pyproject.toml README.md ./
COPY safegate ./safegate
RUN pip install --no-cache-dir . && python -m spacy download en_core_web_lg
RUN useradd --create-home app && chown -R app /app
USER app
ENV UPSTREAM_URL=http://host.docker.internal:8000/chat AUDIT_LOG=/app/data/audit.jsonl
EXPOSE 8100
CMD ["uvicorn", "safegate.proxy:app", "--host", "0.0.0.0", "--port", "8100"]
