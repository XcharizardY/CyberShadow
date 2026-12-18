FROM python:3.13-slim
WORKDIR /app
COPY backend/requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY backend /app/backend
COPY scripts/database /app/scripts/database
ENV PYTHONPATH=/app/backend
RUN useradd --system --uid 10001 cybershadow && mkdir -p /app/data && chown cybershadow /app/data
USER cybershadow
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=4)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--limit-concurrency", "64"]
