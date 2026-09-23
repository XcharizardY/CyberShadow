FROM python:3.13-slim
WORKDIR /app
COPY backend/requirements.lock .
RUN pip install --no-cache-dir --require-hashes -r requirements.lock
COPY backend /app/backend
COPY scripts/database /app/scripts/database
COPY scripts/company_tls /app/scripts/company_tls
ENV PYTHONPATH=/app/backend
ENV CYBERSHADOW_DATABASE_URL=sqlite:///./data/cybershadow.db
# Run unprivileged; writable paths are limited to app data and the private TLS volumes.
RUN useradd --system --uid 10001 cybershadow && mkdir -p /app/data /run/cybershadow-tls /run/cybershadow-ca && chown cybershadow /app/data /run/cybershadow-tls /run/cybershadow-ca
USER cybershadow
EXPOSE 8000
HEALTHCHECK --interval=30s --timeout=5s --retries=3 CMD python -c "import os,ssl,urllib.request; secure=os.getenv('CYBERSHADOW_HEALTHCHECK_TLS')=='1'; url=('https://' if secure else 'http://')+('127.0.0.1:8443/health' if secure else '127.0.0.1:8000/health'); context=ssl._create_unverified_context() if secure else None; urllib.request.urlopen(url, timeout=4, context=context)"
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
