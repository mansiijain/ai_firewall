FROM python:3.11-slim

WORKDIR /app

# CPU-only torch keeps the image small enough for fog/edge nodes
RUN pip install --no-cache-dir torch --index-url https://download.pytorch.org/whl/cpu && \
    pip install --no-cache-dir pandas numpy scikit-learn joblib "fastapi[standard]" uvicorn requests

COPY main.py firewall.py telemetry.py anomaly.py model.py ./
COPY static ./static
COPY artifacts/meta.json artifacts/metrics.json artifacts/scaler.pkl artifacts/encoder.pkl artifacts/sf_ids_model.pth artifacts/demo_traffic.csv ./artifacts/

RUN useradd --create-home --shell /bin/bash appuser && \
    chown -R appuser:appuser /app

USER appuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/health', timeout=3)" || exit 1

CMD ["uvicorn", "main:app", "--host", "0.0.0.0", "--port", "8000"]
