FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1

RUN groupadd -r cloudguard && useradd -r -g cloudguard cloudguard

WORKDIR /app

COPY backend/requirements.txt ./requirements.txt
RUN pip install --upgrade pip && pip install -r requirements.txt

COPY backend/app ./app
COPY demo /demo
COPY policies /policies

RUN mkdir -p /app/data /app/reports && chown -R cloudguard:cloudguard /app /demo /policies

USER cloudguard

ENV CLOUDGUARD_HOST=0.0.0.0 \
    CLOUDGUARD_PORT=8000 \
    CLOUDGUARD_DATABASE_URL=sqlite:////app/data/cloudguard.db \
    CLOUDGUARD_REPORTS_DIR=/app/reports \
    CLOUDGUARD_DEMO_INVENTORY_PATH=/demo/demo_inventory.json

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8000/api/health')" || exit 1

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
