FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    TZ=America/Recife \
    PORT=8085 \
    INTELLIGENCE_DB_PATH=/app/data/intelligence.db \
    POSTOS_GASFORYOU_PATH=/app/data/postos_gasforyou.json \
    ENABLE_DAILY_SCHEDULER=true \
    DAILY_RUN_HOUR=7 \
    DAILY_RUN_MINUTE=0 \
    DAILY_SYNC_DAYS=2 \
    DAILY_LOOKBACK_DAYS=30 \
    DAILY_AI_TRIAGE_LIMIT=15 \
    DAILY_AI_BRIEFING=true

WORKDIR /app

# Fuso horario America/Recife (Pernambuco) para rotina das 07:00 e logs
RUN apt-get update && \
    apt-get install -y --no-install-recommends tzdata && \
    ln -snf /usr/share/zoneinfo/$TZ /etc/localtime && echo $TZ > /etc/timezone && \
    rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

# Copia apenas o codigo de producao (segredos e banco ficam no volume /app/data e env vars)
COPY gasforyou_client.py gasforyou_router.py produtos_gasforyou.json ./
COPY intelligence ./intelligence
COPY scripts/docker_entrypoint.py ./scripts/docker_entrypoint.py

RUN mkdir -p /app/data /app/data/backups /app/data/briefings

EXPOSE 8085

HEALTHCHECK --interval=30s --timeout=5s --start-period=15s --retries=3 \
    CMD ["python", "-c", "import os, urllib.request; urllib.request.urlopen('http://127.0.0.1:' + os.getenv('PORT', '8085').strip() + '/health', timeout=4)"]

CMD ["python", "scripts/docker_entrypoint.py"]
