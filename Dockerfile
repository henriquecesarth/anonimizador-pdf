FROM python:3.11-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PORT=8000 \
    AUTH_DB_PATH=/app/data/auth.db

WORKDIR /app

# Fontes abertas (melhor fidelidade quando o PDF usa subsets incompletos) + gosu para dropar privilégios com segurança
RUN apt-get update \
    && apt-get install -y --no-install-recommends fonts-liberation fonts-dejavu-core gosu \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt ./
RUN pip install --no-cache-dir -r requirements.txt

COPY backend ./backend
COPY frontend ./frontend

RUN useradd --create-home --uid 10001 appuser \
    && mkdir -p /app/data \
    && chown -R appuser:appuser /app

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os, urllib.request; urllib.request.urlopen(f'http://127.0.0.1:{os.getenv(\"PORT\", \"8000\")}/api/health', timeout=3)" || exit 1

# Garante permissão no volume montado (Railway/Fly/Docker) e executa uvicorn como usuário não-root com 1 worker
# (1 worker é obrigatório porque o PDF em revisão permanece apenas em memória efêmera)
CMD ["sh", "-c", "mkdir -p \"$(dirname \"$AUTH_DB_PATH\")\" && chown -R appuser:appuser \"$(dirname \"$AUTH_DB_PATH\")\" && exec gosu appuser uvicorn backend.main:app --host 0.0.0.0 --port ${PORT:-8000} --workers 1 --proxy-headers --forwarded-allow-ips='*'"]
