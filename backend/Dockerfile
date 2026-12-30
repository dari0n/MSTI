FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /app
COPY pyproject.toml ./
COPY app ./app
ARG INSTALL_TARGET=.
RUN pip install --no-cache-dir "$INSTALL_TARGET"
ARG TELEGRAM_PROXY_SUPPORT=false
RUN if [ "$TELEGRAM_PROXY_SUPPORT" = true ]; then pip install --no-cache-dir "aiohttp-socks==0.11.0"; fi
COPY migrations ./migrations
COPY alembic.ini ./

RUN useradd --create-home --uid 10001 mailsec && chown -R mailsec:mailsec /app
USER mailsec

EXPOSE 8000
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
