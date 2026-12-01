FROM python:3.13-alpine

WORKDIR /app
COPY app/ ./app/

RUN adduser -D appuser && mkdir -p /data && chown appuser:appuser /data
USER appuser

ENV PORT=8765 DATA_FILE=/data/seeds.json
EXPOSE 8765
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --retries=3 \
  CMD python3 -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8765/health')" || exit 1

CMD ["python3", "-m", "app.main"]
