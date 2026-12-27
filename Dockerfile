# NonceGate: one small image, pure-Python dependencies, linux/amd64 and linux/arm64.
#   docker build -t noncegate .
#   docker buildx build --platform linux/amd64,linux/arm64 -t noncegate .
FROM python:3.12-slim AS build
WORKDIR /src
COPY pyproject.toml README.md LICENSE ./
COPY src ./src
RUN pip install --no-cache-dir --prefix=/install .

FROM python:3.12-slim
ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    GUARDRAIL_HOST=0.0.0.0 \
    GUARDRAIL_PORT=8180 \
    GUARDRAIL_LEDGER_PATH=/data/ledger.sqlite3
COPY --from=build /install /usr/local
RUN useradd --system --uid 10001 --no-create-home guardrail \
    && mkdir /data && chown guardrail /data
USER guardrail
WORKDIR /data
VOLUME /data
EXPOSE 8180
# /healthz is 503 until a token and an upstream are configured, so a half-set-up container shows as unhealthy.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["python", "-c", "import os,sys,urllib.request; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:%s/healthz' % os.environ.get('GUARDRAIL_PORT','8180'), timeout=4).status == 200 else 1)"]
CMD ["python", "-m", "home_guardrail"]
