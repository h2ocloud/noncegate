"""``python -m home_guardrail``: load ``.env``, validate the configuration and serve."""

from __future__ import annotations

import logging
import sys

import uvicorn

from .app import create_app
from .config import ConfigError, Settings, load_dotenv


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    load_dotenv(".env")
    try:
        settings = Settings.from_env()
    except ConfigError as exc:
        print(f"configuration error: {exc}", file=sys.stderr)
        return 2
    log = logging.getLogger("home_guardrail")
    if not settings.api_auth_configured:
        log.warning("GUARDRAIL_API_TOKEN is not set (or too short / a placeholder): every API request will be refused. Generate one with: openssl rand -hex 32")
    if not settings.upstream_configured:
        log.warning("UPSTREAM_LLM_BASE_URL is not set: the proxy has nothing to forward to")
    if not settings.is_loopback:
        log.warning("listening on %s, not loopback: anything that can reach this port can try the bearer token", settings.host)
    uvicorn.run(create_app(settings), host=settings.host, port=settings.port, log_level="warning", access_log=False, workers=1)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
