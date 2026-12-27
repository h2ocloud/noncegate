"""The read-only report page: ``GET /ui`` plus its two static assets.

* **Zero build, zero dependencies.** Three small files in ``home_guardrail/ui/`` (HTML, CSS, vanilla JS) are read once
  at start-up and served from memory. No framework, no CDN script or font, so the page works on an air-gapped host.
* **Read-only by construction.** Only ``GET`` routes are registered here (any other method is answered 405 by the
  router), and the page's script only issues ``GET`` requests to the existing ``/v1/ledger*`` and ``/v1/approvals``
  endpoints, which keep requiring the API token. The page itself carries no data, so serving it needs no token; the
  user types the token into the page, where it stays in the tab (memory, or ``sessionStorage`` on request).
* **Locked-down by header.** The Content-Security-Policy allows scripts, styles and connections from this origin only,
  so even a ledger entry that slipped markup past the renderer could not run script or call out.
"""

from __future__ import annotations

import logging
from importlib import resources

from fastapi import FastAPI, Response

__all__ = ["CONTENT_SECURITY_POLICY", "UI_ROUTES", "register_ui"]

log = logging.getLogger("home_guardrail")

CONTENT_SECURITY_POLICY = (
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; "
    "base-uri 'none'; form-action 'none'; frame-ancestors 'none'"
)

#: URL path -> (file inside ``home_guardrail/ui``, content type)
UI_ROUTES: dict[str, tuple[str, str]] = {
    "/ui": ("index.html", "text/html; charset=utf-8"),
    "/ui/app.css": ("app.css", "text/css; charset=utf-8"),
    "/ui/app.js": ("app.js", "text/javascript; charset=utf-8"),
}

_HEADERS = {
    "Content-Security-Policy": CONTENT_SECURITY_POLICY,
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cache-Control": "no-store",
}


def register_ui(app: FastAPI) -> bool:
    """Add the ``/ui`` routes to ``app``. Returns False (and logs) if the packaged files are missing.

    A damaged install loses the report page, not the guardrail: the proxy keeps working and ``/ui`` is a plain 404.
    """
    root = resources.files("home_guardrail").joinpath("ui")
    try:
        assets = {path: (root.joinpath(name).read_bytes(), media_type) for path, (name, media_type) in UI_ROUTES.items()}
    except OSError:
        log.warning("the packaged /ui files are missing; the read-only report page is disabled")
        return False

    def make_handler(body: bytes, media_type: str):  # type: ignore[no-untyped-def]
        async def handler() -> Response:
            return Response(content=body, media_type=media_type, headers=_HEADERS)

        return handler

    for path, (body, media_type) in assets.items():
        app.add_api_route(path, make_handler(body, media_type), methods=["GET"], include_in_schema=False)
    return True
