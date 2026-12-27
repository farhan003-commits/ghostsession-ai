from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse, Response

from app.core.config import get_settings
from app.services.redis_guard import RedisSecurityGuard

MAX_BODY_BYTES = 64 * 1024  # 64 KB cap against memory-exhaustion DoS


class SecurityMiddleware(BaseHTTPMiddleware):
    """Applies rate limiting, payload caps, and hardened HTTP security headers."""

    def __init__(self, app, guard: RedisSecurityGuard | None = None) -> None:
        super().__init__(app)
        self.settings = get_settings()
        self.guard = guard or RedisSecurityGuard()

    async def dispatch(self, request: Request, call_next) -> Response:
        content_length = request.headers.get("content-length")
        if content_length and content_length.isdigit() and int(content_length) > MAX_BODY_BYTES:
            return JSONResponse(status_code=413, content={"detail": "Payload too large."})

        client_ip = request.client.host if request.client else "unknown"
        if not self.guard.check_rate_limit(f"http:{client_ip}"):
            return JSONResponse(status_code=429, content={"detail": "Too many requests. Slow down."})

        response = await call_next(request)

        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
        response.headers["Pragma"] = "no-cache"
        response.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"

        path = request.url.path
        if path.startswith("/api/") or path == "/health":
            response.headers["Content-Security-Policy"] = "default-src 'none'; frame-ancestors 'none'"
        elif not (self.settings.app_env == "development" and path in ("/docs", "/redoc", "/openapi.json")):
            response.headers["Content-Security-Policy"] = (
                "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
                "img-src 'self' data:; frame-src 'self' http: https:'self' http://127.0.0.1:* http://192.168.*:* http://10.*:* https:; frame-ancestors 'none'"
            )

        if self.settings.app_env == "production":
            response.headers["Strict-Transport-Security"] = (
                "max-age=63072000; includeSubDomains; preload"
            )

        return response