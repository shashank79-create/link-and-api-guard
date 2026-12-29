"""Who may call the API, and how often.

Each app install signs up once (POST /v1/register) and gets a random id signed
with AUTH_SECRET, so the app ships no secret and the server stores no accounts.
Anyone can sign up: the login gives every install its own limits, it does not
prove the caller is the real app. The limits are what protect the API quotas.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import ipaddress
import secrets
import time

from fastapi import HTTPException, Request

# rule: (calls per install, calls per network address, window in seconds)
# Many phones on a mobile network share one address, so that limit is looser.
RULES: dict[str, tuple[int | None, int, int]] = {
    "register": (None, 30, 3600),
    "check": (60, 300, 60),
    "check_day": (1000, 3000, 86400),  # every new link uses up Safe Browsing quota
    "deep_scan": (20, 40, 3600),
    "apk": (20, 80, 3600),
    "screenshot": (30, 120, 3600),  # up to 5 MB each, fetched from urlscan every time
    "read": (120, 600, 60),  # scan polling, blocklist
}


class RateLimiter:
    """Fixed-window counters, in memory only: addresses are never stored or logged.

    shortcut: counts reset on restart and are per process, move to Redis when running several servers.
    """

    def __init__(self, max_keys: int = 50_000):
        self._hits: dict[str, tuple[float, int]] = {}
        self._max_keys = max_keys

    def hit(self, key: str, limit: int, window_s: int) -> int | None:
        """Count one call. None if it is allowed, otherwise the seconds to wait."""
        now = time.monotonic()
        start, count = self._hits.get(key, (now, 0))
        if now - start >= window_s:
            start, count = now, 0
        if count >= limit:
            return int(window_s - (now - start)) + 1
        if count == 0:
            self._hits.pop(key, None)  # re-insert at the end, so the first key is always the oldest window
            if len(self._hits) >= self._max_keys:
                del self._hits[next(iter(self._hits))]
        self._hits[key] = (start, count + 1)
        return None


class Access:
    def __init__(self, secret: str, client_ip_header: str = ""):
        if secret and len(secret) < 32:
            raise ValueError("AUTH_SECRET must be at least 32 characters (or empty to turn login off).")
        self._secret = secret.encode()
        self._ip_header = client_ip_header
        self._limiter = RateLimiter()

    @property
    def enabled(self) -> bool:
        return bool(self._secret)

    def _sign(self, install_id: str) -> str:
        mac = hmac.new(self._secret, install_id.encode(), hashlib.sha256).digest()
        return base64.urlsafe_b64encode(mac).rstrip(b"=").decode()

    def new_token(self) -> str:
        install_id = secrets.token_urlsafe(16)
        return f"{install_id}.{self._sign(install_id)}"

    def _install_id(self, request: Request) -> str:
        scheme, _, token = request.headers.get("authorization", "").partition(" ")
        install_id, _, signature = token.partition(".")
        if scheme.lower() != "bearer" or not hmac.compare_digest(signature.encode(), self._sign(install_id).encode()):
            raise HTTPException(
                status_code=401,
                detail={"code": "login_required", "message": "Please update the Link & APK Guard app to keep checking links."},
                headers={"WWW-Authenticate": "Bearer"},
            )
        return install_id

    def _address(self, request: Request) -> str:
        # No fallback when the header is missing: uvicorn may have taken request.client from
        # X-Forwarded-For, which callers can fake. Those calls all share the "unknown" limit.
        if self._ip_header:
            raw = request.headers.get(self._ip_header, "")
        else:
            raw = request.client.host if request.client else ""
        try:
            ip = ipaddress.ip_address(raw)
        except ValueError:
            return "unknown"
        ip = getattr(ip, "ipv4_mapped", None) or ip  # ::ffff:1.2.3.4 is the IPv4 caller 1.2.3.4
        # One home or phone gets a whole IPv6 /64, so count that as one address.
        return str(ipaddress.ip_network((ip, 64), strict=False)) if ip.version == 6 else str(ip)

    def sees_address(self, request: Request) -> bool:
        """Is the host passing on callers' own addresses? If not, callers behind its proxy share one limit.

        Without CLIENT_IP_HEADER the address may be the proxy's, so that counts as a no.
        """
        return bool(self._ip_header) and self._address(request) != "unknown"

    def admit(self, request: Request, rule: str) -> None:
        """Raise 401 without a valid login, 429 over a limit. Does nothing while login is off."""
        if not self.enabled:
            return
        per_install, per_address, window_s = RULES[rule]
        waits = []
        if per_install is not None:
            waits.append(self._limiter.hit(f"{rule}|install|{self._install_id(request)}", per_install, window_s))
        waits.append(self._limiter.hit(f"{rule}|address|{self._address(request)}", per_address, window_s))
        wait = max((w for w in waits if w is not None), default=None)
        if wait is not None:
            when = ("in a minute" if wait <= 60 else f"in {-(-wait // 60)} minutes" if wait <= 5400
                    else f"in {-(-wait // 3600)} hours")
            raise HTTPException(
                status_code=429,
                detail={"code": "too_many_requests", "message": f"Too many checks. Try again {when}."},
                headers={"Retry-After": str(wait)},
            )
