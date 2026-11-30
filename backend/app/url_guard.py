"""URL normalization, SSRF guard and token detection.

Nothing in this module ever fetches the URL. It only parses strings.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
from dataclasses import dataclass
from urllib.parse import parse_qsl, urlsplit, urlunsplit

ALLOWED_SCHEMES = {"http", "https"}
MAX_URL_LENGTH = 4096

BLOCKED_HOSTNAMES = {"localhost", "metadata.google.internal", "metadata"}
BLOCKED_HOST_SUFFIXES = (
    ".localhost",
    ".local",
    ".internal",
    ".lan",
    ".home",
    ".home.arpa",
    ".corp",
    ".intranet",
)

# Query keys and path pieces that suggest the link carries a secret (reset link,
# magic login, order page). Such URLs are never sent to the urlscan sandbox and
# have their query stripped before any outside lookup.
TOKEN_PARAM_RE = re.compile(
    r"(token|reset|otp|code|key|session|sess|auth|sig|signature|password|passwd|"
    r"pwd|magic|login|ticket|nonce|secret|order|invoice|access)",
    re.IGNORECASE,
)
TOKEN_PATH_RE = re.compile(
    r"/(reset|password-reset|magic|verify-email|confirm|unsubscribe|invite|"
    r"activate|one-time|otp)(/|$)",
    re.IGNORECASE,
)


class UrlRejected(ValueError):
    """The input cannot or must not be checked."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


@dataclass(frozen=True)
class NormalizedUrl:
    url: str  # normalized, fragment removed
    scheme: str
    host: str  # lowercase, IDNA (punycode) form, no brackets
    port: int | None
    path: str
    query: str
    url_hash: str  # sha256 hex of `url`
    has_token: bool
    is_ip_host: bool

    @property
    def lookup_url(self) -> str:
        """The URL to send to outside services: query dropped if it may hold a secret."""
        if not self.has_token:
            return self.url
        netloc = self.host if self.port is None else f"{self.host}:{self.port}"
        if ":" in self.host:
            netloc = f"[{self.host}]" if self.port is None else f"[{self.host}]:{self.port}"
        return urlunsplit((self.scheme, netloc, self.path or "/", "", ""))


def hash_url(url: str) -> str:
    return hashlib.sha256(url.encode("utf-8")).hexdigest()


def _parse_ipv4_loose(host: str) -> ipaddress.IPv4Address | None:
    """Parse IPv4 the way inet_aton does: 1-4 parts, decimal/octal/hex.

    Catches tricks like http://2130706433, http://0x7f.1, http://0177.0.0.1.
    """
    parts = host.split(".")
    if parts and parts[-1] == "":
        parts = parts[:-1]
    if not 1 <= len(parts) <= 4:
        return None
    values: list[int] = []
    for p in parts:
        if not p:
            return None
        try:
            if p.lower().startswith("0x"):
                v = int(p[2:] or "0", 16)
            elif len(p) > 1 and p.startswith("0"):
                v = int(p, 8)
            else:
                if not p.isdigit():
                    return None
                v = int(p, 10)
        except ValueError:
            return None
        values.append(v)
    # Last part fills the remaining bytes.
    head, last = values[:-1], values[-1]
    if any(v > 255 for v in head):
        return None
    if last >= 256 ** (4 - len(head)):
        return None
    n = 0
    for v in head:
        n = (n << 8) | v
    n = (n << (8 * (4 - len(head)))) | last
    return ipaddress.IPv4Address(n)


def parse_ip_host(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    h = host.strip("[]")
    try:
        ip = ipaddress.ip_address(h.split("%", 1)[0])
    except ValueError:
        ip = _parse_ipv4_loose(h)
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped:
        return ip.ipv4_mapped
    return ip


def is_blocked_ip(ip: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return not ip.is_global or ip.is_multicast


def is_blocked_hostname(host: str) -> bool:
    h = host.rstrip(".").lower()
    if h in BLOCKED_HOSTNAMES:
        return True
    if any(h.endswith(s) for s in BLOCKED_HOST_SUFFIXES):
        return True
    # Single-label names (e.g. "router", "intranet") only resolve on local networks.
    return "." not in h


def looks_token_bearing(path: str, query: str) -> bool:
    if TOKEN_PATH_RE.search(path):
        return True
    for key, value in parse_qsl(query, keep_blank_values=True):
        if TOKEN_PARAM_RE.search(key):
            return True
        # Long random-looking values are likely secrets even under a bland key.
        if len(value) >= 24 and re.fullmatch(r"[A-Za-z0-9_\-\.=%]+", value):
            return True
    return False


def normalize(raw: str) -> NormalizedUrl:
    if raw is None:
        raise UrlRejected("empty", "No URL given.")
    s = raw.strip()
    if not s:
        raise UrlRejected("empty", "No URL given.")
    if len(s) > MAX_URL_LENGTH:
        raise UrlRejected("too_long", "URL is too long to check.")
    if any(ord(c) < 0x20 for c in s):
        raise UrlRejected("invalid", "URL contains control characters.")

    if "://" not in s.split("?", 1)[0]:
        s = "http://" + s

    parts = urlsplit(s)
    scheme = parts.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise UrlRejected("unsupported_scheme", f"Only http and https links are checked, not {scheme}.")

    try:
        hostname = parts.hostname
        port = parts.port
    except ValueError as e:
        raise UrlRejected("invalid", f"Malformed host or port: {e}") from e
    if not hostname:
        raise UrlRejected("invalid", "URL has no host.")

    hostname = hostname.rstrip(".")
    try:
        host = hostname.encode("idna").decode("ascii").lower()
    except UnicodeError:
        host = hostname.lower()

    ip = parse_ip_host(host)
    if ip is not None:
        if is_blocked_ip(ip):
            raise UrlRejected("private_address", "Link points to a private or local network address.")
        host = str(ip)
    elif is_blocked_hostname(host):
        raise UrlRejected("private_address", "Link points to a local network name.")

    if port is not None and ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        port = None

    path = parts.path or "/"
    query = parts.query
    netloc_host = f"[{host}]" if ":" in host else host
    netloc = netloc_host if port is None else f"{netloc_host}:{port}"
    # Keep userinfo: "@" tricks are a phishing signal and must reach the features.
    if parts.username is not None:
        userinfo = parts.username + (f":{parts.password}" if parts.password else "")
        netloc = f"{userinfo}@{netloc}"
    url = urlunsplit((scheme, netloc, path, query, ""))

    return NormalizedUrl(
        url=url,
        scheme=scheme,
        host=host,
        port=port,
        path=path,
        query=query,
        url_hash=hash_url(url),
        has_token=looks_token_bearing(path, query) or bool(parts.password),
        is_ip_host=ip is not None,
    )
