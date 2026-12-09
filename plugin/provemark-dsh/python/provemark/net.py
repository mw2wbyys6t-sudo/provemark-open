from __future__ import annotations

import http.client
import ipaddress
import json
import re
import socket
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from . import __version__

USER_AGENT = f"provemark/{__version__} (+https://github.com/)"
DEFAULT_MAX_RESPONSE_BYTES = 8 * 1024 * 1024

ALLOWED_HOSTS: frozenset[str] = frozenset(
    {
        "api.deps.dev",
        "pypi.org",
        "registry.npmjs.org",
        "crates.io",
        "repo.packagist.org",
        "rubygems.org",
        "hex.pm",
        "cran.r-project.org",
        "hackage.haskell.org",
        "repo1.maven.org",
        "api.nuget.org",
        "api.osv.dev",
        "raw.githubusercontent.com",
        "www.apache.org",
        "www.mozilla.org",
    }
)

_DEFAULT_PORTS = {"http": 80, "https": 443}
_HOST_LABEL_RE = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", re.IGNORECASE)
_UNSAFE_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "100.64.0.0/10",
        "192.0.0.0/24",
        "198.18.0.0/15",
        "fc00::/7",
    )
)


class NetworkError(Exception):
    pass


class UnsafeURLError(NetworkError):
    pass


class _HTTPStatusError(NetworkError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status


class _NoRedirectHandler(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise UnsafeURLError(f"redirects are not allowed (HTTP {code})")


def _build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(
        urllib.request.ProxyHandler({}),
        _NoRedirectHandler(),
    )


def _looks_like_ip_literal(host: str) -> bool:
    address_text = host.split("%", 1)[0]
    try:
        ipaddress.ip_address(address_text)
    except ValueError:
        pass
    else:
        return True
    if re.fullmatch(r"[0-9.]+", host):
        return True
    try:
        socket.inet_aton(host)
    except (OSError, ValueError):
        return False
    return True


def _valid_dns_hostname(host: str) -> bool:
    if not host or len(host) > 253 or host.endswith("."):
        return False
    if host == "localhost" or host.endswith(".localhost"):
        return False
    if _looks_like_ip_literal(host):
        return False
    labels = host.split(".")
    return all(len(label) <= 63 and _HOST_LABEL_RE.fullmatch(label) for label in labels)


def _trusted_hosts(allowed_hosts) -> set[str]:
    if allowed_hosts is None:
        return set()
    if isinstance(allowed_hosts, (str, bytes)):
        raise UnsafeURLError("allowed_hosts must be a collection of hostnames")
    try:
        values = list(allowed_hosts)
    except TypeError as exc:
        raise UnsafeURLError("allowed_hosts must be a collection of hostnames") from exc
    normalized = set()
    for value in values:
        if not isinstance(value, str):
            raise UnsafeURLError("allowed_hosts entries must be strings")
        host = value.lower()
        if not _valid_dns_hostname(host):
            raise UnsafeURLError(f"invalid trusted hostname: {value!r}")
        normalized.add(host)
    return normalized


def _ip_is_unsafe(address: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    mapped = getattr(address, "ipv4_mapped", None)
    if mapped is not None:
        address = mapped
    return bool(
        address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_reserved
        or address.is_multicast
        or address.is_unspecified
        or any(address in network for network in _UNSAFE_NETWORKS)
    )


def _validate_resolved_addresses(host: str, port: int) -> None:
    try:
        results = socket.getaddrinfo(host, port)
    except (OSError, socket.gaierror) as exc:
        raise NetworkError(f"DNS resolution failed for {host}: {exc}") from exc
    if not results:
        raise NetworkError(f"DNS resolution returned no addresses for {host}")
    for result in results:
        try:
            address_text = result[4][0].split("%", 1)[0]
            address = ipaddress.ip_address(address_text)
        except (IndexError, TypeError, ValueError) as exc:
            raise NetworkError(f"invalid DNS address for {host}") from exc
        if _ip_is_unsafe(address):
            raise UnsafeURLError(f"refusing non-public address for {host}: {address}")


def validate_url(url: str, allowed_hosts=None) -> str:
    if not isinstance(url, str):
        raise NetworkError("URL must be a string")
    if any(character.isspace() or ord(character) < 0x20 or ord(character) == 0x7F for character in url):
        raise UnsafeURLError("URL contains whitespace or control characters")
    try:
        parsed = urllib.parse.urlsplit(url)
        scheme = parsed.scheme.lower()
        if scheme not in _DEFAULT_PORTS:
            raise UnsafeURLError(f"unsupported URL scheme: {parsed.scheme!r}")
        if parsed.username is not None or parsed.password is not None:
            raise UnsafeURLError("URL userinfo is not allowed")
        host = parsed.hostname
        if not host:
            raise UnsafeURLError("URL hostname is required")
        host = host.lower()
        try:
            port = parsed.port
        except ValueError as exc:
            raise UnsafeURLError("invalid URL port") from exc
    except UnsafeURLError:
        raise
    except (TypeError, ValueError) as exc:
        raise NetworkError(f"invalid URL: {exc}") from exc

    if port is not None and port not in (80, 443):
        raise UnsafeURLError(f"URL port {port} is not allowed")
    if not _valid_dns_hostname(host):
        raise UnsafeURLError(f"invalid, local, or IP-literal hostname: {host!r}")
    trusted_hosts = _trusted_hosts(allowed_hosts)
    if host not in ALLOWED_HOSTS and host not in trusted_hosts:
        raise UnsafeURLError(f"hostname is not allowlisted: {host}")

    resolved_port = port or _DEFAULT_PORTS[scheme]
    _validate_resolved_addresses(host, resolved_port)
    return url


def _read_limited(response, max_bytes: int) -> bytes:
    chunks = []
    total = 0
    while total <= max_bytes:
        remaining = max_bytes + 1 - total
        chunk = response.read(min(64 * 1024, remaining))
        if not chunk:
            break
        total += len(chunk)
        if total > max_bytes:
            raise NetworkError(f"response exceeds {max_bytes} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def _response_status(response) -> int:
    for attribute in ("status", "code"):
        value = getattr(response, attribute, None)
        if isinstance(value, int):
            return value
    return 200


def fetch(
    url: str,
    *,
    timeout: float = 20.0,
    retries: int = 0,
    headers: dict[str, str] | None = None,
    payload: Any | None = None,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allowed_hosts: list[str] | tuple[str, ...] | set[str] | frozenset[str] | None = None,
) -> bytes:
    validate_url(url, allowed_hosts)
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes < 0:
        raise ValueError("max_bytes must be a non-negative integer")

    request_headers = {"User-Agent": USER_AGENT}
    if payload is not None:
        request_headers["Content-Type"] = "application/json"
    if headers:
        request_headers.update(headers)
    body = None
    if payload is not None:
        body = json.dumps(payload).encode("utf-8")
    try:
        request = urllib.request.Request(
            url,
            data=body,
            headers=request_headers,
            method="POST" if payload is not None else "GET",
        )
    except (TypeError, ValueError) as exc:
        raise NetworkError(f"invalid request: {exc}") from exc

    retry_count = max(0, retries)
    opener = _build_opener()
    last_error: Exception | None = None
    for attempt in range(retry_count + 1):
        try:
            with opener.open(request, timeout=timeout) as response:
                status = _response_status(response)
                if 300 <= int(status) < 400:
                    raise UnsafeURLError(f"redirects are not allowed (HTTP {status})")
                return _read_limited(response, max_bytes)
        except urllib.error.HTTPError as exc:
            if 300 <= exc.code < 400:
                exc.close()
                raise UnsafeURLError(f"redirects are not allowed (HTTP {exc.code})") from exc
            if exc.code in (400, 404):
                exc.close()
                raise _HTTPStatusError(exc.code, f"HTTP {exc.code} for {url}") from exc
            last_error = exc
        except (
            urllib.error.URLError,
            socket.timeout,
            TimeoutError,
            OSError,
            http.client.HTTPException,
        ) as exc:
            last_error = exc
        if attempt < retry_count:
            time.sleep(0.8 * (attempt + 1))
    raise NetworkError(str(last_error) if last_error else "unknown network error")


def http_json(
    url: str,
    payload: Any | None = None,
    *,
    timeout: float = 20.0,
    retries: int = 1,
    headers: dict[str, str] | None = None,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allowed_hosts: list[str] | tuple[str, ...] | set[str] | frozenset[str] | None = None,
) -> Any:
    request_headers = {
        "User-Agent": USER_AGENT,
        "Accept": "application/json",
    }
    if payload is not None:
        request_headers["Content-Type"] = "application/json"
    if headers:
        request_headers.update(headers)
    try:
        raw = fetch(
            url,
            timeout=timeout,
            retries=retries,
            headers=request_headers,
            payload=payload,
            max_bytes=max_bytes,
            allowed_hosts=allowed_hosts,
        )
    except _HTTPStatusError as exc:
        if exc.status in (400, 404):
            return None
        raise
    try:
        return json.loads(raw.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise NetworkError(f"invalid JSON response from {url}: {exc}") from exc


def http_text(
    url: str,
    *,
    timeout: float = 20.0,
    retries: int = 0,
    max_bytes: int = DEFAULT_MAX_RESPONSE_BYTES,
    allowed_hosts: list[str] | tuple[str, ...] | set[str] | frozenset[str] | None = None,
) -> str:
    try:
        raw = fetch(
            url,
            timeout=timeout,
            retries=retries,
            max_bytes=max_bytes,
            allowed_hosts=allowed_hosts,
        )
    except _HTTPStatusError as exc:
        if exc.status in (400, 404):
            return ""
        raise
    return raw.decode("utf-8", errors="replace")
