"""Shared SSRF-safe URL validation and HTTP fetch helpers."""

from dataclasses import dataclass
import ipaddress
import socket
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import requests


ALLOWED_SCHEMES = frozenset({"http", "https"})
REDIRECT_STATUS_CODES = frozenset({301, 302, 303, 307, 308})
DEFAULT_MAX_REDIRECTS = 5
DEFAULT_MAX_BYTES = 10 * 1024 * 1024  # 10 MiB


class URLSecurityError(ValueError):
    """Raised when a URL or network response violates SSRF safety rules."""


@dataclass(frozen=True)
class SafeFetchResult:
    """Result returned by :func:`safe_fetch_url`."""

    url: str
    content: bytes
    content_type: str
    status_code: int
    headers: Dict[str, str]


def _is_disallowed_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def is_public_ip(ip_str: str) -> bool:
    """Return True only if *ip_str* is a globally routable public IP address."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False

    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        if _is_disallowed_ip(ip_obj.ipv4_mapped):
            return False

    return not _is_disallowed_ip(ip_obj)


def validate_public_url(url: str) -> List[str]:
    """Validate that *url* uses http/https and resolves solely to public IPs.

    Returns the deduplicated list of validated IP addresses resolved for the host.
    Raises :class:`URLSecurityError` if the URL scheme, host, port, or any
    resolved IP address is disallowed.
    """
    if not isinstance(url, str) or not url.strip():
        raise URLSecurityError("URL must be a non-empty string.")

    cleaned = url.strip()
    if any(ch in cleaned for ch in ("\r", "\n", "\x00")):
        raise URLSecurityError("URL contains disallowed control characters.")

    parsed = urlparse(cleaned)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ALLOWED_SCHEMES:
        raise URLSecurityError(
            f"Disallowed URL scheme '{scheme or 'missing'}'; only http and https are permitted."
        )

    hostname = parsed.hostname
    if not hostname:
        raise URLSecurityError("URL must include a non-empty hostname.")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise URLSecurityError(f"Invalid URL port: {exc}") from exc

    # Fast-path reject direct IP literals (including IPv6 brackets stripped by urlparse)
    try:
        ipaddress.ip_address(hostname)
    except ValueError:
        pass
    else:
        if not is_public_ip(hostname):
            raise URLSecurityError(
                f"Blocked non-public IP address '{hostname}'."
            )
        return [hostname]

    try:
        addrinfo = socket.getaddrinfo(hostname, port)
    except socket.gaierror as exc:
        raise URLSecurityError(
            f"Failed to resolve hostname '{hostname}': {exc}"
        ) from exc
    except OSError as exc:
        raise URLSecurityError(
            f"Failed to resolve hostname '{hostname}': {exc}"
        ) from exc

    if not addrinfo:
        raise URLSecurityError(f"Hostname '{hostname}' did not resolve to any addresses.")

    resolved_ips: List[str] = []
    seen = set()
    for entry in addrinfo:
        sockaddr = entry[4]
        if not sockaddr:
            continue
        ip_str = str(sockaddr[0])
        if not is_public_ip(ip_str):
            raise URLSecurityError(
                f"Hostname '{hostname}' resolved to non-public IP address '{ip_str}'."
            )
        if ip_str not in seen:
            seen.add(ip_str)
            resolved_ips.append(ip_str)

    if not resolved_ips:
        raise URLSecurityError(f"Hostname '{hostname}' did not resolve to any valid IP addresses.")

    return resolved_ips


def _extract_peer_ip(response: requests.Response) -> Optional[str]:
    """Best-effort extraction of the connected socket's peer IP address."""
    try:
        raw = getattr(response, "raw", None)
        conn = getattr(raw, "_connection", None)
        sock = getattr(conn, "sock", None)
        if sock is not None and hasattr(sock, "getpeername"):
            peer = sock.getpeername()
            if isinstance(peer, tuple) and peer and isinstance(peer[0], str):
                return peer[0]
    except Exception:
        return None
    return None


def safe_fetch_url(
    url: str,
    *,
    headers: Optional[Dict[str, str]] = None,
    timeout: float = 15,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    max_bytes: int = DEFAULT_MAX_BYTES,
    allowed_content_type_prefixes: Optional[Iterable[str]] = None,
) -> SafeFetchResult:
    """Safely fetch *url* using ``requests.get`` with SSRF protections.

    - Validates the initial URL and every redirect ``Location`` target via
      :func:`validate_public_url` before opening a connection.
    - Disables automatic redirects (``allow_redirects=False``) and enforces a
      maximum redirect hop limit.
    - Verifies the connected peer IP (when available) as defense-in-depth
      against DNS rebinding.
    - Optionally validates the response ``Content-Type`` header against
      *allowed_content_type_prefixes*.
    - Enforces *max_bytes* on both ``Content-Length`` and streamed chunks.
    """
    current_url = url.strip() if isinstance(url, str) else url
    prefixes: Optional[Tuple[str, ...]] = (
        tuple(p.lower() for p in allowed_content_type_prefixes)
        if allowed_content_type_prefixes is not None
        else None
    )

    for hop in range(max_redirects + 1):
        validate_public_url(current_url)

        response = requests.get(
            current_url,
            headers=headers,
            timeout=timeout,
            stream=True,
            allow_redirects=False,
        )
        try:
            peer_ip = _extract_peer_ip(response)
            if peer_ip is not None and not is_public_ip(peer_ip):
                raise URLSecurityError(
                    f"Connection resolved to non-public peer IP '{peer_ip}'."
                )

            status_code = getattr(response, "status_code", None)
            if isinstance(status_code, int) and status_code in REDIRECT_STATUS_CODES:
                location = response.headers.get("Location")
                if not location:
                    raise URLSecurityError(
                        f"Redirect ({status_code}) missing Location header."
                    )
                if hop >= max_redirects:
                    raise URLSecurityError(
                        f"Exceeded maximum redirect limit ({max_redirects})."
                    )
                current_url = urljoin(current_url, location.strip())
                continue

            response.raise_for_status()

            raw_content_type = ""
            if hasattr(response, "headers") and response.headers is not None:
                raw_content_type = str(response.headers.get("Content-Type", "") or "")
            normalized_ct = raw_content_type.split(";", 1)[0].strip().lower()

            if prefixes is not None:
                if not normalized_ct or not any(normalized_ct.startswith(p) for p in prefixes):
                    raise URLSecurityError(
                        f"Disallowed Content-Type '{normalized_ct or 'missing'}'; "
                        f"expected prefix in {prefixes}."
                    )

            content_length_hdr = (
                response.headers.get("Content-Length")
                if hasattr(response, "headers") and response.headers is not None
                else None
            )
            if content_length_hdr is not None:
                try:
                    declared_len = int(str(content_length_hdr).strip())
                except ValueError:
                    declared_len = None
                if declared_len is not None and declared_len > max_bytes:
                    raise URLSecurityError(
                        f"Response Content-Length ({declared_len} bytes) exceeds limit ({max_bytes} bytes)."
                    )

            chunks = bytearray()
            for chunk in response.iter_content(chunk_size=8192):
                if not chunk:
                    continue
                if len(chunks) + len(chunk) > max_bytes:
                    raise URLSecurityError(
                        f"Response size exceeded maximum allowed limit ({max_bytes} bytes)."
                    )
                chunks.extend(chunk)

            resp_headers = (
                dict(response.headers)
                if hasattr(response, "headers") and response.headers is not None
                else {}
            )
            return SafeFetchResult(
                url=current_url,
                content=bytes(chunks),
                content_type=normalized_ct,
                status_code=status_code if isinstance(status_code, int) else 200,
                headers=resp_headers,
            )
        finally:
            try:
                response.close()
            except Exception:
                pass

    raise URLSecurityError(f"Exceeded maximum redirect limit ({max_redirects}).")
