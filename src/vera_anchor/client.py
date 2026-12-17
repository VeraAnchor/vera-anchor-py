# ============================================================================
# File: vera_anchor/hf_local/client.py
# Version: 1.0-hf-local-client-v1 | Python port
# Purpose:
#   HTTP client helpers for hf-local outbound requests.
# Notes:
#   - normalizes and validates base URLs
#   - builds JSON + auth headers
#   - post_json with optional idempotency key support
#   - mirrors TS HfLocalClientError shape as closely as practical
# ============================================================================

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from typing import Any, Mapping, TypeVar, cast
from urllib.parse import urlsplit

import httpx

from ._js_text import JS_WHITESPACE
from .auth import HfLocalAuth, build_bearer_auth_header

T = TypeVar("T")

_RE_HTTP = re.compile(r"^https?://", re.IGNORECASE)
_RE_TRAILING_SLASHES = re.compile(r"/+$")
_RE_IPV4_LOOPBACK = re.compile(r"^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$", re.ASCII)


DEFAULT_REQUEST_TIMEOUT_MS = 30_000


@dataclass(frozen=True)
class HfLocalClientConfig:
    base_url: str
    auth: HfLocalAuth
    default_headers: Mapping[str, str] = field(default_factory=dict)
    # Per-request timeout in milliseconds. None means DEFAULT_REQUEST_TIMEOUT_MS.
    timeout_ms: int | None = None
    # Permit plain http to any host. Default False: http only to loopback
    # (localhost, ::1, 127.0.0.0/8); anything else must be https.
    allow_insecure_http: bool = False


class HfLocalClientError(Exception):
    def __init__(
        self,
        message: str,
        *,
        status_code: int = 500,
        code: str = "HF_LOCAL_CLIENT_ERROR",
        detail: Any = None,
    ) -> None:
        super().__init__(message)
        self.name = "HfLocalClientError"
        self.status_code = int(status_code)
        self.code = str(code)
        self.detail = detail

    def __repr__(self) -> str:
        return (
            f"HfLocalClientError({self.args[0]!r}, "
            f"status_code={self.status_code}, code={self.code!r}, detail={self.detail!r})"
        )


def _resolve_allow_insecure_http(value: Any) -> bool:
    if value is None:
        return False
    if not isinstance(value, bool):
        raise ValueError("postJson_invalid_allow_insecure_http")
    return value


def _normalize_base_url(base_url: Any, allow_insecure_http: bool = False) -> str:
    s = str("" if base_url is None else base_url).strip(JS_WHITESPACE)
    s = _RE_TRAILING_SLASHES.sub("", s)
    if not s:
        raise ValueError("normalizeBaseUrl_missing_base_url")
    if not _RE_HTTP.match(s):
        raise ValueError("normalizeBaseUrl_invalid_base_url")
    try:
        parts = urlsplit(s)
        hostname = parts.hostname or ""
    except ValueError:
        raise ValueError("normalizeBaseUrl_invalid_base_url") from None
    # The bearer key must not travel in clear text: plain http only to a loopback host.
    if (
        parts.scheme.lower() != "https"
        and not allow_insecure_http
        and not _is_loopback_host(hostname)
    ):
        raise ValueError("normalizeBaseUrl_insecure_base_url")
    return s


def _is_loopback_host(hostname: str) -> bool:
    h = hostname.strip("[]").lower()
    return h in ("localhost", "::1") or _RE_IPV4_LOOPBACK.match(h) is not None


def _resolve_timeout_ms(value: Any) -> int:
    if value is None:
        return DEFAULT_REQUEST_TIMEOUT_MS
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError("postJson_invalid_timeout_ms")
    return value


def build_json_headers(config: HfLocalClientConfig) -> dict[str, str]:
    return {
        "content-type": "application/json",
        "authorization": build_bearer_auth_header(config.auth),
        **dict(config.default_headers),
    }


async def post_json(
    config: HfLocalClientConfig,
    path: str,
    body: Any,
    *,
    idempotency_key: str | None = None,
) -> T:
    base_url = _normalize_base_url(
        config.base_url, _resolve_allow_insecure_http(config.allow_insecure_http)
    )
    route = str("" if path is None else path).strip(JS_WHITESPACE)

    if not route.startswith("/"):
        raise ValueError("postJson_invalid_path")

    headers: dict[str, str] = dict(build_json_headers(config))

    if idempotency_key:
        headers["idempotency-key"] = str(idempotency_key).strip(JS_WHITESPACE)

    payload = json.dumps(
        body if body is not None else {},
        ensure_ascii=False,
        separators=(",", ":"),
    )

    timeout_ms = _resolve_timeout_ms(config.timeout_ms)
    try:
        async with httpx.AsyncClient(
            timeout=timeout_ms / 1000,
            # Never follow redirects: the bearer key and body must reach only the configured host.
            follow_redirects=False,
        ) as client:
            res = await client.post(
                f"{base_url}{route}",
                headers=headers,
                content=payload,
            )
    except httpx.TimeoutException as exc:
        raise HfLocalClientError(
            "hf_request_timeout",
            status_code=504,
            code="HF_REQUEST_TIMEOUT",
        ) from exc

    if 300 <= res.status_code < 400:
        raise HfLocalClientError(
            "hf_redirect_rejected",
            status_code=502,
            code="HF_REDIRECT_REJECTED",
        )

    text = res.text
    parsed: Any = None

    if text:
        try:
            parsed = json.loads(text)
        except json.JSONDecodeError as exc:
            raise HfLocalClientError(
                "hf_response_not_json",
                status_code=res.status_code,
                code="HF_RESPONSE_NOT_JSON",
                detail={"body": text[:1000]},
            ) from exc

    if (not res.is_success) or (isinstance(parsed, dict) and parsed.get("ok") is False):
        message = (
            parsed.get("message")
            if isinstance(parsed, dict) and parsed.get("message")
            else f"hf_request_failed_{res.status_code}"
        )

        code = (
            parsed.get("error")
            if isinstance(parsed, dict) and parsed.get("error")
            else "HF_REQUEST_FAILED"
        )

        if isinstance(parsed, dict) and "detail" in parsed:
            detail = parsed["detail"]
        else:
            detail = parsed

        raise HfLocalClientError(
            message,
            status_code=res.status_code,
            code=code,
            detail=detail,
        )

    if isinstance(parsed, dict) and "result" in parsed:
        return cast(T, parsed["result"])

    return cast(T, parsed)