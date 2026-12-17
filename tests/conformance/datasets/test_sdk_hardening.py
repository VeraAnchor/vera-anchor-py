"""Regression tests for client and local-evidence hardening.

Mirrors vera-anchor-js tests/conformance/datasets/sdkHardening.test.mjs.
No network: the HTTP client is replaced, or a loopback server is used for the timeout case.
"""
from __future__ import annotations

import asyncio
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

import httpx
import pytest

from vera_anchor.auth import HfLocalAuth
from vera_anchor.client import DEFAULT_REQUEST_TIMEOUT_MS, HfLocalClientConfig, HfLocalClientError, post_json
from vera_anchor.datasets.file_hash import hash_files
from vera_anchor.datasets.remote import (
    ExecuteDatasetAnchorLocalOnlyInput,
    execute_dataset_anchor_local_only,
    submit_dataset_anchor_remote,
)
from vera_anchor.datasets.scan import scan_dataset
from vera_anchor.datasets.types import DatasetIdentity, ScannedFile
from vera_anchor.datasets.workflow import execute_anchor

IDENTITY = {"dataset_key": "conformance.client.v1", "program": "conformance"}
AUTH = HfLocalAuth(apiKey="test-api-key")


def _plain(value: Any) -> Any:
    return json.loads(json.dumps(value, default=lambda o: o.to_dict()))


class _FakeClient:
    calls: list[dict[str, Any]] = []

    def __init__(self, **kwargs: Any) -> None:
        self.kwargs = kwargs

    async def __aenter__(self) -> "_FakeClient":
        return self

    async def __aexit__(self, *exc: Any) -> None:
        return None

    async def post(self, url: str, **kwargs: Any) -> httpx.Response:
        _FakeClient.calls.append({"url": url, "client": self.kwargs, **kwargs})
        return httpx.Response(200, json={"ok": True}, request=httpx.Request("POST", url))


@pytest.fixture
def fake_http(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    _FakeClient.calls = []
    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    return _FakeClient.calls


def _local_evidence(root: Any) -> dict[str, Any]:
    (root / "a.txt").write_text("hello\n")
    evidence = asyncio.run(
        execute_anchor({"mode": "hash_only", "identity": IDENTITY, "root_dir": str(root)})
    )
    return _plain(evidence)


# Submit verifies evidence first -----------------------------------------------------------------------


def test_tampered_evidence_rejected_before_send(tmp_path, fake_http):
    evidence = _local_evidence(tmp_path)
    evidence["bundle"]["files"][0]["sha3_512"] = "0" * 128
    with pytest.raises(Exception) as info:
        asyncio.run(
            submit_dataset_anchor_remote(
                HfLocalClientConfig(base_url="http://127.0.0.1:1", auth=AUTH),
                {
                    "mode": "register_and_anchor",
                    "identity": IDENTITY,
                    "evidence": evidence,
                    "evidence_pointer": "inline://low",
                },
            )
        )
    assert getattr(info.value, "code", None) == "EVIDENCE_MISMATCH"
    assert fake_http == []


def test_valid_evidence_is_sent(tmp_path, fake_http):
    evidence = _local_evidence(tmp_path)
    asyncio.run(
        submit_dataset_anchor_remote(
            HfLocalClientConfig(base_url="http://127.0.0.1:1", auth=AUTH),
            {
                "mode": "register_and_anchor",
                "identity": IDENTITY,
                "evidence": evidence,
                "evidence_pointer": "inline://low",
            },
        )
    )
    assert len(fake_http) == 1


# https rule and timeout ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "base_url", ["http://example.com", "http://10.0.0.1:8090", "http://127.example.com"]
)
def test_rejects_insecure_base_url(base_url, fake_http):
    with pytest.raises(ValueError, match="normalizeBaseUrl_insecure_base_url"):
        asyncio.run(post_json(HfLocalClientConfig(base_url=base_url, auth=AUTH), "/x", {}))
    assert fake_http == []


@pytest.mark.parametrize(
    "base_url",
    [
        "https://example.com",
        "http://127.0.0.1:8090",
        "http://localhost:8090",
        "http://[::1]:8090",
    ],
)
def test_accepts_https_or_loopback_with_default_timeout(base_url, fake_http):
    asyncio.run(post_json(HfLocalClientConfig(base_url=base_url, auth=AUTH), "/x", {}))
    assert len(fake_http) == 1
    assert DEFAULT_REQUEST_TIMEOUT_MS == 30000
    assert fake_http[0]["client"]["timeout"] == 30.0


@pytest.mark.parametrize("timeout_ms", [0, -1, 1.5, "100", True])
def test_invalid_timeout_rejected(timeout_ms, fake_http):
    with pytest.raises(ValueError, match="postJson_invalid_timeout_ms"):
        asyncio.run(
            post_json(
                HfLocalClientConfig(base_url="http://127.0.0.1:1", auth=AUTH, timeout_ms=timeout_ms),
                "/x",
                {},
            )
        )


def test_request_that_never_answers_times_out():
    class _Slow(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            time.sleep(1.0)
            self.send_response(200)
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Slow)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = HfLocalClientConfig(
            base_url=f"http://127.0.0.1:{server.server_address[1]}", auth=AUTH, timeout_ms=100
        )
        with pytest.raises(Exception) as info:
            asyncio.run(post_json(config, "/x", {}))
        assert isinstance(info.value, HfLocalClientError)
        assert getattr(info.value, "code", None) == "HF_REQUEST_TIMEOUT"
        assert getattr(info.value, "status_code", None) == 504
    finally:
        server.shutdown()
        server.server_close()


# Local receipt pointers ----------------------------------------------------------------------


def _receipt_dict(receipt: Any) -> dict[str, Any]:
    return receipt if isinstance(receipt, dict) else _plain(receipt)


def test_no_pointer_and_no_root_dir_by_default(tmp_path):
    (tmp_path / "a.txt").write_text("hello\n")
    out = asyncio.run(
        execute_dataset_anchor_local_only(
            ExecuteDatasetAnchorLocalOnlyInput(
                identity=DatasetIdentity(**IDENTITY), root_dir=str(tmp_path)
            )
        )
    )
    receipt = _receipt_dict(out.local.receipt)
    assert "pointers" not in receipt
    assert str(tmp_path) not in json.dumps(receipt)


def test_caller_pointer_kept(tmp_path):
    (tmp_path / "a.txt").write_text("hello\n")
    out = asyncio.run(
        execute_dataset_anchor_local_only(
            ExecuteDatasetAnchorLocalOnlyInput(
                identity=DatasetIdentity(**IDENTITY),
                root_dir=str(tmp_path),
                evidence_pointer="s3://bucket/x",
            )
        )
    )
    assert _receipt_dict(out.local.receipt)["pointers"]["evidence_pointer"] == "s3://bucket/x"


# Symlinks ----------------------------------------------------------------------


@pytest.mark.parametrize("follow", [False, True])
def test_symlinks_skipped_with_reason(tmp_path, follow):
    root = tmp_path / "root"
    root.mkdir()
    (root / "a.txt").write_text("hello\n")
    (tmp_path / "secret.txt").write_text("outside\n")
    os.symlink(tmp_path / "missing.txt", root / "dangling.txt")
    os.symlink(tmp_path / "secret.txt", root / "escape.txt")

    skips: dict[str, str] = {}

    def on_progress(p: Any) -> None:
        if p.get("event") == "skip":
            skips[p["rel"]] = p["reason"]

    files = asyncio.run(scan_dataset(str(root), {"follow_symlinks": follow}, on_progress))
    assert [f.path_rel for f in files] == ["a.txt"]
    if follow:
        assert skips == {
            "dangling.txt": "symlink_target_unresolvable",
            "escape.txt": "symlink_escapes_root",
        }
    else:
        assert skips == {"dangling.txt": "symlink_forbidden", "escape.txt": "symlink_forbidden"}


# Hashed byte count ----------------------------------------------------------------------


def test_leaf_uses_hashed_byte_count(tmp_path):
    abs_path = tmp_path / "a.txt"
    abs_path.write_text("hello\n")
    (leaf,) = asyncio.run(
        hash_files([ScannedFile(path_rel="a.txt", abs_path=str(abs_path), bytes=999)])
    )
    assert leaf.bytes == 6


# allow_insecure_http opt-in --------------------------------------------


def test_allow_insecure_http_true_permits_any_host(fake_http):
    asyncio.run(
        post_json(
            HfLocalClientConfig(base_url="http://example.com", auth=AUTH, allow_insecure_http=True),
            "/x",
            {},
        )
    )
    assert len(fake_http) == 1


def test_allow_insecure_http_false_keeps_rule(fake_http):
    with pytest.raises(ValueError, match="normalizeBaseUrl_insecure_base_url"):
        asyncio.run(
            post_json(
                HfLocalClientConfig(base_url="http://example.com", auth=AUTH, allow_insecure_http=False),
                "/x",
                {},
            )
        )


def test_allow_insecure_http_must_be_boolean(fake_http):
    with pytest.raises(ValueError, match="postJson_invalid_allow_insecure_http"):
        asyncio.run(
            post_json(
                HfLocalClientConfig(base_url="http://example.com", auth=AUTH, allow_insecure_http="true"),  # type: ignore[arg-type]
                "/x",
                {},
            )
        )
    assert fake_http == []


# Redirects are not followed ----------------------------------------------------------


def test_client_does_not_follow_redirects(fake_http):
    asyncio.run(post_json(HfLocalClientConfig(base_url="http://127.0.0.1:1", auth=AUTH), "/x", {}))
    assert fake_http[0]["client"]["follow_redirects"] is False


def test_redirect_becomes_hf_redirect_rejected():
    hits: list[str] = []

    class _Redirect(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802
            hits.append(self.path)
            if self.path == "/x":
                self.send_response(302)
                self.send_header("location", "/elsewhere")
                self.send_header("content-length", "0")
                self.end_headers()
                return
            body = b'{"ok":true}'
            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args: Any) -> None:
            return None

    server = ThreadingHTTPServer(("127.0.0.1", 0), _Redirect)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        config = HfLocalClientConfig(base_url=f"http://127.0.0.1:{server.server_address[1]}", auth=AUTH)
        with pytest.raises(Exception) as info:
            asyncio.run(post_json(config, "/x", {}))
        assert isinstance(info.value, HfLocalClientError)
        assert getattr(info.value, "code", None) == "HF_REDIRECT_REJECTED"
        assert getattr(info.value, "status_code", None) == 502
        assert hits == ["/x"]
    finally:
        server.shutdown()
        server.server_close()


@pytest.mark.parametrize("status", [300, 301, 304, 307, 308])
def test_any_3xx_status_becomes_hf_redirect_rejected(status, monkeypatch):
    async def _post(self: Any, url: str, **kwargs: Any) -> httpx.Response:
        _FakeClient.calls.append({"url": url})
        return httpx.Response(status, headers={"location": "/elsewhere"}, request=httpx.Request("POST", url))

    _FakeClient.calls = []
    monkeypatch.setattr(httpx, "AsyncClient", _FakeClient)
    monkeypatch.setattr(_FakeClient, "post", _post)
    with pytest.raises(HfLocalClientError) as info:
        asyncio.run(post_json(HfLocalClientConfig(base_url="http://127.0.0.1:1", auth=AUTH), "/x", {}))
    assert info.value.code == "HF_REDIRECT_REJECTED"
    assert info.value.status_code == 502
    assert len(_FakeClient.calls) == 1
