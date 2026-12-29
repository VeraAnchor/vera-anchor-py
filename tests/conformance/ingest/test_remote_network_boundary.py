# ============================================================================
# File: tests/regression/ingest/test_remote_network_boundary.py
# Version: 1.0.0-ingest-remote-network-boundary | 2026-09-09
# Purpose:
#   Regression coverage for Python SDK Ingest remote/network boundaries.
# Notes:
#   - Uses a loopback HTTP capture server; no shared client mocks or real HF calls.
#   - Exercises the real Python post_json transport path.
#   - Local evidence and the local pre-submit receipt remain network-independent.
# ============================================================================

from __future__ import annotations

import asyncio
import json
import threading
from collections.abc import Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import pytest

from vera_anchor.auth import HfLocalAuth
from vera_anchor.client import HfLocalClientConfig
from vera_anchor.ingest.execute import execute_ingest
from vera_anchor.ingest.receipt import build_ingest_receipt_v1
from vera_anchor.ingest.remote import (
    ExecuteIngestLocalThenSubmitInput,
    execute_ingest_local_then_submit,
    execute_ingest_remote,
    plan_ingest_remote,
    submit_ingest_remote,
    verify_ingest_remote,
)

API_KEY = "test-api-key"
DOMAIN = "hf:ingest|org:11111111-1111-4111-8111-111111111111"
PROOF_DATE = "2026-09-09"
EVIDENCE_POINTER = "inline://ingest-remote-network-test"

IDENTITY = {
    "object_key": "conformance.remote-network.json.v1",
    "object_kind": "json",
    "program": "conformance",
    "version_label": "v1",
}

MATERIAL = {
    "kind": "json",
    "value": {
        "hello": "world",
        "purpose": "remote-network-boundary",
    },
}


def _plan_request(network: str) -> dict[str, Any]:
    return {
        "mode": "register_and_anchor",
        "identity": IDENTITY,
        "material": MATERIAL,
        "domain": DOMAIN,
        "proof_date": PROOF_DATE,
        "hedera_network": network,
        "issue_certificate": False,
    }


def _anchored_request(network: str) -> dict[str, Any]:
    return {
        **_plan_request(network),
        "evidence_pointer": EVIDENCE_POINTER,
    }


def _network_fields(body: dict[str, Any]) -> dict[str, Any]:
    network = body.get("hedera_network")
    return {"hedera_network": network} if network else {}


@pytest.fixture
def capture_server(
    monkeypatch: pytest.MonkeyPatch,
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    monkeypatch.setenv("NO_PROXY", "127.0.0.1,localhost")
    monkeypatch.setenv("no_proxy", "127.0.0.1,localhost")

    requests: list[dict[str, Any]] = []

    class Handler(BaseHTTPRequestHandler):
        def _send_result(self, result: dict[str, Any]) -> None:
            payload = json.dumps(
                {
                    "ok": True,
                    "result": result,
                }
            ).encode("utf-8")

            self.send_response(200)
            self.send_header("content-type", "application/json")
            self.send_header("content-length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self) -> None:  # noqa: N802
            content_length = int(
                self.headers.get(
                    "content-length",
                    "0",
                )
            )
            raw = self.rfile.read(content_length)
            body = json.loads(raw.decode("utf-8")) if raw else {}
            parsed = urlsplit(self.path)
            query = parse_qs(parsed.query)

            requests.append(
                {
                    "method": self.command,
                    "url": self.path,
                    "headers": {
                        key.lower(): value
                        for key, value in self.headers.items()
                    },
                    "body": body,
                }
            )

            if parsed.path == "/v1/ingest/plan":
                return self._send_result(
                    {
                        "object_key": body["identity"]["object_key"],
                        **_network_fields(body),
                        "plan_id": "remote-plan-id",
                        "steps": [
                            "normalize",
                            "hash",
                            "merkle",
                            "bundle",
                            "anchor_payload",
                        ],
                    }
                )

            if parsed.path == "/v1/ingest/execute":
                return self._send_result(
                    {
                        "mode": body["mode"],
                        **_network_fields(body),
                        "evidence": None,
                        "receipt": None,
                    }
                )

            if parsed.path == "/v1/ingest/submit":
                return self._send_result(
                    {
                        "mode": "register_and_anchor",
                        **_network_fields(body),
                        "evidence": body["evidence"],
                        "receipt": {
                            "receipt_id": "remote-receipt-id",
                            "hedera_network": body.get(
                                "hedera_network"
                            ),
                        },
                        "core": {},
                    }
                )

            if parsed.path == "/v1/ingest/verify":
                network = query.get(
                    "hedera_network",
                    [None],
                )[0]

                return self._send_result(
                    {
                        "network_binding": {
                            "ok": True,
                            "requested": network,
                            "actual": network,
                            "status": "matched",
                        }
                        if network
                        else None
                    }
                )

            self.send_error(404)

        def log_message(
            self,
            format: str,
            *args: Any,
        ) -> None:
            return

    server = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        Handler,
    )
    thread = threading.Thread(
        target=server.serve_forever,
        daemon=True,
    )
    thread.start()

    host, port = server.server_address

    try:
        yield f"http://{host}:{port}", requests
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=5)


def _config(base_url: str) -> HfLocalClientConfig:
    return HfLocalClientConfig(
        base_url=base_url,
        auth=HfLocalAuth(
            apiKey=API_KEY,
        ),
    )


def test_propagates_network_and_keeps_verify_selector_out_of_band(
    capture_server: tuple[str, list[dict[str, Any]]],
) -> None:
    base_url, requests = capture_server
    config = _config(base_url)

    evidence = execute_ingest(
        {
            "mode": "hash_only",
            "identity": IDENTITY,
            "material": MATERIAL,
        }
    )

    receipt = build_ingest_receipt_v1(
        mode="register_and_anchor",
        evidence=evidence,
        hedera_network="mainnet",
        domain=DOMAIN,
        proof_date=PROOF_DATE,
        evidence_pointer=EVIDENCE_POINTER,
        core=None,
    )

    async def run_requests() -> dict[str, Any]:
        await plan_ingest_remote(
            config,
            _plan_request("testnet"),
        )

        await execute_ingest_remote(
            config,
            _anchored_request("testnet"),
            idempotency_key="execute-idem",
        )

        await submit_ingest_remote(
            config,
            {
                "mode": "register_and_anchor",
                "identity": IDENTITY,
                "evidence": evidence.to_dict(),
                "evidence_pointer": EVIDENCE_POINTER,
                "domain": DOMAIN,
                "proof_date": PROOF_DATE,
                "hedera_network": "mainnet",
                "issue_certificate": False,
            },
            idempotency_key="submit-idem",
        )

        return await verify_ingest_remote(
            config,
            {
                "receipt": receipt,
                "bundle": evidence.bundle.to_dict(),
            },
            hedera_network="mainnet",
        )

    verify = asyncio.run(run_requests())

    assert len(requests) == 4
    plan_req, execute_req, submit_req, verify_req = requests

    assert plan_req["url"] == "/v1/ingest/plan"
    assert plan_req["body"]["hedera_network"] == "testnet"

    assert execute_req["url"] == "/v1/ingest/execute"
    assert execute_req["body"]["hedera_network"] == "testnet"
    assert execute_req["headers"]["idempotency-key"] == "execute-idem"

    assert submit_req["url"] == "/v1/ingest/submit"
    assert submit_req["body"]["hedera_network"] == "mainnet"
    assert submit_req["headers"]["idempotency-key"] == "submit-idem"

    assert (
        verify_req["url"]
        == "/v1/ingest/verify?hedera_network=mainnet"
    )
    assert "hedera_network" not in verify_req["body"]
    assert (
        verify_req["body"]["receipt"]["hedera_network"]
        == "mainnet"
    )

    for request in requests:
        assert request["method"] == "POST"
        assert (
            request["headers"]["authorization"]
            == f"Bearer {API_KEY}"
        )

    assert verify["network_binding"] == {
        "ok": True,
        "requested": "mainnet",
        "actual": "mainnet",
        "status": "matched",
    }


def test_local_then_submit_binds_only_the_remote_submission(
    capture_server: tuple[str, list[dict[str, Any]]],
) -> None:
    base_url, requests = capture_server

    result = asyncio.run(
        execute_ingest_local_then_submit(
            _config(base_url),
            ExecuteIngestLocalThenSubmitInput(
                request=_anchored_request("testnet"),
            ),
        )
    )

    assert len(requests) == 1

    submit_req = requests[0]
    local_evidence = result.local.evidence.to_dict()
    local_receipt = dict(result.local.receipt)

    assert submit_req["url"] == "/v1/ingest/submit"
    assert submit_req["body"]["hedera_network"] == "testnet"

    assert "hedera_network" not in local_evidence
    assert "hedera_network" not in local_receipt

    assert submit_req["body"]["evidence"] == local_evidence
    assert (
        submit_req["headers"]["idempotency-key"]
        == result.local.evidence.idempotency_key
    )

    assert result.remote["hedera_network"] == "testnet"
    assert (
        result.remote["receipt"]["hedera_network"]
        == "testnet"
    )


@pytest.mark.parametrize("kind", ["file", "file_set"])
def test_local_then_submit_without_pointer_sends_nothing(
    kind: str,
    tmp_path: Path,
    capture_server: tuple[str, list[dict[str, Any]]],
) -> None:
    base_url, requests = capture_server

    root = tmp_path / "input"
    root.mkdir()
    (root / "report.txt").write_bytes(b"synthetic report\n")

    material: dict[str, Any] = (
        {"kind": "file_set", "root_dir": str(root), "rules": {"follow_symlinks": False}}
        if kind == "file_set"
        else {"kind": "file", "path": str(root / "report.txt")}
    )

    # No evidence_pointer: the SDK does not derive one from the path.
    request = {
        **_plan_request("testnet"),
        "identity": {**IDENTITY, "object_kind": kind},
        "material": material,
    }

    with pytest.raises(Exception) as excinfo:
        asyncio.run(
            execute_ingest_local_then_submit(
                _config(base_url),
                ExecuteIngestLocalThenSubmitInput(request=request),
            )
        )

    assert getattr(excinfo.value, "code", None) == "EVIDENCE_POINTER_REQUIRED"
    assert requests == []


@pytest.mark.parametrize("kind", ["file", "file_set"])
def test_local_then_submit_sends_only_the_explicit_pointer(
    kind: str,
    tmp_path: Path,
    capture_server: tuple[str, list[dict[str, Any]]],
) -> None:
    base_url, requests = capture_server

    root = tmp_path / "input"
    root.mkdir()
    (root / "report.txt").write_bytes(b"synthetic report\n")

    material: dict[str, Any] = (
        {"kind": "file_set", "root_dir": str(root), "rules": {"follow_symlinks": False}}
        if kind == "file_set"
        else {"kind": "file", "path": str(root / "report.txt")}
    )

    result = asyncio.run(
        execute_ingest_local_then_submit(
            _config(base_url),
            ExecuteIngestLocalThenSubmitInput(
                request={
                    **_anchored_request("testnet"),
                    "identity": {**IDENTITY, "object_kind": kind},
                    "material": material,
                },
            ),
        )
    )

    assert len(requests) == 1
    submit_req = requests[0]

    assert submit_req["url"] == "/v1/ingest/submit"
    assert submit_req["body"]["evidence_pointer"] == EVIDENCE_POINTER
    assert result.local.receipt["pointers"] == {
        "evidence_pointer": EVIDENCE_POINTER,
    }

    sent = json.dumps(submit_req, ensure_ascii=False)
    assert str(tmp_path) not in sent
    assert "file:" not in sent