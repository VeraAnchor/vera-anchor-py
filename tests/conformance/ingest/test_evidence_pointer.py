# ============================================================================
# File: tests/conformance/ingest/test_evidence_pointer.py
# Version: 1.0.0-ingest-explicit-evidence-pointer | 2026-12-28
# Purpose:
#   Regression coverage for the Ingest evidence pointer: it is the caller's
#   value or absent, and is never derived from a filesystem path.
# Notes:
#   - Every case runs the same synthetic bytes from two directory roots, so a
#     value that depends on the location of the files shows up as a difference.
#   - EXPECTED holds outputs of this SDK at 38e181b (before the path-derived
#     default was removed) for the same bytes: the evidence commitments, the
#     receipt_id with the explicit pointer POINTER, and the receipt_id of
#     build_ingest_receipt_v1 with no pointer. None of them was regenerated
#     from the changed code.
#   - Submit cases replace post_json inside vera_anchor.ingest.remote with a
#     recorder. A request that never reaches post_json cannot reach a network.
#     The real transport path is covered in test_remote_network_boundary.py.
# ============================================================================

from __future__ import annotations

import asyncio
import json
import os
from pathlib import Path
from typing import Any

import pytest

from vera_anchor.auth import HfLocalAuth
from vera_anchor.client import HfLocalClientConfig
from vera_anchor.ingest import remote as ingest_remote
from vera_anchor.ingest.errors import IngestValidationError
from vera_anchor.ingest.limits import MAX_POINTER_LEN
from vera_anchor.ingest.remote import (
    ExecuteIngestLocalOnlyInput,
    ExecuteIngestLocalThenSubmitInput,
    LocalIngestExecution,
    execute_ingest_local_only,
    execute_ingest_local_then_submit,
)
from vera_anchor.ingest.verifier import (
    verify_ingest_artifact_binding,
    verify_ingest_bundle,
    verify_ingest_receipt,
)

DOMAIN = "hf:ingest|org:11111111-1111-4111-8111-111111111111"
PROOF_DATE = "2026-12-28"
POINTER = "vera://ingest-conformance/evidence-pointer"

FILES = {
    "report.txt": b"synthetic report\n",
    "sub/data.csv": b"a,b\n1,2\n",
    "empty.bin": b"",
}

KINDS = ["file", "file_set"]

EXPLICIT_POINTERS = [
    POINTER,
    "file:///synthetic/evidence/root",
    "s3://synthetic-bucket/evidence.json",
    "urn:example:synthetic:evidence-pointer",
    "inline://synthetic",
]

EXPECTED: dict[str, dict[str, str]] = {
    "file": {
        "fingerprint": "4068a63a2950df0b3be8831df97152e5774b3771c47c77d4a67db7e833e7c8c1ea8d451c0390c9b31736ff3560810b7e167aa9748a0d426f4944ca01621fe71a",
        "bundle_digest": "7a51861794cada0326ce640f8b0017ba2ba3d18fd2e1a7b8c59af7669fc031a7b8d6c218715f7b944f7b2a40482661b3ac863e61510cfd9dd22e226fd242d1f8",
        "merkle_root": "e1a9f32181bfb23249b9c087718994259f4ae2b0f8e77118ce07de4e6223380abe98b12825f68205841d3858f10ecf537402cf291115b9d8625f505a381dbdca",
        "idempotency_key": "0556bce5d51efa627211f9ca96d3577d9654f70613c252d0188b324f7f8ed5f2a4053dc4487d847f851de5479cb56eb26bf5fe5b92fef08b09be1f40b0dc4bdc",
        "receipt_id_explicit": "dd9f173dae2595fb3328692bcea3083fb8417f81a1f4208c4f123dd1aa4c1641c2db5b333af34f797194e249e411cda2ebbcff51b390931f6895c2e17da4d7d0",
        "receipt_id_no_pointer": "e906a97b0d8fdd5dbd8b311917c1953ef91571ca4fcf101953767d0c536214a525717a0cb516358daf5c7ee066fea1baf6439ffa0d7b566489b00f9354ba8ac7",
    },
    "file_set": {
        "fingerprint": "20908d94f9b743af5a70f331f03454a078040af2f4b933889a83c2a23538cc0697344e0dd8dcb798a188d79fce4697ef0d4e6e5121b1b2335fdcb79f115de9ff",
        "bundle_digest": "fb797fcb79067eb491cb6003b7e11636be8b379bf036122bca1f960c513cf048a9ef4d9352095ac3483eff0217501f0b2fe730aa2fd98ff50e3706b23de76532",
        "merkle_root": "d7e10b04528846791dfe34f29efc8a0233fe7d910ecaeca16c2d4b8ff7c4134eafa9ba6ca7bef2fe337b972f843657752ce1aea967c96513bcd9be52e24740ce",
        "idempotency_key": "b8caa270b5465b5720904a75a3a732494f9771ede9f668e4eeb6557ca3672728984eb7def9fd2a59e350537275e5a1512d3c6d2504835bbdba56c7ec976136fc",
        "receipt_id_explicit": "aea78f79d2822663f3719eba458b5192ef85552b94289245124b36cfbee0d6e4b0f7ef293397dc48fd99bc3517b0fcc9598ca56c6bd84e876ac34b6fb2becfd3",
        "receipt_id_no_pointer": "6fb69cae68f522ca7e7f496618d7f773f4e5457d662878c78a0d51920e4e630925be8cb663520806f14bc58299199c3cf4cba67fc641999c4b0f9e45c92ae0d4",
    },
}

_UNSET: Any = object()


def _write_roots(base: Path) -> list[Path]:
    roots = [base / "root-one", base / "root-two" / "extra" / "level"]
    for root in roots:
        for rel, data in FILES.items():
            target = root.joinpath(*rel.split("/"))
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
    return roots


def _material(kind: str, root: Path) -> dict[str, Any]:
    if kind == "file_set":
        return {
            "kind": "file_set",
            "root_dir": str(root),
            "rules": {"follow_symlinks": False},
        }
    return {"kind": "file", "path": str(root / "report.txt")}


def _request(
    kind: str,
    material: dict[str, Any],
    *,
    pointer: Any = _UNSET,
    mode: str = "merkle_only",
) -> dict[str, Any]:
    request: dict[str, Any] = {
        "mode": mode,
        "identity": {
            "object_key": f"conformance.evidence-pointer.{kind.replace('_', '-')}.v1",
            "object_kind": kind,
            "program": "conformance",
            "version_label": "v1",
        },
        "material": material,
    }
    if mode == "register_and_anchor":
        request["domain"] = DOMAIN
        request["proof_date"] = PROOF_DATE
        request["hedera_network"] = "testnet"
    if pointer is not _UNSET:
        request["evidence_pointer"] = pointer
    return request


def _local(request: dict[str, Any]) -> LocalIngestExecution:
    return asyncio.run(
        execute_ingest_local_only(ExecuteIngestLocalOnlyInput(request=request))
    ).local


def _commitments(local: LocalIngestExecution) -> dict[str, Any]:
    return {
        "fingerprint": local.evidence.fingerprint,
        "bundle_digest": local.evidence.bundle_digest,
        "merkle_root": local.evidence.merkle_root,
        "idempotency_key": local.evidence.idempotency_key,
    }


def _expected_commitments(kind: str) -> dict[str, str]:
    return {
        key: EXPECTED[kind][key]
        for key in ("fingerprint", "bundle_digest", "merkle_root", "idempotency_key")
    }


def _serialized(local: LocalIngestExecution) -> str:
    return json.dumps(
        {"receipt": dict(local.receipt), "evidence": local.evidence.to_dict()},
        ensure_ascii=False,
    )


def _assert_no_local_path(text: str, base: Path, roots: list[Path]) -> None:
    assert "file:" not in text
    assert str(base) not in text
    for root in roots:
        assert str(root) not in text
        assert root.as_uri() not in text


def _config() -> HfLocalClientConfig:
    # Port 9 on loopback: nothing in these tests is expected to connect.
    return HfLocalClientConfig(
        base_url="http://127.0.0.1:9",
        auth=HfLocalAuth(apiKey="test-api-key"),
    )


@pytest.fixture
def recorded_posts(monkeypatch: pytest.MonkeyPatch) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    async def fake_post_json(
        config: Any,
        path: str,
        body: Any,
        *,
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        calls.append(
            {"path": path, "body": body, "idempotency_key": idempotency_key}
        )
        return {
            "mode": "register_and_anchor",
            "evidence": body["evidence"],
            "receipt": {"receipt_id": "remote-receipt-id"},
            "core": {},
        }

    monkeypatch.setattr(ingest_remote, "post_json", fake_post_json)
    return calls


def _submit(request: dict[str, Any]):
    return asyncio.run(
        execute_ingest_local_then_submit(
            _config(),
            ExecuteIngestLocalThenSubmitInput(request=request),
        )
    )


# ---------------------------------------------------------------------------
# Local-only: omitted pointer
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("mode", ["hash_only", "merkle_only"])
def test_local_only_without_pointer_omits_it_and_holds_no_local_path(
    kind: str,
    mode: str,
    tmp_path: Path,
) -> None:
    roots = _write_roots(tmp_path)
    runs = [_local(_request(kind, _material(kind, root), mode=mode)) for root in roots]

    for local in runs:
        assert "pointers" not in local.receipt
        _assert_no_local_path(_serialized(local), tmp_path, roots)
        assert _commitments(local) == _expected_commitments(kind)
        assert verify_ingest_receipt(local.receipt).ok is True

    assert dict(runs[0].receipt) == dict(runs[1].receipt)
    assert runs[0].evidence.to_dict() == runs[1].evidence.to_dict()

    if mode == "merkle_only":
        assert runs[0].receipt["receipt_id"] == EXPECTED[kind]["receipt_id_no_pointer"]


@pytest.mark.parametrize("kind", KINDS)
def test_local_only_without_pointer_ignores_relative_path_resolution(
    kind: str,
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    roots = _write_roots(tmp_path)
    monkeypatch.chdir(roots[0])

    material: dict[str, Any] = (
        {"kind": "file_set", "root_dir": ".", "rules": {"follow_symlinks": False}}
        if kind == "file_set"
        else {"kind": "file", "path": "report.txt"}
    )
    local = _local(_request(kind, material))

    assert "pointers" not in local.receipt
    _assert_no_local_path(_serialized(local), tmp_path, roots)
    assert _commitments(local) == _expected_commitments(kind)
    assert local.receipt["receipt_id"] == EXPECTED[kind]["receipt_id_no_pointer"]


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("blank", [None, "", "   ", "\t\n"])
def test_local_only_treats_blank_pointer_as_absent(
    kind: str,
    blank: Any,
    tmp_path: Path,
) -> None:
    roots = _write_roots(tmp_path)
    local = _local(_request(kind, _material(kind, roots[0]), pointer=blank))

    assert "pointers" not in local.receipt
    assert local.receipt["receipt_id"] == EXPECTED[kind]["receipt_id_no_pointer"]


def test_local_only_text_and_json_without_pointer_are_unchanged() -> None:
    cases = [
        ("text", {"kind": "text", "text": "synthetic text", "media_type": "text/plain"}),
        ("json", {"kind": "json", "value": {"synthetic": True}}),
    ]
    for kind, material in cases:
        local = _local(_request(kind, material, mode="hash_only"))
        assert "pointers" not in local.receipt
        assert "file:" not in _serialized(local)


# ---------------------------------------------------------------------------
# Local-only: explicit pointer
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("pointer", EXPLICIT_POINTERS)
def test_local_only_keeps_explicit_pointer_and_isolates_it_to_receipt_id(
    kind: str,
    pointer: str,
    tmp_path: Path,
) -> None:
    roots = _write_roots(tmp_path)
    runs = [
        _local(_request(kind, _material(kind, root), pointer=pointer))
        for root in roots
    ]
    omitted = _local(_request(kind, _material(kind, roots[0])))

    for local in runs:
        assert local.receipt["pointers"] == {"evidence_pointer": pointer}
        assert _commitments(local) == _expected_commitments(kind)
        assert verify_ingest_receipt(local.receipt).ok is True

    assert dict(runs[0].receipt) == dict(runs[1].receipt)

    # The pointer changes receipt_id and nothing else.
    assert runs[0].evidence.to_dict() == omitted.evidence.to_dict()
    assert runs[0].receipt["receipt_id"] != omitted.receipt["receipt_id"]

    with_pointer = dict(runs[0].receipt)
    without_pointer = dict(omitted.receipt)
    for receipt in (with_pointer, without_pointer):
        receipt.pop("receipt_id")
        receipt.pop("pointers", None)
    assert with_pointer == without_pointer

    if pointer == POINTER:
        assert runs[0].receipt["receipt_id"] == EXPECTED[kind]["receipt_id_explicit"]


@pytest.mark.parametrize("kind", KINDS)
def test_local_only_trims_explicit_pointer_as_before(
    kind: str,
    tmp_path: Path,
) -> None:
    roots = _write_roots(tmp_path)
    local = _local(
        _request(kind, _material(kind, roots[0]), pointer=f"  {POINTER}\n")
    )

    assert local.receipt["pointers"] == {"evidence_pointer": POINTER}
    assert local.receipt["receipt_id"] == EXPECTED[kind]["receipt_id_explicit"]


@pytest.mark.parametrize("kind", KINDS)
def test_receipt_with_a_previously_derived_file_pointer_still_verifies(
    kind: str,
    tmp_path: Path,
) -> None:
    roots = _write_roots(tmp_path)
    root = roots[0]

    # The value the removed default produced: file:// plus the absolute path.
    target = root if kind == "file_set" else root / "report.txt"
    former_default = Path(os.path.abspath(str(target))).as_uri()
    assert former_default.startswith("file:///")

    local = _local(_request(kind, _material(kind, root), pointer=former_default))

    assert local.receipt["pointers"] == {"evidence_pointer": former_default}
    assert local.receipt["receipt_id"] != EXPECTED[kind]["receipt_id_no_pointer"]
    assert _commitments(local) == _expected_commitments(kind)

    assert verify_ingest_receipt(local.receipt).ok is True
    assert verify_ingest_bundle(local.evidence.bundle.to_dict()).ok is True
    assert (
        verify_ingest_artifact_binding(
            receipt=local.receipt,
            bundle=local.evidence.bundle.to_dict(),
        ).ok
        is True
    )


# ---------------------------------------------------------------------------
# Local-only: invalid explicit pointer
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize(
    ("pointer", "message"),
    [
        (123, "evidence_pointer_invalid_string"),
        (["vera://x"], "evidence_pointer_invalid_string"),
        ("x" * (MAX_POINTER_LEN + 1), "evidence_pointer_too_long"),
    ],
    ids=["number", "list", "too-long"],
)
def test_local_only_rejects_invalid_explicit_pointer(
    kind: str,
    pointer: Any,
    message: str,
    tmp_path: Path,
) -> None:
    roots = _write_roots(tmp_path)

    with pytest.raises(IngestValidationError) as excinfo:
        _local(_request(kind, _material(kind, roots[0]), pointer=pointer))

    assert str(excinfo.value) == message
    assert excinfo.value.code == "SCHEMA_INVALID"


def test_local_only_accepts_pointer_at_the_length_limit(tmp_path: Path) -> None:
    roots = _write_roots(tmp_path)
    pointer = "x" * MAX_POINTER_LEN

    local = _local(_request("file", _material("file", roots[0]), pointer=pointer))

    assert MAX_POINTER_LEN == 2048
    assert local.receipt["pointers"] == {"evidence_pointer": pointer}


# ---------------------------------------------------------------------------
# Submit
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("pointer", [_UNSET, None, "", "   "], ids=["absent", "null", "empty", "blank"])
def test_submit_without_pointer_fails_locally_before_any_request(
    kind: str,
    pointer: Any,
    tmp_path: Path,
    recorded_posts: list[dict[str, Any]],
) -> None:
    roots = _write_roots(tmp_path)

    for root in roots:
        with pytest.raises(Exception) as excinfo:
            _submit(
                _request(
                    kind,
                    _material(kind, root),
                    pointer=pointer,
                    mode="register_and_anchor",
                )
            )

        assert getattr(excinfo.value, "code", None) == "EVIDENCE_POINTER_REQUIRED"
        assert str(excinfo.value) == "evidence_pointer_required_for_submit"

    assert recorded_posts == []


def test_submit_without_pointer_fails_for_text_and_json_as_before(
    recorded_posts: list[dict[str, Any]],
) -> None:
    cases = [
        ("text", {"kind": "text", "text": "synthetic text", "media_type": "text/plain"}),
        ("json", {"kind": "json", "value": {"synthetic": True}}),
    ]
    for kind, material in cases:
        with pytest.raises(Exception) as excinfo:
            _submit(_request(kind, material, mode="register_and_anchor"))
        assert getattr(excinfo.value, "code", None) == "EVIDENCE_POINTER_REQUIRED"

    assert recorded_posts == []


@pytest.mark.parametrize("kind", KINDS)
@pytest.mark.parametrize("pointer", EXPLICIT_POINTERS)
def test_submit_sends_the_explicit_pointer_unchanged(
    kind: str,
    pointer: str,
    tmp_path: Path,
    recorded_posts: list[dict[str, Any]],
) -> None:
    roots = _write_roots(tmp_path)
    results = [
        _submit(
            _request(
                kind,
                _material(kind, root),
                pointer=pointer,
                mode="register_and_anchor",
            )
        )
        for root in roots
    ]

    assert len(recorded_posts) == 2

    for call, result in zip(recorded_posts, results):
        assert call["path"] == "/v1/ingest/submit"
        assert call["body"]["evidence_pointer"] == pointer
        assert call["body"]["evidence"] == result.local.evidence.to_dict()
        assert call["idempotency_key"] == EXPECTED[kind]["idempotency_key"]
        assert result.local.receipt["pointers"] == {"evidence_pointer": pointer}
        assert _commitments(result.local) == _expected_commitments(kind)

        sent = json.dumps(call, ensure_ascii=False)
        assert str(tmp_path) not in sent
        if not pointer.startswith("file:"):
            assert "file:" not in sent

    # Same bytes from another directory: the same request and the same receipt.
    assert recorded_posts[0] == recorded_posts[1]
    assert dict(results[0].local.receipt) == dict(results[1].local.receipt)


@pytest.mark.parametrize(
    ("pointer", "message"),
    [
        (123, "evidence_pointer_invalid_string"),
        ("x" * (MAX_POINTER_LEN + 1), "evidence_pointer_too_long"),
    ],
    ids=["number", "too-long"],
)
def test_submit_rejects_invalid_explicit_pointer_before_any_request(
    pointer: Any,
    message: str,
    tmp_path: Path,
    recorded_posts: list[dict[str, Any]],
) -> None:
    roots = _write_roots(tmp_path)

    with pytest.raises(IngestValidationError) as excinfo:
        _submit(
            _request(
                "file_set",
                _material("file_set", roots[0]),
                pointer=pointer,
                mode="register_and_anchor",
            )
        )

    assert str(excinfo.value) == message
    assert recorded_posts == []


def test_submit_keeps_error_precedence_ahead_of_the_pointer_check(
    tmp_path: Path,
    recorded_posts: list[dict[str, Any]],
) -> None:
    roots = _write_roots(tmp_path)
    material = _material("file_set", roots[0])

    # Wrong mode is reported first, with or without a pointer.
    with pytest.raises(Exception) as mode_error:
        _submit(_request("file_set", material, mode="merkle_only"))
    assert getattr(mode_error.value, "code", None) == "INVALID_MODE"

    # Request validation is reported before the pointer requirement.
    request = _request("file_set", material, mode="register_and_anchor")
    del request["domain"]
    with pytest.raises(IngestValidationError) as domain_error:
        _submit(request)
    assert str(domain_error.value) == "domain_required"

    assert recorded_posts == []
