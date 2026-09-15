# ============================================================================
# File: tests/conformance/ingest/test_ingest_v1_conformance.py
# Version: 1.0.0-ingest-v1-golden-conformance | 2026-09-09
# Purpose:
#   Golden-vector conformance for the Vera Anchor Python SDK Ingest v1 contract.
# Notes:
#   - Uses the exact frozen vectors produced by the canonical HF backend.
#   - Uses real production normalize/hash/Merkle/bundle/receipt implementations.
#   - No hashing/canonicalization logic is duplicated in this test.
#   - Content evidence is network-independent.
#   - Explicit ledger plans/final receipts are network-bound.
#   - Vector SHA-256 is distribution integrity only, not Ingest evidence.
# ============================================================================

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from vera_anchor.ingest.execute import execute_ingest, plan_ingest
from vera_anchor.ingest.receipt import build_ingest_receipt_v1
from vera_anchor.ingest.verifier import (
    verify_ingest_artifact_binding,
    verify_ingest_bundle,
    verify_ingest_receipt,
)


VECTOR_DIR = Path(__file__).resolve().parent / "v1"


def _read_utf8(file_name: str) -> str:
    return (VECTOR_DIR / file_name).read_text(encoding="utf-8")


def _normalize_vector_text(raw: str) -> str:
    return raw.replace("\r\n", "\n").replace("\r", "\n")


def _vector_sha256(raw: str) -> str:
    normalized = _normalize_vector_text(raw).encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


VECTOR_RAW = _read_utf8("ingest-v1-vectors.json")
MANIFEST = json.loads(_read_utf8("manifest.json"))
VECTORS = json.loads(VECTOR_RAW)


def _materialize_material(
    vector: Mapping[str, Any],
    tmp_path: Path,
) -> dict[str, Any]:
    material = vector["input"]["material"]
    kind = material["kind"]

    if kind in {"json", "text"}:
        return dict(material)

    root = tmp_path / str(vector["case_id"])
    root.mkdir(parents=True, exist_ok=False)

    if kind == "file":
        file = material["file"]
        target = root.joinpath(*str(file["path_rel"]).split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(
            base64.b64decode(
                file["content_base64"],
                validate=True,
            )
        )

        return {
            "kind": "file",
            "path": str(target),
        }

    for file in material["files"]:
        target = root.joinpath(*str(file["path_rel"]).split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(
            base64.b64decode(
                file["content_base64"],
                validate=True,
            )
        )

    return {
        "kind": "file_set",
        "root_dir": str(root),
        **(
            {"rules": material["rules"]}
            if material.get("rules")
            else {}
        ),
    }


def _execute_vector(
    vector: Mapping[str, Any],
    material: Mapping[str, Any],
    mode: str = "hash_only",
):
    return execute_ingest(
        {
            "mode": mode,
            "identity": vector["input"]["identity"],
            "material": material,
        }
    )


def test_locks_vector_distribution_manifest() -> None:
    assert (
        MANIFEST["manifest_schema"]
        == "vera.ingest.conformance.manifest.v1"
    )
    assert MANIFEST["vector_schema"] == "vera.ingest.conformance.v1"
    assert VECTORS["vector_schema"] == MANIFEST["vector_schema"]
    assert MANIFEST["vector_file"] == "ingest-v1-vectors.json"
    assert _vector_sha256(VECTOR_RAW) == MANIFEST["vector_sha256"]

    assert [
        vector["case_id"]
        for vector in VECTORS["cases"]
    ] == MANIFEST["cases"]

    assert MANIFEST["cases"] == [
        "json-v1",
        "text-v1",
        "file-v1",
        "file-set-v1",
    ]


def test_keeps_vector_distribution_digest_stable_across_lf_and_crlf() -> None:
    lf = _normalize_vector_text(VECTOR_RAW)
    crlf = lf.replace("\n", "\r\n")

    assert _vector_sha256(lf) == MANIFEST["vector_sha256"]
    assert _vector_sha256(crlf) == MANIFEST["vector_sha256"]


@pytest.mark.parametrize(
    "vector",
    VECTORS["cases"],
    ids=[vector["case_id"] for vector in VECTORS["cases"]],
)
def test_matches_frozen_ingest_v1_content_evidence(
    vector: Mapping[str, Any],
    tmp_path: Path,
) -> None:
    material = _materialize_material(vector, tmp_path)
    evidence = _execute_vector(vector, material)

    assert evidence.to_dict() == vector["expected"]["evidence"]

    receipt = build_ingest_receipt_v1(
        mode="hash_only",
        evidence=evidence,
        evidence_pointer=str(vector["input"]["evidence_pointer"]),
        core=None,
    )

    assert receipt == vector["expected"]["hash_only_receipt"]

    bundle_check = verify_ingest_bundle(
        evidence.bundle.to_dict()
    )

    assert bundle_check.to_dict() == {
        "ok": True,
        "mismatches": [],
        "computed": {
            "bundle_digest": evidence.bundle_digest,
            "fingerprint": evidence.fingerprint,
            "idempotency_key": evidence.idempotency_key,
            "merkle_root": evidence.merkle_root,
            "item_count": evidence.bundle.summary.item_count,
            "total_bytes": evidence.bundle.summary.total_bytes,
        },
    }

    receipt_check = verify_ingest_receipt(receipt)

    assert receipt_check.to_dict() == {
        "ok": True,
        "mismatches": [],
        "computed": {
            "receipt_id": receipt["receipt_id"],
            "idempotency_key": evidence.idempotency_key,
        },
    }

    binding_check = verify_ingest_artifact_binding(
        receipt=receipt,
        bundle=evidence.bundle.to_dict(),
    )

    assert binding_check.to_dict() == {
        "ok": True,
        "mismatches": [],
        "computed": {
            "object_key": evidence.bundle.identity.object_key,
            "object_kind": evidence.bundle.identity.object_kind,
            "version_label": evidence.bundle.identity.version_label,
            "program": evidence.bundle.identity.program,
            "bundle_digest": evidence.bundle_digest,
            "fingerprint": evidence.fingerprint,
            "merkle_root": evidence.merkle_root,
            "idempotency_key": evidence.idempotency_key,
            "item_count": evidence.bundle.summary.item_count,
            "total_bytes": evidence.bundle.summary.total_bytes,
        },
    }


def test_keeps_local_modes_evidence_identical(
    tmp_path: Path,
) -> None:
    vector = next(
        item
        for item in VECTORS["cases"]
        if item["case_id"] == "json-v1"
    )
    material = _materialize_material(vector, tmp_path)

    hash_only = _execute_vector(
        vector,
        material,
        "hash_only",
    )
    merkle_only = _execute_vector(
        vector,
        material,
        "merkle_only",
    )

    assert hash_only.to_dict() == vector["expected"]["evidence"]
    assert merkle_only.to_dict() == hash_only.to_dict()


def test_locks_redacted_path_odd_leaf_and_zero_byte_file_set_semantics() -> None:
    vector = next(
        item
        for item in VECTORS["cases"]
        if item["case_id"] == "file-set-v1"
    )

    items = vector["expected"]["evidence"]["bundle"]["items"]

    assert len(items) == 3
    assert (
        vector["expected"]["evidence"]["bundle"]["merkle"]["leaf_count"]
        == 3
    )
    assert any(item["bytes"] == 0 for item in items)

    for item in items:
        assert "path_hash" in item
        assert "path_rel" not in item


def test_binds_explicit_ledger_plans_and_final_receipts_to_hedera_network(
    tmp_path: Path,
) -> None:
    vector = next(
        item
        for item in VECTORS["cases"]
        if item["case_id"] == "json-v1"
    )

    ledger = vector["input"]["ledger"]
    network = vector["expected"]["network"]
    material = _materialize_material(vector, tmp_path)
    evidence = _execute_vector(vector, material)

    assert evidence.to_dict() == vector["expected"]["evidence"]

    plan_base = {
        "mode": "register_and_anchor",
        "identity": vector["input"]["identity"],
        "material": material,
        "domain": ledger["domain"],
        "proof_date": ledger["proof_date"],
        **(
            {
                "issue_certificate":
                    ledger["issue_certificate"]
            }
            if isinstance(
                ledger.get("issue_certificate"),
                bool,
            )
            else {}
        ),
    }

    implicit_plan = plan_ingest(plan_base)
    testnet_plan = plan_ingest(
        {
            **plan_base,
            "hedera_network": "testnet",
        }
    )
    mainnet_plan = plan_ingest(
        {
            **plan_base,
            "hedera_network": "mainnet",
        }
    )

    assert implicit_plan.to_dict() == network["implicit_plan"]
    assert testnet_plan.to_dict() == network["testnet_plan"]
    assert mainnet_plan.to_dict() == network["mainnet_plan"]

    assert "hedera_network" not in implicit_plan.to_dict()
    assert testnet_plan.hedera_network == "testnet"
    assert mainnet_plan.hedera_network == "mainnet"

    assert testnet_plan.plan_id != mainnet_plan.plan_id
    assert implicit_plan.plan_id != testnet_plan.plan_id
    assert implicit_plan.plan_id != mainnet_plan.plan_id

    testnet_receipt = build_ingest_receipt_v1(
        mode="register_and_anchor",
        evidence=evidence,
        hedera_network="testnet",
        domain=str(ledger["domain"]),
        proof_date=str(ledger["proof_date"]),
        evidence_pointer=str(
            vector["input"]["evidence_pointer"]
        ),
        core=None,
    )

    mainnet_receipt = build_ingest_receipt_v1(
        mode="register_and_anchor",
        evidence=evidence,
        hedera_network="mainnet",
        domain=str(ledger["domain"]),
        proof_date=str(ledger["proof_date"]),
        evidence_pointer=str(
            vector["input"]["evidence_pointer"]
        ),
        core=None,
    )

    assert testnet_receipt == network["testnet_receipt"]
    assert mainnet_receipt == network["mainnet_receipt"]

    assert (
        testnet_receipt["evidence"]
        == mainnet_receipt["evidence"]
    )
    assert (
        testnet_receipt["receipt_id"]
        != mainnet_receipt["receipt_id"]
    )

    assert verify_ingest_receipt(
        testnet_receipt
    ).to_dict() == {
        "ok": True,
        "mismatches": [],
        "computed": {
            "receipt_id": testnet_receipt["receipt_id"],
            "idempotency_key": evidence.idempotency_key,
            "hedera_network": "testnet",
        },
    }

    assert verify_ingest_receipt(
        mainnet_receipt
    ).to_dict() == {
        "ok": True,
        "mismatches": [],
        "computed": {
            "receipt_id": mainnet_receipt["receipt_id"],
            "idempotency_key": evidence.idempotency_key,
            "hedera_network": "mainnet",
        },
    }

    tampered_network = dict(testnet_receipt)
    tampered_network["hedera_network"] = "mainnet"

    tampered_check = verify_ingest_receipt(
        tampered_network
    )

    assert tampered_check.ok is False
    assert any(
        item.field == "receipt_id"
        for item in tampered_check.mismatches
    )