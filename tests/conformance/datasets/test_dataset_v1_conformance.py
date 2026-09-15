# ============================================================================
# File: tests/conformance/datasets/test_dataset_v1_conformance.py
# Version: 1.0.0-dataset-v1-golden-conformance | 2026-09-08
# Purpose:
#   Golden-vector conformance for the Dataset v1 deterministic contract.
# Notes:
#   - Uses real production scan/hash/Merkle/bundle/receipt implementations.
#   - No hashing/canonicalization logic is duplicated in this test.
#   - Vector SHA-256 is distribution integrity only, not Dataset evidence.
#   - Distribution hashing canonicalizes text line endings to LF so the same
#     vector set has one digest across Windows, macOS, and Linux checkouts.
# ============================================================================

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from vera_anchor.datasets.receipt import build_dataset_receipt_v1
from vera_anchor.datasets.types import AnchorInput, DatasetIdentity, DatasetRules
from vera_anchor.datasets.verifier import verify_dataset_bundle, verify_dataset_receipt
from vera_anchor.datasets.workflow import execute_anchor, plan_anchor


VECTOR_DIR = Path(__file__).resolve().parent / "v1"


def _read_utf8(file_name: str) -> str:
    return (VECTOR_DIR / file_name).read_text(encoding="utf-8")


def _normalize_vector_text(raw: str) -> str:
    return raw.replace("\r\n", "\n").replace("\r", "\n")


def _vector_sha256(raw: str) -> str:
    normalized = _normalize_vector_text(raw).encode("utf-8")
    return hashlib.sha256(normalized).hexdigest()


VECTOR_RAW = _read_utf8("dataset-v1-vectors.json")
MANIFEST = json.loads(_read_utf8("manifest.json"))
VECTORS = json.loads(VECTOR_RAW)


def _identity_from_vector(value: Mapping[str, Any]) -> DatasetIdentity:
    return DatasetIdentity(
        dataset_key=str(value["dataset_key"]),
        version_label=(
            None
            if value.get("version_label") is None
            else str(value["version_label"])
        ),
        program=None if value.get("program") is None else str(value["program"]),
    )


def _rules_from_vector(value: Mapping[str, Any] | None) -> DatasetRules | None:
    if value is None:
        return None

    return DatasetRules(
        include_globs=(
            tuple(str(item) for item in value["include_globs"])
            if value.get("include_globs") is not None
            else None
        ),
        exclude_globs=(
            tuple(str(item) for item in value["exclude_globs"])
            if value.get("exclude_globs") is not None
            else None
        ),
        allowed_suffixes=(
            tuple(str(item) for item in value["allowed_suffixes"])
            if value.get("allowed_suffixes") is not None
            else None
        ),
        max_files=(
            int(value["max_files"])
            if value.get("max_files") is not None
            else None
        ),
        max_total_bytes=(
            int(value["max_total_bytes"])
            if value.get("max_total_bytes") is not None
            else None
        ),
        max_single_file_bytes=(
            int(value["max_single_file_bytes"])
            if value.get("max_single_file_bytes") is not None
            else None
        ),
        follow_symlinks=(
            bool(value["follow_symlinks"])
            if value.get("follow_symlinks") is not None
            else None
        ),
        redact_paths=(
            bool(value["redact_paths"])
            if value.get("redact_paths") is not None
            else None
        ),
    )


def _materialize_vector(vector: Mapping[str, Any], tmp_path: Path) -> Path:
    root = tmp_path / str(vector["case_id"])
    root.mkdir(parents=True, exist_ok=False)

    for file in vector["input"]["files"]:
        target = root.joinpath(*str(file["path_rel"]).split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(base64.b64decode(file["content_base64"], validate=True))

    return root


def _execute_vector(vector: Mapping[str, Any], root: Path):
    identity = _identity_from_vector(vector["input"]["identity"])
    rules = _rules_from_vector(vector["input"].get("rules"))

    return asyncio.run(
        execute_anchor(
            AnchorInput(
                identity=identity,
                root_dir=str(root),
                rules=rules,
                mode="hash_only",
            )
        )
    )


def test_locks_vector_distribution_manifest() -> None:
    assert MANIFEST["manifest_schema"] == "vera.dataset.conformance.manifest.v1"
    assert MANIFEST["vector_schema"] == "vera.dataset.conformance.v1"
    assert VECTORS["vector_schema"] == MANIFEST["vector_schema"]
    assert MANIFEST["vector_file"] == "dataset-v1-vectors.json"
    assert _vector_sha256(VECTOR_RAW) == MANIFEST["vector_sha256"]
    assert [vector["case_id"] for vector in VECTORS["cases"]] == MANIFEST["cases"]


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
def test_matches_frozen_dataset_v1_content_evidence(
    vector: Mapping[str, Any],
    tmp_path: Path,
) -> None:
    root = _materialize_vector(vector, tmp_path)
    actual = _execute_vector(vector, root)

    assert actual.to_dict() == vector["expected"]["evidence"]

    receipt = build_dataset_receipt_v1(
        mode="hash_only",
        evidence=actual,
        evidence_pointer=str(vector["input"]["evidence_pointer"]),
        core=None,
    )

    assert receipt == vector["expected"]["hash_only_receipt"]

    bundle_check = verify_dataset_bundle(actual.bundle.to_dict())
    assert bundle_check.to_dict() == {
        "ok": True,
        "mismatches": [],
        "computed": {
            "bundle_digest": actual.bundle_digest,
            "dataset_fingerprint": actual.dataset_fingerprint,
            "merkle_root": actual.merkle_root,
            "idempotency_key": actual.idempotency_key,
            "file_count": actual.bundle.summary.file_count,
            "total_bytes": actual.bundle.summary.total_bytes,
        },
    }

    receipt_check = verify_dataset_receipt(receipt)
    assert receipt_check.to_dict() == {
        "ok": True,
        "mismatches": [],
        "computed": {
            "receipt_id": receipt["receipt_id"],
            "idempotency_key": actual.idempotency_key,
        },
    }


def test_binds_ledger_plans_and_receipts_to_network_without_changing_content(
    tmp_path: Path,
) -> None:
    vector = next(
        item for item in VECTORS["cases"] if item["case_id"] == "basic-v1"
    )
    network = vector["expected"]["network"]
    root = _materialize_vector(vector, tmp_path)
    evidence = _execute_vector(vector, root)

    assert evidence.to_dict() == vector["expected"]["evidence"]

    implicit_plan = plan_anchor(
        {
            "mode": "register_and_anchor",
            "identity": vector["input"]["identity"],
        }
    )
    testnet_plan = plan_anchor(
        {
            "mode": "register_and_anchor",
            "identity": vector["input"]["identity"],
            "hedera_network": "testnet",
        }
    )
    mainnet_plan = plan_anchor(
        {
            "mode": "register_and_anchor",
            "identity": vector["input"]["identity"],
            "hedera_network": "mainnet",
        }
    )

    assert implicit_plan.plan_id == network["implicit_plan_id"]
    assert "hedera_network" not in implicit_plan.to_dict()
    assert testnet_plan.plan_id == network["testnet_plan_id"]
    assert testnet_plan.hedera_network == "testnet"
    assert mainnet_plan.plan_id == network["mainnet_plan_id"]
    assert mainnet_plan.hedera_network == "mainnet"
    assert testnet_plan.plan_id != mainnet_plan.plan_id

    testnet_receipt = build_dataset_receipt_v1(
        mode="register_and_anchor",
        evidence=evidence,
        hedera_network="testnet",
        evidence_pointer=str(vector["input"]["evidence_pointer"]),
        core=None,
    )
    mainnet_receipt = build_dataset_receipt_v1(
        mode="register_and_anchor",
        evidence=evidence,
        hedera_network="mainnet",
        evidence_pointer=str(vector["input"]["evidence_pointer"]),
        core=None,
    )

    assert testnet_receipt == network["testnet_receipt"]
    assert mainnet_receipt == network["mainnet_receipt"]
    assert testnet_receipt["receipt_id"] != mainnet_receipt["receipt_id"]
    assert verify_dataset_receipt(testnet_receipt).ok is True
    assert verify_dataset_receipt(mainnet_receipt).ok is True

    tampered_network = dict(testnet_receipt)
    tampered_network["hedera_network"] = "mainnet"
    tampered_check = verify_dataset_receipt(tampered_network)

    assert tampered_check.ok is False
    assert [item.field for item in tampered_check.mismatches] == ["receipt_id"]
