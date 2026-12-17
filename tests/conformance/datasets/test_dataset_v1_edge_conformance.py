# ============================================================================
# File: tests/conformance/datasets/test_dataset_v1_edge_conformance.py
# Version: 1.0.0-dataset-v1-edge-conformance | 2026-12-16
# Purpose:
#   Shared dataset v1 edge-case vectors. The vector file is byte-identical
#   in vera-anchor-js, vera-anchor-py, vera-anchor-verifier and
#   vera-anchor-verifier-py; the pinned SHA-256 keeps the copies in step.
# Notes:
#   - "sources" vectors are verifier-only and are skipped here.
# ============================================================================

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
from pathlib import Path
from typing import Any, Callable, Mapping

import pytest

from vera_anchor.datasets.types import AnchorInput, DatasetIdentity
from vera_anchor.datasets.validators import (
    parse_anchor_execute_request_v1,
    parse_anchor_submit_request_v1,
)
from vera_anchor.datasets.verifier import verify_dataset_bundle, verify_dataset_receipt
from vera_anchor.datasets.workflow import execute_anchor

VECTOR_SHA256 = "df3986b1636bd363746bd019c37296324885a25537c4021d51e6cfb06169de08"
RAW = (Path(__file__).resolve().parent / "v1" / "dataset-v1-edge-vectors.json").read_text(
    encoding="utf-8"
)
VECTORS = json.loads(RAW)
CASES = [case for case in VECTORS["cases"] if case["kind"] != "sources"]


def _verdict(fn: Callable[[], Any]) -> str:
    try:
        return "accept" if fn().ok else "reject"
    except Exception:
        return "reject"


def _identity(value: Mapping[str, Any]) -> DatasetIdentity:
    return DatasetIdentity(
        dataset_key=str(value["dataset_key"]),
        version_label=value.get("version_label"),
        program=value.get("program"),
    )


def _materialize(files: list[Mapping[str, Any]], root: Path) -> Path:
    for item in files:
        target = root.joinpath(*str(item["name"]).split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(base64.b64decode(item["content_base64"]))
    return root


def _execute(vector: Mapping[str, Any], root: Path):
    return asyncio.run(
        execute_anchor(
            AnchorInput(
                identity=_identity(vector["input"]["identity"]),
                root_dir=str(root),
                mode="hash_only",
            )
        )
    )


def test_vector_file_is_the_shared_copy() -> None:
    normalized = RAW.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")
    assert hashlib.sha256(normalized).hexdigest() == VECTOR_SHA256
    assert VECTORS["vector_schema"] == "vera.dataset.edge-conformance.v1"


@pytest.mark.parametrize("vector", CASES, ids=[case["case_id"] for case in CASES])
def test_edge_vector(vector: Mapping[str, Any], tmp_path: Path) -> None:
    kind = vector["kind"]
    expect = vector["expect"]

    if kind == "bundle":
        assert _verdict(lambda: verify_dataset_bundle(vector["bundle"])) == expect
        return

    if kind == "receipt":
        assert _verdict(lambda: verify_dataset_receipt(vector["receipt"])) == expect
        return

    if kind in ("execute_request", "submit_request"):
        parse = (
            parse_anchor_execute_request_v1
            if kind == "execute_request"
            else parse_anchor_submit_request_v1
        )
        if expect == "reject":
            with pytest.raises(Exception):
                parse(vector["body"])
            return
        parsed = parse(vector["body"])
        if "dataset_visibility" in vector["expected"]:
            assert (
                getattr(parsed, "dataset_visibility", None)
                == vector["expected"]["dataset_visibility"]
            )
        return

    if kind in ("scan", "execute"):
        root = _materialize(vector["input"]["files"], tmp_path)
        if expect == "reject":
            with pytest.raises(Exception) as info:
                _execute(vector, root)
            if vector.get("error_code"):
                assert getattr(info.value, "code", None) == vector["error_code"]
            return
        result = _execute(vector, root)
        actual = {
            "dataset_key": result.dataset_key,
            "dataset_fingerprint": result.dataset_fingerprint,
            "bundle_digest": result.bundle_digest,
            "merkle_root": result.merkle_root,
            "idempotency_key": result.idempotency_key,
            "path_order": [item.path_rel for item in result.bundle.files],
        }
        assert actual == vector["expected"]
        return

    pytest.fail(f"unknown vector kind {kind}")
