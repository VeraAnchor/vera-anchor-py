# ============================================================================
# File: tests/conformance/ingest/test_file_set_ordering.py
# Version: 1.0.0-ingest-file-set-utf16-ordering | 2026-12-28
# Purpose:
#   Regression coverage for Ingest file-set item ordering (deterministic_sort_v1).
# Notes:
#   - The rule is ascending UTF-16 code units of path_rel, as the JS SDK, the
#     verifiers and the server apply it. It differs from Python's default
#     code point order when a U+E000..U+FFFF character meets a non-BMP one.
#   - Expected values in v1/ingest-v1-ordering-vectors.json are JS SDK v0.3.0
#     outputs for the same bytes. They are not produced by this SDK.
#   - Expected order is asserted from literals and from an arithmetic UTF-16
#     comparison written here, not from the production sort key.
# ============================================================================

from __future__ import annotations

import base64
import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from vera_anchor.ingest.execute import execute_ingest
from vera_anchor.ingest.verifier import (
    verify_ingest_bundle,
    verify_ingest_file_set_against_receipt_or_bundle,
)


VECTOR_FILE = Path(__file__).resolve().parent / "v1" / "ingest-v1-ordering-vectors.json"
VECTORS = json.loads(VECTOR_FILE.read_text(encoding="utf-8"))
CASES = VECTORS["cases"]

FULLWIDTH_TILDE = "\uff5e"  # U+FF5E, UTF-16 unit FF5E
GRINNING_FACE = "\U0001f600"  # U+1F600, UTF-16 units D83D DE00


def _utf16_units(value: str) -> list[int]:
    units: list[int] = []
    for char in value:
        code_point = ord(char)
        if code_point < 0x10000:
            units.append(code_point)
        else:
            offset = code_point - 0x10000
            units.append(0xD800 + (offset >> 10))
            units.append(0xDC00 + (offset & 0x3FF))
    return units


def _is_strictly_ascending_utf16(paths: list[str]) -> bool:
    return all(
        _utf16_units(prev) < _utf16_units(cur)
        for prev, cur in zip(paths, paths[1:])
    )


def _write_files(root: Path, files: list[Mapping[str, Any]]) -> None:
    root.mkdir(parents=True, exist_ok=False)
    for file in files:
        target = root.joinpath(*str(file["path_rel"]).split("/"))
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(base64.b64decode(file["content_base64"], validate=True))


def _execute_case(vector: Mapping[str, Any], root: Path):
    material = vector["input"]["material"]
    _write_files(root, material["files"])
    return execute_ingest(
        {
            "mode": "hash_only",
            "identity": vector["input"]["identity"],
            "material": {
                "kind": "file_set",
                "root_dir": str(root),
                "rules": material["rules"],
            },
        }
    )


def test_locks_ordering_vector_set() -> None:
    assert VECTORS["vector_schema"] == "vera.ingest.conformance.ordering.v1"
    assert VECTORS["ordering"] == "deterministic_sort_v1"
    assert [vector["case_id"] for vector in CASES] == [
        "ascii",
        "bmp-low",
        "bmp-high-only",
        "non-bmp-only",
        "mixed",
        "mixed-dirs",
        "mixed-redacted",
        "mixed-dirs-redacted",
    ]
    assert [
        vector["case_id"]
        for vector in CASES
        if vector["code_point_order_differs"]
    ] == ["mixed", "mixed-dirs"]

    assert next(
        vector for vector in CASES if vector["case_id"] == "mixed"
    )["expected"]["path_order"] == [
        "a.txt",
        "\u4e2d.txt",
        "\U00010000.txt",
        "\U0001f600.txt",
        "\ufb01.txt",
        "\uff5e.txt",
    ]
    assert next(
        vector for vector in CASES if vector["case_id"] == "mixed-dirs"
    )["expected"]["path_order"] == [
        "a.txt",
        "\U0001f600/inner.txt",
        "\uff5e/inner.txt",
    ]

    for vector in CASES:
        path_order = vector["expected"].get("path_order")
        if path_order is None:
            continue
        assert _is_strictly_ascending_utf16(path_order)
        # The two affected cases, and only those, separate the two orders.
        assert (sorted(path_order) != path_order) is vector["code_point_order_differs"]


@pytest.mark.parametrize(
    "vector",
    CASES,
    ids=[vector["case_id"] for vector in CASES],
)
def test_matches_js_reference_file_set_evidence(
    vector: Mapping[str, Any],
    tmp_path: Path,
) -> None:
    root = tmp_path / str(vector["case_id"])
    evidence = _execute_case(vector, root)
    actual = evidence.to_dict()
    expected = vector["expected"]["evidence"]

    if "path_order" in vector["expected"]:
        assert [
            item["path_rel"] for item in actual["bundle"]["items"]
        ] == vector["expected"]["path_order"]

    assert [
        item["leaf_hash"] for item in actual["bundle"]["items"]
    ] == [
        item["leaf_hash"] for item in expected["bundle"]["items"]
    ]
    assert actual["merkle_root"] == expected["merkle_root"]
    assert actual["bundle_digest"] == expected["bundle_digest"]
    assert actual["fingerprint"] == expected["fingerprint"]
    assert actual["idempotency_key"] == expected["idempotency_key"]
    assert actual == expected

    assert verify_ingest_bundle(actual["bundle"]).ok is True

    # The reference bundle re-derives from the same files.
    against_files = verify_ingest_file_set_against_receipt_or_bundle(
        root_dir=str(root),
        bundle=expected["bundle"],
    )
    assert against_files.to_dict()["mismatches"] == []
    assert against_files.ok is True


def test_orders_u1f600_before_uff5e(tmp_path: Path) -> None:
    # Same pair as the server's bundle strictness test: [U+1F600, U+FF5E] is
    # accepted, [U+FF5E, U+1F600] is rejected with items_path_order_invalid.
    tilde_name = f"{FULLWIDTH_TILDE}.txt"
    face_name = f"{GRINNING_FACE}.txt"

    # Code point order is the reverse of the required order for this pair.
    assert sorted([face_name, tilde_name]) == [tilde_name, face_name]
    assert _utf16_units(face_name)[0] == 0xD83D
    assert _utf16_units(tilde_name)[0] == 0xFF5E

    root = tmp_path / "pair"
    root.mkdir()
    (root / tilde_name).write_bytes(b"a\n")
    (root / face_name).write_bytes(b"b\n")

    evidence = execute_ingest(
        {
            "mode": "hash_only",
            "identity": {
                "object_key": "conformance.ingest.ordering.pair.v1",
                "object_kind": "file_set",
            },
            "material": {"kind": "file_set", "root_dir": str(root)},
        }
    ).to_dict()

    assert [
        item["path_rel"] for item in evidence["bundle"]["items"]
    ] == [face_name, tilde_name]
    assert evidence["bundle"]["rules"]["ordering"] == "deterministic_sort_v1"
    assert verify_ingest_bundle(evidence["bundle"]).ok is True
