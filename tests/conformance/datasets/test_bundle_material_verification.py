# tests/conformance/datasets/test_bundle_material_verification.py
# Purpose:
#   Local material verification from a bundle alone replays the bundle's own
#   identity and rules, exactly as the receipt path does. Synthetic files only.

from __future__ import annotations

import asyncio
import copy
import json
from pathlib import Path
from typing import Any

import pytest

from vera_anchor.datasets.errors import DatasetError
from vera_anchor.datasets.receipt import build_dataset_receipt_v1
from vera_anchor.datasets.types import AnchorInput, DatasetIdentity, DatasetRules
from vera_anchor.datasets.validators import DatasetValidationError
from vera_anchor.datasets.verifier import (
    DatasetVerifyResult,
    verify_dataset_material_against_receipt_or_bundle,
)
from vera_anchor.datasets.workflow import execute_anchor

IDENTITY = DatasetIdentity(dataset_key="bundle-only", version_label="v1", program="sdk-test")

RULES: dict[str, DatasetRules | None] = {
    "no_rules": None,
    "explicit_defaults": DatasetRules(follow_symlinks=False, redact_paths=False),
    "exclude_globs": DatasetRules(exclude_globs=("skip/**",)),
    "include_globs": DatasetRules(include_globs=("sub", "sub/**")),
    "allowed_suffixes": DatasetRules(allowed_suffixes=(".txt",)),
    "redact_paths": DatasetRules(redact_paths=True),
    "follow_symlinks": DatasetRules(follow_symlinks=True),
    "empty_exclude": DatasetRules(exclude_globs=()),
    "exclude_and_redact": DatasetRules(exclude_globs=("skip/**",), redact_paths=True),
}

# Rule sets that leave skip/d.log out of the evidence.
EXCLUDING = ("exclude_globs", "include_globs", "allowed_suffixes", "exclude_and_redact")

LOCAL_FIELDS = {"local.bundle_digest", "local.dataset_fingerprint", "local.merkle_root"}


@pytest.fixture
def root(tmp_path: Path) -> Path:
    base = tmp_path / "material"
    (base / "sub").mkdir(parents=True)
    (base / "skip").mkdir()
    (base / "a.txt").write_bytes(b"alpha\n")
    (base / "sub" / "b.csv").write_bytes(b"1,2\n")
    (base / "sub" / "c.txt").write_bytes(b"gamma\n")
    (base / "skip" / "d.log").write_bytes(b"noise\n")
    return base


def _evidence(
    root: Path,
    rules: DatasetRules | None,
    identity: DatasetIdentity = IDENTITY,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Return (bundle, receipt) as they look after a JSON round trip."""
    result = asyncio.run(
        execute_anchor(
            AnchorInput(mode="hash_only", identity=identity, root_dir=str(root), rules=rules)
        )
    )
    receipt = build_dataset_receipt_v1(mode="hash_only", evidence=result)
    return json.loads(json.dumps(result.bundle.to_dict())), json.loads(json.dumps(receipt))


def _verify(root: Path, **artifacts: Any) -> DatasetVerifyResult:
    return asyncio.run(
        verify_dataset_material_against_receipt_or_bundle(root_dir=str(root), **artifacts)
    )


def _fields(result: DatasetVerifyResult) -> set[str]:
    return {item.field for item in result.mismatches}


@pytest.mark.parametrize("name", RULES)
def test_unchanged_material_verifies_from_bundle_alone(root: Path, name: str) -> None:
    if name == "follow_symlinks":
        (root / "link.txt").symlink_to("a.txt")
    bundle, receipt = _evidence(root, RULES[name])

    from_bundle = _verify(root, bundle=bundle)

    assert from_bundle.mismatches == ()
    assert from_bundle.ok is True
    # The bundle path recomputes the same evidence as the receipt path.
    from_receipt = _verify(root, receipt=receipt)
    assert from_receipt.ok is True
    assert from_bundle.computed == from_receipt.computed
    assert from_bundle.computed is not None
    for key in ("bundle_digest", "dataset_fingerprint", "merkle_root", "idempotency_key"):
        assert from_bundle.computed[f"local_{key}"] == receipt["evidence"][key]


def test_identity_without_optional_fields_verifies(root: Path) -> None:
    bundle, _ = _evidence(root, None, DatasetIdentity(dataset_key="bundle-only"))
    assert set(bundle["dataset_identity"]) == {"dataset_key"}
    assert _verify(root, bundle=bundle).ok is True


@pytest.mark.parametrize("name", RULES)
def test_changed_included_file_is_reported(root: Path, name: str) -> None:
    bundle, _ = _evidence(root, RULES[name])
    (root / "sub" / "c.txt").write_bytes(b"GAMMA\n")

    result = _verify(root, bundle=bundle)

    assert result.ok is False
    assert _fields(result) == LOCAL_FIELDS


@pytest.mark.parametrize("name", RULES)
def test_added_included_file_is_reported(root: Path, name: str) -> None:
    bundle, _ = _evidence(root, RULES[name])
    (root / "sub" / "new.txt").write_bytes(b"new\n")

    result = _verify(root, bundle=bundle)

    assert result.ok is False
    assert _fields(result) == LOCAL_FIELDS


@pytest.mark.parametrize("name", RULES)
def test_file_outside_declared_scope_matches_receipt_path(root: Path, name: str) -> None:
    bundle, receipt = _evidence(root, RULES[name])
    (root / "skip" / "d.log").write_bytes(b"changed\n")

    expected = name in EXCLUDING
    assert _verify(root, bundle=bundle).ok is expected
    assert _verify(root, receipt=receipt).ok is expected


@pytest.mark.parametrize(
    "change",
    [
        {"exclude_globs": ["sub/**"]},
        {"exclude_globs": []},
        {"include_globs": ["a.txt"]},
        {"allowed_suffixes": [".csv"]},
    ],
    ids=["other_exclude", "no_exclude", "include", "suffix"],
)
def test_rules_that_select_other_files_are_reported(root: Path, change: dict[str, Any]) -> None:
    bundle, receipt = _evidence(root, RULES["exclude_globs"])
    edited = copy.deepcopy(bundle)
    edited["rules"].update(change)

    result = _verify(root, bundle=edited)
    assert result.ok is False
    assert _fields(result) == LOCAL_FIELDS

    # A receipt keeps precedence and the conflicting bundle stays a mismatch.
    conflict = _verify(root, receipt=receipt, bundle=edited)
    assert conflict.ok is False
    assert _fields(conflict) == {"local.bundle_digest", "local.dataset_fingerprint"}


def test_rules_that_select_the_same_files_still_change_the_digest(root: Path) -> None:
    # Without symlinks this edit selects the same files, so the edited bundle is
    # self-consistent. It is a different bundle: its digest changes, and a receipt
    # for the original reports the conflict.
    bundle, receipt = _evidence(root, RULES["exclude_globs"])
    edited = copy.deepcopy(bundle)
    edited["rules"]["follow_symlinks"] = True

    alone = _verify(root, bundle=edited)
    assert alone.ok is True
    assert alone.computed is not None
    assert alone.computed["local_bundle_digest"] != receipt["evidence"]["bundle_digest"]

    conflict = _verify(root, receipt=receipt, bundle=edited)
    assert conflict.ok is False
    assert _fields(conflict) == {"local.bundle_digest", "local.dataset_fingerprint"}


def test_rules_that_select_nothing_raise(root: Path) -> None:
    bundle, _ = _evidence(root, RULES["exclude_globs"])
    bundle["rules"]["allowed_suffixes"] = [".log"]
    with pytest.raises(DatasetError, match="no_files_found"):
        _verify(root, bundle=bundle)


def test_identity_conflict_between_receipt_and_bundle_is_reported(root: Path) -> None:
    _, receipt = _evidence(root, None)
    other, _ = _evidence(root, None, DatasetIdentity(dataset_key="other-key"))

    assert _verify(root, bundle=other).ok is True
    result = _verify(root, receipt=receipt, bundle=other)

    assert result.ok is False
    assert _fields(result) == {"local.bundle_digest", "local.dataset_fingerprint"}


def test_tampered_bundle_leaf_is_reported(root: Path) -> None:
    bundle, _ = _evidence(root, RULES["exclude_globs"])
    bundle["files"][0]["sha3_512"] = "0" * 128

    result = _verify(root, bundle=bundle)

    assert result.ok is False
    assert "files[0].leaf_hash" in _fields(result)
    assert LOCAL_FIELDS <= _fields(result)


@pytest.mark.parametrize(
    ("section", "value", "error"),
    [
        ("dataset_identity", None, "identity_invalid"),
        ("dataset_identity", {"dataset_key": ""}, "dataset_key_invalid"),
        ("rules", None, "bundle_rules_invalid"),
        ("rules", {"unexpected": True}, "rules_unknown_key"),
    ],
)
def test_malformed_bundle_is_rejected(root: Path, section: str, value: Any, error: str) -> None:
    bundle, _ = _evidence(root, None)
    bundle[section] = value
    with pytest.raises(DatasetValidationError, match=error):
        _verify(root, bundle=bundle)


def test_string_rule_flag_is_rejected(root: Path) -> None:
    bundle, _ = _evidence(root, RULES["redact_paths"])
    bundle["rules"]["redact_paths"] = "true"
    with pytest.raises(DatasetValidationError, match="redact_paths_invalid_boolean"):
        _verify(root, bundle=bundle)


def test_redacted_result_exposes_no_paths(root: Path) -> None:
    bundle, _ = _evidence(root, RULES["exclude_and_redact"])
    (root / "sub" / "c.txt").write_bytes(b"GAMMA\n")

    result = _verify(root, bundle=bundle)

    assert result.ok is False
    text = json.dumps([bundle, result.to_dict()])
    for private in (str(root), "a.txt", "b.csv", "c.txt", "d.log"):
        assert private not in text


def test_verification_does_not_modify_the_bundle(root: Path) -> None:
    bundle, _ = _evidence(root, RULES["exclude_and_redact"])
    before = copy.deepcopy(bundle)
    assert _verify(root, bundle=bundle).ok is True
    assert bundle == before
