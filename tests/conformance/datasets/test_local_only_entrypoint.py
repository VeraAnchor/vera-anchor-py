"""Regression: execute_dataset_anchor_local_only with a DatasetIdentity dataclass.

execute_anchor parses its input like the JS SDK; the local-only entry point must hand it
something the parser accepts.
"""
from __future__ import annotations

import asyncio

from vera_anchor.datasets.remote import (
    ExecuteDatasetAnchorLocalOnlyInput,
    execute_dataset_anchor_local_only,
)
from vera_anchor.datasets.types import DatasetIdentity


def test_local_only_accepts_dataclass_identity(tmp_path):
    data = tmp_path / "data"
    (data / "sub").mkdir(parents=True)
    (data / "a.txt").write_text("a")
    (data / "sub" / "b.txt").write_text("b")

    result = asyncio.run(
        execute_dataset_anchor_local_only(
            ExecuteDatasetAnchorLocalOnlyInput(
                identity=DatasetIdentity(dataset_key="My Data Set"),
                root_dir=str(data),
            )
        )
    )

    bundle = result.local.evidence.bundle
    bundle = bundle.to_dict() if hasattr(bundle, "to_dict") else bundle
    assert bundle["dataset_identity"]["dataset_key"] == "my-data-set"
    assert [f["path_rel"] for f in bundle["files"]] == ["a.txt", "sub/b.txt"]
