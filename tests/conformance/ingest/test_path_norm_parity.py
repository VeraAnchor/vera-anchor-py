# ============================================================================
# File: tests/conformance/ingest/test_path_norm_parity.py
# Version: 1.0.0-ingest-path-normalization-parity | 2026-09-09
# Purpose:
#   Regression coverage for Python SDK Ingest path normalization parity.
# Notes:
#   - Locks the backend-compatible relative-path normalization contract.
#   - Parent escapes, absolute paths, drive paths, and control chars fail closed.
# ============================================================================

from __future__ import annotations

import pytest

from vera_anchor.ingest.errors import IngestValidationError
from vera_anchor.ingest.path_norm import normalize_rel_path


@pytest.mark.parametrize(
    ("input_value", "expected"),
    [
        ("foo/bar.txt", "foo/bar.txt"),
        ("./foo/bar.txt", "foo/bar.txt"),
        (".\\foo\\bar.txt", "foo/bar.txt"),
        ("foo\\bar.txt", "foo/bar.txt"),
        ("foo//bar.txt", "foo/bar.txt"),
        ("foo/./bar.txt", "foo/bar.txt"),
        ("foo/nested/../bar.txt", "foo/bar.txt"),
    ],
)
def test_normalizes_portable_relative_path_spellings(
    input_value: str,
    expected: str,
) -> None:
    assert normalize_rel_path(input_value) == expected


@pytest.mark.parametrize(
    "input_value",
    [
        "",
        "   ",
        "/absolute/path.txt",
        "\\absolute\\path.txt",
        "\\\\server\\share\\file.txt",
        "C:\\temp\\file.txt",
        "D:/temp/file.txt",
        "../outside.txt",
        "foo/../../outside.txt",
        "foo/\x00bar.txt",
        "foo/\x1fbar.txt",
        "foo/\x7fbar.txt",
    ],
)
def test_rejects_unsafe_or_non_relative_paths(input_value: str) -> None:
    with pytest.raises(IngestValidationError) as exc_info:
        normalize_rel_path(input_value)

    assert exc_info.value.code == "PATH_INVALID"