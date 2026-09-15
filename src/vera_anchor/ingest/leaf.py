# ============================================================================
# File: vera_anchor/ingest/leaf.py
# Version: 1.0-hf-ingest-leaf-contract-v1 | Python port | 2026-09-09
# Purpose:
#   Canonical ingest leaf commitment shared by execution and verification.
# Notes:
#   - Pure and deterministic.
#   - Hedera network is intentionally excluded from content evidence.
# ============================================================================

from __future__ import annotations

from typing import Optional

from ..hashing.hash_factory import hash_json
from .types import IngestItemKind


def build_ingest_leaf_hash(
    *,
    item_kind: IngestItemKind,
    bytes_count: int,
    sha3_512: str,
    path_rel: Optional[str] = None,
    path_hash: Optional[str] = None,
    media_type: Optional[str] = None,
) -> str:
    value: dict[str, object] = {
        "item_kind": item_kind,
        "bytes": bytes_count,
        "sha3_512": sha3_512,
    }

    if path_rel:
        value["path_rel"] = path_rel
    if path_hash:
        value["path_hash"] = path_hash
    if media_type:
        value["media_type"] = media_type

    return hash_json(
        domain="va:ingest:leaf:v1",
        value=value,
        alg="sha3-512",
        encoding="hex_lower",
    ).digest


__all__ = ("build_ingest_leaf_hash",)