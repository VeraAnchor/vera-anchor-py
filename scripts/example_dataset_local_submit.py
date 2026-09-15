# ============================================================================
# File: scripts/example_dataset_local_submit.py
# Purpose:
#   E2E smoke test for local -> HF dataset submit in the Python port.
# Notes:
#   - Mirrors the finalized JS dataset submit smoke behavior.
#   - Requires an explicit Hedera network for the remote anchor operation.
#   - Verifies the network-bound plan before submission.
#   - Asserts local/remote content identity remains identical.
#   - Asserts remote receipt/Core network identity matches the requested network.
#   - Writes local/remote artifacts to per-run and latest output directories.
# ============================================================================

from __future__ import annotations

import asyncio
import json
import os
import re
import shutil
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, cast

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from vera_anchor.auth import HfLocalAuth
from vera_anchor.client import HfLocalClientConfig
from vera_anchor.datasets.remote import (
    ExecuteDatasetAnchorLocalThenSubmitInput,
    execute_dataset_anchor_local_then_submit,
    plan_dataset_anchor_remote,
)
from vera_anchor.datasets.types import DatasetIdentity, HederaNetwork
from vera_anchor.datasets.workflow import ExecuteAnchorHooks


HF_BASE_URL = os.getenv("HF_BASE_URL", "https://hfapi.veraanchor.com").strip()
HF_API_KEY = os.getenv("HF_API_KEY", "").strip()

TEST_ROOT_DIR = os.getenv("TEST_ROOT_DIR", "").strip()
HF_ORG_ID = os.getenv("HF_ORG_ID", "").strip()
TEST_PROGRAM = os.getenv("TEST_PROGRAM", "program").strip()
TEST_DATASET_NAME = os.getenv("TEST_DATASET_NAME", "hf_local_test_dataset_001").strip()

TEST_DATASET_KEY = os.getenv(
    "TEST_DATASET_KEY",
    f"{HF_ORG_ID}.{TEST_PROGRAM}.{TEST_DATASET_NAME}",
).strip()
TEST_VERSION_LABEL = os.getenv("TEST_VERSION_LABEL", "v1").strip()
TEST_HEDERA_NETWORK = os.getenv("TEST_HEDERA_NETWORK", "").strip()
TEST_DISPLAY_NAME = os.getenv("TEST_DISPLAY_NAME", "HF local submit dataset test").strip()
TEST_EVIDENCE_POINTER = os.getenv("TEST_EVIDENCE_POINTER", "").strip()
TEST_ISSUE_CERTIFICATE = os.getenv("TEST_ISSUE_CERTIFICATE", "").strip()


if not HF_API_KEY:
    raise RuntimeError("Missing HF_API_KEY")

if not TEST_ROOT_DIR:
    raise RuntimeError("Missing TEST_ROOT_DIR")

if not TEST_EVIDENCE_POINTER:
    raise RuntimeError("Missing TEST_EVIDENCE_POINTER")

if not HF_ORG_ID and "." not in TEST_DATASET_KEY:
    raise RuntimeError("Missing HF_ORG_ID (or set TEST_DATASET_KEY directly)")


def timestamp_for_dir() -> str:
    return datetime.now(timezone.utc).isoformat().replace(":", "-").replace(".", "-")


def safe_segment(value: Any, fallback: str) -> str:
    s = str(value or "").strip()
    if not s:
        return fallback
    return re.sub(r"[^A-Za-z0-9._-]+", "_", s)[:80] or fallback


def to_jsonable(value: Any) -> Any:
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return to_jsonable(value.to_dict())

    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}

    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]

    return value


def write_json(file_path: Path, value: Any) -> None:
    file_path.write_text(
        json.dumps(to_jsonable(value), indent=2),
        encoding="utf-8",
    )


def parse_optional_boolean_env(value: str) -> bool | None:
    s = str(value or "").strip().lower()
    if not s:
        return None
    if s == "true":
        return True
    if s == "false":
        return False
    raise RuntimeError("TEST_ISSUE_CERTIFICATE must be true, false, or empty")


def parse_required_hedera_network(value: str) -> HederaNetwork:
    network = str(value or "").strip().lower()
    if not network:
        raise RuntimeError("Missing TEST_HEDERA_NETWORK (expected testnet or mainnet)")
    if network not in ("testnet", "mainnet"):
        raise RuntimeError("TEST_HEDERA_NETWORK must be testnet or mainnet")
    return cast(HederaNetwork, network)


def assert_equal(label: str, expected: Any, actual: Any) -> None:
    if expected != actual:
        raise RuntimeError(
            f"{label} mismatch: expected {expected!r}, got {actual!r}"
        )


def nested_get(value: Any, *keys: str) -> Any:
    current = value
    for key in keys:
        if not isinstance(current, Mapping):
            return None
        current = current.get(key)
    return current


def assert_network_identity(
    expected_network: HederaNetwork,
    remote: Mapping[str, Any],
) -> None:
    required = [
        ("remote.hedera_network", remote.get("hedera_network")),
        (
            "remote.receipt.hedera_network",
            nested_get(remote, "receipt", "hedera_network"),
        ),
        (
            "remote.core.dataset.hedera_network",
            nested_get(remote, "core", "dataset", "hedera_network"),
        ),
        (
            "remote.core.version.hedera_network",
            nested_get(remote, "core", "version", "hedera_network"),
        ),
    ]

    for label, value in required:
        if value is None or not str(value).strip():
            raise RuntimeError(
                f"{label} missing for explicit {expected_network} submit"
            )

        assert_equal(
            label,
            expected_network,
            str(value).strip().lower(),
        )

    published_network = nested_get(
        remote,
        "core",
        "published",
        "hedera_network",
    )

    if published_network is not None and str(published_network).strip():
        assert_equal(
            "remote.core.published.hedera_network",
            expected_network,
            str(published_network).strip().lower(),
        )


def prepare_run_output(base_dir: Path, label: str) -> tuple[Path, Path]:
    run_dir = base_dir / f"{timestamp_for_dir()}-{label}"
    latest_dir = base_dir / "latest"

    run_dir.mkdir(parents=True, exist_ok=True)

    if latest_dir.exists():
        shutil.rmtree(latest_dir)

    latest_dir.mkdir(parents=True, exist_ok=True)
    return run_dir, latest_dir


async def main() -> None:
    hedera_network = parse_required_hedera_network(TEST_HEDERA_NETWORK)
    issue_certificate = parse_optional_boolean_env(TEST_ISSUE_CERTIFICATE)

    output_base_dir = Path("./vera_anchor_dataset_receipts")
    output_label = safe_segment(
        f"{TEST_DATASET_KEY}-{hedera_network}",
        "dataset",
    )
    run_dir, latest_dir = prepare_run_output(output_base_dir, output_label)

    run_meta = {
        "output_dir": str(run_dir),
        "latest_dir": str(latest_dir),
        "hedera_network": hedera_network,
    }

    config = HfLocalClientConfig(
        base_url=HF_BASE_URL,
        auth=HfLocalAuth(apiKey=HF_API_KEY),
    )

    identity = DatasetIdentity(
        dataset_key=TEST_DATASET_KEY,
        program=TEST_PROGRAM,
        version_label=TEST_VERSION_LABEL,
    )

    print("\n[1] Planning network-bound dataset anchor...\n")

    plan_request: dict[str, Any] = {
        "mode": "register_and_anchor",
        "identity": identity.to_dict(),
        "hedera_network": hedera_network,
    }

    if isinstance(issue_certificate, bool):
        plan_request["issue_certificate"] = issue_certificate

    plan = await plan_dataset_anchor_remote(config, plan_request)

    assert_equal(
        "plan.hedera_network",
        hedera_network,
        plan.get("hedera_network"),
    )

    print("[plan summary]")
    print(
        json.dumps(
            {
                "dataset_key": plan.get("dataset_key"),
                "hedera_network": plan.get("hedera_network"),
                "plan_id": plan.get("plan_id"),
                "steps": plan.get("steps"),
            },
            indent=2,
        )
    )

    print("\n[2] Running local -> HF dataset submit flow...\n")

    result = await execute_dataset_anchor_local_then_submit(
        config,
        ExecuteDatasetAnchorLocalThenSubmitInput(
            identity=identity,
            hedera_network=hedera_network,
            root_dir=TEST_ROOT_DIR,
            display_name=TEST_DISPLAY_NAME,
            metadata={
                "source": "hf-local-package",
                "dataset_key": TEST_DATASET_KEY,
                "program": TEST_PROGRAM,
                "version_label": TEST_VERSION_LABEL,
                "test_source": "dataset-local-submit-example",
            },
            evidence_pointer=TEST_EVIDENCE_POINTER,
            publish_visibility="unlisted",
            set_active=True,
            **(
                {"issue_certificate": issue_certificate}
                if isinstance(issue_certificate, bool)
                else {}
            ),
            hooks=ExecuteAnchorHooks(
                on_scan_progress=lambda p: (
                    print(
                        "[scan:dir]",
                        p.get("rel", "."),
                        p.get("files_seen", 0),
                        p.get("total_bytes_seen", 0),
                    )
                    if p.get("event") == "dir"
                    else None
                ),
                on_hash_progress=lambda p: (
                    print(
                        "[hash:file_done]",
                        p.get("path_rel"),
                        p.get("bytes"),
                        p.get("sha3_512_prefix"),
                    )
                    if p.get("event") == "file_done"
                    else None
                ),
            ),
        ),
    )

    local_evidence = result.local.evidence
    local_receipt = result.local.receipt
    remote = result.remote

    local_receipt_json = dict(local_receipt)
    local_evidence_json = to_jsonable(local_evidence)
    remote_receipt_json = dict(remote["receipt"])
    remote_evidence = remote.get("evidence") or {}
    remote_bundle_json = remote_evidence.get("bundle")
    remote_payload_json = to_jsonable(remote)

    if local_receipt_json.get("hedera_network") is not None:
        raise RuntimeError(
            "Local hash-only receipt unexpectedly contains hedera_network"
        )

    assert_equal(
        "dataset_fingerprint",
        local_evidence.dataset_fingerprint,
        remote_evidence.get("dataset_fingerprint"),
    )
    assert_equal(
        "bundle_digest",
        local_evidence.bundle_digest,
        remote_evidence.get("bundle_digest"),
    )
    assert_equal(
        "merkle_root",
        local_evidence.merkle_root,
        remote_evidence.get("merkle_root"),
    )

    assert_network_identity(hedera_network, remote)

    for target_dir in (run_dir, latest_dir):
        write_json(target_dir / "local-receipt.json", local_receipt_json)
        write_json(target_dir / "local-evidence.json", local_evidence_json)
        write_json(target_dir / "remote-plan.json", plan)
        write_json(target_dir / "remote-receipt.json", remote_receipt_json)
        write_json(target_dir / "remote-bundle.json", remote_bundle_json)
        write_json(target_dir / "remote-payload.json", remote_payload_json)
        write_json(target_dir / "run-meta.json", run_meta)

    print("[result summary]")
    print(
        json.dumps(
            {
                "hedera_network": hedera_network,
                "plan_hedera_network": plan.get("hedera_network"),
                "plan_id": plan.get("plan_id"),
                "remote_hedera_network": remote.get("hedera_network"),
                "remote_receipt_hedera_network": remote_receipt_json.get(
                    "hedera_network"
                ),
                "core_dataset_hedera_network": nested_get(
                    remote, "core", "dataset", "hedera_network"
                ),
                "core_version_hedera_network": nested_get(
                    remote, "core", "version", "hedera_network"
                ),
                "core_published_hedera_network": nested_get(
                    remote, "core", "published", "hedera_network"
                ),
                "local_receipt_hedera_network": local_receipt_json.get(
                    "hedera_network"
                ),
                "local_dataset_fingerprint": local_evidence.dataset_fingerprint,
                "remote_dataset_fingerprint": remote_evidence.get(
                    "dataset_fingerprint"
                ),
                "local_bundle_digest": local_evidence.bundle_digest,
                "remote_bundle_digest": remote_evidence.get("bundle_digest"),
                "local_merkle_root": local_evidence.merkle_root,
                "remote_merkle_root": remote_evidence.get("merkle_root"),
                "local_receipt_id": local_receipt_json["receipt_id"],
                "remote_receipt_id": remote_receipt_json.get("receipt_id"),
                "core_dataset_key": nested_get(
                    remote, "core", "dataset", "dataset_key"
                ),
                "core_version": nested_get(
                    remote, "core", "version", "version"
                ),
                "certificate_requested": nested_get(
                    remote, "core", "certificate", "requested"
                ),
                "certificate_attempted": nested_get(
                    remote, "core", "certificate", "attempted"
                ),
                "certificate_skipped": nested_get(
                    remote, "core", "certificate", "skipped"
                ),
                "certificate_issued": nested_get(
                    remote, "core", "certificate", "issued"
                ),
                "certificate_reason": nested_get(
                    remote, "core", "certificate", "reason"
                ),
                "core_manifest_hash": nested_get(
                    remote, "core", "version", "manifest_hash"
                ),
                "replay_reused": nested_get(
                    remote, "core", "replay", "reused"
                ),
                "replay_detected": nested_get(
                    remote, "core", "replay", "replay"
                ),
                "replay_reason": nested_get(
                    remote, "core", "replay", "replay_reason"
                ),
            },
            indent=2,
        )
    )

    print("\n[3] Full local receipt\n")
    print(json.dumps(local_receipt_json, indent=2))

    print("\n[4] Full remote payload\n")
    print(json.dumps(remote_payload_json, indent=2))

    print("\n[5] Wrote verify inputs\n")
    print("run dir:")
    print(run_dir)

    print("\nlatest dir:")
    print(latest_dir)

    print("\nrun local receipt:")
    print(run_dir / "local-receipt.json")

    print("\nrun local evidence:")
    print(run_dir / "local-evidence.json")

    print("\nrun remote plan:")
    print(run_dir / "remote-plan.json")

    print("\nrun remote receipt:")
    print(run_dir / "remote-receipt.json")

    print("\nrun remote bundle:")
    print(run_dir / "remote-bundle.json")

    print("\nrun remote payload:")
    print(run_dir / "remote-payload.json")


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as err:
        print("\n[local-submit failed]", file=sys.stderr)
        print(repr(err), file=sys.stderr)
        raise