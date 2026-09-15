# ============================================================================
# File: scripts/example_ingest_verify.py
# Purpose:
#   E2E smoke test for remote ingest verify in the Python port.
# Notes:
#   - Mirrors the finalized JS ingest verify smoke behavior.
#   - Reads optional receipt / bundle JSON inputs from disk.
#   - Optionally performs local material verification when TEST_ROOT_DIR is set.
#   - Optionally forwards an expected Hedera network to HF verification.
#   - Requires returned network_binding confirmation when a network is supplied.
#   - Prints summary and full verify payload.
# ============================================================================

from __future__ import annotations

import asyncio
import json
import os
import sys
from pathlib import Path
from typing import Any, cast

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from vera_anchor.auth import HfLocalAuth
from vera_anchor.client import HfLocalClientConfig
from vera_anchor.ingest.remote import verify_ingest_remote
from vera_anchor.ingest.types import HederaNetwork


HF_BASE_URL = os.getenv("HF_BASE_URL", "https://hfapi.veraanchor.com").strip()
HF_API_KEY = os.getenv("HF_API_KEY", "").strip()

TEST_RECEIPT_PATH = os.getenv("TEST_RECEIPT_PATH", "").strip()
TEST_BUNDLE_PATH = os.getenv("TEST_BUNDLE_PATH", "").strip()
TEST_ROOT_DIR = os.getenv("TEST_ROOT_DIR", "").strip()
TEST_EXPECTED_HEDERA_NETWORK = os.getenv(
    "TEST_EXPECTED_HEDERA_NETWORK",
    "",
).strip()


if not HF_API_KEY:
    raise RuntimeError("Missing HF_API_KEY")

if not TEST_RECEIPT_PATH and not TEST_BUNDLE_PATH:
    raise RuntimeError("Missing TEST_RECEIPT_PATH or TEST_BUNDLE_PATH")


def parse_optional_hedera_network(value: str) -> HederaNetwork | None:
    network = str(value or "").strip().lower()
    if not network:
        return None
    if network not in ("testnet", "mainnet"):
        raise RuntimeError(
            "TEST_EXPECTED_HEDERA_NETWORK must be testnet, mainnet, or empty"
        )
    return cast(HederaNetwork, network)


def read_json_maybe(path_value: str) -> Any | None:
    trimmed = str(path_value or "").strip()
    if not trimmed:
        return None
    raw = Path(trimmed).read_text(encoding="utf-8")
    return json.loads(raw)


def to_jsonable(value: Any) -> Any:
    if hasattr(value, "to_dict") and callable(value.to_dict):
        return to_jsonable(value.to_dict())

    if isinstance(value, dict):
        return {str(k): to_jsonable(v) for k, v in value.items()}

    if isinstance(value, (list, tuple)):
        return [to_jsonable(v) for v in value]

    return value


async def main() -> None:
    print("\n[1] Running ingest verify...\n")

    expected_network = parse_optional_hedera_network(
        TEST_EXPECTED_HEDERA_NETWORK
    )
    receipt = read_json_maybe(TEST_RECEIPT_PATH)
    bundle = read_json_maybe(TEST_BUNDLE_PATH)

    receipt_network = None
    if isinstance(receipt, dict) and receipt.get("hedera_network") is not None:
        receipt_network = str(receipt["hedera_network"]).strip().lower()

    if expected_network is not None and receipt is None:
        raise RuntimeError(
            "TEST_EXPECTED_HEDERA_NETWORK requires TEST_RECEIPT_PATH because "
            "bundle evidence is network-independent"
        )

    if expected_network is not None and receipt_network != expected_network:
        raise RuntimeError(
            "Receipt Hedera network mismatch: "
            f"expected {expected_network}, got {receipt_network}"
        )

    config = HfLocalClientConfig(
        base_url=HF_BASE_URL,
        auth=HfLocalAuth(apiKey=HF_API_KEY),
    )

    request_body: dict[str, Any] = {}
    if receipt is not None:
        request_body["receipt"] = receipt
    if bundle is not None:
        request_body["bundle"] = bundle
    if TEST_ROOT_DIR:
        request_body["root_dir"] = TEST_ROOT_DIR

    result = await verify_ingest_remote(
        config,
        request_body,
        hedera_network=expected_network,
    )
    result_json = to_jsonable(result)

    if expected_network is not None:
        network_binding = result_json.get("network_binding")
        if not isinstance(network_binding, dict):
            raise RuntimeError(
                "HF verify response missing network_binding for explicit "
                "expected network"
            )
        if network_binding.get("ok") is not True:
            raise RuntimeError(
                "HF network binding failed: "
                f"{network_binding.get('status', 'unknown')}"
            )
        if network_binding.get("actual") != expected_network:
            raise RuntimeError(
                "HF network binding actual mismatch: "
                f"expected {expected_network}, "
                f"got {network_binding.get('actual')}"
            )

    print("[verify summary]")
    print(
        json.dumps(
            {
                "expected_hedera_network": expected_network,
                "receipt_hedera_network": receipt_network,
                "receipt_ok": result_json.get("receipt_verify", {}).get("ok"),
                "bundle_ok": result_json.get("bundle_verify", {}).get("ok"),
                "artifact_binding_ok": result_json.get(
                    "artifact_binding", {}
                ).get("ok"),
                "network_binding_ok": result_json.get(
                    "network_binding", {}
                ).get("ok"),
                "network_binding_status": result_json.get(
                    "network_binding", {}
                ).get("status"),
                "local_ok": result_json.get("local_verify", {}).get("ok"),
            },
            indent=2,
        )
    )

    print("\n[2] Full verify payload\n")
    print(json.dumps(result_json, indent=2))


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except Exception as err:
        print("\n[verify failed]", file=sys.stderr)
        print(repr(err), file=sys.stderr)
        raise