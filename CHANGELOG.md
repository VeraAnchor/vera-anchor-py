# Changelog

All notable changes to `vera-anchor` will be documented here.

## [Unreleased]

### Breaking changes

- Ingest no longer derives a default `evidence_pointer` for `file` and
  `file_set` material (was `file://<absolute path>` of `material.path` or
  `material.root_dir`). The pointer is the caller's value or omitted. The 0.3.0
  entries about the default pointer applied to Datasets only.
  - `execute_ingest_local_only` without a pointer returns a receipt with no
    `pointers` block. Its `receipt_id` differs from the one 0.3.0 produced for
    the same input, and no longer depends on the directory the files are in.
  - `execute_ingest_local_then_submit` without a pointer raises
    `EVIDENCE_POINTER_REQUIRED` before any request is sent, as it already did
    for `text` and `json` material.
  - Explicit pointers, including explicit `file://` values, are unchanged. To
    reproduce an earlier receipt, pass the earlier pointer value explicitly.
  - Fingerprint, bundle digest, Merkle root and idempotency key are unchanged.
    Receipts already issued keep verifying.

### Security

- Ingest receipts and submit requests no longer carry an absolute local path
  unless the caller passes one as `evidence_pointer`.

## [0.4.1] — 2026-12-30

### Fixed

- Fixed a TypeError when verifying Dataset material using a bundle without a receipt.
- Bundle-only verification now preserves the declared dataset identity and scanning rules, including exclusions and path redaction.

## [0.3.0] — 2026-12-17

### Breaking changes

- Dataset evidence parsing is stricter: non-canonical `path_rel` (including
  control characters and a drive prefix), unordered or duplicate leaves,
  string `follow_symlinks`/`redact_paths`, and numeric strings or booleans in
  `bytes`, `merkle.leaf_count`, `summary.file_count`, `summary.total_bytes` and
  receipt `evidence.file_count`/`total_bytes` are rejected. Requests keep
  accepting `"true"`/`"false"` and numeric strings, like the Hash Factory
  gateway.
- `post_json` (all remote calls) requires `https` unless the host is loopback
  or `allow_insecure_http=True` is set, and times out after `timeout_ms`
  (default 30000).
- Redirects are no longer followed; a `3xx` response raises
  `HfLocalClientError` with code `HF_REDIRECT_REJECTED`.
- The local-only receipt has no default evidence pointer (was
  `file://<root_dir>`), so its `receipt_id` differs when no pointer is given.
- The scanner skips forbidden, dangling and escaping symlinks with a reason
  instead of aborting, and fails on names with control characters or a drive
  prefix.
- `submit_dataset_anchor_remote` raises `EVIDENCE_MISMATCH` before sending
  evidence that does not verify locally.
- Trimming follows ECMAScript `String.prototype.trim` everywhere: U+001C-U+001F
  and U+0085 are no longer trimmed, U+FEFF is.

### Security

- `verify_dataset_bundle` recomputes every leaf hash from
  `{path_rel|path_hash, bytes, sha3_512}` and the Merkle root from the
  recomputed leaves (port of the server verifier v1.1). A bundle whose content
  fields were changed but whose stale leaf hashes were kept is now rejected.
- Dataset bundle parsing rejects a `path_rel` that is not already in
  normalised form (`../x`, `/abs`, `./x`, `a//b`, `a\b`, NUL, `.`), non-redacted
  files that are not strictly ascending in UTF-16 code-unit order (also rejects
  duplicates), non-numeric `bytes`, and files whose path variant does not match
  `rules.redact_paths`.
- The dataset scanner fails with `duplicate_path_rel` when two names normalise
  to the same `path_rel` (e.g. `a\b.txt` and `a/b.txt`).
- Paths with control characters (U+0000-U+001F, U+007F) or a drive prefix
  (`^[A-Za-z]:`) are rejected by the scanner (`PATH_INVALID`) and by bundle
  parsing. Path length is counted in UTF-16 units, as in JS.
- `follow_symlinks` and `redact_paths` in bundle and receipt rules must be JSON
  booleans (the string `"false"` is rejected). Receipt metadata is limited to
  depth 8 and arrays of 256 items, like the gateway.
- `submit_dataset_anchor_remote` verifies the evidence locally and raises
  `EVIDENCE_MISMATCH` without sending anything if it does not verify.
- `post_json` requires an `https` base URL except for loopback hosts and applies
  a request timeout (`HfLocalClientConfig.timeout_ms`, default 30000;
  `HF_REQUEST_TIMEOUT` on expiry).
- `post_json` never follows redirects (`follow_redirects=False`); any `3xx`
  response becomes `HF_REDIRECT_REJECTED`, so the API key reaches only the
  configured host.
- Evidence counts (`merkle.leaf_count`, `summary.file_count`,
  `summary.total_bytes`, receipt `evidence.file_count`/`total_bytes`) must be
  JSON numbers, like `bytes`.
- The local-only receipt no longer embeds `file://<root_dir>` as its evidence
  pointer; the pointer is the caller's value or omitted.

### Fixed

- `path_rel` in bundles is read exactly as given (no trim), so bundles for file
  names with leading or trailing spaces verify.
- The scanner checks for a symlink before resolving it: forbidden, dangling or
  escaping links are skipped with a reason (`symlink_forbidden`,
  `symlink_target_unresolvable`, `symlink_escapes_root`) instead of aborting.
- Leaf `bytes` is the number of bytes actually hashed, not the size seen at
  scan time.
- Every trim uses the ECMAScript whitespace set (`vera_anchor._js_text`), so
  Python and JS accept and reject the same padded values.
- `execute_anchor` validates and normalises its input like the JS SDK
  (lower-cased, slugged `dataset_key`; parsed rules), so Python and JS produce
  the same bundle digest and idempotency key for the same input.
- The scanner sorts paths in UTF-16 code-unit order like the JS SDK, so trees
  with non-BMP file names give the same order and Merkle root.

### Added

- `HfLocalClientConfig.allow_insecure_http` (default `False`) permits plain
  `http` to any host.
- `dataset_visibility` (`private` | `org` | `public`) on Dataset execute and
  submit requests and on local-then-submit, matching the Hash Factory SDK copy.
  Only allowed with `register_and_anchor`.
- Shared edge-case conformance vectors
  (`tests/conformance/datasets/v1/dataset-v1-edge-vectors.json`).
- Renamed `Pyproject.toml` to `pyproject.toml` and `README.MD` to `README.md`.

## [0.2.0] — 2026-09-15

### Added

- Hedera network support for Dataset `register_and_anchor` planning,
  submission, receipts, and verification workflows.
- Hedera network support for Ingest `register_and_anchor` planning,
  submission, receipts, and verification workflows.
- Explicit `testnet` and `mainnet` ledger targeting for network-bound
  Dataset and Ingest operations.
- Dataset v1 golden-vector conformance tests covering deterministic evidence,
  hash-only receipts, network-bound plans, network-bound receipts, and receipt
  tamper detection.
- Ingest v1 golden-vector conformance tests covering JSON, text, file, and
  file-set evidence, deterministic receipts, artifact binding, and
  network-bound plan and receipt behavior.
- Cross-platform conformance-vector distribution integrity checks with
  LF/CRLF-stable SHA-256 manifests.
- Ingest path-normalization parity coverage for portable relative paths and
  fail-closed rejection of absolute paths, parent escapes, drive paths,
  control characters, and other unsafe path forms.
- Ingest remote network-boundary regression coverage exercising the real HTTP
  transport path and network propagation across plan, execute, submit, and
  verify operations.

### Changed

- Dataset and Ingest content evidence remains network-independent: canonical
  content retains the same hashes, Merkle roots, bundle digests, fingerprints,
  and evidence idempotency keys regardless of the eventual Hedera network.
- Explicit ledger plans and final remote receipts are now network-bound so
  otherwise identical testnet and mainnet operations have distinct operation
  identities.
- Local-only and local pre-submit receipts remain independent of Hedera
  network selection.
- Dataset and Ingest example scripts now validate requested Hedera network
  identity across planning, submission, returned receipts, and applicable
  Core response fields.
- Verification flows now support validating network-bound receipts without
  incorporating Hedera network identity into the underlying content evidence.

## [0.1.0] — 2026-04-06

### Added
- Initial public release
- Local-only dataset evidence generation (`example_dataset_local_only`)
- Local-then-submit dataset flow (`example_dataset_local_submit`)
- Remote dataset verification (`example_dataset_verify`)
- Local-only ingest evidence generation (`example_ingest_local_only`)
- Local-then-submit ingest flow (`example_ingest_local_submit`)
- Remote ingest verification (`example_ingest_verify`)
- Example scripts for all six flows