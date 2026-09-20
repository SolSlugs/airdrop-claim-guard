# SBPFv3 migration — 2026-09-19

## Status and source

Built and tested locally; **not pushed or deployed**.

[Anza's migration guide](https://www.anza.xyz/blog/migrating-solana-programs-to-sbpfv3)
explains the coming restriction on new v0-v2 deployments, upgrades and finalizations.
Existing programs continue to execute. This change prepares future builds; it does
not require replacing an immutable program solely to keep it running.

Fetched `origin` before changes. Branch: `master`; source baseline:
`c26f1c07eb5278a9c1d84e4ae23fd7f06a859229`. Fetched upstream: `c26f1c07eb5278a9c1d84e4ae23fd7f06a859229`.
The checkout was 0 commits ahead and 0 behind; existing local commits
were preserved. These local tests cover that source baseline plus this migration.
Fetching upstream alone does not prove source equivalence to the live executable.

## Toolchain and artifacts

- `cargo-build-sbf` **4.3.0** (wrapper requires >=4.2.0).
- Platform-tools **v1.57**, Rust **1.95.0**, explicit `--arch v3`, committed Cargo lockfiles with `--locked`.
- Agave **4.3.0** for local-validator suites; solders **0.29.0** for LiteSVM suites.
- Build with `./scripts/build-sbpfv3.sh`. Override `CARGO_BUILD_SBF` or `SOLANA_TEST_VALIDATOR` to use isolated installs; no global tool replacement is required.
- The wrapper rejects compiler stack diagnostics even if Cargo exits zero, checks ELF64 `e_flags == 3`, and prints artifact hashes. Test runners use the deploy artifact, not the unstripped compiler output.

Example isolated builder installation:

```bash
cargo install cargo-build-sbf --version 4.3.0 --locked --root /path/to/isolated-builder
export CARGO_BUILD_SBF=/path/to/isolated-builder/bin/cargo-build-sbf
```

| Artifact | Bytes | SHA256 |
| --- | ---: | --- |
| `target/deploy/airdrop_claim_guard.so` | 17,432 | `0faed4d4f2334486eb6c29ec7dfdaaf836d6ebecb7125a0fbd74df14bc0c6670` |
| `target/deploy/mock_airdrop.so` | 28,680 | `41018741c239a41ecb115f9fd9999ab08b501ce3f53e3057067688134d64b1e8` |

The build guards were checked with an old builder, a simulated stack error with
exit status zero, a downloaded v0 ELF and a truncated ELF: all were rejected.
Changed shell/Node/Python files passed syntax checks and Git whitespace checks.

## Mainnet baseline

Read-only observation at finalized slot **448563185**:

- Program: `BhGYtNNyQEkdJ6Bd7X5wJzpeXvZw8PqjjsaF3MemoqV9`
- ProgramData: `28pB5XXRiXnabbDZAkCMkEFBmifTXqWAcRCN1yCzgNxF`
- Last deployment slot: `441566147`
- SBPF version: **0**; upgradeable: **false**
- ProgramData executable bytes SHA256: `ee6b27db8dacc2f5823ce73f918e256451dd766b4225aae1631ab7d99c07f2e0` (24,616 bytes, including trailing allocation padding).

The downloaded baseline and original local artifact, when present, are retained
under ignored `target/sbpfv3-verification/` on the verification machine. They are
not included in Git. Matching/fetch status is not an on-chain deployment claim.

## Validation and compatibility

- `cargo test --locked --workspace`: **8 host tests passed** (7 guard tests and mock program ID).
- `python tests/test_sbpfv3.py` with solders 0.29.0: **8 VM tests passed** against the actual v3 guard and mock ELFs. Exercises SHA256 syscall, nested claim/transfer CPIs, fee rounding/max, deployment slot/authority/hash pins and rollback on rejection.
- Install VM dependencies with `python3 -m venv .venv` then `.venv/bin/pip install -r tests/requirements-sbpfv3.txt`; run `.venv/bin/python tests/test_sbpfv3.py` after building.
- The live guard is **immutable**. It continues executing its existing v0 binary; this build applies to a separately reviewed future deployment with a new program ID and updated consumer pins. It cannot upgrade the current address. No ID or API pin was changed.

All transactions in these checks ran in a local VM/validator. Mainnet access was
read-only. No production keypair was loaded, no authority changed, and no release
was deployed. Local fixtures cover the cases above; they do not enumerate every
possible mainnet account or third-party program state. Existing compiler
configuration/deprecation warnings remain; there are no unresolved-symbol or
stack-frame errors in the accepted builds.
