# Airdrop Claim Guard

SBPFv3 build requirements, runtime checks, and migration evidence: [migration report](docs/sbpfv3-migration.md).

Standalone Solana-first claim wrapper used by Sol-Incinerator's airdrop API. The guard is intentionally fail-closed and does not discover campaigns on chain.

The deployed runtime uses Pinocchio zero-copy account views, a bounded no-allocator CPI path, and direct SPL Token instruction encoding. The compact v2 wire format derives transaction-bound program, ProgramData, campaign, and mint addresses from the signed account list while retaining the deployment-slot, upgrade-authority, campaign-invariant, token-account, and fee checks. This removes 136 redundant instruction bytes without weakening the fail-closed state pins.

Before invoking an allowlisted claim program it verifies:

- exact target program and ProgramData accounts;
- the target program still points at that ProgramData account;
- the ProgramData deployment slot and upgrade authority are unchanged;
- the exact campaign and mint keys;
- a bounded campaign-state slice still hashes to the server-pinned SHA-256 value;
- the claimant signed and received a positive token delta.

After a successful claim it enforces a hard `0 bps` protocol fee. An optional partner token fee defaults to `10 bps` (0.1%) in the v2 API and is capped on chain at `2,500 bps` (25%). The program never charges a fee when no partner account/rate is requested.

The CPI target and payload are data-driven so reviewed campaign adapters do not require a guard upgrade. The v2 server is still responsible for provider proofs, fresh pin checks, transaction simulation, and disabling any campaign when its pinned state changes.

`mock-airdrop` is a devnet-only SPL-token transfer program used to exercise the guarded positive-delta path. It is not a production distributor.

## Build and test

```bash
cargo test --locked --workspace
./scripts/build-sbpfv3.sh
```

## Devnet deploy

```bash
./scripts/deploy-devnet.sh
```

The helper deploys by explicit program keypair, prints ProgramData metadata, and refuses any cluster other than devnet.
Use `./scripts/deploy-devnet.sh guard` when only the guard artifact changed; this leaves the mock distributor's reviewed deployment pins untouched.

The current reviewed devnet addresses, deployment slots, artifact hashes, and transaction signatures are recorded in `deployments/devnet.json`. Any guard or mock upgrade changes its ProgramData slot and must update that manifest before API pins are changed.

The immutable mainnet deployment, executable hash, authority-removal transaction, and deployment expense reconciliation are recorded in `deployments/mainnet.json`.

## Mainnet release gate

Mainnet uses a separate, deliberately irreversible path. `scripts/inspect-mainnet.sh` verifies the RPC genesis, reports whether the program ID already exists, prints the artifact hash, and estimates the two rent-exempt accounts without signing or spending anything.

Only deploy an independently reviewed release artifact. `scripts/deploy-mainnet-final.sh` requires all of the following before it can sign:

- `MAINNET_FEE_PAYER_KEYPAIR` points to the explicitly selected funded fee payer;
- `EXPECTED_AIRDROP_GUARD_SHA256` exactly matches the rebuilt artifact;
- `CONFIRM_MAINNET_FINAL_DEPLOY` exactly matches the guard program ID;
- the RPC has the canonical Solana mainnet genesis; and
- the program ID does not already exist on mainnet.

The mainnet helper passes `--final`, permanently removes the guard upgrade authority, and prints the API pin values. Record the resulting ProgramData address, deployment slot, artifact hash, and deployment signature in `deployments/mainnet.json` before setting `AIRDROP_NATIVE_CLAIMS_ENABLED=true`. The v2 API represents the absent authority as `AIRDROP_GUARD_UPGRADE_AUTHORITY=none` and still fails closed on every other pin mismatch.
