# Airdrop Claim Guard

Standalone Solana-first claim wrapper used by Sol-Incinerator's airdrop API. The guard is intentionally fail-closed and does not discover campaigns on chain.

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
cargo test
cargo build-sbf --workspace
```

## Devnet deploy

```bash
./scripts/deploy-devnet.sh
```

The helper deploys by explicit program keypair, prints ProgramData metadata, and refuses any cluster other than devnet. Mainnet deployment is intentionally not part of this proof of concept.

The current reviewed devnet addresses, deployment slots, artifact hashes, and transaction signatures are recorded in `deployments/devnet.json`. Any guard or mock upgrade changes its ProgramData slot and must update that manifest before API pins are changed.
