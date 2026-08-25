#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

mode="${1:-all}"
if [[ "$mode" != "all" && "$mode" != "guard" ]]; then
  echo "Usage: $0 [all|guard]" >&2
  exit 1
fi

cluster_url="${SOLANA_URL:-devnet}"
if [[ "$cluster_url" != "devnet" && "$cluster_url" != "https://api.devnet.solana.com" ]]; then
  echo "Refusing deployment: SOLANA_URL must be devnet" >&2
  exit 1
fi

cargo test --workspace
cargo build-sbf --workspace

guard_keypair="${AIRDROP_GUARD_PROGRAM_KEYPAIR:-target/deploy/airdrop_claim_guard-keypair.json}"
mock_keypair="target/deploy/mock_airdrop-keypair.json"
guard_so="target/deploy/airdrop_claim_guard.so"
mock_so="target/deploy/mock_airdrop.so"

for artifact in "$guard_keypair" "$mock_keypair" "$guard_so" "$mock_so"; do
  if [[ ! -f "$artifact" ]]; then
    echo "Missing build artifact: $artifact" >&2
    exit 1
  fi
done

solana program deploy --url "$cluster_url" --program-id "$guard_keypair" "$guard_so"
if [[ "$mode" == "all" ]]; then
  solana program deploy --url "$cluster_url" --program-id "$mock_keypair" "$mock_so"
fi

guard_id="$(solana-keygen pubkey "$guard_keypair")"
mock_id="$(solana-keygen pubkey "$mock_keypair")"
solana program show --url "$cluster_url" "$guard_id"
solana program show --url "$cluster_url" "$mock_id"
echo "AIRDROP_CLAIM_GUARD_PROGRAM_ID=$guard_id"
echo "AIRDROP_MOCK_PROGRAM_ID=$mock_id"
