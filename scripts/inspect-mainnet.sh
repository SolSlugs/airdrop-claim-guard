#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

readonly mainnet_genesis="5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
cluster_url="${SOLANA_URL:-mainnet-beta}"
observed_genesis="$(solana genesis-hash --url "$cluster_url")"
if [[ "$observed_genesis" != "$mainnet_genesis" ]]; then
  echo "Refusing inspection: RPC genesis $observed_genesis is not Solana mainnet" >&2
  exit 1
fi

guard_keypair="target/deploy/airdrop_claim_guard-keypair.json"
guard_so="target/deploy/airdrop_claim_guard.so"
for artifact in "$guard_keypair" "$guard_so"; do
  if [[ ! -f "$artifact" ]]; then
    echo "Missing build artifact: $artifact" >&2
    exit 1
  fi
done

guard_id="$(solana-keygen pubkey "$guard_keypair")"
artifact_sha256="$(sha256sum "$guard_so" | cut -d' ' -f1)"
artifact_bytes="$(wc -c < "$guard_so")"

echo "cluster_genesis=$observed_genesis"
echo "program_id=$guard_id"
echo "artifact_sha256=$artifact_sha256"
echo "artifact_bytes=$artifact_bytes"
solana rent --url "$cluster_url" 36
solana rent --url "$cluster_url" "$artifact_bytes"

if solana program show --url "$cluster_url" --output json "$guard_id"; then
  echo "status=deployed"
else
  echo "status=not_deployed"
fi
