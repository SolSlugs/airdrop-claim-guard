#!/usr/bin/env bash
set -euo pipefail

repo_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$repo_dir"

readonly mainnet_genesis="5eykt4UsFv8P8NJdTREpY1vzqKqZKvdpKuc147dw2N9d"
cluster_url="${SOLANA_URL:-mainnet-beta}"
observed_genesis="$(solana genesis-hash --url "$cluster_url")"
if [[ "$observed_genesis" != "$mainnet_genesis" ]]; then
  echo "Refusing deployment: RPC genesis $observed_genesis is not Solana mainnet" >&2
  exit 1
fi

guard_keypair="${AIRDROP_GUARD_PROGRAM_KEYPAIR:-target/deploy/airdrop_claim_guard-keypair.json}"
guard_so="target/deploy/airdrop_claim_guard.so"
for artifact in "$guard_keypair" "$guard_so"; do
  if [[ ! -f "$artifact" ]]; then
    echo "Missing build artifact: $artifact" >&2
    exit 1
  fi
done

guard_id="$(solana-keygen pubkey "$guard_keypair")"
if [[ "${CONFIRM_MAINNET_FINAL_DEPLOY:-}" != "$guard_id" ]]; then
  echo "Refusing irreversible deployment: set CONFIRM_MAINNET_FINAL_DEPLOY=$guard_id" >&2
  exit 1
fi
if [[ -z "${EXPECTED_AIRDROP_GUARD_SHA256:-}" ]]; then
  echo "Refusing deployment: EXPECTED_AIRDROP_GUARD_SHA256 must pin the reviewed artifact" >&2
  exit 1
fi
if [[ -z "${MAINNET_FEE_PAYER_KEYPAIR:-}" || ! -f "$MAINNET_FEE_PAYER_KEYPAIR" ]]; then
  echo "Refusing deployment: MAINNET_FEE_PAYER_KEYPAIR must name an existing keypair file" >&2
  exit 1
fi

cargo test --workspace
cargo build-sbf --workspace
artifact_sha256="$(sha256sum "$guard_so" | cut -d' ' -f1)"
if [[ "$artifact_sha256" != "$EXPECTED_AIRDROP_GUARD_SHA256" ]]; then
  echo "Refusing deployment: built artifact $artifact_sha256 does not match the reviewed hash" >&2
  exit 1
fi
if solana program show --url "$cluster_url" "$guard_id" >/dev/null 2>&1; then
  echo "Refusing deployment: program $guard_id already exists on mainnet" >&2
  exit 1
fi

payer_pubkey="$(solana-keygen pubkey "$MAINNET_FEE_PAYER_KEYPAIR")"
echo "Deploying immutable guard $guard_id with fee payer $payer_pubkey"
solana balance --url "$cluster_url" "$payer_pubkey"
solana program deploy \
  --url "$cluster_url" \
  --program-id "$guard_keypair" \
  --keypair "$MAINNET_FEE_PAYER_KEYPAIR" \
  --fee-payer "$MAINNET_FEE_PAYER_KEYPAIR" \
  --upgrade-authority "$MAINNET_FEE_PAYER_KEYPAIR" \
  --final \
  --output json \
  "$guard_so"

deployment="$(solana program show --url "$cluster_url" --output json "$guard_id")"
echo "$deployment"
if command -v jq >/dev/null 2>&1; then
  if [[ "$(jq -r '.authority // "none"' <<<"$deployment")" != "none" ]]; then
    echo "Deployment completed but ProgramData is not immutable; keep API execution disabled" >&2
    exit 1
  fi
fi

echo "AIRDROP_GUARD_PROGRAM_ID=$guard_id"
echo "AIRDROP_GUARD_EXECUTABLE_SHA256=$artifact_sha256"
echo "AIRDROP_GUARD_UPGRADE_AUTHORITY=none"
echo "Record the ProgramData address and last deployment slot above before enabling the API."
