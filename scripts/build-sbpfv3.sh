#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

builder="${CARGO_BUILD_SBF:-cargo-build-sbf}"
version="$("$builder" --version)"
if [[ ! "$version" =~ ([0-9]+)\.([0-9]+)\.([0-9]+) ]] ||
   (( BASH_REMATCH[1] < 4 || (BASH_REMATCH[1] == 4 && BASH_REMATCH[2] < 2) )); then
    echo "SBPFv3 requires cargo-build-sbf >=4.2.0 (verified with 4.3.0)." >&2
    echo "Install: cargo install cargo-build-sbf --version 4.3.0 --locked" >&2
    exit 1
fi
# v4.2+ rejects unresolved symbols at link time. Keep the compiler pinned too.
build_log="$(mktemp)"
trap 'rm -f "$build_log"' EXIT
"$builder" --arch v3 --tools-version v1.57 --manifest-path Cargo.toml --workspace -- --locked 2>&1 | tee "$build_log"
# LLVM stack errors can accompany a zero cargo exit status.
if grep -Eq '^Error:|Stack offset .*exceed' "$build_log"; then
    echo "Rejecting SBF build with compiler stack/runtime diagnostics." >&2
    exit 1
fi
python3 scripts/verify-sbpfv3.py target/deploy/airdrop_claim_guard.so target/deploy/mock_airdrop.so
