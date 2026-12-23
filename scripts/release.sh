#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

# Official artifacts never include scripted mock behaviours.
cargo build --locked --release --no-default-features
binary="${CARGO_TARGET_DIR:-target}/release/kancil"
bytes=$(wc -c < "$binary")
printf 'kancil: %s bytes (limit: < 6900000)\n' "$bytes"
if (( bytes >= 6900000 )); then
  echo 'release size gate failed' >&2
  exit 1
fi
# Check behaviour diagnostics, not just symbol names (binary is stripped).
if LC_ALL=C strings "$binary" | grep -E 'mock provider timeout after|mock provider returned|mock_tool_calls\[|mock_tool_call is not JSON|MOCK_FAILURES'; then
  echo 'test-only mock behaviour leaked into official release' >&2
  exit 1
fi
artifact_dir=$(dirname "$binary")
(cd "$artifact_dir" && sha256sum kancil > SHA256SUMS)
printf 'Checksum: %s/SHA256SUMS\n' "$artifact_dir"
