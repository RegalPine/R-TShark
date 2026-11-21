#!/usr/bin/env sh
# Quality gate: format, compile, lint, test (TECH-004 §15).
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# Architecture dependency assertions (TECH-001 §6): adapters must not depend on each other,
# and the domain crate must stay free of infrastructure dependencies.
for check in \
  "pcap-adapter-filesystem:pcap-adapter-tshark" \
  "pcap-adapter-tshark:pcap-adapter-filesystem" \
  "pcap-domain:pcap-adapter-tshark" \
  "pcap-domain:pcap-ports" \
  "pcap-domain:tokio" \
  "pcap-domain:serde" \
  "pcap-domain:rmcp"
do
  crate="${check%%:*}"
  forbidden="${check##*:}"
  if cargo tree -p "$crate" -e normal 2>/dev/null | grep -q -- "$forbidden"; then
    echo "architecture violation: $crate must not depend on $forbidden" >&2
    exit 1
  fi
done
echo "quality gate passed"
