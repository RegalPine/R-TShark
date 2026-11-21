#!/usr/bin/env sh
# Quality gate: format, compile, lint, test (TECH-004 §15).
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
# Architecture dependency assertions (TECH-001 §6): adapters must not depend on
# each other, the domain crate must stay free of infrastructure dependencies,
# and no inner layer may reach outward to an outer one. Each line is one
# forbidden edge, stated as crate:crate or crate:library.
for check in \
  "pcap-adapter-filesystem:pcap-adapter-tshark" \
  "pcap-adapter-tshark:pcap-adapter-filesystem" \
  "pcap-adapter-filesystem:pcap-application" \
  "pcap-domain:pcap-adapter-tshark" \
  "pcap-domain:pcap-ports" \
  "pcap-domain:pcap-contracts" \
  "pcap-domain:pcap-application" \
  "pcap-domain:pcap-infrastructure" \
  "pcap-domain:tokio" \
  "pcap-domain:serde" \
  "pcap-domain:rmcp" \
  "pcap-ports:serde" \
  "pcap-ports:pcap-application" \
  "pcap-ports:pcap-infrastructure" \
  "pcap-contracts:pcap-domain" \
  "pcap-contracts:pcap-ports" \
  "pcap-contracts:pcap-application" \
  "pcap-application:pcap-mcp" \
  "pcap-application:pcap-adapter-tshark" \
  "pcap-application:pcap-adapter-filesystem"
do
  crate="${check%%:*}"
  forbidden="${check##*:}"
  if cargo tree -p "$crate" -e normal 2>/dev/null | grep -q -- "$forbidden"; then
    echo "architecture violation: $crate must not depend on $forbidden" >&2
    exit 1
  fi
done
# Documentation traceability: every detection rule the specification names has
# to be mapped to a phase in the implementation plan (PCAP-PLAN-001 §5.2).
sh scripts/traceability.sh
echo "quality gate passed"
