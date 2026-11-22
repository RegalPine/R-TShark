#!/usr/bin/env sh
# Quality gate: format, compile, lint, test (TECH-004 §15).
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all -- --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
# The test run is kept in a log the acceptance gate reads: the 14+31 rows of
# A6.6 judge from the same run, so the workspace executes once.
test_log="$(mktemp)"
trap 'rm -f "$test_log"' EXIT
if cargo test --workspace >"$test_log" 2>&1; then
  echo "tests: workspace green"
else
  tail -40 "$test_log"
  exit 1
fi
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
# The MVP acceptance gate: fourteen admissions and the 31 ITE-AC rows, judged
# from the same test run (PCAP-SD-014 §18/§19, A6.6).
sh scripts/acceptance.sh "$test_log"
echo "quality gate passed"
