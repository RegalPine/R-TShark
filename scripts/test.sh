#!/usr/bin/env sh
# Runs the tests of TECH-004 §15 and states what was actually covered.
#
# A green run of this script does not mean the engine layer ran: the tests that
# need a real TShark skip themselves and report the skip when there is none. The
# summary at the end exists so that a developer who forgets `R_TSHARK_BINARY`
# cannot read eighteen passing numbers as coverage of §12.1. Anything passed to
# this script goes to cargo, so a single target is still selectable.
#
# scripts/check.sh is the gate for a contribution; this is the loop for working
# on one.
set -eu
cd "$(dirname "$0")/.."

cargo test --workspace "$@"

# The same decision the engine tests make for themselves, restated here.
if [ -n "${R_TSHARK_BINARY:-}" ]; then
    echo "engine layer (TECH-004 §12.1): ran against $R_TSHARK_BINARY"
elif command -v tshark >/dev/null 2>&1; then
    echo "engine layer (TECH-004 §12.1): ran against $(command -v tshark)"
else
    echo "engine layer (TECH-004 §12.1): SKIPPED, no TShark on this machine"
    echo "  install one, or set R_TSHARK_BINARY=/path/to/tshark and run again"
fi
