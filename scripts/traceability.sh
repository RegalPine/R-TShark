#!/usr/bin/env sh
# Requirement-to-plan traceability (PCAP-PLAN-001 §5.2, §11).
#
# PCAP-SD-005 names the detection rules and the plan states where each one
# lands. When the two drift, a phase ends with a rule nobody scheduled, and an
# acceptance run cannot tell an unimplemented rule from an unrecorded one. The
# list is read out of the specification instead of copied into this file, so a
# new rule there fails this gate until the plan maps it.
set -eu
cd "$(dirname "$0")/.."

plan=$(ls docs/PCAP-PLAN-001*.md 2>/dev/null | head -n 1 || true)
if [ -z "$plan" ]; then
  echo "traceability: PCAP-PLAN-001 is missing from docs/" >&2
  exit 1
fi

spec=$(ls docs/ext/PCAP-SD-005*.md 2>/dev/null | head -n 1 || true)
if [ -z "$spec" ]; then
  echo "traceability: PCAP-SD-005 is missing from docs/ext/" >&2
  exit 1
fi

pattern='PCAP-RULE-[A-Z]*-[0-9]*'
expected=$(grep -o "$pattern" "$spec" | sort -u)
count=$(printf '%s\n' "$expected" | grep -c . || true)
if [ "$count" -eq 0 ]; then
  echo "traceability: no rule id found in $spec; the specification changed shape" >&2
  exit 1
fi

# Only the §5.2 mapping counts: a rule mentioned somewhere else in the plan is
# prose, not a scheduled deliverable.
mapped=$(sed -n '/^### 5\.2/,/^### 5\.3/p' "$plan" | grep -o "$pattern" | sort -u || true)
# Written to files because the shell this runs under has no process substitution.
expected_list=$(mktemp)
mapped_list=$(mktemp)
printf '%s\n' "$expected" > "$expected_list"
printf '%s\n' "$mapped" > "$mapped_list"
missing=$(comm -23 "$expected_list" "$mapped_list")
rm -f "$expected_list" "$mapped_list"
if [ -n "$missing" ]; then
  printf 'traceability violation: %s rules are not mapped in %s section 5.2:\n%s\n' \
    "$(printf '%s\n' "$missing" | grep -c .)" "$plan" "$missing" >&2
  exit 1
fi

echo "traceability: $count rules of $spec mapped in $plan"
