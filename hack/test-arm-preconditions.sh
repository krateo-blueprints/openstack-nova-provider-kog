#!/usr/bin/env bash
# Smoke suite for hack/check-arm-preconditions.py: one fixture per exit-code arm,
# plus the REAL repo state (the registry's one entry). No cluster, no network.
export LC_ALL=C
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
chk=hack/check-arm-preconditions.py
fx=hack/fixtures/arm-preconditions
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
fail=0
expect() { # want label cmd...
  local want=$1 label=$2
  shift 2
  "$@" > "$tmp/out" 2>&1
  local got=$?
  if [ "$got" -eq "$want" ]; then
    echo "ok   $label (exit $got)"
  else
    echo "FAIL $label: exit $got, want $want"
    sed 's/^/     /' "$tmp/out"
    fail=1
  fi
}
expect 0 "real repo state (DISABLED, precondition violated)" python3 "$chk"
grep -q 'create-unresolved-answerable-arm' "$tmp/out" || { echo "FAIL real state: output does not name the arm"; fail=1; }
# shellcheck disable=SC2329  # invoked indirectly through expect
f() { python3 "$chk" --registry "$fx/$1" --root "$fx/root"; }
expect 1 "DISABLED entry, precondition returned" f disabled-returned.yaml
expect 1 "LIVE entry, precondition violated" f live-violated.yaml
expect 2 "named operation absent from asset" f missing-operation.yaml
expect 2 "asset not parseable YAML" f unparseable.yaml
expect 2 "asset path unreadable" f unreadable.yaml
expect 1 "DISABLED entry with no issue" f disabled-no-issue.yaml
expect 2 "registry path unreadable" python3 "$chk" --registry "$tmp/absent.yaml"
exit "$fail"
