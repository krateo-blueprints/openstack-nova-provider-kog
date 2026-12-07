#!/usr/bin/env bash
# Render the chart and run the three controls of hack/check-never-surface.py.
# Needs helm; no cluster, no network, no credentials.
export LC_ALL=C
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
chk=hack/check-never-surface.py
fx=hack/fixtures/never-surface
tmp=$(mktemp -d) || exit 2
cp chart/Chart.yaml "$tmp/Chart.orig" || exit 2
trap 'cp "$tmp/Chart.orig" chart/Chart.yaml; rm -rf "$tmp"' EXIT
# BOTH substitutions and nova.url are required: an unsubstituted render emits
# zero lines, which reads exactly like a clean pass.
sed -i.bak 's/^version: CHART_VERSION/version: 0.0.0-probe/; s/^appVersion: CHART_VERSION/appVersion: 0.0.0-probe/' chart/Chart.yaml
rm -f chart/Chart.yaml.bak
helm template nova ./chart --set nova.url=https://compute.example.invalid/v2.1/probe > "$tmp/rendered.yaml"
rc=$?
[ "$rc" -eq 0 ] || { echo "FAIL: helm template rc=$rc"; exit 2; }
n=$(grep -c '^kind: RestDefinition' "$tmp/rendered.yaml")
[ "$n" -eq 7 ] || { echo "FAIL: render control: $n RestDefinitions, want 7"; exit 2; }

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
expect 0 "negative: real rendered chart" python3 -I "$chk" "$tmp/rendered.yaml"
expect 1 "positive: injected keypair.private_key" python3 -I "$chk" "$fx/exposed.yaml"
grep -q 'keypair.private_key' "$tmp/out" || { echo "FAIL positive: output does not name the field"; fail=1; }
expect 1 "positive: server.adminPass (registry entry 2)" python3 -I "$chk" "$fx/exposed-server-adminpass.yaml"
expect 1 "positive: ANCESTOR entry (bare keypair)" python3 -I "$chk" "$fx/ancestor.yaml"
expect 0 "negative: SIBLING entry (keypair.public_key)" python3 -I "$chk" "$fx/sibling-allowed.yaml"
expect 1 "positive, reason reworded" python3 -I "$chk" --registry "$fx/registry-renamed-reason.yaml" "$fx/exposed.yaml"
expect 2 "void: no RestDefinitions" python3 -I "$chk" "$fx/empty.yaml"
grep -q 'EMPTY INSTRUMENT' "$tmp/out" || { echo "FAIL void: output does not say empty instrument"; fail=1; }
expect 2 "void: unreadable path" python3 -I "$chk" "$tmp/does-not-exist.yaml"
exit "$fail"
