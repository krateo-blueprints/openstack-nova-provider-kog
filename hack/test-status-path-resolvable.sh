#!/usr/bin/env bash
# Controls for hack/check-status-path-resolvable.py. Works on COPIES of chart/;
# the real tree is never mutated. Needs python3 + PyYAML only.
export LC_ALL=C
set -uo pipefail
cd "$(dirname "$0")/.." || exit 2
chk=hack/check-status-path-resolvable.py
tmp=$(mktemp -d) || exit 2
trap 'rm -rf "$tmp"' EXIT
fail=0

fresh() { # name -> fresh copy of chart/ under $tmp/name
  mkdir -p "$tmp/$1" && cp -R chart "$tmp/$1/chart" || exit 2
}
expect() { # want label root
  local want=$1 label=$2 root=$3 out got
  out=$(python3 -I "$chk" "$root" 2>&1)
  got=$?
  printf '%s\n' "$out" > "$tmp/out"
  if [ "$got" -eq "$want" ]; then
    echo "ok   $label (exit $got)"
  else
    echo "FAIL $label: exit $got, want $want"
    sed 's/^/     /' "$tmp/out"
    fail=1
  fi
}
mutate() { # file sed-expr : fail loudly if the injection changed nothing
  cp "$1" "$1.pre" && sed -i.bak "$2" "$1" || exit 2
  if cmp -s "$1" "$1.pre"; then echo "FAIL injection changed nothing in $1 ($2)"; fail=1; fi
  rm -f "$1.pre" "$1.bak"
}
needs() { # label pattern
  grep -q -- "$2" "$tmp/out" || { echo "FAIL $1: output lacks /$2/"; sed 's/^/     /' "$tmp/out"; fail=1; }
}

# 1. clean tree, with the structural-extraction totals pinned (48 = the comment bug)
expect 0 "negative: real tree" .
needs "real tree" 'in scope: 16; identifiers out of scope (kind has get): 11'
needs "real tree" 'OK=16 ABSENT=0 NONOBJECT=0 UNRESOLVABLE=0'

# 2. misspelled additionalStatusFields entry -> ABSENT, named
fresh typo
mutate "$tmp/typo/chart/templates/rd-server.yaml" 's/^\([[:space:]]*\)- server\.status$/\1- server.zqxvstatusw/'
expect 1 "positive: misspelled server.status" "$tmp/typo"
needs "typo" 'server.zqxvstatusw.*ABSENT'

# 3. path through a non-object (server.status is a string) -> NONOBJECT
fresh nonobj
mutate "$tmp/nonobj/chart/templates/rd-server.yaml" 's/^\([[:space:]]*\)- server\.status$/\1- server.status.zqxvchild/'
expect 1 "positive: path through a string" "$tmp/nonobj"
needs "nonobject" 'server.status.zqxvchild.*NONOBJECT'

# 4. a declared path living only inside a COMMENT must not be picked up
fresh comment
mutate "$tmp/comment/chart/templates/rd-server.yaml" 's/^\([[:space:]]*\)- server\.status$/&\
\1# - server.zqxvincomment/'
expect 0 "negative: dash-item inside a comment is ignored" "$tmp/comment"
grep -q zqxvincomment "$tmp/out" && { echo "FAIL comment: comment text was extracted"; fail=1; }

# 5/6/7. synthetic roots: UNRESOLVABLE arms, and the identifier scope rule
mkroot() { # dir -> chart/{templates,assets}
  mkdir -p "$1/chart/templates" "$1/chart/assets"
}
asset() { # dir kind  (stdin = components.schemas.R body and GET schema)
  cat > "$1/chart/assets/$2.yaml"
}
rd() { # dir kind identifiers-line asf-line verbs...
  local d=$1 k=$2 ids=$3 asf=$4; shift 4
  {
    echo "spec:"; echo "  resource:"
    echo "    # - decoy-in-comment"
    echo "    identifiers:"; [ -n "$ids" ] && echo "      - $ids"
    echo "    additionalStatusFields:"; [ -n "$asf" ] && echo "      - $asf"
    echo "    verbsDescription:"
    for v in "$@"; do echo "      - action: $v"; done
  } > "$d/chart/templates/rd-$k.yaml"
}
GETDOC() { # body-schema-yaml (indented under schema:)
  cat <<DOC
paths:
  /things/{id}:
    get:
      responses:
        '200':
          content:
            application/json:
              schema:
$1
components:
  schemas: {}
DOC
}

mkroot "$tmp/unres"
# shellcheck disable=SC2016  # `$ref` is OpenAPI syntax inside a fixture document, not a shell expansion
GETDOC '                $ref: "#/components/schemas/Missing"' | asset "$tmp/unres" a
GETDOC '                type: object
                additionalProperties: true' | asset "$tmp/unres" b
GETDOC '                type: object' | asset "$tmp/unres" c
printf 'paths: {}\ncomponents:\n  schemas: {}\n' | asset "$tmp/unres" d
for k in a b c d; do rd "$tmp/unres" $k "" "thing.zqxvfield" get; done
expect 0 "UNRESOLVABLE is not a failure (4 causes)" "$tmp/unres"
needs "unresolvable" 'UNRESOLVABLE=4'
needs "unresolvable" 'OK=0 ABSENT=0 NONOBJECT=0'
for w in 'not in components' 'free-form additionalProperties' 'no declared properties' 'no GET 200 schema'; do needs "unresolvable cause" "$w"; done
grep -q 'ABSENT  ' "$tmp/out" && { echo "FAIL: an UNRESOLVABLE row was labelled ABSENT"; fail=1; }

# identifier scope: same absent identifier, kind WITH get -> out of scope; WITHOUT get -> finding
OBJ='                type: object
                properties:
                  thing:
                    type: object
                    properties:
                      id: {type: string}'
mkroot "$tmp/idget"
GETDOC "$OBJ" | asset "$tmp/idget" k
rd "$tmp/idget" k "zqxvident" "thing.id" get create
expect 0 "identifier out of scope when kind has get" "$tmp/idget"
needs "idget" 'identifiers out of scope (kind has get): 1'
mkroot "$tmp/idfind"
GETDOC "$OBJ" | asset "$tmp/idfind" k
rd "$tmp/idfind" k "zqxvident" "thing.id" findby create
expect 1 "identifier IN scope when kind has no get" "$tmp/idfind"
needs "idfind" 'zqxvident.*ABSENT'

# 8. VOID controls
expect 2 "void: missing root" "$tmp/does-not-exist"
mkdir -p "$tmp/empty/chart/templates"
expect 2 "void: no rd-* templates" "$tmp/empty"
fresh noasset
rm "$tmp/noasset/chart/assets/server.yaml"
expect 2 "void: asset missing for a declared kind" "$tmp/noasset"
exit "$fail"
