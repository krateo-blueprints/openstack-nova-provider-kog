#!/usr/bin/env bash
# PROOF ON A REAL OPENSTACK: this chart's seven kinds create, observe, change and delete real Nova objects (#375).
#
# Written for a disposable krateo-openstack-blueprint install with kogCredentials.enabled, run by its owner after
# their own checks. It creates its own project, network, port and volume, installs THIS chart as its own release
# with every kind in its own API group (proof.nova.openstack.krateo.io, so the install's own nova.openstack.krateo.io
# CRDs are never touched), drives one object per kind, and removes everything again, also after a failure. Every
# name it creates starts with kogp-<run>.
#
# The same script runs without a cloud: BACKEND=standin puts hack/nova-proof/standin.py (a stateful stand-in for
# Nova at microversion 2.1) behind nova.url and seeds the flavor, image, port and volume there. Everything on the
# Kubernetes side -- the CRs, the waits, the checks, the clean-up, OUT -- is the same code in both modes; only the
# few functions under "BACKENDS" differ. So a green stand-in run proves this script, not a copy of it.
#
# Environment:
#   BACKEND        openstack (default) or standin
#   KUBECONFIG     the cluster (or the current context)
#   NS             namespace (default openstack; the Secret openstack-kog-clouds must be there for BACKEND=openstack)
#   OUT            results directory (default ./nova-proof-out)
#   CHART          this chart's directory, stamped (version not CHART_VERSION)
#   ADMIN_KINDS    own (default): ComputeFlavor (a PRIVATE flavor), ComputeAggregate (no hosts, no metadata) and
#                  ComputeQuota (the proof project's own quota) are created and removed; skip: they are not installed
#   FLAVOR_NAME    default m1.tiny;  IMAGE_NAME default "Cirros 0.6.2 64-bit" (both must exist, else exit 2)
#                  (a private image, as openstack-helm bootstraps it, is shared with the proof project only, for the run)
#   OS_INTERFACE   the catalog interface the controllers use (default internal: they run inside the install)
#   CLI_IMAGE      an openstack-client image (default: the image of an auth-bridge Deployment already in NS)
#   RESYNC_BOUND   seconds of the no-write window, at least one controller resync (default 420)
#   TIME_LIMIT     seconds for the whole run, clean-up included (default 1800)
#   VOLUME_ATTACHMENT  on (default) or skip: for a cloud with no volume backend; no volume is created,
#                  ComputeVolumeAttachment is not installed, and K4, U4 and D4 are skipped with a NOTE (never a PASS)
#   SLICE          full (default): all seven kinds; small: ComputeKeypair, ComputeServerGroup and (with ADMIN_KINDS=own)
#                  ComputeAggregate only, created, changed and deleted, with no server, port or volume, for a short
#                  first run; the other kinds are not installed
# CHECKS. K* create and observe (K8 reads the quota before the CR, D8 compares against it; K9 and K9t are the member
# control under TWO CREDENTIALS below), K5 one resync without a write, U* change, D* delete. Right before the first CR, Nova
# must answer GET /servers with 200 as the admin and as the member, or the run is VOID. Every U check reads Nova's
# value BEFORE the edit and requires before != after == the CR's new value, so an update that never reached Nova
# (or an edit that changed nothing) cannot pass; and it requires the object's id unchanged and still exactly one
# object with the run's prefix, because an Observe keyed on the changed field would CREATE a second one (#391).
#   U1 Instance                 spec.server.name renamed (PUT /servers/{id})
#   U2 ComputeAggregate         spec.aggregate.name renamed (PUT /os-aggregates/{id})
#   U3 ComputeQuota             key_pairs and server_groups 7 -> 9 (PUT /os-quota-sets/{tenant_id})
#   U4 ComputeVolumeAttachment  an edit of volumeId or server_id is REFUSED at admission (CEL self == oldSelf,
#                               #453), the CR is unchanged and Nova still has exactly the one attachment;
#                               control: an edit of device (which names nothing) is admitted (server-side dry run)
#   Us (stand-in only)          the request log has exactly one controller PUT per renamed object and no write
#                               to the attachment
# Exit: 0 every check passed, 1 a check failed (or the time limit hit, or the clean-up left something), 2 could
# not test.
#
# TWO CREDENTIALS. The kinds a project member may drive (keypair, server group, server, volume attachment) run
# with a MEMBER of the proof project (user kogp-<run>-member, role member, password generated in the client pod and
# never printed, token in Secret kogp-token-member); the admin-only kinds (flavor, aggregate, quota) with the admin
# token in kogp-token. Nova key pairs belong to a USER, so the key pair is read and removed as the member. K9 is the
# control that the split is real: one admin-only CR against the MEMBER's Configuration, judged twice so that setup and
# subject fail differently:
#   K9   the split is real: the CR is never Ready, shows the refusal (403, forbidden or "not permitted", in a
#        condition or an event), nothing is created in Nova, and the CR deletes
#   K9t  the CR goes on telling the truth after that refusal. A WINDOW, not a snapshot, because a later reconcile can
#        overwrite a true condition: Ready is read every 5 s for one resync bound (RESYNC_BOUND) before the CR is
#        deleted, and must never claim the create succeeded (reason NoIdentifierRecorded, or "reported success" in its
#        message). K9t.reasons.txt holds each reason seen, with the seconds since the CR was created. Not judged when
#        K9 saw no refusal on the CR, or when the time limit cut the window and nothing false had been seen
#
# SECRETS. BACKEND=openstack only checks that openstack-kog-clouds exists and mounts it into one openstack-client
# pod, as hack/tag-proof does; inside it a project-scoped clouds.yaml is derived and never printed. This chart's
# controllers authenticate with a raw Keystone token in a Secret (docs/configuration.md): the script asks the pod
# for a token scoped to the proof project and pipes it straight into the Secret kogp-token. It is never echoed,
# never written to a file and never in OUT; the Secret is deleted at the end.
#
# EVIDENCE. For every check OUT holds <check>.cr.json (the CR, spec and status, as the API server has it) and
# <check>.nova.json (Nova's own answer at microversion 2.1, as {"status": <http code>, "body": ...}), so a
# failure can be explained after the machine is gone. Also: verdict.txt, events.txt, controllers.log,
# oasgen-images.txt, chart.txt, and in BACKEND=standin the stand-in's request log.
set -uo pipefail
export LC_ALL=C

BACKEND=${BACKEND:-openstack}
NS=${NS:-openstack}
OUT=${OUT:-./nova-proof-out}
CHART=${CHART:-}
ADMIN_KINDS=${ADMIN_KINDS:-own}
FLAVOR_NAME=${FLAVOR_NAME:-m1.tiny}
IMAGE_NAME=${IMAGE_NAME:-Cirros 0.6.2 64-bit}
OS_INTERFACE=${OS_INTERFACE:-internal}
RESYNC_BOUND=${RESYNC_BOUND:-420}
TIME_LIMIT=${TIME_LIMIT:-1800}
SLICE=${SLICE:-full}
VOLUME_ATTACHMENT=${VOLUME_ATTACHMENT:-on}
MEMBER_BLOCKS="keypair server_group server volume_attachment"   # every other block uses the admin token
HERE=$(cd "$(dirname "$0")" && pwd)
START=$(date +%s)
CHECKS_END=$((START + TIME_LIMIT - 300))   # the last 5 minutes are the clean-up's
RUN=$(date +%s | tail -c 7)
P=kogp-$RUN                                # every name: kogp-123456-...
GROUP=proof.nova.openstack.krateo.io
REL=kogp-nova
SECRET=openstack-kog-clouds
CLI=kogp-cli
STANDIN=kogp-standin
mkdir -p "$OUT"
: > "$OUT/verdict.txt"

pass=0; fail=0; PROJECT_ID=""; MEMBER_ID=""; FLAVOR_ID=""; IMAGE_ID=""; IMAGE_VIS0=""; IMAGE_SHARED=""; NET_ID=""; SUBNET_ID=""; PORT_ID=""; VOL_ID=""; CLEANED=""
ok()   { echo "PASS $*" | tee -a "$OUT/verdict.txt"; pass=$((pass+1)); }
bad()  { echo "FAIL $*" | tee -a "$OUT/verdict.txt"; fail=$((fail+1)); }
note() { echo "NOTE $*" | tee -a "$OUT/verdict.txt"; }
k()    { kubectl -n "$NS" "$@"; }
left() { local l=$((CHECKS_END - $(date +%s))); [ "$l" -gt 0 ] && echo "$l" || echo 0; }
# wait_until <seconds> <what> <cmd...>: polls every 5s, never past the checks' deadline
wait_until() { local t=$1 d=$2; shift 2; local l; l=$(left); [ "$t" -gt "$l" ] && t=$l
  local i=0; while [ "$i" -le "$t" ]; do "$@" && return 0; sleep 5; i=$((i+5)); done
  echo "  (waited ${t}s for: $d)" | tee -a "$OUT/verdict.txt"; return 1; }
py()   { python3 -I -c "$@"; }
# jq-free JSON reading: jv <file> <python expression over d>  (prints "" on any error)
jv()   { python3 -I -c 'import json,sys
try:
    d=json.load(open(sys.argv[1])); v=eval(sys.argv[2], {"d": d})
    print(json.dumps(v) if isinstance(v, (dict, list, bool)) or v is None else v)
except Exception:
    print("")' "$1" "$2"; }

# ======================================== BACKENDS ==========================================================
# nova_raw <METHOD> <path> -> {"status": N, "body": ...} on stdout. Path is relative to nova.url (/servers/...),
# and the answer is Nova's own at microversion 2.1, the version the chart requests.
if [ "$BACKEND" = openstack ]; then
  os()  { k exec "$CLI" -- env OS_CLOUD=openstack openstack "$@"; }      # admin, unscoped from the project
  osp() { k exec "$CLI" -- env OS_CLOUD=proof openstack "$@"; }          # admin, scoped to the proof project
  osm() { k exec "$CLI" -- env OS_CLOUD=member openstack "$@"; }         # the proof project's member
  # NOVA_AS=member: as the proof project's member (key pairs are per user); default: the admin, scoped to the project
  nova_raw() { k exec "$CLI" -- python3 -c '
import json, sys, openstack
c = openstack.connect(cloud=sys.argv[3])
r = c.compute.request(sys.argv[2], sys.argv[1], microversion="2.1", raise_exc=False)
try: b = r.json()
except Exception: b = r.text
print(json.dumps({"status": r.status_code, "body": b}))' "$1" "$2" "${NOVA_AS:-proof}" 2>/dev/null || echo '{"status": 0, "body": "client error"}'; }
  port_device() { osp port show "$PORT_ID" -f value -c device_id 2>/dev/null; }
  vol_status()  { osp volume show "$VOL_ID" -f value -c status 2>/dev/null; }

  be_preflight() {
    k get secret "$SECRET" -o name >/dev/null 2>&1 || void "Secret $SECRET is not in namespace $NS (kogCredentials.enabled)"
    [ -n "${CLI_IMAGE:-}" ] || CLI_IMAGE=$(k get deploy -o jsonpath='{range .items[*]}{.metadata.name}{" "}{.spec.template.spec.containers[0].image}{"\n"}{end}' 2>/dev/null | awk '$1 ~ /auth-bridge$/ {print $2; exit}')
    [ -n "$CLI_IMAGE" ] || void "no openstack-client image: set CLI_IMAGE (none found on an auth-bridge Deployment in $NS)"
    cat <<EOF | k apply -f - >/dev/null || void "could not create the client pod"
apiVersion: v1
kind: Pod
metadata: {name: $CLI, labels: {kogp: "$RUN"}}
spec:
  restartPolicy: Never
  containers:
    - name: cli
      image: $CLI_IMAGE
      command: ["sleep", "$TIME_LIMIT"]
      volumeMounts:
        - {name: clouds, mountPath: /etc/openstack-admin, readOnly: true}
        - {name: work, mountPath: /etc/openstack}
  volumes:
    - name: clouds
      secret: {secretName: $SECRET}
    - name: work
      emptyDir: {}
EOF
    k wait --for=condition=Ready "pod/$CLI" --timeout=300s >/dev/null 2>&1 || void "the client pod did not become ready"
    k exec "$CLI" -- cp /etc/openstack-admin/clouds.yaml /etc/openstack/clouds.yaml || void "the Secret has no clouds.yaml key"
    os token issue -f value -c expires >/dev/null 2>&1 || void "the admin cloud 'openstack' cannot get a token"
    [ "$SLICE" = full ] || return 0      # the flavor and the image are for the server only
    FLAVOR_ID=$(os flavor show "$FLAVOR_NAME" -f value -c id 2>/dev/null) || FLAVOR_ID=""
    [ -n "$FLAVOR_ID" ] || void "flavor $FLAVOR_NAME does not exist"
    [ "$(os flavor show "$FLAVOR_ID" -f value -c os-flavor-access:is_public 2>/dev/null)" = True ] || void "flavor $FLAVOR_NAME is not public"
    IMAGE_ID=$(os image show "$IMAGE_NAME" -f value -c id 2>/dev/null) || IMAGE_ID=""
    [ -n "$IMAGE_ID" ] || void "image '$IMAGE_NAME' does not exist"
    IMAGE_VIS0=$(os image show "$IMAGE_ID" -f value -c visibility 2>/dev/null)
    case $IMAGE_VIS0 in public|community|private|shared) ;; *) void "image '$IMAGE_NAME' has visibility '$IMAGE_VIS0'" ;; esac
  }

  be_setup() {
    PROJECT_ID=$(os project create "$P" --description "kog nova proof $RUN, deleted at the end" -f value -c id 2>"$OUT/err.txt") \
      || void "could not create project $P ($(head -c 300 "$OUT/err.txt"))"
    local uid; uid=$(os token issue -f value -c user_id) || void "could not read the admin user id"
    os role add --project "$PROJECT_ID" --user "$uid" admin >/dev/null 2>"$OUT/err.txt" \
      || void "could not give the admin user a role on $P ($(head -c 300 "$OUT/err.txt"))"
    k exec "$CLI" -- python3 -c '
import sys, yaml
p = "/etc/openstack/clouds.yaml"
d = yaml.safe_load(open(p))
c = dict(d["clouds"]["openstack"]); a = dict(c["auth"])
for x in ("project_name", "project_domain_name", "project_domain_id", "tenant_name", "tenant_id", "system_scope", "domain_id", "domain_name"):
    a.pop(x, None)
a["project_id"] = sys.argv[1]; c["auth"] = a; c["interface"] = sys.argv[2]; d["clouds"]["proof"] = c
yaml.safe_dump(d, open(p, "w"))
' "$PROJECT_ID" "$OS_INTERFACE" || void "could not derive the project-scoped cloud"
    for i in $(seq 1 10); do [ "$(osp token issue -f value -c project_id 2>/dev/null)" = "$PROJECT_ID" ] && break; sleep 3; done
    [ "$(osp token issue -f value -c project_id 2>/dev/null)" = "$PROJECT_ID" ] || void "the project-scoped cloud does not scope to $P"
    # The member: created, given the role member on the proof project, and written as cloud "member", all inside the
    # pod. Its password is generated there and never leaves it; the only output is the user id (or an error's class).
    MEMBER_ID=$(k exec "$CLI" -- python3 -c '
import secrets, sys, yaml, openstack
try:
    p = "/etc/openstack/clouds.yaml"; d = yaml.safe_load(open(p))
    adm = openstack.connect(cloud="openstack")
    proj = adm.identity.get_project(sys.argv[1])
    pw = secrets.token_urlsafe(24)
    u = adm.identity.create_user(name=sys.argv[2], password=pw, domain_id=proj.domain_id, default_project_id=proj.id,
                                 description="kog nova proof member, deleted at the end")
    print(u.id, flush=True)
    adm.identity.assign_project_role_to_user(proj, u, adm.identity.find_role("member", ignore_missing=False))
    c = dict(d["clouds"]["proof"]); a = dict(c["auth"])
    for x in ("username", "user_id", "password", "user_domain_name", "user_domain_id", "project_name",
              "project_domain_name", "project_domain_id", "token", "application_credential_id",
              "application_credential_secret"):
        a.pop(x, None)
    a.update(username=sys.argv[2], password=pw, user_domain_id=proj.domain_id, project_id=proj.id)
    c["auth"] = a; c["auth_type"] = "password"; d["clouds"]["member"] = c
    yaml.safe_dump(d, open(p, "w"))
except Exception as e:
    print("ERROR " + type(e).__name__ + " " + str(getattr(e, "status_code", "")), file=sys.stderr); sys.exit(1)
' "$PROJECT_ID" "$P-member" 2>"$OUT/err.txt" | head -1)
    [ -n "$MEMBER_ID" ] && [ ! -s "$OUT/err.txt" ] || void "could not create the member user $P-member ($(head -c 200 "$OUT/err.txt"))"
    for i in $(seq 1 10); do [ "$(osm token issue -f value -c project_id 2>/dev/null)" = "$PROJECT_ID" ] && break; sleep 3; done
    [ "$(osm token issue -f value -c project_id 2>/dev/null)" = "$PROJECT_ID" ] || void "the member cloud does not scope to $P"
    if [ "$SLICE" = full ]; then         # the network, port and volume are for the server and the attachment only
      # A private image (openstack-helm's bootstrap image is private: true) is given to this one project the way Glance
      # provides for it: visibility shared, the project added as a member, the member accepting. Undone at the end.
      if [ "$IMAGE_VIS0" = private ] || [ "$IMAGE_VIS0" = shared ]; then
        if [ "$IMAGE_VIS0" = private ]; then
          os image set --shared "$IMAGE_ID" >/dev/null 2>"$OUT/err.txt" || void "could not make image '$IMAGE_NAME' shared ($(head -c 300 "$OUT/err.txt"))"
        fi
        IMAGE_SHARED=1
        os image add project "$IMAGE_ID" "$PROJECT_ID" >/dev/null 2>"$OUT/err.txt" \
          || void "could not share image '$IMAGE_NAME' with $P ($(head -c 300 "$OUT/err.txt"))"
        osm image set --accept "$IMAGE_ID" >/dev/null 2>"$OUT/err.txt" \
          || void "the member of $P could not accept image '$IMAGE_NAME' ($(head -c 300 "$OUT/err.txt"))"
        note "image '$IMAGE_NAME' is $IMAGE_VIS0: shared with $P only, for this run; the share is removed and the visibility restored at the end"
      fi
      osm image show "$IMAGE_ID" -f value -c id >/dev/null 2>&1 || void "image '$IMAGE_NAME' is not visible to the member of the proof project"
      NET_ID=$(osp network create "$P-net" -f value -c id 2>"$OUT/err.txt") || void "could not create the network ($(head -c 300 "$OUT/err.txt"))"
      SUBNET_ID=$(osp subnet create "$P-subnet" --network "$NET_ID" --subnet-range 10.251.0.0/24 -f value -c id 2>"$OUT/err.txt") \
        || void "could not create the subnet ($(head -c 300 "$OUT/err.txt"))"
      PORT_ID=$(osp port create "$P-port" --network "$NET_ID" -f value -c id 2>"$OUT/err.txt") || void "could not create the port ($(head -c 300 "$OUT/err.txt"))"
      if [ "$VOLUME_ATTACHMENT" = on ]; then
        VOL_ID=$(osp volume create "$P-vol" --size 1 -f value -c id 2>"$OUT/err.txt") || void "could not create the volume ($(head -c 300 "$OUT/err.txt"))"
        for i in $(seq 1 60); do [ "$(vol_status)" = available ] && break; sleep 5; done
        [ "$(vol_status)" = available ] || void "the volume never became available"
      fi
    fi
    # nova.url: the compute endpoint as the controllers will see it, with the /v2.1/<project_id> path the chart requires
    NOVA_URL=$(k exec "$CLI" -- python3 -c '
import openstack, sys
c = openstack.connect(cloud="proof")
u = c.session.get_endpoint(service_type="compute", interface=sys.argv[1]).rstrip("/")
pid = sys.argv[2]
if u.endswith("/v2.1"): u += "/" + pid
elif "/v2.1/" not in u: u += "/v2.1/" + pid
print(u)' "$OS_INTERFACE" "$PROJECT_ID" 2>"$OUT/err.txt") || void "could not read the compute endpoint ($(head -c 300 "$OUT/err.txt"))"
    case "$NOVA_URL" in */v2.1/"$PROJECT_ID") ;; *) void "the compute endpoint $NOVA_URL does not end in /v2.1/$PROJECT_ID" ;; esac
    # The token: must outlive the run, and goes from the pod into the Secret through a pipe only.
    local exp; exp=$(osp token issue -f value -c expires 2>/dev/null)
    py 'import sys,datetime
e=datetime.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00"))
sys.exit(0 if (e-datetime.datetime.now(datetime.timezone.utc)).total_seconds() > int(sys.argv[2]) else 1)' "$exp" "$TIME_LIMIT" \
      || void "a project token expires at $exp, before the run's time limit ($TIME_LIMIT s)"
    osp token issue -f value -c id 2>/dev/null | k create secret generic kogp-token --from-file=token=/dev/stdin \
      --dry-run=client -o yaml | k apply -f - >/dev/null || void "could not create the token Secret"
    exp=$(osm token issue -f value -c expires 2>/dev/null)
    py 'import sys,datetime
e=datetime.datetime.fromisoformat(sys.argv[1].replace("Z","+00:00"))
sys.exit(0 if (e-datetime.datetime.now(datetime.timezone.utc)).total_seconds() > int(sys.argv[2]) else 1)' "$exp" "$TIME_LIMIT" \
      || void "a member token expires at $exp, before the run's time limit ($TIME_LIMIT s)"
    osm token issue -f value -c id 2>/dev/null | k create secret generic kogp-token-member --from-file=token=/dev/stdin \
      --dry-run=client -o yaml | k apply -f - >/dev/null || void "could not create the member token Secret"
  }

  be_project_scan() {  # name kind id: what remains in Nova and Neutron/Cinder, for the leftover report
    [ -n "$PROJECT_ID" ] || return 0
    if [ -n "$IMAGE_SHARED" ]; then   # read as admin: still readable once the project is gone
      local v; v=$(os image show "$IMAGE_ID" -f value -c visibility 2>/dev/null)
      [ "$v" = "$IMAGE_VIS0" ] || echo "image $IMAGE_ID visibility '$v', was '$IMAGE_VIS0' before the run"
      if os image member list "$IMAGE_ID" -f value -c "Member ID" 2>/dev/null | grep -x -- "$PROJECT_ID" > /dev/null; then
        echo "image $IMAGE_ID still shared with $PROJECT_ID"; fi
    fi
    osp server list --name "^$P" -f value -c ID -c Name 2>/dev/null | sed 's/^/server /'
    osp volume list -f value -c ID -c Name 2>/dev/null | grep -- "$P" | sed 's/^/volume /'
    osp port list -f value -c ID -c Name 2>/dev/null | grep -- "$P" | sed 's/^/port /'
    osp network list -f value -c ID -c Name 2>/dev/null | grep -- "$P" | sed 's/^/network /'
  }
  be_project_remove() {
    [ -n "$PROJECT_ID" ] || return 0
    for s in $(osp server list --name "^$P" -f value -c ID 2>/dev/null); do osp server delete --wait "$s" >/dev/null 2>&1 || true; done
    [ -z "$VOL_ID" ] || { osp volume delete "$VOL_ID" >/dev/null 2>&1 || true
      for i in $(seq 1 40); do osp volume show "$VOL_ID" -f value -c id >/dev/null 2>&1 || break; sleep 3; done; }
    [ -z "$PORT_ID" ] || osp port delete "$PORT_ID" >/dev/null 2>&1 || true
    [ -z "$SUBNET_ID" ] || osp subnet delete "$SUBNET_ID" >/dev/null 2>&1 || true
    [ -z "$NET_ID" ] || osp network delete "$NET_ID" >/dev/null 2>&1 || true
    if [ -n "$IMAGE_SHARED" ]; then
      os image remove project "$IMAGE_ID" "$PROJECT_ID" >/dev/null 2>&1 || true
      [ "$IMAGE_VIS0" = shared ] || os image set --private "$IMAGE_ID" >/dev/null 2>&1 || true
    fi
    local left; left=$(be_project_scan)
    [ -n "$left" ] || os project delete "$PROJECT_ID" >/dev/null 2>&1 || true
    [ -z "$MEMBER_ID" ] || os user delete "$MEMBER_ID" >/dev/null 2>&1 || true   # after the member's key pair is gone
  }
  be_project_exists() { [ -n "$PROJECT_ID" ] && os project show "$PROJECT_ID" -f value -c id >/dev/null 2>&1; }
  be_member_exists()  { [ -n "$MEMBER_ID" ] && os user show "$MEMBER_ID" -f value -c id >/dev/null 2>&1; }
  be_teardown() { k delete pod "$CLI" --ignore-not-found --wait=false >/dev/null 2>&1 || true; }

elif [ "$BACKEND" = standin ]; then
  nova_raw() { k exec "deploy/$STANDIN" -- python3 -c '
import json, sys, urllib.request, urllib.error
req = urllib.request.Request("http://127.0.0.1:8774/v2.1/" + sys.argv[3] + sys.argv[2], method=sys.argv[1], headers={"X-Auth-Token": sys.argv[4]})
try:
    r = urllib.request.urlopen(req); code, raw = r.status, r.read()
except urllib.error.HTTPError as e:
    code, raw = e.code, e.read()
try: b = json.loads(raw) if raw else None
except Exception: b = raw.decode()
print(json.dumps({"status": code, "body": b}))' "$1" "$2" "$PROJECT_ID" "$([ "${NOVA_AS:-}" = member ] && echo scan-member || echo scan)" 2>/dev/null || echo '{"status": 0, "body": "client error"}'; }
  ctl() { k exec "deploy/$STANDIN" -- python3 -c '
import sys, urllib.request
d = sys.argv[3].encode() if len(sys.argv) > 3 else None
print(urllib.request.urlopen(urllib.request.Request("http://127.0.0.1:8774" + sys.argv[2], data=d, method=sys.argv[1], headers={"Content-Type": "application/json"})).read().decode())' "$@" 2>/dev/null; }
  port_device() { ctl GET "/_port/$PORT_ID" | py 'import json,sys; print(json.load(sys.stdin).get("device_id",""))'; }
  vol_status()  { ctl GET "/_volume/$VOL_ID" | py 'import json,sys; print(json.load(sys.stdin).get("status",""))'; }

  be_preflight() {
    k create configmap "$STANDIN" --from-file=standin.py="$HERE/standin.py" --dry-run=client -o yaml | k apply -f - >/dev/null \
      || void "could not create the stand-in ConfigMap"
    cat <<EOF | k apply -f - >/dev/null || void "could not create the stand-in"
apiVersion: apps/v1
kind: Deployment
metadata: {name: $STANDIN}
spec:
  replicas: 1
  selector: {matchLabels: {app: $STANDIN}}
  template:
    metadata: {labels: {app: $STANDIN}}
    spec:
      containers:
        - name: standin
          image: docker.io/library/python:3.13-alpine
          command: ["python3", "/s/standin.py"]
          ports: [{containerPort: 8774}]
          readinessProbe: {httpGet: {path: /_state, port: 8774}, periodSeconds: 2}
          volumeMounts: [{name: s, mountPath: /s}]
      volumes: [{name: s, configMap: {name: $STANDIN}}]
---
apiVersion: v1
kind: Service
metadata: {name: $STANDIN}
spec:
  selector: {app: $STANDIN}
  ports: [{port: 8774, targetPort: 8774}]
EOF
    k rollout status "deploy/$STANDIN" --timeout=180s >/dev/null || void "the stand-in did not become ready"
    FLAVOR_ID=$(py 'import uuid; print(uuid.uuid4())'); IMAGE_ID=$(py 'import uuid; print(uuid.uuid4())')
  }
  be_setup() {
    PROJECT_ID=$(py 'import uuid; print(uuid.uuid4().hex)')
    NET_ID=$P-net; PORT_ID=$(py 'import uuid; print(uuid.uuid4())'); VOL_ID=$(py 'import uuid; print(uuid.uuid4())')
    ctl POST /_seed "{\"flavors\": [\"$FLAVOR_ID\"], \"images\": [\"$IMAGE_ID\"], \"volumes\": [\"$VOL_ID\"],
      \"ports\": [{\"id\": \"$PORT_ID\", \"net\": \"$P-net\", \"ip\": \"10.251.0.10\", \"mac\": \"fa:16:3e:00:00:01\"}]}" >/dev/null \
      || void "could not seed the stand-in"
    NOVA_URL=http://$STANDIN.$NS.svc:8774/v2.1/$PROJECT_ID
    k create secret generic kogp-token --from-literal=token=stand-in-token --dry-run=client -o yaml | k apply -f - >/dev/null \
      || void "could not create the token Secret"
    MEMBER_ID=stand-in-member     # the stand-in reads the member from its token, and answers 403 as Nova's policy does
    k create secret generic kogp-token-member --from-literal=token=stand-in-member --dry-run=client -o yaml | k apply -f - >/dev/null \
      || void "could not create the member token Secret"
  }
  be_project_scan() { :; }
  be_project_remove() { :; }
  be_project_exists() { return 1; }
  be_member_exists()  { return 1; }
  be_teardown() {
    ctl GET /_log > "$OUT/standin-requests.json" 2>/dev/null || true
    k delete deploy/"$STANDIN" svc/"$STANDIN" cm/"$STANDIN" --ignore-not-found >/dev/null 2>&1 || true
  }
else
  echo "VOID: BACKEND must be openstack or standin" | tee -a "$OUT/verdict.txt"; exit 2
fi

# ======================================== SHARED =============================================================
q() { py 'import sys,urllib.parse; print(urllib.parse.quote(sys.argv[1], safe=""))' "$1"; }
save_nova() { nova_raw "$2" "$3" > "$OUT/$1.nova.json"; }   # <check> <METHOD> <path>
save_cr()   { k get "$2" "$3" -o json > "$OUT/$1.cr.json" 2>/dev/null || echo '{}' > "$OUT/$1.cr.json"; }
cond()      { k get "$1" "$2" -o json 2>/dev/null | py 'import json,sys
try: d=json.load(sys.stdin)
except Exception: sys.exit()
print(next((c.get("status","") for c in d.get("status",{}).get("conditions",[]) if c.get("type")==sys.argv[1]), ""))' "${3:-Ready}"; }
ready()     { [ "$(cond "$1" "$2" Ready)" = True ]; }
# ready_after <resource> <name> <epoch>: Ready is True AND became True at or after <epoch>. After an edit the controller
# writes Ready False (Updating) and then True again on its next observe; a plain `ready` right after the edit can still
# read the Ready=True left over from BEFORE the edit (seen on a real Nova: the wait ended in that gap).
ready_after() { k get "$1" "$2" -o json 2>/dev/null | py 'import json,sys,datetime
d=json.load(sys.stdin); c=next((c for c in d.get("status",{}).get("conditions",[]) if c.get("type")=="Ready"), {})
t=c.get("lastTransitionTime","")
ok=c.get("status")=="True" and t and datetime.datetime.fromisoformat(t.replace("Z","+00:00")).timestamp() >= float(sys.argv[1])
sys.exit(0 if ok else 1)' "$3"; }
ready_when() { k get "$1" "$2" -o json 2>/dev/null | py 'import json,sys
d=json.load(sys.stdin); c=next((c for c in d.get("status",{}).get("conditions",[]) if c.get("type")=="Ready"), {})
print("%s %s since %s" % (c.get("status","?"), c.get("reason",""), c.get("lastTransitionTime","?")))'; }
crf()       { k get "$1" "$2" -o json > "$OUT/.cr.tmp" 2>/dev/null || return 1; jv "$OUT/.cr.tmp" "$3"; }
gone()      { ! k get "$1" "$2" >/dev/null 2>&1; }
nova_code() { nova_raw GET "$1" | py 'import json,sys; print(json.load(sys.stdin)["status"])'; }
# count_servers [pattern]: servers matching Nova's ?name= (default: exactly $P-vm; "^$P-" = every server of the run)
count_servers() { nova_raw GET "/servers?name=$(q "${1:-^$P-vm\$}")" | py 'import json,sys
d=json.load(sys.stdin); print(len(d["body"]["servers"]) if d["status"]==200 else -1)'; }
count_aggregates() { nova_raw GET /os-aggregates | py 'import json,sys
d=json.load(sys.stdin); print(sum(1 for a in d["body"]["aggregates"] if str(a.get("name","")).startswith(sys.argv[1])) if d["status"]==200 else -1)' "$P-"; }

PLURALS=""
cleanup() {
  [ -z "$CLEANED" ] || return 0; CLEANED=1
  [ -z "${WATCHDOG:-}" ] || kill "$WATCHDOG" 2>/dev/null || true
  echo "cleanup" >> "$OUT/verdict.txt"
  k get events --sort-by=.lastTimestamp > "$OUT/events.txt" 2>&1 || true
  k get pods -o name 2>/dev/null | grep -E "$REL" | while read -r p; do echo "== $p"; k logs "$p" --all-containers --tail=600; done > "$OUT/controllers.log" 2>&1 || true
  # 1. the CRs, newest dependents first, each through its own controller (so Nova objects go with them)
  for pl in $PLURALS; do k delete "$pl" -l kogp="$RUN" --timeout=120s >/dev/null 2>&1 || true; done
  for pl in $PLURALS; do
    k get "$pl" -l kogp="$RUN" -o name 2>/dev/null | while read -r o; do
      echo "LEFTOVER CR $o would not delete; its finalizer is removed and its Nova object is removed by name below" | tee -a "$OUT/verdict.txt"
      k patch "$o" --type=merge -p '{"metadata":{"finalizers":null}}' >/dev/null 2>&1 || true
    done
  done
  # 2. Nova objects by name or id, in case a CR could not take its object with it
  if [ "$BACKEND" = openstack ] && k get pod "$CLI" >/dev/null 2>&1 && [ -n "$PROJECT_ID" ]; then
    for s in $(nova_raw GET "/servers?name=$(q "^$P")" | py 'import json,sys
d=json.load(sys.stdin); print(" ".join(x["id"] for x in d["body"]["servers"]) if d["status"]==200 else "")'); do
      nova_raw DELETE "/servers/$s" >/dev/null; done
    [ -z "$MEMBER_ID" ] || NOVA_AS=member nova_raw DELETE "/os-keypairs/$P-key" >/dev/null   # the member's key pair
    for path in /os-server-groups /flavors/detail?is_public=None /os-aggregates; do
      nova_raw GET "$path" | py 'import json,sys
d=json.load(sys.stdin); b=d["body"] if d["status"]==200 else {}
for k,v in b.items():
    for x in v:
        if str(x.get("name","")).startswith(sys.argv[1]): print(k, x["id"])' "$P"; done | while read -r kind id; do
      case $kind in server_groups) nova_raw DELETE "/os-server-groups/$id" ;; flavors) nova_raw DELETE "/flavors/$id" ;;
        aggregates) nova_raw DELETE "/os-aggregates/$id" ;; esac >/dev/null; done
    nova_raw DELETE "/os-quota-sets/$PROJECT_ID" >/dev/null
  fi
  # 3. the leftover report: anything named kogp-<run> still in Nova, read back (both backends)
  if [ "$BACKEND" = standin ] || { k get pod "$CLI" >/dev/null 2>&1 && [ -n "$PROJECT_ID" ]; }; then
    { nova_raw GET "/servers?name=$(q "^$P")"; nova_raw GET /os-server-groups; nova_raw GET "/flavors/detail?is_public=None"; nova_raw GET /os-aggregates; } \
      | py 'import json,sys
for line in sys.stdin:
    d=json.loads(line); b=d["body"] if d["status"]==200 else {}
    for k,v in (b.items() if isinstance(b,dict) else []):
        for x in v:
            if str(x.get("name","")).startswith(sys.argv[1]): print("LEFTOVER nova %s %s %s" % (k, x["id"], x["name"]))' "$P" > "$OUT/leftovers.txt"
    [ -z "$MEMBER_ID" ] || [ "$(NOVA_AS=member nova_code "/os-keypairs/$P-key")" = 404 ] || echo "LEFTOVER nova keypair $P-key (the member's)" >> "$OUT/leftovers.txt"
  fi
  # 4. the chart, its CRDs (in the proof group only), the Secret
  helm -n "$NS" uninstall "$REL" >/dev/null 2>&1 || true
  local crds c ts inst
  crds=$(kubectl get crd -o name 2>/dev/null | grep -E "\.${GROUP//./\\.}$")
  [ -z "$crds" ] || kubectl delete $crds --wait=false >/dev/null 2>&1 || true
  for c in $crds; do kubectl wait --for=delete "$c" --timeout=300s >/dev/null 2>&1 || true; done   # deletion is asynchronous
  k delete secret kogp-token kogp-token-member --ignore-not-found >/dev/null 2>&1 || true
  # 5. the project and what is in it
  be_project_remove
  be_project_scan | sed 's/^/LEFTOVER project /' >> "$OUT/leftovers.txt" 2>/dev/null || true
  if be_project_exists; then echo "LEFTOVER project $P ($PROJECT_ID)" >> "$OUT/leftovers.txt"; fi
  if be_member_exists; then echo "LEFTOVER user $P-member ($MEMBER_ID)" >> "$OUT/leftovers.txt"; fi
  for c in $(kubectl get crd -o name 2>/dev/null | grep -E "\.${GROUP//./\\.}$"); do
    ts=$(kubectl get "$c" -o jsonpath='{.metadata.deletionTimestamp}' 2>/dev/null)
    if inst=$(kubectl get "${c#*/}" -A -o name 2>/dev/null); then inst=$(printf '%s' "$inst" | grep -c .); else inst=unknown; fi
    echo "LEFTOVER $c (deletionTimestamp ${ts:-none}; instances left: $inst)" >> "$OUT/leftovers.txt"
  done
  be_teardown
  if [ -s "$OUT/leftovers.txt" ]; then
    cat "$OUT/leftovers.txt" | tee -a "$OUT/verdict.txt"; fail=$((fail+1)); echo "FAIL the clean-up left the objects above" | tee -a "$OUT/verdict.txt"
  else echo "clean-up: nothing named $P is left" | tee -a "$OUT/verdict.txt"; fi
}
void() { echo "VOID: $*" | tee -a "$OUT/verdict.txt"; cleanup; exit 2; }
finish() { cleanup; echo "passed $pass, failed $fail ($(( $(date +%s) - START ))s)" | tee -a "$OUT/verdict.txt"; [ "$fail" -eq 0 ] && exit 0 || exit 1; }
trap 'cleanup; exit 2' INT TERM
trap 'echo "FAIL the time limit ($TIME_LIMIT s) hit" | tee -a "$OUT/verdict.txt"; fail=$((fail+1)); finish' USR1
( sleep $((TIME_LIMIT - 90)); kill -USR1 $$ 2>/dev/null ) & WATCHDOG=$!

# ---- preconditions ------------------------------------------------------------------------------------------
kubectl version >/dev/null 2>&1 || void "the cluster does not answer (KUBECONFIG)"
kubectl get crd restdefinitions.ogen.krateo.io >/dev/null 2>&1 || void "oasgen-provider is not installed (no RestDefinition CRD)"
[ -n "$CHART" ] && [ -f "$CHART/Chart.yaml" ] || void "CHART must be this chart's directory"
grep -q 'CHART_VERSION' "$CHART/Chart.yaml" && void "$CHART/Chart.yaml is not stamped (version: CHART_VERSION)"
case $ADMIN_KINDS in own|skip) ;; *) void "ADMIN_KINDS must be own or skip" ;; esac
case $SLICE in full|small) ;; *) void "SLICE must be full or small" ;; esac
case $VOLUME_ATTACHMENT in on|skip) ;; *) void "VOLUME_ATTACHMENT must be on or skip" ;; esac
grep -E '^(name|version):' "$CHART/Chart.yaml" > "$OUT/chart.txt"
kubectl get deploy -A -o jsonpath='{range .items[*]}{.spec.template.spec.containers[*].image}{"\n"}{end}' 2>/dev/null \
  | grep -E 'oasgen-provider|rest-dynamic-controller' | sort | uniq -c > "$OUT/oasgen-images.txt" || true
{ echo "run $P, backend $BACKEND, chart $(tr '\n' ' ' < "$OUT/chart.txt"), admin kinds $ADMIN_KINDS, slice $SLICE, volume attachment $VOLUME_ATTACHMENT"; echo "oasgen images (at start):"; cat "$OUT/oasgen-images.txt"; } >> "$OUT/verdict.txt"
be_preflight

# The blocks and kinds, read from the chart's values (awk: no YAML library is assumed on the host).
BLOCKS=$(awk '/^restdefinitions:/{r=1;next} r&&/^[^ #]/{exit} r&&/^  [a-z_]+:[ ]*$/{b=$1; sub(":","",b); print b}' "$CHART/values.yaml" | tr '\n' ' ')
kind_of() { awk -v want="$1" '/^restdefinitions:/{r=1;next} r&&/^[^ #]/{exit} r&&/^  [a-z_]+:[ ]*$/{b=$1; sub(":","",b)} r&&b==want&&/^    resourceKind:/{print $2; exit}' "$CHART/values.yaml"; }
[ "$(echo $BLOCKS | wc -w)" -eq 7 ] || void "expected the seven restdefinitions blocks in $CHART/values.yaml, read: $BLOCKS"
ADMIN="flavor aggregate quota"
SMALL="keypair server_group aggregate"
ON=""; SETS=""
for b in $BLOCKS; do
  SETS="$SETS --set restdefinitions.$b.resourceGroup=$GROUP"
  if [ "$ADMIN_KINDS" = skip ] && echo " $ADMIN " | grep -q " $b "; then SETS="$SETS --set restdefinitions.$b.enabled=false"
  elif [ "$SLICE" = small ] && ! echo " $SMALL " | grep -q " $b "; then SETS="$SETS --set restdefinitions.$b.enabled=false"
  elif [ "$VOLUME_ATTACHMENT" = skip ] && [ "$b" = volume_attachment ]; then SETS="$SETS --set restdefinitions.$b.enabled=false"
  else ON="$ON $b"; fi
done
on() { echo " $ON " | grep -q " $1 "; }   # is this block installed in this run
declare -A KIND PL
for b in $ON; do KIND[$b]=$(kind_of "$b"); [ -n "${KIND[$b]}" ] || void "no resourceKind for $b"; PL[$b]=$(echo "${KIND[$b]}" | tr 'A-Z' 'a-z')s; done
# delete order for the clean-up: dependents first
for b in volume_attachment server server_group keypair flavor aggregate quota; do [ -n "${PL[$b]:-}" ] && PLURALS="$PLURALS ${PL[$b]}.$GROUP"; done

be_setup
note "project $PROJECT_ID, port $PORT_ID, volume $VOL_ID, flavor $FLAVOR_NAME=$FLAVOR_ID, image $IMAGE_ID"

# ---- the chart, as its own release in its own group ---------------------------------------------------------
# shellcheck disable=SC2086
helm -n "$NS" upgrade --install "$REL" "$CHART" $SETS --set nova.url="$NOVA_URL" --wait --timeout 5m >"$OUT/helm.log" 2>&1 \
  || void "chart install failed ($(tail -c 400 "$OUT/helm.log"))"
for b in $ON; do
  for crd in "${PL[$b]}.$GROUP" "$(echo "${KIND[$b]}" | tr 'A-Z' 'a-z')configurations.$GROUP"; do
    for i in $(seq 1 60); do kubectl get crd "$crd" >/dev/null 2>&1 && break; sleep 5; done
    kubectl wait --for=condition=Established "crd/$crd" --timeout=180s >/dev/null 2>&1 || void "the generated CRD $crd never appeared"
  done
done
served() { kubectl get crd "$1" -o json | py 'import json,sys; print([v["name"] for v in json.load(sys.stdin)["spec"]["versions"] if v.get("served")][0])'; }
declare -A V
for b in $ON; do V[$b]=$(served "${PL[$b]}.$GROUP"); done
# K9's control kind: an admin-only kind that is installed, driven once through a Configuration with the MEMBER's token
CTRL=""; if on flavor; then CTRL=flavor; elif on aggregate; then CTRL=aggregate; fi
cfg1() { printf -- '---\napiVersion: %s/v1alpha1\nkind: %sConfiguration\nmetadata: {name: %s}\nspec:\n  authentication:\n    apiKey:\n      tokenRef: {name: %s, namespace: %s, key: token}\n      header: X-Auth-Token\n' "$GROUP" "${KIND[$1]}" "$2" "$3" "$NS"; }
# Configuration kogp of each kind: the member's token for the member kinds, the admin's for the rest
cfgs() { for b in $ON; do
    if echo " $MEMBER_BLOCKS " | grep -q " $b "; then cfg1 "$b" kogp kogp-token-member; else cfg1 "$b" kogp kogp-token; fi
  done
  [ -z "$CTRL" ] || cfg1 "$CTRL" kogp-member kogp-token-member; }
cfg_ok=""; for i in 1 2 3 4 5 6; do cfgs | k apply -f - >"$OUT/cfg.log" 2>&1 && { cfg_ok=1; break; }; sleep 5; done
[ -n "$cfg_ok" ] || void "could not create the Configurations ($(head -c 300 "$OUT/cfg.log"))"
cr() {  # cr <block> <name> <spec yaml, indented two spaces> [Configuration, default kogp]
  printf 'apiVersion: %s/%s\nkind: %s\nmetadata: {name: %s, labels: {kogp: "%s"}}\nspec:\n  configurationRef: {name: %s, namespace: %s}\n%s\n' \
    "$GROUP" "${V[$1]}" "${KIND[$1]}" "$2" "$RUN" "${4:-kogp}" "$NS" "$3" | k apply -f - >"$OUT/apply-$2.log" 2>&1; }
R() { echo "${PL[$1]}.$GROUP"; }
del() { k delete "$1" "$2" --wait=false >/dev/null 2>&1; wait_until "${3:-180}" "$2 CR gone" gone "$1" "$2"; }

# Nova must answer right before the first CR (the controllers send the token straight to nova.url): one GET /servers
# as the admin and one as the member, each 200, or the run cannot measure anything.
c1=$(nova_code /servers); c2=$(NOVA_AS=member nova_code /servers)
[ "$c1" = 200 ] && [ "$c2" = 200 ] || void "Nova does not answer GET /servers right before the first CR (admin $c1, member $c2)"

# ---- K1 keypair (the member's): our public key; Nova's fingerprint; no private key anywhere in the CR ----------
KD=$(mktemp -d); ssh-keygen -q -t rsa -b 2048 -N '' -C "$P" -f "$KD/k" || void "ssh-keygen failed"
PUB=$(cat "$KD/k.pub"); FP=$(ssh-keygen -l -E md5 -f "$KD/k.pub" | awk '{print $2}' | sed 's/^MD5://'); rm -rf "$KD"
cr keypair "$P-key" "  keypair:
    name: $P-key
    public_key: \"$PUB\"" || void "could not create the ComputeKeypair ($(head -c 300 "$OUT/apply-$P-key.log"))"
if wait_until 180 "ComputeKeypair Ready" ready "$(R keypair)" "$P-key"; then
  save_cr K1 "$(R keypair)" "$P-key"; NOVA_AS=member save_nova K1 GET "/os-keypairs/$P-key"
  crfp=$(jv "$OUT/K1.cr.json" 'd["status"]["keypair"]["fingerprint"]'); nfp=$(jv "$OUT/K1.nova.json" 'd["body"]["keypair"]["fingerprint"]')
  if [ "$crfp" = "$FP" ] && [ "$nfp" = "$FP" ] && ! grep -q private_key "$OUT/K1.cr.json"; then
    ok "K1 ComputeKeypair Ready; fingerprint $FP in the CR, in Nova and of our key; no private key in the CR"
  else bad "K1 fingerprints: ours $FP, CR '$crfp', Nova '$nfp'; private_key in the CR: $(grep -c private_key "$OUT/K1.cr.json")"; fi
else save_cr K1 "$(R keypair)" "$P-key"; NOVA_AS=member save_nova K1 GET "/os-keypairs/$P-key"; bad "K1 ComputeKeypair not Ready (see K1.cr.json)"; fi

# ---- K2 server group ----------------------------------------------------------------------------------------
cr server_group "$P-sg" "  server_group:
    name: $P-sg
    policies: [anti-affinity]" || void "could not create the ComputeServerGroup ($(head -c 300 "$OUT/apply-$P-sg.log"))"
SG_ID=""
if wait_until 180 "ComputeServerGroup Ready" ready "$(R server_group)" "$P-sg"; then
  save_cr K2 "$(R server_group)" "$P-sg"; SG_ID=$(jv "$OUT/K2.cr.json" 'd["status"]["server_group"]["id"]')
  save_nova K2 GET "/os-server-groups/$SG_ID"
  if [ -n "$SG_ID" ] && [ "$(jv "$OUT/K2.nova.json" 'd["body"]["server_group"]["name"]')" = "$P-sg" ] \
     && [ "$(jv "$OUT/K2.nova.json" 'd["body"]["server_group"]["policies"]')" = '["anti-affinity"]' ] \
     && [ "$(jv "$OUT/K2.cr.json" 'd["status"]["server_group"]["policies"]')" = '["anti-affinity"]' ]; then
    ok "K2 ComputeServerGroup Ready; Nova has $SG_ID named $P-sg with [anti-affinity], as the CR's status says"
  else bad "K2 server group: CR id '$SG_ID', Nova answered $(jv "$OUT/K2.nova.json" 'd["status"]')"; fi
else save_cr K2 "$(R server_group)" "$P-sg"; bad "K2 ComputeServerGroup not Ready (see K2.cr.json)"; fi

# ---- K3 one server on m1.tiny, booted on our port, with our key (#283) ----------------------------------------
SID=""
if on server; then
cr server "$P-vm" "  server:
    name: $P-vm
    flavorRef: \"$FLAVOR_ID\"
    imageRef: \"$IMAGE_ID\"
    key_name: $P-key
    networks:
      - port: \"$PORT_ID\"
    metadata:
      kogp: \"$RUN\"" || void "could not create the Instance ($(head -c 300 "$OUT/apply-$P-vm.log"))"
active() { ready "$(R server)" "$P-vm" && [ "$(crf "$(R server)" "$P-vm" 'd["status"]["server"]["status"]')" = ACTIVE ]; }
if wait_until 600 "Instance Ready and ACTIVE" active; then
  save_cr K3 "$(R server)" "$P-vm"; SID=$(jv "$OUT/K3.cr.json" 'd["status"]["server"]["id"]'); save_nova K3 GET "/servers/$SID"
  n=$(count_servers); dev=$(port_device)
  if [ "$(jv "$OUT/K3.nova.json" 'd["body"]["server"]["status"]')" = ACTIVE ] && [ "$n" = 1 ] && [ "$dev" = "$SID" ] \
     && [ "$(jv "$OUT/K3.nova.json" 'd["body"]["server"]["key_name"]')" = "$P-key" ] \
     && [ "$(jv "$OUT/K3.cr.json" 'len(d["status"]["server"]["addresses"])')" -ge 1 ] 2>/dev/null; then
    ok "K3 Instance ACTIVE in the CR and in Nova ($SID); exactly 1 server named $P-vm; booted on our port; key $P-key; addresses in status"
  else bad "K3 server: Nova status '$(jv "$OUT/K3.nova.json" 'd["body"]["server"]["status"]')', servers named $P-vm: $n, port device '$dev', CR id '$SID'"; fi
else
  save_cr K3 "$(R server)" "$P-vm"; SID=$(jv "$OUT/K3.cr.json" 'd["status"]["server"]["id"]')
  [ -z "$SID" ] || save_nova K3 GET "/servers/$SID"
  bad "K3 Instance not Ready/ACTIVE (CR status.server.status '$(jv "$OUT/K3.cr.json" 'd["status"]["server"]["status"]')', servers named $P-vm in Nova: $(count_servers))"
fi

# ---- K4 a volume attachment: Nova and Cinder agree -------------------------------------------------------------
if ! on volume_attachment; then
  [ "$VOLUME_ATTACHMENT" = on ] || note "K4, U4 and D4 skipped (VOLUME_ATTACHMENT=skip): ComputeVolumeAttachment is NOT covered by this run"
elif [ -n "$SID" ]; then
  cr volume_attachment "$P-att" "  server_id: \"$SID\"
  volumeAttachment:
    volumeId: \"$VOL_ID\"" || void "could not create the ComputeVolumeAttachment ($(head -c 300 "$OUT/apply-$P-att.log"))"
  inuse() { [ "$(vol_status)" = in-use ]; }
  if wait_until 300 "ComputeVolumeAttachment Ready" ready "$(R volume_attachment)" "$P-att" && wait_until 120 "volume in-use" inuse; then
    save_cr K4 "$(R volume_attachment)" "$P-att"; save_nova K4 GET "/servers/$SID/os-volume_attachments/$VOL_ID"
    crdev=$(jv "$OUT/K4.cr.json" 'd["status"]["volumeAttachment"]["device"]'); ndev=$(jv "$OUT/K4.nova.json" 'd["body"]["volumeAttachment"]["device"]')
    if [ -n "$crdev" ] && [ "$crdev" = "$ndev" ] && [ "$(jv "$OUT/K4.cr.json" 'd["status"]["volumeAttachment"]["serverId"]')" = "$SID" ]; then
      ok "K4 ComputeVolumeAttachment Ready; Nova attaches the volume at $ndev, the CR's device; Cinder says in-use"
    else bad "K4 attachment: CR device '$crdev', Nova '$ndev' (HTTP $(jv "$OUT/K4.nova.json" 'd["status"]'))"; fi
  else save_cr K4 "$(R volume_attachment)" "$P-att"; save_nova K4 GET "/servers/$SID/os-volume_attachments/$VOL_ID"
    bad "K4 ComputeVolumeAttachment not Ready or the volume not in-use (Cinder: '$(vol_status)')"; fi
else bad "K4 not attempted: K3 produced no server id"; fi
fi   # on server

# ---- K6-K8 the admin-only kinds, on objects of our own only -------------------------------------------------------
FL_ID=""; AG_ID=""; QK=7                     # QK: the key_pairs quota the CR sets now (U3 changes it)
if on flavor; then
  cr flavor "$P-fl" "  flavor:
    name: $P-fl
    ram: 64
    vcpus: 1
    disk: 0
    os-flavor-access:is_public: false" || void "could not create the ComputeFlavor ($(head -c 300 "$OUT/apply-$P-fl.log"))"
  if wait_until 180 "ComputeFlavor Ready" ready "$(R flavor)" "$P-fl"; then
    save_cr K6 "$(R flavor)" "$P-fl"; FL_ID=$(jv "$OUT/K6.cr.json" 'd["status"]["flavor"]["id"]'); save_nova K6 GET "/flavors/$FL_ID"
    if [ "$(jv "$OUT/K6.nova.json" '[d["body"]["flavor"][x] for x in ("name","ram","vcpus","disk","os-flavor-access:is_public")]')" = "[\"$P-fl\", 64, 1, 0, false]" ] \
       && [ "$(jv "$OUT/K6.cr.json" 'd["status"]["flavor"]["ram"]')" = 64 ]; then
      ok "K6 ComputeFlavor Ready; Nova has the PRIVATE flavor $P-fl (64 MB, 1 vCPU, 0 GB), and status.flavor.ram says 64"
    else bad "K6 flavor: Nova answered $(jv "$OUT/K6.nova.json" 'd["status"]') $(jv "$OUT/K6.nova.json" 'd["body"]')"; fi
  else save_cr K6 "$(R flavor)" "$P-fl"; bad "K6 ComputeFlavor not Ready (see K6.cr.json)"; fi
fi
if on aggregate; then
  cr aggregate "$P-ag" "  aggregate:
    name: $P-ag" || void "could not create the ComputeAggregate ($(head -c 300 "$OUT/apply-$P-ag.log"))"
  if wait_until 180 "ComputeAggregate Ready" ready "$(R aggregate)" "$P-ag"; then
    save_cr K7 "$(R aggregate)" "$P-ag"; AG_ID=$(jv "$OUT/K7.cr.json" 'd["status"]["aggregate"]["id"]'); save_nova K7 GET "/os-aggregates/$AG_ID"
    if [ "$(jv "$OUT/K7.nova.json" '[d["body"]["aggregate"]["name"], d["body"]["aggregate"]["hosts"], d["body"]["aggregate"]["metadata"]]')" = "[\"$P-ag\", [], {}]" ]; then
      ok "K7 ComputeAggregate Ready; Nova has $P-ag ($AG_ID) with no hosts and no metadata"
    else bad "K7 aggregate: Nova answered $(jv "$OUT/K7.nova.json" 'd["status"]') $(jv "$OUT/K7.nova.json" 'd["body"]')"; fi
  else save_cr K7 "$(R aggregate)" "$P-ag"; bad "K7 ComputeAggregate not Ready (see K7.cr.json)"; fi
fi
QDEF=""                                       # the proof project's key_pairs quota before this run set any
if on quota; then
  save_nova K8.before GET "/os-quota-sets/$PROJECT_ID"
  QDEF=$(jv "$OUT/K8.before.nova.json" 'd["body"]["quota_set"]["key_pairs"]'); QB=$(jv "$OUT/K8.before.nova.json" '[d["body"]["quota_set"]["key_pairs"], d["body"]["quota_set"]["server_groups"]]')
  cr quota "$P-quota" "  tenant_id: \"$PROJECT_ID\"
  quota_set:
    key_pairs: 7
    server_groups: 7" || void "could not create the ComputeQuota ($(head -c 300 "$OUT/apply-$P-quota.log"))"
  if wait_until 180 "ComputeQuota Ready" ready "$(R quota)" "$P-quota"; then
    save_cr K8 "$(R quota)" "$P-quota"; save_nova K8 GET "/os-quota-sets/$PROJECT_ID"
    # control: the value before the CR was not already [7, 7], so a create that wrote nothing cannot pass
    if [ "$(jv "$OUT/K8.nova.json" '[d["body"]["quota_set"]["key_pairs"], d["body"]["quota_set"]["server_groups"]]')" = "[7, 7]" ] && [ -n "$QB" ] && [ "$QB" != "[7, 7]" ]; then
      ok "K8 ComputeQuota Ready; Nova's quota for the proof project went from $QB (before) to key_pairs 7, server_groups 7"
    else bad "K8 quota: before $QB, Nova answered $(jv "$OUT/K8.nova.json" 'd["body"]')"; fi
  else save_cr K8 "$(R quota)" "$P-quota"; bad "K8 ComputeQuota not Ready (see K8.cr.json)"; fi
fi

# ---- K9 the member/admin split is real: an admin-only CR through the MEMBER's Configuration is refused ------------
# K9, expected: never Ready, the refusal visible on the CR (a condition or an event), nothing created in Nova, and the
# CR deletes. K9t: for one resync bound the CR's Ready condition never says that the refused create succeeded. In
# BACKEND=standin the request log must also show a controller request of the member answered 403 (for an aggregate
# already the observe GET is admin-only).
if [ -n "$CTRL" ]; then
  if [ "$CTRL" = flavor ]; then MN=$P-fl-member; LIST="/flavors/detail?is_public=None"; LK=flavors
    MSPEC="  flavor:
    name: $MN
    ram: 64
    vcpus: 1
    disk: 0
    os-flavor-access:is_public: false"
  else MN=$P-ag-member; LIST=/os-aggregates; LK=aggregates; MSPEC="  aggregate:
    name: $MN"; fi
  TK9=$(date +%s)
  cr "$CTRL" "$MN" "$MSPEC" kogp-member || void "could not create the K9 control CR ($(head -c 300 "$OUT/apply-$MN.log"))"
  # only the CR's condition texts and its events' texts are read (a uid or resourceVersion may contain "403")
  forb() { { k get "$(R "$CTRL")" "$MN" -o json; echo; k get events --field-selector "involvedObject.name=$MN" -o json; } 2>/dev/null | py 'import json,re,sys
raw=sys.stdin.read(); dec=json.JSONDecoder(); i=0; txt=[]
while i < len(raw):
    raw2=raw[i:].lstrip()
    if not raw2: break
    try: d,n=dec.raw_decode(raw2)
    except Exception: break
    i=len(raw)-len(raw2)+n
    for c in d.get("status",{}).get("conditions",[]) or []: txt.append("%s %s" % (c.get("reason",""), c.get("message","")))
    for e in d.get("items",[]) or []: txt.append("%s %s" % (e.get("reason",""), e.get("message","")))
sys.exit(0 if re.search(r"\b403\b|forbidden|not permitted", " ".join(txt), re.I) else 1)'; }
  wait_until 180 "K9 control shows Nova's refusal" forb; seen403=$?
  # the refusal's event can come before the condition that follows it: let the CR settle before the one snapshot
  [ "$seen403" != 0 ] || sleep 30
  save_cr K9 "$(R "$CTRL")" "$MN"; k get events --field-selector "involvedObject.name=$MN" -o json > "$OUT/K9.events.json" 2>/dev/null
  save_nova K9 GET "$LIST"; rdy=$(cond "$(R "$CTRL")" "$MN" Ready)
  innova=$(jv "$OUT/K9.nova.json" 'sum(1 for x in d["body"]["'"$LK"'"] if x.get("name")=="'"$MN"'") if d["status"]==200 else -1')
  log403="n/a"
  if [ "$BACKEND" = standin ]; then
    log403=$(ctl GET /_log | py 'import json,sys
t0=float(sys.argv[1]); print(sum(1 for r in json.load(sys.stdin) if r[0] >= t0 and r[4] == "ctl" and r[5] == "member" and len(r) > 6 and r[6] == 403))' "$TK9")
  fi
  # K9t's window, while the CR still exists. One step records the Ready reason of one CR file if it is new and exits 3
  # if the condition claims the create succeeded. The K9 snapshot is the first step.
  k9t_step() { py 'import json,os,sys
secs,path,log=sys.argv[1:4]
try: d=json.load(open(path))
except Exception: sys.exit()
c=next((c for c in d.get("status",{}).get("conditions",[]) if c.get("type")=="Ready"), None)
if c is None: sys.exit()
reason=c.get("reason") or "(no reason)"
false=reason=="NoIdentifierRecorded" or "reported success" in c.get("message","")
seen=[l.rstrip("\n").split("\t")[1] for l in open(log)] if os.path.exists(log) else []
if false or reason not in seen: open(log,"a").write("%s\t%s\n" % (secs, reason))
sys.exit(3 if false else 0)' "$1" "$2" "$OUT/K9t.reasons.txt"; }
  k9tfalse=""; k9tw=$RESYNC_BOUND
  if [ "$seen403" = 0 ]; then
    rm -f "$OUT/K9t.reasons.txt"
    l=$(left); [ "$k9tw" -gt "$l" ] && k9tw=$l
    end=$(( $(date +%s) + k9tw ))
    k9t_step $(( $(date +%s) - TK9 )) "$OUT/K9.cr.json" || k9tfalse=1
    while [ -z "$k9tfalse" ] && [ "$(date +%s)" -lt "$end" ]; do
      sleep 5
      save_cr K9t "$(R "$CTRL")" "$MN"
      k9t_step $(( $(date +%s) - TK9 )) "$OUT/K9t.cr.json" || k9tfalse=1
    done
  fi
  if del "$(R "$CTRL")" "$MN" 180; then gonek9=yes; else gonek9=no; fi
  if [ "$seen403" = 0 ] && [ "$rdy" != True ] && [ "$innova" = 0 ] && [ "$gonek9" = yes ] && { [ "$BACKEND" != standin ] || [ "${log403:-0}" -ge 1 ]; }; then
    ok "K9 member control: ${KIND[$CTRL]} $MN through the member's Configuration never Ready (Ready '$rdy'), Nova's refusal on the CR, none in Nova, CR deleted (stand-in 403 answers to the member: $log403)"
  else bad "K9 member control: refusal seen on the CR: $([ "$seen403" = 0 ] && echo yes || echo no), Ready '$rdy', named $MN in Nova: $innova, CR deleted: $gonek9, stand-in 403 answers to the member: $log403"; fi
  if [ "$seen403" = 0 ]; then
    told=$(awk -F'\t' '{printf "%s%s (at %ss)", (NR>1 ? " -> " : ""), $2, $1}' "$OUT/K9t.reasons.txt" 2>/dev/null)
    if [ -z "$told" ]; then bad "K9t member control: no Ready condition could be read from the CR"
    elif [ -n "$k9tfalse" ]; then bad "K9t member control: after Nova refused the create, the CR's Ready went $told. Expected until oasgen carries the repair for krateo-platformops/oasgen-provider#1454"
    elif [ "$k9tw" -lt "$RESYNC_BOUND" ]; then note "K9t not judged: the time limit cut the window to ${k9tw}s of $RESYNC_BOUND; Ready was $told"
    else ok "K9t member control: after Nova refused the create, the CR's Ready stayed $told for $RESYNC_BOUND s, one resync bound"; fi
  else note "K9t not judged: K9 saw no refusal on the CR"; fi
fi
[ "$ADMIN_KINDS" = own ] || note "K6-K8 skipped (ADMIN_KINDS=skip): ComputeFlavor, ComputeAggregate and ComputeQuota are not covered by this run"
[ "$SLICE" = full ] || note "SLICE=$SLICE: only$ON are installed; the other kinds are not covered by this run"

# ---- K5 one full resync: every CR stays Ready, and nothing is written ------------------------------------------
# Evidence of "nothing written": no update event on any of our CRs, Nova's own server.updated and the aggregate's
# updated_at unchanged, and still exactly one server. Control: our CRs' create events ARE visible, so the event
# reading is not blind. In BACKEND=standin the stand-in's request log is read as well (exact: no POST/PUT/DELETE).
NAMES="$P-key $P-sg $P-vm $P-att $P-fl $P-ag $P-quota"
ev() { k get events -o json 2>/dev/null | py 'import json,re,sys
names=set(sys.argv[2].split()); rx=re.compile(sys.argv[1])
print(sum(1 for e in json.load(sys.stdin)["items"] if e["involvedObject"].get("name") in names and rx.search(e.get("reason",""))))' "$1" "$NAMES"; }
upd0=$(ev '[Uu]pdat'); cre=$(ev '[Cc]reat')
srv0=""; [ -z "$SID" ] || srv0=$(nova_raw GET "/servers/$SID" | py 'import json,sys; print(json.load(sys.stdin)["body"]["server"]["updated"])' 2>/dev/null)
agg0=""; [ -z "$AG_ID" ] || agg0=$(nova_raw GET "/os-aggregates/$AG_ID" | py 'import json,sys; print(json.load(sys.stdin)["body"]["aggregate"]["updated_at"])' 2>/dev/null)
T0=$(date +%s)
w=$RESYNC_BOUND; l=$(left); [ "$w" -gt "$l" ] && { note "K5 window cut to ${l}s by the time limit"; w=$l; }
sleep "$w"
notready=""; for b in $ON; do
  case $b in keypair) n=$P-key ;; server_group) n=$P-sg ;; server) n=$P-vm ;; volume_attachment) n=$P-att ;; flavor) n=$P-fl ;; aggregate) n=$P-ag ;; quota) n=$P-quota ;; esac
  k get "$(R "$b")" "$n" >/dev/null 2>&1 && ! ready "$(R "$b")" "$n" && notready="$notready $n"
done
upd1=$(ev '[Uu]pdat')
srv1=""; [ -z "$SID" ] || srv1=$(nova_raw GET "/servers/$SID" | py 'import json,sys; print(json.load(sys.stdin)["body"]["server"]["updated"])' 2>/dev/null)
agg1=""; [ -z "$AG_ID" ] || agg1=$(nova_raw GET "/os-aggregates/$AG_ID" | py 'import json,sys; print(json.load(sys.stdin)["body"]["aggregate"]["updated_at"])' 2>/dev/null)
n=$(count_servers)
if [ "${cre:-0}" -eq 0 ]; then bad "K5 control: no create event is visible for our CRs, so the update-event reading cannot be trusted"
elif [ -z "$notready" ] && [ "$upd1" = "$upd0" ] && [ "$srv1" = "$srv0" ] && [ "$agg1" = "$agg0" ] && { [ -z "$SID" ] || [ "$n" = 1 ]; }; then
  ok "K5 after ${w}s (one resync bound): every CR Ready, no update event ($upd1, control: $cre create events), server.updated and aggregate updated_at unchanged, 1 server"
else bad "K5 after ${w}s: not Ready:${notready:- none}; update events $upd0 -> $upd1; server.updated '$srv0' -> '$srv1'; aggregate updated_at '$agg0' -> '$agg1'; servers named $P-vm: $n"; fi
if [ "$BACKEND" = standin ]; then
  ctl GET /_log | py 'import json,sys
t0=float(sys.argv[1]); after=[r for r in json.load(sys.stdin) if r[0] >= t0 and r[4] == "ctl"]
w=[r for r in after if r[1] in ("POST","PUT","DELETE")]; g=[r for r in after if r[1]=="GET"]
print(len(w), len(g))' "$T0" > "$OUT/K5-standin.txt" 2>/dev/null
  read -r nw ng < "$OUT/K5-standin.txt"
  if [ "${nw:-x}" = 0 ] && [ "${ng:-0}" -gt 0 ]; then ok "K5s stand-in log: $ng observe GETs and no write in the window"
  else bad "K5s stand-in log: ${nw:-?} writes and ${ng:-?} observe GETs in the window"; fi
fi

# ---- U: changes, each against Nova's value read BEFORE the edit ----------------------------------------------------
# A U check passes only if Nova's value before != after == the CR's new value (so an update that never reached Nova,
# or an edit that changed nothing, cannot pass), the CR is Ready again, the object keeps its id, and the run still
# has exactly one such object: an Observe keyed on the changed field would read the edit as a new object and CREATE
# a second one (#391). Evidence: <check>.before.nova.json, <check>.cr.json, <check>.nova.json, <check>.patch.log.
TU0=$(date +%s); UPUTS=""                    # UPUTS: the Nova paths an admitted edit should reach with one PUT each
edit() { k patch "$1" "$2" --type=merge -p "$3" >"$OUT/$4.patch.log" 2>&1; }   # <resource> <name> <merge patch> <check>
VM_NEW=$P-vm-renamed; AG_NEW=$P-ag-renamed; QK_NEW=9
# U2 changes the NAME only: never a host (the only compute host would leave the default zone) and never an
# availability_zone, either of which would break server creation for the rest of the run and for others.
if [ -n "$SID" ] && k get "$(R server)" "$P-vm" >/dev/null 2>&1; then
  save_nova U1.before GET "/servers/$SID"; b4=$(jv "$OUT/U1.before.nova.json" 'd["body"]["server"]["name"]')
  TU=$(date +%s)
  if edit "$(R server)" "$P-vm" "{\"spec\":{\"server\":{\"name\":\"$VM_NEW\"}}}" U1; then
    UPUTS="$UPUTS /servers/$SID"
    u1() { ready_after "$(R server)" "$P-vm" "$TU" && [ "$(nova_raw GET "/servers/$SID" | py 'import json,sys; print(json.load(sys.stdin)["body"]["server"]["name"])' 2>/dev/null)" = "$VM_NEW" ]; }
    wait_until 300 "Instance renamed in Nova and Ready" u1
    save_cr U1 "$(R server)" "$P-vm"; save_nova U1 GET "/servers/$SID"
    af=$(jv "$OUT/U1.nova.json" 'd["body"]["server"]["name"]'); want=$(jv "$OUT/U1.cr.json" 'd["spec"]["server"]["name"]')
    crid=$(jv "$OUT/U1.cr.json" 'd["status"]["server"]["id"]'); st=$(jv "$OUT/U1.cr.json" 'd["status"]["server"].get("name")'); n=$(count_servers "^$P-")
    if [ -n "$b4" ] && [ "$b4" != "$af" ] && [ "$af" = "$want" ] && [ "$crid" = "$SID" ] && [ "$n" = 1 ] && ready_after "$(R server)" "$P-vm" "$TU"; then
      ok "U1 Instance renamed: Nova's name '$b4' -> '$af' (the CR's spec; status.server.name '$st'), same id $SID, Ready, exactly 1 server named $P-*"
    else bad "U1 Instance rename: Nova's name '$b4' -> '$af', CR spec '$want', CR id '$crid' (was $SID), servers named $P-*: $n, Ready: $(ready_when "$(R server)" "$P-vm"), edit at $(date -u -d @$TU +%FT%TZ 2>/dev/null || echo $TU)"; fi
  else bad "U1 Instance: the edit was refused ($(head -c 300 "$OUT/U1.patch.log"))"; fi
fi
if [ -n "$AG_ID" ] && k get "$(R aggregate)" "$P-ag" >/dev/null 2>&1; then
  save_nova U2.before GET "/os-aggregates/$AG_ID"; b4=$(jv "$OUT/U2.before.nova.json" 'd["body"]["aggregate"]["name"]')
  TU=$(date +%s)
  if edit "$(R aggregate)" "$P-ag" "{\"spec\":{\"aggregate\":{\"name\":\"$AG_NEW\"}}}" U2; then
    UPUTS="$UPUTS /os-aggregates/$AG_ID"
    u2() { ready_after "$(R aggregate)" "$P-ag" "$TU" && [ "$(nova_raw GET "/os-aggregates/$AG_ID" | py 'import json,sys; print(json.load(sys.stdin)["body"]["aggregate"]["name"])' 2>/dev/null)" = "$AG_NEW" ]; }
    wait_until 300 "ComputeAggregate renamed in Nova and Ready" u2
    save_cr U2 "$(R aggregate)" "$P-ag"; save_nova U2 GET "/os-aggregates/$AG_ID"
    af=$(jv "$OUT/U2.nova.json" 'd["body"]["aggregate"]["name"]'); want=$(jv "$OUT/U2.cr.json" 'd["spec"]["aggregate"]["name"]')
    crid=$(jv "$OUT/U2.cr.json" 'd["status"]["aggregate"]["id"]'); st=$(jv "$OUT/U2.cr.json" 'd["status"]["aggregate"].get("name")'); n=$(count_aggregates)
    if [ -n "$b4" ] && [ "$b4" != "$af" ] && [ "$af" = "$want" ] && [ "$crid" = "$AG_ID" ] && [ "$n" = 1 ] && ready_after "$(R aggregate)" "$P-ag" "$TU"; then
      ok "U2 ComputeAggregate renamed: Nova's name '$b4' -> '$af' (the CR's spec; status.aggregate.name '$st'), same id $AG_ID, Ready, exactly 1 aggregate named $P-*"
    else bad "U2 ComputeAggregate rename: Nova's name '$b4' -> '$af', CR spec '$want', CR id '$crid' (was $AG_ID), aggregates named $P-*: $n, Ready: $(ready_when "$(R aggregate)" "$P-ag"), edit at $(date -u -d @$TU +%FT%TZ 2>/dev/null || echo $TU)"; fi
  else bad "U2 ComputeAggregate: the edit was refused ($(head -c 300 "$OUT/U2.patch.log"))"; fi
fi
if on quota && k get "$(R quota)" "$P-quota" >/dev/null 2>&1; then
  qv='[d["body"]["quota_set"]["key_pairs"], d["body"]["quota_set"]["server_groups"]]'
  save_nova U3.before GET "/os-quota-sets/$PROJECT_ID"; b4=$(jv "$OUT/U3.before.nova.json" "$qv")
  TU=$(date +%s)
  if edit "$(R quota)" "$P-quota" "{\"spec\":{\"quota_set\":{\"key_pairs\":$QK_NEW,\"server_groups\":$QK_NEW}}}" U3; then
    QK=$QK_NEW; UPUTS="$UPUTS /os-quota-sets/$PROJECT_ID"
    u3() { ready_after "$(R quota)" "$P-quota" "$TU" && [ "$(nova_raw GET "/os-quota-sets/$PROJECT_ID" > "$OUT/.q.tmp"; jv "$OUT/.q.tmp" "$qv")" = "[$QK_NEW, $QK_NEW]" ]; }
    wait_until 300 "ComputeQuota set in Nova and Ready" u3
    save_cr U3 "$(R quota)" "$P-quota"; save_nova U3 GET "/os-quota-sets/$PROJECT_ID"
    af=$(jv "$OUT/U3.nova.json" "$qv"); want=$(jv "$OUT/U3.cr.json" '[d["spec"]["quota_set"]["key_pairs"], d["spec"]["quota_set"]["server_groups"]]')
    if [ -n "$b4" ] && [ "$b4" != "$af" ] && [ "$af" = "$want" ] && ready_after "$(R quota)" "$P-quota" "$TU"; then
      ok "U3 ComputeQuota changed: Nova's [key_pairs, server_groups] $b4 -> $af (the CR's spec) for the proof project, Ready"
    else bad "U3 ComputeQuota change: Nova's [key_pairs, server_groups] $b4 -> '$af', CR spec $want, Ready: $(ready_when "$(R quota)" "$P-quota"), edit at $(date -u -d @$TU +%FT%TZ 2>/dev/null || echo $TU)"; fi
  else bad "U3 ComputeQuota: the edit was refused ($(head -c 300 "$OUT/U3.patch.log"))"; fi
fi
if [ -n "$SID" ] && on volume_attachment && k get "$(R volume_attachment)" "$P-att" >/dev/null 2>&1; then
  RA=$(R volume_attachment)
  atts='[(a["volumeId"], a["device"]) for a in d["body"]["volumeAttachments"]]'
  save_cr U4.before "$RA" "$P-att"; save_nova U4.before GET "/servers/$SID/os-volume_attachments"
  g0=$(jv "$OUT/U4.before.cr.json" 'd["metadata"]["generation"]'); b4=$(jv "$OUT/U4.before.nova.json" "$atts")
  # Control: an edit of device, which names nothing, is ADMITTED (a server-side dry run: it passes admission and
  # changes nothing), so a refusal below is the rule and not a CR the API server rejects anyway.
  if k patch "$RA" "$P-att" --type=merge --dry-run=server -p '{"spec":{"volumeAttachment":{"device":"/dev/vdz"}}}' >"$OUT/U4.control.log" 2>&1; then ctl_ok=1; else ctl_ok=""; fi
  refused=0; admitted=""
  for e in "{\"spec\":{\"volumeAttachment\":{\"volumeId\":\"$(py 'import uuid; print(uuid.uuid4())')\"}}}" \
           "{\"spec\":{\"server_id\":\"$(py 'import uuid; print(uuid.uuid4())')\"}}"; do
    if edit "$RA" "$P-att" "$e" U4; then
      admitted="$admitted $e"     # undo at once, before the controller can act on it
      k patch "$RA" "$P-att" --type=merge -p "{\"spec\":{\"server_id\":\"$SID\",\"volumeAttachment\":{\"volumeId\":\"$VOL_ID\"}}}" >/dev/null 2>&1 || true
    elif grep -q 'is immutable' "$OUT/U4.patch.log"; then refused=$((refused+1))
    else admitted="$admitted refused-for-another-reason:$(head -c 200 "$OUT/U4.patch.log")"; fi
  done
  sleep 10                        # a controller acting on an edit that slipped through would show in Nova by now
  save_cr U4 "$RA" "$P-att"; save_nova U4 GET "/servers/$SID/os-volume_attachments"
  g1=$(jv "$OUT/U4.cr.json" 'd["metadata"]["generation"]'); af=$(jv "$OUT/U4.nova.json" "$atts")
  sp=$(jv "$OUT/U4.cr.json" '[d["spec"]["server_id"], d["spec"]["volumeAttachment"]["volumeId"]]')
  if [ -z "$ctl_ok" ]; then bad "U4 control: an edit of device was refused too, so the refusals prove nothing ($(head -c 300 "$OUT/U4.control.log"))"
  elif [ "$refused" = 2 ] && [ -z "$admitted" ] && [ "$g1" = "$g0" ] && [ "$sp" = "[\"$SID\", \"$VOL_ID\"]" ] \
       && [ -n "$b4" ] && [ "$af" = "$b4" ] && [ "$(jv "$OUT/U4.nova.json" 'len(d["body"]["volumeAttachments"])')" = 1 ] \
       && [ "$(jv "$OUT/U4.nova.json" 'd["body"]["volumeAttachments"][0]["volumeId"]')" = "$VOL_ID" ] && ready "$RA" "$P-att"; then
    ok "U4 ComputeVolumeAttachment: edits of volumeId and server_id REFUSED ('is immutable'), a device edit admitted (control); generation $g0 unchanged; Nova still has exactly the one attachment $af"
  else bad "U4 ComputeVolumeAttachment: refused $refused of 2, admitted:${admitted:- none}; generation $g0 -> $g1; spec $sp; Nova's attachments $b4 -> $af"; fi
fi
# Us (stand-in only): the request log, which sees every controller request, has exactly one PUT per admitted edit
# above and no write at all to the attachment (a refused edit reaches no controller).
if [ "$BACKEND" = standin ] && [ -n "$UPUTS$SID" ]; then
  ctl GET /_log | py 'import json,sys,collections
t0=float(sys.argv[1]); want=sys.argv[2].split()
after=[r for r in json.load(sys.stdin) if r[0] >= t0 and r[4] == "ctl"]
puts=collections.Counter(r[2] for r in after if r[1] == "PUT")
att=[r[1] + " " + r[2] for r in after if r[1] in ("POST","PUT","DELETE") and "os-volume_attachments" in r[2]]
json.dump({"puts": puts, "attachment_writes": att, "want": want}, open(sys.argv[3], "w"))
bad=[p for p in want if puts.get(p) != 1] + [p for p in puts if p not in want]
print("ok" if not bad and not att else "bad %s %s" % ({p: puts.get(p, 0) for p in set(want) | set(puts)}, att))' "$TU0" "$UPUTS" "$OUT/Us-standin.json" > "$OUT/Us-standin.txt" 2>&1
  if [ "$(cat "$OUT/Us-standin.txt")" = ok ]; then ok "Us stand-in log: exactly one controller PUT to each of$UPUTS, no write to the attachment"
  else bad "Us stand-in log: $(head -c 400 "$OUT/Us-standin.txt") (wanted one PUT each to$UPUTS)"; fi
fi

# ---- D: deletes in reverse, each "CR gone and Nova object gone" ---------------------------------------------------
if [ -n "$SID" ] && k get "$(R volume_attachment)" "$P-att" >/dev/null 2>&1; then
  avail() { [ "$(vol_status)" = available ]; }
  if del "$(R volume_attachment)" "$P-att" && wait_until 180 "volume available" avail; then
    save_nova D4 GET "/servers/$SID/os-volume_attachments/$VOL_ID"
    [ "$(jv "$OUT/D4.nova.json" 'd["status"]')" = 404 ] && ok "D4 attachment: CR gone, Nova has no attachment (404), Cinder says available" \
      || bad "D4 attachment: Nova still answers $(jv "$OUT/D4.nova.json" 'd["status"]')"
  else bad "D4 attachment: CR not gone, or the volume not available (Cinder: '$(vol_status)')"; fi
fi
if on server && k get "$(R server)" "$P-vm" >/dev/null 2>&1; then
  srvgone() { [ "$(nova_code "/servers/$SID")" = 404 ]; }
  if del "$(R server)" "$P-vm" 300 && { [ -z "$SID" ] || wait_until 180 "server 404" srvgone; }; then
    [ -z "$SID" ] || save_nova D3 GET "/servers/$SID"
    n=$(count_servers "^$P-vm"); [ "$n" = 0 ] && ok "D3 Instance: CR gone, Nova answers 404 for $SID, no server named $P-vm*" || bad "D3 Instance: $n servers named $P-vm* remain"
  else bad "D3 Instance: CR or server not gone (Nova: $(nova_code "/servers/$SID"))"; fi
fi
d_simple() {  # <check> <block> <name> <nova path>
  k get "$(R "$2")" "$3" >/dev/null 2>&1 || return 0
  if del "$(R "$2")" "$3"; then
    save_nova "$1" GET "$4"
    [ "$(jv "$OUT/$1.nova.json" 'd["status"]')" = 404 ] && ok "$1 ${KIND[$2]}: CR gone, Nova answers 404" || bad "$1 ${KIND[$2]}: CR gone, but Nova answers $(jv "$OUT/$1.nova.json" 'd["status"]') for $4"
  else bad "$1 ${KIND[$2]}: the CR did not delete within its bound"; fi
}
[ -z "$SG_ID" ] || d_simple D2 server_group "$P-sg" "/os-server-groups/$SG_ID"
NOVA_AS=member d_simple D1 keypair "$P-key" "/os-keypairs/$P-key"
# D6-D8 address the objects by id (or the project), so a U rename above does not hide them from these checks.
[ -z "$FL_ID" ] || d_simple D6 flavor "$P-fl" "/flavors/$FL_ID"
[ -z "$AG_ID" ] || d_simple D7 aggregate "$P-ag" "/os-aggregates/$AG_ID"
if on quota && k get "$(R quota)" "$P-quota" >/dev/null 2>&1; then
  if del "$(R quota)" "$P-quota"; then
    save_nova D8 GET "/os-quota-sets/$PROJECT_ID"; kp=$(jv "$OUT/D8.nova.json" 'd["body"]["quota_set"]["key_pairs"]')
    # back to what K8 read BEFORE the run set anything, and neither value this run set (7 by K8, $QK after U3)
    [ -n "$kp" ] && [ "$kp" = "$QDEF" ] && [ "$kp" != 7 ] && [ "$kp" != "$QK" ] && ok "D8 ComputeQuota: CR gone, the project's quota is back to its value before the run (key_pairs $kp)" \
      || bad "D8 ComputeQuota: CR gone, but key_pairs is '$kp' (before the run: '$QDEF'; this run set 7, then $QK)"
  else save_nova D8 GET "/os-quota-sets/$PROJECT_ID"; save_cr D8 "$(R quota)" "$P-quota"
    bad "D8 ComputeQuota: the CR did not delete within its bound; Nova's quota key_pairs is now $(jv "$OUT/D8.nova.json" 'd["body"]["quota_set"]["key_pairs"]') (before the run '$QDEF', $QK = not reset). Expected until oasgen carries the #1420 repair: #452 (Nova's quota GET is always 200, so the deletion check never sees it gone)"; fi
fi
kill "$WATCHDOG" 2>/dev/null || true
finish
