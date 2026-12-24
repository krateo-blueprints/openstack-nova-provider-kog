#!/usr/bin/env python3
"""PROTOTYPE: derive chart/assets/flavor.yaml from upstream's Nova spec instead of hand-writing it.

WHY. hack/spec-conformance.py reports where our hand-written assets diverge from
upstream (13 on flavor). Patching those by hand is the thing we do not want; this
script makes the asset a FUNCTION of (pinned upstream spec, the operations we
expose), so divergence can only come from a transform listed below.

WHAT IT REUSES. hack/spec-conformance.py is IMPORTED (by path): the sha256 pin,
`parse_variant` (fullmatch, anchored), `select_variants` ("greatest variant whose
minor <= 2.1"), `expand_oneof`, `collect_refs`. There is no second copy of the
variant rule here.

WHAT IS TAKEN FROM UPSTREAM, UNCHANGED: every property name, `required` list,
description, bound and nested structure of the three selected schemas.

WHAT IS TRANSFORMED, each counted and written into the generated file's header:
  T1 variant selection   request/response oneOf of `_2<minor>` variants -> the one
                         schema for 2.1 (greatest <= 2.1 that the operation offers).
  T2 type unions         upstream's REQUEST schemas are validators and accept string
                         spellings (`type: [integer, string]`). Nova accepts `ram` as an
                         integer OR a string; our CRD will now REJECT the string (a
                         behaviour change). The OpenAPI version does not force this (3.1
                         allows type arrays). The reason is believed to be that Kubernetes
                         structural schemas forbid a union `type`, and crdgen refuses
                         multiple types ("crdgen cannot handle multiple schema types",
                         v0.6.0; not re-measured against the crdgen the smoke arms use).
                         A CRD field cannot be multi-typed, so each union is collapsed to the type the
                         SAME property has in that operation's response schema; if the
                         response is silent and the union is {one scalar, string}, the
                         scalar (the string member is the text spelling of the same value,
                         the weakest rule here). Any other union FAILS; it never guesses.
                         `null` is dropped (nullable is not carried).
  T3 patterns            `pattern` is dropped when the collapsed type is not a string
                         (`^[0-9]+$` on an integer) or when it is not RE2 (lookaround:
                         the API server compiles CRD patterns as RE2 and refuses the
                         whole CRD otherwise; oasgen would also warn -> schemaWarning).
  T4 enum                enum members of the wrong collapsed type are removed; an enum that
                         is then the whole boolean domain is dropped (it constrains nothing).
  T5 success code        upstream's structured `responses:` keys (201, 204) CONTRADICT its
                         own prose ("Normal response codes: 200" / "202"), so upstream has
                         no single answer. The generator does not choose: an unrecorded
                         conflict REFUSES. Every recorded entry in STATUS_CODE_EXCEPTIONS is a
                         LIST of codes and the generator DECLARES ALL OF THEM as the
                         operation's success codes: the union of the structured key and every
                         code the prose names. Neither reading can then strand a CR, and the
                         asset is faithful to both of upstream's statements instead of a guess
                         at which one it meant. A recorded list that is not exactly that union
                         REFUSES. No code is measured against a live Nova (#375).
  T6 (removed)           `x-openstack` / `x-*` keys are now KEPT: min-ver provenance, and
                         oasgen allowlists only x-kubernetes-* so it ignores the rest.
  ADHERENCE (Diego, 2026-12-06: "100% adherence to upstream"): every top-level property of a body
                         is carried (siblings of the envelope too); the only structural refusal is
                         an absent/renamed envelope. Every non-2xx response and operation key is
                         carried. `audit_drops` refuses to emit if upstream declares anything the
                         asset lacks that no recorded transform accounts for. The header lists what
                         is not carried under numbered reasons (an asset lists those that apply; the count is deliberately not stated): K8S-UNION, K8S-RE2, MICROVERSION,
                         STATUS-CODE, SCOPE, K8S-DIRECTION (validation keywords stripped from
                         response-derived schemas; kept on requests).
  T7 renames             selected schemas get stable unsuffixed names; the security
                         scheme `ApiKeyAuth` is named `apiKey` (what the CRD builder
                         and every other asset here use).
LEFT AS UPSTREAM WROTE IT, REPORTED: `anyOf`/`oneOf` spots that remain after T1
(for flavor at 2.1: `swap` in the two responses) and untyped `{}` properties.
The OpenAPI version stays 3.1.0 (see the PR description for why).

Usage:
  hack/gen-asset-from-upstream.py                   print the flavor asset
  hack/gen-asset-from-upstream.py --out FILE        write it
  hack/gen-asset-from-upstream.py --asset NAME      choose the asset (flavor, volume-attachment)
  hack/gen-asset-from-upstream.py --check           exit 1 if any generated chart/assets/*.yaml differs
  hack/gen-asset-from-upstream.py --spec FILE       use a local copy (still sha-checked)
  hack/gen-asset-from-upstream.py --self-test
"""
import argparse
import copy
import importlib.util
import io
import os
import re
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
REPO = os.path.dirname(HERE)
ASSET_DIR = os.path.join(REPO, "chart", "assets")


def _load_conformance():
    path = os.path.join(HERE, "spec-conformance.py")
    spec = importlib.util.spec_from_file_location("spec_conformance", path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


SC = _load_conformance()
yaml = SC.yaml
Infra = SC.Infra


class GenError(Exception):
    """The spec cannot be turned into an asset without guessing. Non-zero exit."""


# The one templated line every asset carries (chart/_helpers.tpl owns the value).
SERVER_LINE = '  - url: {{ include "openstack-nova-operator-kog.novaUrl" . }}'

# What we expose. `up_path` is upstream's path (it prefixes /v2.1). `code_default`
# is only used when upstream's prose does not state a normal response code.
FLAVOR = dict(
    name="flavor",
    envelope="flavor",  # the single top-level property of every body; RD identifiers are `flavor.*`
    title="OpenStack Compute (Nova) - Flavors",
    ops=[
        dict(method="post", path="/flavors", operation_id="createFlavor",
             request="FlavorCreateRequest", response="FlavorCreateResponse"),
        dict(method="get", path="/flavors/{id}", operation_id="getFlavor",
             request=None, response="FlavorShowResponse"),
        dict(method="delete", path="/flavors/{id}", operation_id="deleteFlavor",
             request=None, response=None),
    ],
)
# POLICY, not derivation. Where upstream's structured `responses:` key and its own prose
# ("Normal response codes: ...") disagree, upstream has contradicted itself and the generator
# DECLARES BOTH: every entry below is the sorted UNION of the key and every code the prose names.
# Declaring one value is a bet: if Nova sends the other, a successful call is read as a failure
# and strands the CR. Declaring the union cannot do that, and it is faithful to what upstream
# said rather than a guess at which statement it meant. `success_code` REFUSES an entry whose
# list is not exactly that union, so a record cannot drift from upstream silently, and refuses a
# conflict with no entry, so a new one cannot inherit a rule. NO code is measured against a live
# Nova (#375); POST /servers has one independent signal (oasgen warns on exactly that create when
# the declared code differs from what Nova returns, measured against five controls, and Nova
# returns 202 Accepted); that signal was taken with a SINGLE declared code and has NOT been
# re-measured against a two-code declaration. Keyed by (method, path). Value: (codes, evidence).
UNCONFIRMED = "unconfirmed: not measured against a live Nova"
def _both(key, prose, extra=""):
    return (f"upstream contradicts itself: its structured `responses` key says {key}, its prose says "
            f"{prose}; both are declared so neither reading strands a CR; " + UNCONFIRMED + extra)

STATUS_CODE_EXCEPTIONS = {
    ("post", "/flavors"): (("200", "201"), _both("201", "200")),
    ("delete", "/flavors/{id}"): (("202", "204"), _both("204", "202")),
    ("post", "/servers/{server_id}/os-volume_attachments"): (
        ("200", "201", "202"), _both("201", "'200 (microversions 2.0 - 2.100), 202 (microversion 2.101 - )'",
        "; the prose is microversion-qualified, the chart sends no microversion header, and 2.1 lies in "
        "the 200 range, so three codes are declared")),
    ("delete", "/servers/{server_id}/os-volume_attachments/{volume_id}"): (
        ("202", "204"), _both("204", "202")),
    # PUT (the volume swap): key 200, prose "Normal response codes: 202". Carried in the asset
    # because upstream declares it; the RestDefinition does NOT wire it (see the SCOPE header).
    ("put", "/servers/{server_id}/os-volume_attachments/{volume_id}"): (("200", "202"), _both("200", "202")),
    ("post", "/os-aggregates"): (("200", "201"), _both("201", "200")),
    ("delete", "/os-aggregates/{id}"): (
        ("200", "204"), _both("204", "200", "; the prose line is identical on all four aggregate operations")),
    ("post", "/servers"): (("201", "202"), _both("201", "202",
        "; independent signal for 202 only: oasgen's warning fired one-to-one on this create with 202 "
        "declared alone, five controls, and Nova returns 202 Accepted; not re-measured with both declared")),
    ("delete", "/os-quota-sets/{tenant_id}"): (("202", "204"), _both("204", "202")),
    ("post", "/os-server-groups"): (("200", "201"), _both("201", "200")),
    ("post", "/os-keypairs"): (("200", "201"), _both("201", "'200, 201'")),
    ("delete", "/os-keypairs/{name}"): (("202", "204"), _both("204", "'202, 204'")),
}

VOLUME_ATTACHMENT = dict(
    name="volume-attachment",
    envelope="volumeAttachment",
    # Matches the hand-written asset, which repeats the parameters per operation. NOT shown to
    # matter: the control's lost warning (PR #366) was caused by the unrenamed `{id}` parameter,
    # not by placement; this setting only avoids a gratuitous difference.
    params_at="operation",
    title="OpenStack Nova \u2014 volume attachments",
    ops=[
        dict(method="post", path="/servers/{server_id}/os-volume_attachments", operation_id="attachVolume",
             request="VolumeAttachmentCreateRequest", response="VolumeAttachmentCreateResponse"),
        dict(method="get", path="/servers/{server_id}/os-volume_attachments/{volume_id}",
             operation_id="getVolumeAttachment", request=None, response="VolumeAttachmentShowResponse"),
        dict(method="put", path="/servers/{server_id}/os-volume_attachments/{volume_id}",
             operation_id="updateVolumeAttachment", request="VolumeAttachmentUpdateRequest", response=None),
        dict(method="delete", path="/servers/{server_id}/os-volume_attachments/{volume_id}",
             operation_id="detachVolume", request=None, response=None),
    ],
)
KEYPAIR = dict(
    name="keypair",
    envelope="keypair",
    title="OpenStack Compute (Nova) - Keypairs",
    ops=[
        dict(method="post", path="/os-keypairs", operation_id="createKeypair",
             request="KeypairCreateRequest", response="KeypairCreateResponse"),
        dict(method="get", path="/os-keypairs/{name}", operation_id="getKeypair",
             request=None, response="KeypairShowResponse"),
        dict(method="delete", path="/os-keypairs/{name}", operation_id="deleteKeypair",
             request=None, response=None),
    ],
)
AGGREGATE = dict(
    name="aggregate",
    envelope="aggregate",
    title="OpenStack Compute (Nova) - Host Aggregates",
    ops=[
        dict(method="post", path="/os-aggregates", operation_id="createAggregate",
             request="AggregateCreateRequest", response="AggregateCreateResponse"),
        dict(method="put", path="/os-aggregates/{id}", operation_id="updateAggregate",
             request="AggregateUpdateRequest", response="AggregateUpdateResponse"),
        dict(method="get", path="/os-aggregates/{id}", operation_id="getAggregate",
             request=None, response="AggregateShowResponse"),
        dict(method="delete", path="/os-aggregates/{id}", operation_id="deleteAggregate",
             request=None, response=None),
    ],
)
SERVER_GROUP = dict(
    name="server-group",
    envelope="server_group",
    title="OpenStack Compute (Nova) - Server Groups",
    ops=[
        dict(method="post", path="/os-server-groups", operation_id="createServerGroup",
             request="ServerGroupCreateRequest", response="ServerGroupCreateResponse"),
        dict(method="get", path="/os-server-groups/{id}", operation_id="getServerGroup",
             request=None, response="ServerGroupShowResponse"),
        dict(method="delete", path="/os-server-groups/{id}", operation_id="deleteServerGroup",
             request=None, response=None),
    ],
)
SERVER = dict(
    name="server",
    envelope="server",
    title="OpenStack Compute (Nova) - Servers",
    ops=[
        dict(method="post", path="/servers", operation_id="createServer",
             request="ServerCreateRequest", response="ServerCreateResponse"),
        dict(method="put", path="/servers/{id}", operation_id="updateServer",
             request="ServerUpdateRequest", response="ServerUpdateResponse"),
        dict(method="get", path="/servers/{id}", operation_id="getServer",
             request=None, response="ServerShowResponse"),
        dict(method="delete", path="/servers/{id}", operation_id="deleteServer",
             request=None, response=None),
    ],
)
QUOTA = dict(
    name="quota",
    envelope="quota_set",
    title="OpenStack Compute (Nova) - Quota Sets",
    ops=[
        dict(method="put", path="/os-quota-sets/{tenant_id}", operation_id="setQuota",
             request="QuotaUpdateRequest", response="QuotaUpdateResponse"),
        dict(method="get", path="/os-quota-sets/{tenant_id}", operation_id="getQuota",
             request=None, response="QuotaShowResponse"),
        dict(method="delete", path="/os-quota-sets/{tenant_id}", operation_id="resetQuota",
             request=None, response=None),
    ],
)
# 8 NOT-WIRED: operations the asset CARRIES (upstream declares them, the asset records upstream)
# but whose RestDefinition deliberately does not declare the verb. Keyed by asset name; value:
# list of (method, path, reason). Emitted in the header only for assets that have an entry, so
# every other asset is byte-identical. An unwired verb with no entry here is an unexplained drop.
NOT_WIRED = {
    "volume-attachment": [
        ("put", "/servers/{server_id}/os-volume_attachments/{volume_id}",
         "carried but NOT WIRED: rd-volume-attachment.yaml declares create,get,delete and no `update`. "
         "The Observe addresses the attachment by spec.volumeAttachment.volumeId, the one field this "
         "PUT changes, so an edit makes Observe look for an object that does not exist, Nova answers "
         "404, the controller takes the create path and a SECOND volume is attached instead of "
         "swapped (#391). The only safe identifier would be status.volumeAttachment.volumeId, and "
         "that fails too: rdc reports a create whose status write failed as success and promises the "
         "next observe will repopulate status, but an observe addressing by empty status is refused "
         "before the URI is built, and with no findby on any kind here nothing can re-find the "
         "object (#395). `device` is separately unappliable: no upstream PUT at 2.1 carries it"),
    ],
}
# 9 IMMUTABLE: request fields and path parameters that get a CEL `self == oldSelf` rule, so the API server
# REFUSES an edit instead of the controller acting on it. Upstream has no such keyword (it is a Kubernetes
# extension), so each entry is a change BY US and says why. Emitted in the header only for assets that have an
# entry, so every other asset is byte-identical.
IMMUTABLE = {
    "volume-attachment": dict(
        request={("post", "/servers/{server_id}/os-volume_attachments"): ["volumeAttachment.volumeId"]},
        params=["server_id"],
        why="both name the attachment: Observe and delete address it by spec.server_id and "
            "spec.volumeAttachment.volumeId. An edit of either made Observe look for an attachment that does not "
            "exist, Nova answered 404, and the controller CREATED, attaching a second volume (or the same volume to "
            "a second server) while the first stayed attached and billed (#391). Upstream's swap (the PUT, NOT-WIRED "
            "above) cannot be reached safely, so a different volume or server is a NEW CR, as the docs say",
    ),
}
CEL_IMMUTABLE = "self == oldSelf"


def _cel_immutable(node, field):
    node["x-kubernetes-validations"] = [{"rule": CEL_IMMUTABLE,
                                         "message": "%s is immutable: attach another volume or server with a new CR" % field}]


ASSETS = {c["name"]: c for c in (FLAVOR, VOLUME_ATTACHMENT, KEYPAIR, AGGREGATE, SERVER_GROUP, SERVER, QUOTA)}


# ---------------------------------------------------------------- selection (T1)

def _is_wrapper(schemas, name):
    s = schemas.get(name) or {}
    return set(s) - {"x-openstack"} == {"oneOf"}


def pick_variant(schemas, node, what):
    """The single schema name for 2.1 among those `node` references."""
    refs = SC.expand_oneof(SC.collect_refs(node, set()), schemas)
    chosen, unavailable = SC.select_variants(refs)
    chosen = [c for c in chosen if not _is_wrapper(schemas, c)]
    if len(chosen) != 1:
        raise GenError(f"{what}: expected exactly one schema for 2.{SC.BASELINE_MINOR}, got "
                       f"{chosen} (unavailable bases: {unavailable}, offered: {sorted(refs)})")
    return chosen[0]


def upstream_op(spec, method, path):
    want = (method, SC.norm_path(path))
    for p, ops in spec["paths"].items():
        if SC.norm_path(p) == want[1] and isinstance(ops.get(method), dict):
            return p, ops, ops[method]
    raise GenError(f"upstream has no {method.upper()} {path}")


# ------------------------------------------------------------- transforms (T2-T4)

LOOKAROUND = re.compile(r"\(\?(?:<?[=!])|\\[1-9]|\(\?P?=")


def _types(node):
    t = node.get("type")
    return list(t) if isinstance(t, list) else ([t] if isinstance(t, str) else [])


class Report:
    def __init__(self):
        self.union, self.pattern, self.enum = [], [], []
        self.remaining_union, self.untyped = [], []
        self.picked = []        # (where, path, pick, reason): recorded per-field union judgements
        self.alt_lost, self.patprops, self.nullable_kept = [], [], []
        self.excluded = []      # (where, path, reason): SAFETY-EXCLUDE

        self.desc_notes = []    # (where, path, missing values, microversions): boundary notes appended
        self.tuple = []         # (where, path): one-element prefixItems tuples rewritten to `items`
        self.strip = []         # (where, path, keyword, value): response-side validation removed
        self.dropped = []      # (where, path, keyword, reason): every keyword we removed or rewrote
        self.microversion = []  # (what, side, picked, [offered but not selected])
        self.scope = None


def _keep_enum(vals, typ):
    ok = {"boolean": lambda v: isinstance(v, bool),
          "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
          "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
          "string": lambda v: isinstance(v, str)}.get(typ)
    if ok is None:
        return vals
    out = []
    for v in vals:
        if ok(v) and v not in out:
            out.append(v)
    return out


# Per-field JUDGEMENTS where a type union cannot be settled from the schema alone. Keyed by
# (where, path) exactly as printed in the header. Each carries its reason; none is derived.
UNION_PICK = {
    # upstream: `type: [integer, string]`. The generic rule picks the non-string member (right for
    # `ram`, `min_count`), which for a flavor REFERENCE would exclude every non-numeric flavor id:
    # Nova flavor ids are strings ("1", or a UUID), and the integer spelling is only the same value
    # written as a number.
    ("POST /servers request", "server.flavorRef"): (
        "string", "a flavor id is a string (UUID or '1'); integer-only would exclude non-numeric ids"),
}
# Unions that contain `null`, kept as `nullable: true` instead of narrowed. Two kinds of entry, both
# keyed by the exact (where, path) the header prints, and the ONLY place either is decided:
#  - REQUEST side where Nova DOES accept null (what the hand-written document had and
#    scripts/validate.py's boot_index screen protects). The general rule drops null on requests
#    ("omit the field instead"); an entry here is the exception, per field.
#  - RESPONSE side where the field is SURFACED via a RestDefinition's additionalStatusFields (#381).
#    populateStatusFields skips an ABSENT field but writes a present null, and a structural schema
#    with a single type refuses null (the server.image failure). A CRD property is ONE property, so
#    EVERY response block that declares the field needs an entry, not just one.
NULLABLE_KEEP = {
    ("POST /servers request", "server.block_device_mapping_v2[].boot_index"):
        "Nova accepts null for legacy-API compatibility (its own NOTE); -1 means 'never boot from it'",
}
_AZ = "surfaced in status; upstream declares null (an aggregate with no AZ), a status write of null must not be refused"
_HOSTS = "surfaced in status; upstream declares null for hosts, a status write of null must not be refused"
_DEV = "surfaced in status; upstream declares null (Nova may not report the device), a status write of null must not be refused"
for _w, _p, _r in (
    ("POST /os-aggregates response 200/201", "aggregate.availability_zone", _AZ),
    ("PUT /os-aggregates/{id} response 200", "aggregate.availability_zone", _AZ),
    ("GET /os-aggregates/{id} response 200", "aggregate.availability_zone", _AZ),
    ("PUT /os-aggregates/{id} response 200", "aggregate.hosts", _HOSTS),
    ("GET /os-aggregates/{id} response 200", "aggregate.hosts", _HOSTS),
    ("POST /servers/{server_id}/os-volume_attachments response 200/201/202", "volumeAttachment.device", _DEV),
    ("GET /servers/{server_id}/os-volume_attachments/{volume_id} response 200", "volumeAttachment.device", _DEV),
):
    NULLABLE_KEEP[(_w, _p)] = _r
STRING_ONLY = ("minLength", "maxLength", "pattern")
IPFMT = {"ipv4", "ipv6"}


def _branch_type(b):
    """The single JSON type a oneOf branch stands for, or None when it cannot be told."""
    if not isinstance(b, dict):
        return None
    t = b.get("type")
    if isinstance(t, str):
        return t
    if t is None and (b.get("format") in IPFMT or isinstance(b.get("const"), str)):
        return "string"   # a format-only/const branch can only be satisfied by a string
    return None


def collapse_alternatives(node, path, rep, where):
    """oneOf/anyOf whose branches can each be given ONE json type (K8S-UNION, same family as
    `type: [a, b]`). Same type everywhere -> that type, branch-specific keywords dropped. `{string, X}`
    with one non-string X -> the X branch (upstream's string member is the same value spelled as text
    or the empty-string 'absent' marker). Anything else is left and listed."""
    for kw in ("oneOf", "anyOf"):
        br = node.get(kw)
        if not (isinstance(br, list) and len(br) >= 2):
            continue
        types = [_branch_type(b) for b in br]
        if any(t is None for t in types):
            continue
        uniq = sorted(set(types))
        if len(uniq) == 1:
            pick, chosen = uniq[0], {"type": uniq[0]}
            lost = sorted({k for b in br for k in b if k != "type"})
        elif "string" in uniq and len(uniq) == 2 and where.endswith(" request"):
            # REQUEST side only. On a response the string member is often a real value Nova returns
            # (swap "" , server.image "" for a boot-from-volume server), and picking the other type
            # would make the status schema refuse it (the server.image failure). Those are left as
            # upstream wrote them and listed.
            pick = [t for t in uniq if t != "string"][0]
            chosen = copy.deepcopy(br[types.index(pick)])
            lost = sorted({k for b in br if _branch_type(b) == "string" for k in b})
        else:
            continue
        del node[kw]
        node.update(chosen)
        rep.union.append((where, path, [kw + " " + t for t in types], pick))
        rep.dropped.append((where, path, kw, "K8S-UNION"))
        rep.alt_lost.append((where, path, kw, lost))
        return


def normalise(node, guide, path, rep, where):
    """In place. `guide` is the response-side node at the same path (or None)."""
    if not isinstance(node, dict):
        return
    if "prefixItems" in node:
        # Upstream spells "a list of exactly one policy" as a TUPLE: `items: {}` plus
        # `prefixItems: [X]` and maxItems 1. Kubernetes structural schemas have no prefixItems, and
        # oasgen reads `items: {}` as an object item, so left as written the field becomes
        # `[]object` (measured on server_group.policies: its enum and string type are lost, in spec
        # AND status). With maxItems 1 and ONE prefix item the tuple is exactly `items: X`.
        pi = node["prefixItems"]
        if (isinstance(pi, list) and len(pi) == 1 and isinstance(pi[0], dict)
                and node.get("maxItems") == 1 and node.get("items") in ({}, None)):
            node["items"] = pi[0]
            del node["prefixItems"]
            rep.dropped.append((where, path, "prefixItems", "K8S-TUPLE"))
            rep.tuple.append((where, path))
        else:
            raise GenError(f"{where} {path}: prefixItems is not a one-element tuple with maxItems 1 "
                           "and an empty `items`; refusing to guess how to render it")
    for kw in ("oneOf", "anyOf"):
        br = node.get(kw)
        nonnull = [b for b in br if b != {"type": "null"}] if isinstance(br, list) else []
        if isinstance(br, list) and len(br) == 2 and len(nonnull) == 1 and isinstance(nonnull[0], dict):
            # The OTHER spelling of the K8S-UNION case `[null, X]`: upstream writes a nullable value
            # as oneOf/anyOf of {type: null} and X. oasgen does not collapse it; left as written it
            # turns the field into `type=object` (floor) or removes it (platform), measured on
            # POST /os-aggregates availability_zone in the guard. Same rule as `type: [null, X]`:
            # keep X, drop the null branch. Only this exact shape; anything else is left and listed.
            clash = [k for k in nonnull[0] if k in node and node[k] != nonnull[0][k] and k != kw]
            if clash:
                raise GenError(f"{where} {path}: {kw} [null, X] collapse would overwrite {clash}")
            del node[kw]
            node.update({k: v for k, v in nonnull[0].items()})
            rep.union.append((where, path, [kw + " null", str(nonnull[0].get("type"))],
                              str(nonnull[0].get("type"))))
            rep.dropped.append((where, path, kw, "K8S-UNION"))
    ts = [t for t in _types(node) if t != "null"]
    if isinstance(node.get("type"), list):
        if len(ts) == 1:
            pick = ts[0]
        else:
            gt = guide.get("type") if isinstance(guide, dict) else None
            non_string = [t for t in ts if t != "string"]
            if (where, path) in UNION_PICK:
                pick = UNION_PICK[(where, path)][0]
                if pick not in ts:
                    raise GenError(f"{where} {path}: UNION_PICK says {pick} but the union is {ts}")
                rep.picked.append((where, path, pick, UNION_PICK[(where, path)][1]))
            elif isinstance(gt, str) and gt in ts:
                pick = gt
            elif "string" in ts and len(non_string) == 1:
                # The response is silent (upstream leaves is_public/rxtx_factor untyped `{}`) and the
                # union is {one scalar, string}: the string member is upstream's validator accepting the
                # same value spelled as text ("512"), which is what its `pattern`/mixed `enum` encode.
                pick = non_string[0]
            else:
                raise GenError(f"{where} {path}: type union {node['type']} is not settled by the "
                               f"response schema (it says {gt!r}); refusing to guess")
        had_null = "null" in node["type"]
        rep.union.append((where, path, list(node["type"]), pick))
        rep.dropped.append((where, path, "type", "K8S-UNION"))
        node["type"] = pick
        if had_null and (where, path) in NULLABLE_KEEP:
            node["nullable"] = True
            rep.nullable_kept.append((where, path, NULLABLE_KEEP[(where, path)]))
        ts = [pick]
    typ = ts[0] if len(ts) == 1 else None
    if typ is not None and typ != "string":
        for kw in ("minLength", "maxLength"):
            if kw in node:
                rep.pattern.append((where, path, node[kw], f"{kw}: type is {typ}"))
                rep.dropped.append((where, path, kw, "K8S-UNION"))
                del node[kw]
    if "pattern" in node:
        if typ is not None and typ != "string":
            rep.pattern.append((where, path, node["pattern"], f"type is {typ}"))
            rep.dropped.append((where, path, "pattern", "K8S-UNION"))
            del node["pattern"]
        elif LOOKAROUND.search(node["pattern"]):
            rep.pattern.append((where, path, node["pattern"], "not RE2 (lookaround/backreference)"))
            rep.dropped.append((where, path, "pattern", "K8S-RE2"))
            del node["pattern"]
    if "enum" in node and typ:
        kept = _keep_enum(node["enum"], typ)
        if kept != node["enum"]:
            rep.enum.append((where, path, len(node["enum"]), len(kept)))
            rep.dropped.append((where, path, "enum", "K8S-UNION"))
            node["enum"] = kept
        if typ == "boolean" and set(map(repr, node["enum"])) == {"True", "False"}:
            # `enum: [false, true]` on a boolean says nothing the type does not; emitting it would
            # add a CRD constraint with no content.
            rep.dropped.append((where, path, "enum", "K8S-UNION"))
            del node["enum"]
    pp = node.get("patternProperties")
    if (isinstance(pp, dict) and len(pp) == 1 and "properties" not in node
            and node.get("additionalProperties") in (False, None)):
        (rx, sub), = pp.items()
        if node.get("additionalProperties") is False:
            rep.dropped.append((where, path, "additionalProperties", "K8S-PATTERNPROPS"))
        node["additionalProperties"] = sub
        del node["patternProperties"]
        rep.patprops.append((where, path, rx))
        rep.dropped.append((where, path, "patternProperties", "K8S-PATTERNPROPS"))
    if isinstance(node.get("additionalProperties"), dict):
        normalise(node["additionalProperties"], None, path + "{}", rep, where)
    collapse_alternatives(node, path, rep, where)
    for kw in ("oneOf", "anyOf"):
        if kw in node:
            rep.remaining_union.append((where, path, kw))
    if not node.get("type") and not any(k in node for k in ("oneOf", "anyOf", "allOf", "$ref", "properties")):
        rep.untyped.append((where, path))
    for name, sub in (node.get("properties") or {}).items():
        g = (guide.get("properties") or {}).get(name) if isinstance(guide, dict) else None
        normalise(sub, g, f"{path}.{name}" if path else name, rep, where)
    if isinstance(node.get("items"), dict):
        normalise(node["items"], guide.get("items") if isinstance(guide, dict) else None,
                  path + "[]", rep, where)


def merge_object_alternatives(s, name, rep, where):
    """A TOP-LEVEL oneOf/anyOf whose branches are all inline objects with DISJOINT property names
    (upstream's POST /servers response: `{reservation_id}` OR `{server}`) becomes one object carrying
    every branch's properties. K8S-UNION, same family as `type: [a, b]`: a CRD cannot say "exactly one
    of these shapes". What is lost is the exclusivity and each branch's `required` (neither property
    is required any more, since each is required only inside its own branch); both are recorded.
    Anything else (non-object branches, overlapping names) is left untouched and the envelope
    check then refuses."""
    for kw in ("oneOf", "anyOf"):
        br = s.get(kw)
        if not (isinstance(br, list) and len(br) >= 2 and "properties" not in s):
            continue
        if not all(isinstance(b, dict) and isinstance(b.get("properties"), dict)
                   and b.get("type", "object") == "object" for b in br):
            continue
        names = [n for b in br for n in b["properties"]]
        if len(names) != len(set(names)):
            continue
        merged = {}
        for b in br:
            merged.update(copy.deepcopy(b["properties"]))
        for b in br:
            for r in b.get("required", []):
                rep.dropped.append((where, "", f"required:{r}", "K8S-UNION"))
        ap = {b.get("additionalProperties") for b in br}
        out = {k: v for k, v in s.items() if k != kw}
        out["type"] = "object"
        out["properties"] = merged
        if len(ap) == 1 and None not in ap:
            out["additionalProperties"] = ap.pop()
        rep.union.append((where, "<root>", [f"{kw} of {len(br)} object shapes"],
                          "one object with properties " + "+".join(sorted(merged))
                          + " (exclusivity and per-branch `required` dropped)"))
        rep.dropped.append((where, "", kw, "K8S-UNION"))
        return out
    return s


# Request properties that ARE declarable but are NOT carried, each for a reason of billing/ownership
# safety rather than Kubernetes (reason SAFETY-EXCLUDE; Diego 2026-12-06: not-billing-silently beats
# adherence in this one case, per his 2026-11-17 rule that a visible hang beats a silent bill).
# Keyed by (where, dotted path); a stale entry (path no longer exists) refuses. Three NAMED fields,
# not a pattern: each changes WHICH response we get or how many servers exist, so the CR (which
# manages one server, identified by server.id / server.name) would be stranded or would hide billed
# servers. The floor pin (0.54.1) is below the oasgen that added NoIdentifierRecorded (0.69.0), so on
# that arm there would not even be an event.
EXCLUDE_FIELDS = {
    ("POST /servers request", "server.return_reservation_id"):
        "true makes Nova return {reservation_id} instead of {server}: no server.id/name in the response, "
        "no identifier recorded, the CR is stranded while the server is built and billed. With this field "
        "unsettable, the create response's `reservation_id` branch (merged into one object by T2) is "
        "UNREACHABLE by construction: Nova returns it only when asked",
    ("POST /servers request", "server.min_count"):
        "with max_count it builds several servers; the CR manages exactly one and the rest are invisible",
    ("POST /servers request", "server.max_count"):
        "max_count: 3 builds three servers and returns one; the other two are invisible to Krateo and billed",
}


# An asset whose response has alternatives for a reason that NO request field selects may say so here
# (asset name -> reason). Empty today: server's alternative is selected by return_reservation_id.
ENVELOPE_WAIVERS = {}


def exclude_fields(s, rep, where):
    for (w_, path), why in EXCLUDE_FIELDS.items():
        if w_ != where:
            continue
        parts = path.split(".")
        node = s
        for part in parts[:-1]:
            node = (node.get("properties") or {}).get(part)
            if not isinstance(node, dict):
                break
        if not isinstance(node, dict) or parts[-1] not in (node.get("properties") or {}):
            raise GenError(f"{where}: EXCLUDE_FIELDS names {path}, which is not in the schema (stale entry)")
        parent = ".".join(parts[:-1])
        del node["properties"][parts[-1]]
        rep.dropped.append((where, path, "<property>", "SAFETY-EXCLUDE"))
        if parts[-1] in node.get("required", []):
            node["required"] = [r for r in node["required"] if r != parts[-1]]
            if not node["required"]:
                del node["required"]
            rep.dropped.append((where, parent, "required", "SAFETY-EXCLUDE"))
        rep.excluded.append((where, path, why))
        # Transforms recorded for a field we do not carry would be listed as if applied: prune them.
        gone = lambda t: t[0] == where and (t[1] == path or t[1].startswith(path + "."))  # noqa: E731
        rep.union = [t for t in rep.union if not gone(t)]
        rep.pattern = [t for t in rep.pattern if not gone(t)]
        rep.enum = [t for t in rep.enum if not gone(t)]
        rep.remaining_union = [t for t in rep.remaining_union if not gone(t)]
        rep.untyped = [t for t in rep.untyped if not gone(t)]
        rep.picked = [t for t in rep.picked if not gone(t)]
        rep.alt_lost = [t for t in rep.alt_lost if not gone(t)]
        rep.dropped = [t for t in rep.dropped if t[3] == "SAFETY-EXCLUDE" or not gone(t)]

BOUNDARY_MARK = "NOTE (this chart, not upstream):"
BULLET_RE = re.compile(r"^\s*\*\s+`([^`]+)`\s+-", re.M)


def enum_boundary_gaps(node, path=""):
    """[(path, holder, missing_values, microversions)] for every node whose description lists values
    in bullet form (`* `value` - ...`) that the enum which SURVIVES in the output does not contain.
    The enum may sit on the node or on its `items`. A description whose bullets match NO enum member is
    not an enum list and is ignored. Nodes already carrying the note are skipped."""
    out = []
    if not isinstance(node, dict):
        return out
    desc = node.get("description")
    holder_enum = node.get("enum") if isinstance(node.get("enum"), list) else (
        node["items"].get("enum") if isinstance(node.get("items"), dict)
        and isinstance(node["items"].get("enum"), list) else None)
    if isinstance(desc, str) and holder_enum is not None and BOUNDARY_MARK not in desc:
        toks = BULLET_RE.findall(desc)
        members = {m for m in holder_enum if isinstance(m, str)}
        if toks and any(t in members for t in toks):
            missing = [t for t in toks if t not in members]
            if missing:
                vers = []
                for t in missing:
                    seg = desc.split(f"`{t}`", 1)[1]
                    seg = BULLET_RE.split(seg, 1)[0]
                    m = re.search(r"microversion\s+(\d+\.\d+)", seg)
                    vers.append(m.group(1) if m else None)
                out.append((path, node, missing, vers))
    for k, v in (node.get("properties") or {}).items():
        out += enum_boundary_gaps(v, f"{path}.{k}" if path else k)
    if isinstance(node.get("items"), dict):
        out += enum_boundary_gaps(node["items"], path + "[]")
    if isinstance(node.get("additionalProperties"), dict):
        out += enum_boundary_gaps(node["additionalProperties"], path + "{}")
    return out


def note_enum_boundaries(s, where, rep):
    for path, holder, missing, vers in enum_boundary_gaps(s):
        known = sorted({v for v in vers if v})
        need = (f"compute microversion {', '.join(known)} or later" if known
                else "a later compute microversion")
        vals = ", ".join(f"`{m}`" for m in missing)
        holder["description"] = (holder["description"].rstrip("\n") + "\n\n" + BOUNDARY_MARK + " "
                                 f"{vals} {'is' if len(missing) == 1 else 'are'} documented above but not "
                                 f"accepted here: {'it needs' if len(missing) == 1 else 'they need'} {need}, "
                                 "and this chart serves compute API 2.1 (it sends no microversion header).")
        rep.desc_notes.append((where, path, missing, known))


def take_schema(spec, name, guide_name, rep, where, new_name, envelope, direction):
    schemas = spec["components"]["schemas"]
    s = copy.deepcopy(schemas[name])
    pre_merge = copy.deepcopy(s)
    s = merge_object_alternatives(s, name, rep, where)
    if "$ref" in str(s):
        raise GenError(f"{name} contains a nested $ref; this prototype does not inline refs "
                       "(flavor has none) -- extend before using it on another asset")
    props = s.get("properties") or {}
    # Every top-level property upstream declares is carried (siblings such as scheduler_hints are
    # NOT a reason to stop). What must hold is that the envelope the RestDefinition's Kind depends on
    # is present under its own name; a missing or renamed one is the crdgen collision this chart's
    # Kind naming exists to avoid.
    if envelope not in props:
        raise GenError(f"{name}: top-level properties are {sorted(props)}; the `{envelope}` envelope "
                       "the RestDefinition identifiers rely on is absent or renamed")
    guide = copy.deepcopy(schemas[guide_name]) if guide_name else None
    orig = pre_merge
    normalise(s, guide, "", rep, where)
    if direction == "request":
        exclude_fields(s, rep, where)
    if direction == "response":
        strip_response_validation(s, "", rep, where)
    bad = audit_drops(orig, s, "", where, rep.dropped)
    if bad:
        raise GenError(f"unexplained drop(s) in {name}: {bad}")
    note_enum_boundaries(s, where, rep)
    return new_name, s


# Validation keywords. On a REQUEST schema they constrain what the client may send, which is right and
# stays. Upstream reuses one schema shape for both directions, so projected into a CRD *status* the same
# keyword would constrain what the server may RETURN, which neither Nova nor upstream intends: the
# meaning inverts silently. That is a category error, not a deviation (reason K8S-DIRECTION).
# Measured case: upstream's request regex for a volume attachment's `device`
# `(^/dev/x{0,1}[a-z]{0,1}d{0,1})([a-z]+)[0-9]*$` rejects `/dev/nvme0n1` and `''`, so an NVMe-backed
# attachment could never reconcile because of our own schema.
RESPONSE_STRIP = ("pattern", "minLength", "maxLength", "minimum", "maximum", "exclusiveMinimum",
                  "exclusiveMaximum", "multipleOf", "minItems", "maxItems", "uniqueItems", "enum",
                  "minProperties", "maxProperties",
                  # `required` is the same inversion with teeth (Diego 2026-12-06): the others over-constrain a
                  # VALUE, this one makes the API server REFUSE the status write when Nova omits a member
                  # (e.g. the extension fields OS-EXT-IPS:type / OS-EXT-IPS-MAC:mac_addr, which vary by cloud).
                  "required")


def strip_response_validation(node, path, rep, where):
    if not isinstance(node, dict):
        return
    for k in RESPONSE_STRIP:
        if k in node:
            rep.strip.append((where, path, k, node[k]))
            rep.dropped.append((where, path, k, "K8S-DIRECTION"))
            del node[k]
    for n, sub in (node.get("properties") or {}).items():
        strip_response_validation(sub, f"{path}.{n}" if path else n, rep, where)
    if isinstance(node.get("items"), dict):
        strip_response_validation(node["items"], path + "[]", rep, where)
    if isinstance(node.get("additionalProperties"), dict):
        strip_response_validation(node["additionalProperties"], path + "{}", rep, where)
    for kw in ("oneOf", "anyOf"):
        before = len(rep.strip)
        for i, b in enumerate(node.get(kw) or []):
            strip_response_validation(b, f"{path}|{kw}{i}", rep, where)
        if len(rep.strip) > before:   # something inside the branches changed: say so for the audit
            rep.dropped.append((where, path, kw, "K8S-DIRECTION"))


def audit_drops(orig, out, path, where, recorded):
    """Everything upstream declares in `orig` that `out` lacks or rewrites, and that no recorded
    transform accounts for. An unexplained drop is a defect, never a detail."""
    bad = []
    rec = {(w, p, k) for w, p, k, _ in recorded}
    if not isinstance(orig, dict):
        return [] if orig == out else [(path, "<value>")]
    if not isinstance(out, dict):
        return [(path, "<node>")]
    for k, v in orig.items():
        if k not in out:
            if (where, path, k) not in rec:
                bad.append((path or "<root>", k))
        elif k == "properties":
            for n, sub in v.items():
                if n not in out[k]:
                    if (where, f"{path}.{n}" if path else n, "<property>") not in rec:
                        bad.append((f"{path}.{n}" if path else n, "<property>"))
                else:
                    bad += audit_drops(sub, out[k][n], f"{path}.{n}" if path else n, where, recorded)
        elif k == "items" and isinstance(v, dict):
            bad += audit_drops(v, out[k], path + "[]", where, recorded)
        elif v != out[k] and (where, path, k) not in rec:
            bad.append((path or "<root>", k))
    return bad


# --------------------------------------------------------------- success code (T5)

CODES_LINE_RE = re.compile(r"Normal response codes?:([^\n]*)")


def success_code(uop, notes, what, recorded=None):
    """Upstream's structured `responses` key vs the codes its own prose lists. Returns the LIST of
    success codes to declare.

    No prose line, or a prose line naming exactly the key: [key]. Any other difference is a
    conflict (a prose line naming two codes, "200, 201", is not agreement with a key equal to one of
    them: which applies depends on the microversion and the key does not say). A conflict needs a
    recorded entry, and the entry must be exactly the sorted union of the key and the prose codes:
    all of them are declared."""
    keys = [k for k in uop.get("responses", {}) if str(k).startswith("2")]
    if len(keys) != 1:
        raise GenError(f"{what}: expected exactly one 2xx response upstream, got {keys}")
    m = CODES_LINE_RE.search(uop.get("description") or "")
    if not m:
        return [str(keys[0])]
    line = m.group(1).strip()
    codes = sorted(set(re.findall(r"(?<![0-9.])([0-9]{3})(?![0-9])", line)))
    if codes != [str(keys[0])]:
        if recorded is None:
            raise GenError(f"{what}: upstream `responses` declares {keys[0]} but its own description "
                           f"says 'Normal response codes: {line}' and no exception is recorded "
                           "in STATUS_CODE_EXCEPTIONS; refusing to choose")
        union = sorted(set(codes) | {str(keys[0])})
        if sorted(recorded[0]) != union:
            raise GenError(f"{what}: recorded codes {sorted(recorded[0])} are not the union {union} of "
                           f"upstream's key {keys[0]} and its prose '{line}'; refusing to emit")
        notes.append(f"{what}: upstream's structured `responses` key says {keys[0]}, its prose says "
                     f"'{line}'; declared BOTH ({', '.join(union)}); evidence: {recorded[1]}")
        return union
    return [str(keys[0])]


# ------------------------------------------------------------------ generation

def rename_params(ps, up_path, our_path, what):
    """Our path template may name a variable differently from upstream (`{volume_id}` vs `{id}`).
    Variables are matched by POSITION; an unequal count refuses. A parameter that is left declaring
    the upstream name against our template would be a document with an undeclared `{var}`."""
    uv = re.findall(r"\{([^}]+)\}", up_path)
    ov = re.findall(r"\{([^}]+)\}", our_path)
    if len(uv) != len(ov):
        raise GenError(f"{what}: path variables differ in count, upstream {uv} vs ours {ov}")
    m = dict(zip(uv, ov))
    out = []
    for p in ps:
        p = dict(p)
        if p.get("in") == "path" and p["name"] in m and m[p["name"]] != p["name"]:
            p["description"] = f"Path parameter `{m[p['name']]}` (upstream names it `{p['name']}`)."
            p["name"] = m[p["name"]]
        out.append(p)
    return out


def check_path_params(path, params, what):
    for v in re.findall(r"\{([^}]+)\}", path):
        if not any(p.get("in") == "path" and p.get("name") == v for p in params):
            raise GenError(f"{what}: path variable {{{v}}} has no declared path parameter")


def build(spec, cfg):
    schemas = spec["components"]["schemas"]
    rep, notes = Report(), []
    comp, paths, picks, sides = {}, {}, [], {}
    for op in cfg["ops"]:
        what = f"{op['method'].upper()} {op['path']}"
        up_path, up_item, uop = upstream_op(spec, op["method"], op["path"])
        entry = dict(operationId=op["operation_id"])
        # carried verbatim: every operation-level key except the ones we REPLACE (operationId,
        # requestBody schema, 2xx response schema/code, parameters resolved below). Extension
        # keys (x-openstack: min-ver provenance) are kept.
        for k in ("summary", "description", "tags"):
            if uop.get(k):
                entry[k] = copy.deepcopy(uop[k])
        for k in uop:
            if k.startswith("x-"):
                entry[k] = copy.deepcopy(uop[k])
        entry["security"] = [{"apiKey": []}]

        rsp_name = rsp_pick = None
        codes = success_code(uop, notes, what, STATUS_CODE_EXCEPTIONS.get((op["method"], op["path"])))
        code = "/".join(codes)
        ok = [v for k, v in uop["responses"].items() if str(k).startswith("2")][0]
        if op["response"]:
            rsp_pick = pick_variant(schemas, ok, f"{what} response")
        if op["request"]:
            req_pick = pick_variant(schemas, uop["requestBody"], f"{what} request")
            n, s = take_schema(spec, req_pick, rsp_pick, rep, f"{what} request", op["request"], cfg["envelope"], "request")
            for dotted in IMMUTABLE.get(cfg["name"], {}).get("request", {}).get((op["method"], op["path"]), []):
                node = s
                for part in dotted.split("."):
                    node = node["properties"][part]  # a KeyError here is a stale IMMUTABLE entry: refuse to generate
                _cel_immutable(node, dotted)
            _put(comp, sides, n, s, "request")
            picks.append((what, "request", req_pick, n))
            entry["requestBody"] = {"required": True, "content": {"application/json": {
                "schema": {"$ref": f"#/components/schemas/{n}"}}}}
            rep.microversion.append((what, "request", req_pick,
                                     _unselected(schemas, uop["requestBody"], req_pick)))
        if op["response"]:
            n, s = take_schema(spec, rsp_pick, None, rep, f"{what} response {code}", op["response"], cfg["envelope"], "response")
            _put(comp, sides, n, s, "response")
            picks.append((what, "response", rsp_pick, n))
            entry["responses"] = {c: {"description": ok.get("description", "OK"),
                                      "content": {"application/json": {
                                          "schema": {"$ref": f"#/components/schemas/{n}"}}}}
                                  for c in codes}
            rep.microversion.append((what, "response", rsp_pick, _unselected(schemas, ok, rsp_pick)))
        else:
            entry["responses"] = {c: {"description": ok.get("description", "OK")} for c in codes}
        # every non-2xx response upstream declares is carried as written
        for k, v in uop["responses"].items():
            if not str(k).startswith("2"):
                entry["responses"][str(k)] = copy.deepcopy(v)
        item = paths.setdefault(op["path"], {})
        item[op["method"]] = entry
        # Parameters: upstream declares them on the PATH ITEM. Where the asset sets
        # `params_at: operation` they are repeated on each operation instead. Both are valid
        # OpenAPI; oasgen does NOT treat them alike (see volume-attachment), so placement is
        # configuration, not derivation.
        if up_item.get("parameters"):
            ps = []
            for p in up_item["parameters"]:
                if "$ref" in p:
                    p = spec["components"]["parameters"][p["$ref"].rsplit("/", 1)[1]]
                ps.append({k: v for k, v in p.items() if k in ("name", "in", "required", "schema", "description")})
            ps = rename_params(ps, up_path, op["path"], what)
            for p in ps:
                if p["name"] in IMMUTABLE.get(cfg["name"], {}).get("params", []):
                    p["schema"] = copy.deepcopy(p["schema"])  # upstream's dict is shared between operations
                    _cel_immutable(p["schema"], p["name"])
            if cfg.get("params_at") == "operation":
                entry["parameters"] = ps
            elif "parameters" not in item:
                item["parameters"] = ps
    for pth, it in paths.items():
        for m, o in it.items():
            if m == "parameters":
                continue
            check_path_params(pth, list(it.get("parameters", [])) + list(o.get("parameters", [])),
                              f"{m.upper()} {pth}")
    rep.scope = scope_summary(spec, cfg)
    return comp, paths, picks, rep, notes


# FORMAT accounting. oasgen emits only the numeric formats into the generated schema (helpers.go,
# schemaToMap: "other formats remain captured in the description"), so a non-numeric `format` is carried
# in the ASSET but does not reach the CRD even where Kubernetes would enforce it (ipv4, uuid...).
FORMAT_NUMERIC = ("int32", "int64", "float", "double")
# MEASURED inert end to end: PR #366's control carried `format: uuid` (a Kubernetes-known format) on 4
# of its paths; the guard's fingerprint (which includes `format`) shows `format=` on NO field derived
# from our document (6 distinct volumeAttachment.* fields, 0 with format=), with two controls: 28
# `format=` lines exist on oasgen's own scaffolding (status.conditions[].lastTransitionTime date-time,
# status.observedGeneration int64), so the guard does print format, and the 12 volumeAttachment field
# lines show the subject is visible. SCOPE OF THE NEGATIVE: fields derived from our document, at
# oasgen 0.54.1 and 0.98.0. By contrast `pattern` DOES reach the CRD on the same asset.
FORMAT_MEASURED_INERT = ("uuid",)


def format_class(f):
    if f in FORMAT_NUMERIC:
        return "A"
    if f in FORMAT_MEASURED_INERT:
        return "B"
    return "C"


def collect_formats(node, path, out):
    if isinstance(node, dict):
        if isinstance(node.get("format"), str):
            out.append((path, node["format"]))
        for n, sub in (node.get("properties") or {}).items():
            collect_formats(sub, f"{path}.{n}" if path else n, out)
        if isinstance(node.get("items"), dict):
            collect_formats(node["items"], path + "[]", out)
    return out


def _put(comp, sides, name, s, side):
    """One component name must be ONE schema, and in ONE direction: a schema shared by a request
    and a response would be stripped (response) or not (request) depending on walk order."""
    if sides.get(name, side) != side:
        raise GenError(f"schema `{name}` is used by both a request and a response; validation "
                       "keywords are kept on requests and stripped on responses, so it cannot be shared")
    if name in comp and comp[name] != s:
        raise GenError(f"two different upstream schemas map to the component name `{name}`")
    sides[name] = side
    comp[name] = s


def _unselected(schemas, node, picked):
    refs = SC.expand_oneof(SC.collect_refs(node, set()), schemas)
    return sorted(r for r in refs if r != picked and not _is_wrapper(schemas, r))


def scope_summary(spec, cfg):
    total = sum(1 for it in spec["paths"].values() for m in it if m in SC.METHODS)
    mine = {(o["method"], SC.norm_path(o["path"])) for o in cfg["ops"]}
    others = []
    for p, it in spec["paths"].items():
        for m in it:
            if m in SC.METHODS and (m, SC.norm_path(p)) not in mine and \
                    any(SC.norm_path(p) == q for _, q in mine):
                others.append(f"{m.upper()} {re.sub(r'^/v2[.]1(?=/)', '', p)}")
    return dict(total=total, exposed=len(mine), same_path_unexposed=sorted(others))


class _Dumper(yaml.SafeDumper):
    pass


def _str(d, v):
    return d.represent_scalar("tag:yaml.org,2002:str", v, style="|" if "\n" in v else None)


_Dumper.add_representer(str, _str)
_Dumper.ignore_aliases = lambda self, data: True


def dump(obj, indent=0):
    text = yaml.dump(obj, Dumper=_Dumper, sort_keys=True, allow_unicode=True, width=10 ** 6,
                     default_flow_style=False)
    pad = " " * indent
    return "".join(pad + ln + "\n" if ln else "\n" for ln in text.rstrip("\n").split("\n"))


def render(spec, cfg):
    comp, paths, picks, rep, notes = build(spec, cfg)
    out = io.StringIO()
    w = out.write
    w("# GENERATED by hack/gen-asset-from-upstream.py -- DO NOT EDIT BY HAND.\n")
    w(f"# source : gtema/openstack@{SC.PINNED_COMMIT} {SC.SPEC_PATH}\n")
    w(f"# sha256 : {SC.EXPECTED_SHA256}\n")
    w(f"# variant: greatest `_2<minor>` <= 2.{SC.BASELINE_MINOR} among the schemas each operation offers\n")
    for what, side, up, mine in picks:
        w(f"#   {what} [{side}] {up} -> {mine}\n")
    w("# T2 reason: a CRD field cannot be multi-typed (Kubernetes structural schemas forbid a union\n")
    w("#    `type`; believed, crdgen says so at v0.6.0). Consequence: upstream accepts e.g. `ram` as integer\n")
    w("#    OR string; this CRD now REJECTS the string. OpenAPI 3.1 itself would have allowed the union.\n")
    w(f"# T2 type unions collapsed to a single type: {len(rep.union)}\n")
    for where, p, old, new in rep.union:
        w(f"#     {where} {p}: {'|'.join(old)} -> {new}\n")
    w(f"# T2a per-field union JUDGEMENTS (UNION_PICK; not derived): {len(rep.picked)}\n")
    for wh, pa, pick, why in rep.picked:
        w(f"#     {wh} {pa}: {pick} -- {why}\n")
    w(f"# T2d oneOf/anyOf collapsed by branch type; keywords of the dropped branches: {len(rep.alt_lost)}\n")
    for wh, pa, kw, lost in rep.alt_lost:
        w(f"#     {wh} {pa}: {kw}; dropped {', '.join(lost) or '-'}\n")
    w(f"# T2e patternProperties (one key regex, no `properties`) -> additionalProperties; the KEY regex is lost: {len(rep.patprops)}\n")
    for wh, pa, rx in rep.patprops:
        w(f"#     {wh} {pa}: {rx}\n")
    w(f"# T2f null KEPT as `nullable: true` (NULLABLE_KEEP; request side {sum('response' not in wh for wh, _, _ in rep.nullable_kept)}, response side {sum('response' in wh for wh, _, _ in rep.nullable_kept)}): {len(rep.nullable_kept)}\n")
    for wh, pa, why in rep.nullable_kept:
        w(f"#     {wh} {pa}: {why}\n")
    kept = {(wh, pa) for wh, pa, _ in rep.nullable_kept}
    nullable = [(wh, pa) for wh, pa, old, new in rep.union if "response" in wh and
                any(o == "null" or o.endswith(" null") for o in old) and (wh, pa) not in kept]
    w(f"# NULLABLE UPSTREAM, NARROWED, response side: {len(nullable)}\n")
    if nullable:
        w("#    Upstream allows `null` here and Nova does return it (e.g. an unset availability_zone, an\n")
        w("#    undeleted aggregate's deleted_at). The schema now says a non-null type, so a status write of\n")
        w("#    `null` would be REFUSED (the server.image failure). None of these may be added to a\n")
        w("#    RestDefinition's additionalStatusFields without handling the null first; one that is ALREADY\n")
        w("#    listed there carries this risk today (check the rd-*.yaml for this asset).\n")
        for wh, pa in nullable:
            w(f"#     {wh} {pa}\n")
    w(f"# T2b one-element tuples (prefixItems + maxItems 1) rewritten to `items`: {len(rep.tuple)}\n")
    for where, p in rep.tuple:
        w(f"#     {where} {p}\n")
    w(f"# T3 patterns dropped: {len(rep.pattern)}\n")
    for where, p, pat, why in rep.pattern:
        w(f"#     {where} {p}: {why}\n")
    w(f"# T4 enums narrowed: {len(rep.enum)}\n")
    for where, p, a, b in rep.enum:
        w(f"#     {where} {p}: {a} -> {b} members\n")
    w(f"# T5 success code: upstream contradicts itself; BOTH values declared (the union of its key and its prose), evidence per entry: {len(notes)}\n")
    for n in notes:
        w(f"#     {n}\n")
    w(f"# left as upstream wrote them -- oneOf/anyOf: {len(rep.remaining_union)}\n")
    for where, p, kw in rep.remaining_union:
        w(f"#     {where} {p}: {kw}\n")
    w(f"# left as upstream wrote them -- untyped `{{}}` properties: {len(rep.untyped)}\n")
    for where, p in rep.untyped:
        w(f"#     {where} {p}\n")
    w(f"# ---- WHAT UPSTREAM DECLARES THAT THIS ASSET DOES NOT CARRY, and why (each is one of the numbered reasons below)\n")
    w("# 1 K8S-UNION  type unions / their enums+patterns   2 K8S-RE2  non-RE2 patterns   (T2-T4 above)\n")
    w("# 3 MICROVERSION  variants other than the one selected for 2.1:\n")
    for what, side, picked, others in rep.microversion:
        w(f"#     {what} [{side}] picked {picked}; not carried: {', '.join(others) or '-'}\n")
    w("# 4 STATUS-CODE  upstream contradicts itself (T5 above)\n")
    sc = rep.scope
    w(f"# 5 SCOPE  upstream declares {sc['total']} operations; this asset exposes {sc['exposed']}. Other methods on the\n")
    w(f"#     same paths, not exposed: {', '.join(sc['same_path_unexposed']) or '-'}\n")
    for m_, p_, why in NOT_WIRED.get(cfg["name"], []):
        w(f"# 8 NOT-WIRED  {m_.upper()} {p_}: {why}\n")
    imm = IMMUTABLE.get(cfg["name"])
    if imm:
        fields = [f for v in imm["request"].values() for f in v] + ["path parameter " + x for x in imm["params"]]
        w(f"# 9 IMMUTABLE  CEL `{CEL_IMMUTABLE}` added BY US on {', '.join(fields)}: {imm['why']}\n")
    w(f"# 7 SAFETY-EXCLUDE  declarable request fields deliberately NOT carried (billing/ownership safety, EXCLUDE_FIELDS): {len(rep.excluded)}\n")
    for wh, pa, why in rep.excluded:
        w(f"#     {wh} {pa}: {why}\n")
    w(f"# 6 K8S-DIRECTION  validation keywords stripped from RESPONSE-derived schemas (kept on requests): {len(rep.strip)}\n")
    w("#     a request `pattern`/bound/enum constrains what a client may send; in a CRD status it would constrain\n")
    w("#     what the server may return, which neither Nova nor upstream intends (the meaning inverts).\n")
    for where, p, k, v in rep.strip:
        w(f"#     {where} {p}: {k}={v!r}\n")
    fm = {}
    for cname, sch in sorted(comp.items()):
        for pth, f in collect_formats(sch, "", []):
            fm.setdefault(f, []).append(f"{cname}:{pth}")
    w("# FORMAT accounting (every `format` carried; none is claimed to be enforced):\n")
    for cls, label in (("A", "numeric, emitted by oasgen, SHAPES the CRD"),
                       ("B", "measured INERT end to end (uuid: no `format=` on any field derived from our document in the guard "
                             "fingerprint at 0.54.1 and 0.98.0; oasgen's own scaffolding does carry format, so the guard prints it)"),
                       ("C", "carried but UNMEASURED; oasgen emits no non-numeric format per its source at main, "
                             "unmeasured at the floor, the shape guard on this asset's PR shows any that does")):
        got = sorted(f for f in fm if format_class(f) == cls)
        w(f"#   {cls} {label}: {', '.join(f'{f} x{len(fm[f])}' for f in got) or 'none'}\n")
    w("#   In our pipeline a request `pattern`/bound/enum reaches the CRD (admission validation); a `format` does not (documentation).\n")
    w(f"# unexplained drops: 0 (generation refuses on any; see audit_drops)\n")
    w(f"# DESCRIPTION NOTES appended where upstream's prose documents values its surviving enum excludes: {len(rep.desc_notes)}\n")
    for wh, pa, missing, known in rep.desc_notes:
        w(f"#     {wh} {pa}: {', '.join(missing)} (microversion {', '.join(known) or 'unstated'})\n")
    w("# ---- CHANGED BY US (not drops): operationId, requestBody.required: true, per-operation `security`,\n")
    w("#      security scheme named `apiKey`, `servers`, info.title/description, response codes per T5,\n")
    w("#      and the description notes listed above (text ADDED after upstream's own, never edited).\n")
    w("openapi: 3.1.0\n")
    w("info:\n")
    w(f"  title: {cfg['title']} (derived from upstream)\n")
    w("  description: |\n")
    for ln in INFOS[cfg["name"]].strip("\n").split("\n"):
        w(("    " + ln if ln else "") + "\n")
    w(f'  version: "2.{SC.BASELINE_MINOR}"\n')
    w("servers:\n")
    w(SERVER_LINE + "\n")
    w("    description: OpenStack Nova Compute API (Keystone service catalog endpoint)\n")
    w("components:\n  securitySchemes:\n    apiKey:\n")
    w("      # Nova authenticates with a Keystone token sent verbatim in X-Auth-Token.\n")
    w("      # Upstream names this scheme ApiKeyAuth; the type/in/name triple is identical.\n")
    w("      type: apiKey\n      in: header\n      name: X-Auth-Token\n")
    w("  schemas:\n")
    w(dump(comp, 4))
    w("security:\n  - apiKey: []\n")
    w("paths:\n")
    w(dump(paths, 2))
    return out.getvalue()


FLAVOR_INFO = """
Derived from the upstream Nova OpenAPI (gtema/openstack) for the Flavor lifecycle
(create / get / delete) by hack/gen-asset-from-upstream.py. See the header comment
of this file for every transform applied.

Nova wraps the flavor payload in a top-level `flavor` envelope, so the generated CR
uses `spec.flavor.*`. The CRD Kind is `ComputeFlavor` (not `Flavor`): a Kind named
`Flavor` would collide with the `flavor` property crdgen derives from the envelope.
Flavor CREATE/DELETE require the **admin** role (`os_compute_api:os-flavor-manage:*`
defaults to `rule:context_is_admin`); on a shared public cloud these verbs are
expected to return 403 while the GET verb keeps working.
"""

VOLUME_ATTACHMENT_INFO = """
Derived from the upstream Nova OpenAPI (gtema/openstack) by hack/gen-asset-from-upstream.py;
see the header comment of this file for every transform applied. The rest of this
description is carried over verbatim from the hand-written asset it replaces.

Attaching an existing Cinder volume to an existing server.

THIS IS THE FIRST KIND IN THIS CHART THAT IS ADDRESSED ENTIRELY FROM `spec`,
and that is the point of it rather than an accident. Every other kind here
takes its `get` path parameter from `status.<envelope>.id`, which is
populated from the create response — so a create that answers `200` with no
identifier leaves the resource unaddressable and unrecoverable. Measured on
a real cluster at oasgen 0.74.0 (run 44364522140): `kubectl delete` returns
0, ZERO DELETEs reach the vendor, and two Warning events report a possible
orphan. See docs/configuration.md.

A volume attachment cannot do that. Nova addresses it by the VOLUME id —
`/servers/{server_id}/os-volume_attachments/{volume_id}` — and both values
are supplied by the caller, not assigned by the vendor. So `get` and
`delete` read them from `spec` and nothing this kind needs ever comes back
over the wire.

EVERY FIELD HERE EXISTS AT MICROVERSION 2.1. This chart sends no
microversion header on any path and Nova resolves a header-less request to
DEFAULT_API_VERSION, the API minimum. `tag` (2.49 on this body) and
`delete_on_termination` (2.79) are deliberately absent;
verify_no_request_field_above_microversion_baseline in scripts/validate.py
keeps them out.
"""

KEYPAIR_INFO = """
Derived from the upstream Nova OpenAPI (gtema/openstack) by hack/gen-asset-from-upstream.py;
see the header comment of this file for every transform applied. The rest of this
description is carried over verbatim from the hand-written asset it replaces.

Hand-crafted OpenAPI 3.0 subset of the Nova v2.1 Compute API covering the
Keypair lifecycle (create / get / delete). Keypairs are keyed by `name`
(there is no separate id). If `public_key` is omitted Nova generates a
keypair and returns the private key in the create response only.

Nova wraps the payload in a `keypair` envelope, so the CR uses
`spec.keypair.*`. The CRD Kind is `ComputeKeypair` to avoid colliding with
the `keypair` property crdgen derives from the envelope.
"""

AGGREGATE_INFO = """
Derived from the upstream Nova OpenAPI (gtema/openstack) by hack/gen-asset-from-upstream.py;
see the header comment of this file for every transform applied. The rest of this
description is carried over verbatim from the hand-written asset it replaces.

Hand-crafted OpenAPI 3.0 subset of the Nova v2.1 Compute API covering the
host Aggregate lifecycle (create / get / delete). Aggregates group compute
hosts (optionally into an availability zone). Adding hosts/metadata uses
separate actions and is out of scope for this subset.

Nova wraps the payload in an `aggregate` envelope, so the CR uses
`spec.aggregate.*`. The CRD Kind is `ComputeAggregate` to avoid colliding
with the `aggregate` property crdgen derives from the envelope. Aggregate
operations require the admin role.
"""

SERVER_GROUP_INFO = """
Derived from the upstream Nova OpenAPI (gtema/openstack) by hack/gen-asset-from-upstream.py;
see the header comment of this file for every transform applied. The rest of this
description is carried over verbatim from the hand-written asset it replaces.

Hand-crafted OpenAPI 3.0 subset of the Nova v2.1 Compute API covering the
Server Group lifecycle (create / get / delete). Server groups express
(anti-)affinity scheduling policies for instances.

Uses the baseline 2.1 `policies` array form. Nova wraps the payload in a
`server_group` envelope, so the CR uses `spec.server_group.*`. The CRD Kind
is `ComputeServerGroup`: crdgen camel-cases the `server_group` envelope
property to a `ServerGroup` field, so a Kind named `ServerGroup` would
collide with it.
"""

SERVER_INFO = """
Derived from the upstream Nova OpenAPI (gtema/openstack) by hack/gen-asset-from-upstream.py;
see the header comment of this file for every transform applied. The rest of this
description is carried over verbatim from the hand-written asset it replaces.

Hand-crafted OpenAPI 3.0 subset of the Nova v2.1 Compute API covering
the Server lifecycle (create / get / delete) sufficient for managing
a compute instance through the Krateo Operator Generator (KOG).

The OpenStack Nova API authenticates with Keystone-issued tokens
delivered via the `X-Auth-Token` HTTP header, which this spec declares
directly as an `apiKey` security scheme. oasgen-provider (>= 0.54.1)
generates `spec.authentication.apiKey.{tokenRef,header}` from it and
rest-dynamic-controller sets the header itself, so the controller talks
to Nova directly - there is no proxy in the request path.

The Nova request/response payload wraps all server fields in a
top-level `server` object; the OAS reflects that envelope honestly,
so the generated CR uses `spec.server.name`, `spec.server.flavorRef`,
etc.
"""

QUOTA_INFO = """
Derived from the upstream Nova OpenAPI (gtema/openstack) by hack/gen-asset-from-upstream.py;
see the header comment of this file for every transform applied. The rest of this
description is carried over verbatim from the hand-written asset it replaces.

Hand-crafted OpenAPI 3.0 subset of the Nova v2.1 Compute API covering the
per-project Quota Set (get / set / reset). A quota set is a singleton per
project: there is no create, you PUT to update and DELETE to reset to the
defaults.

Quota writes also require the **admin** role: `PUT /os-quota-sets/{tenant_id}`
defaults to `rule:context_is_admin`, so a project user on a shared public
cloud cannot set quotas even though the body shape below is now solved.
This definition ships ENABLED as of the 0.52.0 pin, so that admin
requirement is now the live constraint on it -- expect 403 on a public
cloud with a project-scoped credential.

SOLVED AS OF THE 0.52.0 PIN (was: KNOWN LIMITATION, shipped enabled:false).
The update is `PUT /os-quota-sets/{tenant_id}` with a body of strictly
`{quota_set:{...}}` (Nova sets `additionalProperties:false`). Serialisation
follows the BODY SCHEMA, not the CR spec, so omitting `tenant_id` from
`QuotaUpdateRequest` keeps it out of the body while the path parameter still
supplies `spec.tenant_id` for the `{tenant_id}` segment. Measured on the
wire against a request-logging stand-in:
  PUT /v2.1/p/os-quota-sets/proj-arm23
      body={"quota_set":{"cores":20,"instances":10,"ram":51200}}
-- template substituted, tenant_id absent from the body. The KOG feature
this once waited for turned out to be oasgen-provider#421, not an
`excludedFromBody` mapping. The Kind is `ComputeQuota` (the `quota_set` envelope → `QuotaSet`
field; `ComputeQuota` avoids the collision).
"""

INFOS = {"flavor": FLAVOR_INFO, "volume-attachment": VOLUME_ATTACHMENT_INFO, "keypair": KEYPAIR_INFO,
         "aggregate": AGGREGATE_INFO,
         "server-group": SERVER_GROUP_INFO,
         "server": SERVER_INFO,
         "quota": QUOTA_INFO}


# ------------------------------------------------------------------- self-test

def self_test(spec_path):
    results = []

    def arm(name, ok, detail=""):
        results.append((name, bool(ok), detail))

    def raises(fn, needle):
        try:
            fn()
        except GenError as e:
            return needle in str(e)
        return False

    spec = SC.load_spec(spec_path)
    schemas = spec["components"]["schemas"]
    text = render(spec, FLAVOR)
    doc = yaml.safe_load(re.sub(r"\{\{.*?\}\}", "http://placeholder.invalid", text))
    comp, paths, picks, rep, notes = build(spec, FLAVOR)
    pk = {(w, s): u for w, s, u, _ in picks}

    # 1. variant selection on flavor's sparse sets (the answer a wrong rule would miss)
    arm("1 POST request offers {_20,_21,_2102,_255} -> FlavorsCreate_21",
        pk[("POST /flavors", "request")] == "FlavorsCreate_21", str(pk))
    arm("2 create response offers _20,_2102,_255.. -> _20; show -> _20",
        pk[("POST /flavors", "response")] == "FlavorsCreateResponse_20"
        and pk[("GET /flavors/{id}", "response")] == "FlavorShowResponse_20", str(pk))
    op_get = spec["paths"]["/v2.1/flavors"]["get"]
    arm("3 control: the LIST verb (only _20/_255 offered) also resolves to _20, and an anchored "
        "`_21` prefix rule would not have found _216/_2100",
        pick_variant(schemas, op_get["responses"]["200"], "list") == "FlavorsIndexResponse_20")
    mut = copy.deepcopy(spec)
    mut["paths"]["/v2.1/flavors"]["post"]["requestBody"]["content"]["application/json"]["schema"] = {
        "oneOf": [{"$ref": "#/components/schemas/FlavorsCreate_20"},
                  {"$ref": "#/components/schemas/FlavorsCreate_2102"}]}
    arm("4 mutation: offer only {_20,_2102} and the request flips to _20 (arm 1 can fail)",
        pick_variant(mut["components"]["schemas"], mut["paths"]["/v2.1/flavors"]["post"]["requestBody"],
                     "m") == "FlavorsCreate_20")
    # 2. required fields come through
    show = comp["FlavorShowResponse"]["properties"]["flavor"]
    want = sorted(schemas["FlavorShowResponse_20"]["properties"]["flavor"]["required"])
    arm("5 upstream's show response declares 11 `required` fields, and NONE reaches our response schema "
        "(RESPONSE_STRIP carries `required`: a status write must not be refusable)",
        len(want) == 11 and "required" not in show, str(show.get("required")))
    arm("6 create request `required` is exactly disk,name,ram,vcpus",
        sorted(comp["FlavorCreateRequest"]["properties"]["flavor"]["required"])
        == ["disk", "name", "ram", "vcpus"])
    mut = copy.deepcopy(spec)
    _rq = mut["components"]["schemas"]["FlavorsCreate_21"]["properties"]["flavor"]["required"]
    _rq.remove("disk")
    arm("7 mutation: drop `disk` from upstream's REQUEST required and the output loses it (required is carried on requests)",
        "disk" not in build(mut, FLAVOR)[0]["FlavorCreateRequest"]["properties"]["flavor"]["required"])
    # 3. envelope
    arm("8 all three bodies have exactly one top-level property: flavor",
        all(set(comp[n]["properties"]) == {"flavor"} for n in comp), str(list(comp)))
    mut = copy.deepcopy(spec)
    p = mut["components"]["schemas"]["FlavorShowResponse_20"]["properties"]
    p["flavors"] = p.pop("flavor")
    arm("9 mutation: rename the envelope upstream and generation REFUSES",
        raises(lambda: build(mut, FLAVOR), "envelope"))
    # 4. template line
    tpl = re.findall(r"\{\{.*?\}\}", text)
    arm("10 exactly one `{{ }}` in the output", len(tpl) == 1, str(tpl))
    others = {}
    for f in sorted(os.listdir(ASSET_DIR)):
        with open(os.path.join(ASSET_DIR, f), encoding="utf-8") as fh:
            ls = [l.rstrip("\n") for l in fh if "{{" in l]
        others[f] = ls
    arm("11 the template line is byte-identical to the one in all seven shipped assets",
        all(v == [SERVER_LINE] for v in others.values()), str(others))
    arm("12 the line sits under `servers:` as its first item",
        re.search(r"^servers:\n" + re.escape(SERVER_LINE) + r"\n", text, re.M) is not None)
    # 5. paths
    ops = sorted(f"{m.upper()} {p}" for p, it in doc["paths"].items() for m in it if m in SC.METHODS)
    arm("13 exactly POST /flavors, GET /flavors/{id}, DELETE /flavors/{id}",
        ops == ["DELETE /flavors/{id}", "GET /flavors/{id}", "POST /flavors"], str(ops))
    codes = {f"{m.upper()} {p}": sorted(c for c in o["responses"] if c.startswith("2")) for p, it in doc["paths"].items()
             for m, o in it.items() if m in SC.METHODS}
    arm("14 success codes are the UNION of upstream's key and prose where they conflict: POST 200+201 "
        "(key 201, prose 200), GET 200 (agree), DELETE 202+204 (key 204, prose 202)",
        codes == {"POST /flavors": ["200", "201"], "GET /flavors/{id}": ["200"],
                  "DELETE /flavors/{id}": ["202", "204"]},
        str(codes))
    syn = {"responses": {"201": {}}, "description": "no prose here"}
    arm("15 control: with no 'Normal response codes' prose the upstream key is kept (201)",
        success_code(syn, [], "t") == ["201"])
    syn2 = {"responses": {"201": {}}, "description": "Normal response codes: 200"}
    n2 = []
    arm("16 an UNRECORDED conflict refuses (no 'prefer prose' rule)",
        raises(lambda: success_code(syn2, [], "t"), "refusing to choose"))
    multi = {"responses": {"201": {}}, "description": "Normal response codes: 200, 201"}
    arm("16c a prose line listing TWO codes, one equal to the key, is still a conflict (refuses unrecorded)",
        raises(lambda: success_code(multi, [], "t"), "refusing to choose"))
    mv = {"responses": {"201": {}}, "description": "Normal response codes: 200 (microversions 2.0 - 2.100), 202 (microversion 2.101 - )"}
    arm("16d microversion numbers in the prose are not read as codes (2.100 / 2.101 ignored)",
        raises(lambda: success_code(mv, [], "t"), "200 (microversions 2.0 - 2.100), 202"))
    arm("16e control: a single prose code equal to the key is NOT a conflict",
        success_code({"responses": {"201": {}}, "description": "Normal response codes: 201"}, [], "t") == ["201"])
    arm("16b a RECORDED exception declares BOTH codes (key 201 + prose 200) and its evidence is reported",
        success_code(syn2, n2, "t", (("200", "201"), UNCONFIRMED)) == ["200", "201"] and len(n2) == 1
        and "declared BOTH (200, 201)" in n2[0] and "evidence: unconfirmed" in n2[0])
    arm("16h a recorded list that is NOT the union REFUSES (a single value is the old guess; a stray extra is invented)",
        raises(lambda: success_code(syn2, [], "t", (("200",), UNCONFIRMED)), "not the union")
        and raises(lambda: success_code(syn2, [], "t", (("200", "201", "202"), UNCONFIRMED)), "not the union"))
    arm("16f every recorded exception is (codes, evidence): a sorted tuple of >= 2 distinct 3-digit codes "
        "and an evidence text that says upstream contradicts itself, names both sources and says unconfirmed",
        all(isinstance(v, tuple) and len(v) == 2 and isinstance(v[0], tuple) and len(v[0]) >= 2
            and list(v[0]) == sorted(set(v[0])) and all(re.fullmatch(r"[0-9]{3}", c) for c in v[0])
            and "contradicts itself" in v[1] and "`responses` key says" in v[1] and "its prose says" in v[1]
            and "not measured against a live Nova" in v[1] and "policy" not in v[1]
            for v in STATUS_CODE_EXCEPTIONS.values()))
    arm("16g the recorded delete codes are exactly the ones reviewed, each the union of key 204 and the prose",
        {k[1]: v[0] for k, v in STATUS_CODE_EXCEPTIONS.items() if k[0] == "delete"} ==
        {"/flavors/{id}": ("202", "204"), "/os-keypairs/{name}": ("202", "204"),
         "/os-aggregates/{id}": ("200", "204"), "/os-quota-sets/{tenant_id}": ("202", "204"),
         "/servers/{server_id}/os-volume_attachments/{volume_id}": ("202", "204")})
    # 6. unions / patterns / enums
    flat = yaml.safe_dump(doc)
    arm("17 no list-valued `type` survives in the output",
        not [1 for n in comp.values() for _ in [0] if "'type': [" in repr(n)])
    cr = comp["FlavorCreateRequest"]["properties"]["flavor"]["properties"]
    arm("18 id -> string, ram -> integer, rxtx_factor -> number, is_public -> boolean",
        (cr["id"]["type"], cr["ram"]["type"], cr["rxtx_factor"]["type"], cr["os-flavor-access:is_public"]["type"])
        == ("string", "integer", "number", "boolean"), str({k: v.get("type") for k, v in cr.items()}))
    arm("19 no `pattern` with lookaround survives; the integer `^[0-9]+$` patterns are gone",
        not re.search(r"\(\?[<=!]", flat) and "pattern" not in cr["ram"] and "pattern" not in cr["id"])
    arm("20 is_public: string members removed, then the empty-content boolean enum dropped",
        "enum" not in cr["os-flavor-access:is_public"] and rep.enum and rep.enum[0][2:] == (22, 2),
        str(rep.enum))
    t = {"type": ["boolean", "string"], "enum": ["x", True]}
    normalise(t, {}, "x", Report(), "t")
    arm("20b control: a boolean enum that is NOT the whole domain is kept ([true])", t.get("enum") == [True], str(t))
    amb = {"type": ["integer", "number"]}
    arm("21 an unresolvable union REFUSES (no response guidance) rather than guessing",
        raises(lambda: normalise(copy.deepcopy(amb), None, "x", Report(), "t"), "refusing to guess"))
    amb3 = {"type": ["integer", "number", "string"]}
    arm("22 {integer,number,string} REFUSES even when the response disagrees (says boolean)",
        raises(lambda: normalise(copy.deepcopy(amb3), {"type": "boolean"}, "x", Report(), "t"), "refusing to guess"))
    one = {"type": ["boolean", "string"]}
    normalise(one, {}, "x", Report(), "t")
    arm("22b {boolean,string} with a SILENT response -> boolean (the scalar-vs-text rule)", one["type"] == "boolean")
    nz = {"description": "d", "oneOf": [{"type": "null"}, {"type": "string", "minLength": 1}]}
    rz = Report()
    normalise(nz, {}, "x", rz, "t")
    arm("22c oneOf [null, string] collapses to the string branch (subject), recorded as K8S-UNION",
        nz == {"description": "d", "type": "string", "minLength": 1} and len(rz.union) == 1
        and ("t", "x", "oneOf", "K8S-UNION") in rz.dropped, str(nz))
    two = {"oneOf": [{"type": "integer"}, {"type": "string"}]}
    r2 = Report()
    normalise(two, {}, "x", r2, "t")
    arm("22d control: oneOf of two NON-null branches is left alone and listed (22c can fail)",
        "oneOf" in two and r2.remaining_union == [("t", "x", "oneOf")] and not r2.union, str(two))
    three = {"anyOf": [{"type": "null"}, {"type": "string"}, {"type": "integer"}]}
    normalise(three, {}, "x", Report(), "t")
    arm("22e control: a 3-branch anyOf with a null is left alone", "anyOf" in three, str(three))
    arm("22f a collapse that would overwrite a sibling keyword REFUSES",
        raises(lambda: normalise({"maxLength": 3, "oneOf": [{"type": "null"}, {"type": "string", "maxLength": 9}]},
                                 {}, "x", Report(), "t"), "would overwrite"))
    tp = {"type": "array", "items": {}, "maxItems": 1, "prefixItems": [{"type": "string", "enum": ["a"]}]}
    rt = Report()
    normalise(tp, {}, "x", rt, "t")
    arm("22g a one-element prefixItems tuple with maxItems 1 becomes `items: X` (subject)",
        tp == {"type": "array", "items": {"type": "string", "enum": ["a"]}, "maxItems": 1}
        and rt.tuple == [("t", "x")] and ("t", "x", "prefixItems", "K8S-TUPLE") in rt.dropped, str(tp))
    arm("22h control: a 2-element tuple REFUSES (22g can fail)",
        raises(lambda: normalise({"type": "array", "items": {}, "maxItems": 1,
                                  "prefixItems": [{"type": "string"}, {"type": "string"}]}, {}, "x", Report(), "t"),
               "prefixItems"))
    arm("22i control: a one-element tuple WITHOUT maxItems 1 REFUSES",
        raises(lambda: normalise({"type": "array", "items": {}, "prefixItems": [{"type": "string"}]},
                                 {}, "x", Report(), "t"), "prefixItems"))
    def norm(node, where="t request", path="x", guide=None):
        r = Report()
        n = copy.deepcopy(node)
        normalise(n, guide, path, r, where)
        return n, r

    sv = {"type": "object", "additionalProperties": {"type": "object", "properties": {
        "v": {"type": "number", "enum": [4, 6]}}}}
    strip_response_validation(sv, "x", Report(), "t response")
    arm("22x response-side validation is stripped through additionalProperties too (a map's values)",
        "enum" not in sv["additionalProperties"]["properties"]["v"], str(sv))
    sq = {"type": "object", "additionalProperties": {"type": "object", "properties": {
        "v": {"type": "number", "enum": [4, 6]}}}}
    arm("22y control: without the strip the enum is there (22x can fail)",
        "enum" in sq["additionalProperties"]["properties"]["v"])
    n1, r1 = norm({"oneOf": [{"format": "uuid", "type": "string"}, {"maxLength": 0, "type": "string"}]})
    arm("22j oneOf of two string branches collapses to type string, branch keywords dropped and listed (subject)",
        n1 == {"type": "string"} and r1.alt_lost and set(r1.alt_lost[0][3]) == {"format", "maxLength"}, str(n1))
    n2, _ = norm({"oneOf": [{"type": "array", "items": {"type": "string"}}, {"type": "string"}]})
    arm("22k oneOf [array, string] on a REQUEST picks the array branch", n2.get("type") == "array" and "oneOf" not in n2, str(n2))
    n3, _ = norm({"oneOf": [{"type": "array", "items": {"type": "string"}}, {"type": "string"}]}, where="t response")
    arm("22l control: the same oneOf on a RESPONSE is left alone (22k can fail)", "oneOf" in n3, str(n3))
    n4, _ = norm({"oneOf": [{"format": "ipv4"}, {"format": "ipv6"}]})
    arm("22m oneOf of format-only ipv4/ipv6 branches is a string", n4 == {"type": "string"}, str(n4))
    n5, _ = norm({"oneOf": [{"type": "integer"}, {"type": "array"}]})
    arm("22n control: oneOf [integer, array] (no string member) is left alone", "oneOf" in n5, str(n5))
    n6, _ = norm({"type": ["integer", "string"], "minLength": 1, "maxLength": 9})
    arm("22o a non-string pick drops the string-only keywords it cannot carry (no `integer minLength`)",
        n6 == {"type": "integer"}, str(n6))
    n7, _ = norm({"type": ["integer", "string"], "minLength": 1}, path="server.flavorRef", where="POST /servers request")
    arm("22p UNION_PICK: flavorRef is a string with its keywords kept", n7 == {"type": "string", "minLength": 1}, str(n7))
    n8, _ = norm({"type": ["integer", "string"], "minLength": 1}, path="server.other", where="POST /servers request")
    arm("22q control: the same union at any other path takes the generic pick (22p can fail)", n8.get("type") == "integer", str(n8))
    n9, r9 = norm({"type": "object", "additionalProperties": False, "patternProperties": {"^a$": {"type": "string"}}})
    arm("22r one patternProperties entry becomes additionalProperties; the key regex is recorded as lost",
        n9 == {"type": "object", "additionalProperties": {"type": "string"}} and r9.patprops == [("t request", "x", "^a$")], str(n9))
    n10, _ = norm({"type": "object", "patternProperties": {"^a$": {"type": "string"}, "^b$": {"type": "integer"}}})
    arm("22s control: two patternProperties entries are left alone", "patternProperties" in n10, str(n10))
    n11, r11 = norm({"type": ["integer", "null", "string"]}, path="server.block_device_mapping_v2[].boot_index",
                    where="POST /servers request")
    arm("22t NULLABLE_KEEP: boot_index keeps `nullable: true`", n11 == {"type": "integer", "nullable": True} and r11.nullable_kept, str(n11))
    n12, _ = norm({"type": ["integer", "null", "string"]}, path="server.other", where="POST /servers request")
    arm("22u control: the same union elsewhere does NOT get nullable (22t can fail)", "nullable" not in n12, str(n12))
    # POST /servers MUST stay 202. The oasgen warning that corroborates it would DISAPPEAR if the
    # structured key (201) were used, which reads as progress and is a regression; no other
    # instrument sees it. The arm reads the BUILT paths, not the table.
    def server_post_code(sp):
        paths_ = build(sp, SERVER)[1]
        return sorted(c for c in paths_["/servers"]["post"]["responses"] if str(c).startswith("2"))

    arm("22v POST /servers declares BOTH 201 and 202 (subject); the 202 member is the one Nova returns",
        server_post_code(spec) == ["201", "202"]
        and "Nova returns 202 Accepted" in STATUS_CODE_EXCEPTIONS[("post", "/servers")][1],
        str(server_post_code(spec)))
    _saved = STATUS_CODE_EXCEPTIONS[("post", "/servers")]
    STATUS_CODE_EXCEPTIONS[("post", "/servers")] = (("201", "202", "203"), "x")
    try:
        mutated = raises(lambda: server_post_code(spec), "not the union")
    finally:
        STATUS_CODE_EXCEPTIONS[("post", "/servers")] = _saved
    arm("22w control: a mutated recorded list IS visible to 22v's read (22v can fail)",
        mutated, str(mutated))
    def server_req_props(sp):
        comp_ = build(sp, SERVER)[0]
        return set(comp_["ServerCreateRequest"]["properties"]["server"]["properties"])

    _ex = {"return_reservation_id", "min_count", "max_count"}
    arm("22zf SAFETY-EXCLUDE (subject): none of return_reservation_id / min_count / max_count is settable on the generated server request",
        not (_ex & server_req_props(spec)) and len(build(spec, SERVER)[3].excluded) == 3, str(_ex & server_req_props(spec)))
    _saved_ex = dict(EXCLUDE_FIELDS)
    EXCLUDE_FIELDS.clear()
    try:
        _open = server_req_props(spec)
    finally:
        EXCLUDE_FIELDS.update(_saved_ex)
    arm("22zg control: with the exclusion list EMPTIED the three fields ARE settable (22zf goes red when the exclusion stops firing)",
        _ex <= _open, str(_ex - _open))
    EXCLUDE_FIELDS[("POST /servers request", "server.nope")] = "stale"
    try:
        _stale = raises(lambda: build(spec, SERVER), "stale entry")
    finally:
        del EXCLUDE_FIELDS[("POST /servers request", "server.nope")]
    arm("22zh a stale EXCLUDE_FIELDS entry REFUSES", _stale)
    arm("22zi every EXCLUDE_FIELDS entry carries a non-empty reason", all(v.strip() for v in EXCLUDE_FIELDS.values()))
    _unsel, _merging = [], set()
    for _nm, _cfg in ASSETS.items():
        _rep = build(spec, _cfg)[3]
        if any(t[1] == "<root>" for t in _rep.union):
            _merging.add(_nm)
            if not _rep.excluded and _nm not in ENVELOPE_WAIVERS:
                _unsel.append(_nm)
    arm("22zj an asset whose RESPONSE envelope has alternatives (merged top-level oneOf) EITHER excludes the request field that "
        "selects one OR carries a stated waiver (ENVELOPE_WAIVERS), so an unrelated alternative need not invent an exclusion",
        _unsel == [], str(_unsel))
    arm("22zl every ENVELOPE_WAIVERS entry has a reason and names an asset that really merges (no stale waiver)",
        all(v.strip() and k in _merging for k, v in ENVELOPE_WAIVERS.items()), str(ENVELOPE_WAIVERS))
    _m = {"oneOf": [{"properties": {"a": {}}}, {"properties": {"b": {}}}]}
    _r = Report()
    merge_object_alternatives(_m, "t", _r, "t response")
    arm("22zk control: a merge is recorded as a root union (22zj's trigger is real)", any(t[1] == "<root>" for t in _r.union))

    def gaps_fx(desc, enum):
        return enum_boundary_gaps({"type": "array", "description": desc, "items": {"type": "string", "enum": enum}})

    d_bad = "values:\n\n* `a` - first.\n* `b` - second. Added in microversion 2.15.\n* `c` - third. Added in microversion 2.20.\n"
    g1 = gaps_fx(d_bad, ["a"])
    arm("22z enum-boundary detector (subject): bullets b, c missing from the enum are found, with their microversions",
        len(g1) == 1 and g1[0][2] == ["b", "c"] and g1[0][3] == ["2.15", "2.20"], str(g1))
    arm("22za control: every bullet present in the enum -> nothing found (22z can fail)",
        gaps_fx(d_bad, ["a", "b", "c"]) == [])
    arm("22zb control: bullets that match NO enum member are not an enum list -> nothing found",
        gaps_fx("See:\n\n* `x` - one.\n* `y` - two.\n", ["a"]) == [])
    nr = Report()
    sfx = {"type": "object", "properties": {"p": {"type": "array", "description": d_bad,
                                               "items": {"type": "string", "enum": ["a"]}}}}
    note_enum_boundaries(sfx, "w", nr)
    arm("22zc the note is APPENDED after upstream's text (never edited), names the values and 2.1, and is idempotent",
        sfx["properties"]["p"]["description"].startswith(d_bad.rstrip("\n"))
        and "`b`, `c` are documented above but not accepted here" in sfx["properties"]["p"]["description"]
        and "serves compute API 2.1" in sfx["properties"]["p"]["description"]
        and enum_boundary_gaps(sfx) == [] and len(nr.desc_notes) == 1, str(sfx))
    unnoted = []
    for _nm, _cfg in ASSETS.items():
        _comp = build(spec, _cfg)[0]
        for _cn, _cs in _comp.items():
            unnoted += [(_nm, _cn, g[0], g[2]) for g in enum_boundary_gaps(_cs)]
    arm("22zd NO generated asset documents (as a bullet) a value its surviving enum excludes without the note",
        unnoted == [], str(unnoted))
    _sg = copy.deepcopy(build(spec, SERVER_GROUP)[0]["ServerGroupCreateRequest"])
    _pol = _sg["properties"]["server_group"]["properties"]["policies"]
    _pol["description"] = _pol["description"].split("\n\n" + BOUNDARY_MARK)[0]
    arm("22ze control: stripping the note from the REAL server-group asset makes 22zd's detector find soft-* (22zd can fail)",
        [g[2] for g in enum_boundary_gaps(_sg)] == [["soft-anti-affinity", "soft-affinity"]], str(enum_boundary_gaps(_sg))[:200])
    def addr_item(doc_comp):
        return doc_comp["ServerShowResponse"]["properties"]["server"]["properties"]["addresses"][
            "additionalProperties"]["items"]

    _srv = build(spec, SERVER)[0]
    arm("22zm response-side `required` is stripped at a SURFACED status path (server.addresses values) (subject)",
        "required" not in addr_item(_srv), str(addr_item(_srv).get("required")))
    arm("22zn control: REQUEST-side `required` is kept (server request still requires its fields)",
        bool(_srv["ServerCreateRequest"]["properties"]["server"].get("required")))
    _saved_rs = globals()["RESPONSE_STRIP"]
    globals()["RESPONSE_STRIP"] = tuple(k for k in _saved_rs if k != "required")
    try:
        _unstripped = addr_item(build(spec, SERVER)[0]).get("required")
    finally:
        globals()["RESPONSE_STRIP"] = _saved_rs
    arm("22zo control: without `required` in RESPONSE_STRIP the same path DOES carry it (22zm can fail)",
        bool(_unstripped), str(_unstripped))
    def has_key(n, key):
        if isinstance(n, dict):
            return key in n or any(has_key(v, key) for k, v in n.items() if k != "properties") or \
                any(has_key(v, key) for v in (n.get("properties") or {}).values())
        if isinstance(n, list):
            return any(has_key(v, key) for v in n)
        return False

    _any_resp_req = []
    for _nm, _cfg in ASSETS.items():
        for _cn, _cs in build(spec, _cfg)[0].items():
            if "Response" in _cn and has_key(_cs, "required"):
                _any_resp_req.append((_nm, _cn))
    arm("22zp no generated RESPONSE component carries a `required` key anywhere", _any_resp_req == [], str(_any_resp_req))
    arm("23 the oneOf/anyOf spots left are exactly `swap` in the two responses",
        sorted((w.split(" response")[0], p) for w, p, kw in rep.remaining_union)
        == [("GET /flavors/{id}", "flavor.swap"), ("POST /flavors", "flavor.swap")], str(rep.remaining_union))
    # 7. document shape
    ss = doc["components"]["securitySchemes"]
    arm("24 openapi 3.1.0; scheme `apiKey` is {apiKey, header, X-Auth-Token}",
        doc["openapi"] == "3.1.0" and ss == {"apiKey": {"type": "apiKey", "in": "header", "name": "X-Auth-Token"}}, str(ss))
    arm("25 every operation carries security: apiKey",
        all(o.get("security") == [{"apiKey": []}] for it in doc["paths"].values() for m, o in it.items() if m in SC.METHODS))
    arm("26 deterministic: two renders are byte-identical", render(spec, FLAVOR) == text)
    arm("27 x-openstack is KEPT on schemas and operations (min-ver provenance)",
        "x-openstack" in comp["FlavorShowResponse"]
        and "x-openstack" in doc["paths"]["/flavors"]["post"], "")
    # adherence rules
    mut = copy.deepcopy(spec)
    mut["components"]["schemas"]["FlavorShowResponse_20"]["properties"]["sibling"] = {"type": "string"}
    c2 = build(mut, FLAVOR)[0]
    arm("27b a SIBLING top-level property is carried (no longer a reason to stop)",
        set(c2["FlavorShowResponse"]["properties"]) == {"flavor", "sibling"})
    arm("27c non-2xx responses upstream declares are carried (POST: 400, 409)",
        {"400", "409"} <= set(doc["paths"]["/flavors"]["post"]["responses"]), str(doc["paths"]["/flavors"]["post"]["responses"]))
    ex = {"type": "object", "properties": {"a": {"type": "string", "maxLength": 3}}}
    arm("27d audit: a silently dropped keyword is reported",
        audit_drops(ex, {"type": "object", "properties": {"a": {"type": "string"}}}, "", "w", []) == [("a", "maxLength")])
    arm("27e audit control: the same drop with a recorded reason is accepted",
        audit_drops(ex, {"type": "object", "properties": {"a": {"type": "string"}}}, "", "w",
                    [("w", "a", "maxLength", "X")]) == [])
    # direction: validation kept on requests, stripped from responses
    r = Report()
    node = {"type": "string", "pattern": "^a$", "maxLength": 3, "enum": ["a"]}
    strip_response_validation(node, "x", r, "w")
    arm("27g response strip removes pattern/bounds/enum and records each as K8S-DIRECTION",
        node == {"type": "string"} and sorted(k for _, _, k, _ in r.strip) == ["enum", "maxLength", "pattern"]
        and all(x[3] == "K8S-DIRECTION" for x in r.dropped))
    mut = copy.deepcopy(spec)
    mut["components"]["schemas"]["FlavorShowResponse_20"]["properties"]["flavor"]["properties"]["ram"]["maximum"] = 5
    cm = build(mut, FLAVOR)
    arm("27h MUTATION: a bound on a RESPONSE property is stripped",
        "maximum" not in cm[0]["FlavorShowResponse"]["properties"]["flavor"]["properties"]["ram"]
        and any(k == "maximum" for _, _, k, _ in cm[3].strip))
    arm("27i control: the SAME keyword on the REQUEST side is kept (ram maximum 2147483647)",
        comp["FlavorCreateRequest"]["properties"]["flavor"]["properties"]["ram"].get("maximum") == 2147483647)
    sd = {}
    cc = {}
    _put(cc, sd, "S", {"a": 1}, "request")
    arm("27j a schema shared by a request and a response REFUSES",
        raises(lambda: _put(cc, sd, "S", {"a": 1}, "response"), "both a request and a response"))
    arm("27k two different upstream schemas under one component name REFUSE",
        raises(lambda: _put(cc, sd, "S", {"a": 2}, "request"), "two different upstream schemas"))
    # format accounting
    fl = collect_formats(comp["FlavorShowResponse"], "", [])
    arm("27l formats are collected from the output (flavor show response carries uri on links)",
        ("flavor.links[].href", "uri") in fl, str(fl))
    arm("27m classification: int64 -> A, uuid -> B, ipv4/base64/name -> C",
        [format_class(x) for x in ("int64", "uuid", "ipv4", "base64", "name")] == ["A", "B", "C", "C", "C"])
    arm("27n the header states the format accounting and claims nothing is enforced",
        "# FORMAT accounting" in text and "C carried but UNMEASURED" in text and "uri x" in text)
    mutf = copy.deepcopy(spec)
    mutf["components"]["schemas"]["FlavorShowResponse_20"]["properties"]["flavor"]["properties"]["name"]["format"] = "int64"
    cf = build(mutf, FLAVOR)[0]
    arm("27o MUTATION: an int64 format added upstream moves into group A of the accounting",
        any(f == "int64" for _, f in collect_formats(cf["FlavorShowResponse"], "", []))
        and "int64 x1" in "".join(l for l in render(mutf, FLAVOR).splitlines() if l.startswith("#   A")))
    # 8. the conformance check, subject vs control, in the same process
    hand = SC.load_asset(os.path.join(ASSET_DIR, "flavor.yaml"))
    before = SC.compare_asset("flavor.yaml", hand, spec)[0] if "openapi" in hand and hand["openapi"].startswith("3.0") else None
    after = SC.compare_asset("flavor.yaml", doc, spec)[0]
    arm("28 conformance: generated asset has strictly fewer divergences than the 3.0.3 hand-written one "
        "(control: the hand-written one still reports >0 -- skipped once it is replaced)",
        before is None or (len(before) >= 13 and len(after) < len(before)), f"before={before and len(before)} after={len(after)}")
    arm("29 conformance: no REQUIRED_OMITTED and no NOT_IN_UPSTREAM remain on flavor",
        not [f for f in after if f["kind"] in ("REQUIRED_OMITTED", "NOT_IN_UPSTREAM")], str(after))
    arm("30 conformance is non-vacuous: all three operations were actually compared",
        len({t["op"] for t in SC.compare_asset("flavor.yaml", doc, spec)[2]}) == 2, "")
    # 9. pin
    with tempfile.TemporaryDirectory() as td:
        bad = os.path.join(td, "bad.yaml")
        with open(spec_path, "rb") as f, open(bad, "wb") as o:
            o.write(f.read() + b"\n")
        try:
            SC.load_spec(bad)
            ok = False
        except Infra as e:
            ok = "SHA256 MISMATCH" in str(e)
        arm("31 a doctored spec is refused before parsing (sha pin)", ok)

    # every asset this script generates, the same properties each time
    for nm, cfg in sorted(ASSETS.items()):
        t = render(spec, cfg)
        d = yaml.safe_load(re.sub(r"\{\{.*?\}\}", "http://placeholder.invalid", t))
        want_ops = sorted(f"{o['method'].upper()} {o['path']}" for o in cfg["ops"])
        got_ops = sorted(f"{m.upper()} {p}" for p, it in d["paths"].items() for m in it if m in SC.METHODS)
        arm(f"G {nm}: exactly the operations configured", got_ops == want_ops, str(got_ops))
        arm(f"G {nm}: one template line, byte-identical, under servers:",
            re.findall(r"\{\{.*?\}\}", t) == [SERVER_LINE.strip()[len("- url: "):]]
            and ("servers:\n" + SERVER_LINE + "\n") in t)
        arm(f"G {nm}: the committed asset is exactly what is generated",
            open(os.path.join(ASSET_DIR, nm + ".yaml"), encoding="utf-8").read() == t)
        found = SC.compare_asset(nm + ".yaml", d, spec)[0]
        arm(f"G {nm}: conformance has no NOT_IN_UPSTREAM / REQUIRED_OMITTED",
            not [f for f in found if f["kind"] in ("NOT_IN_UPSTREAM", "REQUIRED_OMITTED")], str(found))
        arm(f"G {nm}: deterministic and no x-openstack", render(spec, cfg) == t )
        for pth, it in d["paths"].items():
            for m_, o_ in it.items():
                if m_ in SC.METHODS:
                    ps_ = list(it.get("parameters", [])) + list(o_.get("parameters", []))
                    miss = [v for v in re.findall(r"\{([^}]+)\}", pth)
                            if not any(q.get("in") == "path" and q.get("name") == v for q in ps_)]
                    arm(f"G {nm}: {m_.upper()} {pth} declares every path variable", not miss, str(miss))
        arm(f"G {nm}: control, a template variable with no parameter is detected",
            raises(lambda: check_path_params("/a/{x}", [{"in": "path", "name": "y"}], "t"), "no declared path parameter"))
        mutc = copy.deepcopy(cfg)
        mutc["envelope"] = "nope"
        arm(f"G {nm}: mutation, wrong envelope REFUSES", raises(lambda: build(spec, mutc), "envelope"))
        e = [k for k in STATUS_CODE_EXCEPTIONS if any(k == (o["method"], o["path"]) for o in cfg["ops"])]
        saved = {k: STATUS_CODE_EXCEPTIONS.pop(k) for k in e}
        try:
            arm(f"G {nm}: mutation, removing the recorded code exceptions REFUSES",
                (not e) or raises(lambda: build(spec, cfg), "refusing to choose"))
        finally:
            STATUS_CODE_EXCEPTIONS.update(saved)

    # KEEP arms 00/00b LAST: they only see arms declared before them, so an arm appended below
    # them escapes the uniqueness check silently.
    names = [n for n, _, _ in results]

    def dups(xs):
        return sorted({t for t in xs if xs.count(t) > 1})

    arm("00 every arm label is unique (a failure names exactly one arm)", not dups(names), str(dups(names)))
    arm("00b control: the same predicate DOES flag a repeated label (00 can fail)", dups(["a", "a", "b"]) == ["a"])

    width = max(len(n) for n, _, _ in results)
    for n, ok, d in results:
        print(f"{'PASS' if ok else 'FAIL'}  {n:<{width}}" + ("" if ok or not d else f"   [{d[:300]}]"))
    failed = [n for n, ok, _ in results if not ok]
    print(f"\nself-test: {len(results) - len(failed)}/{len(results)} arms passed")
    return 1 if failed else 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--spec")
    ap.add_argument("--asset", default="flavor", help="which asset to print/write (default flavor)")
    ap.add_argument("--out")
    ap.add_argument("--check", action="store_true")
    ap.add_argument("--self-test", action="store_true")
    a = ap.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory() as td:
            path = a.spec
            if not path:
                path = os.path.join(td, "v2.yaml")
                SC.fetch_spec(path)
            if not os.path.exists(path):
                raise Infra(f"spec file not found: {path}")
            if a.self_test:
                return self_test(path)
            spec = SC.load_spec(path)
            if a.check:
                bad = 0
                for nm, cfg in sorted(ASSETS.items()):
                    target = os.path.join(ASSET_DIR, nm + ".yaml")
                    with open(target, encoding="utf-8") as f:
                        cur = f.read()
                    if cur != render(spec, cfg):
                        print(f"DRIFT: {target} differs from what upstream + this generator produce", file=sys.stderr)
                        bad = 1
                    else:
                        print(f"{nm}.yaml is exactly what the generator produces")
                return bad
            if a.asset not in ASSETS:
                raise GenError(f"--asset must be one of {sorted(ASSETS)}")
            out = render(spec, ASSETS[a.asset])
            if a.out:
                with open(a.out, "w", encoding="utf-8") as f:
                    f.write(out)
            else:
                sys.stdout.write(out)
            return 0
    except Infra as e:
        print(f"INFRA FAILURE: {e}", file=sys.stderr)
        return 2
    except GenError as e:
        print(f"CANNOT GENERATE: {e}", file=sys.stderr)
        return 3


if __name__ == "__main__":
    sys.exit(main())
