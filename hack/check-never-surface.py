#!/usr/bin/env python3
"""Fail if any RestDefinition surfaces a field that must never reach a CR status.

  helm template ... > rendered.yaml
  hack/check-never-surface.py rendered.yaml        # or: ... | hack/check-never-surface.py -
  hack/test-never-surface.sh                       # renders the chart and runs all controls

EXIT CODES (three, deliberately distinct):
  0  clean       -- at least one RestDefinition was read and none surfaces a
                    NEVER_SURFACE field
  1  exposed     -- some kind's spec.resource.additionalStatusFields names one
  2  VOID        -- the input could not be read, held no RestDefinitions, or was
                    malformed; NOTHING WAS CHECKED

WHY 2 IS NOT 0. "No exposed field found" is the output of both a clean chart and
an instrument that read nothing (an unrendered chart emits zero lines; a wrong
path; a template that failed to parse). A vacuous 0 certifies "no secret is
surfaced" about a file that was never read, which is an active harm rather than
a neutral absence. So an empty instrument gets its own code and a message that
says so.

WHY THIS CHECK EXISTS. Upstream's keypair create response carries `private_key`
(chart/assets/keypair.yaml): when no public key is supplied Nova generates the
pair and returns the private half once. rest-dynamic-controller's
populateStatusFields runs on Observe(), CreateWithResult() AND Update(), all
reading the same per-kind `additionalStatusFields` allowlist at spec.resource.
One line added there would write that key into the CR's status and so into etcd.
Today it is latent (0 of the rd-* templates name it), but this repo's rule of
carrying everything upstream declares argues for adding it.

WHY IT CHECKS THE ALLOWLIST AND NOT A VERB OR PATH. The allowlist is per-kind and
every write path reads it, so a check on it is complete by construction. A
per-verb or per-path check would look more symmetrical and would give that up.

WHY THE RENDERED CHART. chart/templates/rd-*.yaml are Helm templates, not YAML.
The subject is the rendered output, which is what the cluster receives.

A kind with no additionalStatusFields (quota today) surfaces nothing beyond the
defaults, and is counted as read and clean. Only an absent spec.resource, or a
non-list allowlist, is malformed.

THE REASON TEXT IS NEVER PART OF THE DECISION. Matching is on the field path only
(exact, or an allowlist entry that is an ANCESTOR of a registered path, such as
`keypair`, which would carry private_key too). The reason is printed. Editing it
cannot change the verdict; test-never-surface.sh proves that with a registry
whose reason differs.
"""
import sys

import yaml

# field path -> why it must never reach status. Add entries here.
NEVER_SURFACE = {
    "server.adminPass": (
        "Nova generates and returns an admin password in the server CREATE "
        "response whenever adminPass was not supplied in the request; the same "
        "etcd exposure as keypair.private_key, on the most-used kind in this chart"
    ),
    "keypair.private_key": (
        "Nova returns the generated private key once, in the create response "
        "when no public_key was supplied; status is stored in etcd and readable "
        "by anyone who can get the CR"
    ),
}

EXPOSED, VOID = 1, 2


def void(msg):
    print("VOID: %s -- nothing was checked; this is NOT a clean result" % msg,
          file=sys.stderr)
    return VOID


def load_registry(path):
    with open(path) as f:
        reg = yaml.safe_load(f)
    if not isinstance(reg, dict) or not reg:
        raise ValueError("registry must be a non-empty mapping of path -> reason")
    for k, v in reg.items():
        if not isinstance(k, str) or not isinstance(v, str) or not v.strip():
            raise ValueError("registry entry %r needs a non-empty string reason" % (k,))
    return reg


def hits(entry, registry):
    """Registry paths an allowlist entry would write to status."""
    return [p for p in registry if p == entry or p.startswith(entry + ".")]


def main(argv):
    args = argv[1:]
    registry = NEVER_SURFACE
    if len(args) >= 2 and args[0] == "--registry":
        try:
            registry = load_registry(args[1])
        except Exception as e:
            return void("registry unreadable: %s" % e)
        args = args[2:]
    if len(args) != 1:
        print(__doc__.split("EXIT CODES")[0], file=sys.stderr)
        return VOID
    try:
        text = sys.stdin.read() if args[0] == "-" else open(args[0]).read()
        docs = [d for d in yaml.safe_load_all(text) if d is not None]
    except Exception as e:
        return void("input unreadable: %s" % str(e).splitlines()[0])

    rds = [d for d in docs if isinstance(d, dict) and d.get("kind") == "RestDefinition"]
    if not rds:
        return void("EMPTY INSTRUMENT: %d documents, 0 RestDefinitions" % len(docs))

    exposed, declared, absent = [], 0, []
    for rd in rds:
        name = (rd.get("metadata") or {}).get("name", "?")
        res = (rd.get("spec") or {}).get("resource")
        if not isinstance(res, dict):
            return void("RestDefinition %s has no spec.resource" % name)
        kind = res.get("kind", name)
        if res.get("additionalStatusFields") is None:
            absent.append(kind)
            continue
        fields = res["additionalStatusFields"]
        if not isinstance(fields, list):
            return void("%s additionalStatusFields is not a list" % kind)
        declared += 1
        for f in fields:
            for p in hits(str(f), registry):
                exposed.append((kind, str(f), p))

    print("read %d RestDefinitions (%d declare additionalStatusFields; none declared: %s)"
          % (len(rds), declared, ", ".join(absent) or "-"))
    for kind, entry, p in exposed:
        print("EXPOSED: %s additionalStatusFields names %r -> %s\n  reason: %s"
              % (kind, entry, p, registry[p]))
    if exposed:
        return EXPOSED
    print("clean: none of %d NEVER_SURFACE paths is surfaced" % len(registry))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
