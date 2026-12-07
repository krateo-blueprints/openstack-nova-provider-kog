#!/usr/bin/env python3
"""Keep a measurement arm's DECLARED state and its MEASURED state in step.

  hack/check-arm-preconditions.py                  # the real registry, the real chart assets
  hack/check-arm-preconditions.py --self-test      # offline controls, no repo state read
  hack/check-arm-preconditions.py --registry R.yaml --root DIR   # smoke suite: fixture registry + asset root

EXIT CODES (three, deliberately distinct):
  0  consistent -- every entry's declared status agrees with what its asset says
  1  DISAGREE   -- an arm believed runnable is not (LIVE, precondition violated),
                   or a registry entry is stale (DISABLED, precondition back), or
                   a DISABLED entry names no tracking issue
  2  VOID       -- an asset or registry could not be read, or the named operation
                   does not exist; NOTHING WAS CHECKED

WHY THIS EXISTS. hack/create-unresolved-answerable-arm.py needs the create verb's
document NOT to declare 202: a declared 202 is an ordinary success, rest-dynamic-
controller stamps the create succeeded, sets no krateo.io/external-create-pending
marker, and the escalation the arm measures is unreachable. Commit 5fc2bc4 (#392)
declared 200/201/202 for attachVolume, deliberately and correctly, and the arm's
premise silently stopped holding. The arm has never been green and nothing said why
until a dispatch VOIDed at its first step.

WHY NOT SIMPLY ASSERT "no 202". That is red on main today, and the asset is not
what is wrong. So the divergence is DECLARED here (status DISABLED + a tracking
issue) and the guard fails when declared and measured disagree.

BOTH DIRECTIONS FAIL. A guard that fires only one way is how this stayed silent: a
DISABLED entry whose precondition has come back is a registry that lies the other
way (the arm can measure again and nobody re-enables it).

WHY 2 IS NOT 0 OR 1. An unreadable asset or a typo'd operation name matches
nothing, and "nothing declares 202" is exactly what a passing LIVE entry looks
like. Setup failure and subject failure get different codes.

Matching is on the operation's own response codes only (paths.*.<method> whose
operationId equals the registry's), never on prose. The reason text is printed and
never part of the verdict.
"""
import os
import re
import sys
import tempfile

import yaml

# arm -> declared state. Add entries here.
ARM_PRECONDITIONS = {
    "create-unresolved-answerable-arm": {
        "asset": "chart/assets/volume-attachment.yaml",
        "operation": "attachVolume",
        "must_not_declare": ["202"],
        "status": "DISABLED",
        "issue": 399,
        "reason": (
            "#392 (commit 5fc2bc4) declared 200/201/202 for attachVolume where "
            "upstream contradicts itself, so a 202 create is now an ordinary "
            "success and the external-create-pending marker the arm needs is "
            "never set"
        ),
    },
}

DISAGREE, VOID = 1, 2
METHODS = ("get", "put", "post", "delete", "patch", "head", "options")


class Void(Exception):
    pass


def void(msg):
    print("VOID: %s -- nothing was checked; this is NOT a consistent result" % msg,
          file=sys.stderr)
    return VOID


def declared_codes(root, asset, operation):
    path = os.path.join(root, asset)
    try:
        with open(path) as f:
            # Assets are Helm templates; the only directive is the servers[].url
            # line, so substitute it as hack/spec-conformance.py does.
            doc = yaml.safe_load(re.sub(r"\{\{.*?\}\}", "http://placeholder.invalid", f.read()))
    except Exception as e:
        raise Void("asset %s unreadable: %s" % (asset, str(e).splitlines()[0]))
    if not isinstance(doc, dict) or not isinstance(doc.get("paths"), dict):
        raise Void("asset %s has no paths mapping" % asset)
    found = []
    for p, item in doc["paths"].items():
        if not isinstance(item, dict):
            continue
        for m in METHODS:
            op = item.get(m)
            if isinstance(op, dict) and op.get("operationId") == operation:
                found.append(op)
    if len(found) != 1:
        raise Void("operation %r matched %d times in %s, want exactly 1"
                   % (operation, len(found), asset))
    resp = found[0].get("responses")
    if not isinstance(resp, dict) or not resp:
        raise Void("operation %r in %s has no responses mapping" % (operation, asset))
    return {str(k) for k in resp}


def load_registry(path):
    try:
        with open(path) as f:
            reg = yaml.safe_load(f)
    except Exception as e:
        raise Void("registry unreadable: %s" % str(e).splitlines()[0])
    if not isinstance(reg, dict) or not reg:
        raise Void("registry must be a non-empty mapping")
    return reg


def check(registry, root):
    bad = 0
    for arm, e in registry.items():
        try:
            for k in ("asset", "operation", "must_not_declare", "status"):
                if k not in e:
                    raise Void("%s: entry lacks %r" % (arm, k))
            if e["status"] not in ("LIVE", "DISABLED"):
                raise Void("%s: status %r is neither LIVE nor DISABLED" % (arm, e["status"]))
            if not e["must_not_declare"]:
                raise Void("%s: must_not_declare is empty" % arm)
        except (Void, TypeError) as ex:
            raise Void(str(ex))
        codes = declared_codes(root, e["asset"], e["operation"])
        violated = sorted(codes & {str(c) for c in e["must_not_declare"]})
        held = not violated
        print("%s: %s %s declares %s; precondition (none of %s) %s; registry says %s"
              % (arm, e["asset"], e["operation"], sorted(codes),
                 e["must_not_declare"], "HOLDS" if held else "VIOLATED", e["status"]))
        if e["status"] == "LIVE" and not held:
            print("DISAGREE: %s is LIVE but declares %s -- the arm is believed "
                  "runnable and silently is not" % (arm, violated))
            bad = 1
        elif e["status"] == "DISABLED":
            if held:
                print("DISAGREE: %s is DISABLED but its precondition holds again -- "
                      "the arm can measure; the registry is stale" % arm)
                bad = 1
            if not e.get("issue"):
                print("DISAGREE: %s is DISABLED with no tracking issue -- a disabled "
                      "arm without a tracked reason is just a broken arm" % arm)
                bad = 1
            else:
                print("  disabled: #%s: %s" % (e["issue"], e.get("reason", "")))
    if not bad:
        print("consistent: %d arm(s), declared state matches measured state" % len(registry))
    return bad


def run(registry, root):
    try:
        return check(registry, root)
    except Void as e:
        return void(e)


def asset_text(codes):
    ok = "".join("        '%s':\n          description: Ok\n" % c for c in codes)
    return ("paths:\n  /x:\n    post:\n      operationId: op\n      responses:\n" + ok)


def self_test():
    fails = []
    with tempfile.TemporaryDirectory() as d:
        def put(name, text):
            with open(os.path.join(d, name), "w") as f:
                f.write(text)

        def reg(status, issue=1, op="op", asset="a.yaml"):
            e = {"asset": asset, "operation": op, "must_not_declare": ["202"],
                 "status": status, "reason": "r"}
            if issue:
                e["issue"] = issue
            return {"arm": e}

        put("a202.yaml", asset_text(["200", "202"]))
        put("a200.yaml", asset_text(["200"]))
        put("bad.yaml", "paths: [unclosed\n")

        def expect(want, label, r):
            import io
            import contextlib
            with contextlib.redirect_stdout(io.StringIO()), \
                    contextlib.redirect_stderr(io.StringIO()):
                got = run(r, d)
            if got != want:
                fails.append("%s: exit %s, want %s" % (label, got, want))
            else:
                print("ok   %s (exit %s)" % (label, got))

        expect(0, "DISABLED + violated", reg("DISABLED", asset="a202.yaml"))
        expect(1, "DISABLED + precondition back", reg("DISABLED", asset="a200.yaml"))
        expect(1, "LIVE + violated", reg("LIVE", asset="a202.yaml"))
        expect(0, "LIVE + holds", reg("LIVE", asset="a200.yaml"))
        expect(1, "DISABLED without issue", reg("DISABLED", issue=None, asset="a202.yaml"))
        expect(2, "missing operation", reg("LIVE", op="nope", asset="a200.yaml"))
        expect(2, "unparseable asset", reg("LIVE", asset="bad.yaml"))
        expect(2, "unreadable asset", reg("LIVE", asset="absent.yaml"))
    if fails:
        for f in fails:
            print("FAIL " + f, file=sys.stderr)
        return 1
    print("self-test ok")
    return 0


def main(argv):
    args = argv[1:]
    if args == ["--self-test"]:
        return self_test()
    registry, root = ARM_PRECONDITIONS, os.getcwd()
    try:
        while args:
            if args[0] == "--registry" and len(args) >= 2:
                registry = load_registry(args[1])
            elif args[0] == "--root" and len(args) >= 2:
                root = args[1]
            else:
                print(__doc__.split("EXIT CODES")[0], file=sys.stderr)
                return VOID
            args = args[2:]
    except Void as e:
        return void(e)
    return run(registry, root)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
