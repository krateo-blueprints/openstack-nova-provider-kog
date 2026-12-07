#!/usr/bin/env python3
"""Fail if a declared status path cannot exist in its kind's GET response schema.

  hack/check-status-path-resolvable.py [REPO_ROOT]   # default: this script's repo
  hack/test-status-path-resolvable.sh                # proves every verdict arm

For each chart/templates/rd-<kind>.yaml, every declared status path is resolved
against the GET 200 response schema of chart/assets/<kind>.yaml.

EXIT CODES (three, deliberately distinct, as hack/check-never-surface.py):
  0  clean   -- every in-scope path is OK or UNRESOLVABLE
  1  finding -- some in-scope path is ABSENT or NONOBJECT
  2  VOID    -- the check could not run at all (missing root, no templates,
                missing or unparseable asset, nothing in scope); NOTHING was
                checked

VERDICTS (kept distinct):
  OK            the path resolves
  ABSENT        the path is not in the response schema
  NONOBJECT     the path traverses a non-object: declaration and vendor shape
                disagree
  UNRESOLVABLE  cannot decide: unresolved $ref, free-form additionalProperties,
                object with no declared properties, no GET 200 schema.
                REPORTED AS ITS OWN VERDICT AND NEVER FAILS THE BUILD. "Could
                not check" must not read as "not there" (oasgen-provider#1206).

SCOPE (issue #373).
  additionalStatusFields  always in scope.
  identifiers             in scope ONLY for a kind that declares no `get` verb
                          (findby-addressed, so the identifier IS matched on the
                          response). A kind with `get` substitutes the identifier
                          into the PATH; checking it against a response would be a
                          false positive.

DECLARATIONS ARE READ STRUCTURALLY. `#` comments are stripped from each line
first, then only `- value` lines indented deeper than the key count. Verbs come
from `- action:` lines of the comment-stripped text, never from a string count
(rd-quota.yaml contains the word findby four times, all in comments).
"""
import glob
import os
import re
import sys

import yaml

FINDING, VOID = 1, 2
OK, ABSENT, NONOBJECT, UNRESOLVABLE = "OK", "ABSENT", "NONOBJECT", "UNRESOLVABLE"


def void(msg):
    print("VOID: %s -- nothing was checked; this is NOT a clean result" % msg,
          file=sys.stderr)
    return VOID


def strip_comments(text):
    out = []
    for line in text.splitlines():
        out.append(re.sub(r'(^|\s)#.*$', '', line).rstrip())
    return out


def declared(text):
    """-> (identifiers, additionalStatusFields, verbs) from a template."""
    lines = strip_comments(text)
    fields = {"identifiers": [], "additionalStatusFields": []}
    for i, line in enumerate(lines):
        m = re.match(r'^(\s*)(identifiers|additionalStatusFields):\s*$', line)
        if not m:
            continue
        key_indent = len(m.group(1))
        for nxt in lines[i + 1:]:
            if not nxt.strip():
                continue
            im = re.match(r'^(\s*)-\s+(\S+)\s*$', nxt)
            if not im or len(im.group(1)) <= key_indent:
                break
            fields[m.group(2)].append(im.group(2))
    verbs = set(re.findall(r'^\s*-\s+action:\s*(\S+)\s*$', "\n".join(lines), re.M))
    return fields["identifiers"], fields["additionalStatusFields"], verbs


def resolve(schema, segs, comps, depth=0):
    if depth > 40:
        return UNRESOLVABLE, "ref cycle"
    if not isinstance(schema, dict):
        return UNRESOLVABLE, "no schema"
    if "$ref" in schema:
        name = str(schema["$ref"]).split("/")[-1]
        if name not in comps:
            return UNRESOLVABLE, "$ref %s not in components" % name
        return resolve(comps[name], segs, comps, depth + 1)
    for combiner in ("allOf", "oneOf", "anyOf"):
        if combiner in schema:
            seen = []
            for sub in schema[combiner]:
                st, d = resolve(sub, segs, comps, depth + 1)
                if st == OK:
                    return st, d
                seen.append(st)
            if NONOBJECT in seen and ABSENT not in seen and UNRESOLVABLE not in seen:
                return NONOBJECT, "every %s branch is a non-object" % combiner
            if seen and all(s == ABSENT for s in seen):
                return ABSENT, "not in any %s branch" % combiner
            return UNRESOLVABLE, "%s branches undecided (%s)" % (combiner, ",".join(seen))
    if not segs:
        return OK, schema.get("type", "(untyped)")
    head, rest = segs[0], segs[1:]
    props = schema.get("properties")
    if props is None:
        if schema.get("type") not in (None, "object"):
            return NONOBJECT, "type=%s but path continues at %r" % (schema.get("type"), head)
        if schema.get("additionalProperties"):
            return UNRESOLVABLE, "free-form additionalProperties"
        return UNRESOLVABLE, "object with no declared properties"
    if schema.get("type") not in (None, "object"):
        return NONOBJECT, "type=%s but path continues at %r" % (schema.get("type"), head)
    if head not in props:
        return ABSENT, "%r not declared (siblings: %s)" % (head, ",".join(sorted(props)[:5]))
    return resolve(props[head], rest, comps, depth + 1)


def get_response_schema(spec):
    best = None
    for p, ops in (spec.get("paths") or {}).items():
        op = (ops or {}).get("get") if isinstance(ops, dict) else None
        if not op:
            continue
        for code in ("200", 200):
            r = (op.get("responses") or {}).get(code) or {}
            sch = ((r.get("content") or {}).get("application/json") or {}).get("schema")
            if sch is not None:
                score = 1 if "{" in p else 0  # prefer the instance path
                if best is None or score > best[0]:
                    best = (score, sch)
    return best[1] if best else None


def main(argv):
    if len(argv) > 2:
        print(__doc__.split("EXIT CODES")[0], file=sys.stderr)
        return VOID
    root = argv[1] if len(argv) == 2 else os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
    if not os.path.isdir(os.path.join(root, "chart", "templates")):
        return void("no chart/templates under %s" % root)
    tmpls = sorted(glob.glob(os.path.join(root, "chart", "templates", "rd-*.yaml")))
    if not tmpls:
        return void("EMPTY INSTRUMENT: 0 rd-*.yaml templates")

    tally = {OK: 0, ABSENT: 0, NONOBJECT: 0, UNRESOLVABLE: 0}
    skipped_ids = 0
    inscope = 0
    for t in tmpls:
        kind = os.path.basename(t)[3:-5]
        apath = os.path.join(root, "chart", "assets", kind + ".yaml")
        try:
            ids, asf, verbs = declared(open(t, encoding="utf-8").read())
            raw = open(apath, encoding="utf-8").read()
            spec = yaml.safe_load(re.sub(r'\{\{.*?\}\}', 'PLACEHOLDER', raw, flags=re.S))
        except Exception as e:
            return void("%s unreadable: %s" % (kind, str(e).splitlines()[0]))
        if not isinstance(spec, dict):
            return void("asset %s is not a mapping" % kind)
        comps = (spec.get("components") or {}).get("schemas") or {}
        gsch = get_response_schema(spec)
        todo = [("additionalStatusFields", p) for p in asf]
        if "get" in verbs:
            skipped_ids += len(ids)
        else:
            todo += [("identifiers", p) for p in ids]
        for role, path in todo:
            inscope += 1
            if gsch is None:
                st, det = UNRESOLVABLE, "no GET 200 schema found"
            else:
                st, det = resolve(gsch, path.split("."), comps)
            tally[st] += 1
            print("%-19s %-22s %-28s %-12s %s" % (kind, role, path, st, det))
    print("kinds read: %d; in scope: %d; identifiers out of scope (kind has get): %d"
          % (len(tmpls), inscope, skipped_ids))
    print("tally: " + " ".join("%s=%d" % (k, tally[k]) for k in (OK, ABSENT, NONOBJECT, UNRESOLVABLE)))
    if inscope == 0:
        return void("EMPTY INSTRUMENT: 0 declared paths in scope")
    if tally[ABSENT] or tally[NONOBJECT]:
        print("FINDING: %d ABSENT, %d NONOBJECT" % (tally[ABSENT], tally[NONOBJECT]))
        return FINDING
    if tally[UNRESOLVABLE]:
        print("note: %d UNRESOLVABLE (could not be checked; not a failure)" % tally[UNRESOLVABLE])
    print("clean")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
