#!/usr/bin/env python3
"""Report-only comparison of chart/assets/*.yaml against upstream's Nova spec.

WHAT THIS IS. Our seven OpenAPI assets are hand-maintained. Upstream
(gtema/openstack) keeps a CODE-DERIVED Nova spec. This script lays the two side
by side for every operation WE declare and prints where they disagree:

  NOT_IN_UPSTREAM   we declare a field the applicable upstream variant lacks
  REQUIRED_OMITTED  upstream marks a field `required` and we do not declare it
  ENUM_DIFF         enum present on one side only, or the sets differ
  MAXITEMS_DIFF / MINITEMS_DIFF   array bound present on one side only, or differs

IT IS REPORT-ONLY. Exit 0 with any number of divergences. A non-zero exit means
the INSTRUMENT failed (bad sha, unreachable file, unparseable asset), never that
the assets diverge. A hand-written asset is allowed to differ from upstream on
purpose (admin-gated verbs, baseline-2.1 choices); this prints the list, a human
decides.

WHICH UPSTREAM VARIANT. Upstream names a schema per microversion with a suffix
`_2<minor>`: `_20` = 2.0, `_21` = 2.1, `_255` = 2.55, `_2102` = 2.102. Our chart
sends NO microversion header, so Nova serves 2.1. The applicable variant for an
operation is the GREATEST variant <= 2.1 among the schemas that operation
actually references (an operation can reference a sparse set, e.g. flavors:get
references only `_20` and `_255`, so the answer is `_20`, not `_21`).

THE TRAP. `_21` is a prefix of `_210`, `_216`, `_2100`. Matching it unanchored
counts 159 names on the pinned file where the anchored count is 114, and folds
2.1x / 2.1xx into 2.1. Variants are therefore parsed with a FULL match on the
name, and `--self-test` asserts 114 vs 159 on the real file.

THE PIN. Upstream is pinned by commit AND the file's sha256 is asserted. If the
file differs we say so and stop; we never compare against a file that moved.

Usage:
  hack/spec-conformance.py                  fetch the pinned file, report
  hack/spec-conformance.py --spec FILE      use a local copy (still sha-checked)
  hack/spec-conformance.py --self-test      prove the check can see what it claims
"""
import argparse
import copy
import hashlib
import io
import os
import re
import subprocess
import sys
import tempfile
import urllib.request

try:
    import yaml
except ImportError:
    print("INFRA: PyYAML is required (pip install pyyaml)", file=sys.stderr)
    sys.exit(2)

PINNED_COMMIT = "c4bb002f62779a33ec5dc01176d65a8cb592ec39"
EXPECTED_SHA256 = "71eced01a1d9d732c67a114839d49dea2089c94c3753966b74192c75a0a930c0"
EXPECTED_BYTES = 3446770
SPEC_PATH = "openstack_types/data/compute/v2.yaml"
SPEC_URL = f"https://raw.githubusercontent.com/gtema/openstack/{PINNED_COMMIT}/{SPEC_PATH}"
BASELINE_MINOR = 1  # we send no microversion header; Nova serves 2.1

HERE = os.path.dirname(os.path.abspath(__file__))
ASSET_DIR = os.path.join(os.path.dirname(HERE), "chart", "assets")
METHODS = ("get", "post", "put", "patch", "delete")
VARIANT_RE = re.compile(r"(.+)_2([0-9]+)")  # used with fullmatch: ANCHORED


class Infra(Exception):
    """The instrument failed. Maps to a non-zero exit."""


# ---------------------------------------------------------------- fetch / pin

def sha256_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch_spec(dest):
    try:
        with urllib.request.urlopen(SPEC_URL, timeout=60) as r, open(dest, "wb") as out:
            out.write(r.read())
    except Exception as e:  # noqa: BLE001 - any failure here is infrastructure
        raise Infra(f"cannot fetch {SPEC_URL}: {e}")


def verify_pin(path):
    got = sha256_of(path)
    if got != EXPECTED_SHA256:
        raise Infra(
            "SHA256 MISMATCH: the upstream file is not the one this check was written "
            f"against.\n  expected {EXPECTED_SHA256} (commit {PINNED_COMMIT})\n"
            f"  got      {got}\n  Not comparing against a moved file. Re-measure, then "
            "update PINNED_COMMIT and EXPECTED_SHA256 together."
        )


def load_spec(path):
    verify_pin(path)
    try:
        with open(path, encoding="utf-8") as f:
            return yaml.load(f, Loader=getattr(yaml, "CSafeLoader", yaml.SafeLoader))
    except Exception as e:  # noqa: BLE001
        raise Infra(f"cannot parse {path}: {e}")


def load_asset(path):
    """Assets are Helm templates; the only directive is the servers[].url line."""
    try:
        with open(path, encoding="utf-8") as f:
            text = f.read()
        text = re.sub(r"\{\{.*?\}\}", "http://placeholder.invalid", text)
        return yaml.safe_load(text)
    except Exception as e:  # noqa: BLE001
        raise Infra(f"cannot parse asset {path}: {e}")


# ------------------------------------------------------------ variant parsing

def parse_variant(name):
    """('Base', minor) for `Base_2<minor>`, else (name, None). FULL match."""
    m = VARIANT_RE.fullmatch(name)
    if not m:
        return name, None
    return m.group(1), int(m.group(2))


def select_variants(names, baseline=BASELINE_MINOR):
    """Per base name, the greatest variant whose minor <= baseline.

    Unsuffixed names are their own group and are returned as-is. A base whose
    variants are ALL above the baseline yields no entry (reported by the caller).
    Returns (chosen, unavailable_bases).
    """
    groups = {}
    for n in names:
        base, minor = parse_variant(n)
        groups.setdefault(base, []).append((minor, n))
    chosen, unavailable = [], []
    for base, items in groups.items():
        if any(m is None for m, _ in items):
            chosen.extend(n for m, n in items if m is None)
            continue
        ok = [(m, n) for m, n in items if m <= baseline]
        if ok:
            chosen.append(max(ok)[1])
        else:
            unavailable.append(base)
    return sorted(chosen), sorted(unavailable)


def schema_names_text(text):
    """Names under top-level components: -> schemas:, by indentation (4 spaces)."""
    names, state = [], 0
    for line in text.split("\n"):
        if state == 0 and line == "components:":
            state = 1
        elif state == 1 and line == "  schemas:":
            state = 2
        elif state == 2:
            if re.match(r"^    [A-Za-z][A-Za-z_0-9]*:$", line):
                names.append(line.strip()[:-1])
            elif line and not line.startswith("    ") and not line.startswith("   "):
                if re.match(r"^  \S", line) or re.match(r"^\S", line):
                    break
    return names


def count_anchored(names, minor):
    return sum(1 for n in names if re.search(rf"_2{minor}$", n))


def count_unanchored(names, minor):
    return sum(1 for n in names if re.search(rf"_2{minor}[0-9]*$", n))


# ------------------------------------------------------------------- walking

def collect_refs(node, out):
    if isinstance(node, dict):
        r = node.get("$ref")
        if isinstance(r, str) and r.startswith("#/components/schemas/"):
            out.add(r.rsplit("/", 1)[1])
        for v in node.values():
            collect_refs(v, out)
    elif isinstance(node, list):
        for v in node:
            collect_refs(v, out)
    return out


def expand_oneof(names, schemas):
    """An unversioned request schema is `oneOf: [variants...]`; expand it."""
    out, todo = set(), list(names)
    while todo:
        n = todo.pop()
        if n in out:
            continue
        out.add(n)
        s = schemas.get(n) or {}
        if isinstance(s, dict) and set(s) - {"x-openstack"} == {"oneOf"}:
            for alt in s["oneOf"]:
                todo.extend(collect_refs(alt, set()))
    return out


def resolve(node, doc, seen=()):
    """Follow $ref and merge allOf (properties/required/enum) into one dict."""
    if not isinstance(node, dict):
        return {}
    ref = node.get("$ref")
    if isinstance(ref, str) and ref.startswith("#/components/schemas/"):
        name = ref.rsplit("/", 1)[1]
        if name in seen:
            return {}
        return resolve(doc["components"]["schemas"].get(name, {}), doc, seen + (name,))
    if "allOf" in node:
        merged = {k: v for k, v in node.items() if k != "allOf"}
        for part in node["allOf"]:
            p = resolve(part, doc, seen)
            for k, v in p.items():
                if k == "properties":
                    merged.setdefault("properties", {}).update(v)
                elif k == "required":
                    merged["required"] = sorted(set(merged.get("required", [])) | set(v))
                else:
                    merged.setdefault(k, v)
        return merged
    return node


def norm_path(p):
    p = re.sub(r"^/v2\.1(?=/)", "", p)
    return re.sub(r"\{[^}]*\}", "{}", p)


def json_schema_of(content):
    if not isinstance(content, dict):
        return None
    mt = content.get("application/json")
    if isinstance(mt, dict):
        return mt.get("schema")
    return None


def item_schema(node):
    """Upstream encodes tuple-ish arrays as `items: {}` + `prefixItems: [..]`."""
    items = node.get("items")
    if isinstance(items, dict) and items:
        return items
    pi = node.get("prefixItems")
    if isinstance(pi, list) and pi:
        return pi[0]
    return items if isinstance(items, dict) else {}


# ------------------------------------------------------------------- compare

class Ctx:
    def __init__(self, ours_doc, spec, asset, op, side, variant):
        self.ours_doc, self.spec = ours_doc, spec
        self.asset, self.op, self.side, self.variant = asset, op, side, variant
        self.findings, self.notes = [], []
        self.compared = 0  # how many of OUR properties were actually looked up

    def add(self, kind, loc, detail):
        self.findings.append(dict(asset=self.asset, op=self.op, side=self.side,
                                  variant=self.variant, kind=kind, loc=loc, detail=detail))


def _vals(xs):
    """Stable, de-duplicated display (upstream repeats True/False in boolean enums)."""
    return [{repr(x): x for x in xs}[k] for k in sorted({repr(x) for x in xs})]


def _enum_diff(ctx, loc, ours, theirs):
    oe, te = ours.get("enum"), theirs.get("enum")
    if oe is None and te is None:
        return
    if oe is not None and te is None:
        ctx.add("ENUM_DIFF", loc, f"we constrain to {_vals(oe)}; upstream declares no enum")
    elif oe is None:
        ctx.add("ENUM_DIFF", loc, f"upstream enum {_vals(te)}; we declare none")
    elif {repr(x) for x in oe} != {repr(x) for x in te}:
        extra = [x for x in _vals(oe) if repr(x) not in {repr(y) for y in te}]
        missing = [x for x in _vals(te) if repr(x) not in {repr(y) for y in oe}]
        ctx.add("ENUM_DIFF", loc,
                f"we allow {extra} that upstream does not; upstream allows {missing} that we do not"
                if extra and missing else
                (f"we allow {extra} that upstream does not" if extra
                 else f"upstream allows {missing} that we do not"))


def compare(ctx, ours, theirs, loc):
    ours, theirs = resolve(ours, ctx.ours_doc), resolve(theirs, ctx.spec)
    if not ours or not theirs:
        return
    if "oneOf" in theirs or "anyOf" in theirs:
        ctx.notes.append(f"{ctx.asset} {ctx.op} {ctx.side} {loc or '<root>'}: upstream is "
                         "oneOf/anyOf here; subtree not compared")
        return
    _enum_diff(ctx, loc or "<root>", ours, theirs)

    if ours.get("type") == "array" or theirs.get("type") == "array":
        for key, kind in (("maxItems", "MAXITEMS_DIFF"), ("minItems", "MINITEMS_DIFF")):
            o, t = ours.get(key), theirs.get(key)
            if o != t:
                ctx.add(kind, loc, f"ours={'unset' if o is None else o}, upstream={'unset' if t is None else t}")
        oi, ti = item_schema(ours), item_schema(theirs)
        if oi and ti:
            compare(ctx, oi, ti, loc + "[]")
        return

    oprops, tprops = ours.get("properties"), theirs.get("properties")
    # An object we declare with NO `properties` (e.g. `additionalProperties: true`)
    # declares no field, so upstream's required fields are omitted by us.
    open_obj = not isinstance(oprops, dict) and ours.get("type") == "object"
    if open_obj:
        oprops = {}
    if isinstance(oprops, dict) and isinstance(tprops, dict):
        for name, sub in oprops.items():
            ctx.compared += 1
            where = f"{loc}.{name}" if loc else name
            if name not in tprops:
                ctx.add("NOT_IN_UPSTREAM", where, "declared by us, absent from the applicable upstream variant")
            else:
                compare(ctx, sub, tprops[name], where)
        for name in theirs.get("required", []) or []:
            if name not in oprops:
                ctx.add("REQUIRED_OMITTED", f"{loc}.{name}" if loc else name,
                        "upstream lists it in `required`; we do not declare it"
                        + (" (our object declares no properties)" if open_obj else ""))


def compare_asset(asset_name, ours_doc, spec):
    """All findings for one asset document. Returns (findings, notes, trace)."""
    findings, notes, trace = [], [], []
    schemas = spec["components"]["schemas"]
    upaths = {}
    for p, ops in spec["paths"].items():
        for m, o in ops.items():
            if m in METHODS and isinstance(o, dict):
                upaths[(m, norm_path(p))] = o
    for p, ops in (ours_doc.get("paths") or {}).items():
        for m, oop in ops.items():
            if m not in METHODS or not isinstance(oop, dict):
                continue
            opname = f"{m.upper()} {p}"
            uop = upaths.get((m, norm_path(p)))
            if uop is None:
                notes.append(f"{asset_name} {opname}: no matching operation upstream; not compared")
                continue
            sides = []
            rb = json_schema_of((oop.get("requestBody") or {}).get("content"))
            ub = json_schema_of((uop.get("requestBody") or {}).get("content"))
            if rb is not None and ub is not None:
                sides.append(("request", rb, collect_refs(ub, set())))
            for code, resp in (oop.get("responses") or {}).items():
                if not str(code).startswith("2"):
                    continue
                os_ = json_schema_of((resp or {}).get("content"))
                if os_ is None:
                    continue
                urefs = set()
                for ucode, uresp in (uop.get("responses") or {}).items():
                    if str(ucode).startswith("2"):
                        collect_refs(uresp, urefs)
                if urefs:
                    sides.append((f"response {code}", os_, urefs))
            for side, osch, urefs in sides:
                chosen, unavailable = select_variants(expand_oneof(urefs, schemas))
                for b in unavailable:
                    notes.append(f"{asset_name} {opname} {side}: every upstream variant of {b} is "
                                 f"above 2.{BASELINE_MINOR}; not compared")
                for variant in chosen:
                    # An unsuffixed schema that is only a oneOf wrapper has been expanded already.
                    if set(schemas.get(variant) or {}) - {"x-openstack"} == {"oneOf"}:
                        continue
                    ctx = Ctx(ours_doc, spec, asset_name, opname, side, variant)
                    compare(ctx, osch, {"$ref": f"#/components/schemas/{variant}"}, "")
                    findings += ctx.findings
                    notes += ctx.notes
                    trace.append(dict(asset=asset_name, op=opname, side=side, variant=variant,
                                      compared=ctx.compared, offered=sorted(urefs)))
    return findings, notes, trace


def run_all(spec, asset_dir=ASSET_DIR):
    findings, notes, trace = [], [], []
    files = sorted(f for f in os.listdir(asset_dir) if f.endswith(".yaml"))
    if not files:
        raise Infra(f"no assets under {asset_dir}")
    for f in files:
        doc = load_asset(os.path.join(asset_dir, f))
        if not isinstance(doc, dict) or "paths" not in doc:
            raise Infra(f"{f}: not an OpenAPI document with paths")
        a, b, c = compare_asset(f, doc, spec)
        findings += a
        notes += b
        trace += c
    return files, findings, notes, trace


def render(files, findings, notes, trace):
    out = io.StringIO()
    w = lambda s="": out.write(s + "\n")
    w("# Upstream Nova spec conformance (report-only)")
    w(f"upstream: gtema/openstack@{PINNED_COMMIT[:10]} {SPEC_PATH}")
    w(f"sha256 verified: {EXPECTED_SHA256}")
    w(f"baseline: microversion 2.{BASELINE_MINOR} (no header sent); variant = greatest <= 2.{BASELINE_MINOR} "
      "that the operation references")
    w(f"assets: {len(files)}   compared (operation side, variant) pairs: {len(trace)}   "
      f"DIVERGENCES: {len(findings)}")
    w("SCOPE: this check compares FIVE axes only: required, enum, maxItems, minItems, and declared-but-absent")
    w("fields. It does NOT compare pattern, minimum/maximum, minLength/maxLength, format or type, so a")
    w("divergence count (even 0) is NOT a distance from upstream. For generated assets the header's audit")
    w("list is the instrument for those; for hand-written assets nothing compares them.")
    w()
    by = {}
    for fd in findings:
        by.setdefault(fd["asset"], []).append(fd)
    for a in files:
        fs = by.get(a, [])
        w(f"## {a}: {len(fs)} divergence(s)")
        for t in (x for x in trace if x["asset"] == a):
            w(f"   compared {t['op']} [{t['side']}] against {t['variant']} "
              f"(upstream offers: {', '.join(t['offered'])})")
        for fd in fs:
            w(f"  - {fd['kind']:<16} {fd['op']} [{fd['side']}] {fd['loc']}: {fd['detail']}  "
              f"(vs {fd['variant']})")
        w()
    if notes:
        w("## Not compared")
        for n in notes:
            w(f"  - {n}")
        w()
    w("Report-only: a divergence is a question, not a defect. Exit status is 0.")
    return out.getvalue()


# ------------------------------------------------------------------ self-test

def self_test(spec_path):
    results = []

    def arm(name, ok, detail=""):
        results.append((name, bool(ok), detail))

    verify_pin(spec_path)
    spec = load_spec(spec_path)
    with open(spec_path, encoding="utf-8") as f:
        text = f.read()
    names_text = schema_names_text(text)
    names_yaml = list(spec["components"]["schemas"])

    # 1. the schema-name census the whole check leans on
    arm("1 census: 557 schema names by indentation", len(names_text) == 557, str(len(names_text)))
    # 2. the trap, measured on the real file
    a, u = count_anchored(names_text, 1), count_unanchored(names_text, 1)
    arm("2 anchored `_21` = 114 on the real file", a == 114, str(a))
    arm("3 unanchored `_21[0-9]*` = 159 (the trap exists in this file)", u == 159, str(u))
    # 4. the parser agrees with the text census, and does not fold 2.1x into 2.1
    parsed = sum(1 for n in names_yaml if parse_variant(n)[1] == 1)
    arm("4 parse_variant agrees: exactly 114 names are minor 1", parsed == 114, str(parsed))
    arm("5 parse_variant keeps 2.10/2.16/2.100 apart from 2.1",
        [parse_variant(x)[1] for x in ("A_210", "A_216", "A_2100", "A_21")] == [10, 16, 100, 1])

    # 6-9. selection from sparse sets (synthetic, each with an answer a wrong rule would miss)
    arm("6 sparse {_20,_255} -> _20", select_variants({"F_20", "F_255"}) == (["F_20"], []))
    arm("7 sparse {_21,_210,_216} -> _21 (not folded)", select_variants({"F_21", "F_210", "F_216"}) == (["F_21"], []))
    arm("8 {_210,_216} -> nothing applicable (an unanchored rule would pick one)",
        select_variants({"F_210", "F_216"}) == ([], ["F"]))
    arm("9 {_215,_264} -> nothing; {_20,_21,_213} -> _21",
        select_variants({"F_215", "F_264"}) == ([], ["F"])
        and select_variants({"F_20", "F_21", "F_213"}) == (["F_21"], []))
    real = {m: sorted(collect_refs(spec["paths"]["/v2.1/flavors"]["get"], set()))
            for m in ("get",)}["get"]
    arm("10 real flavors:get offers only _20/_255 and selects _20",
        real == ["FlavorsIndexResponse_20", "FlavorsIndexResponse_255"]
        and select_variants(real) == (["FlavorsIndexResponse_20"], []), str(real))

    # 11. sha mismatch path: subject (doctored copy) vs control (pristine copy), both through the CLI
    with tempfile.TemporaryDirectory() as td:
        bad, good = os.path.join(td, "bad.yaml"), os.path.join(td, "good.yaml")
        with open(spec_path, "rb") as f:
            raw = f.read()
        with open(good, "wb") as f:
            f.write(raw)
        with open(bad, "wb") as f:
            f.write(raw + b"\n")
        me = os.path.abspath(__file__)
        pb = subprocess.run([sys.executable, "-I", me, "--spec", bad], capture_output=True, text=True)
        pg = subprocess.run([sys.executable, "-I", me, "--spec", good], capture_output=True, text=True)
        arm("11 sha mismatch: doctored file -> non-zero, names the mismatch, prints no report",
            pb.returncode != 0 and "SHA256 MISMATCH" in pb.stderr and "DIVERGENCES" not in pb.stdout,
            f"rc={pb.returncode}")
        arm("12 sha control: pristine copy -> rc 0 with a report (arm 11 can fail)",
            pg.returncode == 0 and "DIVERGENCES" in pg.stdout, f"rc={pg.returncode}")

    def scope_ok(text):
        if "SCOPE: this check compares FIVE axes only" not in text:
            return False
        para = text.split("SCOPE:")[1].split("\n\n")[0]
        return all(k in para for k in ("required", "enum", "maxItems", "minItems", "pattern",
                                       "minimum/maximum", "minLength/maxLength", "format", "type"))

    stripped = re.sub(r"SCOPE:.*?\n\n", "", pg.stdout, flags=re.S)
    arm("12b the report states its scope: names the five axes and the ones it does not compare",
        pg.returncode == 0 and scope_ok(pg.stdout), pg.stdout[:500])
    arm("12c control: the predicate FAILS once the scope paragraph is removed (and the removal happened)",
        stripped != pg.stdout and not scope_ok(stripped))

    # controls against the real assets
    files, findings, notes, trace = run_all(spec)

    def has(asset, kind, loc_suffix, variant=None, op=None):
        return any(f["asset"] == asset and f["kind"] == kind and f["loc"].endswith(loc_suffix)
                   and (variant is None or f["variant"] == variant) and (op is None or op in f["op"])
                   for f in findings)

    def rerun(asset, mut):
        doc = copy.deepcopy(load_asset(os.path.join(ASSET_DIR, asset)))
        mut(doc)
        return compare_asset(asset, doc, spec)[0]

    def keypair_add_type(d):
        # keypair.yaml is GENERATED from upstream now and has no `type` (2.2-gated). The control
        # injects it into the KeypairShowResponse the 2.1 variant describes.
        d["components"]["schemas"]["KeypairShowResponse"]["properties"]["keypair"]["properties"]["type"] = \
            {"type": "string"}

    # FIXTURES, not the shipped assets. Controls 2-4 used to read the hand-written server-group and
    # quota assets; the moment those are generated the defect they pointed at is gone and the arm
    # fails for the wrong reason (or, worse, passes vacuously). A fixture carries the defect by
    # construction, whatever the shipped asset looks like; every subject arm has a control arm built
    # by the same function with one switch flipped, and asserts the two fixtures really differ.
    def fx_doc(path, method, side, schema):
        item = {"responses": {}}
        body = {"content": {"application/json": {"schema": schema}}}
        if side == "request":
            item["requestBody"] = body
        else:
            item["responses"] = {"200": body}
        return {"openapi": "3.1.0", "paths": {path: {method: item}}, "components": {"schemas": {}}}

    def fx_server_group(defective):
        pol = {"type": "array", "items": {"type": "string", "enum": (
            ["affinity", "anti-affinity", "soft-affinity", "soft-anti-affinity"] if defective
            else ["affinity", "anti-affinity"])}}
        if not defective:
            pol["maxItems"], pol["minItems"] = 1, 1
        return fx_doc("/os-server-groups", "post", "request", {"type": "object", "properties": {
            "server_group": {"type": "object", "properties": {
                "name": {"type": "string"}, "policies": pol}}}})

    def fx_quota(defective):
        qs = {"type": "object", "additionalProperties": True} if defective else {
            "type": "object", "properties": {"id": {"type": "string"}}}
        return fx_doc("/os-quota-sets/{tenant_id}", "get", "response", {"type": "object", "properties": {
            "quota_set": qs}})

    def fx_findings(doc):
        return compare_asset("fixture.yaml", doc, spec)[0]

    def fx_has(found, kind, loc_suffix, variant):
        return any(f["kind"] == kind and f["loc"].endswith(loc_suffix) and f["variant"] == variant
                   for f in found)

    kp_doc = load_asset(os.path.join(ASSET_DIR, "keypair.yaml"))
    arm("13 control 1 (subject): injecting keypair `type` into the 2.1 show response IS flagged vs "
        "Os_KeypairShowResponse_20 (not _22)",
        any(f["kind"] == "NOT_IN_UPSTREAM" and f["loc"].endswith("keypair.type")
            and f["variant"] == "Os_KeypairShowResponse_20" for f in rerun("keypair.yaml", keypair_add_type)))
    arm("14 control 1 (control): the unmutated asset has no `type` and no such finding "
        "(arm 13 can fail), and the injection really added it",
        "type" not in kp_doc["components"]["schemas"]["KeypairShowResponse"]["properties"]["keypair"]["properties"]
        and not has("keypair.yaml", "NOT_IN_UPSTREAM", "keypair.type"))
    sg_bad, sg_ok = fx_findings(fx_server_group(True)), fx_findings(fx_server_group(False))
    q_bad, q_ok = fx_findings(fx_quota(True)), fx_findings(fx_quota(False))
    arm("15 control 2 (subject): a server-group fixture offering soft-* in the enum is flagged ENUM_DIFF vs Os_Server_GroupsCreate_20",
        fx_has(sg_bad, "ENUM_DIFF", "policies[]", "Os_Server_GroupsCreate_20"), str(sg_bad))
    arm("16 control 2 (control): the same fixture with the enum narrowed has NO enum finding, and the fixtures differ",
        not fx_has(sg_ok, "ENUM_DIFF", "policies[]", "Os_Server_GroupsCreate_20")
        and fx_server_group(True) != fx_server_group(False), str(sg_ok))
    arm("17 control 3 (subject): the fixture without bounds is flagged MAXITEMS_DIFF and MINITEMS_DIFF (request side)",
        fx_has(sg_bad, "MAXITEMS_DIFF", "policies", "Os_Server_GroupsCreate_20")
        and fx_has(sg_bad, "MINITEMS_DIFF", "policies", "Os_Server_GroupsCreate_20"), str(sg_bad))
    arm("18 control 3 (control): declaring maxItems/minItems 1 removes both findings",
        not fx_has(sg_ok, "MAXITEMS_DIFF", "policies", "Os_Server_GroupsCreate_20")
        and not fx_has(sg_ok, "MINITEMS_DIFF", "policies", "Os_Server_GroupsCreate_20"), str(sg_ok))
    arm("19 control 4 (subject): an open quota_set fixture is flagged REQUIRED_OMITTED `id` vs Os_Quota_SetShowResponse_20",
        fx_has(q_bad, "REQUIRED_OMITTED", "quota_set.id", "Os_Quota_SetShowResponse_20"), str(q_bad))
    arm("20 control 4 (control): declaring `id` removes the finding, and the fixtures differ",
        not fx_has(q_ok, "REQUIRED_OMITTED", "quota_set.id", "Os_Quota_SetShowResponse_20")
        and fx_quota(True) != fx_quota(False), str(q_ok))
    arm("21 control 4: tenant_id is NOT reported as required (upstream has `id`)",
        not any(f["kind"] == "REQUIRED_OMITTED" and f["loc"].endswith("tenant_id") for f in q_bad + q_ok))

    # 22-24. negative controls
    flav_get = [t for t in trace if t["asset"] == "flavor.yaml" and t["op"].startswith("GET /flavors/")]
    fl_find = [f for f in findings if f["asset"] == "flavor.yaml" and f["op"].startswith("GET /flavors/")]
    arm("22 control 5: getFlavor compared (non-vacuous: >=3 of our properties looked up)",
        bool(flav_get) and all(t["compared"] >= 3 for t in flav_get), str(flav_get))
    show = resolve({"$ref": "#/components/schemas/FlavorShowResponse_20"}, spec)["properties"]["flavor"]
    trio = {"ram", "vcpus", "disk"}
    arm("23 control 5: upstream declares ram/vcpus/disk and NO finding names them on getFlavor",
        trio <= set(resolve(show, spec)["properties"])
        and not [f for f in fl_find if f["loc"].rsplit(".", 1)[-1] in trio], str(fl_find))

    def drop_ram(d):
        # RECURSIVE: a derived asset nests `ram` under the `flavor` envelope, a hand-written one
        # put it at the top of FlavorSummary. A top-level-only pop leaves the arm vacuous on one.
        def walk(n):
            if isinstance(n, dict):
                (n.get("properties") or {}).pop("ram", None)
                for v in n.values():
                    walk(v)
            elif isinstance(n, list):
                for v in n:
                    walk(v)
        walk(d["components"]["schemas"])

    dr = [f for f in rerun("flavor.yaml", drop_ram)
          if f["op"].startswith("GET /flavors/") and f["loc"].endswith("ram")]
    arm("23b control 5 can fail: dropping `ram` from the asset makes a finding appear on ram",
        bool(dr), str(dr))
    fl_ops = sorted({t["op"] for t in trace if t["asset"] == "flavor.yaml"})
    arm("24 control 6: no list verb compared, no FlavorsIndexResponse finding",
        "GET /flavors" not in fl_ops and not any("FlavorsIndexResponse" in f["variant"] for f in findings),
        str(fl_ops))

    def declare_list(d):
        d["paths"]["/flavors"]["get"] = {"responses": {"200": {"description": "ok", "content": {
            "application/json": {"schema": {"type": "object", "properties": {"flavors": {
                "type": "array", "items": {"type": "object", "properties": {
                    "id": {"type": "string"}, "vcpus": {"type": "integer"}}}}}}}}}}}

    lf = rerun("flavor.yaml", declare_list)
    arm("25 control 6 can fail: DECLARING the list verb with vcpus makes upstream's list/show gap appear",
        any("FlavorsIndexResponse_20" == f["variant"] and f["kind"] == "NOT_IN_UPSTREAM"
            and f["loc"].endswith("vcpus") for f in lf), str(lf[:2]))

    # 26. engine sanity: an identical fragment yields nothing, a missing required yields one
    frag = {"components": {"schemas": {"X_20": {"type": "object", "properties": {"a": {"type": "string"}},
                                                "required": ["a"]}}}, "paths": {}}
    ctx = Ctx({"components": {"schemas": {}}}, frag, "t", "t", "t", "X_20")
    compare(ctx, {"type": "object", "properties": {"a": {"type": "string"}}}, {"$ref": "#/components/schemas/X_20"}, "")
    ctx2 = Ctx({"components": {"schemas": {}}}, frag, "t", "t", "t", "X_20")
    compare(ctx2, {"type": "object", "properties": {"b": {"type": "string"}}}, {"$ref": "#/components/schemas/X_20"}, "")
    arm("26 engine: matching fragment -> 0 findings; wrong fragment -> NOT_IN_UPSTREAM + REQUIRED_OMITTED",
        not ctx.findings and sorted(f["kind"] for f in ctx2.findings) == ["NOT_IN_UPSTREAM", "REQUIRED_OMITTED"])

    # KEEP arms 00/00b LAST: they only see arms declared before them, so an arm appended below
    # them escapes the uniqueness check silently.
    # The arm label is the failure report, so it must name exactly one arm. Checked as a PREFIX
    # token ("12", "12b") and as the full text.
    toks = [n.split()[0] for n, _, _ in results]
    def dups(xs):
        return sorted({t for t in xs if xs.count(t) > 1})

    arm("00 every arm label's leading token is unique (a failure names exactly one arm)", not dups(toks), str(dups(toks)))
    arm("00b control: the same predicate DOES flag a repeated token (00 can fail)", dups(["1", "1", "2"]) == ["1"])

    width = max(len(n) for n, _, _ in results)
    for n, ok, d in results:
        print(f"{'PASS' if ok else 'FAIL'}  {n:<{width}}" + ("" if ok or not d else f"   [{d[:200]}]"))
    failed = [n for n, ok, _ in results if not ok]
    print(f"\nself-test: {len(results) - len(failed)}/{len(results)} arms passed")
    return 1 if failed else 0


# ----------------------------------------------------------------------- main

def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--spec", help="local copy of upstream v2.yaml (still sha-verified)")
    ap.add_argument("--self-test", action="store_true")
    args = ap.parse_args(argv)
    try:
        with tempfile.TemporaryDirectory() as td:
            path = args.spec
            if not path:
                path = os.path.join(td, "v2.yaml")
                fetch_spec(path)
            if not os.path.exists(path):
                raise Infra(f"spec file not found: {path}")
            if args.self_test:
                return self_test(path)
            spec = load_spec(path)
            files, findings, notes, trace = run_all(spec)
            report = render(files, findings, notes, trace)
            print(report)
            summ = os.environ.get("GITHUB_STEP_SUMMARY")
            if summ:
                with open(summ, "a", encoding="utf-8") as f:
                    f.write("```\n" + report + "```\n")
            return 0
    except Infra as e:
        print(f"INFRA FAILURE: {e}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
