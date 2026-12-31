#!/usr/bin/env python3
"""A stateful stand-in for the Nova API at microversion 2.1, for the seven kinds this chart ships.

It exists so hack/nova-proof/run.sh can be run end to end WITHOUT a cloud (BACKEND=standin) before it runs on a
real OpenStack (BACKEND=openstack): the CRs, the waits, the checks, the clean-up and the OUT files are the same
code in both modes, only the Nova side differs. Paths, codes and bodies follow Nova's api-ref at 2.1 (the chart
requests 2.1), which is also what the chart's generated documents declare:

  POST   /servers                                  202 {"server": {id, links, adminPass, OS-DCF:diskConfig, security_groups}}
  GET    /servers?name=<regex>, /os-server-groups, /flavors/detail, /os-aggregates   200 lists (the leftover scan)
  GET    /servers/{id}                             200 {"server": {...}} (BUILD for ~3s, then ACTIVE) | 404
  PUT    /servers/{id}                             200 {"server": {...}}           (name, accessIPv4/6, OS-DCF:diskConfig
                                                   only; any other key 400s, as Nova's additionalProperties: false)
  DELETE /servers/{id}                             204, then 404 after ~2s
  POST   /os-keypairs                              200 {"keypair": {name, public_key, fingerprint, user_id}} (+private_key
                                                   when Nova generated the key)
  GET    /os-keypairs/{name}                       200 {"keypair": {..., id, created_at, deleted, ...}} | 404
  DELETE /os-keypairs/{name}                       202
  POST   /os-server-groups                         200 {"server_group": {id, name, policies, members, metadata}}
  GET    /os-server-groups/{id}                    200 | 404;  DELETE 204
  POST   /servers/{sid}/os-volume_attachments      200 {"volumeAttachment": {id, serverId, volumeId, device}}
  GET    /servers/{sid}/os-volume_attachments      200 {"volumeAttachments": [...]}
  GET    /servers/{sid}/os-volume_attachments/{v}  200 | 404;  DELETE 202 (the volume is "available" ~2s later)
  POST   /flavors                                  200 {"flavor": {...}};  GET /flavors/{id} 200 | 404;  DELETE 202
  POST   /os-aggregates                            200 {"aggregate": {...}} (no hosts/metadata in the POST answer)
  GET    /os-aggregates/{id}                       200 (with hosts, metadata) | 404;  DELETE 200
  PUT    /os-aggregates/{id}                       200 {"aggregate": {...}} (name, availability_zone; another
                                                   aggregate's name 409s; updated_at moves)
  PUT    /os-quota-sets/{tenant_id}                200 {"quota_set": {...}} (no id);  GET 200 {"quota_set": {id, ...}}
                                                   (a project never set answers the defaults);  DELETE 202 (defaults)

Every write is STATEFUL: a later GET (and the list) answers what the PUT set, so the proof's change checks (U*)
read the same values from the stand-in as from Nova, and every request, PUTs included, is in the request log.

TWO USERS, as the proof's credential split needs: the tokens "stand-in-member" (a controller) and "scan-member" (the
proof script) are the proof project's MEMBER, every other token its ADMIN. A member gets Nova's 403 for what Nova's
default policy keeps for admins: flavor create/delete, every aggregate call, quota update/delete. Key pairs belong
to the user who created them, as in Nova: another user's GET and DELETE answer 404, and a server's key_name is
looked up among the creating user's key pairs.

Every path may carry the /v2.1 and /v2.1/{project_id} prefixes, as Nova accepts both. A create whose body names
something that does not exist (flavor, image, port, keypair, server, volume) answers 400 or 404 as Nova does.

Control endpoints (not Nova; never called by a controller, and not logged):
  GET  /_log             every Nova request so far: [epoch, method, path, body, who, user, code] (who: ctl or scan;
                         user: admin or member; code: the HTTP status answered)
  GET  /_state           the whole state
  POST /_seed            {"flavors": [...], "images": [...], "ports": [...], "volumes": [...]} known objects
  GET  /_port/{id}       {"device_id": ...};  GET /_volume/{id}  {"status": ..., "server": ...}
"""
import base64
import hashlib
import json
import os
import re
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

LOCK = threading.Lock()
LOG = []
USERS = {"admin": "a" + "0" * 31, "member": "m" + "0" * 31}
MEMBER_TOKENS = ("stand-in-member", "scan-member")
FORBIDDEN = [("POST", re.compile(r"/flavors")), ("DELETE", re.compile(r"/flavors/[^/]+")),
             (None, re.compile(r"/os-aggregates(/.*)?")), ("PUT", re.compile(r"/os-quota-sets/[^/]+")),
             ("DELETE", re.compile(r"/os-quota-sets/[^/]+"))]
POLICY = {"/flavors": "os-flavor-manage", "/os-aggregates": "os-aggregates", "/os-quota-sets": "os-quota-sets"}
DEFAULT_QUOTA = {"cores": 20, "fixed_ips": -1, "floating_ips": -1, "injected_file_content_bytes": 10240,
                 "injected_file_path_bytes": 255, "injected_files": 5, "instances": 10, "key_pairs": 100,
                 "metadata_items": 128, "ram": 51200, "security_group_rules": -1, "security_groups": -1,
                 "server_group_members": 10, "server_groups": 10}
S = {"servers": {}, "keypairs": {}, "groups": {}, "attachments": {}, "flavors": {}, "aggregates": {},
     "quotas": {}, "images": set(), "ports": {}, "volumes": {}, "seed_flavors": set(), "next_agg": 1}
PREFIX = re.compile(r"^/v2\.1(?:/(?!servers|os-|flavors)[^/]+)?")


def now():
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def fingerprint(pub):
    try:
        raw = base64.b64decode(pub.split()[1])
    except Exception:
        return None
    h = hashlib.md5(raw).hexdigest()
    return ":".join(h[i:i + 2] for i in range(0, len(h), 2))


def links(kind, oid):
    return [{"rel": "self", "href": "http://nova/v2.1/%s/%s" % (kind, oid)},
            {"rel": "bookmark", "href": "http://nova/%s/%s" % (kind, oid)}]


def vol(v):
    """The volume's record with its timed transitions applied (attaching -> in-use, detaching -> available)."""
    x = S["volumes"].get(v)
    if x and x["status"] == "detaching" and time.time() - x["t"] > 2:
        x.update(status="available", server=None)
    if x and x["status"] == "attaching" and time.time() - x["t"] > 1:
        x["status"] = "in-use"
    return x


def server_view(s):
    st = s["status"]
    if st == "BUILD" and time.time() - s["t"] > 3:
        s["status"] = st = "ACTIVE"
    addrs = {}
    if st == "ACTIVE":
        for p in s["ports"]:
            addrs.setdefault(S["ports"][p]["net"], []).append({
                "addr": S["ports"][p]["ip"], "version": 4, "OS-EXT-IPS:type": "fixed",
                "OS-EXT-IPS-MAC:mac_addr": S["ports"][p]["mac"]})
    return {"id": s["id"], "name": s["name"], "status": st, "tenant_id": s["project"], "user_id": USERS[s["user"]],
            "metadata": s["metadata"], "hostId": "h" * 56 if st == "ACTIVE" else "", "image": {"id": s["image"],
            "links": links("images", s["image"])}, "flavor": {"id": s["flavor"], "links": links("flavors", s["flavor"])},
            "created": s["created"], "updated": s["updated"], "addresses": addrs,
            "accessIPv4": s.get("accessIPv4", ""), "accessIPv6": s.get("accessIPv6", ""),
            "links": links("servers", s["id"]), "OS-DCF:diskConfig": s.get("diskConfig", "MANUAL"), "progress": 0 if st == "BUILD" else 100,
            "OS-EXT-AZ:availability_zone": "nova", "config_drive": "", "key_name": s["key_name"],
            "OS-EXT-STS:task_state": "spawning" if st == "BUILD" else None, "OS-EXT-STS:vm_state":
            "building" if st == "BUILD" else "active", "OS-EXT-STS:power_state": 0 if st == "BUILD" else 1,
            "os-extended-volumes:volumes_attached": [{"id": v} for (sid, v) in S["attachments"] if sid == s["id"]],
            "security_groups": [{"name": "default"}]}


class H(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *a):
        pass

    def _send(self, code, obj=None):
        if getattr(self, "entry", None) is not None:
            self.entry.append(code)
            self.entry = None
        data = b"" if obj is None else json.dumps(obj).encode()
        self.send_response(code)
        if obj is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("OpenStack-API-Version", "compute 2.1")
        self.send_header("X-OpenStack-Nova-API-Version", "2.1")
        self.end_headers()
        self.wfile.write(data)

    def _err(self, code, msg):
        name = {400: "badRequest", 404: "itemNotFound", 409: "conflictingRequest"}.get(code, "computeFault")
        return self._send(code, {name: {"code": code, "message": msg}})

    def _handle(self, method):
        n = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(n).decode() if n else ""
        try:
            body = json.loads(raw) if raw else None
        except ValueError:
            return self._err(400, "Malformed request body")
        path = urllib.parse.unquote(urllib.parse.urlsplit(self.path).path)
        self.entry = None
        with LOCK:
            if path.startswith("/_"):
                return self._control(method, path, body)
            path = PREFIX.sub("", path) or "/"
            tok = self.headers.get("X-Auth-Token", "")
            self.user = "member" if tok in MEMBER_TOKENS else "admin"
            # who: "scan" for the proof script's own read-backs (its tokens start with "scan"), "ctl" for a controller
            self.entry = [round(time.time(), 3), method, path, raw, "scan" if tok.startswith("scan") else "ctl", self.user]
            LOG.append(self.entry)
            if tok == "":
                return self._send(401, {"error": {"code": 401, "message": "The request you have made requires authentication."}})
            if self.user == "member":
                for m, rx in FORBIDDEN:
                    if (m is None or m == method) and rx.fullmatch(path):
                        api = next(v for k, v in POLICY.items() if path.startswith(k))
                        return self._send(403, {"forbidden": {"code": 403, "message":
                            "Policy doesn't allow os_compute_api:%s to be performed." % api}})
            return self._route(method, path, body or {})

    do_GET = lambda self: self._handle("GET")
    do_POST = lambda self: self._handle("POST")
    do_PUT = lambda self: self._handle("PUT")
    do_DELETE = lambda self: self._handle("DELETE")

    # ---- control --------------------------------------------------------------------------------------------
    def _control(self, method, path, body):
        if path == "/_log":
            return self._send(200, LOG)
        if path == "/_state":
            dump = {k: (sorted(v) if isinstance(v, set) else v) for k, v in S.items()}
            dump["attachments"] = {"%s/%s" % k: v for k, v in S["attachments"].items()}
            dump["keypairs"] = {"%s/%s" % k: v for k, v in S["keypairs"].items()}
            return self._send(200, dump)
        if path == "/_seed" and method == "POST":
            for f in body.get("flavors", []):
                S["seed_flavors"].add(f)
            for i in body.get("images", []):
                S["images"].add(i)
            for p in body.get("ports", []):
                S["ports"][p["id"]] = {"net": p["net"], "ip": p["ip"], "mac": p["mac"], "device_id": ""}
            for v in body.get("volumes", []):
                S["volumes"][v] = {"status": "available", "server": None}
            return self._send(200, {"ok": True})
        m = re.fullmatch(r"/_port/([^/]+)", path)
        if m:
            return self._send(200, S["ports"].get(m.group(1), {})) if m.group(1) in S["ports"] else self._err(404, "no port")
        m = re.fullmatch(r"/_volume/([^/]+)", path)
        if m:
            v = vol(m.group(1))
            return self._send(200, v) if v else self._err(404, "no volume")
        return self._err(404, "control: unknown " + path)

    # ---- Nova ---------------------------------------------------------------------------------------------
    def _route(self, method, path, b):
        # lists, as the proof's leftover scan reads them (Nova's ?name= is a regular expression)
        if method == "GET" and path in ("/servers", "/os-server-groups", "/flavors/detail", "/os-aggregates"):
            q = urllib.parse.parse_qs(urllib.parse.urlsplit(self.path).query)
            # Nova reads ?name= as a regular expression. The proof only ever sends "^<literal>" or "^<literal>$",
            # so exactly that form is supported and the rest is matched literally: no request-supplied pattern
            # is compiled.
            rx = None
            if "name" in q:
                want = q["name"][0]
                anchored_end = want.endswith("$")
                lit = want[1:] if want.startswith("^") else want
                lit = lit[:-1] if anchored_end else lit
                rx = (lambda n, lit=lit, end=anchored_end: n == lit if end else n.startswith(lit))
            if path == "/servers":
                for x in list(S["servers"].values()):
                    if x["status"] == "DELETED" and time.time() - x["t"] > 2:
                        del S["servers"][x["id"]]
                items = [{"id": x["id"], "name": x["name"], "links": links("servers", x["id"])} for x in S["servers"].values()
                         if not rx or rx(x["name"])]
                return self._send(200, {"servers": items})
            if path == "/os-server-groups":
                return self._send(200, {"server_groups": list(S["groups"].values())})
            if path == "/flavors/detail":
                return self._send(200, {"flavors": list(S["flavors"].values())})
            return self._send(200, {"aggregates": list(S["aggregates"].values())})
        # servers
        if path == "/servers" and method == "POST":
            s = b.get("server") or {}
            if not s.get("name") or not s.get("flavorRef") or not s.get("imageRef"):
                return self._err(400, "Invalid input for field/attribute server.")
            if s["flavorRef"] not in S["seed_flavors"] and s["flavorRef"] not in S["flavors"]:
                return self._err(400, "Flavor %s could not be found." % s["flavorRef"])
            if s["imageRef"] not in S["images"]:
                return self._err(400, "Can not find requested image")
            if s.get("key_name") and (self.user, s["key_name"]) not in S["keypairs"]:
                return self._err(400, "Invalid key_name provided.")
            ports = []
            for nw in s.get("networks") or []:
                p = nw.get("port")
                if not p or p not in S["ports"]:
                    return self._err(400, "Port %s could not be found." % p)
                if S["ports"][p]["device_id"]:
                    return self._err(409, "Port %s is still in use." % p)
                ports.append(p)
            sid = str(uuid.uuid4())
            S["servers"][sid] = {"id": sid, "name": s["name"], "status": "BUILD", "t": time.time(), "project": "p",
                                 "flavor": s["flavorRef"], "image": s["imageRef"], "ports": ports,
                                 "key_name": s.get("key_name"), "metadata": s.get("metadata") or {}, "user": self.user,
                                 "created": now(), "updated": now()}
            for p in ports:
                S["ports"][p]["device_id"] = sid
            return self._send(202, {"server": {"id": sid, "links": links("servers", sid), "adminPass": "x" * 12,
                                               "OS-DCF:diskConfig": "MANUAL", "security_groups": [{"name": "default"}]}})
        m = re.fullmatch(r"/servers/([^/]+)", path)
        if m:
            s = S["servers"].get(m.group(1))
            if s and s["status"] == "DELETED" and time.time() - s["t"] > 2:
                del S["servers"][s["id"]]
                s = None
            if not s:
                return self._err(404, "Instance %s could not be found." % m.group(1))
            if method == "GET":
                return self._send(200, {"server": server_view(s)})
            if method == "PUT":
                u = b.get("server") or {}
                bad = set(u) - {"name", "accessIPv4", "accessIPv6", "OS-DCF:diskConfig"}
                if bad:
                    return self._err(400, "Additional properties are not allowed (%s were unexpected)" % ", ".join(sorted(bad)))
                for key, field in (("name", "name"), ("accessIPv4", "accessIPv4"), ("accessIPv6", "accessIPv6"),
                                   ("OS-DCF:diskConfig", "diskConfig")):
                    if key in u:
                        s[field] = u[key]
                s["updated"] = now()
                return self._send(200, {"server": server_view(s)})
            if method == "DELETE":
                s.update(status="DELETED", t=time.time())
                for p in s["ports"]:
                    S["ports"][p]["device_id"] = ""
                for (sid, v) in list(S["attachments"]):
                    if sid == s["id"]:
                        del S["attachments"][(sid, v)]
                        S["volumes"][v].update(status="detaching", t=time.time())
                return self._send(204)
        # volume attachments
        m = re.fullmatch(r"/servers/([^/]+)/os-volume_attachments(?:/([^/]+))?", path)
        if m:
            sid, vid = m.group(1), m.group(2)
            if sid not in S["servers"] or S["servers"][sid]["status"] == "DELETED":
                return self._err(404, "Instance %s could not be found." % sid)
            if vid is None and method == "GET":
                return self._send(200, {"volumeAttachments": [a for (x, _), a in S["attachments"].items() if x == sid]})
            if vid is None and method == "POST":
                a = b.get("volumeAttachment") or {}
                v = a.get("volumeId")
                if v not in S["volumes"]:
                    return self._err(404, "Volume %s could not be found." % v)
                if vol(v)["status"] != "available":
                    return self._err(400, "Invalid volume: volume %s is not available" % v)
                if S["servers"][sid]["status"] != "ACTIVE":
                    return self._err(409, "Cannot 'attach_volume' instance %s while it is in vm_state building" % sid)
                n = 1 + sum(1 for (x, _) in S["attachments"] if x == sid)
                S["attachments"][(sid, v)] = {"id": v, "serverId": sid, "volumeId": v, "device": "/dev/vd" + "bcdefgh"[n - 1]}
                S["volumes"][v].update(status="attaching", server=sid, t=time.time())
                return self._send(200, {"volumeAttachment": S["attachments"][(sid, v)]})
            if vid is not None:
                a = S["attachments"].get((sid, vid))
                if not a:
                    return self._err(404, "Volume attachment could not be found with filter: volume_id = %s" % vid)
                if method == "GET":
                    return self._send(200, {"volumeAttachment": a})
                if method == "DELETE":
                    del S["attachments"][(sid, vid)]
                    S["volumes"][vid].update(status="detaching", t=time.time())
                    return self._send(202)
        # keypairs
        if path == "/os-keypairs" and method == "POST":
            k = b.get("keypair") or {}
            name = k.get("name")
            if not name:
                return self._err(400, "Invalid input for field/attribute keypair.")
            if (self.user, name) in S["keypairs"]:
                return self._err(409, "Key pair '%s' already exists." % name)
            pub = k.get("public_key")
            out = {}
            if not pub:
                pub = "ssh-rsa " + base64.b64encode(os.urandom(64)).decode() + " Generated-by-Nova"
                out["private_key"] = "-----BEGIN RSA PRIVATE KEY-----\nstand-in\n-----END RSA PRIVATE KEY-----\n"
            fp = fingerprint(pub)
            if not fp:
                return self._err(400, "Keypair data is invalid: failed to generate fingerprint")
            S["keypairs"][(self.user, name)] = {"name": name, "public_key": pub, "fingerprint": fp, "created_at": now(),
                                                "id": len(S["keypairs"]) + 1, "user": self.user}
            out.update(name=name, public_key=pub, fingerprint=fp, user_id=USERS[self.user])
            return self._send(200, {"keypair": out})
        m = re.fullmatch(r"/os-keypairs/([^/]+)", path)
        if m:
            k = S["keypairs"].get((self.user, m.group(1)))
            if not k:
                return self._err(404, "Keypair %s not found for user %s" % (m.group(1), USERS[self.user]))
            if method == "GET":
                return self._send(200, {"keypair": {"name": k["name"], "public_key": k["public_key"],
                                                    "fingerprint": k["fingerprint"], "user_id": USERS[k["user"]],
                                                    "created_at": k["created_at"], "deleted": False,
                                                    "deleted_at": None, "updated_at": None, "id": k["id"]}})
            if method == "DELETE":
                del S["keypairs"][(k["user"], k["name"])]
                return self._send(202)
        # server groups
        if path == "/os-server-groups" and method == "POST":
            g = b.get("server_group") or {}
            pol = g.get("policies")
            if not g.get("name") or not isinstance(pol, list) or len(pol) != 1 or \
                    pol[0] not in ("affinity", "anti-affinity"):
                return self._err(400, "Invalid input for field/attribute server_group.")
            gid = str(uuid.uuid4())
            S["groups"][gid] = {"id": gid, "name": g["name"], "policies": pol, "members": [], "metadata": {}}
            return self._send(200, {"server_group": S["groups"][gid]})
        m = re.fullmatch(r"/os-server-groups/([^/]+)", path)
        if m:
            g = S["groups"].get(m.group(1))
            if not g:
                return self._err(404, "Instance group %s could not be found." % m.group(1))
            if method == "GET":
                return self._send(200, {"server_group": g})
            if method == "DELETE":
                del S["groups"][g["id"]]
                return self._send(204)
        # flavors
        if path == "/flavors" and method == "POST":
            f = b.get("flavor") or {}
            for req in ("name", "ram", "vcpus", "disk"):
                if req not in f:
                    return self._err(400, "Invalid input for field/attribute flavor.")
            fid = f.get("id") or str(uuid.uuid4())
            if fid in S["flavors"] or any(x["name"] == f["name"] for x in S["flavors"].values()):
                return self._err(409, "Flavor with name %s already exists." % f["name"])
            S["flavors"][fid] = {"id": fid, "name": f["name"], "ram": f["ram"], "vcpus": f["vcpus"],
                                 "disk": f["disk"], "OS-FLV-EXT-DATA:ephemeral": f.get("OS-FLV-EXT-DATA:ephemeral", 0),
                                 "swap": f.get("swap") or "", "rxtx_factor": f.get("rxtx_factor", 1.0),
                                 "os-flavor-access:is_public": f.get("os-flavor-access:is_public", True),
                                 "OS-FLV-DISABLED:disabled": False, "links": links("flavors", fid)}
            return self._send(200, {"flavor": S["flavors"][fid]})
        m = re.fullmatch(r"/flavors/([^/]+)", path)
        if m and m.group(1) != "detail":
            f = S["flavors"].get(m.group(1))
            if not f:
                return self._err(404, "Flavor %s could not be found." % m.group(1))
            if method == "GET":
                return self._send(200, {"flavor": f})
            if method == "DELETE":
                del S["flavors"][f["id"]]
                return self._send(202)
        # aggregates
        if path == "/os-aggregates" and method == "POST":
            a = b.get("aggregate") or {}
            if not a.get("name"):
                return self._err(400, "Invalid input for field/attribute aggregate.")
            if any(x["name"] == a["name"] for x in S["aggregates"].values()):
                return self._err(409, "Aggregate %s already exists." % a["name"])
            aid = S["next_agg"]; S["next_agg"] += 1
            S["aggregates"][str(aid)] = {"id": aid, "name": a["name"], "availability_zone": a.get("availability_zone"),
                                         "created_at": now(), "updated_at": None, "deleted": False, "deleted_at": None,
                                         "hosts": [], "metadata": {}}
            post = {k: v for k, v in S["aggregates"][str(aid)].items() if k not in ("hosts", "metadata")}
            return self._send(200, {"aggregate": post})
        m = re.fullmatch(r"/os-aggregates/([^/]+)", path)
        if m:
            a = S["aggregates"].get(m.group(1))
            if not a:
                return self._err(404, "Aggregate %s could not be found." % m.group(1))
            if method == "GET":
                return self._send(200, {"aggregate": a})
            if method == "PUT":
                u = b.get("aggregate") or {}
                bad = set(u) - {"name", "availability_zone"}
                if bad:
                    return self._err(400, "Additional properties are not allowed (%s were unexpected)" % ", ".join(sorted(bad)))
                if "name" in u and any(x["name"] == u["name"] and x is not a for x in S["aggregates"].values()):
                    return self._err(409, "Aggregate %s already exists." % u["name"])
                for key in ("name", "availability_zone"):
                    if key in u:
                        a[key] = u[key]
                a["updated_at"] = now()
                return self._send(200, {"aggregate": a})
            if method == "DELETE":
                del S["aggregates"][m.group(1)]
                return self._send(200)
        # quotas
        m = re.fullmatch(r"/os-quota-sets/([^/]+)", path)
        if m:
            tid = m.group(1)
            q = dict(DEFAULT_QUOTA); q.update(S["quotas"].get(tid, {}))
            if method == "GET":
                return self._send(200, {"quota_set": dict(q, id=tid)})
            if method == "PUT":
                u = dict((b.get("quota_set") or {}))
                u.pop("force", None)
                bad = set(u) - set(DEFAULT_QUOTA)
                if bad:
                    return self._err(400, "Additional properties are not allowed (%s were unexpected)" % ", ".join(sorted(bad)))
                S["quotas"].setdefault(tid, {}).update(u)
                q.update(u)
                return self._send(200, {"quota_set": q})
            if method == "DELETE":
                S["quotas"].pop(tid, None)
                return self._send(202)
        return self._err(404, "stand-in: no route for %s %s" % (method, path))


if __name__ == "__main__":
    port = int(os.environ.get("PORT", "8774"))
    ThreadingHTTPServer(("0.0.0.0", port), H).serve_forever()
