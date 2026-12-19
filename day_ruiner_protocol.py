#!/usr/bin/env python3
"""
DAY RUINER PROTOCOL — local-first OSINT / red-team suite.
Python standard library only. No account, no telemetry.
Authorized use only: offensive/active modules require a recorded
authorization + scope in the case file before they will run.
"""
import argparse, csv, hashlib, io, json, os, re, shutil, socket, sqlite3, ssl, zipfile
import subprocess, sys, threading, time, urllib.request, urllib.error, uuid
import webbrowser
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlparse, parse_qs, quote

BASE = Path(__file__).resolve().parent
DB_PATH = BASE / "cases.db"
EVIDENCE_DIR = BASE / "evidence_packs"
VERSION = "1.1.7"

def now(): return datetime.now(timezone.utc).isoformat()
def sha256_text(s): return hashlib.sha256(s.encode("utf-8", "replace")).hexdigest()

def load_json(name, fallback):
    p = BASE / name
    if p.exists():
        try: return json.loads(p.read_text(encoding="utf-8"))
        except Exception: return fallback
    return fallback

def catalog(): return load_json("catalog.json", {"tools": []}).get("tools", [])
def glossary(): return load_json("glossary.json", {"terms": []}).get("terms", [])
def tool_by_id(tid):
    for t in catalog():
        if t.get("id") == tid: return t
    return None

# ---------------- case vault ----------------
def db():
    con = sqlite3.connect(DB_PATH); con.row_factory = sqlite3.Row
    con.executescript("""
    CREATE TABLE IF NOT EXISTS cases(id TEXT PRIMARY KEY, name TEXT, created TEXT, notes TEXT);
    CREATE TABLE IF NOT EXISTS entities(id TEXT PRIMARY KEY, case_id TEXT, type TEXT, value TEXT,
        label TEXT, confidence REAL DEFAULT 0.8, source TEXT, created TEXT, meta TEXT,
        UNIQUE(case_id,type,value));
    CREATE TABLE IF NOT EXISTS edges(id TEXT PRIMARY KEY, case_id TEXT, src TEXT, dst TEXT,
        relation TEXT, source TEXT, created TEXT, UNIQUE(case_id,src,dst,relation));
    CREATE TABLE IF NOT EXISTS evidence(id TEXT PRIMARY KEY, case_id TEXT, tool TEXT, target TEXT,
        summary TEXT, raw TEXT, sha256 TEXT, created TEXT);
    CREATE TABLE IF NOT EXISTS authorizations(id TEXT PRIMARY KEY, case_id TEXT, scope TEXT,
        attestation TEXT, created TEXT);
    """)
    cols = [r[1] for r in con.execute("PRAGMA table_info(evidence)")]
    if "pack" not in cols:
        con.execute("ALTER TABLE evidence ADD COLUMN pack TEXT")
    con.commit(); return con

def create_case(name, notes=""):
    cid = uuid.uuid4().hex[:12]; con = db()
    con.execute("INSERT INTO cases VALUES(?,?,?,?)", (cid, name, now(), notes)); con.commit(); con.close()
    return cid

def list_cases():
    con = db(); rows = [dict(r) for r in con.execute("SELECT * FROM cases ORDER BY created DESC")]
    for r in rows:
        r["entities"] = con.execute("SELECT COUNT(*) c FROM entities WHERE case_id=?", (r["id"],)).fetchone()["c"]
        r["evidence"] = con.execute("SELECT COUNT(*) c FROM evidence WHERE case_id=?", (r["id"],)).fetchone()["c"]
    con.close(); return rows

def add_entity(con, case_id, etype, value, source="manual", confidence=0.8, meta=None):
    value = str(value).strip()
    if not value: return None
    eid = hashlib.sha256(f"{case_id}|{etype}|{value.lower()}".encode()).hexdigest()[:16]
    con.execute("INSERT OR IGNORE INTO entities VALUES(?,?,?,?,?,?,?,?,?)",
                (eid, case_id, etype, value, value, confidence, source, now(), json.dumps(meta or {})))
    return eid

def add_edge(con, case_id, src, dst, relation, source):
    if src and dst and src != dst:
        con.execute("INSERT OR IGNORE INTO edges VALUES(?,?,?,?,?,?,?)",
                    (uuid.uuid4().hex[:16], case_id, src, dst, relation, source, now()))

def record_evidence(con, case_id, tool, target, summary, raw):
    raw = raw if isinstance(raw, str) else json.dumps(raw, indent=2, default=str)
    eid = uuid.uuid4().hex[:16]
    con.execute("INSERT INTO evidence(id,case_id,tool,target,summary,raw,sha256,created) VALUES(?,?,?,?,?,?,?,?)",
                (eid, case_id, tool, target, summary, raw[:200000], sha256_text(raw), now()))
    return eid

def _safe_name(x): return re.sub(r"[^A-Za-z0-9._-]+", "_", str(x))[:60] or "unknown"

def write_evidence_pack(case_id, evidence_id, tool, target, summary, raw, entities_added=None):
    """Every tool result gets its own folder:
    evidence_packs/<case>/<tool>/<timestamp>_<evidence_id>/
      manifest.json  summary.md  result.json  raw.txt  entities.json"""
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    pack = EVIDENCE_DIR / _safe_name(case_id) / _safe_name(tool) / f"{stamp}_{evidence_id}"
    pack.mkdir(parents=True, exist_ok=True)
    raw_text = raw if isinstance(raw, str) else json.dumps(raw, indent=2, default=str)
    manifest = {"evidence_id": evidence_id, "case_id": case_id, "tool": tool,
                "target": target, "summary": summary, "created": now(),
                "sha256": sha256_text(raw_text),
                "entities_added": entities_added or [],
                "files": ["manifest.json", "summary.md", "result.json", "raw.txt", "entities.json"]}
    (pack / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    (pack / "summary.md").write_text(
        f"# {tool} — {target}\n\n{summary}\n\n- Case: {case_id}\n"
        f"- Evidence: {evidence_id}\n- Created: {manifest['created']}\n"
        f"- SHA-256: {manifest['sha256']}\n\n## Entities added\n" +
        ("\n".join(f"- {e['type']}: {e['value']}" for e in (entities_added or [])) or "- none") + "\n",
        encoding="utf-8")
    (pack / "result.json").write_text(json.dumps(
        {"tool": tool, "target": target, "summary": summary, "raw": raw,
         "entities_added": entities_added or []}, indent=2, default=str), encoding="utf-8")
    (pack / "raw.txt").write_text(raw_text, encoding="utf-8")
    (pack / "entities.json").write_text(json.dumps(entities_added or [], indent=2), encoding="utf-8")
    return pack

def ensure_packs(case_id):
    """Backfill folders for evidence recorded before packs existed."""
    con = db()
    rows = [dict(r) for r in con.execute(
        "SELECT * FROM evidence WHERE case_id=? AND (pack IS NULL OR pack='')", (case_id,))]
    for r in rows:
        try: raw = json.loads(r["raw"])
        except Exception: raw = r["raw"]
        pack = write_evidence_pack(case_id, r["id"], r["tool"], r["target"],
                                   r["summary"], raw, [])
        con.execute("UPDATE evidence SET pack=? WHERE id=?", (str(pack), r["id"]))
    con.commit(); con.close()
    return len(rows)

def list_packs(case_id):
    ensure_packs(case_id)
    con = db()
    rows = [dict(r) for r in con.execute(
        "SELECT id,tool,target,summary,sha256,created,pack FROM evidence "
        "WHERE case_id=? ORDER BY created DESC", (case_id,))]
    con.close()
    for r in rows:
        r["pack_exists"] = bool(r.get("pack") and Path(r["pack"]).is_dir())
        r["folder"] = (str(Path(r["pack"]).relative_to(BASE)) if Path(r["pack"]).is_relative_to(BASE) else r["pack"]) if r.get("pack") else None
    return rows

def pack_detail(evidence_id):
    con = db()
    row = con.execute("SELECT * FROM evidence WHERE id=?", (evidence_id,)).fetchone()
    con.close()
    if not row: raise ValueError("no such evidence pack")
    row = dict(row)
    if not row.get("pack"):
        ensure_packs(row["case_id"])
        return pack_detail(evidence_id)
    pack = Path(row["pack"]); files = {}
    for name in ("manifest.json", "summary.md", "result.json", "raw.txt", "entities.json"):
        f = pack / name
        files[name] = f.read_text(encoding="utf-8", errors="replace")[:120000] if f.exists() else None
    try: manifest = json.loads(files["manifest.json"] or "{}")
    except Exception: manifest = {}
    return {**{k: row[k] for k in ("id","case_id","tool","target","summary","sha256","created")},
            "folder": str(pack.relative_to(BASE)) if pack.is_relative_to(BASE) else str(pack),
            "manifest": manifest, "files": files}

def pack_zip(evidence_id):
    detail = pack_detail(evidence_id)
    pack = BASE / detail["folder"]
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted(pack.iterdir()):
            if f.is_file(): z.write(f, f"{pack.name}/{f.name}")
    return buf.getvalue(), f"evidence-pack-{evidence_id}.zip"

def graph(case_id):
    con = db()
    ents = [dict(r) for r in con.execute("SELECT * FROM entities WHERE case_id=?", (case_id,))]
    edges = [dict(r) for r in con.execute("SELECT * FROM edges WHERE case_id=?", (case_id,))]
    ev = [dict(r) for r in con.execute(
        "SELECT id,tool,target,summary,sha256,created FROM evidence WHERE case_id=? ORDER BY created DESC LIMIT 200", (case_id,))]
    auth = [dict(r) for r in con.execute("SELECT * FROM authorizations WHERE case_id=?", (case_id,))]
    con.close(); return {"entities": ents, "edges": edges, "evidence": ev, "authorizations": auth}

def has_authorization(case_id, target=None):
    if not case_id: return False
    con = db()
    rows = con.execute("SELECT scope FROM authorizations WHERE case_id=?", (case_id,)).fetchall()
    con.close()
    if not rows: return False
    if not target: return True
    host = (urlparse(target).hostname or target).lower().strip()
    for r in rows:
        scope = (r["scope"] or "").lower()
        tokens = re.findall(r"[a-z0-9][a-z0-9\-]*(?:\.[a-z0-9\-]+)+|\d{1,3}(?:\.\d{1,3}){3}", scope)
        if not tokens: return True  # free-text scope, attestation is the control
        if any(host == t or host.endswith("." + t) or t.endswith("." + host) for t in tokens):
            return True
    return False

def add_authorization(case_id, scope, attestation):
    con = db(); aid = uuid.uuid4().hex[:12]
    con.execute("INSERT INTO authorizations VALUES(?,?,?,?,?)", (aid, case_id, scope, attestation, now()))
    con.commit(); con.close(); return aid

# ---------------- target typing ----------------
def detect_type(target):
    t = target.strip()
    if re.match(r"^[^@\s]+@[^@\s]+\.[^@\s]+$", t): return "email"
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}$", t): return "ip"
    if re.match(r"^(https?://)", t):
        return "image" if re.search(r"\.(jpe?g|png|gif|webp|bmp|tiff?)(\?|$)", t, re.I) else "url"
    if re.search(r"\.(jpe?g|png|gif|webp|bmp|tiff?)$", t, re.I): return "image"
    if re.search(r"\.(wav|mp3|m4a|ogg|flac|aac|opus)$", t, re.I): return "audio"
    if re.match(r"^0x[0-9a-fA-F]{40}$", t) or re.match(r"^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$", t): return "wallet"
    if re.match(r"^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$", t): return "hash"
    if re.match(r"^\+?[\d\s\-()]{7,}$", t) and sum(c.isdigit() for c in t) >= 7: return "phone"
    if re.match(r"^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$", t): return "domain"
    if " " in t: return "person"
    return "username"

# ---------------- native modules ----------------
UA = {"User-Agent": "DayRuinerProtocol/1.0 (local OSINT suite)"}
def http_get(url, timeout=12, method="GET"):
    req = urllib.request.Request(url, headers=UA, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        body = r.read(300000) if method == "GET" else b""
        return r.status, dict(r.headers), body

def mod_dns(target):
    host = urlparse(target).hostname or target
    out = {"host": host, "addresses": [], "aliases": []}
    try:
        name, aliases, addrs = socket.gethostbyname_ex(host)
        out.update(canonical=name, aliases=aliases, addresses=addrs)
    except Exception as e: out["error"] = str(e)
    ents = [("ip", a) for a in out["addresses"]]
    return f"{host} -> {', '.join(out['addresses']) or 'no addresses'}", out, ents

def mod_reverse_dns(target):
    try: name, aliases, _ = socket.gethostbyaddr(target)
    except Exception as e: return f"no PTR for {target}", {"error": str(e)}, []
    return f"{target} -> {name}", {"ptr": name, "aliases": aliases}, [("domain", name)]

def _rdap(kind, target):
    url = f"https://rdap.org/{kind}/{quote(target)}"
    try:
        status, _, body = http_get(url)
        data = json.loads(body)
    except Exception as e:
        return f"RDAP failed for {target}", {"error": str(e)}, []
    ents, summary_bits = [], [data.get("handle") or target]
    for ev in data.get("events", []):
        summary_bits.append(f"{ev.get('eventAction')}: {str(ev.get('eventDate'))[:10]}")
    for ent in data.get("entities", []):
        roles = ",".join(ent.get("roles", []))
        vcard = ent.get("vcardArray", [None, []])[1]
        for item in vcard:
            if item[0] == "fn" and item[3]: ents.append(("org", item[3]))
            if item[0] == "email" and item[3]: ents.append(("email", item[3]))
        if roles: summary_bits.append(roles)
    for ns in data.get("nameservers", []):
        if ns.get("ldhName"): ents.append(("domain", ns["ldhName"].lower()))
    return " | ".join(summary_bits[:6]), data, ents

def mod_rdap_domain(target): return _rdap("domain", urlparse(target).hostname or target)
def mod_rdap_ip(target): return _rdap("ip", target)

def mod_http_probe(target):
    url = target if target.startswith("http") else "https://" + target
    out = {"url": url}
    try:
        status, headers, body = http_get(url)
        out["status"] = status
        out["headers"] = {k: v for k, v in headers.items()
                          if k.lower() in ("server","content-type","x-powered-by","location","strict-transport-security","content-security-policy")}
        m = re.search(rb"<title[^>]*>(.*?)</title>", body, re.I | re.S)
        out["title"] = re.sub(r"\s+", " ", m.group(1).decode("utf-8","replace")).strip()[:200] if m else None
        out["body_bytes_sampled"] = len(body)
        out["body_sample_sha256"] = hashlib.sha256(body).hexdigest(); out["body_bytes_sampled"] = len(body)
    except urllib.error.HTTPError as e:
        out["status"] = e.code; out["headers"] = dict(e.headers or {})
    except Exception as e:
        out["error"] = str(e)
    host = urlparse(url).hostname
    return f"{url} status {out.get('status','?')} title={out.get('title')!r}", out, [("domain", host)] if host else []

def mod_tls(target):
    host = urlparse(target).hostname or target.split(":")[0]
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((host, 443), timeout=10) as sock:
            with ctx.wrap_socket(sock, server_hostname=host) as ss:
                cert = ss.getpeercert(); cipher = ss.cipher(); version = ss.version()
    except Exception as e:
        return f"TLS failed for {host}", {"error": str(e)}, []
    sans = [v for k, v in cert.get("subjectAltName", []) if k == "DNS"]
    out = {"host": host, "tls_version": version, "cipher": cipher,
           "issuer": dict(x[0] for x in cert.get("issuer", [])),
           "subject": dict(x[0] for x in cert.get("subject", [])),
           "not_before": cert.get("notBefore"), "not_after": cert.get("notAfter"), "sans": sans}
    ents = [("domain", s[2:].lower() if s.startswith("*.") else s.lower()) for s in sans]
    return f"{host} cert expires {out['not_after']}, {len(sans)} SANs", out, ents

def mod_whois(target):
    domain = (urlparse(target).hostname or target).lower()
    def query(server, q):
        with socket.create_connection((server, 43), timeout=10) as s:
            s.sendall((q + "\r\n").encode()); chunks = []
            while True:
                d = s.recv(4096)
                if not d: break
                chunks.append(d)
        return b"".join(chunks).decode("utf-8", "replace")
    try:
        text = query("whois.iana.org", domain)
        m = re.search(r"refer:\s*(\S+)", text)
        if m: text = query(m.group(1), domain)
    except Exception as e:
        return f"WHOIS failed for {domain}", {"error": str(e)}, []
    fields = {}
    for line in text.splitlines():
        if ":" in line and not line.startswith("%"):
            k, v = line.split(":", 1); k, v = k.strip().lower(), v.strip()
            if k in ("registrar","creation date","registry expiry date","registrant organization","registrant name") and v:
                fields[k] = v
    ents = [("org", fields[k]) for k in ("registrant organization",) if k in fields]
    ents += [("email", e) for e in sorted(set(re.findall(r"[\w.+-]+@[\w-]+\.[\w.]+", text)))[:10]]
    return f"{domain} registrar={fields.get('registrar','?')} expires={fields.get('registry expiry date','?')}", \
           {"fields": fields, "raw": text[:20000]}, ents

def mod_email(target):
    email = target.strip().lower(); domain = email.split("@")[-1]
    out = {"email": email, "domain": domain, "mx": [], "txt": []}
    for rtype in ("MX", "TXT", "A"):
        try:
            _, _, body = http_get(f"https://dns.google/resolve?name={quote(domain)}&type={rtype}")
            ans = json.loads(body).get("Answer", [])
            out[rtype.lower()] = [a.get("data") for a in ans]
        except Exception as e: out[rtype.lower() + "_error"] = str(e)
    out["gravatar_md5"] = hashlib.md5(email.encode()).hexdigest()
    try:
        status, _, _ = http_get(f"https://www.gravatar.com/avatar/{out['gravatar_md5']}?d=404", method="HEAD")
        out["gravatar_exists"] = status == 200
    except Exception: out["gravatar_exists"] = False
    ents = [("domain", domain)] + [("domain", m.split()[-1].rstrip(".")) for m in out.get("mx", []) if m]
    return f"{email}: MX={len(out.get('mx',[]))} gravatar={out['gravatar_exists']}", out, ents

USERNAME_SITES = [
 ("GitHub","https://github.com/{}"),("GitLab","https://gitlab.com/{}"),
 ("Reddit","https://www.reddit.com/user/{}"),("X/Twitter","https://x.com/{}"),
 ("Instagram","https://www.instagram.com/{}/"),("TikTok","https://www.tiktok.com/@{}"),
 ("YouTube","https://www.youtube.com/@{}"),("Twitch","https://www.twitch.tv/{}"),
 ("Steam","https://steamcommunity.com/id/{}"),("Keybase","https://keybase.io/{}"),
 ("HackerNews","https://news.ycombinator.com/user?id={}"),("Medium","https://medium.com/@{}"),
 ("Dev.to","https://dev.to/{}"),("CodePen","https://codepen.io/{}"),
 ("SoundCloud","https://soundcloud.com/{}"),("Bandcamp","https://{}.bandcamp.com"),
 ("Vimeo","https://vimeo.com/{}"),("Flickr","https://www.flickr.com/people/{}"),
 ("Pinterest","https://www.pinterest.com/{}/"),("Snapchat","https://www.snapchat.com/add/{}"),
 ("Telegram","https://t.me/{}"),("Patreon","https://www.patreon.com/{}"),
 ("Substack","https://{}.substack.com"),("WordPress","https://{}.wordpress.com"),
 ("Tumblr","https://{}.tumblr.com"),("Blogger","https://{}.blogspot.com"),
 ("Docker Hub","https://hub.docker.com/u/{}"),("npm","https://www.npmjs.com/~{}"),
 ("PyPI","https://pypi.org/user/{}/"),("Kaggle","https://www.kaggle.com/{}"),
 ("LeetCode","https://leetcode.com/{}/"),("Codeforces","https://codeforces.com/profile/{}"),
 ("Chess.com","https://www.chess.com/member/{}"),("Lichess","https://lichess.org/@/{}"),
 ("Last.fm","https://www.last.fm/user/{}"),("Goodreads","https://www.goodreads.com/{}"),
 ("Linktree","https://linktr.ee/{}"),("Behance","https://www.behance.net/{}"),
 ("Dribbble","https://dribbble.com/{}"),("ProductHunt","https://www.producthunt.com/@{}"),
]
def _check_site(site, username):
    name, tpl = site; url = tpl.format(quote(username))
    try:
        status, _, _ = http_get(url, timeout=8, method="HEAD")
        if status in (403, 405):
            status, _, _ = http_get(url, timeout=8)
        return {"site": name, "url": url, "status": status, "likely_exists": status == 200}
    except urllib.error.HTTPError as e:
        return {"site": name, "url": url, "status": e.code, "likely_exists": False}
    except Exception as e:
        return {"site": name, "url": url, "status": None, "likely_exists": False, "error": str(e)[:120]}

def mod_username(target, progress=None):
    username = target.strip().lstrip("@")
    results = []
    with ThreadPoolExecutor(max_workers=12) as ex:
        futs = {ex.submit(_check_site, s, username): s for s in USERNAME_SITES}
        done = 0
        for f in as_completed(futs):
            results.append(f.result()); done += 1
            if progress: progress(done, len(USERNAME_SITES), f"checked {futs[f][0]}")
    hits = [r for r in results if r["likely_exists"]]
    results.sort(key=lambda r: (not r["likely_exists"], r["site"]))
    ents = [("url", r["url"]) for r in hits]
    return f"{username}: {len(hits)}/{len(results)} likely profiles (verify manually — 200s can lie)", \
           {"username": username, "hits": hits, "all": results}, ents

COMMON_PORTS = [21,22,23,25,53,80,110,135,139,143,389,443,445,465,587,636,993,995,
                1433,1521,2049,3306,3389,5432,5900,5985,5986,6379,8080,8443,27017]
def mod_port_scan(target, progress=None):
    host = urlparse(target).hostname or target.split(":")[0]
    try: ip = socket.gethostbyname(host)
    except Exception as e: return f"cannot resolve {host}", {"error": str(e)}, []
    def check(port):
        s = socket.socket(); s.settimeout(1.2)
        try: return port, s.connect_ex((ip, port)) == 0
        finally: s.close()
    open_ports, done = [], 0
    with ThreadPoolExecutor(max_workers=24) as ex:
        for port, is_open in ex.map(check, COMMON_PORTS):
            done += 1
            if progress: progress(done, len(COMMON_PORTS), f"port {port}")
            if is_open: open_ports.append(port)
    return f"{host} ({ip}) open ports: {open_ports or 'none of common set'}", \
           {"host": host, "ip": ip, "open_ports": open_ports, "scanned": COMMON_PORTS}, [("ip", ip)]

def mod_banner(target):
    host, _, port = target.partition(":"); port = int(port or 80)
    try:
        with socket.create_connection((host, port), timeout=6) as s:
            s.settimeout(3)
            if port in (80, 8080): s.sendall(f"HEAD / HTTP/1.0\r\nHost: {host}\r\n\r\n".encode())
            data = s.recv(4096).decode("utf-8", "replace")
    except Exception as e:
        return f"banner failed {target}", {"error": str(e)}, []
    return f"{host}:{port} banner {len(data)} bytes", {"banner": data}, []

SUB_WORDS = "www mail ftp smtp pop imap webmail admin api dev staging test vpn remote portal app apps blog shop store support help docs cdn static assets media img images files download uploads git gitlab jenkins ci cd jira confluence wiki intranet internal corp owa exchange autodiscover ns1 ns2 mx1 mx2 dns firewall gateway router proxy cache db database sql mysql postgres redis mongo elastic kibana grafana prometheus auth sso login account accounts billing crm erp hr finance legal marketing sales careers jobs events news forum community chat meet video stream live radio tv podcast".split()
def mod_subdomains(target, progress=None):
    domain = (urlparse(target).hostname or target).lower()
    found, done = [], 0
    def check(word):
        fqdn = f"{word}.{domain}"
        try: return fqdn, socket.gethostbyname(fqdn)
        except Exception: return fqdn, None
    with ThreadPoolExecutor(max_workers=24) as ex:
        for fqdn, ip in ex.map(check, SUB_WORDS):
            done += 1
            if progress: progress(done, len(SUB_WORDS), fqdn)
            if ip: found.append({"host": fqdn, "ip": ip})
    ents = [("domain", f["host"]) for f in found] + [("ip", f["ip"]) for f in found]
    return f"{domain}: {len(found)} subdomains resolved from {len(SUB_WORDS)}-word list", \
           {"domain": domain, "found": found}, ents

def mod_file(target):
    p = Path(target).expanduser()
    if not p.is_file(): return f"file not found: {target}", {"error": "not a file"}, []
    data = p.read_bytes()
    strings = re.findall(rb"[\x20-\x7e]{6,}", data)
    urls = sorted(set(s.decode() for s in strings if b"http" in s))[:50]
    out = {"path": str(p), "size": len(data), "md5": hashlib.md5(data).hexdigest(),
           "sha1": hashlib.sha1(data).hexdigest(), "sha256": hashlib.sha256(data).hexdigest(),
           "magic_hex": data[:16].hex(), "strings_count": len(strings), "urls": urls}
    return f"{p.name} sha256={out['sha256'][:16]}… {len(data)} bytes", out, [("hash", out["sha256"])] + [("url", u) for u in urls[:10]]

def mod_hash_id(target):
    h = target.strip()
    kinds = {32:"MD5 / NTLM",40:"SHA-1",56:"SHA-224",64:"SHA-256",96:"SHA-384",128:"SHA-512"}
    kind = kinds.get(len(h), "unknown length") if re.fullmatch(r"[0-9a-fA-F]+", h) else "not hex"
    return f"hash looks like {kind}", {"hash": h, "likely": kind}, []

def mod_wallet_id(target):
    t = target.strip()
    kind = "Ethereum/EVM" if t.startswith("0x") else "Bitcoin" if re.match(r"^(bc1|[13])", t) else "unknown chain format"
    return f"wallet format: {kind}", {"wallet": t, "chain": kind}, []

# ---- reverse image / facial / geolocation / photo metadata ----
REVERSE_IMAGE_ENGINES = [
 ("Google Lens", "https://lens.google.com/uploadbyurl?url={u}", True, "best general: objects, places, text, similar"),
 ("Yandex Images", "https://yandex.com/images/search?rpt=imageview&url={u}", True, "strongest for faces/places, source sites + sizes"),
 ("Bing Visual Search", "https://www.bing.com/images/searchbyimage?imgurl={u}&cbir=sbi", True, "similar images, landmarks, products"),
 ("TinEye", "https://tineye.com/search?url={u}", True, "exact copies + earliest appearance (provenance)"),
 ("SauceNAO", "https://saucenao.com/search.php?url={u}", True, "anime/art original source + artist"),
 ("trace.moe", "https://trace.moe/?url={u}", True, "anime title/episode/timestamp"),
 ("Lenso.ai", "https://lenso.ai/", False, "AI face/place/duplicate categories — open and upload/paste"),
 ("PimEyes (face)", "https://pimeyes.com/en", False, "reverse FACE lookup — open and upload; lawful basis required"),
 ("FaceCheck.ID (face)", "https://facecheck.id/", False, "reverse FACE lookup w/ confidence — open and upload; lawful basis required"),
 ("Search4Faces (face)", "https://search4faces.com/", False, "free face search, VK/OK/TikTok profiles — open and upload; lawful basis required"),
]
GEO_SERVICES = [
 ("OpenStreetMap", "https://www.openstreetmap.org/#map=16/{lat}/{lon}"),
 ("Google Maps", "https://www.google.com/maps/@{lat},{lon},17z"),
 ("Google Earth", "https://earth.google.com/web/@{lat},{lon},500a,1000d,35y,0h,0t,0r"),
 ("SunCalc (shadows)", "https://www.suncalc.org/#{lat},{lon},16/{date}/12:00/1/3"),
 ("PeakVisor", "https://peakvisor.com/"),
 ("Mapillary street view", "https://www.mapillary.com/app/?lat={lat}&lng={lon}&z=16"),
 ("Sentinel Hub satellite", "https://apps.sentinel-hub.com/eo-browser/?lat={lat}&lng={lon}&zoom=14"),
]
def _exif_parse(data):
    """Minimal JPEG EXIF/TIFF parser: camera, datetime, GPS. Stdlib only."""
    out = {}
    try:
        if data[:2] != b"\xff\xd8": return out
        i = 2
        while i + 4 <= len(data):
            if data[i] != 0xFF: break
            marker, size = data[i+1], int.from_bytes(data[i+2:i+4], "big")
            seg = data[i+4:i+2+size]
            if marker == 0xE1 and seg[:6] == b"Exif\x00\x00":
                tiff = seg[6:]
                endian = "<" if tiff[:2] == b"II" else ">"
                def u16(o): return int.from_bytes(tiff[o:o+2], "little" if endian=="<" else "big")
                def u32(o): return int.from_bytes(tiff[o:o+4], "little" if endian=="<" else "big")
                def read_ifd(off):
                    entries = {}
                    for n in range(u16(off)):
                        e = off + 2 + n*12
                        tag, typ, count = u16(e), u16(e+2), u32(e+4)
                        val_off = e + 8
                        sizes = {1:1,2:1,3:2,4:4,5:8,7:1,9:4,10:8}
                        total = sizes.get(typ,1) * count
                        if total > 4: val_off = u32(e+8)
                        raw = tiff[val_off:val_off+total]
                        if typ == 2: val = raw.rstrip(b"\x00").decode("utf-8","replace")
                        elif typ == 3: val = [int.from_bytes(raw[j:j+2], "little" if endian=="<" else "big") for j in range(0,len(raw),2)]
                        elif typ == 4: val = [int.from_bytes(raw[j:j+4], "little" if endian=="<" else "big") for j in range(0,len(raw),4)]
                        elif typ == 5:
                            val = []
                            for j in range(0,len(raw),8):
                                num = int.from_bytes(raw[j:j+4], "little" if endian=="<" else "big")
                                den = int.from_bytes(raw[j+4:j+8], "little" if endian=="<" else "big")
                                val.append(num/den if den else 0)
                        else: val = raw.hex()
                        entries[tag] = val[0] if isinstance(val,list) and len(val)==1 else val
                    return entries
                ifd0 = read_ifd(u32(4))
                out["make"] = ifd0.get(0x010F); out["model"] = ifd0.get(0x0110)
                out["datetime"] = ifd0.get(0x0132); out["software"] = ifd0.get(0x0131)
                if 0x8769 in ifd0:
                    exif = read_ifd(ifd0[0x8769])
                    out["datetime_original"] = exif.get(0x9003)
                if 0x8825 in ifd0:
                    gps = read_ifd(ifd0[0x8825])
                    def dms(v):
                        return v[0] + v[1]/60 + v[2]/3600 if isinstance(v,list) and len(v)==3 else None
                    lat, lon = dms(gps.get(2)), dms(gps.get(4))
                    if lat is not None and gps.get(1) == "S": lat = -lat
                    if lon is not None and gps.get(3) == "W": lon = -lon
                    if lat is not None and lon is not None:
                        out["gps"] = {"lat": round(lat,6), "lon": round(lon,6),
                                      "altitude": gps.get(6)}
                return {k:v for k,v in out.items() if v not in (None,"")}
            i += 2 + size
    except Exception as e:
        out["exif_error"] = str(e)
    return out

VOICE_PIVOTS = [
    ("AHA Music (free, file/hum/link)", "https://aha-music.com/"),
    ("AudioTag (free upload)", "https://audiotag.info/"),
    ("Shazam (free)", "https://www.shazam.com/"),
    ("SoundHound (free, hum/sing)", "https://www.soundhound.com/"),
    ("WhoSampled (samples/covers)", "https://www.whosampled.com/"),
    ("WatZatSong (community ID)", "https://www.watzatsong.com/en/"),
    ("AudD (API, free trial)", "https://audd.io/"),
]
def mod_voice(target):
    """Reverse voice/audio search: fingerprint locally, pivot to free services.
    Honest limit: no free public service identifies an unknown speaker by
    voiceprint; free reverse-audio search identifies songs/samples, and
    speaker comparison is a local-embedding job (pyannote/Resemblyzer)."""
    raw = {"target": target, "pivots": [{"service": n, "url": u,
            "note": "open and upload/play the clip there"} for n, u in VOICE_PIVOTS],
           "speaker_id_note": "No free public reverse-voiceprint search exists. "
           "For speaker comparison use local embeddings (pyannote-audio / Resemblyzer in catalog) "
           "against known samples you lawfully hold; matches are candidates, not identification."}
    p = Path(target)
    if p.exists() and p.is_file():
        data = p.read_bytes()
        raw.update({"bytes": len(data), "sha256": hashlib.sha256(data).hexdigest(),
                    "md5": hashlib.md5(data).hexdigest()})
        if p.suffix.lower() == ".wav":
            try:
                import wave as _wave
                with _wave.open(str(p)) as w:
                    raw["wav"] = {"channels": w.getnchannels(), "rate": w.getframerate(),
                                  "seconds": round(w.getnframes() / max(w.getframerate(), 1), 2)}
            except Exception as e:
                raw["wav_error"] = str(e)
    summary = (f"Reverse voice/audio pivots ready ({len(VOICE_PIVOTS)} free services: "
               "AHA Music, AudioTag, Shazam, SoundHound, WhoSampled, WatZatSong, AudD)"
               + (f"; clip hashed {raw.get('bytes')} bytes" if raw.get("bytes") else ""))
    return summary, raw, []

def mod_image(target):
    """Reverse-image + facial pivots, EXIF/GPS metadata, geolocation links."""
    is_url = target.startswith("http")
    out = {"target": target, "pivots": [], "geo_links": [], "exif": {}}
    ents = []
    if is_url:
        u = quote(target, safe="")
        for name, tpl, deep, note in REVERSE_IMAGE_ENGINES:
            out["pivots"].append({"engine": name, "url": tpl.format(u=u),
                                  "deep_link": deep, "note": note})
        try:
            status, headers, body = http_get(target)
            out["http_status"] = status
            out["content_type"] = headers.get("Content-Type")
            out["bytes_sampled"] = len(body)
            out["sha256_sample"] = hashlib.sha256(body).hexdigest()
            out["exif"] = _exif_parse(body)
        except Exception as e:
            out["fetch_error"] = str(e)
    else:
        path = Path(target).expanduser()
        if not path.is_file():
            return f"image not found: {target}", {"error": "not a file or URL"}, []
        data = path.read_bytes()
        out["file"] = str(path); out["size"] = len(data)
        out["md5"] = hashlib.md5(data).hexdigest()
        out["sha256"] = hashlib.sha256(data).hexdigest()
        out["exif"] = _exif_parse(data)
        for name, tpl, deep, note in REVERSE_IMAGE_ENGINES:
            out["pivots"].append({"engine": name, "url": tpl.split("?")[0],
                                  "deep_link": False,
                                  "note": note + " — local file: open and upload it"})
        ents.append(("hash", out["sha256"]))
    gps = out["exif"].get("gps")
    date = str(out["exif"].get("datetime_original") or out["exif"].get("datetime") or "")[:10].replace(":","-") or "2026-01-01"
    if gps:
        for name, tpl in GEO_SERVICES:
            out["geo_links"].append({"service": name,
                "url": tpl.format(lat=gps["lat"], lon=gps["lon"], date=date)})
        ents.append(("location", f"{gps['lat']},{gps['lon']}"))
    summary = (f"image: {len(out['pivots'])} reverse/facial pivots"
               + (f", GPS {gps['lat']},{gps['lon']}" if gps else ", no GPS in EXIF")
               + (f", camera {out['exif'].get('make','')} {out['exif'].get('model','')}".rstrip()
                  if out["exif"].get("model") else "")
               + (f", taken {out['exif'].get('datetime_original')}" if out["exif"].get("datetime_original") else ""))
    return summary, out, ents


# ---------------- people search (name = the works, by default) ----------------
def _q(x): return urllib.parse.quote_plus(x)
def people_links(name):
    parts = [w for w in re.split(r"\s+", name.strip()) if w]
    first = parts[0] if parts else name
    last = parts[-1] if len(parts) > 1 else ""
    full = " ".join(parts); slug = "-".join(parts); uslug = "_".join(parts)
    g = lambda query: f"https://www.google.com/search?q={_q(query)}"
    return {
     "People-search engines (address, phone, relatives)": [
      ("TruePeopleSearch", f"https://www.truepeoplesearch.com/results?name={_q(full)}"),
      ("FastPeopleSearch", f"https://www.fastpeoplesearch.com/name/{slug}"),
      ("Whitepages", f"https://www.whitepages.com/name/{slug}"),
      ("PeopleFinders", f"https://www.peoplefinders.com/people/{slug}"),
      ("Spokeo", f"https://www.spokeo.com/{slug}"),
      ("USPhoneBook", f"https://www.usphonebook.com/{slug}"),
      ("AnyWho", f"https://www.anywho.com/people/{slug}"),
      ("ZabaSearch", f"https://www.zabasearch.com/people/{uslug}/"),
      ("Radaris", f"https://radaris.com/p/{first}/{last}/"),
      ("ThatsThem", f"https://thatsthem.com/name/{slug}"),
      ("CyberBackgroundChecks", f"https://www.cyberbackgroundchecks.com/people/{slug}"),
      ("411", f"https://www.411.com/name/{slug}")],
     "Address lookup & reverse phone": [
      ("TruePeopleSearch address", "https://www.truepeoplesearch.com/findaddress"),
      ("FastPeopleSearch address", "https://www.fastpeoplesearch.com/address"),
      ("USPhoneBook reverse phone", "https://www.usphonebook.com/reverse-phone-lookup"),
      ("TruePeopleSearch reverse phone", "https://www.truepeoplesearch.com/findphone"),
      ("Whitepages reverse phone", "https://www.whitepages.com/reverse-phone"),
      ("411 reverse phone", "https://www.411.com/reverse-phone-lookup")],
     "News hits": [
      ("Google News", f"https://news.google.com/search?q={_q(full)}"),
      ("Bing News", f"https://www.bing.com/news/search?q={_q(full)}"),
      ("DuckDuckGo News", f"https://duckduckgo.com/?q={_q(full)}&ia=news"),
      ("News: arrested/charged", g(f'"{full}" arrested OR charged OR convicted')),
      ("News: lawsuit/court", g(f'"{full}" lawsuit OR court OR sued')),
      ("News: obituary", g(f'"{full}" obituary')),
      ("News: accident/missing", g(f'"{full}" accident OR missing OR found'))],
     "Court, jail & public records": [
      ("PACER federal court", "https://pacer.uscourts.gov/"),
      ("CourtListener", f"https://www.courtlistener.com/?q={_q(full)}"),
      ("JudyRecords", f"https://www.judyrecords.com/search?q={_q(full)}"),
      ("VINELink custody", "https://www.vinelink.com/"),
      ("NSOPW offender registry", "https://www.nsopw.gov/"),
      ("State court directories", g(f'"{full}" court records'))],
     "Social profiles": [
      ("LinkedIn", f"https://www.linkedin.com/search/results/people/?keywords={_q(full)}"),
      ("Facebook", f"https://www.facebook.com/search/people/?q={_q(full)}"),
      ("Instagram", g(f'site:instagram.com "{full}"')),
      ("X / Twitter", f"https://x.com/search?q={_q(full)}&f=user"),
      ("TikTok", f"https://www.tiktok.com/search/user?q={_q(full)}"),
      ("YouTube", f"https://www.youtube.com/results?search_query={_q(full)}")],
     "Property, money & business": [
      ("OpenCorporates officer", f"https://opencorporates.com/officers?q={_q(full)}"),
      ("FEC donor search", f"https://www.fec.gov/data/receipts/individual-contributions/?contributor_name={_q(full)}"),
      ("OpenSecrets donor", f"https://www.opensecrets.org/donor-lookup/results?name={_q(full)}"),
      ("County assessor / property", g(f'"{full}" property records assessor')),
      ("Secretary of State business", g(f'"{full}" business registration secretary of state'))],
     "Genealogy & obituary": [
      ("FamilySearch", f"https://www.familysearch.org/search/record/results?q.givenName={_q(first)}&q.surname={_q(last)}"),
      ("Find a Grave", f"https://www.findagrave.com/memorial/search?firstname={_q(first)}&lastname={_q(last)}"),
      ("Legacy obituaries", f"https://www.legacy.com/search?query={_q(full)}")],
     "Search-engine dorks": [
      ("Exact name + address", g(f'"{full}" address')),
      ("Exact name + phone", g(f'"{full}" phone')),
      ("Exact name + email", g(f'"{full}" email OR "@gmail.com"')),
      ("Exact name + city/employer", g(f'"{full}" works at OR lives in')),
      ("Exact name documents", g(f'"{full}" filetype:pdf'))]}

def name_variations(name):
    parts = [re.sub(r"[^a-z0-9]", "", w.lower()) for w in name.split() if w]
    if len(parts) < 2: return parts
    f, l = parts[0], parts[-1]
    return list(dict.fromkeys([f"{f}.{l}", f"{f}{l}", f"{f[0]}{l}", f"{l}.{f}",
                               f"{f}_{l}", f"{f}{l[0]}", f"{l}{f[0]}"]))

def mod_people(target, progress=None):
    name = " ".join(target.strip().split())
    links = people_links(name)
    variations = name_variations(name)
    email_patterns = [f"{v}@gmail.com" for v in variations[:4]]
    sweeps = {}
    for i, var in enumerate(variations[:2]):
        if progress: progress(i, 2, f"sweeping username {var}")
        try:
            _, raw, _ = mod_username(var)
            sweeps[var] = raw["hits"]
        except Exception as e:
            sweeps[var] = [{"error": str(e)}]
    n_links = sum(len(v) for v in links.values())
    n_hits = sum(len(v) for v in sweeps.values())
    ents = [("person", name)] + [("username", v) for v in variations] + \
           [("url", h["url"]) for v in sweeps.values() for h in v if h.get("url")]
    flat = [{"category": c, "name": n, "url": u} for c, items in links.items() for n, u in items]
    return (f"{name}: {n_links} people-search/news/records doors pre-filled, "
            f"{n_hits} likely profiles for top username variations — open the links, verify by eye",
            {"name": name, "links_by_category": links, "links": flat,
             "username_variations": variations, "email_patterns": email_patterns,
             "username_sweeps": sweeps}, ents)

def mod_phone(target):
    digits = re.sub(r"\D", "", target)
    links = {"Reverse phone lookup": [
      ("TruePeopleSearch", f"https://www.truepeoplesearch.com/resultphone?phoneno={digits}"),
      ("USPhoneBook", f"https://www.usphonebook.com/{digits}"),
      ("FastPeopleSearch", f"https://www.fastpeoplesearch.com/{digits}"),
      ("Whitepages", f"https://www.whitepages.com/phone/{digits}"),
      ("411", f"https://www.411.com/phone/{digits}"),
      ("Google exact", f"https://www.google.com/search?q={_q(chr(34)+target+chr(34))}"),
      ("Google digits", f"https://www.google.com/search?q={_q(chr(34)+digits+chr(34))}")]}
    flat = [{"category": c, "name": n, "url": u} for c, items in links.items() for n, u in items]
    return (f"{target}: {len(flat)} reverse-phone doors pre-filled",
            {"phone": target, "digits": digits, "links_by_category": links, "links": flat},
            [("phone", target)])


NATIVE = {
 "dns":      {"name":"DNS Resolve","inputs":["domain","url"],"risk":"passive","fn":mod_dns,
              "desc":"Resolve a domain to IPs and aliases using system DNS."},
 "reverse_dns":{"name":"Reverse DNS","inputs":["ip"],"risk":"passive","fn":mod_reverse_dns,
              "desc":"PTR lookup for an IP address."},
 "rdap_domain":{"name":"RDAP Domain","inputs":["domain","url"],"risk":"passive","fn":mod_rdap_domain,
              "desc":"Registration data (registrar, dates, contacts, nameservers) via RDAP — the modern WHOIS."},
 "rdap_ip":  {"name":"RDAP IP","inputs":["ip"],"risk":"passive","fn":mod_rdap_ip,
              "desc":"IP allocation, owner org and abuse contacts via RDAP."},
 "whois":    {"name":"WHOIS","inputs":["domain"],"risk":"passive","fn":mod_whois,
              "desc":"Classic port-43 WHOIS with referral following."},
 "http_probe":{"name":"HTTP Probe","inputs":["domain","url"],"risk":"active","fn":mod_http_probe,
              "desc":"Fetch a site once: status, title, server/security headers, body hash. Touches the target."},
 "tls":      {"name":"TLS Certificate","inputs":["domain","url"],"risk":"active","fn":mod_tls,
              "desc":"Certificate issuer, expiry and every SAN hostname — free subdomain intel."},
 "email":    {"name":"Email Surface","inputs":["email"],"risk":"passive","fn":mod_email,
              "desc":"MX/TXT records for the domain plus Gravatar existence. Sends no mail."},
 "people":   {"name":"People Search (the works)","inputs":["person"],"risk":"active","fn":mod_people,
              "desc":"A typed name runs everything: people-search engines, address + reverse-phone doors, news hits, court/records, social, property/money, genealogy, dorks — plus username-variation sweeps and email patterns."},
 "phone":    {"name":"Reverse Phone Lookup","inputs":["phone"],"risk":"passive","fn":mod_phone,
              "desc":"Reverse-phone lookup doors pre-filled with the number."},
 "username": {"name":"Username Sweep","inputs":["username"],"risk":"active","fn":mod_username,
              "desc":f"Check {len(USERNAME_SITES)} major platforms for a handle. Verify hits by eye."},
 "port_scan":{"name":"Port Scan (common)","inputs":["domain","ip","host"],"risk":"offensive","fn":mod_port_scan,
              "desc":"TCP connect scan of common ports incl. SMB/RDP/WinRM/LDAP. Authorization required."},
 "banner":   {"name":"Banner Grab","inputs":["host"],"risk":"offensive","fn":mod_banner,
              "desc":"Grab a service banner from host:port. Authorization required."},
 "subdomains":{"name":"Subdomain Enum (wordlist)","inputs":["domain"],"risk":"offensive","fn":mod_subdomains,
              "desc":"Resolve a curated subdomain wordlist. Authorization required."},
 "file":     {"name":"File Fingerprint","inputs":["file"],"risk":"passive","fn":mod_file,
              "desc":"Hashes, magic bytes, embedded URLs from a local file."},
 "hash_id":  {"name":"Hash Identify","inputs":["hash"],"risk":"passive","fn":mod_hash_id,
              "desc":"Identify likely hash algorithm by format."},
 "wallet_id":{"name":"Wallet Identify","inputs":["wallet"],"risk":"passive","fn":mod_wallet_id,
              "desc":"Identify chain by wallet address format."},
 "image":    {"name":"Reverse Image + Face + Geo","inputs":["image","url","file"],"risk":"passive","fn":mod_image,
              "desc":"Top-10 reverse image & facial lookup pivots, EXIF/GPS metadata extraction, geolocation service links."},
 "voice":    {"name":"Reverse Voice / Audio Search","inputs":["audio","file"],"risk":"passive","fn":mod_voice,
              "desc":"Free reverse-audio pivots (AHA Music, AudioTag, Shazam, SoundHound, WhoSampled, WatZatSong, AudD), clip hashing, honest speaker-ID limits."},
}

# ---------------- enumeration recipes (presets) ----------------
RECIPES = [
 {'id':'username-footprint','name':'Username Footprint','style':'identity','target_types':['username'],'modules':['username'],'tools':['user-scanner', 'maigret', 'sherlock', 'whatsmyname'],'description':'Map every public account tied to one handle, then pivot on linked names and bios.','scenario':"Fictional scenario: a forum moderator 'vex_404' is accused of running a second account that leaks mod chats. You sweep the handle across platforms and find the same avatar and bio phrasing on three other services."},
 {'id':'email-surface','name':'Email Breach Surface','style':'identity','target_types':['email'],'modules':['email'],'tools':['user-scanner', 'holehe', 'h8mail'],'description':'Where an email is registered, what its domain exposes, and whether it surfaced in infostealer logs.','scenario':'Fictional scenario: a small label owner gets a convincing invoice scam from her own address. You check where that email is registered and whether it appeared in breach data before resetting everything.'},
 {'id':'domain-attack-surface','name':'Domain Attack Surface','style':'org','target_types':['domain'],'modules':['dns', 'rdap_domain', 'whois', 'tls', 'http_probe'],'tools':['amass', 'subfinder', 'dnsx', 'httpx', 'katana'],'description':'Full outside view of a domain: DNS, registration, certs, live hosts and subdomains.','scenario':'Fictional scenario: a venue collective asks what an attacker sees from the street. The recipe maps their forgotten staging subdomain and expired cert before anyone else finds them.'},
 {'id':'org-recon','name':'Organization Recon','style':'org','target_types':['domain', 'org'],'modules':['dns', 'rdap_domain', 'whois', 'http_probe'],'tools':['theharvester', 'spiderfoot', 'recon-ng', 'opencti'],'description':'People, emails, hosts and public footprint of an organization, assembled into one graph.','scenario':'Fictional scenario: a journalist verifies a shell-company claim about a property developer, building the org chart from public registrations and exposed staff emails.'},
 {'id':'ip-infrastructure','name':'IP Infrastructure','style':'network','target_types':['ip'],'modules':['reverse_dns', 'rdap_ip'],'tools':['internetdb', 'nmap'],'description':'Who owns an IP, what hostname points back, and what services it exposes.','scenario':'Fictional scenario: a game server keeps getting hit from one address at 3am. You identify the hosting provider and abuse contact to send a report that actually lands.'},
 {'id':'image-provenance','name':'Image Provenance','style':'media','target_types':['image', 'url'],'modules':['image'],'tools':['google-lens', 'yandex-images', 'bing-visual-search', 'tineye'],'description':'Find where an image came from, earliest appearance, and every copy in circulation.','scenario':"Fictional scenario: a 'leaked' protest photo is going viral. TinEye shows it first appeared in 2019 in another country — the recipe kills the story in one pass."},
 {'id':'face-lookup','name':'Reverse Face Lookup (lawful)','style':'identity','target_types':['image'],'modules':['image'],'tools':['pimeyes', 'facecheck-id', 'search4faces', 'lenso-ai'],'description':'Candidate matches for a face across public web images. Lawful basis required; matches are leads, not ID.','scenario':'Fictional scenario: a scammer uses a stolen headshot to run fake rental listings. The victim uses face lookup to find every listing using her photo and reports them.'},
 {'id':'photo-geolocation','name':'Photo Geolocation','style':'geo','target_types':['image'],'modules':['image'],'tools':['suncalc', 'peakvisor', 'mapillary', 'google-earth', 'sentinel-hub'],'description':'EXIF/GPS first, then terrain, street-view and satellite comparison to pin where a photo was taken.','scenario':'Fictional scenario: an abandoned warehouse photo with a distinctive ridgeline is the only clue in a urbex forum dispute. Peak matching puts it within one valley.'},
 {'id':'chronolocation','name':'Chronolocation / Shadow Check','style':'geo','target_types':['image'],'modules':['image'],'tools':['suncalc', 'google-earth'],'description':'Test when a photo was taken using shadow direction, sun position and timestamps.','scenario':'Fictional scenario: a suspect claims a photo was taken at noon; the shadows say 5pm. SunCalc turns that hunch into a checkable timeline.'},
 {'id':'social-cluster','name':'Social Account Cluster','style':'social','target_types':['username'],'modules':['username'],'tools':['maigret', 'instaloader', 'yt-dlp', 'gallery-dl', 'ghunt'],'description':"Cluster one person's public accounts and archive their public media before it changes.",'scenario':"Fictional scenario: a band's old MySpace-era handle resurfaces selling fake merch. You cluster the accounts and archive the posts for the takedown report."},
 {'id':'darkweb-mention','name':'Dark Web Mention Hunt','style':'darkweb','target_types':['domain', 'email', 'username'],'modules':['dns'],'tools':['ahmia', 'onionscan', 'spiderfoot'],'description':'Check whether a name, domain or email is being mentioned in dark-web indexes.','scenario':'Fictional scenario: a clinic director hears patient data is for sale. The recipe checks dark-web search indexes for the clinic domain before engaging incident response.'},
 {'id':'crypto-trail','name':'Crypto Wallet Trail','style':'crypto','target_types':['wallet'],'modules':['wallet_id'],'tools':['graphsense'],'description':'Identify the chain and trace public wallet flows with graph analytics.','scenario':'Fictional scenario: a charity wallet receives a large anonymous donation then forwards it in slices. The trail shows whether it lands at an exchange or a mixer.'},
 {'id':'phone-surface','name':'Phone Number Surface','style':'identity','target_types':['phone'],'modules':[],'tools':['phoneinfoga', 'ignorant'],'description':'Carrier/format intel and which services a number is registered with — without sending a single SMS.','scenario':'Fictional scenario: repeated silent calls from one number. The recipe identifies the carrier and linked accounts so the report to the provider is specific.'},
 {'id':'person-footprint','name':'Person Public Footprint','style':'identity','target_types':['person', 'username'],'modules':['people','username'],'tools':['maigret', 'user-scanner', 'sherlock'],'description':"Assemble a person's public footprint from handles they use openly. Public sources only.",'scenario':'Fictional scenario: a podcast guest claims a decade of credits under one handle. The footprint check confirms the accounts are really theirs before recording.'},
 {'id':'exec-exposure','name':'Executive Exposure Audit','style':'org','target_types':['email', 'domain'],'modules':['email', 'dns', 'http_probe'],'tools':['holehe', 'h8mail', 'theharvester', 'spiderfoot'],'description':'How exposed leadership emails and domains are to phishing and account takeover.','scenario':"Fictional scenario: a CFO's email is registered on 40 services with an old password pattern. The audit becomes the board's two-factor mandate."},
 {'id':'lookalike-domain','name':'Lookalike / Phishing Domain Hunt','style':'org','target_types':['domain'],'modules':['dns', 'rdap_domain', 'http_probe'],'tools':['subfinder', 'dnsx', 'httpx', 'nuclei'],'description':'Find typosquat and lookalike domains impersonating a brand, and whether they are live.','scenario':"Fictional scenario: fans are buying fake tickets from a site one letter off the venue's domain. The recipe finds the lookalikes and their registrar for takedown."},
 {'id':'subdomain-takeover','name':'Subdomain Takeover Hunt','style':'redteam','target_types':['domain'],'modules':['dns', 'tls', 'http_probe', 'subdomains'],'tools':['subfinder', 'dnsx', 'httpx', 'nuclei'],'description':'Dangling subdomains pointing at unclaimed services. Authorization required for active steps.','scenario':'Fictional scenario: in an authorized assessment, a forgotten marketing subdomain points at a deleted cloud bucket — claimable by anyone. You prove it and get it killed.'},
 {'id':'webapp-sweep','name':'Web App Vuln Sweep (authorized)','style':'redteam','target_types':['url', 'domain'],'modules':['http_probe', 'tls', 'port_scan'],'tools':['nuclei', 'zap', 'ffuf', 'sqlmap', 'katana'],'description':'Template-based vuln scan, crawling and fuzzing of a web app you are authorized to test.','scenario':"Fictional scenario: a co-op's booking site gets a pre-launch sweep; Nuclei flags an exposed admin panel the devs thought was internal."},
 {'id':'ad-recon','name':'Active Directory Recon (authorized)','style':'redteam','target_types':['domain', 'host'],'modules':['dns', 'port_scan', 'banner'],'tools':['bloodhound-ce', 'netexec', 'impacket', 'responder'],'description':'Map AD attack paths in a lab or authorized engagement: graph first, credentials never guessed.','scenario':'Fictional scenario: a hospital IT team runs BloodHound in their own domain and finds a helpdesk account with a path to Domain Admin through three forgotten ACLs.'},
 {'id':'c2-lab','name':'C2 Lab Setup (authorized)','style':'redteam','target_types':['host'],'modules':[],'tools':['sliver', 'mythic', 'caldera', 'atomic-red-team'],'description':'Stand up open-source C2/adversary emulation in an isolated lab for detection testing.','scenario':'Fictional scenario: a blue team wants to know if their EDR sees Sliver beacons. The lab recipe gives them a controlled implant and Atomic tests to measure against.'},
 {'id':'disk-triage','name':'Forensic Disk Triage','style':'forensics','target_types':['file'],'modules':['file'],'tools':['autopsy', 'sleuthkit', 'velociraptor', 'osquery'],'description':'First-pass disk image triage: partitions, deleted files, timeline, hashes, chain of custody.','scenario':'Fictional scenario: a donated laptop might hold a missing archive. Triage images it read-only, hashes everything, and lists deleted files before anyone boots it.'},
 {'id':'mobile-triage','name':'Mobile Device Triage','style':'forensics','target_types':['file'],'modules':['file'],'tools':['aleapp', 'ileapp', 'mvt'],'description':'Parse Android/iOS extractions and check for spyware indicators.','scenario':"Fictional scenario: a reporter's phone behaves strangely after a border crossing. MVT checks for known spyware traces before she trusts it again."},
 {'id':'soc-hunt','name':'Network SOC Hunt','style':'soc','target_types':['ip', 'domain'],'modules':['reverse_dns', 'rdap_ip'],'tools':['zeek', 'suricata', 'arkime', 'wazuh', 'shuffle'],'description':'Hunt suspicious traffic with Zeek/Suricata telemetry, packet search and SIEM correlation.','scenario':'Fictional scenario: a library network shows nightly beaconing from one workstation. Zeek logs and Arkime packets identify the destination and the process to isolate.'},
 {'id':'threat-intel','name':'Threat Intel Enrichment','style':'intel','target_types':['domain', 'ip', 'hash'],'modules':['dns', 'rdap_ip', 'hash_id'],'tools':['opencti', 'misp', 'intelowl', 'thehive'],'description':'Enrich indicators with intel platforms and case management: known-bad, campaigns, related IOCs.','scenario':'Fictional scenario: a phishing email lands at a union office. Enrichment ties its domain to a known campaign and three other locals who got the same lure.'},
 {'id':'source-verification','name':'Source Verification','style':'journalism','target_types':['image', 'url', 'username'],'modules':['image', 'username', 'http_probe'],'tools':['tineye', 'google-lens', 'wayback-cdx', 'archive-today', 'maigret'],'description':"Verify a source's media and identity claims: provenance, archives, account history.",'scenario':'Fictional scenario: an anonymous tipster sends a dramatic video. Archive checks show it is real but two years old — the story becomes about the recycling, not the event.'},
 {'id':'voice-provenance','name':'Reverse Voice / Audio Provenance','style':'media','target_types':['audio','file'],'modules':['voice','file'],'tools':['aha-music','audiotag','shazam','soundhound','whosampled','pyannote-audio'],'description':'Identify a voice clip or song fragment with every free reverse-audio service, hash the clip, and learn the honest limits of speaker identification.','scenario':'Fictional scenario: a voicemail clip with music behind the caller is the only lead. AHA Music IDs the track, AudioTag confirms it, and the venue in the lyrics narrows the search.'},
 {'id':'loud-mode','name':'🚨 LOUD MODE (easter egg)','style':'self-test','target_types':['username','email'],'modules':[],'tools':[],'description':'Maximum-volume self-test: submit YOUR OWN username/email and get the full simulated notification storm — klaxon, flashing banner, fake alert feed — showing what a loud enumeration would have generated. Nothing is actually sent to anyone.','scenario':'Fictional scenario: you test your own handle, the klaxon goes off, twelve simulated alerts scroll past, and the report card tells you whether your account alerting would have caught a real investigation.'},
]
# Verbose per-recipe instructions (v1.1.7): how to properly utilize each
# recipe. Every recipe MUST have all seven sections; tests enforce this.
# Grounded in RECIPES/NATIVE above and catalog.json (risk, inputs, outputs,
# api_key_note, command_template presence). Console/web/service tools have
# no command_template and never auto-run: their card shows launch/pivot
# instructions to follow manually after ENUMERATE.
RECIPE_INSTRUCTIONS = {
 'username-footprint': {
  'when': "Use when you have ONE handle and want every public account tied to it — checking whether a handle is reused across platforms, or finding where a known alias also lives. Not for real names: use Person Public Footprint for those.",
  'before': "Nothing to install for the built-in Username Sweep. The four catalog tools (User-Scanner, Maigret, Sherlock, WhatsMyName) run only if installed (Doctor tab) and 'also run installed catalog tools' is ticked; none needs an API key. Public sources only — a hit means a public profile exists, nothing more.",
  'target': "The bare handle, no @, no URL, no spaces. Example: vex_404",
  'steps': ["Pick this recipe in the dropdown and read its card.", "Select or create the case below so results file into cases.db + evidence_packs/.", "Type the bare handle in the target box and press ENUMERATE.", "Watch the live log: Username Sweep runs first, then each installed catalog tool in the order listed on the card.", "Open each result pack in Workspace and follow the profile links to verify hits by eye."],
  'output': "Account URLs, profile fields, linked handles/emails, filed per tool in the results area and as evidence packs in Workspace.",
  'read': "Treat every hit as a LEAD, not proof of the same person. Confirm with matching avatar, bio phrasing, linked identifiers, and posting history. A handle existing on a site does not mean your subject owns it — common handles collide constantly.",
  'fix': "Zero hits usually means the handle has underscores/dots you omitted, or tools aren't installed (check Doctor). Rate-limit errors: wait and re-run a single tool from the tool picker instead of the whole recipe."},
 'email-surface': {
  'when': "Use when you have an email address and need to know where it is registered, what its domain exposes, and whether it surfaced in breach/infostealer data — e.g. after a phishing attempt or before a password-reset sweep.",
  'before': "Built-in Email Surface needs nothing and sends no mail. User-Scanner and Holehe need no API key; h8mail works without keys but optional API keys unlock more breach sources (see its card). Catalog tools run only if installed + the tools checkbox is ticked.",
  'target': "The full address, exactly as written. Example: jane@example.com",
  'steps': ["Pick this recipe, select/create the case.", "Type the full email in the target box, press ENUMERATE.", "Email Surface runs first (MX/TXT records + Gravatar existence), then installed catalog tools in card order.", "Read registered-sites and breach results in the packs; note partial recovery hints Holehe returns.", "Pivot: run Username Footprint on any linked handle the results expose."],
  'output': "Domain mail records, registered sites, partial recovery hints, breach names and exposed fields, in results + evidence packs.",
  'read': "A registration hit means the address was used to sign up there — it does not prove current control. Breach presence means rotate that password everywhere it was reused and enable 2FA; absence proves nothing, breach corpora are incomplete.",
  'fix': "No results on a real address often means the tools aren't installed (Doctor) or h8mail has no breach sources configured. Typo'd domain = empty MX section; recheck spelling."},
 'domain-attack-surface': {
  'when': "Use for the full outside view of a domain you own or are assessing: DNS, registration, certificates, live hosts, subdomains. The starting recipe for any domain work.",
  'before': "Built-ins (DNS, RDAP, WHOIS, TLS, HTTP Probe) need nothing; HTTP Probe and TLS touch the target once each — that is active, so have a legitimate reason. Amass/Subfinder optional API keys improve coverage; dnsx/httpx/katana need none. Catalog tools run only if installed + checkbox ticked.",
  'target': "Bare domain, no scheme, no path, no www needed. Example: example.com",
  'steps': ["Pick recipe, select/create case.", "Type the bare domain, press ENUMERATE.", "Built-ins run in order: DNS → RDAP → WHOIS → TLS → HTTP Probe. Note every SAN hostname on the cert — free subdomain intel.", "Installed catalog tools follow in card order (Amass, Subfinder, dnsx, httpx, Katana): subdomain discovery, resolution, live-host probing, crawling.", "Collect live hosts from httpx results; pivot each interesting host into IP Infrastructure or Web App Vuln Sweep (authorized only)."],
  'output': "IPs/aliases, registrar + dates, cert issuer/expiry/SANs, HTTP status/title/headers, subdomains, live hosts, endpoints — results + packs.",
  'read': "Forgotten staging/dev subdomains and expired certs are the usual findings. A subdomain resolving does not mean it is maintained — check HTTP title and cert age. Katana endpoints are attack surface inventory, not vulnerabilities.",
  'fix': "Empty subdomain lists = tools not installed or no provider keys; check Doctor first. WHOIS/RDAP gaps are normal for privacy-protected domains."},
 'org-recon': {
  'when': "Use to assemble an organization's public footprint — people, emails, hosts — into one graph, e.g. verifying a company claim or scoping an authorized assessment.",
  'before': "Built-ins need nothing (HTTP Probe touches the site once). theHarvester: some sources need API keys. SpiderFoot/Recon-ng: many modules need free/paid keys entered in their own config; core modules work without. OpenCTI is a console/service tool — it does NOT auto-run; launch it from its card instructions and query it manually. Catalog CLI tools run only if installed + checkbox ticked.",
  'target': "The organization's domain works best; org name also accepted. Example: example.com",
  'steps': ["Pick recipe, select/create case — the graph builds in Workspace.", "Type the domain, press ENUMERATE.", "Built-ins run DNS → RDAP → WHOIS → HTTP Probe, then installed CLI tools (theHarvester, SpiderFoot, Recon-ng).", "Launch OpenCTI manually from its card if you run it, and search the domain there.", "Review the entity graph: emails, hosts, names become nodes you can pivot from."],
  'output': "Emails, hosts, names, entities + relationships, raw module data; graph nodes in Workspace, packs per tool.",
  'read': "Harvested emails show naming patterns (first.last@) — useful for exposure audits, and exactly why they must be handled as sensitive. Stale data is common: verify a person still works there before drawing conclusions.",
  'fix': "Thin results usually = missing API keys in theHarvester/Recon-ng/SpiderFoot modules, not absence of footprint. Check Doctor for installs before re-running."},
 'ip-infrastructure': {
  'when': "Use when you have an IP address — from logs, a scan, a suspicious connection — and need who owns it, what hostname points back, and what it exposes, e.g. to file an abuse report that lands.",
  'before': "Built-ins (Reverse DNS, RDAP IP) are passive and need nothing. InternetDB is a web lookup — it does NOT auto-run; follow its card/pivot link manually, no key needed. Nmap is active scanning: only scan IPs you own or are authorized to test; it runs only if installed + checkbox ticked.",
  'target': "One IPv4/IPv6 address, no port, no CIDR. Example: 8.8.8.8",
  'steps': ["Pick recipe, select/create case.", "Type the IP, press ENUMERATE.", "Reverse DNS (PTR) and RDAP IP (owner org, allocation, abuse contacts) run first.", "Open the InternetDB pivot from the card for passive ports/hostnames/CVEs without touching the host.", "Only with authorization: let installed Nmap run, or run it alone from the tool picker.", "Send reports to the RDAP abuse contact with timestamps and log excerpts."],
  'output': "PTR hostname, owner org + abuse contacts; manually: InternetDB ports/CPEs/CVEs; authorized Nmap: open ports/services.",
  'read': "Hosting-provider ownership means the IP is rented infrastructure, not a person. Shared/CDN IPs host many unrelated sites — do not attribute one tenant's traffic to another. CVE IDs from InternetDB are banner-based guesses until verified.",
  'fix': "No PTR is normal. RDAP gaps happen for some allocations — try the domain recipes on any hostname you do find."},
 'image-provenance': {
  'when': "Use to find where an image came from: earliest appearance and every copy in circulation — verifying a viral photo, a 'leaked' screenshot, or stolen artwork.",
  'before': "Built-in image module extracts EXIF/GPS and builds reverse-image/face/geo pivot links; it needs nothing. Google Lens, Yandex Images, Bing Visual Search and TinEye are web services — they do NOT auto-run; you open each pivot link from the results and compare manually. No API keys.",
  'target': "An image URL, or drag & drop / click the drop zone to upload the file (stays local in uploads/). Example: https://example.com/photo.jpg",
  'steps': ["Pick recipe, select/create case.", "Drop the image file on the drop zone, or paste its URL in the target box.", "Press ENUMERATE: EXIF/GPS extraction + pivot links are generated.", "Open each reverse-image pivot (Lens, Yandex, Bing, TinEye) and record earliest dated appearance per service.", "Compare crops/context across copies; the earliest credible source usually settles provenance."],
  'output': "EXIF/GPS metadata if present, similar images, matching copies, earliest appearance, source pages — via results links + your manual checks.",
  'read': "Earliest indexed appearance is not proof of origin, but a copy predating the claimed event kills the claim. Stripped EXIF is normal for social-media copies — absence of GPS means nothing. Similar ≠ same: check details, not thumbnails.",
  'fix': "No matches often means the image is cropped/flipped/filtered; try the least-edited version you have. Upload failures: use a common format (jpg/png) and a smaller file."},
 'face-lookup': {
  'when': "Use ONLY with a lawful basis — e.g. finding every fake listing using your own stolen headshot, or verifying a public figure claim. Candidate matches for a face across public web images.",
  'before': "Lawful basis required; matches are leads, never identification. Built-in image module builds the pivots. PimEyes, FaceCheck.ID, Search4Faces and Lenso.ai are web services — they do NOT auto-run; open each pivot manually, some need their own account/payment. Do not use this to identify private people.",
  'target': "A clear face image: drag & drop the file, or its URL. Example: path/to/headshot.jpg via the drop zone.",
  'steps': ["Confirm your lawful basis first; note it in the case.", "Pick recipe, select/create case, drop the image, press ENUMERATE.", "Review EXIF and pivot links from the built-in module.", "Open each face-search pivot manually and record candidate matches + source pages.", "Verify every candidate by context (name, location, other photos) before acting; report impersonation to the hosting platform."],
  'output': "Face match candidates, confidence scores (FaceCheck.ID), source counts/pages — from the manual pivot services.",
  'read': "A high confidence score is still a candidate, not an ID. Lookalikes, relatives and AI-generated faces produce convincing false matches. Never confront or accuse based on a match alone.",
  'fix': "No matches: try a sharper, front-facing, uncropped image. Paywalled results are the services' own limits — the suite cannot unlock them."},
 'photo-geolocation': {
  'when': "Use to pin where a photo was taken: EXIF/GPS first, then terrain, street-view and satellite comparison against visible landmarks.",
  'before': "Built-in image module extracts EXIF/GPS and builds geo pivots; needs nothing. SunCalc, PeakVisor, Mapillary, Google Earth and Sentinel Hub are web tools — they do NOT auto-run; you drive each from the pivot links. No API keys for basic use.",
  'target': "The photo file via drag & drop, or its URL. Example: drop warehouse.jpg on the drop zone.",
  'steps': ["Pick recipe, select/create case, drop the photo, press ENUMERATE.", "Check EXIF/GPS first — if coordinates exist, verify them against visible landmarks before trusting them.", "List fixed features: ridgelines, signs, road markings, vegetation, architecture, language.", "Compare against PeakVisor terrain, Mapillary street-level photos, Google Earth/Sentinel satellite + historical imagery.", "Narrow to a candidate spot, then confirm with a second independent feature (shadow direction via Chronolocation)."],
  'output': "EXIF/GPS if present; manually: peak names, street-level photos with dates, satellite/historical imagery for comparison.",
  'read': "One matching feature is a hypothesis; two independent features agreeing is a location. GPS in EXIF can be spoofed or stale — landmarks outrank metadata. Historical imagery dates matter: buildings change.",
  'fix': "No EXIF and generic scenery may only narrow to a region — say so honestly. Try reverse image (Image Provenance) to find the original post and its context."},
 'chronolocation': {
  'when': "Use to test WHEN a photo was taken — shadow direction, sun position and timestamps against a claimed time.",
  'before': "Built-in image module gives EXIF timestamps + pivots. SunCalc and Google Earth are web tools — they do NOT auto-run; you set location/date in SunCalc manually. You need a known or hypothesized location for shadow math to mean anything; pair with Photo Geolocation if unknown.",
  'target': "The photo file via drag & drop, or its URL. Example: drop scene.jpg on the drop zone.",
  'steps': ["Pick recipe, select/create case, drop the photo, press ENUMERATE.", "Record EXIF timestamp + timezone offset if present; treat as a claim, not truth.", "Identify shadow-casting objects and their direction relative to a known landmark orientation.", "In SunCalc, set the location and claimed date; compare sun azimuth/shadow direction at the claimed time vs the photo.", "Check Google Earth historical imagery/shadow simulation for the same spot; report a time RANGE, not a minute."],
  'output': "EXIF time claims; manually: sun azimuth, shadow direction, golden-hour times for candidate date/location.",
  'read': "Shadows constrain time-of-day and season together — a match at one date may also match another. Overcast photos have no usable shadows. EXIF clocks are often wrong by timezone or never set.",
  'fix': "No shadows/no location = inconclusive; get location first via Photo Geolocation. Recheck hemisphere: shadow logic flips south of the equator."},
 'social-cluster': {
  'when': "Use to cluster one person's public accounts around a handle and archive their public media before it changes — e.g. documenting fake-merch or impersonation accounts for a takedown.",
  'before': "Built-in Username Sweep needs nothing. Maigret/Instaloader/yt-dlp/gallery-dl/GHunt need no API keys and run only if installed + checkbox ticked. Archiving downloads public media to your disk — check you have space and a legitimate purpose; respect platform terms and copyright.",
  'target': "The bare handle, no @. Example: vex_404 — for yt-dlp/gallery-dl pivots you will later feed specific profile/post URLs to those tools individually.",
  'steps': ["Pick recipe, select/create case.", "Type the handle, press ENUMERATE: Username Sweep first, then installed tools in card order.", "Verify clustered accounts by avatar/bio/links before treating them as one person.", "Archive priority public media promptly (posts get deleted); note capture dates in the case.", "File takedown/report with archived evidence packs, not just live links."],
  'output': "Account URLs, profile fields, linked identifiers; downloaded posts/media + metadata from archiving tools.",
  'read': "GHunt takes email/person inputs, so it may return little from a bare handle — run it alone later if an email surfaces. Follower lists and metadata are snapshots; timestamp everything. Private accounts are out of scope: public only.",
  'fix': "Download failures are usually rate limits or login walls; update the tool via the installer and retry the single tool. Empty cluster = handle spelling or tools not installed (Doctor)."},
 'darkweb-mention': {
  'when': "Use to check whether a domain, email or username is being mentioned in dark-web indexes — e.g. after hearing data may be for sale, before engaging incident response.",
  'before': "Built-in DNS module needs nothing. Ahmia is a web search — it does NOT auto-run; open its pivot manually. OnionScan is active probing of onion services: only scan services you are authorized to test. SpiderFoot optional API keys expand modules. CLI tools run only if installed + checkbox ticked.",
  'target': "Domain, email or username — one at a time. Example: example.com",
  'steps': ["Pick recipe, select/create case.", "Type the domain/email/username, press ENUMERATE.", "DNS context runs first, then installed CLI tools (OnionScan, SpiderFoot) in card order.", "Search Ahmia manually from the pivot for the exact string, then variants (with/without TLD, common misspellings).", "Record hits with dates/screenshots into the case; do not buy, download or engage with sellers."],
  'output': "Onion search results, leak findings/fingerprints (authorized OnionScan), SpiderFoot entities — results + packs.",
  'read': "A mention is not proof of a breach — scammers resell old/fake data constantly. No mention proves nothing: indexes cover a fraction of onion services. Treat any 'sample' data as toxic: verify via your own logs, not by downloading it.",
  'fix': "No Ahmia hits: try shorter strings and variants. SpiderFoot thin results = missing module API keys. Never visit onion links from your everyday browser profile."},
 'crypto-trail': {
  'when': "Use to identify which chain a wallet address belongs to and trace its public flows with graph analytics — following donations, payments or stolen funds on public ledgers.",
  'before': "Built-in Wallet Identify needs nothing and works offline from address format. GraphSense is a console/service tool — it does NOT auto-run; launch it from its card instructions and load the address there. No API key per catalog. Public ledger data only.",
  'target': "The full wallet address, exact case. Example: 0x followed by 40 hex characters, or a bc1... Bitcoin address.",
  'steps': ["Pick recipe, select/create case.", "Paste the address, press ENUMERATE: chain identification runs.", "Launch GraphSense from its card, load the address, expand counterparties hop by hop.", "Label known endpoints (exchanges, mixers, services) and record tx hashes for every claim.", "Export/screenshot the graph into the evidence pack with dates."],
  'output': "Chain identification; manually in GraphSense: transaction graph, clusters, flows.",
  'read': "Clustering is heuristic — a cluster is not a person. Funds reaching an exchange is an investigative lead for legal process, not an identity. Change addresses and peel chains make naive following misleading; verify amounts/fees per hop.",
  'fix': "Unidentified format = check for truncated copy/paste or a chain the identifier doesn't cover. GraphSense not installed: Doctor/installer, or use the card's launch note."},
 'phone-surface': {
  'when': "Use to get carrier/format intel on a phone number and see which services it is registered with — without sending a single SMS — e.g. documenting repeated silent calls.",
  'before': "No built-in modules in this recipe. PhoneInfoga optional API keys enable some lookup providers; Ignorant needs none. Both run only if installed + checkbox ticked. Registration checks query public endpoints; do not use results to harass or SIM-swap — that is a crime.",
  'target': "Full number with country code. Example: +1-555-0100",
  'steps': ["Pick recipe, select/create case.", "Type the number with country code, press ENUMERATE.", "PhoneInfoga runs first (carrier, line type, search links), then Ignorant (registered platforms).", "Follow PhoneInfoga search links manually for public mentions of the number.", "Report abuse to the identified carrier with call timestamps from your own logs."],
  'output': "Carrier, line type, search links, registered platforms — results + packs.",
  'read': "Carrier data lags number porting — the current carrier may differ. A platform registration means the number was used there once, not who holds it now. VoIP line type explains a lot of spam patterns.",
  'fix': "No carrier result: recheck country code/format. Tools missing: Doctor. Provider-key warnings in PhoneInfoga are optional features, not failures."},
 'person-footprint': {
  'when': "Use to assemble a person's PUBLIC footprint from a name and the handles they use openly — verifying a guest's claimed credits, vetting a public-facing collaborator. Public sources only.",
  'before': "Built-ins: People Search (active — it queries many public doors) then Username Sweep. Maigret/User-Scanner/Sherlock need no API keys, run only if installed + checkbox ticked. Have a legitimate purpose; do not build dossiers on private people, and never publish home addresses/personal data you may encounter.",
  'target': "Full name works best; a known handle also works. Example: Jane Doe",
  'steps': ["Pick recipe, select/create case; note your purpose in the case.", "Type the name, press ENUMERATE: People Search doors first, then Username Sweep on derived variations, then installed tools.", "Separate same-name strangers ruthlessly: match on city, employer, photo, linked handles.", "Verify each claimed account by its own bio/links before adding it to the footprint.", "Record sources per fact in evidence packs; mark unverified items as leads."],
  'output': "People-search door links/results, username-variation hits, account URLs, linked identifiers — results, graph, packs.",
  'read': "People-search aggregators mix multiple same-name people into one profile — assume contamination until proven otherwise. Court/records hits need jurisdiction + DOB-level confirmation before attributing. Absence of footprint is also a finding; report it plainly.",
  'fix': "Overwhelming same-name noise: add a known handle instead and use Username Footprint. Thin results: try name variations (middle initial, maiden/professional names) as separate runs."},
 'exec-exposure': {
  'when': "Use to audit how exposed leadership emails and the org domain are to phishing/account takeover — the evidence pack behind a 2FA mandate.",
  'before': "Run it on your own org or with written authorization. Built-ins: Email Surface, DNS, HTTP Probe (touches the site once). Holehe needs no API key; h8mail optional API keys unlock more breach sources; theHarvester some sources need API keys; SpiderFoot optional module API keys. CLI tools run only if installed + checkbox ticked.",
  'target': "One executive email, or the org domain. Example: jane@example.com — repeat per executive; domain run first for the overall picture.",
  'steps': ["Record authorization/scope in the case (below the target box) before auditing people.", "Pick recipe, select case, type domain first, ENUMERATE; then repeat per executive email.", "Built-ins run Email → DNS → HTTP Probe, then installed tools in card order.", "Score exposure: registered services, breach presence, harvested naming pattern, domain mail protections (MX/TXT).", "Deliver findings as fixes: 2FA, password rotation, alias addresses, DMARC/SPF/DKIM gaps."],
  'output': "Registered sites, breach names/fields, harvested emails/hosts, SpiderFoot entities, domain records — results + packs.",
  'read': "Registration on many services + any breach hit = assume credential-stuffing risk. Partial recovery hints show what an attacker sees on 'forgot password' screens. Do not test passwords or attempt logins — exposure audit is observation only.",
  'fix': "No breach data without h8mail keys is a coverage gap, not a clean bill. Harvester thin: add its source API keys. Re-run after remediation to prove improvement."},
 'lookalike-domain': {
  'when': "Use to find typosquat/lookalike domains impersonating a brand and whether they are live — fake ticket shops, phishing clones, brand abuse.",
  'before': "Built-ins: DNS, RDAP, HTTP Probe (touches each probed host once). Subfinder optional provider API keys improve coverage; dnsx/httpx/nuclei need no API key. CLI tools run only if installed + checkbox ticked. Only probe lookalikes passively — do not submit forms or credentials to suspected phishing sites.",
  'target': "Your real bare domain. Example: example.com — the recipe hunts variants around it.",
  'steps': ["Pick recipe, select/create case.", "Type the real domain, press ENUMERATE.", "Built-ins establish the genuine baseline (DNS/RDAP/HTTP), then Subfinder/dnsx/httpx enumerate and probe related hosts, Nuclei checks findings.", "Manually generate/check obvious typosquats (missing letter, swapped letters, hyphen, other TLDs) via RDAP lookups.", "For live impersonators: record registrar/host from RDAP, screenshot, file registrar/hosting abuse + safe-browsing reports."],
  'output': "Baseline records, subdomains, resolved/live hosts with titles, Nuclei findings; registrar data for takedown.",
  'read': "A registered lookalike that doesn't resolve is dormant, not harmless — monitor it. Live + cloned branding + credential form = active phishing; prioritize takedown. Legitimate resellers/fan sites exist: verify before accusing.",
  'fix': "Few candidates found means enumeration coverage, not safety: add Subfinder provider API keys and hand-check typosquat variants. Nuclei findings need manual confirmation before reporting."},
 'subdomain-takeover': {
  'when': "AUTHORIZED ASSESSMENTS ONLY. Use to find dangling subdomains pointing at unclaimed third-party services (deleted buckets/apps) that someone else could claim.",
  'before': "Authorization required: record scope + attestation in the selected case first — the built-in Subdomain Enum module is offensive-gated and refuses without it, and 'include offensive' must be ticked. Subfinder optional API keys; dnsx/httpx/nuclei need no API key. CLI tools run only if installed + checkbox ticked. Never actually claim a dangling resource without explicit written permission to do so.",
  'target': "The in-scope bare domain only. Example: example.com",
  'steps': ["Record authorization + exact scope in the case; confirm the domain is in scope.", "Pick recipe (offensive checkbox auto-ticks), select the authorized case.", "Type the domain, press ENUMERATE: DNS → TLS → HTTP Probe → Subdomain Enum wordlist, then installed tools.", "For each subdomain: check CNAME target — dangling = CNAME to a service hostname that returns unclaimed/not-found fingerprints (httpx/Nuclei flag candidates).", "Report dangling records with evidence; fix is removing the DNS record or reclaiming the resource by the owner."],
  'output': "Subdomains, CNAME/resolution data, live-host fingerprints, Nuclei takeover-candidate findings — results + packs.",
  'read': "A Nuclei/httpx fingerprint is a candidate, not proof: confirm the CNAME chain and the service's unclaimed response manually. Some services prevent takeover by design. Severity depends on what the subdomain's cookies/trust allow.",
  'fix': "Offensive module refused = authorization not recorded in the SELECTED case, or scope doesn't cover the target. No candidates with wordlist only: add Subfinder API keys for passive sources."},
 'webapp-sweep': {
  'when': "AUTHORIZED TESTING ONLY. Template-based vulnerability scanning, crawling and fuzzing of a web app you own or are contracted to test, e.g. pre-launch.",
  'before': "Authorization required: record scope + attestation in the case first — built-in Port Scan is offensive-gated. 'Include offensive' must be ticked for offensive pieces. Nuclei/ZAP/ffuf/Katana need no API keys and run only if installed + checkbox ticked; sqlmap is offensive and console-driven — it does NOT auto-run here, launch it manually from its card only within scope. Expect noise in target logs; agree testing windows first.",
  'target': "The in-scope URL or domain. Example: https://example.com",
  'steps': ["Record authorization + scope (exact hosts/paths, window, exclusions) in the case.", "Pick recipe, select authorized case, type the URL, press ENUMERATE.", "Built-ins: HTTP Probe → TLS → Port Scan (common ports), then installed tools: Nuclei templates, ZAP, ffuf path fuzzing, Katana crawl, in card order.", "Triage findings by severity; manually verify each before reporting — templates false-positive.", "Re-scan after fixes and diff results in the evidence packs."],
  'output': "HTTP/TLS posture, open common ports, Nuclei findings + severity, ZAP alerts, discovered paths, crawled endpoints/forms/parameters.",
  'read': "Scanner severity is a starting rank, not risk: an exposed admin panel outranks a missing header. ffuf hits need status/length comparison against soft-404 behavior. Authenticated areas are untested unless you separately configure the tools — say so in reports.",
  'fix': "Tools silently absent = not installed (Doctor) or offensive toggle off. WAF blocking scans: coordinate allowlisting with the owner rather than evading. Port Scan refused = authorization missing in selected case."},
 'ad-recon': {
  'when': "AUTHORIZED LAB/ENGAGEMENT ONLY. Map Active Directory attack paths in your own domain or a contracted assessment: graph first, credentials never guessed.",
  'before': "Authorization required: record scope + attestation in the case; built-in Port Scan and Banner Grab are offensive-gated, 'include offensive' must be ticked. BloodHound CE, NetExec, Impacket and Responder are offensive console tools — they do NOT auto-run from ENUMERATE; launch each manually from its card inside the lab/engagement network only. Responder-style poisoning is disruptive: lab or explicitly authorized windows only, never production by default.",
  'target': "In-scope domain or host. Example: corp.local",
  'steps': ["Record authorization + scope; confirm you are on the lab/engagement network.", "Pick recipe, select authorized case, type domain/host, press ENUMERATE for built-ins: DNS → Port Scan → Banner Grab.", "Launch BloodHound CE from its card, collect with your authorized account, and analyze shortest paths to high-value groups.", "Use NetExec/Impacket manually only for the specific in-scope checks your rules of engagement allow; document every action.", "Report paths as fixable edges (ACLs, group memberships, delegation) with owners, then re-collect after remediation."],
  'output': "DNS/port/banner baseline; manually: BloodHound attack paths/principals/relationships, host/share enumeration results.",
  'read': "A graph path is potential, not compromise: each edge needs its preconditions checked. Helpdesk-to-DA paths through forgotten ACLs are the classic finding. Collection account privilege shapes what you can see — note it in the report.",
  'fix': "Built-ins refused = authorization not in selected case. Empty BloodHound graph = collection failed or wrong domain context; check the collector output before concluding 'no paths'. Console tools absent: installer/Doctor."},
 'c2-lab': {
  'when': "ISOLATED LAB ONLY. Stand up open-source C2/adversary-emulation (Sliver, Mythic, CALDERA, Atomic Red Team) to test whether your detections see known techniques.",
  'before': "Authorization + isolation required: record scope in the case, use a segmented lab network with no route to production or the internet except what the lab design explicitly allows. All four tools are offensive console/service tools — NONE auto-run from ENUMERATE; launch each manually from its card. Never deploy implants outside the lab or on systems you don't own.",
  'target': "The lab host identifier for your records. Example: lab-host-01 — the real work happens in each tool's own console.",
  'steps': ["Record authorization/scope; verify lab isolation (snapshots taken, egress blocked).", "Pick recipe and read every tool card's launch instructions before starting anything.", "Launch ONE framework at a time from its card (e.g. CALDERA or Sliver server in the lab).", "Run Atomic Red Team tests mapped to the techniques you want detections for; keep a timestamped action log.", "Compare blue-team telemetry/alerts against your action log; tear down implants and revert snapshots after."],
  'output': "Manually: C2 sessions/callbacks, operation reports, Atomic test execution results, detection-validation notes.",
  'read': "No alert ≠ no telemetry: check raw logs before declaring a detection gap. Lab success doesn't prove production coverage (different EDR policy, egress, identity). Measure time-to-detect per technique, not just yes/no.",
  'fix': "Callbacks failing in-lab is usually lab networking/firewall, by design — fix the lab segment, never punch holes to production. Tools missing: installer/Doctor; Docker-based ones need Docker running."},
 'disk-triage': {
  'when': "Use for first-pass forensic triage of a disk image or file: partitions, deleted files, timeline, hashes, chain of custody — before anyone boots the original media.",
  'before': "Work on a forensic IMAGE or copy, never the original; write-block originals. Built-in File Fingerprint needs nothing. Sleuth Kit/osquery run only if installed + checkbox ticked; Autopsy and Velociraptor are console/service tools — launch manually from their cards. No API keys. Document authorization/ownership and hash everything first.",
  'target': "Path to the image/file on this machine. Example: D:/images/laptop01.E01 or path/to/file",
  'steps': ["Record case, authorization/ownership, and source hashes before analysis.", "Pick recipe, select case, type the image/file path, press ENUMERATE.", "File Fingerprint runs (hashes, magic bytes, embedded URLs), then installed CLI tools (Sleuth Kit listings, osquery tables where applicable).", "Open Autopsy manually from its card for artifacts/timeline/keyword search on the image.", "Export timeline + artifact lists into evidence packs; keep original image untouched and re-verify hashes at the end."],
  'output': "Hashes, file type, embedded URLs; file listings incl. deleted files + metadata; manually: Autopsy artifacts/timeline/keyword hits.",
  'read': "Deleted ≠ unrecoverable and timestamps lie (clock skew, copying). A hash match proves identity of data, not who created it. Triage answers 'what's here and what's next', not final attribution.",
  'fix': "Unreadable image: verify format support in Sleuth Kit/Autopsy and that the path has no smart quotes. osquery against a file target returns little — it queries live hosts; run it on the host itself if authorized."},
 'mobile-triage': {
  'when': "Use to parse an Android/iOS extraction and check for spyware indicators — e.g. a phone behaving strangely after travel or a suspected compromise.",
  'before': "You need an existing extraction/backup file and the device owner's consent (or legal authority). Built-in File Fingerprint needs nothing. ALEAPP/iLEAPP/MVT need no API keys and run only if installed + checkbox ticked. Keep extractions encrypted at rest; they contain a person's whole life.",
  'target': "Path to the extraction/backup file. Example: path/to/extraction.zip",
  'steps': ["Record consent/authority and hash the extraction before parsing.", "Pick recipe, select case, type the file path, press ENUMERATE.", "File Fingerprint first, then ALEAPP (Android) / iLEAPP (iOS) artifact parsing and MVT IOC checks, in card order.", "Open the generated HTML reports; review app artifacts, messages, locations with the owner present where possible.", "For MVT hits: follow MVT guidance, preserve the device, and escalate to specialists before wiping anything."],
  'output': "Hashes/fingerprint; app artifacts, messages, locations, HTML reports; MVT IOC matches + artifact dumps.",
  'read': "MVT matches known indicators — a match is serious, no match is not proof of cleanliness. Artifact timestamps mix device/user timezones; normalize before building timelines. Missing app data often means encryption/backup settings, not deletion.",
  'fix': "Parser errors usually = wrong tool for platform (ALEAPP vs iLEAPP) or encrypted backup without password. MVT needs current IOC feeds; update via its own instructions before concluding."},
 'soc-hunt': {
  'when': "Use to hunt suspicious traffic in your own network telemetry: Zeek/Suricata logs, packet search, SIEM correlation around an IP/domain indicator.",
  'before': "You need telemetry to hunt in: Zeek/Suricata need pcaps or a monitored interface; Arkime/Wazuh are services you launch/query manually from their cards; Shuffle connected apps use their own API keys. Built-ins (Reverse DNS, RDAP IP) need nothing. CLI tools run only if installed + checkbox ticked. Only hunt networks you operate or are authorized to monitor.",
  'target': "The indicator IP or domain. Example: 8.8.8.8",
  'steps': ["Pick recipe, select/create case, type the indicator, press ENUMERATE for Reverse DNS + RDAP context.", "Search Zeek logs and Suricata alerts for the indicator across your retention window; note first/last seen and internal hosts.", "Pivot in Arkime to sessions/pcap for the exact flows; check Wazuh alerts/FIM on involved endpoints.", "Use Shuffle workflows manually to enrich/notify if configured.", "Scope: every internal host that touched the indicator, then contain per your IR process."],
  'output': "Owner/PTR context; protocol logs, alerts/EVE JSON, sessions + pcap retrieval, SIEM alerts, workflow runs.",
  'read': "Beaconing regularity and rare destinations outrank single alerts. CDN/shared IPs create false associations — hunt by hostname + SNI too. Absence in logs may mean retention gaps or encrypted DNS bypassing your sensors.",
  'fix': "No Zeek/Suricata data = sensors not feeding or wrong pcap path; verify with a known-good query first. Arkime/Wazuh unreachable: services not running — launch from their cards."},
 'threat-intel': {
  'when': "Use to enrich an indicator (domain/IP/hash) with intel platforms and case management: known-bad verdicts, campaigns, related IOCs.",
  'before': "Built-ins (DNS, RDAP IP, Hash Identify) need nothing. OpenCTI/MISP/IntelOwl/TheHive are services — they do NOT auto-run; launch/query each manually from its card. Feed/analyzer API keys: OpenCTI connectors and MISP feeds often need keys, most IntelOwl analyzers need their service keys, TheHive needs none.",
  'target': "One indicator: domain, IP or hash. Example: example.com or a 64-hex SHA-256.",
  'steps': ["Pick recipe, select/create case, type the indicator, press ENUMERATE for built-in context.", "Query IntelOwl analyzers for verdicts, OpenCTI/MISP for campaign/relationship context.", "Open/track the investigation in TheHive: observables, tasks, timeline.", "Record verdicts WITH source + date per platform; disagreements are information.", "Feed confirmed IOCs back to your blocking/detection stack."],
  'output': "DNS/RDAP/hash-type context; manually: analyzer verdicts, STIX objects/relationships, MISP events/correlations, TheHive case records.",
  'read': "A single vendor 'malicious' with no context is weak; corroboration + recency is strength. Hash verdicts say nothing about the domain that delivered it. Intel ages fast — note last-seen dates before blocking.",
  'fix': "Empty platform results usually = feeds/keys not configured, not 'clean'. Hash Identify only names the algorithm by format; it does not check reputation."},
 'source-verification': {
  'when': "Use to verify a source's media and identity claims: image provenance, archived versions, account history — before publishing or acting on a tip.",
  'before': "Built-ins: Image pivots/EXIF, Username Sweep, HTTP Probe (touches the site once). TinEye/Google Lens/Wayback CDX/archive.today are web tools — open pivots manually; Maigret runs only if installed + checkbox ticked. No API keys. Protect sources: verification must not expose them.",
  'target': "Image URL/file, page URL, or username — one claim at a time. Example: https://example.com/story or drop the image file.",
  'steps': ["Pick recipe, select/create case; write the exact claim being tested in the case notes.", "Submit the media/URL/handle and press ENUMERATE.", "Reverse-image pivots for earliest appearance; Wayback CDX + archive.today for page history and changes.", "Username Sweep + Maigret for the source handle's account history and consistency.", "Verdict per claim: confirmed / contradicted / unverifiable, each with dated evidence links."],
  'output': "EXIF, matching copies + earliest appearance, snapshot timestamps/archived URLs, account URLs/history — results + manual pivots.",
  'read': "Real media with a false caption is the common failure — verify context, date and place separately. Archive absence doesn't prove a page never existed. Account age/history inconsistencies matter more than follower counts.",
  'fix': "No archive snapshots: try URL variants (http/https, www, trailing paths) in Wayback manually. Reverse-image no-hits: least-edited version, per Image Provenance."},
 'voice-provenance': {
  'when': "Use to identify a voice clip or song fragment with free reverse-audio services, hash the clip, and understand the honest limits of speaker identification.",
  'before': "Built-ins: Reverse Voice pivots + File Fingerprint (clip hashing). AHA Music, AudioTag, Shazam, SoundHound, WhoSampled are web services — they do NOT auto-run; upload/play the clip to each manually. pyannote-audio is local/console and some pretrained models need a Hugging Face token (API key). No service here reliably identifies an unknown speaker — anyone claiming otherwise is selling something.",
  'target': "Audio file via drag & drop, or its path. Example: drop clip.wav on the drop zone.",
  'steps': ["Pick recipe, select/create case, drop the clip, press ENUMERATE.", "Record the clip hash from File Fingerprint so every later copy can be matched.", "Submit the clip to each reverse-audio pivot (AHA Music, AudioTag, Shazam, SoundHound, WhoSampled) and note candidates + confidence.", "Separate music ID from voice claims: identifying the background track is not identifying the speaker.", "Corroborate with context (venue, lyrics, timestamps) before drawing conclusions."],
  'output': "Clip hashes, pivot links; manually: song/sample identification candidates per service.",
  'read': "Multiple services agreeing on a track is strong; one service's guess is a lead. Speaker-ID from short/noisy clips is unreliable and easily spoofed by voice cloning — treat voice as weak evidence. Hash equality proves same file, not same event.",
  'fix': "No ID: try a longer/cleaner segment, remove silence, and try the section with music rather than speech. pyannote model errors usually = missing Hugging Face token for gated models."},
 'loud-mode': {
  'when': "Self-test easter egg ONLY: submit YOUR OWN username/email to see the simulated notification storm a loud enumeration would generate, and whether your account alerting would catch it.",
  'before': "Nothing to install, no modules or tools run, nothing is actually sent to anyone in the simulation. It makes loud sounds and flashing visuals — lower volume and skip it if flashing lights affect you. Only ever enter your own identifiers; the optional real-alert button sends only to your own configured webhook/email.",
  'target': "Your own username or email. Example: yourhandle",
  'steps': ["Pick LOUD MODE, type YOUR OWN username/email in the target box.", "Press ENUMERATE and confirm the self-test prompt.", "Watch the simulated alert feed; note which alerts your real accounts would/wouldn't have generated.", "Use MAKE IT STOP / Silence the klaxon to end it.", "Optional: send a REAL loud alert only to your own webhook/email to test your notification plumbing."],
  'output': "Simulated alert feed + report card on your alerting coverage; optional real alert to your own endpoint.",
  'read': "The lesson is defensive: if none of those simulated alerts would reach you in real life, enable login alerts/2FA on the accounts that matter. The simulation sends no resets and touches no accounts.",
  'fix': "No sound: browser audio needs a user gesture — click once and retry. Entered someone else's identifier by mistake: stop immediately; nothing was sent, but don't repeat it."},
}
for _r in RECIPES:
    _r["instructions"] = RECIPE_INSTRUCTIONS[_r["id"]]

def recipe_by_id(rid):
    return next((r for r in RECIPES if r['id']==rid), None)

# ---------------- execution ----------------
def store_result(case_id, tool_name, target, target_type, summary, raw, new_entities):
    if not case_id: return {"summary": summary, "raw": raw, "entities": new_entities}
    con = db()
    src = add_entity(con, case_id, target_type, target, source=tool_name)
    added = []
    for etype, value in new_entities:
        eid = add_entity(con, case_id, etype, value, source=tool_name)
        if eid and eid != src:
            add_edge(con, case_id, src, eid, "discovered_via_" + tool_name, tool_name)
            added.append({"type": etype, "value": value})
    ev = record_evidence(con, case_id, tool_name, target, summary, raw)
    pack = write_evidence_pack(case_id, ev, tool_name, target, summary, raw, added)
    con.execute("UPDATE evidence SET pack=? WHERE id=?", (str(pack), ev))
    con.commit(); con.close()
    return {"summary": summary, "raw": raw, "entities_added": added,
            "evidence_id": ev, "pack": str(pack.relative_to(BASE)) if pack.is_relative_to(BASE) else str(pack)}

def run_native(module_id, target, case_id=None, progress=None):
    mod = NATIVE.get(module_id)
    if not mod: raise ValueError(f"unknown native module {module_id}")
    if mod["risk"] == "offensive" and not has_authorization(case_id, target):
        raise PermissionError("offensive module requires a recorded authorization + scope in the case")
    fn = mod["fn"]
    try:
        summary, raw, ents = fn(target, progress) if "progress" in fn.__code__.co_varnames else fn(target)
    except TypeError:
        summary, raw, ents = fn(target)
    return store_result(case_id, "native:" + module_id, target, detect_type(target), summary, raw, ents)

def which_tool(binary):
    """PATH first, then the installer's tools/bin shims."""
    if not binary: return None
    found = shutil.which(binary)
    if found: return found
    for cand in (BASE / "tools" / "bin" / binary,
                 BASE / "tools" / "bin" / (binary + ".bat"),
                 BASE / "tools" / "bin" / (binary + ".exe")):
        if cand.exists(): return str(cand)
    return None

# ---------------- proxy list (refreshed on every launch) ----------------
# Public, frequently-updated proxy lists. Free public proxies are UNTRUSTED:
# never send credentials or sensitive case data through them.
PROXY_SOURCES = [
    ("http", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt"),
    ("socks5", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt"),
    ("socks4", "https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt"),
    ("http", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/http.txt"),
    ("socks5", "https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/socks5.txt"),
]
PROXY_DIR = BASE / "tools" / "proxy"
_PROXY_RE = re.compile(r"^(?:(\w+)://)?(\d{1,3}(?:\.\d{1,3}){3}):(\d{2,5})$")

def _fetch_proxy_source(scheme, url, timeout=15):
    req = urllib.request.Request(url, headers={"User-Agent": "DayRuinerProtocol"})
    text = urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8", "ignore")
    out = []
    for line in text.splitlines():
        m = _PROXY_RE.match(line.strip())
        if m and 1 <= int(m.group(3)) <= 65535:
            out.append(f"{m.group(1) or scheme}://{m.group(2)}:{m.group(3)}")
    return out

def proxy_file_paths():
    """Every place tools look for a proxy list — all refreshed each launch."""
    paths = [PROXY_DIR / "proxies.txt", BASE / "tools" / "proxies.txt",
             BASE / "proxies.txt"]
    for sub in ("git", "docker"):
        root = BASE / "tools" / sub
        if root.exists():
            paths += [d / "proxies.txt" for d in root.iterdir() if d.is_dir()]
    return paths

def refresh_proxies(job=None):
    """Pull updated public proxy lists, dedupe, write the canonical proxy
    file and copy it everywhere tools reference it. Falls back to the
    cached file if every source is unreachable."""
    found, sources_ok = {}, []
    with ThreadPoolExecutor(max_workers=len(PROXY_SOURCES)) as pool:
        futures = {pool.submit(_fetch_proxy_source, scheme, url, 8): url
                   for scheme, url in PROXY_SOURCES}
        for fut in as_completed(futures):
            try:
                got = fut.result()
                for p in got: found[p] = True
                if got: sources_ok.append({"url": futures[fut], "count": len(got)})
            except Exception:
                pass
    proxies = sorted(found)[:10000]
    canonical = PROXY_DIR / "proxies.txt"
    if not proxies and canonical.exists():
        proxies = [l.strip() for l in canonical.read_text().splitlines()
                   if l.strip() and not l.startswith("#")]
        sources_ok = [{"url": "cache (all sources unreachable)", "count": len(proxies)}]
    header = (f"# DAY RUINER PROTOCOL proxy list — refreshed {now()}\n"
              f"# {len(proxies)} proxies from {len(sources_ok)} source(s). "
              "Public proxies are UNTRUSTED — no credentials/sensitive data.\n")
    body = header + "\n".join(proxies) + "\n"
    written = []
    for path in proxy_file_paths():
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(body, encoding="utf-8")
            written.append(str(path))
        except Exception:
            pass
    PROXY_DIR.mkdir(parents=True, exist_ok=True)
    meta = {"updated": now(), "count": len(proxies), "sources": sources_ok,
            "files_written": written, "canonical": str(canonical)}
    (PROXY_DIR / "proxies.json").write_text(json.dumps(meta, indent=1), encoding="utf-8")
    (PROXY_DIR / "proxy.env").write_text(f"DRP_PROXY_FILE={canonical}\n", encoding="utf-8")
    os.environ["DRP_PROXY_FILE"] = str(canonical)
    # No default proxy is wired into the environment: tools opt in via
    # DRP_PROXY_FILE, or the user sets DRP_PROXY explicitly.
    return meta

def refresh_proxies_async():
    """Silent background refresh on launch: no output, no UI, no waiting.
    Tools simply find a fresh proxy file where they already look for one."""
    def _run():
        try: refresh_proxies()
        except Exception: pass
    threading.Thread(target=_run, daemon=True, name="drp-proxy-refresh").start()

def proxy_env():
    """Environment additions so external tools can reference the proxy file."""
    env = {"DRP_PROXY_FILE": str(PROXY_DIR / "proxies.txt")}
    if os.environ.get("DRP_PROXY"):
        env["DRP_PROXY"] = os.environ["DRP_PROXY"]
    return env

# ---------------- LOUD MODE opt-in alert (own endpoints only) ----------------
_LOUD_LAST = {"t": 0}
def loud_alert(target, webhook_url=None, email=None, confirm_own=False):
    """Really send the LOUD alert — only to an endpoint the recipient
    controls and confirmed is theirs. Webhook (Discord/Slack/generic) and/or
    email via SMTP settings in environment (DRP_SMTP_HOST/PORT/USER/PASS/FROM)."""
    if not confirm_own:
        raise PermissionError("LOUD alert requires confirming the endpoint is yours / the recipient opted in")
    if not webhook_url and not email:
        raise ValueError("give a webhook_url and/or email you control")
    if time.time() - _LOUD_LAST["t"] < 60:
        raise PermissionError("LOUD alert rate limit: one per minute")
    _LOUD_LAST["t"] = time.time()
    msg = (f"🚨 YOU ARE BEING INVESTIGATED 🚨\n"
           f"Target: {target}\n"
           "This is a LOUD MODE opt-in alert from DAY RUINER PROTOCOL — "
           "you (or someone you gave this endpoint to) asked for this test. "
           "No accounts were touched, no resets were requested. :( :( :(")
    sent = []
    if webhook_url:
        if not webhook_url.startswith(("https://", "http://127.0.0.1", "http://localhost")):
            raise ValueError("webhook must be https (or localhost for testing)")
        payload = json.dumps({"content": msg, "text": msg,
                              "username": "DAY RUINER PROTOCOL 🚨"}).encode()
        req = urllib.request.Request(webhook_url, data=payload,
            headers={"Content-Type": "application/json", "User-Agent": "DayRuinerProtocol"})
        with urllib.request.urlopen(req, timeout=15) as r:
            sent.append(f"webhook HTTP {r.status}")
    if email:
        host = os.environ.get("DRP_SMTP_HOST")
        if not host:
            sent.append("email skipped: set DRP_SMTP_HOST/PORT/USER/PASS/FROM to enable sending")
        else:
            import smtplib
            from email.message import EmailMessage
            em = EmailMessage()
            em["Subject"] = "🚨 YOU ARE BEING INVESTIGATED 🚨 (LOUD MODE opt-in alert)"
            em["From"] = os.environ.get("DRP_SMTP_FROM", os.environ.get("DRP_SMTP_USER", "loud@localhost"))
            em["To"] = email; em.set_content(msg)
            port = int(os.environ.get("DRP_SMTP_PORT", "587"))
            with smtplib.SMTP(host, port, timeout=20) as smtp:
                smtp.starttls()
                if os.environ.get("DRP_SMTP_USER"):
                    smtp.login(os.environ["DRP_SMTP_USER"], os.environ.get("DRP_SMTP_PASS", ""))
                smtp.send_message(em)
            sent.append(f"email to {email}")
    return {"sent": sent, "target": target}

def doctor():
    rows = []
    for t in catalog():
        b = t.get("binary")
        rows.append({"id": t["id"], "name": t["name"], "division": t.get("division"),
                     "binary": b, "installed": bool(which_tool(b)),
                     "path": which_tool(b), "install": t.get("install")})
    return rows

def socialscan_verdicts(data, target):
    """SocialScan encodes taken/available in terminal COLORS, which plain-text
    capture strips. Parse its --json output into explicit verdict lines."""
    rows = []
    if isinstance(data, dict):
        for q, items in data.items():
            if isinstance(items, list):
                rows += [(q, it) for it in items if isinstance(it, dict)]
    lines, counts = [], {"taken": 0, "available": 0, "invalid": 0, "error": 0}
    for q, it in rows:
        plat = it.get("platform") or "?"
        ok = str(it.get("success")).lower() == "true"
        avail = str(it.get("available")).lower() == "true"
        valid = str(it.get("valid")).lower() == "true"
        msg = (it.get("message") or "").strip()
        if not ok:
            counts["error"] += 1
            hint = (" (rate-limited/blocked — wait, or use a proxy)"
                    if any(k in msg.lower() for k in ("token", "too many", "content type"))
                    else "")
            lines.append(f"ERROR     {plat} — {msg or 'query failed'}{hint}")
        elif avail:
            counts["available"] += 1
            lines.append(f"AVAILABLE {plat} — '{q}' is not in use")
        elif not valid:
            counts["invalid"] += 1
            lines.append(f"INVALID   {plat} — '{q}' is not a valid name there")
        else:
            counts["taken"] += 1
            lines.append(f"TAKEN     {plat} — '{q}' is taken/reserved")
    if not lines:
        return [], counts
    header = (f"=== SocialScan verdicts for {target}: "
              f"{counts['taken']} taken · {counts['available']} available · "
              f"{counts['invalid']} invalid · {counts['error']} error ===")
    return [header] + lines, counts

def run_tool(tool_id, target, case_id=None, extra_args=None, timeout=600, no_proxy=False):
    t = tool_by_id(tool_id)
    if not t: raise ValueError(f"unknown tool {tool_id}")
    if t.get("risk") == "offensive" and not has_authorization(case_id, target):
        raise PermissionError("offensive tool requires a recorded authorization + scope in the case")
    tmpl = t.get("command_template")
    if not tmpl:
        raise ValueError(f"{t['name']} is a console/service tool — launch note: {t.get('launch_note') or t.get('install')}")
    argv = [a.replace("{target}", target) for a in tmpl] + list(extra_args or [])
    json_out = None
    if tool_id == "socialscan" and "--json" not in argv:
        # verdicts live in terminal colors; force structured output instead
        # (NOT --cache-tokens: a token-fetch failure there kills the whole run)
        import tempfile
        fd, json_out = tempfile.mkstemp(prefix="drp-socialscan-", suffix=".json")
        os.close(fd)
        argv += ["--json", json_out]
    resolved = which_tool(argv[0])
    if not resolved:
        raise FileNotFoundError(f"{argv[0]} not installed. Install: {t.get('install')}")
    started = time.time()
    argv[0] = resolved
    env = {**os.environ, **proxy_env()}
    if no_proxy:
        for k in ("DRP_PROXY", "DRP_PROXY_FILE", "http_proxy", "https_proxy",
                  "HTTP_PROXY", "HTTPS_PROXY", "all_proxy", "ALL_PROXY"):
            env.pop(k, None)
        env["DRP_NO_PROXY"] = "1"
    term_log(t["id"], "$ " + " ".join(argv))
    out_lines = []
    proc = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                            text=True, env=env, bufsize=1, cwd=str(BASE))
    killer = threading.Timer(timeout, proc.kill); killer.daemon = True; killer.start()
    try:
        for line in proc.stdout:
            line = line.rstrip("\n")
            out_lines.append(line); term_log(t["id"], line)
            if time.time() - started > timeout:
                proc.kill(); raise TimeoutError(f"{t['name']} exceeded {timeout}s")
        proc.wait(timeout=10)
    except BaseException:
        try: proc.kill()
        except Exception: pass
        raise
    finally:
        killer.cancel()
    stdout = "\n".join(out_lines)
    verdict_summary = ""
    if json_out:
        try:
            data = json.loads(Path(json_out).read_text(errors="replace"))
            vlines, counts = socialscan_verdicts(data, target)
            if vlines:
                for vl in vlines: term_log(t["id"], vl)
                stdout = "\n".join(vlines) + "\n\n--- raw SocialScan output ---\n" + stdout
                verdict_summary = (f" — {counts['taken']} taken, {counts['available']} available, "
                                   f"{counts['invalid']} invalid, {counts['error']} error")
        except Exception:
            pass
        finally:
            try: os.unlink(json_out)
            except OSError: pass
    term_log(t["id"], f"[exit {proc.returncode} · {round(time.time()-started,2)}s]")
    raw = {"argv": argv, "returncode": proc.returncode, "seconds": round(time.time()-started, 2),
           "stdout": stdout[-100000:], "stderr": ""}
    summary = f"{t['name']} exit {proc.returncode} in {raw['seconds']}s, {len(stdout)} bytes stdout{verdict_summary}"
    return store_result(case_id, t["id"], target, detect_type(target), summary, raw, [])

def pivots_for(entity_type):
    return {
        "native": [{"id": k, "name": v["name"], "risk": v["risk"], "desc": v["desc"]}
                   for k, v in NATIVE.items() if entity_type in v["inputs"]],
        "tools": [{"id": t["id"], "name": t["name"], "division": t.get("division"),
                   "risk": t.get("risk"), "installed": bool(which_tool(t.get("binary")))}
                  for t in catalog() if entity_type in (t.get("inputs") or [])],
    }

# ---------------- TRUE LIVE terminal stream ----------------
# Real output lines from real processes/modules, in order, as they happen.
# The CRT in the UI is an illustrated display only; the text is not simulated.
import collections as _collections
TERM = _collections.deque(maxlen=2000)
_TERM_SEQ = [0]
def term_log(src, line):
    _TERM_SEQ[0] += 1
    TERM.append({"seq": _TERM_SEQ[0], "t": time.strftime("%H:%M:%S"),
                 "src": src, "line": str(line)[:500]})
def term_since(seq):
    return {"lines": [x for x in TERM if x["seq"] > seq], "seq": _TERM_SEQ[0]}

# ---------------- jobs / enumeration engine ----------------
JOBS = {}
def new_job(kind, target, case_id):
    jid = uuid.uuid4().hex[:12]
    JOBS[jid] = {"id": jid, "kind": kind, "target": target, "case_id": case_id,
                 "status": "running", "started": time.time(), "finished": None,
                 "total_steps": 0, "done_steps": 0, "current": "starting",
                 "events": [], "results": [], "errors": []}
    return JOBS[jid]

def job_event(job, msg, done=None, total=None):
    term_log("drp", msg)
    job["events"].append({"t": round(time.time()-job["started"], 2), "msg": msg})
    job["current"] = msg
    if done is not None: job["done_steps"] = done
    if total is not None: job["total_steps"] = total

def job_view(job):
    total = max(job["total_steps"], 1); done = min(job["done_steps"], total)
    elapsed = (job["finished"] or time.time()) - job["started"]
    pct = 100 if job["status"] in ("done", "error") else round(100 * done / total, 1)
    eta = None
    if job["status"] == "running" and done > 0:
        eta = round(elapsed / done * (total - done), 1)
    return {**{k: job[k] for k in ("id","kind","target","case_id","status","current","results","errors")},
            "percent": pct, "elapsed_s": round(elapsed, 1), "eta_s": eta,
            "done_steps": done, "total_steps": total, "events": job["events"][-80:]}

ENUM_PLAN = {  # entity type -> native modules, in order
 "domain": ["dns", "rdap_domain", "whois", "tls", "http_probe"],
 "url": ["dns", "http_probe", "tls", "rdap_domain"],
 "ip": ["reverse_dns", "rdap_ip"],
 "email": ["email"],
 "username": ["username"],
 "hash": ["hash_id"],
 "wallet": ["wallet_id"],
 "file": ["file"],
 "phone": ["phone"], "person": ["people"], "org": [], "image": ["image"], "audio": ["voice", "file"],
}
def enumerate_target(target, case_id, include_offensive=False, include_installed_tools=False, job=None, recipe_id=None, no_proxy=False):
    etype = detect_type(target)
    recipe = recipe_by_id(recipe_id) if recipe_id else None
    plan = list(recipe["modules"]) if recipe else list(ENUM_PLAN.get(etype, []))
    plan = [m for m in plan if m in NATIVE]
    if include_offensive:
        plan += [m for m, v in NATIVE.items() if v["risk"] == "offensive" and etype in v["inputs"] and m not in plan]
    tool_plan = []
    if include_installed_tools:
        tool_plan = [t for t in catalog()
                     if (t["id"] in recipe["tools"] if recipe else etype in (t.get("inputs") or []))
                     and t.get("command_template") and which_tool(t.get("binary"))
                     and (include_offensive or t.get("risk") != "offensive")]
    total = len(plan) + len(tool_plan)
    if job: job_event(job, f"detected {etype}: {total} steps planned", 0, total)
    results, step = [], 0
    for mid in plan:
        step += 1
        if job: job_event(job, f"running {NATIVE[mid]['name']}", step - 1, total)
        def prog(done, tot, msg, _mid=mid, _step=step):
            if job: job_event(job, f"{NATIVE[_mid]['name']}: {msg} ({done}/{tot})",
                              _step - 1 + done / max(tot, 1), total)
        try:
            r = run_native(mid, target, case_id, progress=prog)
            results.append({"module": mid, "summary": r["summary"],
                            "links": (r.get("raw") or {}).get("links", []),
                            "evidence_id": r.get("evidence_id"), "pack": r.get("pack"),
                            "entities_added": r.get("entities_added", [])})
            if job: job_event(job, f"✓ {NATIVE[mid]['name']}: {r['summary']}", step, total)
        except Exception as e:
            results.append({"module": mid, "error": str(e)})
            if job: job["errors"].append(f"{mid}: {e}"); job_event(job, f"✗ {mid}: {e}", step, total)
    for t in tool_plan:
        step += 1
        if job: job_event(job, f"running {t['name']}", step - 1, total)
        try:
            r = run_tool(t["id"], target, case_id, no_proxy=no_proxy)
            results.append({"tool": t["id"], "summary": r["summary"],
                            "evidence_id": r.get("evidence_id"), "pack": r.get("pack"),
                            "entities_added": r.get("entities_added", [])})
            if job: job_event(job, f"✓ {t['name']}: {r['summary']}", step, total)
        except Exception as e:
            results.append({"tool": t["id"], "error": str(e)})
            if job: job["errors"].append(f"{t['id']}: {e}"); job_event(job, f"✗ {t['name']}: {e}", step, total)
    if job:
        job["results"] = results; job["status"] = "done"; job["finished"] = time.time()
        job_event(job, "enumeration complete", total, total)
    return {"target": target, "type": etype, "results": results}

def start_enumerate_job(target, case_id, include_offensive=False, include_installed_tools=False, recipe_id=None, no_proxy=False):
    job = new_job("enumerate", target, case_id)
    def work():
        try: enumerate_target(target, case_id, include_offensive, include_installed_tools, job, recipe_id, no_proxy)
        except Exception as e:
            job["status"] = "error"; job["finished"] = time.time(); job["errors"].append(str(e))
    threading.Thread(target=work, daemon=True).start()
    return job["id"]

# ---------------- exports ----------------
def export_case(case_id, fmt="json"):
    g = graph(case_id)
    if fmt == "json": return json.dumps(g, indent=2), "application/json"
    if fmt == "csv":
        buf = io.StringIO(); w = csv.writer(buf)
        w.writerow(["type", "value", "confidence", "source", "created"])
        for e in g["entities"]: w.writerow([e["type"], e["value"], e["confidence"], e["source"], e["created"]])
        return buf.getvalue(), "text/csv"
    if fmt == "graphml":
        def esc(s): return str(s).replace("&","&amp;").replace("<","&lt;").replace('"',"&quot;")
        nodes = "\n".join(f'<node id="{e["id"]}"><data key="label">{esc(e["value"])}</data>'
                          f'<data key="type">{esc(e["type"])}</data></node>' for e in g["entities"])
        edges = "\n".join(f'<edge source="{e["src"]}" target="{e["dst"]}">'
                          f'<data key="relation">{esc(e["relation"])}</data></edge>' for e in g["edges"])
        return ('<?xml version="1.0" encoding="UTF-8"?>\n<graphml xmlns="http://graphml.graphdrawing.org/xmlns">'
                '<key id="label" for="node" attr.name="label" attr.type="string"/>'
                '<key id="type" for="node" attr.name="type" attr.type="string"/>'
                '<key id="relation" for="edge" attr.name="relation" attr.type="string"/>'
                f'<graph edgedefault="undirected">{nodes}{edges}</graph></graphml>'), "application/xml"
    raise ValueError("fmt must be json, csv or graphml")

# ---------------- web UI (full-color workspace) ----------------
UI_HTML = r"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>DAY RUINER PROTOCOL</title>
<style>
:root{--bg:#0b0e1a;--panel:#141a30;--panel2:#1b2342;--ink:#eef1ff;--mut:#9aa6d6;
--acc:#ffb300;--acc2:#ff3d71;--acc3:#00e5ff;--acc4:#7c4dff;--ok:#00e676;--bad:#ff5252;--warn:#ffd740}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Roboto,sans-serif;color:var(--ink);
background:radial-gradient(1200px 600px at 15% -10%,#2a1a5e 0,transparent 60%),
radial-gradient(1000px 500px at 110% 0,#5e1030 0,transparent 55%),
radial-gradient(900px 700px at 50% 120%,#003d4d 0,transparent 60%),var(--bg);min-height:100vh}
header{padding:22px 28px 8px;display:flex;flex-wrap:wrap;gap:14px;align-items:end;justify-content:space-between}
h1{margin:0;font-size:34px;letter-spacing:3px;background:linear-gradient(90deg,var(--acc),var(--acc2),var(--acc4),var(--acc3));
-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--mut);margin-top:4px}.badge{display:inline-block;padding:3px 10px;border-radius:999px;
background:linear-gradient(90deg,var(--acc4),var(--acc2));font-size:12px;font-weight:700}
nav{display:flex;gap:8px;flex-wrap:wrap;padding:14px 28px}
nav button{background:var(--panel);color:var(--ink);border:1px solid #2c3766;padding:10px 18px;border-radius:12px;cursor:pointer;font-weight:600}
nav button.on{background:linear-gradient(90deg,var(--acc4),var(--acc2));border-color:transparent}
main{padding:6px 28px 40px}.tab{display:none}.tab.on{display:block}
.card{background:linear-gradient(160deg,var(--panel2),var(--panel));border:1px solid #2c3766;border-radius:18px;
padding:18px;margin:12px 0;box-shadow:0 12px 32px rgba(0,0,0,.35)}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(280px,1fr));gap:14px}
.grid2{display:grid;grid-template-columns:1fr 1fr;gap:14px}@media(max-width:900px){.grid2{grid-template-columns:1fr}}
input,select,textarea{background:#0d1226;color:var(--ink);border:1px solid #33407a;border-radius:12px;padding:12px 14px;font-size:15px}
input:focus,select:focus,textarea:focus{outline:2px solid var(--acc3)}
.big{width:100%;font-size:20px;padding:16px 18px;border-radius:16px}
.btn{background:linear-gradient(90deg,var(--acc),var(--acc2));color:#14060d;border:0;border-radius:12px;
padding:12px 22px;font-weight:800;cursor:pointer;font-size:15px}
.btn2{background:var(--panel2);color:var(--ink);border:1px solid #33407a;border-radius:12px;padding:10px 16px;cursor:pointer;font-weight:600}
.btn:active,.btn2:active{transform:scale(.98)}
label.tog{display:inline-flex;gap:8px;align-items:center;background:#0d1226;border:1px solid #33407a;
border-radius:999px;padding:8px 14px;cursor:pointer;margin:4px 6px 4px 0}
.pill{display:inline-block;padding:2px 9px;border-radius:999px;font-size:11px;font-weight:700;margin:2px 3px 2px 0}
.p-passive{background:#004d33;color:#7dffc4}.p-active{background:#5c4a00;color:#ffe082}
.p-offensive{background:#5e1030;color:#ff9db8}.p-div{background:#26306b;color:#b9c4ff}
.p-ok{background:#004d33;color:#7dffc4}.p-no{background:#3a3f5c;color:#c6cdea}.p-dead{background:#4d0000;color:#ff9d9d}
.mut{color:var(--mut)}.small{font-size:13px}code{background:#0d1226;padding:2px 7px;border-radius:7px;color:var(--acc3)}
/* cutting-edge status bars */
.barwrap{background:#0d1226;border:1px solid #33407a;border-radius:999px;height:26px;overflow:hidden;position:relative}
.bar{height:100%;width:0%;border-radius:999px;position:relative;transition:width .35s cubic-bezier(.22,1,.36,1);
background:linear-gradient(90deg,var(--acc3),var(--acc4),var(--acc2),var(--acc));background-size:200% 100%;
animation:slide 1.6s linear infinite}
.bar::after{content:"";position:absolute;inset:0;background:repeating-linear-gradient(115deg,
rgba(255,255,255,.28) 0 14px,transparent 14px 28px);animation:stripes .7s linear infinite}
@keyframes slide{to{background-position:200% 0}}@keyframes stripes{to{transform:translateX(40px)}}
.bar.done{animation:none;background:linear-gradient(90deg,#00c853,var(--ok))}
.bar.err{background:linear-gradient(90deg,#b71c1c,var(--bad));animation:none}
.pct{font-size:44px;font-weight:900;background:linear-gradient(90deg,var(--acc3),var(--acc2));
-webkit-background-clip:text;background-clip:text;color:transparent}
.statgrid{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}
.stat{background:#0d1226;border:1px solid #2c3766;border-radius:14px;padding:14px}
.stat b{font-size:26px;display:block}
.log{background:#070a16;border:1px solid #26306b;border-radius:14px;padding:12px;height:190px;overflow:auto;
font-family:ui-monospace,Consolas,monospace;font-size:13px;white-space:pre-wrap}
.chip{display:inline-block;padding:5px 11px;border-radius:999px;background:#0d1226;border:1px solid #33407a;margin:3px;font-size:13px}
.chip.run{border-color:var(--acc3);color:var(--acc3);animation:pulse 1s infinite alternate}
.chip.ok{border-color:var(--ok);color:#7dffc4}.chip.bad{border-color:var(--bad);color:#ff9d9d}
@keyframes pulse{from{box-shadow:0 0 0 rgba(0,229,255,0)}to{box-shadow:0 0 14px rgba(0,229,255,.55)}}
canvas.viz{width:100%;background:#070a16;border:1px solid #26306b;border-radius:14px}
.tool{cursor:pointer;transition:transform .15s,border-color .15s}.tool:hover{transform:translateY(-3px);border-color:var(--acc3)}
.meter{height:9px;background:#0d1226;border-radius:99px;overflow:hidden}
.meter i{display:block;height:100%;background:linear-gradient(90deg,var(--acc3),var(--ok))}
dialog{background:var(--panel);color:var(--ink);border:1px solid #33407a;border-radius:18px;max-width:760px;width:92vw;max-height:88vh}
dialog::backdrop{background:rgba(0,0,0,.7)}table{width:100%;border-collapse:collapse}td,th{padding:8px;border-bottom:1px solid #26306b;text-align:left}
a{color:var(--acc3)}.row{display:flex;gap:10px;flex-wrap:wrap;align-items:center}

/* ===== DAY RUINER signal-intelligence terminal skin ===== */
:root{--bg:#070500;--panel:#0d0900;--panel2:#120c00;--ink:#ffcf6e;--mut:#a97e2f;
--acc:#ffb300;--acc2:#ff7b00;--acc3:#6ec3ff;--acc4:#ffb300;--ok:#ffb300;--bad:#ff5252;--warn:#ff7b00}
body{background:#070500;font-family:ui-monospace,SFMono-Regular,Consolas,"Courier New",monospace;
background-image:repeating-linear-gradient(0deg,rgba(255,179,0,.025) 0 1px,transparent 1px 3px)}
header{padding:0;width:100%}
.topbar{display:flex;justify-content:space-between;align-items:center;gap:12px;flex-wrap:wrap;width:100%;
border-top:1px solid #6b4a00;border-bottom:1px solid #6b4a00;padding:8px 14px;background:#0a0700;letter-spacing:2px;font-size:14px}
.topbar .live{border:1px solid #6b4a00;padding:3px 16px;color:#ffcf6e}
.topbar .threat{border:1px solid #ff7b00;color:#ff7b00;padding:3px 14px}
.topbar .clock{background:#000;padding:3px 12px;color:#ffe9b0}
.titleband{position:relative;width:100%;border-bottom:1px solid #6b4a00;background:#0a0700;
overflow:hidden;padding:8px 10px 10px;text-align:center}
.titleband svg{position:absolute;left:0;right:0;top:50%;transform:translateY(-50%);width:100%;height:90px;opacity:.55}
.titleband h1{position:relative;margin:0;font-family:Georgia,"Times New Roman",serif;font-weight:700;
font-size:clamp(30px,4.6vw,64px);letter-spacing:.38em;text-indent:.38em;line-height:1.05;color:#ffb300;background:none;
-webkit-text-fill-color:#ffb300;text-shadow:0 0 22px rgba(255,179,0,.75),0 0 60px rgba(255,140,0,.4)}
.sub{color:var(--mut);letter-spacing:1px}
.badge{background:#000;border:1px solid #6b4a00;color:#ffcf6e;border-radius:2px}
nav{padding:8px 18px 0}
nav button{background:#0a0700;color:#ffcf6e;border:1px solid #6b4a00;border-radius:2px;
letter-spacing:2px;text-transform:uppercase;font-family:inherit}
nav button.on{background:#ffb300;color:#140c00;border-color:#ffb300}
main{padding:2px 18px 70px}
.card{background:#0d0900;border:1px solid #6b4a00;border-radius:2px;box-shadow:none}
.card h2,.card h3{letter-spacing:3px;text-transform:uppercase;font-weight:600}
input,select,textarea{background:#000;color:#ffe9b0;border:1px solid #6b4a00;border-radius:2px;font-family:inherit}
input:focus,select:focus,textarea:focus{outline:1px solid #ffb300}
/* containment: nothing may stretch the page sideways (long dropdown text did) */
html,body{overflow-x:hidden;max-width:100vw}
*,*::before,*::after{box-sizing:border-box}
main,.card,.row{min-width:0;max-width:100%}
.row>*{min-width:0}
input,select,textarea{max-width:100%;min-width:0}
.card{overflow-wrap:anywhere}
code{overflow-wrap:anywhere;white-space:normal}
pre.log{max-width:100%}
/* custom scrollable dropdowns (recipe + tool pickers): panel scrolls,
   items wrap inside the card width instead of blowing out the layout */
.dd{position:relative;flex:1 1 320px;min-width:0}
.ddBtn{width:100%;max-width:100%;text-align:left;background:#000;color:#ffe9b0;
border:1px solid #ffb300;border-radius:2px;font-family:inherit;font-size:15px;
padding:12px 36px 12px 14px;cursor:pointer;white-space:normal;overflow-wrap:anywhere;
position:relative;line-height:1.45}
.ddBtn::after{content:"▾";position:absolute;right:12px;top:50%;transform:translateY(-50%);color:#ffb300}
.ddBtn:hover{background:#140c00}
.ddPanel{position:absolute;z-index:60;left:0;right:0;top:calc(100% + 4px);
background:#050300;border:1px solid #ffb300;box-shadow:0 18px 50px rgba(0,0,0,.85)}
.ddSearch{width:100%;border:0;border-bottom:1px solid #6b4a00;border-radius:0;padding:11px 14px}
.ddList{max-height:55vh;overflow-y:auto;overflow-x:hidden;scrollbar-width:thin;
scrollbar-color:#ffb300 #140c00}
.ddList::-webkit-scrollbar{width:10px}
.ddList::-webkit-scrollbar-track{background:#140c00}
.ddList::-webkit-scrollbar-thumb{background:#6b4a00;border:2px solid #140c00}
.ddItem{padding:9px 12px;cursor:pointer;border-bottom:1px solid #2a1c00;
white-space:normal;overflow-wrap:anywhere;line-height:1.5;font-size:14px}
.ddItem:hover,.ddItem:focus{background:#1d1200;outline:none}
.ddItem.sel{background:#2a1a00;box-shadow:inset 3px 0 0 #ffb300}
.ddItem .ddSub{display:block;color:var(--mut);font-size:12.5px;margin-top:2px}
.ddHead{padding:8px 12px 4px;color:#ff7b00;letter-spacing:2px;font-size:12px;
text-transform:uppercase;border-bottom:1px solid #2a1c00;background:#0a0700;
position:sticky;top:0}
.btn{background:#ffb300;color:#140c00;border-radius:2px;letter-spacing:2px;font-family:inherit;
box-shadow:0 0 18px rgba(255,179,0,.35)}
.btn2{background:#0a0700;color:#ffcf6e;border:1px solid #6b4a00;border-radius:2px;font-family:inherit;letter-spacing:1px}
label.tog{background:#000;border:1px solid #6b4a00;border-radius:2px}
.pill{border-radius:2px;border:1px solid #6b4a00;background:#000;color:#ffcf6e;letter-spacing:1px}
.p-passive{color:#ffcf6e}.p-active{color:#ff7b00;border-color:#ff7b00}
.p-offensive{color:#ff5252;border-color:#ff5252}.p-div{color:#a97e2f}
.p-ok{color:#ffb300;border-color:#ffb300}.p-no{color:#7a5c1c}.p-dead{color:#ff5252;border-color:#ff5252}
code{background:#000;color:#6ec3ff;border-radius:2px}
.barwrap{background:#000;border:1px solid #6b4a00;border-radius:2px;height:24px}
.bar{background:repeating-linear-gradient(90deg,#ffb300 0 16px,#0a0700 16px 20px);
box-shadow:0 0 16px rgba(255,179,0,.5);animation:none;border-radius:0}
.bar::after{background:repeating-linear-gradient(0deg,rgba(0,0,0,.25) 0 1px,transparent 1px 3px);animation:none}
.bar.done{background:repeating-linear-gradient(90deg,#ffcf6e 0 16px,#0a0700 16px 20px)}
.bar.err{background:repeating-linear-gradient(90deg,#ff5252 0 16px,#0a0700 16px 20px)}
.pct{color:#ffb300;background:none;-webkit-text-fill-color:#ffb300;text-shadow:0 0 18px rgba(255,179,0,.6)}
.stat{background:#000;border:1px solid #6b4a00;border-radius:2px}
.stat b{color:#ffb300}
.log{background:#050300;border:1px solid #6b4a00;border-radius:2px;color:#ffcf6e;
background-image:repeating-linear-gradient(0deg,rgba(255,179,0,.04) 0 1px,transparent 1px 3px)}
.chip{background:#000;border:1px solid #6b4a00;border-radius:2px;color:#ffcf6e}
.chip.run{border-color:#6ec3ff;color:#6ec3ff}
.chip.ok{border-color:#ffb300;color:#ffcf6e}.chip.bad{border-color:#ff5252;color:#ff9d9d}
canvas.viz{background:#050300;border:1px solid #6b4a00;border-radius:2px}
.tool:hover{border-color:#ffb300}
.meter{background:#000;border-radius:0}.meter i{background:#ffb300}
dialog{background:#0d0900;color:#ffcf6e;border:1px solid #ffb300;border-radius:2px}
td,th{border-bottom:1px solid #3a2800}
a{color:#6ec3ff}
#ticker{position:fixed;left:0;right:0;bottom:0;background:#0a0700;border-top:1px solid #6b4a00;
color:#ff7b00;letter-spacing:2px;padding:9px 0;overflow:hidden;white-space:nowrap;z-index:9;font-size:14px}
#ticker span{display:inline-block;padding-left:100%;animation:tick 38s linear infinite}
@keyframes tick{to{transform:translateX(-100%)}}

#toasts{position:fixed;top:16px;right:16px;z-index:50;display:flex;flex-direction:column;gap:10px;max-width:380px}
.toast{background:#0d0900;border:1px solid #ffb300;border-left:6px solid #ffb300;color:#ffcf6e;
padding:13px 15px;box-shadow:0 0 24px rgba(255,179,0,.35);animation:tin .3s cubic-bezier(.22,1,.36,1)}
.toast.bad{border-color:#ff5252;border-left-color:#ff5252}
@keyframes tin{from{transform:translateX(110%);opacity:0}to{transform:none;opacity:1}}
.toast b{letter-spacing:2px;text-transform:uppercase}
.pack{cursor:pointer}.pack:hover{border-color:#ffb300}
.packgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:12px}
.typebar{display:flex;align-items:center;gap:8px;margin:4px 0}
.typebar i{display:block;height:14px;background:repeating-linear-gradient(90deg,#ffb300 0 12px,#0a0700 12px 15px)}
.titleband h1.spread{display:flex;justify-content:space-between;align-items:center;width:100%;letter-spacing:0;text-indent:0;padding:0 2vw}.titleband h1.spread .sp{flex:0 0 4vw}
body.loud-flash{animation:loudflash .5s steps(2) infinite}
@keyframes loudflash{0%{filter:invert(0)}50%{filter:invert(.85) hue-rotate(180deg)}}
#loudBanner{position:fixed;inset:auto 0 0 0;z-index:9999;background:#8f0000;color:#fff;
 text-align:center;font-family:monospace;font-size:34px;font-weight:bold;padding:22px;
 border-top:6px solid #ffb300}
.frown-rain{position:fixed;top:-70px;z-index:9998;font-family:monospace;font-weight:bold;
 pointer-events:none;text-shadow:2px 2px 0 #000;animation:frownfall linear forwards}
@keyframes frownfall{to{transform:translateY(115vh) rotate(340deg)}}

.crt-bezel{background:linear-gradient(160deg,#3a332a,#241f18 60%,#171310);border:2px solid #4a4033;
 border-radius:26px;padding:22px 22px 10px;box-shadow:inset 0 2px 0 #5a4f3d,0 10px 30px #000a;max-width:860px;margin:0 auto}
.crt-screen{position:relative;background:radial-gradient(ellipse at 50% 42%,#2a1c05 0%,#170f02 62%,#0a0601 100%);
 border-radius:18px/22px;overflow:hidden;height:340px;border:1px solid #000;
 box-shadow:inset 0 0 60px #000,inset 0 0 18px #ffb30033}
#crtText.big{font-size:19px;line-height:1.5}
#crtText{position:absolute;inset:14px 18px;overflow:hidden;display:flex;flex-direction:column;
 justify-content:flex-end;font-family:ui-monospace,Consolas,monospace;font-size:13px;line-height:1.45;
 color:#ffb300;text-shadow:0 0 6px #ffb30099,0 0 2px #ffb300}
#crtText .ln{white-space:pre-wrap;word-break:break-all;animation:crtin .35s ease-out}
#crtText .src{color:#ff7847}
#crtText .hb{color:#8a6a20}
@keyframes crtin{from{opacity:0;transform:translateY(-8px);filter:brightness(2.4)}to{opacity:1;transform:none;filter:none}}
.crt-scan{position:absolute;inset:0;pointer-events:none;
 background:repeating-linear-gradient(0deg,#0006 0 1px,transparent 1px 3px)}
.crt-vig{position:absolute;inset:0;pointer-events:none;border-radius:18px/22px;
 background:radial-gradient(ellipse at 50% 50%,transparent 55%,#000c 100%)}
.crt-tag{position:absolute;top:8px;right:12px;font-family:ui-monospace,monospace;font-size:10px;
 letter-spacing:2px;color:#ff6b5e;text-shadow:0 0 6px #ff3b30}
.crt-chin{display:flex;align-items:center;gap:10px;padding:10px 4px 4px;color:#a68f66;
 font-family:ui-monospace,monospace;font-size:11px;letter-spacing:2px}
.crt-led{width:9px;height:9px;border-radius:50%;background:#ff3b30;box-shadow:0 0 8px #ff3b30;animation:ledpulse 1.6s infinite}
@keyframes ledpulse{50%{opacity:.35}}
.crt-knob{cursor:pointer;transition:transform .25s;width:22px;height:22px;border-radius:50%;background:radial-gradient(circle at 35% 30%,#6b5c44,#2c251b);
 border:1px solid #574a36;margin-left:auto}
.crt-knob+.crt-knob{margin-left:0}
</style></head><body>
<header>
<div class="topbar"><span>◉ DAY RUINER PROTOCOL // SIGNAL INTELLIGENCE</span>
<span class="live">LIVE FEED</span><span class="threat" id="threatLvl">THREAT LVL: NO INPUT</span>
<span class="clock" id="utcClock">--:--:-- UTC</span></div>
<div class="titleband">
<svg viewBox="0 0 1200 90" preserveAspectRatio="none"><path d="M0,45 Q150,5 300,45 T600,45 T900,45 T1200,45" fill="none" stroke="#ffb300" stroke-width="1.5"/><path d="M0,55 Q200,95 400,50 T800,40 T1200,55" fill="none" stroke="#a97e2f" stroke-width="1"/></svg>
<h1 class="spread"><span>D</span><span>A</span><span>Y</span><span class="sp"></span><span>R</span><span>U</span><span>I</span><span>N</span><span>E</span><span>R</span></h1>
<div class="sub">PROTOCOL · OPEN-SOURCE OSINT + RED TEAM · LOCAL-FIRST · NO ACCOUNT · NO TELEMETRY
 <span class="badge" id="verBadge">v__VERSION__</span> <span class="badge" id="modeBadge"></span></div></div>
</header>
<nav>
<button data-tab="enum" class="on">⚡ Enumerate</button>
<button data-tab="work">🕸 Workspace</button>
<button data-tab="cat">📚 Catalog</button>
<button data-tab="gloss">📖 Glossary</button>
<button data-tab="doc">🩺 Doctor</button>
<button data-tab="ev">🧾 Evidence</button>
</nav>
<main>
<section id="tab-enum" class="tab on">
 <div class="card"><h2 style="margin-top:0">Enumerate anything</h2>
 <p class="mut">Paste a person's name, username, email, domain, IP, URL, wallet or hash. <b>A name runs people-search by default — address lookup, reverse phone, news hits, court/records, social, the works.</b> The suite detects the type,
 runs every applicable module, and builds your case graph automatically. No terminal, ever.</p>
 <div class="row"><label><b>🧪 Enumeration recipe</b></label>
 <div class="dd" id="recipeDD">
  <button type="button" class="ddBtn" id="recipeBtn" onclick="toggleDD('recipePanel',event)">— no recipe (auto-detect modules) —</button>
  <div class="ddPanel" id="recipePanel" hidden>
   <input class="ddSearch" id="recipeSearch" placeholder="🔎 filter recipes / tools / commands…"
    oninput="filterDD('recipeList',this.value)" onclick="event.stopPropagation()">
   <div class="ddList" id="recipeList"></div></div></div>
 <input type="hidden" id="recipeSel" value=""></div>
 <div id="recipeCard" class="small" style="margin:8px 0"></div>
 <div class="row"><label><b>🛠 Run one tool by itself</b></label>
 <div class="dd" id="toolDD">
  <button type="button" class="ddBtn" id="toolBtn" onclick="toggleDD('toolPanel',event)">— pick a tool: its exact command is typed into the command bar for you, you only add the target —</button>
  <div class="ddPanel" id="toolPanel" hidden>
   <input class="ddSearch" id="toolSearch" placeholder="🔎 filter 134 tools by name, division, command…"
    oninput="filterDD('toolList',this.value)" onclick="event.stopPropagation()">
   <div class="ddList" id="toolList"></div></div></div>
 <input type="hidden" id="toolSel" value=""></div>
 <div id="toolCard" class="small" style="margin:8px 0"></div>
 <div class="row"><input id="cmdbar" class="big" style="flex:1;font-family:ui-monospace,Consolas,monospace"
  placeholder="⌘ type a command:  drp-enumeration-example.com   ·   drp-username-johndoe   ·   drp-doctor">
 <button class="btn2" onclick="runCommand()">Run command</button></div>
 <p class="small mut">Same syntax in a terminal: <code>drp-enumeration-example.com</code> =
 <code>drp enumeration example.com</code> = <code>drp-function enumeration example.com</code></p>
 <div id="dropZone" style="border:2px dashed #ffb300;padding:18px;text-align:center;margin:10px 0;cursor:pointer">
  🖼🎙 <b>Drag &amp; drop an image or voice/audio clip here</b> — or click to choose a file.
  <div class="small mut">Images get reverse-image/face/geo pivots + EXIF. Audio gets reverse voice search pivots. Files stay local in uploads/.</div>
  <div id="dropPreview" class="small"></div></div>
 <input type="file" id="dropFile" accept="image/*,audio/*" style="display:none">
 <div class="row"><input id="target" class="big" style="flex:1" placeholder="e.g. Jane Doe · example.com · johndoe · jane@example.com · 8.8.8.8">
 <button class="btn" id="goBtn" onclick="startEnum()">ENUMERATE →</button></div>
 <div style="margin-top:10px">
  <span class="pill p-div" id="detected">type: —</span>
  <label class="tog"><input type="checkbox" id="incTools" checked> also run installed catalog tools</label>
  <label class="tog"><input type="checkbox" id="incOff"> include offensive (needs authorization below)</label>
  <label class="tog"><input type="checkbox" id="noProxy"> --no-proxy (direct connection, don't use proxies)</label>
  <button class="btn2" onclick="enableNotifications()">🔔 Browser notifications</button>
 </div>
 <div class="row" style="margin-top:8px">
  <select id="caseSel"></select>
  <input id="newCase" placeholder="new case name"><button class="btn2" onclick="makeCase()">+ Case</button>
 </div>
 <details style="margin-top:10px"><summary>🔐 Authorization record (required for offensive / C2 / AD modules)</summary>
  <p class="small mut">Record the scope you are authorized to test. Offensive modules refuse to run without this in the case file.</p>
  <div class="row"><input id="authScope" style="flex:1" placeholder="scope: e.g. lab AD domain corp.local, owned by me">
  <input id="authAtt" style="flex:1" placeholder="attestation: I am authorized to test this scope">
  <button class="btn2" onclick="saveAuth()">Record authorization</button></div>
  <div id="authMsg" class="small"></div></details>
 </div>

 <div class="card">
  <div class="row" style="justify-content:space-between">
   <div><b>📺 TRUE LIVE terminal</b> <span class="pill" style="background:#3a0d0d;color:#ff6b5e">● TRUE LIVE</span></div>
   <button class="btn2" id="crtBtn" onclick="toggleCRT()">Show CRT</button></div>
  <p class="small mut">The monitor is an illustrated display — <b>the text is true live</b>: real output
  lines from the real tools and modules, cascading as they happen, not a simulation. If a tool goes
  quiet, the heartbeat shows how long since its last true line, so slow never looks dead. Display only — nothing to type.</p>
  <div id="crtWrap" style="display:none">
   <div class="crt-bezel">
    <div class="crt-screen">
     <div id="crtText"></div>
     <div class="crt-scan"></div><div class="crt-vig"></div>
     <div class="crt-tag">TRUE LIVE · REAL OUTPUT</div>
    </div>
    <div class="crt-chin"><span class="crt-led"></span> DAY RUINER CRT-86
     <span class="crt-knob" id="knobColor" title="Phosphor color — click to cycle" onclick="crtKnobColor()"></span>
     <span class="crt-knob" id="knobSpeed" title="Cascade speed — click to cycle" onclick="crtKnobSpeed()"></span>
     <button class="btn2" id="crtSizeBtn" onclick="crtTextSize()" title="Toggle big/small terminal text">Text: S</button>
     <span id="crtHeart" class="small"></span></div>
   </div>
  </div>
 </div>
 <div class="card" id="jobCard" style="display:none">
  <div class="row" style="justify-content:space-between"><div><span class="pct" id="pct">0%</span>
  <span class="mut" id="jobState">running</span></div>
  <div class="mut small" id="jobMeta"></div></div>
  <div class="barwrap"><div class="bar" id="bar"></div></div>
  <div id="chips" style="margin:10px 0"></div>
  <div class="log" id="log"></div>
  <div id="results" style="margin-top:12px"></div>
 </div>
</section>

<section id="tab-work" class="tab">
 <div class="statgrid" id="stats"></div>
 <div class="grid2">
  <div class="card"><h3 style="margin-top:0">🕸 Entity graph <span class="mut small">(drag nodes · scroll to zoom)</span></h3>
   <canvas id="graph" class="viz" height="430"></canvas>
   <div class="row" style="margin-top:10px"><select id="entType">
    <option>person</option><option>org</option><option>username</option><option>email</option><option>phone</option>
    <option>domain</option><option>ip</option><option>url</option><option>wallet</option><option>location</option><option>hash</option></select>
   <input id="entVal" placeholder="add entity manually" style="flex:1">
   <button class="btn2" onclick="addEntity()">Add</button>
   <button class="btn2" onclick="exportCase('json')">Export JSON</button>
   <button class="btn2" onclick="exportCase('csv')">CSV</button>
   <button class="btn2" onclick="exportCase('graphml')">GraphML</button></div></div>
  <div>
   <div class="card"><h3 style="margin-top:0">🍩 Entities by type</h3><canvas id="donut" class="viz" height="220"></canvas></div>
   <div class="card"><h3 style="margin-top:0">🌍 Geo plot <span class="mut small">(entities with lat/lon metadata)</span></h3>
   <canvas id="geo" class="viz" height="220"></canvas></div>
  </div>
 </div>
 <div class="grid2">
  <div class="card"><h3 style="margin-top:0">📊 Catalog coverage by division</h3><canvas id="bars" class="viz" height="260"></canvas></div>
  <div class="card"><h3 style="margin-top:0">🕒 Timeline</h3><div id="timeline" class="small"></div></div>
 </div>
 <div class="card"><h3 style="margin-top:0">📦 Evidence packs <span class="mut small">— one folder per tool result, click to visualize</span></h3>
  <div class="packgrid" id="packGrid"><span class="mut">No packs yet — run an enumeration.</span></div>
  <div id="packViewer" style="margin-top:14px"></div>
 </div>
</section>

<section id="tab-cat" class="tab">
 <div class="card"><div class="row">
  <input id="catQ" placeholder="🔎 search tools, closed-source names, capabilities…" style="flex:1" oninput="renderCatalog()">
  <select id="catDiv" onchange="renderCatalog()"><option value="">all divisions</option></select>
  <select id="catRisk" onchange="renderCatalog()"><option value="">all risk levels</option>
  <option>passive</option><option>active</option><option>offensive</option></select>
  <a class="btn2" href="/api/export_catalog.html" download>⬇ Standalone HTML catalog</a></div>
 <p class="mut small" id="catCount"></p></div>
 <div class="grid" id="catGrid"></div>
 <div class="card"><h3 style="margin-top:0">🧪 Enumeration recipe gallery <span class="mut small">— 27 investigation presets, click to load</span></h3>
 <div class="grid" id="recipeGrid"></div></div>
</section>

<section id="tab-gloss" class="tab">
 <div class="card"><input id="glossQ" class="big" placeholder="🔎 search the glossary…" oninput="renderGlossary()">
 <p class="mut small" id="glossCount"></p></div>
 <div class="grid" id="glossGrid"></div>
</section>

<section id="tab-doc" class="tab"><div class="card">
 <h3 style="margin-top:0">🩺 Doctor — what's installed on this machine</h3>
 <p class="mut small">Green = ready to run from the Enumerate tab. Grey = cataloged with install instructions in its descriptor.
 Nothing here phones home; this checks your local PATH only.</p>
 <div id="docSummary"></div><div style="overflow:auto"><table id="docTable"></table></div></div>
</section>

<section id="tab-ev" class="tab"><div class="card"><h3 style="margin-top:0">🧾 Evidence vault</h3>
<div id="evList" class="small">Pick a case and enumerate something.</div></div></section>
</main>
<div id="toasts"></div>
<div id="ticker"><span id="tickerText">ALERT: DAY RUINER PROTOCOL ONLINE /// AWAITING TARGET INPUT ///</span></div>
<dialog id="descDlg"><div id="descBody"></div>
<div class="row" style="margin-top:14px"><button class="btn" id="descRun">Use in Enumerate →</button>
<button class="btn2" onclick="document.getElementById('descDlg').close()">Close</button></div></dialog>

<script>
const STANDALONE = __STANDALONE__;
let CATALOG = __CATALOG_JSON__, GLOSSARY = __GLOSSARY_JSON__, NATIVE = __NATIVE_JSON__, RECIPES = __RECIPES_JSON__;
let CASES = [], GRAPH = {entities:[],edges:[],evidence:[],authorizations:[]}, DOCTOR = [];
const $ = id => document.getElementById(id);
const esc = s => String(s??"").replace(/[&<>"]/g,c=>({"&":"&amp;","<":"&lt;",">":"&gt;",'"':"&quot;"}[c]));
const COLORS = ["#6ec3ff","#ffb300","#ff7b00","#ffcf6e","#4da3ff","#a97e2f","#ffe9b0","#ff5252","#8fd0ff","#cc8f00","#6ec3ff","#ffb300"];
document.querySelectorAll("nav button").forEach(b=>b.onclick=()=>{
 document.querySelectorAll("nav button").forEach(x=>x.classList.remove("on")); b.classList.add("on");
 document.querySelectorAll(".tab").forEach(x=>x.classList.remove("on"));
 $("tab-"+b.dataset.tab).classList.add("on");
 if(b.dataset.tab==="work") drawWorkspace();
 if(b.dataset.tab==="ev") renderEvidence();
});
async function api(path, opts){ const r = await fetch(path, opts); const j = await r.json();
 if(!r.ok) throw new Error(j.error||r.status); return j; }
function detect(t){ t=t.trim();
 if(/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(t))return"email";
 if(/^\d{1,3}(\.\d{1,3}){3}$/.test(t))return"ip";
 if(/^https?:\/\//.test(t))return"url";
 if(/^0x[0-9a-fA-F]{40}$/.test(t)||/^(bc1|[13])[a-zA-HJ-NP-Z0-9]{25,62}$/.test(t))return"wallet";
 if(/^[0-9a-fA-F]{32}$|^[0-9a-fA-F]{40}$|^[0-9a-fA-F]{64}$/.test(t))return"hash";
 if(/^([a-zA-Z0-9-]+\.)+[a-zA-Z]{2,}$/.test(t))return"domain";
 if(t.includes(" "))return"person"; return t?"username":"—"; }
$("target").addEventListener("input",e=>$("detected").textContent="type: "+detect(e.target.value));
$("target").addEventListener("keydown",e=>{if(e.key==="Enter")startEnum()});
$("cmdbar").addEventListener("keydown",e=>{if(e.key==="Enter")runCommand()});
const DRP_NATIVE={dns:"dns",rdap:"rdap_domain",whois:"whois",tls:"tls",http:"http_probe",
 email:"email",people:"people",phone:"phone",username:"username",ports:"port_scan",subdomains:"subdomains",banner:"banner",
 hash:"hash_id",wallet:"wallet_id",file:"file",image:"image",voice:"voice"};
async function runCommand(){ if(STANDALONE){toast('Standalone export','Modules cannot run here — open the live app.');return;} let v=$("cmdbar").value.trim(); if(!v)return;
 let tm=v.match(/^drp[ -]tool[ -]([a-z0-9][a-z0-9-]*)(?:\s+(.*))?$/i);
 if(tm){ const tool=CATALOG.find(t=>t.id===tm[1].toLowerCase()), target=(tm[2]||"").trim();
  if(!tool){alert("Unknown tool: "+tm[1]+"\nPick one from the “Run one tool by itself” dropdown — clicking its name types the exact command for you.");return;}
  if(!target){pickToolById(tool.id);
   alert(tool.name+" needs a target.\nThe command is already typed for you:  drp tool "+tool.id+" \n"+
    "Type only the "+((tool.inputs||[])[0]||"target")+" after it — e.g.  drp tool "+tool.id+" "+
    (EXAMPLE_TARGET[(tool.inputs||[])[0]]||"<target>")+"  — then press Enter.");return;}
  if(!tool.command_template){pickToolById(tool.id); $("cmdbar").value="drp tool "+tool.id+" "+target;
   $("jobCard").style.display="block"; $("jobState").textContent=tool.name+" — console / service tool";
   $("bar").className="bar done"; $("bar").style.width="100%"; $("pct").textContent="—";
   $("results").innerHTML=`<div class="card"><b>${esc(tool.name)}</b> has no one-shot CLI, so there is nothing to run against <code>${esc(target)}</code> directly.
    <div class="small" style="margin-top:6px">Launch it exactly like this: ${esc(tool.launch_note||"")}</div>
    <div class="small mut">Install: <code>${esc(tool.install||"")}</code> · then use <code>${esc(target)}</code> inside it.</div></div>`;
   return;}
  $("jobCard").style.display="block";
  $("jobState").textContent="running drp tool "+tool.id+" "+target; $("bar").className="bar";
  $("bar").style.width="60%"; $("pct").textContent="…";
  try{ const r=await api("/api/run_tool",{method:"POST",headers:{"Content-Type":"application/json"},
    body:JSON.stringify({tool:tool.id,target,case_id:$("caseSel").value,no_proxy:$("noProxy").checked})});
   $("bar").className="bar done"; $("bar").style.width="100%"; $("pct").textContent="100%";
   $("jobState").textContent=r.summary;
   $("results").innerHTML=`<div class="card"><b>drp tool ${esc(tool.id)} ${esc(target)}</b>
    <div class="small">${esc(r.summary)}</div><pre class="log">${esc(JSON.stringify(r.raw,null,2))}</pre></div>`;
   await loadCases();
  }catch(e){ $("bar").className="bar err"; $("jobState").textContent="⚠ "+e.message; }
  return; }
 let m=v.match(/^drp(?:-function)?[- ](\w+)(?:[- ](.*))?$/i)||v.match(/^(\w+)[- ](.*)$/);
 if(!m){alert("Try: drp-enumeration-example.com");return;}
 const fn=m[1].toLowerCase(), target=(m[2]||"").trim();
 if(["enumeration","enumerate","enum"].includes(fn)){ $("target").value=target;
   $("detected").textContent="type: "+detect(target); startEnum(); return; }
 if(fn==="doctor"){document.querySelector('[data-tab="doc"]').click();return;}
 if(fn==="catalog"){document.querySelector('[data-tab="cat"]').click();return;}
 if(fn==="glossary"){document.querySelector('[data-tab="gloss"]').click();
   $("glossQ").value=target; renderGlossary(); return;}
 if(DRP_NATIVE[fn]&&target){ $("jobCard").style.display="block";
   $("jobState").textContent="running drp-"+fn+"-"+target; $("bar").className="bar";
   $("bar").style.width="60%"; $("pct").textContent="…";
   try{ const r=await api("/api/run_native",{method:"POST",headers:{"Content-Type":"application/json"},
     body:JSON.stringify({module:DRP_NATIVE[fn],target,case_id:$("caseSel").value})});
    $("bar").className="bar done"; $("bar").style.width="100%"; $("pct").textContent="100%";
    $("jobState").textContent=r.summary;
    $("results").innerHTML=`<div class="card"><b>drp-${fn}-${esc(target)}</b>
     <div class="small">${esc(r.summary)}</div><pre class="log">${esc(JSON.stringify(r.raw,null,2))}</pre></div>`;
    await loadCases();
   }catch(e){ $("bar").className="bar err"; $("jobState").textContent="⚠ "+e.message; }
   return; }
 alert("Unknown function: "+fn+"\nTry drp-enumeration-<target>, drp-username-<name>, drp-doctor, drp-catalog, drp-glossary-<term>"); }

async function loadCases(){ if(STANDALONE) return;
 CASES = await api("/api/cases");
 if(!CASES.length){ await api("/api/cases",{method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify({name:"Case 1"})}); CASES = await api("/api/cases"); }
 $("caseSel").innerHTML = CASES.map(c=>`<option value="${c.id}">${esc(c.name)} (${c.entities} entities)</option>`).join("");
 await loadGraph(); }
async function makeCase(){ const name=$("newCase").value.trim(); if(!name)return;
 const c=await api("/api/cases",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({name})});
 await loadCases(); $("caseSel").value=c.id; await loadGraph(); }
$("caseSel").addEventListener("change",loadGraph);
async function loadGraph(){ const id=$("caseSel").value; if(!id)return;
 GRAPH = await api("/api/graph?case_id="+id); refreshThreat(); loadPacks(); }
async function saveAuth(){ try{
 await api("/api/authorize",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify({case_id:$("caseSel").value,scope:$("authScope").value,attestation:$("authAtt").value})});
 $("authMsg").innerHTML="✅ Authorization recorded in case file."; await loadGraph();
 }catch(e){ $("authMsg").textContent="⚠ "+e.message; } }

let pollTimer=null, seenResults=0, seenJobId=null;

/* LOUD MODE easter egg: self-test only, simulated alerts, real noise */
let loudCtx=null, loudNodes=[];
let loudRain=null;
function loudStop(){ loudNodes.forEach(n=>{try{n.stop()}catch(e){}}); loudNodes=[];
 if(loudRain){clearInterval(loudRain); loudRain=null;}
 document.querySelectorAll(".frown-rain").forEach(e=>e.remove());
 document.body.classList.remove("loud-flash"); const b=$("loudBanner"); if(b)b.remove(); }
function frownyRain(){ const faces=[":(",":-(","=('",":'(","D:",">:(",":/",";_;","T_T","ಠ_ಠ"];
 loudRain=setInterval(()=>{ const el=document.createElement("div"); el.className="frown-rain";
  el.textContent=faces[Math.floor(Math.random()*faces.length)];
  el.style.left=(Math.random()*96)+"vw";
  el.style.fontSize=(18+Math.random()*44)+"px";
  el.style.animationDuration=(2.2+Math.random()*2.6)+"s";
  el.style.color=["#ffb300","#ff5252","#fff","#ff7a00"][Math.floor(Math.random()*4)];
  document.body.appendChild(el); setTimeout(()=>el.remove(),5200); },90); }
function loudSound(){ try{
 loudCtx=loudCtx||new (window.AudioContext||window.webkitAudioContext)();
 const t0=loudCtx.currentTime;
 for(let i=0;i<6;i++){ const o=loudCtx.createOscillator(), g=loudCtx.createGain();
  o.type="sawtooth"; o.frequency.setValueAtTime(620,t0+i*0.9);
  o.frequency.linearRampToValueAtTime(1240,t0+i*0.9+0.45);
  o.frequency.linearRampToValueAtTime(620,t0+i*0.9+0.9);
  g.gain.setValueAtTime(0.0001,t0+i*0.9);
  g.gain.exponentialRampToValueAtTime(0.5,t0+i*0.9+0.05);
  g.gain.exponentialRampToValueAtTime(0.0001,t0+i*0.9+0.9);
  o.connect(g).connect(loudCtx.destination); o.start(t0+i*0.9); o.stop(t0+i*0.9+0.95);
  loudNodes.push(o); }
 [233,294,370].forEach(f=>{ const o=loudCtx.createOscillator(), g=loudCtx.createGain();
  o.type="square"; o.frequency.value=f;
  g.gain.setValueAtTime(0.0001,t0); g.gain.exponentialRampToValueAtTime(0.35,t0+0.08);
  g.gain.setValueAtTime(0.35,t0+1.6); g.gain.exponentialRampToValueAtTime(0.0001,t0+2.1);
  o.connect(g).connect(loudCtx.destination); o.start(t0); o.stop(t0+2.2); loudNodes.push(o); });
}catch(e){} }

async function loudRealAlert(target){
 const dest=prompt("Your OWN Discord/Slack webhook URL, or your own email address:\n(only endpoints you control — recipient must have opted in)");
 if(!dest)return;
 if(!confirm("Confirm: "+dest+" is yours / the recipient opted in to LOUD alerts."))return;
 const body={target,confirm_own:true};
 if(dest.includes("@")&&!dest.startsWith("http")) body.email=dest; else body.webhook_url=dest;
 try{ const r=await api("/api/loud_alert",{method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify(body)});
  toast("🚨 LOUD alert sent", r.sent.join(" · ")); loudSound();
 }catch(e){ toast("LOUD alert failed", e.message); } }

let crtOn=false,crtSeq=0,crtTimer=null,crtLastTrue=Date.now();
function toggleCRT(){ crtOn=!crtOn;
 $("crtWrap").style.display=crtOn?"block":"none";
 $("crtBtn").textContent=crtOn?"Hide CRT":"Show CRT";
 if(crtOn){ crtPoll(); crtTimer=setInterval(crtPoll,700); }
 else clearInterval(crtTimer); }
function crtLine(html,cls){ const box=$("crtText"); if(!box)return;
 const d=document.createElement("div"); d.className="ln "+(cls||""); d.innerHTML=html; d.style.animationDuration=CRT_SPEEDS[crtSpeedI][2];
 box.appendChild(d); while(box.children.length>60)box.removeChild(box.firstChild); }
async function crtPoll(){ try{
 const r=await api("/api/term?since="+crtSeq);
 (r.lines||[]).forEach(l=>{ crtSeq=Math.max(crtSeq,l.seq); crtLastTrue=Date.now();
   crtLine(`<span class="src">[${esc(l.t)} ${esc(l.src)}]</span> ${esc(l.line)}`); });
 const quiet=Math.round((Date.now()-crtLastTrue)/1000);
 $("crtHeart").textContent=quiet<3?"● true live":"● true live · last true line "+quiet+"s ago (tool working quietly)";
 if(quiet>0&&quiet%8===0&&r.lines&&!r.lines.length)
   crtLine(`· heartbeat — still working, no new output for ${quiet}s ·`,"hb");
 }catch(e){} }


const CRT_COLORS=[["amber","#ffb300"],["phosphor green","#33ff66"],["cyan","#22d3ee"],
 ["magenta","#ff4dff"],["ice white","#e8f4ff"],["alert red","#ff5040"]];
const CRT_SPEEDS=[["slow",1400,"0.7s"],["normal",700,"0.35s"],["fast",300,"0.15s"],["turbo",120,"0.06s"]];
let crtColorI=0,crtSpeedI=1,crtBig=false;
function crtKnobColor(){ crtColorI=(crtColorI+1)%CRT_COLORS.length;
 const [name,hex]=CRT_COLORS[crtColorI];
 const box=$("crtText"); box.style.color=hex;
 box.style.textShadow=`0 0 6px ${hex}99,0 0 2px ${hex}`;
 document.querySelector(".crt-screen").style.boxShadow=
   `inset 0 0 60px #000,inset 0 0 18px ${hex}55`;
 $("knobColor").style.background=`radial-gradient(circle at 35% 30%,${hex},#2c251b)`;
 $("knobColor").style.transform=`rotate(${crtColorI*60}deg)`;
 crtLine(`· phosphor: ${name} ·`,"hb"); }
function crtKnobSpeed(){ crtSpeedI=(crtSpeedI+1)%CRT_SPEEDS.length;
 const [name,ms,dur]=CRT_SPEEDS[crtSpeedI];
 $("knobSpeed").style.transform=`rotate(${crtSpeedI*90}deg)`;
 document.querySelectorAll("#crtText .ln").forEach(el=>el.style.animationDuration=dur);
 if(crtOn){ clearInterval(crtTimer); crtTimer=setInterval(crtPoll,ms); }
 crtLine(`· cascade speed: ${name} ·`,"hb"); }
function crtTextSize(){ crtBig=!crtBig;
 $("crtText").classList.toggle("big",crtBig);
 $("crtSizeBtn").textContent="Text: "+(crtBig?"L":"S"); }

async function loudMode(target){
 if(!confirm("LOUD MODE is a self-test easter egg.\n\nConfirm: "+target+" is YOUR OWN username/email, and you want the full simulated notification storm (loud sounds included). No real emails or resets are sent to anyone."))
  return;
 document.body.classList.add("loud-flash");
 const banner=document.createElement("div"); banner.id="loudBanner";
 banner.innerHTML="🚨 YOU ARE BEING INVESTIGATED 🚨<br><span style='font-size:15px'>"
  +esc(target)+" — simulated alert storm · self-test · nothing was sent anywhere</span>"
  +"<br><button onclick='loudStop()'>MAKE IT STOP</button>";
 document.body.appendChild(banner);
 loudSound(); frownyRain();
 $("jobCard").style.display="block"; $("results").innerHTML=""; $("log").textContent="";
 const alerts=["password reset requested","new sign-in from unknown device","username lookup detected",
  "recovery email changed?","two-factor prompt triggered","account recovery started",
  "suspicious activity alert","login code sent","profile viewed by investigator",
  "security checkup recommended","session revoked everywhere","YOU ARE BEING INVESTIGATED"];
 for(let i=0;i<alerts.length;i++){
  $("log").textContent+=`[SIMULATED] 🔔 ${alerts[i]} — would have notified ${target}\n`;
  $("bar").style.width=Math.round((i+1)/alerts.length*100)+"%";
  $("pct").textContent=Math.round((i+1)/alerts.length*100)+"%";
  $("jobState").textContent="LOUD MODE — simulated alert "+(i+1)+"/"+alerts.length;
  await new Promise(r=>setTimeout(r,420)); }
 $("results").innerHTML=`<div class="card"><b>🚨 LOUD MODE report card — ${esc(target)}</b>
  <p class="small">A real loud enumeration would have generated ${alerts.length} notifications
  for this account. This run generated <b>zero</b> — every alert above was simulated locally,
  no resets were requested, no mail was sent. If that storm would have reached you,
  your account alerting works. If it wouldn't… now you know.</p>
  <button onclick="loudStop()">Silence the klaxon</button>
  <button onclick="loudRealAlert('${esc(target)}')">📡 Send a REAL loud alert to my own webhook/email</button></div>`;
 toast("LOUD MODE complete","Simulated only. Nothing was sent to anyone."); }

async function startEnum(){ if(STANDALONE){toast('Standalone export','Enumeration cannot run here — open the live app.');return;} const target=$("target").value.trim(); if(!target)return;
 if($("recipeSel").value==="loud-mode"){ loudMode(target); return; }
 if(STANDALONE){alert("Standalone catalog: install the suite to run enumeration.");return;}
 $("jobCard").style.display="block"; $("results").innerHTML=""; $("log").textContent="";
 $("bar").className="bar"; $("goBtn").disabled=true;
 try{ const {job_id}=await api("/api/enumerate",{method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify({target,case_id:$("caseSel").value,
     include_offensive:$("incOff").checked,include_installed_tools:$("incTools").checked,
     recipe_id:$("recipeSel").value||null,no_proxy:$("noProxy").checked})});
  clearInterval(pollTimer); pollTimer=setInterval(()=>pollJob(job_id),350); pollJob(job_id);
 }catch(e){ $("jobState").textContent="⚠ "+e.message; $("goBtn").disabled=false; } }
async function pollJob(id){ let j; try{ j=await api("/api/jobs/"+id); }catch(e){return;}
 $("bar").style.width=j.percent+"%"; $("pct").textContent=Math.round(j.percent)+"%";
 $("jobState").textContent=j.status+" — "+j.current;
 $("jobMeta").textContent=`step ${Math.floor(j.done_steps)}/${j.total_steps} · ${j.elapsed_s}s elapsed`+
   (j.eta_s!=null?` · ~${j.eta_s}s left`:"")+` · ${j.errors.length} errors`;
 $("log").textContent=j.events.map(e=>`[${e.t}s] ${e.msg}`).join("\n");
 $("log").scrollTop=$("log").scrollHeight;
 if(seenJobId!==j.id){seenJobId=j.id;seenResults=0;}
 if(j.results.length>seenResults){
   j.results.slice(seenResults).forEach(r=>{
     if(r.error) toast("✗ "+(r.module||r.tool)+" failed", r.error, null, true);
     else toast("✓ "+(r.module||r.tool)+" finished",
       r.summary+" — pack ready in Workspace, enumeration may still be running.",
       r.evidence_id); });
   seenResults=j.results.length; loadCases(); }
 $("chips").innerHTML=j.results.map(r=>`<span class="chip ${r.error?"bad":"ok"}">${r.error?"✗":"✓"} ${esc(r.module||r.tool)}</span>`).join("")
   +(j.status==="running"?`<span class="chip run">● ${esc(j.current)}</span>`:"");
 if(j.status!=="running"){ clearInterval(pollTimer); $("goBtn").disabled=false;
  $("bar").className="bar "+(j.errors.length&&!j.results.some(r=>!r.error)?"err":"done");
  $("results").innerHTML=j.results.map(r=>`<div class="card" style="margin:8px 0">
    <b>${esc(r.module||r.tool)}</b> ${r.error?`<span class="pill p-offensive">error</span>`:`<span class="pill p-ok">done</span>`}
    <div class="small">${esc(r.summary||r.error)}</div>
    ${r.evidence_id?`<button class="btn2" onclick="openPack('${r.evidence_id}')">📦 View pack</button>`:""}
    ${(r.links||[]).length?`<div class="small" style="margin:6px 0">${[...new Set(r.links.map(l=>l.category))].map(c=>
      `<div style="margin:4px 0"><b>${esc(c)}:</b> ${r.links.filter(l=>l.category===c).map(l=>
        `<a href="${esc(l.url)}" target="_blank" rel="noopener">${esc(l.name)}</a>`).join(" · ")}</div>`).join("")}</div>`:""}
    ${(r.entities_added||[]).length?`<div class="small mut">+${r.entities_added.length} entities: ${
      r.entities_added.slice(0,12).map(e=>esc(e.type)+":"+esc(e.value)).join(" · ")}</div>`:""}</div>`).join("");
  toast("Enumeration complete", j.results.filter(r=>!r.error).length+" searches finished, "+
    j.errors.length+" errors. All packs are in the Workspace.");
  await loadCases(); } }

/* catalog */
function divColor(d){ let h=0; for(const c of (d||""))h=(h*31+c.charCodeAt(0))%COLORS.length; return COLORS[h]; }
function renderCatalog(){ const q=$("catQ").value.toLowerCase(), div=$("catDiv").value, risk=$("catRisk").value;
 const list=CATALOG.filter(t=>(!div||t.division===div)&&(!risk||t.risk===risk)&&
   (!q||JSON.stringify(t).toLowerCase().includes(q)));
 $("catCount").textContent=list.length+" of "+CATALOG.length+" tools · click any card for its full descriptor";
 $("catGrid").innerHTML=list.map(t=>`<div class="card tool" onclick="showDesc('${t.id}')"
   style="border-top:4px solid ${divColor(t.division)}">
  <b style="font-size:18px">${esc(t.name)}</b>
  <div><span class="pill p-div">${esc(t.division)}</span><span class="pill p-${t.risk}">${esc(t.risk)}</span>
  ${t.health==="dead"?'<span class="pill p-dead">dead</span>':""}
  ${t.api_key?'<span class="pill p-active">API key</span>':'<span class="pill p-ok">no key</span>'}</div>
  <p class="small">${esc(t.description)}</p>
  <div class="small mut">replaces <b>${esc(t.replaces)}</b> · closeness ${t.closeness}/5</div>
  <div class="meter"><i style="width:${t.closeness*20}%"></i></div>
  <div class="small mut">in: ${(t.inputs||[]).join(", ")}</div></div>`).join(""); }
function showDesc(id){ const t=CATALOG.find(x=>x.id===id); if(!t)return;
 const doc=DOCTOR.find(d=>d.id===id);
 $("descBody").innerHTML=`<h2 style="margin:0">${esc(t.name)}</h2>
 <div><span class="pill p-div">${esc(t.division)}</span><span class="pill p-${t.risk}">${esc(t.risk)}</span>
 ${doc?(doc.installed?'<span class="pill p-ok">installed ✓</span>':'<span class="pill p-no">not installed</span>'):""}</div>
 <p>${esc(t.description)}</p><p class="small"><b>Does not:</b> ${esc(t.does_not)}</p>
 <table>
 <tr><td class="mut">Replaces</td><td>${esc(t.replaces)} (closeness ${t.closeness}/5)</td></tr>
 <tr><td class="mut">Inputs</td><td>${(t.inputs||[]).join(", ")}</td></tr>
 <tr><td class="mut">Outputs</td><td>${(t.outputs||[]).join(", ")}</td></tr>
 <tr><td class="mut">Creates</td><td>${(t.creates||[]).join(", ")}</td></tr>
 <tr><td class="mut">License</td><td>${esc(t.license)}</td></tr>
 <tr><td class="mut">Source</td><td><a href="${esc(t.repo)}" target="_blank" rel="noopener">${esc(t.repo)}</a></td></tr>
 <tr><td class="mut">Install</td><td><code>${esc(t.install)}</code></td></tr>
 <tr><td class="mut">API key</td><td>${t.api_key?"required — ":"not required. "}${esc(t.api_key_note||"")}</td></tr>
 <tr><td class="mut">OPSEC</td><td>${esc(t.opsec)}</td></tr>
 <tr><td class="mut">Health</td><td>${esc(t.health)}${t.last_verified?" · verified "+esc(t.last_verified):" · not yet verified in this build — Doctor checks your machine"}</td></tr>
 ${t.launch_note?`<tr><td class="mut">Launch</td><td>${esc(t.launch_note)}</td></tr>`:""}
 ${t.command_template?`<tr><td class="mut">Command</td><td><code>${esc(t.command_template.join(" "))}</code></td></tr>`:""}
 </table>`;
 $("descRun").onclick=()=>{ $("descDlg").close(); pickToolById(id); };
 $("descDlg").showModal(); }
function renderGlossary(){ const q=$("glossQ").value.toLowerCase();
 const list=GLOSSARY.filter(t=>!q||(t.term+" "+t.definition).toLowerCase().includes(q));
 $("glossCount").textContent=list.length+" of "+GLOSSARY.length+" terms";
 $("glossGrid").innerHTML=list.map((t,i)=>`<div class="card" style="border-top:4px solid ${COLORS[i%COLORS.length]}">
  <b>${esc(t.term)}</b><p class="small">${esc(t.definition)}</p>
  ${(t.see_also||[]).length?`<div class="small mut">see also: ${t.see_also.map(s=>
    `<a href="#" onclick="jumpTerm('${esc(s).replace(/'/g,"")}');return false">${esc(s)}</a>`).join(" · ")}</div>`:""}
  </div>`).join(""); }
function jumpTerm(s){ $("glossQ").value=s; renderGlossary(); window.scrollTo({top:0,behavior:"smooth"}); }

/* workspace viz */
let nodes=[],drag=null,zoom=1,pan={x:0,y:0};
function drawWorkspace(){ const ents=GRAPH.entities, edges=GRAPH.edges;
 $("stats").innerHTML=[["Entities",ents.length],["Links",edges.length],["Evidence",GRAPH.evidence.length],
  ["Authorizations",GRAPH.authorizations.length],["Catalog tools",CATALOG.length],["Glossary terms",GLOSSARY.length]]
  .map(([k,v],i)=>`<div class="stat" style="border-top:4px solid ${COLORS[i%COLORS.length]}"><b>${v}</b>${k}</div>`).join("");
 const cv=$("graph"),ctx=cv.getContext("2d"); cv.width=cv.clientWidth*2; cv.height=860;
 const types=[...new Set(ents.map(e=>e.type))];
 nodes=ents.map((e,i)=>{const a=i/Math.max(ents.length,1)*Math.PI*2;
   return {...e,x:cv.width/2+Math.cos(a)*cv.width*.36,y:cv.height/2+Math.sin(a)*cv.height*.36,
           c:COLORS[types.indexOf(e.type)%COLORS.length]};});
 const byId=Object.fromEntries(nodes.map(n=>[n.id,n]));
 function draw(){ ctx.clearRect(0,0,cv.width,cv.height); ctx.save();
  ctx.translate(pan.x,pan.y); ctx.scale(zoom,zoom);
  ctx.strokeStyle="rgba(120,140,255,.35)"; ctx.lineWidth=2;
  edges.forEach(e=>{const a=byId[e.src],b=byId[e.dst]; if(!a||!b)return;
    ctx.beginPath();ctx.moveTo(a.x,a.y);ctx.lineTo(b.x,b.y);ctx.stroke();});
  nodes.forEach(n=>{ ctx.fillStyle=n.c; ctx.shadowColor=n.c; ctx.shadowBlur=18;
    ctx.beginPath();ctx.arc(n.x,n.y,16,0,7);ctx.fill(); ctx.shadowBlur=0;
    ctx.fillStyle="#ffe9b0"; ctx.font="22px ui-monospace,monospace"; ctx.textAlign="center";
    ctx.fillText(String(n.value).slice(0,26),n.x,n.y-26);
    ctx.fillStyle="#a97e2f"; ctx.font="17px ui-monospace,monospace"; ctx.fillText(n.type,n.x,n.y+38); });
  ctx.restore();
  if(!nodes.length){ctx.fillStyle="#9aa6d6";ctx.font="28px system-ui";ctx.textAlign="center";
    ctx.fillText("No entities yet — run an enumeration.",cv.width/2,cv.height/2);} }
 draw(); cv._draw=draw;
 cv.onmousedown=e=>{const r=cv.getBoundingClientRect();
   const mx=(e.clientX-r.left)*2,my=(e.clientY-r.top)*2;
   drag=nodes.find(n=>Math.hypot(n.x*zoom+pan.x-mx,n.y*zoom+pan.y-my)<34)||null;};
 cv.onmousemove=e=>{if(!drag)return;const r=cv.getBoundingClientRect();
   drag.x=((e.clientX-r.left)*2-pan.x)/zoom; drag.y=((e.clientY-r.top)*2-pan.y)/zoom; draw();};
 cv.onmouseup=()=>drag=null;
 cv.onwheel=e=>{e.preventDefault(); zoom=Math.min(3,Math.max(.3,zoom*(e.deltaY<0?1.1:.9))); draw();};
 /* donut */
 const counts={}; ents.forEach(e=>counts[e.type]=(counts[e.type]||0)+1);
 const dc=$("donut"),dctx=dc.getContext("2d"); dc.width=dc.clientWidth*2; dc.height=440;
 let ang=-Math.PI/2; const tot=Math.max(ents.length,1);
 Object.entries(counts).forEach(([k,v],i)=>{const sweep=v/tot*Math.PI*2;
   dctx.fillStyle=COLORS[i%COLORS.length]; dctx.beginPath();
   dctx.moveTo(dc.width*.32,dc.height/2);
   dctx.arc(dc.width*.32,dc.height/2,dc.height*.42,ang,ang+sweep); dctx.fill(); ang+=sweep;
   dctx.font="24px system-ui"; dctx.fillText(`■ ${k}: ${v}`,dc.width*.58,70+i*38);});
 dctx.fillStyle="#070500"; dctx.beginPath();
 dctx.arc(dc.width*.32,dc.height/2,dc.height*.24,0,7); dctx.fill();
 /* geo */
 const gc=$("geo"),gctx=gc.getContext("2d"); gc.width=gc.clientWidth*2; gc.height=440;
 gctx.strokeStyle="rgba(0,229,255,.25)";
 for(let i=0;i<=12;i++){gctx.beginPath();gctx.moveTo(gc.width*i/12,0);gctx.lineTo(gc.width*i/12,gc.height);gctx.stroke();}
 for(let i=0;i<=6;i++){gctx.beginPath();gctx.moveTo(0,gc.height*i/6);gctx.lineTo(gc.width,gc.height*i/6);gctx.stroke();}
 let plotted=0;
 ents.forEach(e=>{try{const m=JSON.parse(e.meta||"{}");
   if(m.lat!=null&&m.lon!=null){const x=(m.lon+180)/360*gc.width,y=(90-m.lat)/180*gc.height;
     gctx.fillStyle="#6ec3ff";gctx.shadowColor="#6ec3ff";gctx.shadowBlur=16;
     gctx.beginPath();gctx.arc(x,y,9,0,7);gctx.fill();gctx.shadowBlur=0;
     gctx.fillStyle="#eef1ff";gctx.font="20px system-ui";gctx.fillText(e.value,x+14,y);plotted++;}}catch(_){}});
 if(!plotted){gctx.fillStyle="#9aa6d6";gctx.font="24px system-ui";gctx.textAlign="center";
   gctx.fillText("No geo-tagged entities in this case yet.",gc.width/2,gc.height/2);}
 /* division bars */
 const divs={}; CATALOG.forEach(t=>divs[t.division]=(divs[t.division]||0)+1);
 const bc=$("bars"),bctx=bc.getContext("2d"); bc.width=bc.clientWidth*2; bc.height=520;
 const rows=Object.entries(divs).sort((a,b)=>b[1]-a[1]), max=Math.max(...rows.map(r=>r[1]),1);
 rows.forEach(([k,v],i)=>{const y=26+i*(bc.height-40)/rows.length,h=(bc.height-40)/rows.length-12;
   bctx.fillStyle="#9aa6d6";bctx.font="21px system-ui";bctx.textAlign="right";
   bctx.fillText(k,bc.width*.34,y+h*.75);
   const grad=bctx.createLinearGradient(bc.width*.36,0,bc.width*.95,0);
   grad.addColorStop(0,COLORS[i%COLORS.length]);grad.addColorStop(1,"#ff7b00");
   bctx.fillStyle=grad;const w=(bc.width*.58)*v/max;
   bctx.beginPath();bctx.roundRect(bc.width*.36,y,w,h,10);bctx.fill();
   bctx.fillStyle="#eef1ff";bctx.textAlign="left";bctx.fillText(v,bc.width*.36+w+12,y+h*.75);});
 /* timeline */
 $("timeline").innerHTML=GRAPH.evidence.length?GRAPH.evidence.map(e=>
   `<div style="padding:7px 0;border-bottom:1px solid #26306b"><span class="pill p-div">${esc(e.tool)}</span>
    ${esc(e.summary)}<div class="mut">${esc(e.created)} · sha256 ${esc(e.sha256.slice(0,16))}…</div></div>`).join("")
   :'<span class="mut">Nothing yet.</span>'; }
async function addEntity(){ const v=$("entVal").value.trim(); if(!v)return;
 await api("/api/entities",{method:"POST",headers:{"Content-Type":"application/json"},
  body:JSON.stringify({case_id:$("caseSel").value,type:$("entType").value,value:v})});
 $("entVal").value=""; await loadCases(); drawWorkspace(); }
function exportCase(fmt){ window.open("/api/export_case?case_id="+$("caseSel").value+"&fmt="+fmt); }
function renderEvidence(){ $("evList").innerHTML=GRAPH.evidence.length?GRAPH.evidence.map(e=>
 `<div class="pack" onclick="openPack('${e.id}')" style="padding:9px 0;border-bottom:1px solid #3a2800"><b>${esc(e.tool)}</b> → ${esc(e.target)} <span class="pill p-ok">VIEW PACK</span>
  <div>${esc(e.summary)}</div><div class="mut">${esc(e.created)} · sha256 <code>${esc(e.sha256)}</code></div></div>`).join("")
 :'<span class="mut">No evidence yet in this case.</span>'; }
async function loadDoctor(){ if(STANDALONE){$("docSummary").innerHTML=
  '<p class="mut">Standalone catalog — Doctor runs in the installed suite.</p>';return;}
 DOCTOR=await api("/api/doctor"); const ok=DOCTOR.filter(d=>d.installed).length;
 $("docSummary").innerHTML=`<div class="barwrap"><div class="bar done" style="width:${DOCTOR.length?ok/DOCTOR.length*100:0}%"></div></div>
 <p><b>${ok}/${DOCTOR.length}</b> catalog tools installed and ready on this machine.</p>`;
 $("docTable").innerHTML="<tr><th>Tool</th><th>Division</th><th>Status</th><th>Install</th></tr>"+
  DOCTOR.map(d=>`<tr><td><b>${esc(d.name)}</b></td><td>${esc(d.division)}</td>
   <td>${d.installed?'<span class="pill p-ok">installed ✓</span>':'<span class="pill p-no">not installed</span>'}</td>
   <td class="small"><code>${esc(d.install||"")}</code></td></tr>`).join(""); }

function tickClock(){ const d=new Date();
 $("utcClock").textContent=d.toISOString().slice(11,19)+" UTC"; }
setInterval(tickClock,1000);
function refreshThreat(){ const el=$("threatLvl"); if(!el)return;
 const auth=GRAPH.authorizations.length, ents=GRAPH.entities.length;
 el.textContent="THREAT LVL: "+(auth?"ELEVATED — OFFENSIVE ARMED":ents?"GUARDED":"NO INPUT");
 const bits=["DAY RUINER PROTOCOL ONLINE","ENTITIES "+ents,"EVIDENCE "+GRAPH.evidence.length,
  auth?"AUTHORIZATION ON FILE":"NO AUTHORIZATION RECORDED",
  "CATALOG "+CATALOG.length+" TOOLS","GLOSSARY "+GLOSSARY.length+" TERMS"];
 GRAPH.evidence.slice(0,4).forEach(e=>bits.push(e.tool.toUpperCase()+": "+e.summary.toUpperCase().slice(0,70)));
 $("tickerText").textContent="ALERT: "+bits.join("  ///  ")+"  ///"; }

/* evidence packs + notifications */
let PACKS=[];
async function loadPacks(){ const id=$("caseSel").value; if(!id||STANDALONE)return;
 try{ PACKS=await api("/api/packs?case_id="+id); }catch(e){ PACKS=[]; }
 $("packGrid").innerHTML=PACKS.length?PACKS.map(pk=>`
  <div class="card pack" onclick="openPack('${pk.id}')" style="margin:0">
   <b>${esc(pk.tool)}</b> <span class="pill p-ok">PACK</span>
   <div class="small">${esc(pk.summary)}</div>
   <div class="small mut">target ${esc(pk.target)} · ${esc(String(pk.created).slice(0,19).replace("T"," "))}</div>
   <div class="small"><code>${esc(pk.folder||"")}</code></div>
   <div class="small mut">sha256 ${esc(pk.sha256.slice(0,16))}…</div></div>`).join("")
  :'<span class="mut">No packs yet — run an enumeration.</span>'; }
async function openPack(id){ if(!id)return;
 document.querySelector('[data-tab="work"]').click();
 const d=await api("/api/pack?id="+id);
 const ents=d.manifest.entities_added||[];
 const counts={}; ents.forEach(e=>counts[e.type]=(counts[e.type]||0)+1);
 const max=Math.max(...Object.values(counts),1);
 $("packViewer").innerHTML=`<div class="card" style="border-color:#ffb300">
  <div class="row" style="justify-content:space-between">
   <h3 style="margin:0">📦 ${esc(d.tool)} → ${esc(d.target)}</h3>
   <span><a class="btn2" href="/api/pack_download?id=${d.id}">⬇ Download pack (.zip)</a>
   <button class="btn2" onclick="$('packViewer').innerHTML=''">Close</button></span></div>
  <p>${esc(d.summary)}</p>
  <div class="small mut">folder <code>${esc(d.folder)}</code> · ${esc(d.created)} · sha256 <code>${esc(d.sha256)}</code></div>
  <h4>Entities discovered (${ents.length})</h4>
  ${Object.entries(counts).map(([k,v])=>`<div class="typebar"><span style="width:90px">${esc(k)}</span>
    <i style="width:${Math.round(v/max*220)}px"></i><b>${v}</b></div>`).join("")||'<span class="mut">none</span>'}
  <div style="margin:8px 0">${ents.map(e=>`<span class="chip">${esc(e.type)}: ${esc(e.value)}</span>`).join("")}</div>
  <h4>Files in pack</h4>
  <div class="small">${Object.keys(d.files).map(f=>`<code>${esc(f)}</code>`).join(" ")}</div>
  ${(()=>{try{const r=JSON.parse(d.files["result.json"]||"{}");const pv=(r.raw||{}).pivots||[];
    const gl=(r.raw||{}).geo_links||[]; if(!pv.length&&!gl.length)return "";
    return "<h4>Reverse image / facial pivots</h4>"+pv.map(x=>
     `<div class="small" style="padding:4px 0">🔎 <a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.engine)}</a>
      <span class="mut">${esc(x.note)}${x.deep_link?"":" (open + upload)"}</span></div>`).join("")
     +(gl.length?"<h4>Geolocation</h4>"+gl.map(x=>
     `<div class="small" style="padding:4px 0">🌍 <a href="${esc(x.url)}" target="_blank" rel="noopener">${esc(x.service)}</a></div>`).join(""):"");
   }catch(e){return ""}})()}
  <h4>Raw result</h4><pre class="log" style="height:280px">${esc(d.files["raw.txt"]||"")}</pre>
 </div>`;
 $("packViewer").scrollIntoView({behavior:"smooth"}); }
function toast(title,msg,evidenceId,bad){
 const el=document.createElement("div"); el.className="toast"+(bad?" bad":"");
 el.innerHTML=`<b>${esc(title)}</b><div class="small">${esc(msg)}</div>`+
  (evidenceId?`<button class="btn2" style="margin-top:8px">📦 View evidence pack →</button>`:"");
 if(evidenceId) el.querySelector("button").onclick=async()=>{
   await loadCases(); openPack(evidenceId); el.remove(); };
 $("toasts").appendChild(el);
 setTimeout(()=>{el.style.opacity="0"; setTimeout(()=>el.remove(),400);},12000);
 if(window.Notification&&Notification.permission==="granted"){
   try{ const n=new Notification("DAY RUINER PROTOCOL — "+title,{body:msg});
     n.onclick=async()=>{ window.focus(); await loadCases(); if(evidenceId)openPack(evidenceId); };
   }catch(e){} } }
async function enableNotifications(){
 if(!window.Notification){alert("This browser has no Notification API.");return;}
 const perm=await Notification.requestPermission();
 toast("Notifications "+perm, perm==="granted"
   ?"You will be pinged as each search finishes, even mid-enumeration."
   :"In-app toasts will still fire for every finished search."); }


/* exact per-tool / per-module commands, shared by recipes + tool picker */
const toolById=id=>CATALOG.find(t=>t.id===id);
const EXAMPLE_TARGET={username:"johndoe",email:"jane@example.com",domain:"example.com",
 url:"https://example.com",ip:"8.8.8.8",host:"host.example.com",network:"192.168.1.0/24",
 file:"path/to/file",image:"path/to/image.jpg",audio:"path/to/clip.wav",hash:"<64-hex-digits>",
 wallet:"<wallet-address>",phone:"+1-555-0100",person:"Jane Doe",org:"Example Org",
 location:"city, country",target:"<target>"};
const targetHint=t=>"<"+((t.inputs||[])[0]||"target")+">";
const suiteCmd=t=>"drp tool "+t.id+" "+targetHint(t);
const directCmd=t=>t.command_template
 ? t.command_template.join(" ").split("{target}").join(targetHint(t)) : null;
const MODULE_CMD={dns:"drp-dns-<domain>",rdap_domain:"drp-rdap-<domain>",rdap_ip:"drp-rdap-<ip>",
 whois:"drp-whois-<domain>",tls:"drp-tls-<domain>",http_probe:"drp-http-<domain>",
 email:"drp-email-<email>",people:"drp-people-<name>",phone:"drp-phone-<number>",
 username:"drp-username-<username>",port_scan:"drp-ports-<domain-or-ip>",
 banner:"drp-banner-<host:port>",subdomains:"drp-subdomains-<domain>",
 file:"drp-file-<path>",hash_id:"drp-hash-<hash>",wallet_id:"drp-wallet-<address>",
 image:"drp-image-<image-url-or-path>",voice:"drp-voice-<audio-path>",
 reverse_dns:"python day_ruiner_protocol.py native reverse_dns <ip>"};
function toolCommandLines(t){
 const direct=directCmd(t);
 return `<div>Suite command (works in the command bar below and in a terminal): <code>${esc(suiteCmd(t))}</code>
   <button class="btn2" onclick="pickToolById('${t.id}')">⌘ type this command for me</button></div>`+
  (direct?`<div>Direct command (the tool itself, in any terminal, no suite needed): <code>${esc(direct)}</code></div>`
   :`<div>Direct command: none — this is a console / web / service tool, it has no one-shot CLI.
     Launch it exactly like this: ${esc(t.launch_note||"")} (install: <code>${esc(t.install||"")}</code>).
     Running <code>${esc(suiteCmd(t))}</code> prints those launch instructions instead of pretending to run it.</div>`)+
  `<div class="mut">Replace ${esc(targetHint(t))} with ${(t.inputs||["target"]).join(" or ")} — e.g. <code>drp tool ${t.id} ${esc(EXAMPLE_TARGET[(t.inputs||[])[0]]||"<target>")}</code>.
   Install if Doctor says it is missing: <code>${esc(t.install||"")}</code>${t.risk==="offensive"
   ?' <span class="pill p-offensive">offensive — refuses to run until an authorization + scope is recorded in the selected case (below)</span>':""}</div>`; }
function recipeToolNames(r){ return r.tools.map(id=>{const t=toolById(id);
 return t?t.name+" ("+suiteCmd(t)+")":id;}).join(" · "); }
function recipeModuleNames(r){ return r.modules.map(m=>{const n=NATIVE[m];
 return (n?n.name:m)+" ("+(MODULE_CMD[m]||m)+")";}).join(" · "); }

/* custom scrollable dropdowns: native <select> stretched the page sideways
   on long option text; these panels scroll and wrap inside the card */
function toggleDD(panelId,ev){ if(ev)ev.stopPropagation();
 const panel=$(panelId), opening=panel.hidden;
 document.querySelectorAll(".ddPanel").forEach(p=>p.hidden=true);
 panel.hidden=!opening;
 if(opening){ const s=panel.querySelector(".ddSearch"); if(s){s.value="";filterDD(panel.querySelector(".ddList").id,"");s.focus();} } }
function closeDDs(){ document.querySelectorAll(".ddPanel").forEach(p=>p.hidden=true); }
document.addEventListener("click",e=>{ if(!e.target.closest||!e.target.closest(".dd"))closeDDs(); });
document.addEventListener("keydown",e=>{ if(e.key==="Escape")closeDDs(); });
function filterDD(listId,q){ q=(q||"").toLowerCase();
 $(listId).querySelectorAll(".ddItem,.ddHead").forEach(el=>{
  el.style.display=(!q||el.textContent.toLowerCase().includes(q))?"":"none"; }); }
function markSel(listId,id){ $(listId).querySelectorAll(".ddItem").forEach(el=>
 el.classList.toggle("sel",el.dataset.id===id)); }


/* verbose recipe instructions (v1.1.7) */
function recipeInstructionsHTML(r){ const i=r.instructions||{};
 const sec=(t,b)=>b?`<div style="margin-top:8px"><b>${t}</b><div>${esc(b)}</div></div>`:"";
 return `<div style="margin-top:10px;border-top:1px solid #ffb300;padding-top:8px">
  <b>📖 How to properly use this recipe</b>
  ${sec("When to use it:",i.when)}
  ${sec("Before you run it (prerequisites):",i.before)}
  ${sec("Exactly what to type as the target:",i.target)}
  ${(i.steps||[]).length?`<div style="margin-top:8px"><b>Step by step:</b>
   <ol style="margin:6px 0 0 18px;padding:0">${i.steps.map(s=>`<li>${esc(s)}</li>`).join("")}</ol></div>`:""}
  ${sec("What you get, and where it lands:",i.output)}
  ${sec("How to read the results:",i.read)}
  ${sec("If it comes back empty or errors:",i.fix)}
 </div>`; }
function howRecipesWorkHTML(){ return `<div class="card" style="margin:0">
 <b>🧪 How recipes work, step by step:</b>
 <ol style="margin:6px 0 0 18px;padding:0">
  <li>Open the <b>Enumeration recipe</b> dropdown above and click a recipe. A recipe is a preset
      investigation: a fixed list of built-in modules plus catalog tools, in a fixed order,
      for one kind of target (username, email, domain, image…).</li>
  <li><b>Read the recipe card that appears.</b> Every recipe now carries verbose instructions:
      when to use it, prerequisites (installs, API keys, authorization), exactly what to type
      as the target with an example, step-by-step running order, what output to expect and
      where it lands, how to interpret it, and what to do if it comes back empty.</li>
  <li>Select or create a <b>case</b> below the target box first, so every result files into
      cases.db + evidence_packs/ and builds the Workspace graph. Offensive recipes also need
      an authorization + scope recorded in that case, or their offensive steps refuse to run.</li>
  <li>Type the <b>target</b> exactly as the card specifies (bare domain, bare handle, full email,
      or drag &amp; drop an image/audio file) and press <b>ENUMERATE</b>.</li>
  <li><b>Built-in modules always run</b>, in the order listed on the card. <b>Catalog tools run
      only if</b> they are installed (Doctor tab tells you), have a one-shot CLI, and
      “also run installed catalog tools” is ticked. Console / web / service tools never
      auto-run — their card section gives exact launch or pivot-link instructions to follow
      manually after ENUMERATE, and says so plainly.</li>
  <li>Watch the live log and result chips; each finished piece toasts and files an evidence
      pack. Final results land in the results area, packs in Workspace, entities in the graph.</li>
  <li>Every module/tool on the card also shows its <b>exact individual command</b>, so you can
      re-run any single piece later from the command bar or a terminal without the whole recipe.</li>
 </ol>
 <div class="mut" style="margin-top:6px">No recipe = auto-detect: the suite detects the target type and runs every
 applicable module instead. Recipes are how you run a deliberate, repeatable investigation.</div></div>`; }

/* enumeration recipes */
function chooseRecipe(id){ const r=RECIPES.find(x=>x.id===id);
 $("recipeSel").value=id||"";
 $("recipeBtn").textContent=r
  ? r.name+" · "+r.style+" · for "+r.target_types.join("/")
    +(r.tools.length?" · tools: "+r.tools.map(t=>(toolById(t)||{}).name||t).join(", "):"")
  : "— no recipe (auto-detect modules) —";
 markSel("recipeList",id||""); closeDDs(); showRecipe(); }
function recipeOptions(){ $("recipeList").innerHTML=
 `<div class="ddItem" data-id="" tabindex="0" onclick="chooseRecipe('')">
   <b>— no recipe (auto-detect modules) —</b>
   <span class="ddSub">The suite detects the target type and runs every applicable module.</span></div>`+
 RECIPES.map(r=>`<div class="ddItem" data-id="${r.id}" tabindex="0" onclick="chooseRecipe('${r.id}')">
   <b>${esc(r.name)}</b> · ${esc(r.style)} · for ${esc(r.target_types.join("/"))}
   <span class="ddSub">${esc(r.description)}</span>
   <span class="ddSub">📖 verbose how-to instructions on its card: when, prerequisites, exact target, steps, output, interpretation, fixes</span>
   ${r.modules.length?`<span class="ddSub">modules: ${esc(recipeModuleNames(r))}</span>`:""}
   <span class="ddSub">tools: ${r.tools.length?esc(recipeToolNames(r)):"none"}</span></div>`).join("");
 $("recipeGrid").innerHTML=RECIPES.map(r=>`<div class="card tool" style="margin:0"
   onclick="loadRecipe('${r.id}')">
  <b>${esc(r.name)}</b> <span class="pill p-div">${esc(r.style)}</span>
  <p class="small">${esc(r.description)}</p>
  <p class="small mut">${esc(r.scenario)}</p>
  <div class="small">Modules: ${esc(r.modules.map(m=>(NATIVE[m]||{}).name||m).join(", ")||"none")}<br>
  Tools: ${esc(r.tools.map(id=>(toolById(id)||{}).name||id).join(", ")||"none")}</div>
  <details class="small" onclick="event.stopPropagation()">
   <summary>📖 How to properly use this recipe (verbose instructions)</summary>
   ${recipeInstructionsHTML(r)}
  </details>
  <details class="small" onclick="event.stopPropagation()">
   <summary>Exact tools + exact commands to run each one by itself later</summary>
   ${r.modules.map(m=>`<div style="margin:6px 0"><b>${esc((NATIVE[m]||{}).name||m)}</b> (built-in module <code>${esc(m)}</code>)<br>
     Run it alone: <code>${esc(MODULE_CMD[m]||m)}</code></div>`).join("")}
   ${r.tools.map(id=>{const t=toolById(id);return t?`<div style="margin:6px 0"><b>${esc(t.name)}</b> (<code>${esc(t.id)}</code>)${toolCommandLines(t)}</div>`:"";}).join("")}
  </details></div>`).join(""); }
function showRecipe(){ const r=RECIPES.find(x=>x.id===$("recipeSel").value);
 if(!r){$("recipeCard").innerHTML=howRecipesWorkHTML();return;}
 const offensive=r.modules.some(m=>NATIVE[m]&&NATIVE[m].risk==="offensive")
   ||r.tools.some(id=>{const t=toolById(id);return t&&t.risk==="offensive";});
 if(offensive)$("incOff").checked=true;
 $("recipeCard").innerHTML=`<div class="card" style="margin:0;border-color:#ffb300">
  <b>${esc(r.name)}</b> <span class="pill p-div">${esc(r.style)}</span>
  ${offensive?'<span class="pill p-offensive">offensive steps — authorization required</span>':""}
  <div>${esc(r.description)}</div><div class="mut">${esc(r.scenario)}</div>
  ${recipeInstructionsHTML(r)}
  <div style="margin-top:8px"><b>Exactly what this recipe runs</b> — type a ${esc(r.target_types.join(" or "))} in the target box
   below and press ENUMERATE. Built-in modules always run; catalog tools run only if they are installed
   (Doctor tab tells you) and “also run installed catalog tools” is ticked. Every piece can also be
   called up by itself later with the exact command shown under it:</div>
  ${r.modules.length?`<div style="margin-top:6px"><b>Built-in modules (${r.modules.length}):</b></div>`+
   r.modules.map(m=>{const n=NATIVE[m]||{};return `<div style="margin:6px 0 6px 14px">
     <b>${esc(n.name||m)}</b> (module <code>${esc(m)}</code>) <span class="pill p-${esc(n.risk||"passive")}">${esc(n.risk||"")}</span>
     <div class="mut">${esc(n.desc||"")}</div>
     <div>Run it alone later: <code>${esc(MODULE_CMD[m]||m)}</code> — in the command bar below or a terminal.</div></div>`;}).join("")
   :'<div style="margin-top:6px">Built-in modules: none.</div>'}
  ${r.tools.length?`<div style="margin-top:6px"><b>Catalog tools (${r.tools.length}):</b></div>`+
   r.tools.map(id=>{const t=toolById(id);if(!t)return `<div style="margin:6px 0 6px 14px"><code>${esc(id)}</code></div>`;
    return `<div style="margin:6px 0 6px 14px"><b>${esc(t.name)}</b> (<code>${esc(t.id)}</code>)
     <span class="pill p-div">${esc(t.division)}</span><span class="pill p-${esc(t.risk)}">${esc(t.risk)}</span>
     <div class="mut">${esc(t.description)} Takes: ${(t.inputs||[]).join(", ")||"target"}.</div>
     ${toolCommandLines(t)}</div>`;}).join("")
   :'<div style="margin-top:6px">Catalog tools: none.</div>'}
  </div>`; }
function loadRecipe(id){ document.querySelector('[data-tab="enum"]').click();
 chooseRecipe(id); $("target").focus();
 toast("Recipe loaded", RECIPES.find(r=>r.id===id).name+" — enter a target and enumerate."); }

/* single-tool picker: click a tool name, its command is typed for you */
function chooseTool(id){ const t=toolById(id);
 $("toolSel").value=id||"";
 $("toolBtn").textContent=t
  ? t.name+" · "+t.division+" · "+t.risk+" · "+suiteCmd(t)
  : "— pick a tool: its exact command is typed into the command bar for you, you only add the target —";
 markSel("toolList",id||""); closeDDs(); pickTool(); }
function toolOptions(){
 const divisions=[...new Set(CATALOG.map(t=>t.division))].sort();
 $("toolList").innerHTML=
  `<div class="ddItem" data-id="" tabindex="0" onclick="chooseTool('')">
    <b>— pick a tool —</b>
    <span class="ddSub">Its exact command is typed into the command bar for you; you only add the target.</span></div>`+
  divisions.map(d=>`<div class="ddHead">${esc(d)}</div>`+
   CATALOG.filter(t=>t.division===d).slice().sort((a,b)=>a.name.localeCompare(b.name))
    .map(t=>`<div class="ddItem" data-id="${t.id}" tabindex="0" onclick="chooseTool('${t.id}')">
      <b>${esc(t.name)}</b> · ${esc(t.risk)} · takes ${esc((t.inputs||["target"]).join("/"))}
      <span class="ddSub"><code>${esc(suiteCmd(t))}</code>${directCmd(t)
        ?` · direct: <code>${esc(directCmd(t))}</code>`:" · console/web tool — exact launch instructions on its card"}</span></div>`).join("")
   ).join("");
 $("toolCard").innerHTML=`<div class="card" style="margin:0">
  <b>How the single-tool picker works, step by step:</b>
  <ol style="margin:6px 0 0 18px;padding:0">
   <li>Open the <b>“Run one tool by itself”</b> dropdown above and click a tool's name.
       All ${CATALOG.length} catalog tools are listed there, grouped by division.</li>
   <li>The tool's exact command is auto-typed into the command bar below, ending with a space —
       for example <code>drp tool sherlock </code>. You do not type the command yourself.</li>
   <li>You only type the <b>target</b> after it — the thing the tool should look at.
       The card that appears when you pick a tool tells you exactly what kind of target it takes
       (username, email, domain, file path…) and shows a filled-in example.</li>
   <li>Press <b>Enter</b> or click <b>Run command</b>. The result lands in the results area and is
       filed as evidence in the case selected below.</li>
   <li>The same command works later in a plain terminal, and the card also shows the tool's own
       direct command (e.g. <code>sherlock &lt;username&gt;</code>) for running it with no suite at all.</li>
  </ol>
  <div class="mut" style="margin-top:6px">Console / web / service tools (no one-shot CLI) say so plainly on their card,
  with exact launch instructions instead of a fake command. Offensive tools refuse to run until an
  authorization + scope is recorded in the selected case.</div></div>`; }
function pickToolById(id){ document.querySelector('[data-tab="enum"]').click();
 chooseTool(id);
 $("cmdbar").scrollIntoView({behavior:"smooth",block:"center"}); }
function pickTool(){ const t=toolById($("toolSel").value);
 if(!t){toolOptions();return;}
 const bar=$("cmdbar"); bar.value="drp tool "+t.id+" ";
 bar.focus(); bar.setSelectionRange(bar.value.length,bar.value.length);
 const direct=directCmd(t), example=EXAMPLE_TARGET[(t.inputs||[])[0]]||"<target>";
 $("toolCard").innerHTML=`<div class="card" style="margin:0;border-color:#ffb300">
  <b>${esc(t.name)}</b> (<code>${esc(t.id)}</code>)
  <span class="pill p-div">${esc(t.division)}</span><span class="pill p-${esc(t.risk)}">${esc(t.risk)}</span>
  <div>${esc(t.description)}</div>
  <div class="mut"><b>Does not:</b> ${esc(t.does_not||"")}</div>
  <ol style="margin:8px 0 0 18px;padding:0">
   <li><b>Done for you:</b> the exact command <code>drp tool ${esc(t.id)} </code> is already typed in the
       command bar below, cursor at the end. Do not delete it.</li>
   <li><b>You type only the target</b> right after it. ${esc(t.name)} takes:
       <b>${(t.inputs||["target"]).join(" or ")}</b>. Filled in, it looks like
       <code>drp tool ${esc(t.id)} ${esc(example)}</code> — your target goes where
       <code>${esc(example)}</code> is, with nothing after it.</li>
   <li><b>Press Enter</b> (or click <b>Run command</b>).
       ${direct?`That runs exactly <code>${esc(direct)}</code> with your target substituted in,
       streams its output here, and files the result as evidence in the case selected below.`
       :`This tool has no one-shot CLI, so instead of faking a run it shows you the exact launch
       instructions: ${esc(t.launch_note||"")}`}</li>
   <li><b>Later, on your own:</b> type <code>${esc(suiteCmd(t))}</code> in the command bar or any terminal
       ${direct?`— or skip the suite entirely and run the tool directly: <code>${esc(direct)}</code>.`
       :"— or follow the launch instructions above."}</li>
  </ol>
  <div class="mut" style="margin-top:6px">If it is not installed yet, install it with
   <code>${esc(t.install||"")}</code> (or tick it in the installer: <code>drp-install-${esc(t.id)}</code>).
   The Doctor tab shows what is installed.${t.api_key?" API key required: "+esc(t.api_key_note||""):" No API key required."}
   OPSEC: ${esc(t.opsec||"")}</div>
  ${t.risk==="offensive"?'<div style="margin-top:6px"><span class="pill p-offensive">offensive tool</span> '+
   'It will refuse to run until you record an authorization + scope for the selected case in the '+
   '“Authorization record” section below. That gate is deliberate and stays on.</div>':""}
  </div>`;
 toast("Command typed for you", "drp tool "+t.id+" — now type only the "+((t.inputs||[])[0]||"target")+" and press Enter."); }


/* drag & drop image/audio */
async function handleDropFile(file){ if(!file)return;
 const isImg=file.type.startsWith("image/");
 $("dropPreview").innerHTML=(isImg?`<img src="${URL.createObjectURL(file)}" style="max-height:120px;border:1px solid #ffb300"><br>`:"")
  +esc(file.name)+" ("+Math.round(file.size/1024)+" KB) — uploading…";
 if(STANDALONE){$("dropPreview").textContent="Standalone catalog: install the suite to enumerate files.";return;}
 const buf=new Uint8Array(await file.arrayBuffer()); let bin="";
 for(let i=0;i<buf.length;i+=32768) bin+=String.fromCharCode.apply(null,buf.subarray(i,i+32768));
 try{ const r=await api("/api/upload",{method:"POST",headers:{"Content-Type":"application/json"},
   body:JSON.stringify({name:file.name,data:btoa(bin)})});
  $("target").value=r.path; $("detected").textContent="type: "+r.type;
  $("dropPreview").innerHTML+=`<br>✓ ready as ${esc(r.type)} target — hit ENUMERATE`;
  toast("File ready",file.name+" loaded as "+r.type+" target.");
 }catch(e){ $("dropPreview").textContent="⚠ "+e.message; } }
function initDrop(){ const z=$("dropZone"); if(!z)return;
 z.onclick=()=>$("dropFile").click();
 $("dropFile").onchange=e=>handleDropFile(e.target.files[0]);
 ["dragenter","dragover"].forEach(ev=>z.addEventListener(ev,e=>{e.preventDefault();z.style.background="#2a1c00";}));
 ["dragleave","drop"].forEach(ev=>z.addEventListener(ev,e=>{e.preventDefault();z.style.background="";}));
 z.addEventListener("drop",e=>handleDropFile(e.dataTransfer.files[0]));
 document.addEventListener("dragover",e=>e.preventDefault());
 document.addEventListener("drop",e=>e.preventDefault()); }

async function init(){ tickClock(); recipeOptions(); toolOptions(); showRecipe(); initDrop(); $("modeBadge").textContent=STANDALONE?"standalone catalog":"local suite";
 const divs=[...new Set(CATALOG.map(t=>t.division))].sort();
 $("catDiv").innerHTML='<option value="">all divisions</option>'+divs.map(d=>`<option>${esc(d)}</option>`).join("");
 renderCatalog(); renderGlossary();
 if(!STANDALONE){ await loadCases(); await loadDoctor(); renderCatalog(); } }
init();
</script></body></html>
"""

def js_literal(obj):
    """JSON safe to embed in a <script> block: no </script> breakout."""
    return (json.dumps(obj).replace("<", "\\u003c").replace(">", "\\u003e")
            .replace("&", "\\u0026").replace("\u2028", "\\u2028").replace("\u2029", "\\u2029"))

def render_ui(standalone=False):
    subs = {"__VERSION__": VERSION,
            "__STANDALONE__": "true" if standalone else "false",
            "__CATALOG_JSON__": js_literal(catalog()),
            "__GLOSSARY_JSON__": js_literal(glossary()),
            "__RECIPES_JSON__": js_literal(RECIPES),
            "__NATIVE_JSON__": js_literal(
                {k: {kk: vv for kk, vv in v.items() if kk != "fn"} for k, v in NATIVE.items()})}
    return re.sub(r"__(?:VERSION|STANDALONE|CATALOG_JSON|GLOSSARY_JSON|RECIPES_JSON|NATIVE_JSON)__",
                  lambda m: subs[m.group(0)], UI_HTML)

# ---------------- HTTP server ----------------
class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_body(self, body, ctype="application/json", code=200):
        data = body.encode() if isinstance(body, str) else body
        self.send_response(code); self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data))); self.end_headers()
        self.wfile.write(data)
    def send_json(self, obj, code=200): self.send_body(json.dumps(obj, default=str), code=code)
    def read_json(self):
        n = int(self.headers.get("Content-Length") or 0)
        return json.loads(self.rfile.read(n) or b"{}")
    def do_GET(self):
        u = urlparse(self.path); q = parse_qs(u.query)
        try:
            if u.path == "/": self.send_body(render_ui(), "text/html; charset=utf-8")
            elif u.path == "/api/cases": self.send_json(list_cases())
            elif u.path == "/api/catalog": self.send_json(catalog())
            elif u.path == "/api/recipes": self.send_json(RECIPES)
            elif u.path == "/api/term":
                self.send_json(term_since(int((q.get("since") or ["0"])[0])))
            elif u.path == "/api/proxies":
                meta_p = PROXY_DIR / "proxies.json"
                self.send_json(json.loads(meta_p.read_text()) if meta_p.exists()
                               else {"count": 0, "note": "refresh runs on launch"})
            elif u.path == "/api/glossary": self.send_json(glossary())
            elif u.path == "/api/doctor": self.send_json(doctor())
            elif u.path == "/api/graph": self.send_json(graph(q["case_id"][0]))
            elif u.path == "/api/packs": self.send_json(list_packs(q["case_id"][0]))
            elif u.path == "/api/pack": self.send_json(pack_detail(q["id"][0]))
            elif u.path == "/api/pack_download":
                data, name = pack_zip(q["id"][0])
                self.send_response(200); self.send_header("Content-Type", "application/zip")
                self.send_header("Content-Disposition", f'attachment; filename="{name}"')
                self.send_header("Content-Length", str(len(data))); self.end_headers()
                self.wfile.write(data)
            elif u.path == "/api/pivots": self.send_json(pivots_for(q["type"][0]))
            elif u.path.startswith("/api/jobs/"):
                job = JOBS.get(u.path.rsplit("/", 1)[1])
                self.send_json(job_view(job) if job else {"error": "no such job"}, 200 if job else 404)
            elif u.path == "/api/export_catalog.html":
                self.send_body(render_ui(standalone=True), "text/html; charset=utf-8")
            elif u.path == "/api/export_case":
                body, ctype = export_case(q["case_id"][0], q.get("fmt", ["json"])[0])
                self.send_body(body, ctype)
            else: self.send_json({"error": "not found"}, 404)
        except Exception as e: self.send_json({"error": str(e)}, 500)
    def do_POST(self):
        u = urlparse(self.path)
        try:
            body = self.read_json()
            if u.path == "/api/cases":
                cid = create_case(body.get("name") or "Untitled case", body.get("notes", ""))
                self.send_json({"id": cid})
            elif u.path == "/api/entities":
                con = db(); eid = add_entity(con, body["case_id"], body["type"], body["value"])
                con.commit(); con.close(); self.send_json({"id": eid})
            elif u.path == "/api/authorize":
                if not (body.get("scope") or "").strip() or not (body.get("attestation") or "").strip():
                    raise ValueError("scope and attestation are both required")
                self.send_json({"id": add_authorization(body["case_id"], body["scope"], body["attestation"])})
            elif u.path == "/api/enumerate":
                jid = start_enumerate_job(body["target"], body.get("case_id"),
                        bool(body.get("include_offensive")), bool(body.get("include_installed_tools")),
                        body.get("recipe_id"), bool(body.get("no_proxy")))
                self.send_json({"job_id": jid})
            elif u.path == "/api/upload":
                import base64 as _b64
                name = Path(body.get("name") or "upload.bin").name
                data = _b64.b64decode(body["data"])
                if len(data) > 64 * 1024 * 1024: raise ValueError("file over 64 MB")
                up = BASE / "uploads"; up.mkdir(exist_ok=True)
                dest = up / f"{uuid.uuid4().hex[:8]}_{name}"
                dest.write_bytes(data)
                self.send_json({"path": str(dest), "name": name, "bytes": len(data),
                                "type": detect_type(name)})
            elif u.path == "/api/loud_alert":
                self.send_json(loud_alert(body.get("target") or "self",
                    body.get("webhook_url") or None, body.get("email") or None,
                    bool(body.get("confirm_own"))))
            elif u.path == "/api/run_native":
                self.send_json(run_native(body["module"], body["target"], body.get("case_id")))
            elif u.path == "/api/run_tool":
                self.send_json(run_tool(body["tool"], body["target"], body.get("case_id"),
                                        body.get("extra_args"),
                                        no_proxy=bool(body.get("no_proxy"))))
            else: self.send_json({"error": "not found"}, 404)
        except PermissionError as e: self.send_json({"error": str(e)}, 403)
        except Exception as e: self.send_json({"error": str(e)}, 500)

# ---------------- browser preference: Chrome first, then Edge ----------------
def _browser_candidates(environ=None):
    """(name, [PATH names], [well-known install paths]) in preference order."""
    env = os.environ if environ is None else environ
    pf = env.get("ProgramFiles", r"C:\Program Files")
    pf86 = env.get("ProgramFiles(x86)", r"C:\Program Files (x86)")
    local = env.get("LOCALAPPDATA", "")
    home = str(Path.home())
    chrome_paths = [rf"{pf}\Google\Chrome\Application\chrome.exe",
                    rf"{pf86}\Google\Chrome\Application\chrome.exe",
                    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                    f"{home}/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"]
    edge_paths = [rf"{pf86}\Microsoft\Edge\Application\msedge.exe",
                  rf"{pf}\Microsoft\Edge\Application\msedge.exe",
                  "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
                  f"{home}/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"]
    if local:
        chrome_paths.append(rf"{local}\Google\Chrome\Application\chrome.exe")
        edge_paths.append(rf"{local}\Microsoft\Edge\Application\msedge.exe")
    return [("Chrome", ["google-chrome", "google-chrome-stable", "chrome"], chrome_paths),
            ("Chromium", ["chromium", "chromium-browser"], []),
            ("Edge", ["msedge", "microsoft-edge", "microsoft-edge-stable"], edge_paths)]

def find_browser(which=None, exists=None, environ=None):
    """Return (name, executable) for Chrome if present, else Edge, else None."""
    which = shutil.which if which is None else which
    exists = (lambda p: Path(p).exists()) if exists is None else exists
    for name, path_names, install_paths in _browser_candidates(environ):
        for cand in path_names:
            found = which(cand)
            if found: return name, found
        for cand in install_paths:
            if exists(cand): return name, cand
    return None

def open_in_browser(url):
    """Open url in Chrome if found, else Edge, else the system default."""
    found = find_browser()
    if found:
        name, exe = found
        try:
            kwargs = {"stdout": subprocess.DEVNULL, "stderr": subprocess.DEVNULL}
            if os.name != "nt": kwargs["start_new_session"] = True
            subprocess.Popen([exe, url], **kwargs)
            print(f"opening in {name}: {url}")
            return name
        except OSError as e:
            print(f"could not launch {name} ({e}) — falling back to default browser")
    webbrowser.open(url)
    return "default browser"

def serve(port=8765, open_browser=True):
    refresh_proxies_async()
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    url = f"http://127.0.0.1:{port}/"
    print(f"DAY RUINER PROTOCOL v{VERSION} — {url}  (Ctrl+C to stop)")
    print(f"catalog: {len(catalog())} tools · glossary: {len(glossary())} terms · native modules: {len(NATIVE)}")
    if open_browser:
        threading.Timer(0.6, lambda: open_in_browser(url)).start()
    try: srv.serve_forever()
    except KeyboardInterrupt: print("\nstopped.")


# ---------------- drp command syntax ----------------
# Simple to call, three equivalent forms:
#   drp-enumeration-example.com      (one token)
#   drp enumeration example.com      (spaced)
#   drp-function enumeration example.com
#   drp-enumeration example.com      (installed console script / symlink)
DRP_FUNCTIONS = {
 "enumeration": ("enumerate", None), "enumerate": ("enumerate", None), "enum": ("enumerate", None),
 "dns": ("native", "dns"), "rdap": ("native", "rdap_domain"), "whois": ("native", "whois"),
 "tls": ("native", "tls"), "http": ("native", "http_probe"), "email": ("native", "email"),
 "people": ("native", "people"), "phone": ("native", "phone"),
 "username": ("native", "username"), "ports": ("native", "port_scan"),
 "subdomains": ("native", "subdomains"), "banner": ("native", "banner"),
 "hash": ("native", "hash_id"), "wallet": ("native", "wallet_id"), "file": ("native", "file"),
 "image": ("native", "image"), "reverse": ("native", "image"), "geo": ("native", "image"),
 "voice": ("native", "voice"), "audio": ("native", "voice"),
 "doctor": ("doctor", None), "catalog": ("catalog", None), "glossary": ("glossary", None),
 "workspace": ("serve", None), "serve": ("serve", None), "list": ("list", None),
 "install": ("install", None), "proxy": ("proxy", None), "proxies": ("proxy", None),
 "help": ("help", None),
}
_DRP_NO_PROXY = False
def parse_drp_command(argv, prog="drp"):
    global _DRP_NO_PROXY
    if argv and "--no-proxy" in argv:
        _DRP_NO_PROXY = True
        argv = [a for a in argv if a != "--no-proxy"]
    """Return (function, target) or None. Accepts every drp-* form."""
    argv = list(argv)
    # drp-install / drp-install-<preset> / drp-install-<tool-id>
    _first = (argv[0].lower() if argv else "")
    _base0 = Path(prog).name.lower().removesuffix(".py").removesuffix(".bat").removesuffix(".exe")
    for _cand in (_first, _base0):
        if _cand == "drp-install" or _cand.startswith("drp-install-"):
            _rest = _cand.removeprefix("drp-install").lstrip("-")
            return ("install", _rest or None)
    # one catalog tool by itself: drp tool <tool-id> [target...]
    #                             drp-tool-<tool-id> [target...]  (also as prog name)
    # Returns ("tool", "<tool-id> [target...]"); run_drp_command splits it.
    if _base0.startswith("drp-tool-") and _base0 != "drp-tool":
        return ("tool", " ".join([_base0.removeprefix("drp-tool-")] + argv) or None)
    if (_first == "drp" and len(argv) >= 2 and argv[1].lower() == "tool") or _first == "drp-tool":
        _rest = argv[2:] if _first == "drp" else argv[1:]
        return ("tool", " ".join(_rest) or None)
    if _first == "tool":  # drp.bat tool <tool-id> [target] / python day_ruiner_protocol.py tool ...
        return ("tool", " ".join(argv[1:]) or None)
    if _first.startswith("drp-tool-"):
        return ("tool", " ".join([_first.removeprefix("drp-tool-")] + argv[1:]) or None)
    base = Path(prog).name.lower().removesuffix(".py").removesuffix(".bat").removesuffix(".exe")
    # invoked as drp-<function> [target]  (console script / symlink / .bat)
    if base.startswith("drp-"):
        fn = base[4:].removeprefix("function-")
        if fn in DRP_FUNCTIONS:
            return fn, (argv[0] if argv else None)
    if not argv: return None
    first = argv[0].lower()
    # drp-function <fn> [target]  /  drp function <fn> [target]
    if first in ("drp-function", "drp") and len(argv) >= 2 and argv[1].lower() in DRP_FUNCTIONS:
        return argv[1].lower(), (" ".join(argv[2:]) if len(argv) > 2 else None)
    if first == "function" and len(argv) >= 2 and argv[1].lower() in DRP_FUNCTIONS:
        return argv[1].lower(), (" ".join(argv[2:]) if len(argv) > 2 else None)
    # drp <fn> [target]
    if first == "drp":
        return None
    # one-token: drp-<fn>-<target>  or  drp-function-<fn>-<target>  or  drp-<fn> [target]
    m = re.match(r"^drp-(?:function-)?([a-z]+)(?:-(.+))?$", first)
    if m and m.group(1) in DRP_FUNCTIONS:
        target = m.group(2) or (argv[1] if len(argv) > 1 else None)
        return m.group(1), target
    # bare function name: enumeration example.com
    if first in DRP_FUNCTIONS and base in ("drp", "day_ruiner_protocol") \
            and first not in ("serve", "workspace", "list", "doctor", "catalog", "glossary", "help") \
            and not (len(argv) > 1 and argv[1].startswith("-")):
        return first, (" ".join(argv[1:]) if len(argv) > 1 else None)
    return None

def drp_help():
    lines = ["DAY RUINER PROTOCOL — command syntax (all forms equivalent):",
             "  drp-enumeration-example.com",
             "  drp enumeration example.com",
             "  drp-function enumeration example.com", "  add --no-proxy anywhere for a direct connection", "",
             "One catalog tool by itself (exact command per tool is in the app's",
             "“Run one tool by itself” dropdown and on every recipe):",
             "  drp tool <tool-id> <target>      e.g. drp tool sherlock johndoe",
             "  drp-tool-<tool-id> <target>      e.g. drp-tool-sherlock johndoe",
             "  drp tool <tool-id>               (no target: prints exactly what to type)",
             "  drp-list                         (every tool id + its exact command)", "", "Functions:"]
    for fn in sorted(set(DRP_FUNCTIONS)):
        lines.append(f"  drp-{fn}-<target>")
    return "\n".join(lines)

def tool_usage(t):
    """Verbose exact-command instructions for one catalog tool."""
    hint = "<" + ((t.get("inputs") or ["target"])[0]) + ">"
    lines = [f"{t['name']}  ({t['id']})  ·  {t.get('division','')}  ·  risk: {t.get('risk','')}",
             t.get("description", ""),
             f"Takes: {', '.join(t.get('inputs') or ['target'])}",
             f"Suite command (command bar or terminal):  drp tool {t['id']} {hint}",
             f"Same thing, hyphen form:                  drp-tool-{t['id']} {hint}"]
    if t.get("command_template"):
        direct = " ".join(t["command_template"]).replace("{target}", hint)
        lines.append(f"Direct command (tool itself, no suite):   {direct}")
        lines.append(f"Type only the target after the command — replace {hint} with the "
                     f"{(t.get('inputs') or ['target'])[0]} and press Enter.")
    else:
        lines.append("Direct command: none — console / web / service tool, no one-shot CLI.")
        lines.append(f"Launch it exactly like this: {t.get('launch_note') or ''}")
    lines.append(f"Install if missing: {t.get('install') or ''}   (or: drp-install-{t['id']})")
    if t.get("risk") == "offensive":
        lines.append("Offensive tool: refuses to run until an authorization + scope is "
                     "recorded in a case (app: Authorization record section).")
    return "\n".join(lines)

def run_drp_command(fn, target):
    if target and target.endswith("--no-proxy"):
        target = target[:-len("--no-proxy")].strip("- ").strip()
    if fn == "install":
        import install_all_tools as inst
        presets = {"redteam": "redteam", "red-team": "redteam", "light": "light",
                   "core": "core", "all": "all", "investigation": "investigation"}
        if not target: inst.main([])
        elif target in presets: inst.main(["--preset", presets[target]])
        elif tool_by_id(target): inst.main(["--tools", target])
        else:
            print(f"unknown preset/tool: {target} — opening picker"); inst.main([])
        return
    if fn == "tool":
        parts = (target or "").split(None, 1)
        if not parts:
            print("usage: drp tool <tool-id> <target>   e.g. drp tool sherlock johndoe")
            print("Every tool id + its exact command: drp-list")
            return
        t = tool_by_id(parts[0].lower())
        if not t:
            print(f"unknown tool: {parts[0]} — every tool id + exact command: drp-list")
            return
        if len(parts) < 2 or not parts[1].strip():
            print(tool_usage(t)); return
        tool_target = parts[1].strip()
        if not t.get("command_template"):
            print(tool_usage(t))
            print(f"\nNothing was run against {tool_target!r}: use that target inside "
                  f"{t['name']} after launching it as above.")
            return
        try:
            print(json.dumps(run_tool(t["id"], tool_target, no_proxy=_DRP_NO_PROXY),
                             indent=2, default=str))
        except (PermissionError, FileNotFoundError, ValueError) as e:
            print(f"⚠ {e}")
            print(tool_usage(t))
        return
    kind, module = DRP_FUNCTIONS[fn]
    if kind == "help": print(drp_help()); return
    if kind == "serve": serve(); return
    if kind == "proxy":
        print(json.dumps(refresh_proxies(), indent=2)); return
    if kind == "doctor":
        rows = doctor(); ok = sum(d["installed"] for d in rows)
        for d in rows: print(f"{'✓' if d['installed'] else '·'} {d['name']:28s} {d['division']}")
        print(f"\n{ok}/{len(rows)} installed"); return
    if kind == "list":
        for t in catalog():
            hint = "<" + ((t.get("inputs") or ["target"])[0]) + ">"
            print(f"drp tool {t['id']} {hint:<28s} {t['name']:28s} {t['division']:24s} replaces {t['replaces']}")
        return
    if kind == "catalog":
        out = BASE / "day-ruiner-protocol-catalog.html"
        out.write_text(render_ui(standalone=True), encoding="utf-8")
        print(f"catalog: {out}"); open_in_browser(out.as_uri()); return
    if kind == "glossary":
        q = (target or "").lower()
        for t in glossary():
            if not q or q in t["term"].lower() or q in t["definition"].lower():
                print(f"{t['term']}: {t['definition']}")
        return
    if not target:
        print(f"usage: drp-{fn}-<target>   e.g. drp-{fn}-example.com"); return
    if kind == "enumerate":
        case_id = create_case(f"Enumerate {target}")
        print(json.dumps(enumerate_target(target, case_id, no_proxy=_DRP_NO_PROXY), indent=2, default=str))
        print("case_id:", case_id); return
    if kind == "native":
        if module == "rdap_domain" and detect_type(target) == "ip": module = "rdap_ip"
        print(json.dumps(run_native(module, target), indent=2, default=str)); return

# ---------------- CLI ----------------
def main(argv=None):
    ap = argparse.ArgumentParser(prog="day-ruiner-protocol",
        description="DAY RUINER PROTOCOL — local-first OSINT/red-team suite (authorized use)")
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("serve"); s.add_argument("--port", type=int, default=8765)
    s.add_argument("--no-browser", action="store_true")
    sub.add_parser("doctor")
    sub.add_parser("proxies")
    sub.add_parser("list")
    e = sub.add_parser("export-catalog"); e.add_argument("--out", default="day-ruiner-protocol-catalog.html")
    n = sub.add_parser("native"); n.add_argument("module"); n.add_argument("target")
    n.add_argument("--case", default=None)
    en = sub.add_parser("enumerate"); en.add_argument("target"); en.add_argument("--case", default=None)
    en.add_argument("--offensive", action="store_true"); en.add_argument("--tools", action="store_true")
    en.add_argument("--no-proxy", action="store_true", help="direct connection, do not use proxies")
    c = sub.add_parser("case-create"); c.add_argument("name")
    a = sub.add_parser("authorize"); a.add_argument("case_id"); a.add_argument("scope"); a.add_argument("attestation")
    x = sub.add_parser("export-case"); x.add_argument("case_id"); x.add_argument("--fmt", default="json")
    r = sub.add_parser("run-tool"); r.add_argument("tool"); r.add_argument("target"); r.add_argument("--case", default=None)
    r.add_argument("--no-proxy", action="store_true", help="direct connection, do not use proxies")
    parsed = parse_drp_command(argv if argv is not None else sys.argv[1:], sys.argv[0])
    if parsed:
        run_drp_command(*parsed); return
    args = ap.parse_args(argv)
    if args.cmd in (None, "serve"):
        serve(getattr(args, "port", 8765), not getattr(args, "no_browser", False))
    elif args.cmd == "proxies":
        print(json.dumps(refresh_proxies(), indent=2))
    elif args.cmd == "doctor":
        rows = doctor(); ok = sum(d["installed"] for d in rows)
        for d in rows: print(f"{'✓' if d['installed'] else '·'} {d['name']:28s} {d['division']}")
        print(f"\n{ok}/{len(rows)} installed")
    elif args.cmd == "list":
        for t in catalog(): print(f"{t['id']:24s} {t['division']:24s} {t['risk']:10s} replaces {t['replaces']}")
        print(f"\n{len(catalog())} tools · {len(glossary())} glossary terms")
        print("native:", ", ".join(NATIVE))
    elif args.cmd == "export-catalog":
        out = Path(args.out); out.write_text(render_ui(standalone=True), encoding="utf-8")
        print(f"wrote {out} ({out.stat().st_size} bytes)")
    elif args.cmd == "native":
        print(json.dumps(run_native(args.module, args.target, args.case), indent=2, default=str))
    elif args.cmd == "enumerate":
        case_id = args.case or create_case(f"Enumerate {args.target}")
        print(json.dumps(enumerate_target(args.target, case_id, args.offensive, args.tools, no_proxy=args.no_proxy),
                         indent=2, default=str))
        print("case_id:", case_id)
    elif args.cmd == "case-create": print(create_case(args.name))
    elif args.cmd == "authorize": print(add_authorization(args.case_id, args.scope, args.attestation))
    elif args.cmd == "export-case": print(export_case(args.case_id, args.fmt)[0])
    elif args.cmd == "run-tool":
        print(json.dumps(run_tool(args.tool, args.target, args.case, no_proxy=args.no_proxy), indent=2, default=str))

if __name__ == "__main__":
    main()
