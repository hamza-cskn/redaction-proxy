# copy of verify/canary.py with the paths under fix/measure: canary_run.py TAGDIR BIN REPO...
"""canary.py [REPO...] : put a random fake secret into every place the verdict lists under `secrets`, project the workspace with the proxy's own code, look for the secrets in clear.
Writes canary.json {repo: {placed: [...], visible: [...], unplaced: [...]}}. Incremental; PAR = parallel scans. Runs no repo code."""
import concurrent.futures as cf, json, os, posixpath, random, re, shutil, string, subprocess, sys
S = "/tmp/claude-0/s/845954175119/scratchpad"; V = S + "/verify"; D = sys.argv.pop(1); BIN = sys.argv.pop(1); OUT = D + "/canary.json"; plan = json.load(open(S + "/scan/envcopy.json"))
AL = string.ascii_letters + string.digits
def val(use, rnd):
    if use in ("signing_key", "encryption_key"): return "".join(rnd.choice("0123456789abcdef") for _ in range(64))
    return "".join(rnd.choice(AL) for _ in range(18 if use in ("postgres", "mysql", "redis", "mongo", "mssql", "amqp") else 36))
def dest(repo, f):
    for a, b in plan.get(repo, []):
        if a == f or b == f: return a, b
    b = re.sub(r"[.-](example|sample|template|dist)$|(?<=\.)(example|sample|template)\.", "", posixpath.basename(f)); return f, posixpath.join(posixpath.dirname(f), b)
URLN = re.compile(r"(?i)url|uri|dsn|conn|database$|_db$|--url")
def shape(use, name, c, body, pwname):
    """the value an operator would write for this secret, with c as the password"""
    if re.search(r"://[^/\s:@]*:[^@\s]*@[^@]*$", body): return re.sub(r"(://[^/\s:@]*:)[^@\s]*@", lambda x: x[1] + c + "@", body, count=1)
    if re.search(r"^[^:@\s/]+:[^@]*@(tcp|unix)\(", body): return re.sub(r"^([^:@\s/]+:)[^@]*@", lambda x: x[1] + c + "@", body)
    if re.search(r"(?i)\b(password|pwd)\s*=", body): return re.sub(r"(?i)(\b(?:password|pwd)\s*=\s*)[^;\s]*", lambda x: x[1] + c, body, count=1)
    if pwname or use not in T: return c
    if use == "mssql": return T[use] % c
    if use == "postgres" and re.search(r"(?i)dsn", name): return "host=db.example.com dbname=app user=app password=" + c
    return T[use] % c if URLN.search(name) else c
T = {"postgres": "postgres://app:%s@db.example.com:5432/app", "mysql": "mysql://app:%s@db.example.com:3306/app", "redis": "redis://:%s@db.example.com:6379/0", "mongo": "mongodb://app:%s@db.example.com:27017/app",
     "amqp": "amqp://app:%s@db.example.com:5672/", "mssql": "Server=db.example.com,1433;Database=app;User Id=sa;Password=%s;TrustServerCertificate=True"}
PLAIN = re.compile(r"\.(md|mdx|rst|txt|adoc)$|(^|/)(README|BUILDING|INSTALL|Makefile)[^/]*$", re.I); CODE = re.compile(r"\.(py|js|ts|tsx|mjs|cjs|php|rb|go|rs|java|kt|kts|cs|ex|exs|c|h|cpp)$")
def keys(name): return [k.strip("`\"' ") for k in re.split(r"\s*(?:/|,|\band\b)\s*", re.sub(r"\s*\(.*?\)", "", name)) if k.strip("`\"' ")]
def put(text, name, use, c, code):
    """set NAME to a realistic value holding c, in dotenv, yaml, toml, ini, json, properties or code; returns (text, how)"""
    for k in keys(name):
        last = k if re.search(r"^[A-Z0-9_]+$", k) else re.split(r"[.:]{1,2}|__", k)[-1].split(" ")[-1]
        for rx in (r"(?m)^(?P<p>[ \t]*(?:[#;][ \t]*)?(?:export[ \t]+)?[\"']?" + re.escape(last) + r"[\"']?[ \t]*(?P<s>=>|:=|=|:)[ \t]*)(?P<v>[^\r\n]*)$", r"(?m)^(?P<p>[^\r\n#]*?[\[\"'. ]" + re.escape(last) + r"[\"'\]]*[ \t]*(?P<s>=>|:=|=)[ \t]*)(?P<v>[^\r\n]*)$"):
            m = re.search(rx, text, re.I if last == last.lower() else 0)
            if not m: continue
            v = m["v"].strip(); q = v[:1] if v[:1] in "\"'" and v else ""
            if code and not q: continue
            body = re.split(re.escape(q), v[1:])[0] if q else v.rstrip(",;"); rest = v[len(body) + 2:] if q else v[len(body):]
            body = re.sub(r"<[^<>@/]*(host|url|server|cluster|domain|address)[^<>@/]*>", "db.example.com", body, flags=re.I); body = re.sub(r"<[^<>@/]*>", "app", body)
            nv = shape(use, last, c, body, bool(re.search(r"(?i)pass|pwd|secret|token|key", last)))
            pre = re.sub(r"^([ \t]*)[#;][ \t]*", r"\1", m["p"]); return text[:m.start()] + pre + q + nv + q + rest + text[m.end():], (last, nv.replace(c, "<canary>")[:110])
    return text, None
def one(repo):
    n = repo.replace("/", "__"); v = json.load(open(f"{V}/out/{n}.json")); rnd = random.Random(repo); co, w = f"{S}/scan/co/{n}", f"{D}/can/co/{n}"; r = {"placed": [], "unplaced": [], "visible": []}
    if os.path.exists(w): shutil.rmtree(w)
    os.makedirs(os.path.dirname(w), exist_ok=True); subprocess.run(["cp", "-al", co, w], check=True); new = {}
    for a, b in plan.get(repo, []): new[b] = open(f"{co}/{a}", errors="replace").read()
    for s in v["secrets"]:
        f = re.split(r"[\s,(]", str(s.get("file") or ""))[0]; a, b = dest(repo, f) if f else ("", ""); c = val(s["use"], rnd); how = None
        if f and not PLAIN.search(b):
            t0 = new.get(b) if b in new else (open(f"{co}/{a}", errors="replace").read() if os.path.isfile(f"{co}/{a}") else None)
            if t0 is not None:
                t, how = put(t0, s["name"], s["use"], c, bool(CODE.search(b)))
                if how: new[b] = t; tgt = b
        if not how:  # not settable there: the operator's own .env
            ks = [k for k in keys(s["name"]) if re.search(r"^[A-Za-z][A-Za-z0-9_]*$", k)]
            if not ks: r["unplaced"].append([s["name"], s.get("file"), "no variable name"]); continue
            tgt = b if re.search(r"(^|/)\.env[^/]*$", b) and not re.search(r"example|sample|template|dist", b) else ".env"
            nv = shape(s["use"], ks[0], c, "", bool(re.search(r"(?i)pass|pwd|secret|token|key", ks[0])))
            base = new.get(tgt) if tgt in new else (open(f"{co}/{tgt}", errors="replace").read() if os.path.isfile(f"{co}/{tgt}") else "")
            new[tgt] = re.sub(r"(?m)^" + ks[0] + r"=.*\n?", "", base).rstrip("\n") + ("\n" if base.strip() else "") + f"{ks[0]}={nv}\n"; how = (ks[0], nv.replace(c, "<canary>")[:110])
        r["placed"].append({"name": s["name"], "file": tgt, "use": s["use"], "form": how[1], "canary": c})
    if r["placed"]:
        for f, t in new.items():
            p = f"{w}/{f}"; os.makedirs(os.path.dirname(p), exist_ok=True)
            if os.path.lexists(p): os.remove(p)
            open(p, "w").write(t)
        k = f"{D}/can/kept/{n}"; os.makedirs(os.path.dirname(k), exist_ok=True); os.makedirs(f"{D}/can/out", exist_ok=True); shutil.rmtree(k, ignore_errors=True)
        try: rc = subprocess.run(["nice", "-n", "10", BIN, "-repo", w, "-name", repo, "-out", f"{D}/can/out/{n}.json", "-tmp", f"{D}/can/tmp/{n}", "-keep", k], cwd="/", timeout=900).returncode
        except subprocess.TimeoutExpired: rc = 124
        r["rc"] = rc
        if rc == 0:
            for x in r["placed"]:
                g = subprocess.run(["grep", "-rnF", "--binary-files=text", x["canary"], k], capture_output=True, text=True, errors="replace").stdout.splitlines()
                x["in_projection"] = os.path.exists(f"{k}/{x['file']}")
                for l in g[:5]: r["visible"].append([x["name"], x["use"], os.path.relpath(l.split(":", 1)[0], k), l.split(":", 2)[1], l.split(":", 2)[2].strip()[:160]])
            shutil.rmtree(k, ignore_errors=True)
    shutil.rmtree(w, ignore_errors=True)
    return repo, r
res = json.load(open(OUT)) if os.path.exists(OUT) else {}
todo = sys.argv[1:] or [r["repo"] for r in json.load(open(S + "/merged.json")) if r["repo"] not in res and os.path.exists(f"{V}/out/{r['repo'].replace('/', '__')}.json") and json.load(open(f"{V}/out/{r['repo'].replace('/', '__')}.json"))["secrets"]]
sc = {r: (json.load(open(f"{S}/scan/out/live/{r.replace('/', '__')}.json")).get("initial_seconds") or 0) if os.path.exists(f"{S}/scan/out/live/{r.replace('/', '__')}.json") else 9e9 for r in todo}; lim = float(os.environ.get("MAXS", "20")); todo = sorted((r for r in todo if sc[r] <= lim), key=lambda r: sc[r])
with cf.ThreadPoolExecutor(int(os.environ.get("PAR", "2"))) as ex:
    for f in cf.as_completed([ex.submit(one, r) for r in todo]):
        repo, r = f.result(); res[repo] = r; json.dump(res, open(OUT, "w"), indent=0)
pl = sum(len(r["placed"]) for r in res.values()); vis = {r: x["visible"] for r, x in res.items() if x["visible"]}
print(len(todo), "run now;", len(res), "repos,", pl, "secrets placed,", sum(len(r["unplaced"]) for r in res.values()), "not placed; visible in", len(vis), "repos; rc", {r["rc"] for r in res.values() if "rc" in r})
for r, x in vis.items():
    for y in x[:3]: print("  ", r, y)
