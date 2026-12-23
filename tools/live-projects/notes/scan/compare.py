"""compare.py TAG [OLD] : compare the projections of TAG with OLD (a kept directory or another TAG; default: today's).
-> TAG/result.json, TAG/summary.txt, TAG/visible.tsv, hidden.tsv, changed.tsv (hidden both times but differently), diff.tsv (files that differ after normalising)"""
import difflib, json, os, re, sys
from collections import Counter
from multiprocessing import Pool
S = "/tmp/claude-0/s/845954175119/scratchpad"; M = S + "/fix/measure"; LIVE = S + "/scan/kept/live"
TAG = sys.argv[1]; D = f"{M}/{TAG}"; OLD = sys.argv[2] if len(sys.argv) > 2 else LIVE
if not os.path.isdir(OLD) or os.path.isdir(f"{M}/{OLD}/kept"): OLD = f"{M}/{OLD}/kept"
OLDOUT = S + "/scan/out/live" if os.path.realpath(OLD) == os.path.realpath(LIVE) else os.path.join(os.path.dirname(OLD.rstrip("/")), "out")
def norm(t):
    t = re.sub(r"__redacted_(\w+?)_[0-9a-f]{32}__", r"§\1§", t); t = re.sub(r"--redacted-(\w+?)-[0-9a-f]{32}--", r"§\1§", t); t = re.sub(r"h[0-9a-f]{16}\.redacted\.test", "§host§", t)
    t = re.sub(r"198\.1[89]\.\d+\.\d+", "§ip§", t); t = re.sub(r"2001:db8:[0-9a-f:]+", "§ip§", t); t = re.sub(r"eyJ[\w-]+\.[\w-]+\.[\w-]+", "§jwt§", t); t = re.sub(r"-----BEGIN [^-]+-----[\s\S]*?-----END [^-]+-----", lambda m: "\n".join(["§pem§"] * (m[0].count("\n") + 1)), t); t = re.sub(r"LS0tLS1CRUdJTi[A-Za-z0-9+/=]*", "§b64pem§", t); return re.sub(r"base64:[A-Za-z0-9+/]{43}=", "§key§", t)
def deciding(v): return [b for b in v["breaks"] if b["severity"] == "blocks" and b["certainty"] != "likely" and b["stage"] != "test" and b["when"] != "default_secret_kept" and not b.get("refuted")]
def read(p):
    if p is None: return None
    if os.path.islink(p): return b"link:" + os.fsencode(os.readlink(p))
    with open(p, "rb") as f: return f.read()
def text(b): return b.decode("utf-8", "replace")

class Tree:
    """one projected repo: real path -> content (None: not in the projection)"""
    def __init__(s, kept, out, n):
        s.co = f"{S}/scan/co/{n}"; s.files = {}; s.ok = os.path.isdir(f"{kept}/{n}"); ren = {}
        try:
            r = json.load(open(f"{out}/{n}.json"))
            for e in (r.get("settled") or r.get("initial") or []):
                if e.get("proj"): ren[e["proj"]] = e["path"]
        except (OSError, ValueError): pass
        root_ = f"{kept}/{n}"
        for root, ds, fs in os.walk(root_):
            for f in fs + [d for d in ds if os.path.islink(os.path.join(root, d))]:
                p = os.path.join(root, f); rel = os.path.relpath(p, root_)
                s.files[ren.get(rel) or (rel if os.path.lexists(f"{s.co}/{rel}") else norm(rel))] = p
        if os.path.exists(f"{kept}/{n}.same"):
            for rel in open(f"{kept}/{n}.same", "rb").read().decode("utf-8", "surrogateescape").split("\0"):
                if rel: s.files[rel] = os.path.join(s.co, rel)
    def get(s, rel): return read(s.files.get(rel))

def unchanged(real, proj):
    """indices of the real lines that stand unchanged in the projection"""
    if proj is None: return set()
    if len(real) == len(proj): return {i for i, (a, b) in enumerate(zip(real, proj)) if a == b}
    m = difflib.SequenceMatcher(None, real, proj, autojunk=len(real) > 20000)
    return {i for a, _, n in m.get_matching_blocks() for i in range(a, a + n)}

def find(lines, no, real):
    """the index of the line a break means: line `no`, or the nearest one holding the quoted text"""
    want = next((x.strip() for x in str(real or "").split("\n") if x.strip()), "")
    i = no - 1
    if not want or 0 <= i < len(lines) and want in lines[i]: return i if 0 <= i < len(lines) else None
    hits = [j for j, l in enumerate(lines) if want in l]
    return min(hits, key=lambda j: abs(j - i)) if hits else (i if 0 <= i < len(lines) else None)

PLAN = json.load(open(S + "/scan/envcopy.json"))
STANDIN = re.compile(r"e[0-9a-f]{12}@redacted\.example\.com")
ADDRESS = r"""[^\s@"'<>,;:()\[\]{}=/]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"""
def standin(real, proj):
    """proj is the real line with nothing but e-mail addresses replaced by their stand-ins"""
    parts = STANDIN.split(proj)
    return len(parts) > 1 and re.fullmatch(ADDRESS.join(map(re.escape, parts)), real) is not None
FIX = json.load(open(S + "/verify/fixes.json"))["map"]   # repo -> index in the verdict's unfiltered `breaks` -> cause

def judge(repo, b, new, live, cause):
    """back / standin (cause email only) / hidden / other (a line cannot tell: no file or line, or today's projection did not change it)"""
    f, no = b.get("file"), b.get("line")
    if not f or not no: return "other", "no file or line"
    if not os.path.isfile(f"{new.co}/{f}"):
        src = [a for a, z in PLAN.get(repo, []) if z == f and os.path.isfile(f"{new.co}/{a}")]
        if not src or not b.get("real"): return "other", "file not in the checkout"
        f = src[0]
    real = text(read(f"{new.co}/{f}")).split("\n"); i = find(real, no, b.get("real"))
    if i is None: return "other", "line not found"
    old = live.get(f)
    if old is not None and i in unchanged(real, text(old).split("\n")): return "other", "line is not changed today"
    x = new.get(f)
    if x is None: return "hidden", "file not in the projection"
    pl = text(x).split("\n")
    if i in unchanged(real, pl): return "back", ""
    if any(standin(real[i], p) for p in ([pl[i]] if len(pl) == len(real) else pl)):
        return ("standin", "") if cause == "email" else ("hidden", "only e-mail stand-ins differ, but the cause is " + cause)
    return "hidden", ""

def one(repo):
    n = repo.replace("/", "__")
    v = json.load(open(f"{S}/verify/out/{n}.json"))
    new = Tree(D + "/kept", D + "/out", n)
    try: rc = open(f"{D}/done/{n}").read().strip()
    except OSError: rc = "not run"
    R = {"repo": repo, "rc": rc, "label": v["expected_outcome"], "visible": [], "hidden": [], "changed": [], "diff": [], "breaks": []}
    if rc != "0" or not new.ok: return R
    old = Tree(OLD, OLDOUT, n); live = old if OLD == LIVE else Tree(LIVE, S + "/scan/out/live", n)
    R["old_missing"] = not old.ok
    if v["expected_outcome"] == "projection_breaks":
        dec = deciding(v)
        for k, b in enumerate(v["breaks"]):
            if not any(b is x for x in dec): continue
            cause = FIX.get(repo, {}).get(str(k), "?")
            s, why = judge(repo, b, new, live, cause)
            R["breaks"].append({"index": k, "cause": cause, "file": b.get("file"), "line": b.get("line"), "rule": b.get("rule"), "state": s, "note": why})
    if not old.ok: return R
    for rel in sorted(set(old.files) | set(new.files)):
        op, np_ = old.files.get(rel), new.files.get(rel)
        a, b = read(op), read(np_)
        if a == b: continue
        real = read(f"{new.co}/{rel}") if os.path.lexists(f"{new.co}/{rel}") and not os.path.isdir(f"{new.co}/{rel}") else None
        if a is None or b is None:
            R["diff"].append([rel, 0, "absent" if a is None else "present", "absent" if b is None else "present"])
            if real is None: continue
        na, nb = None if a is None else norm(text(a)), None if b is None else norm(text(b))
        differs = a is not None and b is not None and (na != nb or (a == real) != (b == real))
        if real is None:
            if differs: R["diff"].append([rel, 0, "not in checkout", ""])
            continue
        rl = text(real).split("\n"); al = None if a is None else text(a).split("\n"); bl = None if b is None else text(b).split("\n")
        ua, ub = unchanged(rl, al), unchanged(rl, bl)
        for i in sorted(ub - ua): R["visible"].append([rel, i + 1, rl[i].strip()[:240]])
        for i in sorted(ua - ub): R["hidden"].append([rel, i + 1, rl[i].strip()[:240]])
        if al is not None and bl is not None and len(al) == len(rl) == len(bl):
            x, y = na.split("\n"), nb.split("\n")   # normalised as a whole file, so that lines of a generated key count as equal
            for i in range(len(rl)):
                if i not in ua and i not in ub and (x[i] != y[i] if len(x) == len(rl) == len(y) else norm(al[i]) != norm(bl[i])): R["changed"].append([rel, i + 1, f"{al[i].strip()[:150]}  ->  {bl[i].strip()[:150]}"])
        if differs:
            x, y = na.split("\n"), nb.split("\n"); i = next((i for i, (p, q) in enumerate(zip(x, y)) if p != q), min(len(x), len(y)))
            R["diff"].append([rel, i + 1, x[i][:200] if i < len(x) else "", y[i][:200] if i < len(y) else ""])
    return R

def clean(x): return str(x).replace("\t", " ").replace("\r", " ").encode("utf-8", "replace").decode()
def listing(path, rows):
    C = {}
    for repo, f, ln, t in rows:
        c = C.setdefault(t, [0, set(), repo, f, ln]); c[0] += 1; c[1].add(repo)
    with open(path, "w") as o:
        o.write("count\trepos\trepo\tfile\tline\ttext\n")
        for t, c in sorted(C.items(), key=lambda x: (-x[1][0], x[0])): o.write("\t".join(map(clean, (c[0], len(c[1]), c[2], c[3], c[4], t))) + "\n")

if __name__ == "__main__":
    repos = os.environ.get("ONLY", "").split() or [r["repo"] for r in json.load(open(S + "/verify/tmp/final/repos.json"))]
    with Pool(int(os.environ.get("WORKERS", "3"))) as p: res = p.map(one, repos, chunksize=1)
    for k in ("visible", "hidden", "changed"): listing(f"{D}/{k}.tsv", [(r["repo"], *x) for r in res for x in r[k]])
    with open(f"{D}/diff.tsv", "w") as o:
        for r in res:
            for x in r["diff"]: o.write("\t".join(map(clean, (r["repo"], *x))) + "\n")
    pb = [r for r in res if r["label"] == "projection_breaks"]; scanned = [r for r in pb if r["rc"] == "0"]; st = Counter(b["state"] for r in pb for b in r["breaks"])
    fixed = ("back", "standin")
    free = [r["repo"] for r in scanned if r["breaks"] and all(b["state"] in fixed for b in r["breaks"])]
    nearly = [r["repo"] for r in scanned if r["repo"] not in free and any(b["state"] in fixed for b in r["breaks"]) and not any(b["state"] == "hidden" for b in r["breaks"])]
    left = {r["repo"]: {b["cause"] for b in r["breaks"] if b["state"] not in fixed} for r in scanned if r["repo"] not in free}
    causes = {c: {"repos": sum(c in v for v in left.values()), "only": sum(v == {c} for v in left.values()),
                  "not_judgeable": sum(any(b["cause"] == c and b["state"] == "other" for b in r["breaks"]) and not any(b["cause"] == c and b["state"] == "hidden" for b in r["breaks"]) for r in scanned)}
              for c in sorted({c for v in left.values() for c in v})}
    failed = {r["repo"]: r["rc"] for r in res if r["rc"] != "0"}
    can = json.load(open(f"{D}/canary.json")) if os.path.exists(f"{D}/canary.json") else None
    C = None if can is None else {"repos": len(can), "placed": sum(len(x["placed"]) for x in can.values()), "failed": {r: x["rc"] for r, x in can.items() if x.get("rc")},
        "visible": [[r, *y] for r, x in can.items() for y in x["visible"]]}
    out = {"tag": TAG, "old": OLD, "repos": len(res), "failed": failed, "projection_breaks": len(pb), "projection_breaks_scanned": len(scanned), "causes_left": causes, "free": free, "back_but_other_left": nearly, "breaks": dict(st),
           "per_repo": {r["repo"]: {"label": r["label"], "visible": len(r["visible"]), "hidden": len(r["hidden"]), "changed": len(r["changed"]), "files_differ": len(r["diff"]), "breaks": r["breaks"]} for r in res}, "canary": C}
    json.dump(out, open(f"{D}/result.json", "w"), indent=1)
    s = [f"{TAG} against {OLD}: {len(res) - len(failed)} of {len(res)} repos compared; failed/not run: {failed}",
         f"a. {len(free)} free of {len(scanned)} scanned projection_breaks repos ({len(pb)} in all); deciding breaks: {dict(st)}; all judged lines fixed but 'other' left: {len(nearly)}",
         "   left, cause repos/only one (not judgeable by a line): " + ", ".join(f"{c} {v['repos']}/{v['only']}" + (f" ({v['not_judgeable']})" if v["not_judgeable"] else "") for c, v in sorted(causes.items(), key=lambda x: (-x[1]["repos"], x[0])))]
    for k, l in (("visible", "b. hidden before, readable now"), ("hidden", "c. readable before, hidden now (regression)"), ("changed", "   hidden both times, differently")):
        s.append(f"{l}: {sum(len(r[k]) for r in res)} lines in {sum(1 for r in res if r[k])} repos -> {D}/{k}.tsv")
    s.append(f"   files differing after normalising: {sum(len(r['diff']) for r in res)} in {sum(1 for r in res if r['diff'])} repos -> {D}/diff.tsv")
    s.append("d. canary: not run" if C is None else f"d. canary: {len(C['visible'])} visible of {C['placed']} placed in {C['repos']} repos; scan failures {C['failed']}")
    if C: s += ["   " + " | ".join(map(str, y))[:220] for y in C["visible"]]
    open(f"{D}/summary.txt", "w").write("\n".join(s) + "\n"); print("\n".join(s))
