"""delta.py NEW OLD : by the value that stood or stands there: lines hidden in OLD and readable (in part) in NEW, and the reverse -> NEW/vsOLD/delta.pkl
needs NEW/vsOLD/result.json (compare.py NEW OLD, moved there)"""
import sys, importlib.util, json, re, difflib, collections, pickle
from multiprocessing import Pool
M = "/tmp/claude-0/s/845954175119/scratchpad/fix/measure/"
NEW, OLD = sys.argv[1:3]; sys.argv = ["x", NEW, OLD]
sp = importlib.util.spec_from_file_location("c", M + "compare.py"); c = importlib.util.module_from_spec(sp); sp.loader.exec_module(c)
MK = re.compile(r"__redacted_\w+?_[0-9a-f]{32}__|--redacted-\w+?-[0-9a-f]{32}--|h[0-9a-f]{16}\.redacted\.test|e[0-9a-f]{12}@redacted\.example\.com|198\.1[89]\.\d+\.\d+")
def values(tag, n):
    j = json.load(open(f"{M}{tag}/out/{n}.json")); V = {}
    for x in [x for f in j["settled"] for x in (f["values"] or [])] + (j.get("declared") or []): V.setdefault(x["value"], (x.get("type", ""), x.get("rule", ""), x.get("ref", "")))
    return V
def aligned(rl, proj):
    if proj is None: return None
    pl = c.text(proj).split("\n")
    if len(pl) == len(rl): return pl
    m = [""] * len(rl)
    for tag, i1, i2, j1, j2 in difflib.SequenceMatcher(None, rl, pl, autojunk=len(rl) > 20000).get_opcodes():
        for k in range(i1, i2): m[k] = pl[j1 + k - i1] if k - i1 < j2 - j1 else ""
    return m
def segs(real, p):
    if p is None or len(p) > 20000: return []
    parts = MK.split(p)
    g = re.fullmatch("(.*?)".join(map(re.escape, parts)), real) if len(parts) > 1 else None
    return [x for x in g.groups() if x] if g else []
def value(V, s):
    k = s if s in V else max((k for k in V if len(s) > 4 and len(k) > 4 and (s in k or k in s)), key=lambda k: min(len(k), len(s)), default=None)
    return (k or s), V.get(k, ("?", "?", ""))
def one(repo):
    n = repo.replace("/", "__"); R = c.one(repo)
    old = c.Tree(M + OLD + "/kept", M + OLD + "/out", n); new = c.Tree(M + NEW + "/kept", M + NEW + "/out", n)
    Vo, Vn = values(OLD, n), values(NEW, n); out = []; cache = {}
    for kind in ("visible", "hidden", "changed"):
        for f, ln, _ in R[kind]:
            if f not in cache:
                rl = c.text(c.read(f"{new.co}/{f}")).split("\n"); cache[f] = (rl, aligned(rl, old.get(f)), aligned(rl, new.get(f)))
            rl, a, b = cache[f]; real = rl[ln - 1]
            pa = None if a is None else a[ln - 1]; pb = None if b is None else b[ln - 1]
            so, sn = segs(real, pa), segs(real, pb)
            def emit(d, s, V): k, v = value(V, s) if s else (None, ("?", "gone file" if (pb is None if d == "readable" else False) else "unaligned", "")); out.append((d, repo, f, ln, k and k[:200], v, real[:400], (pa or "")[:400], (pb or "")[:400], kind))
            if kind == "visible": emit("readable", so[0] if so else None, Vo)
            elif kind == "hidden": emit("hidden", sn[0] if sn else None, Vn) if pb is not None else out.append(("hidden", repo, f, ln, None, ("", "file gone", ""), real[:400], (pa or "")[:400], "", kind))
            else:  # hidden both times: a piece that was covered and is not any more, or the reverse
                for d, mine, other, p_other, V in (("readable", so, sn, pb, Vo), ("hidden", sn, so, pa, Vn)):
                    for s in mine:
                        if len(s) > 2 and p_other and s not in other and s in p_other: emit(d, s, V); break
    return out, R["diff"] and [(repo, *x) for x in R["diff"]]
if __name__ == "__main__":
    res = json.load(open(f"{M}{NEW}/vs{OLD}/result.json"))["per_repo"]
    todo = [r for r, v in res.items() if v["hidden"] or v["visible"] or v["changed"]]
    with Pool(3) as p: data = [x for o, _ in p.map(one, todo, chunksize=1) for x in o]
    pickle.dump(data, open(f"{M}{NEW}/vs{OLD}/delta.pkl", "wb"))
    for d in ("readable", "hidden"):
        L = [x for x in data if x[0] == d]; R = collections.defaultdict(list); W = collections.defaultdict(list)
        for x in L: R[x[5][1]].append(x); W[(x[4], x[5][1])].append(x)
        print(f"== {d}: {len(L)} lines, {len({x[1] for x in L})} repos, {len(W)} values")
        print("by rule:", ", ".join(f"{k} {len(v)}/{len({x[1] for x in v})}r" for k, v in sorted(R.items(), key=lambda t: -len(t[1]))[:25]))
