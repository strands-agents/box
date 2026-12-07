import json,sys,collections
rows=[]
for line in open(sys.argv[1]):
    d=json.loads(line)
    for rl in d.get("resourceLogs",[]):
        for sl in rl["scopeLogs"]:
            for r in sl["logRecords"]:
                a={x["key"]:list(x["value"].values())[0] for x in r["attributes"]}
                rows.append(a)
keys=set(k for r in rows for k in r)
print(len(rows),"decisions; attribute keys:",sorted(keys))
c=collections.Counter((r.get("strands.box.policy.action"),r.get("strands.box.policy.verdict"),r.get("strands.box.policy.gate",r.get("strands.box.enforcement.gate",""))) for r in rows)
for k,v in c.most_common(): print(v,k)
print("--- denials")
for r in rows:
    if r.get("strands.box.policy.verdict")!="permit":
        print({k.split(".")[-1]:v for k,v in r.items() if k not in("strands.box.policy.principal","strands.box.policy.category","file.path")})
print("--- filesystem decisions by root (verdict counts)")
roots=collections.defaultdict(collections.Counter)
for r in rows:
    res=r.get("strands.box.policy.resource")
    if not (r.get("strands.box.policy.action") or "").startswith("fs:") or not isinstance(res,str): continue
    parts=res.split("/")
    roots["/".join(parts[:2]) if res.startswith("~") else "/".join(parts[:2]) or "/"][r.get("strands.box.policy.verdict")]+=1
for k,v in sorted(roots.items()): print(f"  {k:24} {dict(v)}")
