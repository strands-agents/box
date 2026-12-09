# Count filesystem decisions on .git/ and cargo target/ paths in a records.jsonl: the writes tools made through boxfs.
import json,sys,collections
c=collections.Counter()
for line in open(sys.argv[1]):
    d=json.loads(line)
    for rl in d.get("resourceLogs",[]):
        for sl in rl["scopeLogs"]:
            for r in sl["logRecords"]:
                a={x["key"]:list(x["value"].values())[0] for x in r["attributes"]}
                res=a.get("strands.box.policy.resource"); act=a.get("strands.box.policy.action") or ""
                if act.startswith("fs:") and isinstance(res,str):
                    if "/.git/" in res: c[("git-dir",act,a.get("strands.box.policy.verdict"))]+=1
                    elif "/target/" in res or res.endswith("/target"): c[("cargo-target",act,a.get("strands.box.policy.verdict"))]+=1
for k,v in sorted(c.items()): print(v,k)
