#!/usr/bin/env python3
"""PROTOTYPE (pair of VMs): write the agent image manifest Box reads.

Usage: image-manifest.py ROOTFS BOX_TOML IMAGE_DIGEST REFERENCE [--box-path PATH] > manifest.json

For every [tool.*] and stdio [mcp.*] command[0] in BOX_TOML, record each spelling Box's lookup
can reach in the unpacked image at ROOTFS (an absolute path as written, or each directory of the
table's env.PATH, else --box-path, joined with a bare name), with its canonical path inside the
image (links resolved against ROOTFS, never the host) and that file's sha256. A program the image
lacks is listed under "missing"; Box refuses the run at startup for it.
"""
import hashlib, json, os, stat, sys, tomllib

def resolve_in(root, path, hops=0):
    """The canonical path of `path` inside `root`, or None."""
    if hops > 40:
        return None
    parts = [p for p in path.split("/") if p]
    done = "/"
    for i, part in enumerate(parts):
        if part == ".":
            continue
        if part == "..":
            done = os.path.dirname(done.rstrip("/")) or "/"
            continue
        candidate = os.path.join(done, part)
        host = root + candidate
        try:
            st = os.lstat(host)
        except FileNotFoundError:
            return None
        if stat.S_ISLNK(st.st_mode):
            target = os.readlink(host)
            base = target if target.startswith("/") else os.path.join(done, target)
            rest = "/".join(parts[i + 1:])
            return resolve_in(root, base + ("/" + rest if rest else ""), hops + 1)
        done = candidate
    return done

def main():
    args = sys.argv[1:]
    box_path = "/usr/bin:/bin"
    if "--box-path" in args:
        i = args.index("--box-path"); box_path = args[i + 1]; del args[i:i + 2]
    root, box_toml, digest, reference = args
    root = os.path.realpath(root)
    config = tomllib.load(open(box_toml, "rb"))
    tables = [(f"[tool.{k}]", v) for k, v in config.get("tool", {}).items()]
    tables += [(f"[mcp.{k}]", v) for k, v in config.get("mcp", {}).items() if v.get("type") == "stdio"]
    files, missing, programs = {}, [], {}
    for table, spec in tables:
        program = spec["command"][0]
        search = spec.get("env", {}).get("PATH", box_path)
        spellings = [program] if program.startswith("/") else [
            os.path.join(d, program) for d in search.split(":") if d.startswith("/")]
        found = []
        for spelling in spellings:
            real = resolve_in(root, spelling)
            if real is None:
                continue
            st = os.stat(root + real)
            if not stat.S_ISREG(st.st_mode) or not st.st_mode & 0o111:
                continue
            sha = hashlib.sha256(open(root + real, "rb").read()).hexdigest()
            files[spelling] = {"real": real, "sha256": sha}
            files.setdefault(real, {"real": real, "sha256": sha})
            found.append(spelling)
        programs[table] = found
        if not found:
            missing.append({"table": table, "program": program, "path": search})
    # Every other name on a search path that resolves to a declared program (such as /usr/bin/npm,
    # a link to npm-cli.js), so the Shell finds that name in the image as it would on a host.
    reals = {entry["real"] for entry in files.values()}
    directories = {d for _, spec in tables for d in spec.get("env", {}).get("PATH", box_path).split(":")}
    directories |= set(box_path.split(":"))
    for directory in sorted(d for d in directories if d.startswith("/")):
        try:
            names = os.listdir(root + directory)
        except OSError:
            continue
        for name in names:
            spelling = os.path.join(directory, name)
            if spelling in files:
                continue
            real = resolve_in(root, spelling)
            if real in reals:
                files[spelling] = dict(files[real])
    json.dump({"image": digest, "reference": reference, "files": files,
               "programs": programs, "missing": missing}, sys.stdout, indent=1, sort_keys=True)
    print()
    for m in missing:
        print(f"image-manifest: {m['table']} {m['program']} is not in {reference}", file=sys.stderr)

main()
