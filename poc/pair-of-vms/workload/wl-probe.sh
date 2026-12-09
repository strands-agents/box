#!/usr/bin/bash
# Agent VM: direct probes of the boxfs mount, by programs that do not go through the bash alias.
W=/home/box/work; O=/out; TIMEFORMAT='time %R s'
/poc/probe $W/probe 2>&1 | tee $O/probe.txt
cd $W/semver
echo "## agent git status (Claude Code's own git)"; time /usr/bin/git status --short | head -5; echo "status=$?"
echo "## agent git log"; time /usr/bin/git log --oneline -2
echo "## agent git commit"; echo probe >> README.md; time /usr/bin/git -c user.name=p -c user.email=p@x commit -qam probe; echo "commit=$?"; /usr/bin/git log --oneline -1
echo "## agent git gc (pack, mmap)"; time /usr/bin/git gc -q; echo "gc=$?"
RG=/usr/bin/rg
echo "## ripgrep: $RG"
cd $W/ms
echo "rg --files (Glob):"; time $RG --files --no-ignore node_modules | wc -l
echo "rg search (Grep):"; time $RG -l --no-ignore 'module.exports' node_modules | wc -l
echo "rg default (respects .gitignore):"; time $RG -l 'parse' . | wc -l
echo "## symlinks"; /usr/bin/ls -la node_modules/.bin/jest; /usr/bin/readlink node_modules/.bin/jest; echo "readlink=$?"; /usr/bin/stat -L node_modules/.bin/jest >/dev/null; echo "stat-follow=$?"
echo "## node in the agent VM loads a dependency from the mount"; time /usr/bin/node -e 'console.log(require("/home/box/work/ms/node_modules/jest/package.json").version)'
echo "## node fs.watch on the mount"; /usr/bin/node -e '
const fs=require("fs"); let n=0; const w=fs.watch("/home/box/work/probe",()=>n++);
setTimeout(()=>fs.writeFileSync("/home/box/work/probe/watched.txt","x"),200);
setTimeout(()=>{console.log("events seen for own write:",n); w.close();},1200);'
echo "## inotify in the agent VM for a write Box Shell makes"; /usr/bin/node -e '
const fs=require("fs"), cp=require("child_process"); let n=0; const w=fs.watch("/home/box/work/probe",()=>n++);
cp.execFileSync("/home/box/pair/state/bin/bash",["-c","echo x > /home/box/work/probe/from-shell.txt"]);
setTimeout(()=>{console.log("events seen for a Shell write:",n); w.close();},2000);'
echo "## visibility of a file Box Shell creates, after a cached negative lookup"; /usr/bin/node -e '
const fs=require("fs"), cp=require("child_process"); const f="/home/box/work/probe/late.txt";
console.log("before:", fs.existsSync(f));
cp.execFileSync("/home/box/pair/state/bin/bash",["-c","echo x > "+f]);
const t0=Date.now(); let tries=0; while(!fs.existsSync(f)) tries++;
console.log("visible after", Date.now()-t0, "ms,", tries, "misses");
cp.execFileSync("/home/box/pair/state/bin/bash",["-c","echo second-version > "+f]);
const t1=Date.now(); while(!fs.readFileSync(f,"utf8").startsWith("second")) {}
console.log("rewrite visible after", Date.now()-t1, "ms");'
