#!/usr/bin/bash
# Agent VM: symlinks in the workload tree, through the boxfs mount and through Box Shell.
B=/home/box/pair/state/bin/bash; cd /home/box/work/ms
echo "## ls -la node_modules/.bin | head"; /usr/bin/ls -la node_modules/.bin | head -6; echo "ls=${PIPESTATUS[0]}"
echo "## .bin entries: $(/usr/bin/ls -A node_modules/.bin | wc -l), of them links: $(/usr/bin/find node_modules/.bin -maxdepth 1 -type l | wc -l)"
echo "## stat .bin/jest"; /usr/bin/stat -c '%F %N' node_modules/.bin/jest; echo "stat=$?"
echo "## stat -L .bin/jest"; /usr/bin/stat -L -c '%F %s' node_modules/.bin/jest; echo "stat-L=$?"
echo "## readlink .bin/jest"; /usr/bin/readlink node_modules/.bin/jest; echo "readlink=$?"
echo "## node_modules/.bin/jest --version"; PATH=/usr/bin:/bin node_modules/.bin/jest --version; echo "jest=$?"
echo "## rg --files --no-ignore node_modules"; /usr/bin/rg --files --no-ignore node_modules 2>/out/rg.err | wc -l; echo "rg errors: $(wc -l < /out/rg.err)"; head -3 /out/rg.err
echo "## Box Shell: find node_modules -type l | wc -l"; $B -c 'find node_modules -type l | wc -l'; echo "find=$?"
echo "## Box Shell: ln -s, readlink, rm of a link"; $B -c 'ln -s package.json pj-link && readlink pj-link && rm pj-link && echo removed'; echo "shell-link=$?"
echo "## Box Shell: rm of a copy of a node_modules/.bin link"; $B -c 'ln -s ../jest/bin/jest.js node_modules/.bin/jest-copy && rm node_modules/.bin/jest-copy && echo removed'; echo "shell-bin=$?"
echo "## boxfs: ln -s, mv, rm of a link"; /usr/bin/ln -s package.json v-link && /usr/bin/mv v-link v-moved && /usr/bin/readlink v-moved && /usr/bin/rm v-moved && echo removed; echo "boxfs-link=$?"
