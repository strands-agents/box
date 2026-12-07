#!/usr/bin/bash
# Agent VM: three Shell behaviours the Claude sessions tripped on, through the bash alias.
B=/home/box/pair/state/bin/bash; cd /home/box/work
echo "## heredoc in \$()"; $B -c 'x="$(cat <<'"'"'EOF'"'"'
hello heredoc
EOF
)"; echo "[$x]"'
echo "## heredoc, plain"; $B -c 'cat <<'"'"'EOF'"'"'
hello plain
EOF'
echo "## grep BRE \\| alternation vs -E"; $B -c 'grep -c "fn new\|fn parse" semver/src/lib.rs; grep -cE "fn new|fn parse" semver/src/lib.rs'
echo "## glob after cd"; $B -c 'cd semver && ls src/*.rs | head -2'; echo "## glob from workspace"; $B -c 'ls semver/src/*.rs | head -2'
echo "## echo globs"; $B -c 'echo *; echo semver/src/*.rs; cd semver/src && echo *.rs'
echo "## glob in /home/box"; $B -c 'echo /home/box/work/*'
