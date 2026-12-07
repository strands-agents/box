#!/bin/sh
# host side: start passt + policy VM running $1
ulimit -n 524288
rm -f /tmp/passt.sock; passt --no-map-gw -s /tmp/passt.sock -f -q >/tmp/passt.log 2>&1 &
PP=$!; sleep 0.5
~/krun-launch --root /srv/vm/policy --cpus 4 --mem 2048 --net passt:/tmp/passt.sock "$@"
kill $PP 2>/dev/null
