#!/bin/bash
# PROTOTYPE (Firecracker): kill vufs-relay while the agent VM runs, then see what the agent gets.
P=${PAIR_DIR:-/tmp/pair}
(for i in $(seq 100); do grep -q "^before:" $P/agent-console.log 2>/dev/null && break; sleep 0.1; done; sleep 1; kill -9 $(cat $P/relay.pid); echo "host: relay killed") &
BOXFS=1 BOXFS_LOCAL=1 BOXFS_STATE=tmpfs BOXFS_TTL_MS=${BOXFS_TTL_MS:-0} timeout 120 ~/fc-pair-run.sh /poc/fc-dead.sh
