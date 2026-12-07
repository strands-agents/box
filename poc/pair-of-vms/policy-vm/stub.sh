# Runs as Box's workload inside the policy VM. Stands in for the agent, which lives in the other VM.
export -p > /handoff/workload.env
while [ ! -e /handoff/agent.done ]; do /usr/bin/sleep 0.5; done
echo "stub: agent VM finished"
