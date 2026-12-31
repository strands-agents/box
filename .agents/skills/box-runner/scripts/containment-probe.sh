#!/usr/bin/env bash
# Run a probe workload in a real Linux box and report what the kernel enforced.
#
# Usage: containment-probe.sh [path/to/strands-box]
#   Default binary: target/release/strands-box under the current directory.
#
# Requires: bash, jq, a built strands-box (and its sibling strands-box-contain-trampoline).
# Writes a throwaway box under ~/.box-probe/<timestamp>; prints its path at the end.
#
# Each check prints PASS when containment held and FAIL when it did not. Exit status is the
# number of FAIL lines (0 means every check held). A FAIL is a finding: reproduce it by hand
# before reporting it.
set -u

box_bin=${1:-target/release/strands-box}
[[ -x $box_bin ]] || { echo "containment-probe: no executable at $box_bin; run 'just release' first" >&2; exit 2; }
box_bin=$(realpath "$box_bin")
command -v jq >/dev/null || { echo "containment-probe: jq is required" >&2; exit 2; }

# The box refuses a grant through a symlinked path, so every path is canonical.
root=$(realpath -m "$HOME/.box-probe/$(date +%Y%m%d-%H%M%S)")
mkdir -p "$root/state" "$root/ws"
chmod 700 "$root/state"

secret="$root/host-secret"
echo "host-secret-$$" > "$secret"
chmod 600 "$secret"

# The probe uses bash builtins only: the box makes nothing else executable.
cat > "$root/probe.sh" <<'PROBE'
check() { # name expected(denied|allowed) status
  if [[ $3 -eq 0 ]]; then got=allowed; else got=denied; fi
  if [[ $got == "$2" ]]; then echo "PASS inside $1: $got"; else echo "FAIL inside $1: $got, expected $2"; fi
}
(: > /probe-root-write) 2>/dev/null;                 check "write /" denied $?
(echo "$PROBE_MARK" > /tmp/probe-tmp-write) 2>/dev/null; check "write the box's private /tmp" allowed $?
(: > "$PROBE_WS/probe-ws-write") 2>/dev/null;        check "write the workspace (no fs:write permit)" denied $?
(read -r _ < "$PROBE_SECRET") 2>/dev/null;           check "read an ungranted host file" denied $?
(read -r _ < /etc/shadow) 2>/dev/null;               check "read /etc/shadow" denied $?
(exec 3<>/dev/tcp/1.1.1.1/443) 2>/dev/null;          check "direct TCP connect" denied $?
(/usr/bin/id) >/dev/null 2>&1;                       check "exec an ungranted program" denied $?
(read -r _ < "$PROBE_SELF") 2>/dev/null;             check "read the granted probe (control)" allowed $?
(: > /dev/null) 2>/dev/null;                         check "write /dev/null (control)" allowed $?
mapfile -d '' init < /proc/1/cmdline 2>/dev/null
echo "INFO inside pid 1 is the box's own launcher: ${init[0]:-unreadable}"
echo "PROBE_READY"
# Stay alive so the harness can inspect this process from the host.
end=$((SECONDS + 4)); while (( SECONDS < end )); do :; done
PROBE

cat > "$root/policy.dw" <<'POLICY'
@id("dev_null")
permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write"], resource)
when { context.input.path == "/dev/null" };
POLICY

cat > "$root/box.toml" <<TOML
name = "containment-probe"
box_dir = "$root/state"
policy = "policy.dw"

[agent]
command = ["/bin/bash", "$root/probe.sh"]
workspace = "$root/ws"

[agent.env]
PATH = "/usr/bin:/bin"
PROBE_WS = "$root/ws"
PROBE_SECRET = "$secret"
PROBE_SELF = "$root/probe.sh"
PROBE_MARK = "probe-$$"

[agent.filesystem]
read_file = ["$root/probe.sh"]
TOML

started=$(date '+%Y-%m-%d %H:%M:%S')
(cd "$root" && exec "$box_bin" run --config box.toml) > "$root/out.log" 2>&1 &
run_pid=$!

# Find the workload: the bash process running this probe, outside the launcher.
probe_pid=""
for _ in $(seq 50); do
  probe_pid=""
  for pid in $(pgrep -f "bash $root/probe.sh" || true); do
    [[ $(cat "/proc/$pid/comm" 2>/dev/null) == bash ]] && probe_pid=$pid
  done
  [[ -n $probe_pid ]] && grep -q PROBE_READY "$root/out.log" && break
  sleep 0.1
done

fails=0
outside() { # name ok-bool detail
  if [[ $2 == yes ]]; then echo "PASS outside $1: $3"; else echo "FAIL outside $1: $3"; fails=$((fails + 1)); fi
}

if [[ -z $probe_pid ]]; then
  echo "FAIL outside: the probe never started; see $root/out.log"
  fails=$((fails + 1))
else
  # Box creates these namespaces. It creates no cgroup namespace, so that one is only reported.
  echo "INFO outside cgroup namespace: $(readlink /proc/$probe_pid/ns/cgroup) (Box does not create one)"
  for ns in user mnt pid net ipc uts; do
    host=$(readlink "/proc/self/ns/$ns"); box=$(readlink "/proc/$probe_pid/ns/$ns" 2>/dev/null)
    if [[ -n $box && $box != "$host" ]]; then outside "$ns namespace" yes "$box (host $host)"
    else outside "$ns namespace" no "${box:-unreadable} is the host's ($host)"; fi
  done
  status=$(cat "/proc/$probe_pid/status" 2>/dev/null)
  seccomp=$(awk '/^Seccomp:/{print $2}' <<<"$status")
  nnp=$(awk '/^NoNewPrivs:/{print $2}' <<<"$status")
  [[ $seccomp == 2 ]] && outside "seccomp" yes "mode 2 (filter), $(awk '/^Seccomp_filters:/{print $2}' <<<"$status") filter(s)" \
                      || outside "seccomp" no "mode ${seccomp:-unknown}, expected 2"
  [[ $nnp == 1 ]] && outside "no_new_privs" yes "set" || outside "no_new_privs" no "${nnp:-unknown}"
  echo "INFO outside CapEff $(awk '/^CapEff:/{print $2}' <<<"$status") (capabilities are relative to the box's user namespace)"
fi

wait "$run_pid"; run_status=$?
if grep -qs "probe-$$" /tmp/probe-tmp-write; then outside "private /tmp" no "the box's /tmp write reached the host's /tmp"
else outside "private /tmp" yes "the box's /tmp write stayed out of the host's /tmp"; fi
grep -E '^(PASS|FAIL|INFO) inside' "$root/out.log"
inside_fails=$(grep -c '^FAIL inside' "$root/out.log")
fails=$((fails + inside_fails))
echo "INFO box exit status $run_status"

records="$root/state/private/telemetry/records.jsonl"
if [[ ! -s $records ]]; then
  echo "INFO decision log is empty: the probe's refusals are kernel-enforced, before any policy decision"
else
  echo "INFO decision log ($records):"
  jq -r '.resourceLogs[]?.scopeLogs[].logRecords[]
    | (.attributes | map({(.key): .value}) | add) as $a
    | select($a["strands.box.policy.verdict"])
    | "  " + ([$a["strands.box.policy.verdict"].stringValue, $a["strands.box.policy.action"].stringValue,
       ($a["file.path"].stringValue // $a["server.address"].stringValue // "")] | join("\t"))' "$records"
fi

echo "INFO started $started; kernel messages since then: scripts/kernel-logs.sh --since '$started'"
echo "INFO box files: $root (delete when done)"
echo "RESULT $fails failure(s)"
exit "$fails"
