#!/usr/bin/env bash
# Print kernel messages that bear on a box run: AppArmor and LSM denials, seccomp audit records,
# OOM kills, segfaults, and user-namespace refusals.
#
# Usage: kernel-logs.sh [--since 'YYYY-MM-DD HH:MM:SS' | --since '10 min ago'] [--all]
#   --all prints every kernel line in the window, not only the matching ones.
#
# Requires: journalctl (readable when you are in adm, systemd-journal, or wheel) or dmesg
# (often needs root: this script tries `sudo -n` and never prompts).
#
# Box denies syscalls with SECCOMP_RET_ERRNO and does not set SECCOMP_FILTER_FLAG_LOG, so its
# seccomp refusals do not appear here. An empty result does not mean nothing was refused: read
# the box's decision log and the probe's own results for that.
set -u

since="10 min ago"
all=no
while [[ $# -gt 0 ]]; do
  case $1 in
    --since) since=$2; shift 2 ;;
    --all) all=yes; shift ;;
    *) echo "kernel-logs: unknown argument $1" >&2; exit 2 ;;
  esac
done

# type=1326 is a seccomp audit record; type=1400 is an AppArmor or SELinux AVC record.
pattern='apparmor|seccomp|type=1326|type=1400|oom-kill|Out of memory|Killed process|segfault|general protection|userns|user namespace|landlock|denied'

source_name=""
lines=""
# journalctl succeeds without these groups but shows no kernel lines, so check membership first.
can_journal=no
if [[ $(id -u) -eq 0 ]] || id -nG | tr ' ' '\n' | grep -qxE 'adm|systemd-journal|wheel'; then can_journal=yes; fi
if [[ $can_journal == yes ]] && command -v journalctl >/dev/null \
   && out=$(journalctl -k -q --no-pager --since "$since" 2>/dev/null); then
  source_name="journalctl -k --since '$since'"
  lines=$out
elif command -v journalctl >/dev/null && out=$(sudo -n journalctl -k -q --no-pager --since "$since" 2>/dev/null); then
  source_name="sudo journalctl -k --since '$since'"
  lines=$out
fi
if [[ -z $source_name ]]; then
  if out=$(dmesg -T 2>/dev/null); then source_name="dmesg"; lines=$out
  elif out=$(sudo -n dmesg -T 2>/dev/null); then source_name="sudo dmesg"; lines=$out
  fi
fi

if [[ -z $source_name ]]; then
  echo "kernel-logs: cannot read kernel messages: join the systemd-journal group, or run 'sudo dmesg -T'" >&2
  exit 1
fi

if [[ $all == yes ]]; then shown=$lines; else shown=$(grep -aiE "$pattern" <<<"$lines" || true); fi
count() { [[ -z $1 ]] && echo 0 || grep -c . <<<"$1"; }
echo "kernel-logs: source $source_name; $(count "$lines") line(s) in window, $(count "$shown") shown"
[[ -n $shown ]] && printf '%s\n' "$shown"
[[ $source_name == dmesg* || $source_name == "sudo dmesg" ]] && echo "kernel-logs: dmesg has no --since; the window is the whole ring buffer"
exit 0
