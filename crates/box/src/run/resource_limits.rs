//! The box workload's cgroup: one cgroup v2 leaf that caps every process the box starts.
//!
//! | Kernel setting | Set from |
//! |---|---|
//! | `pids.max` | `limits.processes` |
//! | `memory.max` | `limits.memory` |
//! | `memory.swap.max = 0` | Box, whenever `limits.memory` is set |
//! | `memory.oom.group = 1` | Box, whenever `limits.memory` is set |
//! | `memory.high` | `limits.memory_soft` of `limits.memory`; `max` when unset or at 100% |
//! | `cpu.max` | `limits.cpu`, per 100 ms period |

use std::ffi::CString;
use std::fs::File;
use std::num::NonZeroU64;
use std::os::fd::{FromRawFd as _, OwnedFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::error::ConfigError;
use crate::record::config::filesystem::DirectGrant;
use crate::record::config::limits::ResourceLimits;

/// The `cpu.max` period, in microseconds: 100 ms, the kernel's default.
const CPU_PERIOD_MICROS: u64 = 100_000;

/// Where Box looks for the cgroup v2 hierarchy.
const CGROUP_ROOT: &str = "/sys/fs/cgroup";

/// The prefix of each leaf Box creates; the trusted process's own pid follows it.
const LEAF_PREFIX: &str = "strands-box-";

/// What every contained spawn uses to join this process's box leaf, while the box has one.
static JOIN: Mutex<Option<Arc<Join>>> = Mutex::new(None);

/// The leaf a contained spawn joins, and the process cap it checks once it is a member.
#[derive(Debug)]
struct Join {
    /// The leaf's open `cgroup.procs`.
    procs: File,
    /// The leaf's `pids.current` and `pids.max`, when the leaf has a process cap.
    cap: Option<(CString, CString)>,
    /// A pipe that holds one byte for each start Box refused because the leaf was over its
    /// process cap: the reader end, then the writer end.
    refused: (OwnedFd, OwnedFd),
}

/// Why this host cannot enforce the box's resource limits.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub(crate) enum Unenforceable {
    #[error(
        "{CGROUP_ROOT} is not a cgroup v2 file system. Box enforces resource limits only with \
         cgroup v2, the default on current Linux distributions; remove the key on this host"
    )]
    NotCgroupV2,
    #[error(
        "{CGROUP_ROOT} is mounted read-only, as a container usually mounts it. Give the box a \
         writable, delegated cgroup v2 tree, or remove the key and rely on the container's own limits"
    )]
    ReadOnly,
    #[error(
        "this process's cgroup `{own}` is not inside a cgroup subtree that systemd delegates to \
         user {uid} (no `user@{uid}.service` ancestor), so the box can't create its cgroup \
         there. Start the box below that service, or remove the key"
    )]
    NotDelegated { own: String, uid: u32 },
    #[error(
        "this process's cgroup `{own}` is not inside a cgroup subtree that systemd delegates to \
         user {uid} (no `user@{uid}.service` ancestor), and the user's systemd did not move it \
         into one: {cause}. Box asks over the user bus at `/run/user/{uid}/bus`, which needs \
         the user's service manager and a D-Bus user bus (dbus-broker, or dbus-daemon's user \
         session) running: install the user bus if none runs, or keep the manager running with \
         `loginctl enable-linger`. Or start the box under `systemd-run --user --scope`, or \
         remove the key"
    )]
    Unplaced {
        own: String,
        uid: u32,
        cause: String,
    },
    #[error(
        "this process's cgroup `{own}` is not inside a cgroup subtree that systemd delegates to \
         user {uid} (no `user@{uid}.service` ancestor), and it is not a login session of user \
         {uid} (`/user.slice/user-{uid}.slice/session-<id>.scope`), the only place Box moves \
         itself out of. A service or other unit can set network, device and I/O controls on its \
         cgroup, and a box that left it would no longer be bound by them. To leave that cgroup \
         by choice, start the box under \
         `XDG_RUNTIME_DIR=/run/user/{uid} systemd-run --user --scope --`, which needs the \
         user's service manager running (`loginctl enable-linger`). Or cap the unit itself \
         (`TasksMax=`, `MemoryMax=`, `CPUQuota=`) and remove the key"
    )]
    NotALogin { own: String, uid: u32 },
    #[error(
        "the delegated cgroup `{base}` does not enable the `{controller}` controller for its \
         children (its cgroup.subtree_control holds `{enabled}`). Ask the administrator to \
         delegate `{controller}` to user sessions, or remove the key"
    )]
    Controller {
        base: String,
        controller: &'static str,
        enabled: String,
    },
    #[error(
        "the launcher's cgroup `{cgroup}` sets `{knob}` to {value}, and the box's cgroup sits \
         directly under `user@{uid}.service`, outside it, so the workload would no longer count \
         against that limit. {}",
        gap.fix(knob, *uid)
    )]
    LauncherLimit {
        cgroup: String,
        knob: &'static str,
        value: String,
        uid: u32,
        gap: LauncherGap,
    },
    #[error(
        "this host has active swap but no `memory.swap.max`, so the memory cap could be passed \
         through swap. Enable swap accounting, turn swap off, or remove `limits.memory`"
    )]
    NoSwapControl,
    #[error("{action} `{path}` failed: {cause}")]
    Io {
        action: &'static str,
        path: String,
        cause: String,
    },
}

impl Unenforceable {
    fn io(action: &'static str, path: &Path, source: std::io::Error) -> Self {
        Self::Io {
            action,
            path: path.display().to_string(),
            cause: source.to_string(),
        }
    }
}

/// Where [`place`] left this process: where its launcher started it, or a scope the user's systemd
/// started for it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Placement {
    /// `/proc/self/cgroup` as [`place`] last read it: where it found or confirmed this process.
    /// The box's cgroup is built from this, not from a later read.
    proc_self_cgroup: String,
    /// The scope the box asked for, the last part of this process's cgroup since then, and the
    /// cgroup its launcher started it in.
    moved: Option<(String, String)>,
    /// The cgroups this process left for that scope, from the cgroup root, outermost first. Their
    /// limits no longer bound it, so the box judges them as it judges a launcher's.
    left: Vec<String>,
}

/// Put this process below `user@<uid>.service` when it starts in one of the user's login sessions,
/// as over SSH, by asking the user's systemd for a scope below `user@<uid>.service`; leave it where
/// it is when it is already below that service, and refuse anywhere else. It runs once, in the
/// trusted process, before anything contained starts, and it trusts only what it reads back from
/// `/proc/self/cgroup` afterwards, so a box whose placement fails or can't be confirmed refuses.
pub(crate) async fn place() -> Result<Placement, Unenforceable> {
    let root = Path::new(CGROUP_ROOT);
    mounted_writable_cgroup2(root)?;
    // SAFETY: getuid has no failure mode and touches no memory.
    let uid = unsafe { libc::getuid() };
    let launched = read_proc_self_cgroup()?;
    if let Some(placement) = where_launched(&launched, uid)? {
        return Ok(placement);
    }
    let scope = format!("{LEAF_PREFIX}{}.scope", std::process::id());
    if let Err(cause) = crate::run::user_scope::start(uid, &scope).await {
        return Err(Unenforceable::Unplaced {
            own: cgroup_path(&launched)?.to_string(),
            uid,
            cause,
        });
    }
    confirm_move(&launched, read_proc_self_cgroup()?, uid, scope)
}

/// The placement of a process its launcher started at `launched`, a `/proc/self/cgroup` text,
/// when that is already below `user@<uid>.service`; `None` when it started in one of the user's
/// login sessions and must ask to be moved; refused anywhere else, before anything talks to the
/// user's systemd.
fn where_launched(launched: &str, uid: u32) -> Result<Option<Placement>, Unenforceable> {
    let own = cgroup_path(launched)?;
    if below_user_service(own, uid) {
        return Ok(Some(Placement {
            proc_self_cgroup: launched.to_string(),
            moved: None,
            left: Vec::new(),
        }));
    }
    if in_a_login_session(own, uid) {
        return Ok(None);
    }
    Err(Unenforceable::NotALogin {
        own: own.to_string(),
        uid,
    })
}

/// The placement of a process that started at `launched` and asked systemd for `scope`, given
/// what `/proc/self/cgroup` says afterwards: the move counts only when this process now sits in
/// that scope below `user@<uid>.service`.
fn confirm_move(
    launched: &str,
    placed: String,
    uid: u32,
    scope: String,
) -> Result<Placement, Unenforceable> {
    let before = cgroup_path(launched)?.to_string();
    let after = cgroup_path(&placed)?.to_string();
    if !placed_in(&after, uid, &scope) {
        return Err(Unenforceable::Unplaced {
            own: before,
            uid,
            cause: format!(
                "systemd said it started `{scope}`, but this process's cgroup is `{after}`"
            ),
        });
    }
    Ok(Placement {
        left: left_for(&before, &after),
        proc_self_cgroup: placed,
        moved: Some((scope, before)),
    })
}

fn read_proc_self_cgroup() -> Result<String, Unenforceable> {
    std::fs::read_to_string("/proc/self/cgroup")
        .map_err(|source| Unenforceable::io("reading", Path::new("/proc/self/cgroup"), source))
}

/// The cgroup v2 path in a `/proc/<pid>/cgroup` text, from the cgroup root.
fn cgroup_path(proc_self_cgroup: &str) -> Result<&str, Unenforceable> {
    proc_self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
        .map(str::trim)
        .ok_or(Unenforceable::NotCgroupV2)
}

/// Whether the cgroup `own` sits in or below `user@<uid>.service`.
fn below_user_service(own: &str, uid: u32) -> bool {
    let marker = format!("user@{uid}.service");
    own.split('/').any(|segment| segment == marker)
}

/// Whether the cgroup `own` is a login session of user `uid`, the scope logind starts for each
/// login (`/user.slice/user-<uid>.slice/session-<id>.scope`): the only cgroup Box moves itself out
/// of. A service's cgroup can carry network, device and I/O controls that a move would leave, and
/// a session's carries none unless an administrator adds them; those on the user's slice still
/// bound the box after the move. An allowlist, so a launcher it doesn't name refuses.
fn in_a_login_session(own: &str, uid: u32) -> bool {
    own.strip_prefix(&format!("/user.slice/user-{uid}.slice/session-"))
        .and_then(|rest| rest.strip_suffix(".scope"))
        .is_some_and(|id| !id.is_empty() && id.bytes().all(|byte| byte.is_ascii_alphanumeric()))
}

/// Whether `own` is the scope `scope` that the user's systemd started below
/// `user@<uid>.service`.
fn placed_in(own: &str, uid: u32, scope: &str) -> bool {
    below_user_service(own, uid) && own.rsplit('/').next() == Some(scope)
}

/// The cgroups on the way from `before` up to where it meets `after`, outermost first: those a
/// process that moves from `before` to `after` leaves.
fn left_for(before: &str, after: &str) -> Vec<String> {
    let segments = |path: &str| -> Vec<String> {
        path.split('/')
            .filter(|segment| !segment.is_empty())
            .map(String::from)
            .collect()
    };
    let (before, after) = (segments(before), segments(after));
    let shared = before
        .iter()
        .zip(&after)
        .take_while(|(left, right)| left == right)
        .count();
    (shared + 1..=before.len())
        .map(|depth| format!("/{}", before[..depth].join("/")))
        .collect()
}

/// One box's cgroup, created before its workload starts and removed after the workload ends.
#[derive(Debug)]
pub(crate) struct WorkloadCgroup {
    path: PathBuf,
    limits: ResourceLimits,
    /// Each launcher limit the box's own cap stays within or carries over, for the startup
    /// disclosure.
    launcher_notes: Vec<String>,
    /// Each launcher limit the box sets no cap for, which the box's cgroup carries over.
    carried: Vec<Carried>,
}

impl WorkloadCgroup {
    /// Create this box's cgroup and make every later contained spawn join it. `placement` is what
    /// [`place`] did: the cgroups it left count as the launcher's, and its own scope does not.
    pub(crate) fn create(
        limits: ResourceLimits,
        placement: &Placement,
    ) -> Result<Self, Unenforceable> {
        let root = Path::new(CGROUP_ROOT);
        let own = &placement.proc_self_cgroup;
        // SAFETY: getuid has no failure mode and touches no memory.
        let uid = unsafe { libc::getuid() };
        let base = delegated_base(root, own, uid, &limits)?;
        let Launcher {
            notes: mut launcher_notes,
            carried,
        } = launcher_limits(root, own, &base, uid, &limits, placement)?;
        if let Some((scope, launched)) = &placement.moved {
            launcher_notes.insert(
                0,
                format!(
                    "it started in the login session `{launched}`, outside \
                     `user@{uid}.service`, so the user's systemd moved the trusted process into `{scope}`; the limits and other \
                     controls of the cgroup it left no longer apply to it"
                ),
            );
        }
        sweep_stale_leaves(&base);
        let path = base.join(format!("{LEAF_PREFIX}{}", std::process::id()));
        // A box that was killed before it removed its leaf leaves it empty under its PID, which the
        // sweep skips as this box's own. Only an empty cgroup can be removed, so a leaf with
        // members stays and `create_dir` refuses it.
        let _ = std::fs::remove_dir(&path);
        std::fs::create_dir(&path)
            .map_err(|source| Unenforceable::io("creating", &path, source))?;
        let cgroup = Self {
            path,
            limits,
            launcher_notes,
            carried,
        };
        cgroup.write_limits()?;
        let join = cgroup.join()?;
        *JOIN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(Arc::new(join));
        Ok(cgroup)
    }

    /// Open what a contained spawn needs to join the leaf and check its process cap.
    fn join(&self) -> Result<Join, Unenforceable> {
        let procs_path = self.path.join("cgroup.procs");
        let procs = std::fs::OpenOptions::new()
            .write(true)
            .open(&procs_path)
            .map_err(|source| Unenforceable::io("opening", &procs_path, source))?;
        let capped = self.limits.processes.is_some()
            || self
                .carried
                .iter()
                .any(|carried| carried.knob == "pids.max");
        let cap = capped
            .then(|| {
                let file = |name: &str| {
                    use std::os::unix::ffi::OsStrExt as _;
                    let path = self.path.join(name);
                    CString::new(path.as_os_str().as_bytes()).map_err(|_| Unenforceable::Io {
                        action: "naming",
                        path: path.display().to_string(),
                        cause: "the path holds a NUL byte".to_string(),
                    })
                };
                Ok::<_, Unenforceable>((file("pids.current")?, file("pids.max")?))
            })
            .transpose()?;
        let refused = refusal_pipe()
            .map_err(|source| Unenforceable::io("creating", Path::new("pipe"), source))?;
        Ok(Join {
            procs,
            cap,
            refused,
        })
    }

    fn write_limits(&self) -> Result<(), Unenforceable> {
        if let Some(memory) = self.limits.memory {
            match self.write("memory.swap.max", "0") {
                Err(Unenforceable::Io { .. }) if !self.path.join("memory.swap.max").exists() => {
                    if swap_is_active() {
                        return Err(Unenforceable::NoSwapControl);
                    }
                }
                result => result?,
            }
            self.write("memory.max", &memory.to_string())?;
            let high = if self.limits.memory_soft >= 100 {
                "max".to_string()
            } else {
                memory_high(memory.get(), self.limits.memory_soft).to_string()
            };
            self.write("memory.high", &high)?;
            self.write("memory.oom.group", "1")?;
        }
        if let Some(cpu) = self.limits.cpu {
            self.write(
                "cpu.max",
                &format!("{} {CPU_PERIOD_MICROS}", cpu_quota(cpu.get())),
            )?;
        }
        if let Some(processes) = self.limits.processes {
            self.write("pids.max", &processes.to_string())?;
        }
        for carried in &self.carried {
            self.write(carried.knob, &carried.value)?;
        }
        Ok(())
    }

    fn write(&self, knob: &str, value: &str) -> Result<(), Unenforceable> {
        let path = self.path.join(knob);
        std::fs::write(&path, value).map_err(|source| Unenforceable::io("writing", &path, source))
    }

    /// The startup disclosure line.
    pub(crate) fn disclosure(&self) -> String {
        format!(
            "resource limits for the agent, its tools, and its MCP servers together: {} \
             (cgroup {}); the trusted process is outside them{}",
            self.limits.summary(),
            self.path.display(),
            self.launcher_notes
                .iter()
                .map(|note| format!("; {note}"))
                .collect::<String>()
        )
    }

    /// Say which cap the workload reached, once it has ended.
    pub(crate) fn report(&self) {
        let counter = |file: &str, key: &str| {
            std::fs::read_to_string(self.path.join(file))
                .ok()
                .and_then(|events| event_count(&events, key))
                .unwrap_or(0)
        };
        let memory_cap = self
            .limits
            .memory
            .map(|memory| {
                (
                    format!(
                        "its memory limit ({})",
                        crate::record::config::limits::format_bytes(memory.get())
                    ),
                    "`limits.memory`",
                )
            })
            .or_else(|| {
                self.carried_value("memory.max").map(|value| {
                    let shown = value.parse().map_or_else(
                        |_| value.to_string(),
                        crate::record::config::limits::format_bytes,
                    );
                    (
                        format!("the memory limit it carried over from the launcher ({shown})"),
                        "that limit where the box starts",
                    )
                })
            });
        let killed = memory_kill(
            counter("memory.events", "oom"),
            counter("memory.events", "oom_kill"),
        );
        match (killed, &memory_cap) {
            (MemoryKill::None, _) => {}
            (MemoryKill::AtTheLimit, Some((cap, raise))) => ::diagnostics::diag!(
                B1004,
                "the workload reached {cap}, and Linux's out-of-memory killer ended workload \
                 processes{}; raise {raise} if the work needs more memory",
                if self.limits.memory.is_some() {
                    ", so the agent, its tools, and its MCP servers ended together"
                } else {
                    ""
                }
            ),
            (_, Some((cap, _))) => ::diagnostics::diag!(
                B1004,
                "Linux's out-of-memory killer ended workload processes while the workload had not \
                 reached {cap}, because the host or a cgroup above the box ran short of memory; \
                 raising the box's limit does not help"
            ),
            (_, None) => ::diagnostics::diag!(
                B1004,
                "Linux's out-of-memory killer ended workload processes because the host or a \
                 cgroup above the box ran short of memory"
            ),
        }
        let process_cap = self
            .limits
            .processes
            .map(|processes| {
                (
                    format!("its process limit ({processes})"),
                    "`limits.processes`",
                )
            })
            .or_else(|| {
                self.carried_value("pids.max").map(|value| {
                    (
                        format!("the process limit it carried over from the launcher ({value})"),
                        "that limit where the box starts",
                    )
                })
            });
        if let Some((cap, raise)) = process_cap {
            let failed = counter("pids.events", "max");
            let refused = self.refused_starts();
            let starts = match (failed, refused) {
                (0, 0) => None,
                (failed, 0) => Some(format!(
                    "a process or thread start failed there {failed} {}",
                    times(failed)
                )),
                (0, refused) => Some(format!(
                    "Box refused a tool or MCP server start there {refused} {}",
                    times(refused)
                )),
                (failed, refused) => Some(format!(
                    "a process or thread start failed there {failed} {}, and Box refused a tool \
                     or MCP server start there {refused} {}",
                    times(failed),
                    times(refused)
                )),
            };
            if let Some(starts) = starts {
                ::diagnostics::diag!(
                    B1005,
                    "the workload reached {cap}; {starts}. Raise {raise} if the work needs more"
                );
            }
        }
        if let Some(memory) = self.limits.memory {
            let throttled = counter("memory.events", "high");
            if throttled > 0 {
                ::diagnostics::diag!(
                    B1007,
                    "the workload passed its soft memory limit ({}% of {}), so Linux slowed it to \
                     reclaim memory {throttled} {} before the limit; a slow run may be this. \
                     Raise `limits.memory`, or `limits.memory_soft` to slow it later",
                    self.limits.memory_soft,
                    crate::record::config::limits::format_bytes(memory.get()),
                    times(throttled)
                );
            }
        }
        if let Some(cpu) = self.limits.cpu {
            let throttled = counter("cpu.stat", "nr_throttled");
            if throttled > 0 {
                let millis = counter("cpu.stat", "throttled_usec") / 1000;
                ::diagnostics::diag!(
                    B1006,
                    "the workload reached its CPU limit ({} CPUs), so Linux paused it {throttled} \
                     {} for {millis} ms in total; raise `limits.cpu` if the work needs more",
                    crate::record::config::limits::format_cpu(cpu.get()),
                    times(throttled)
                );
            }
        }
    }

    /// The value the leaf carries over from a launcher for `knob`, if any.
    fn carried_value(&self, knob: &str) -> Option<&str> {
        self.carried
            .iter()
            .find(|carried| carried.knob == knob)
            .map(|carried| carried.value.as_str())
    }

    /// How many starts Box refused because the leaf was over its process cap.
    fn refused_starts(&self) -> u64 {
        use std::os::fd::AsRawFd as _;

        let Some(join) = JOIN
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
        else {
            return 0;
        };
        let mut count = 0u64;
        let mut buffer = [0u8; 512];
        loop {
            // SAFETY: `read` writes at most `buffer.len()` bytes into the buffer; the reader end
            // is non-blocking, so an empty pipe returns at once.
            let read = unsafe {
                libc::read(
                    join.refused.0.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                )
            };
            match u64::try_from(read) {
                Ok(0) | Err(_) => return count,
                Ok(read) => count += read,
            }
        }
    }
}

impl Drop for WorkloadCgroup {
    fn drop(&mut self) {
        JOIN.lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take();
        // Every member is the box's own workload, which has already been told to stop. A kernel
        // before 5.14 has no `cgroup.kill`, so each member is killed by its process ID instead.
        if std::fs::write(self.path.join("cgroup.kill"), "1").is_err() {
            for pid in std::fs::read_to_string(self.path.join("cgroup.procs"))
                .unwrap_or_default()
                .lines()
                .filter_map(|pid| pid.parse::<libc::pid_t>().ok())
            {
                // SAFETY: kill takes no pointer; each pid is a member of this box's own cgroup.
                unsafe { libc::kill(pid, libc::SIGKILL) };
            }
        }
        let events = self.path.join("cgroup.events");
        for _ in 0..100 {
            match std::fs::read_to_string(&events) {
                Ok(text) if event_count(&text, "populated") == Some(1) => {
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                _ => break,
            }
        }
        if let Err(error) = std::fs::remove_dir(&self.path) {
            ::diagnostics::diag!(
                B1001,
                "could not remove the workload cgroup {}: {error}",
                self.path.display()
            );
        }
    }
}

/// Make `command`'s child join this box's cgroup before it executes, when the box has one, and
/// refuse the start when the cgroup is then over its process cap.
///
/// Linux lets a process move into a cgroup that is at its `pids.max`: the cap stops only new
/// processes and threads. So once the child is a member, it reads the cgroup's `pids.current`,
/// which now counts the child itself, and fails the spawn with `EAGAIN`, the error a refused
/// `fork` gives, when that is above `pids.max`. Of starts that race for the last free slot, at
/// most one sees a count within the cap, and all of them can be refused. A refused child stays a member until it exits, so for that
/// moment the cgroup holds one process over its cap for each start being refused.
pub(crate) fn join_in_child(command: &mut tokio::process::Command) {
    use std::os::fd::AsRawFd as _;

    let Some(join) = JOIN
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .clone()
    else {
        return;
    };
    // SAFETY: the hook makes only async-signal-safe calls (`write`, `open`, `read`, `close`), on
    // descriptors and paths the closure itself keeps alive, into fixed buffers. Writing `0` moves
    // the writing process, so the child joins before it can start anything.
    unsafe {
        command.pre_exec(move || {
            if libc::write(join.procs.as_raw_fd(), b"0".as_ptr().cast(), 1) != 1 {
                return Err(std::io::Error::last_os_error());
            }
            let Some((current, max)) = &join.cap else {
                return Ok(());
            };
            let over = match (count_in_child(current)?, count_in_child(max)?) {
                (Count::Number(current), Count::Number(max)) => current > max,
                (_, Count::Max) => false,
                (Count::Max, Count::Number(_)) => true,
            };
            if over {
                libc::write(join.refused.1.as_raw_fd(), b"1".as_ptr().cast(), 1);
                return Err(std::io::Error::from_raw_os_error(libc::EAGAIN));
            }
            Ok(())
        });
    }
}

/// A pipe whose ends close on `exec` and never block, made atomically where the platform allows,
/// so no other thread's spawn inherits an end: the reader end, then the writer end.
fn refusal_pipe() -> std::io::Result<(OwnedFd, OwnedFd)> {
    let mut ends = [0; 2];
    #[cfg(target_os = "linux")]
    // SAFETY: pipe2 writes two descriptors into the two-element array it receives.
    let made = unsafe { libc::pipe2(ends.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) };
    #[cfg(not(target_os = "linux"))]
    // SAFETY: pipe writes two descriptors into the two-element array it receives. Off Linux no
    // box cgroup is ever created, so this path only keeps the module building.
    let made = unsafe { libc::pipe(ends.as_mut_ptr()) };
    if made == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: the pipe call returned two new descriptors that nothing else owns.
    let ends = unsafe { (OwnedFd::from_raw_fd(ends[0]), OwnedFd::from_raw_fd(ends[1])) };
    #[cfg(not(target_os = "linux"))]
    for end in [&ends.0, &ends.1] {
        use std::os::fd::AsRawFd as _;
        // SAFETY: fcntl takes no pointer; each descriptor is one this function just opened.
        let set = unsafe {
            libc::fcntl(end.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) != -1
                && libc::fcntl(end.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) != -1
        };
        if !set {
            return Err(std::io::Error::last_os_error());
        }
    }
    Ok(ends)
}

/// One value of a cgroup `pids` file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Count {
    Number(u64),
    Max,
}

/// Read a cgroup `pids` file in a forked child, with async-signal-safe calls only.
///
/// # Safety
///
/// Call only from a forked child before it executes, or from a single-threaded process.
unsafe fn count_in_child(path: &CString) -> std::io::Result<Count> {
    let mut buffer = [0u8; 32];
    // SAFETY: `path` is a NUL-terminated string the caller keeps alive.
    let file = unsafe { libc::open(path.as_ptr(), libc::O_RDONLY | libc::O_CLOEXEC) };
    if file == -1 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: `read` writes at most `buffer.len()` bytes into the buffer.
    let read = unsafe { libc::read(file, buffer.as_mut_ptr().cast(), buffer.len()) };
    let error = std::io::Error::last_os_error();
    // SAFETY: `file` is the descriptor `open` returned, closed once here.
    unsafe { libc::close(file) };
    let Ok(read) = usize::try_from(read) else {
        return Err(error);
    };
    parse_count(&buffer[..read]).ok_or_else(|| std::io::Error::from_raw_os_error(libc::EINVAL))
}

/// Parse the text of a cgroup `pids` file: a number, or `max`, and a newline.
fn parse_count(text: &[u8]) -> Option<Count> {
    let text = text.strip_suffix(b"\n").unwrap_or(text);
    if text == b"max" {
        return Some(Count::Max);
    }
    if text.is_empty() {
        return None;
    }
    text.iter()
        .try_fold(0u64, |value, digit| {
            digit
                .is_ascii_digit()
                .then(|| value.checked_mul(10)?.checked_add(u64::from(digit - b'0')))?
        })
        .map(Count::Number)
}

/// Refuse a grant through which the workload could leave its cgroup: a write grant on the cgroup
/// file system, or any grant on a service manager's sockets, which start programs outside the box's
/// cgroup when asked; a socket in the sandbox's view can be connected to even when the grant is
/// read-only.
pub(crate) fn refuse_escaping_grants<'a>(
    mut grants: impl Iterator<Item = (&'a str, &'a DirectGrant)>,
) -> Result<(), ConfigError> {
    // SAFETY: getuid has no failure mode and touches no memory.
    let uid = unsafe { libc::getuid() };
    let managers = service_managers(uid);
    match grants.find_map(|(table, grant)| {
        escape(grant.operation, grant.scope, &grant.resolved, &managers)
            .map(|reason| (table, grant, reason))
    }) {
        Some((table, grant, reason)) => Err(ConfigError::Filesystem {
            table: table.to_string(),
            entry: grant.authored.clone(),
            reason: format!(
                "{reason}, so the workload could move itself out of the cgroup that `[limits]` \
                 caps. Remove the grant, or remove `limits.processes`, `limits.memory`, and `limits.cpu`"
            ),
        }),
        None => Ok(()),
    }
}

/// Where the service managers that act for `uid` listen: the user's runtime directory, which holds
/// the user manager's sockets and those it starts programs behind, and for root the system manager's.
fn service_managers(uid: u32) -> Vec<PathBuf> {
    let user = PathBuf::from(format!("/run/user/{uid}"));
    if uid == 0 {
        vec![
            user,
            PathBuf::from("/run/systemd/private"),
            PathBuf::from("/run/dbus/system_bus_socket"),
        ]
    } else {
        vec![user]
    }
}

/// Why a grant of `operation` at `resolved` lets the workload leave its cgroup, if it does.
fn escape(
    operation: containment::Operation,
    scope: containment::Scope,
    resolved: &Path,
    managers: &[PathBuf],
) -> Option<String> {
    let reaches = |target: &Path| {
        resolved.starts_with(target)
            || (scope == containment::Scope::Root && target.starts_with(resolved))
    };
    if operation == containment::Operation::Deny {
        return None;
    }
    if operation == containment::Operation::Write && reaches(Path::new(CGROUP_ROOT)) {
        return Some(format!(
            "it can write the cgroup file system at {CGROUP_ROOT}"
        ));
    }
    // A directory's own entry shows none of its sockets.
    let entry_only = |manager: &Path| resolved == manager && scope == containment::Scope::Dir;
    managers
        .iter()
        .find(|manager| reaches(manager) && !entry_only(manager))
        .map(|manager| {
            format!(
                "it reaches {}, where a service manager listens that starts programs outside the \
                 box's cgroup",
                manager.display()
            )
        })
}

/// Refuse a cgroup mount Box cannot create a cgroup in.
fn mounted_writable_cgroup2(root: &Path) -> Result<(), Unenforceable> {
    use std::os::unix::ffi::OsStrExt as _;

    const CGROUP2_SUPER_MAGIC: i64 = 0x6367_7270;
    let path = std::ffi::CString::new(root.as_os_str().as_bytes())
        .map_err(|_| Unenforceable::NotCgroupV2)?;
    // SAFETY: statfs writes one zeroed local through a valid C string.
    let mut status: libc::statfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statfs(path.as_ptr(), &mut status) } != 0 {
        return Err(Unenforceable::NotCgroupV2);
    }
    #[allow(clippy::unnecessary_cast)]
    if status.f_type as i64 != CGROUP2_SUPER_MAGIC {
        return Err(Unenforceable::NotCgroupV2);
    }
    // SAFETY: statvfs writes one zeroed local through a valid C string.
    let mut flags: libc::statvfs = unsafe { std::mem::zeroed() };
    if unsafe { libc::statvfs(path.as_ptr(), &mut flags) } != 0 {
        return Err(Unenforceable::io(
            "inspecting",
            root,
            std::io::Error::last_os_error(),
        ));
    }
    if flags.f_flag & libc::ST_RDONLY != 0 {
        return Err(Unenforceable::ReadOnly);
    }
    Ok(())
}

/// The cgroup that systemd delegates to `uid`, above this process's own, with the controllers the
/// limits need.
fn delegated_base(
    root: &Path,
    proc_self_cgroup: &str,
    uid: u32,
    limits: &ResourceLimits,
) -> Result<PathBuf, Unenforceable> {
    let own = cgroup_path(proc_self_cgroup)?;
    let marker = format!("user@{uid}.service");
    let mut base = root.to_path_buf();
    let mut delegated = false;
    for segment in own.split('/').filter(|segment| !segment.is_empty()) {
        base.push(segment);
        if segment == marker {
            delegated = true;
            break;
        }
    }
    if !delegated {
        return Err(Unenforceable::NotDelegated {
            own: own.to_string(),
            uid,
        });
    }
    let subtree = base.join("cgroup.subtree_control");
    let enabled = std::fs::read_to_string(&subtree)
        .map_err(|source| Unenforceable::io("reading", &subtree, source))?;
    let needed = [
        limits.processes.map(|_| "pids"),
        limits.memory.map(|_| "memory"),
        limits.cpu.map(|_| "cpu"),
    ];
    if let Some(controller) = needed
        .into_iter()
        .flatten()
        .find(|controller| !enabled.split_whitespace().any(|name| name == *controller))
    {
        return Err(Unenforceable::Controller {
            base: base.display().to_string(),
            controller,
            enabled: enabled.trim().to_string(),
        });
    }
    Ok(base)
}

/// What the launcher's cgroups mean for the box's cgroup.
#[derive(Debug, Default, PartialEq, Eq)]
struct Launcher {
    /// One startup note for each launcher limit.
    notes: Vec<String>,
    /// The tightest launcher limit for each knob the box sets no cap for.
    carried: Vec<Carried>,
}

/// A launcher limit the box's cgroup writes as is, so the workload keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Carried {
    knob: &'static str,
    value: String,
}

/// Check each limit a cgroup between this process and the delegated base sets, which the box's
/// cgroup, directly under the base, takes the workload out of, and each that a cgroup the process
/// left for its scope sets. Refuse one the box's own cap is larger than, or one it can't carry
/// over because the base doesn't delegate its controller; note each one the box's cap stays
/// within; carry over each one the box sets no cap for. The scope the box asked for holds only
/// the trusted process, and its limits are systemd's defaults for a new unit, not a launcher's,
/// so it is not judged.
fn launcher_limits(
    root: &Path,
    proc_self_cgroup: &str,
    base: &Path,
    uid: u32,
    limits: &ResourceLimits,
    placement: &Placement,
) -> Result<Launcher, Unenforceable> {
    let own = cgroup_path(proc_self_cgroup)?;
    let subtree = base.join("cgroup.subtree_control");
    let delegated = std::fs::read_to_string(&subtree)
        .map_err(|source| Unenforceable::io("reading", &subtree, source))?;
    let mut launcher = Launcher::default();
    let mut below_base = Vec::new();
    let mut cgroup = root.to_path_buf();
    for segment in own.split('/').filter(|segment| !segment.is_empty()) {
        cgroup.push(segment);
        if cgroup.starts_with(base)
            && cgroup != base
            && placement
                .moved
                .as_ref()
                .is_none_or(|(scope, _)| scope != segment)
        {
            below_base.push(cgroup.clone());
        }
    }
    let left = placement
        .left
        .iter()
        .map(|path| root.join(path.trim_start_matches('/')));
    for cgroup in left.chain(below_base) {
        for knob in [
            "memory.max",
            "memory.high",
            "memory.swap.max",
            "pids.max",
            "cpu.max",
        ] {
            let file = cgroup.join(knob);
            let value = match std::fs::read_to_string(&file) {
                Ok(value) => value.trim().to_string(),
                // A controller this cgroup does not enable sets no limit here.
                Err(source) if source.kind() == std::io::ErrorKind::NotFound => continue,
                Err(source) => return Err(Unenforceable::io("reading", &file, source)),
            };
            let display = cgroup.strip_prefix(root).map_or_else(
                |_| cgroup.display().to_string(),
                |path| format!("/{}", path.display()),
            );
            let refuse = |gap| Unenforceable::LauncherLimit {
                cgroup: display.clone(),
                knob,
                value: value.clone(),
                uid,
                gap,
            };
            match within_launcher_limit(knob, &value, limits) {
                Within::Unlimited => {}
                Within::Yes => launcher.notes.push(format!(
                    "{display} sets `{knob}` to {value}, and the workload counts against its own \
                     cap instead, not that cgroup's"
                )),
                Within::NoCap => {
                    if !delegated
                        .split_whitespace()
                        .any(|name| name == controller_of(knob))
                    {
                        return Err(refuse(LauncherGap::Undelegated));
                    }
                    launcher.notes.push(format!(
                        "{display} sets `{knob}` to {value}, and the box sets no cap there, so the \
                         box's cgroup carries that limit over"
                    ));
                    carry(&mut launcher.carried, knob, value.clone());
                }
                Within::No => return Err(refuse(LauncherGap::Larger)),
            }
        }
    }
    Ok(launcher)
}

/// Why the box can't keep a launcher limit for its workload.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum LauncherGap {
    /// The box's own cap for that resource is larger.
    Larger,
    /// The box sets no cap there, and the user's service doesn't delegate the controller the box
    /// would need to carry the limit over.
    Undelegated,
}

impl LauncherGap {
    fn fix(self, knob: &str, uid: u32) -> String {
        let lift = format!(
            "`systemd-run --user --scope -p {} -- strands-box run ...`",
            lifting_property(knob)
        );
        match self {
            Self::Larger => format!(
                "The box's own cap there is larger. Set {} at or below that limit, or start the \
                 box in a scope without it, such as {lift}",
                key_for(knob)
            ),
            Self::Undelegated => {
                let controller = controller_of(knob);
                format!(
                    "The box sets no cap there, and `user@{uid}.service` does not delegate the \
                     `{controller}` controller, so the box's cgroup cannot carry the limit over. \
                     Ask the administrator to delegate `{controller}` to user sessions, or start \
                     the box in a scope without that limit, such as {lift}"
                )
            }
        }
    }
}

/// The systemd scope property that lifts the limit `knob` sets.
fn lifting_property(knob: &str) -> &'static str {
    match knob {
        "pids.max" => "TasksMax=infinity",
        "memory.high" => "MemoryHigh=infinity",
        "memory.swap.max" => "MemorySwapMax=infinity",
        "cpu.max" => "CPUQuota=",
        _ => "MemoryMax=infinity",
    }
}

/// The controller a cgroup knob such as `pids.max` belongs to.
fn controller_of(knob: &str) -> &str {
    knob.split_once('.')
        .map_or(knob, |(controller, _)| controller)
}

/// The `[limits]` key that sets `knob` in the box's cgroup.
fn key_for(knob: &str) -> &'static str {
    match knob {
        "memory.high" => "`limits.memory` or `limits.memory_soft`",
        "pids.max" => "`limits.processes`",
        "cpu.max" => "`limits.cpu`",
        _ => "`limits.memory`",
    }
}

/// Keep the tighter of two launcher limits for `knob`: a nested cgroup can set a looser one than
/// its parent, and the parent's still bounds the launcher's processes.
fn carry(carried: &mut Vec<Carried>, knob: &'static str, value: String) {
    match carried.iter_mut().find(|carried| carried.knob == knob) {
        Some(existing) if tighter(knob, &value, &existing.value) => existing.value = value,
        Some(_) => {}
        None => carried.push(Carried { knob, value }),
    }
}

/// Whether `a` is a tighter `knob` limit than `b`; neither is `max`.
fn tighter(knob: &str, a: &str, b: &str) -> bool {
    let numbers = |value: &str| -> Option<(u128, u128)> {
        let mut fields = value.split_whitespace();
        let amount = fields.next()?.parse::<u128>().ok()?;
        // `cpu.max` is `<quota> <period>`; every other knob is one number.
        let per = if knob == "cpu.max" {
            fields.next()?.parse::<u128>().ok()?
        } else {
            1
        };
        Some((amount, per))
    };
    match (numbers(a), numbers(b)) {
        (Some((a, a_per)), Some((b, b_per))) => a * b_per < b * a_per,
        _ => false,
    }
}

/// Whether the box's own cap keeps the workload within one launcher limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Within {
    /// The launcher's cgroup sets no limit there.
    Unlimited,
    Yes,
    /// The box sets no cap for that resource.
    NoCap,
    /// The box's cap is larger, or the launcher's value can't be read.
    No,
}

/// Compare one launcher cgroup's `knob` value with the cap the box writes for the same resource.
fn within_launcher_limit(knob: &str, value: &str, limits: &ResourceLimits) -> Within {
    let leading = value.split_whitespace().next().unwrap_or("max");
    if leading == "max" {
        return Within::Unlimited;
    }
    let Ok(launcher) = leading.parse::<u64>() else {
        return Within::No;
    };
    let ours = match knob {
        "memory.max" => limits.memory.map(NonZeroU64::get),
        "memory.high" => limits
            .memory
            .map(|memory| memory_high(memory.get(), limits.memory_soft)),
        // Box writes `memory.swap.max = 0` whenever it caps memory.
        "memory.swap.max" => limits.memory.map(|_| 0),
        "pids.max" => limits.processes.map(NonZeroU64::get),
        "cpu.max" => {
            // `cpu.max` is `<quota> <period>`; compare as a share of one period.
            let period = value
                .split_whitespace()
                .nth(1)
                .and_then(|period| period.parse::<u64>().ok())
                .filter(|period| *period > 0);
            let Some(cpu) = limits.cpu else {
                return Within::NoCap;
            };
            let Some(period) = period else {
                return Within::No;
            };
            return if u128::from(cpu_quota(cpu.get())) * u128::from(period)
                <= u128::from(launcher) * u128::from(CPU_PERIOD_MICROS)
            {
                Within::Yes
            } else {
                Within::No
            };
        }
        _ => return Within::No,
    };
    match ours {
        None => Within::NoCap,
        Some(ours) if ours <= launcher => Within::Yes,
        Some(_) => Within::No,
    }
}

/// The soft memory limit, in bytes, at `percent` of a hard limit of `memory` bytes.
fn memory_high(memory: u64, percent: u8) -> u64 {
    u64::try_from(u128::from(memory) * u128::from(percent.min(100)) / 100).unwrap_or(memory)
}

/// The `cpu.max` quota, in microseconds per period, for `millis` thousandths of a CPU.
fn cpu_quota(millis: u64) -> u64 {
    millis * CPU_PERIOD_MICROS / 1000
}

/// Remove each empty leaf a box that is no longer running left behind.
fn sweep_stale_leaves(base: &Path) {
    let Ok(entries) = std::fs::read_dir(base) else {
        return;
    };
    for entry in entries.flatten() {
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.strip_prefix(LEAF_PREFIX))
            .and_then(|pid| pid.parse::<u32>().ok())
        else {
            continue;
        };
        if pid != std::process::id() && !Path::new("/proc").join(pid.to_string()).exists() {
            // Only an empty cgroup can be removed, so a leaf with members stays.
            let _ = std::fs::remove_dir(entry.path());
        }
    }
}

/// Whether any swap device or file is in use.
fn swap_is_active() -> bool {
    std::fs::read_to_string("/proc/swaps").map_or(true, |swaps| swaps.lines().count() > 1)
}

/// Why Linux ended workload processes for memory, read from the box cgroup's `memory.events`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MemoryKill {
    None,
    /// The cgroup's own `memory.max` ran out (`oom`), and a member was killed for it.
    AtTheLimit,
    /// A member was killed (`oom_kill`) with no out-of-memory event at the box's own limit.
    Elsewhere,
}

/// Classify a kill from the `oom` and `oom_kill` counters of `memory.events`.
fn memory_kill(oom: u64, oom_kill: u64) -> MemoryKill {
    match (oom, oom_kill) {
        (_, 0) => MemoryKill::None,
        (0, _) => MemoryKill::Elsewhere,
        _ => MemoryKill::AtTheLimit,
    }
}

/// "time" or "times", for a count.
fn times(count: u64) -> &'static str {
    if count == 1 { "time" } else { "times" }
}

/// The value of one `key value` line of a cgroup events file.
fn event_count(events: &str, key: &str) -> Option<u64> {
    events.lines().find_map(|line| {
        let (name, value) = line.split_once(' ')?;
        (name == key).then(|| value.trim().parse().ok())?
    })
}

#[cfg(test)]
mod tests {
    use std::num::NonZeroU64;

    use super::*;

    fn limits(processes: Option<u64>, memory: Option<u64>) -> ResourceLimits {
        ResourceLimits {
            processes: processes.and_then(NonZeroU64::new),
            memory: memory.and_then(NonZeroU64::new),
            memory_soft: crate::record::config::limits::DEFAULT_MEMORY_SOFT_PERCENT,
            cpu: None,
        }
    }

    /// A cgroup tree whose `user@1000.service` enables `controllers`.
    fn tree(controllers: &str) -> (tempfile::TempDir, PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let base = root
            .path()
            .join("user.slice/user-1000.slice/user@1000.service");
        std::fs::create_dir_all(base.join("app.slice/run-1.scope")).unwrap();
        std::fs::write(base.join("cgroup.subtree_control"), controllers).unwrap();
        (root, base)
    }

    const IN_A_SCOPE: &str =
        "0::/user.slice/user-1000.slice/user@1000.service/app.slice/run-1.scope\n";

    #[test]
    fn a_delegated_session_resolves_to_its_user_service() {
        let (root, base) = tree("cpu memory pids\n");
        for own in [
            IN_A_SCOPE,
            "0::/user.slice/user-1000.slice/user@1000.service\n",
        ] {
            assert_eq!(
                delegated_base(root.path(), own, 1000, &limits(Some(64), Some(1 << 30))),
                Ok(base.clone()),
                "{own}"
            );
        }
    }

    #[test]
    fn a_session_outside_the_users_delegated_subtree_is_refused_with_the_user_manager_fix() {
        let (root, _) = tree("memory pids\n");
        for own in [
            "0::/user.slice/user-1000.slice/session-3.scope\n",
            "0::/system.slice/amazon-ssm-agent.service\n",
            "0::/\n",
            // Another user's delegated subtree is not this user's.
            "0::/user.slice/user-1001.slice/user@1001.service/app.slice\n",
            // A segment only resembling the marker is not the marker.
            "0::/user.slice/user-1000.slice/xuser@1000.service/app.slice\n",
        ] {
            let refusal =
                delegated_base(root.path(), own, 1000, &limits(Some(64), None)).unwrap_err();
            assert!(
                matches!(refusal, Unenforceable::NotDelegated { .. }),
                "{own}: {refusal}"
            );
            assert!(
                refusal
                    .to_string()
                    .contains("(no `user@1000.service` ancestor), so the box can't create"),
                "{refusal}"
            );
        }
        let unplaced = Unenforceable::Unplaced {
            own: "/system.slice/amazon-ssm-agent.service".to_string(),
            uid: 1000,
            cause: "connecting to the user bus at /run/user/1000/bus failed".to_string(),
        }
        .to_string();
        assert!(
            unplaced.contains("did not move it into one: connecting to the user bus")
                && unplaced.contains("the user bus at `/run/user/1000/bus`")
                && unplaced.contains("D-Bus user bus")
                && unplaced.contains("loginctl enable-linger"),
            "{unplaced}"
        );
    }

    #[test]
    fn a_cgroup_v1_process_is_refused() {
        let (root, _) = tree("memory pids\n");
        let refusal = delegated_base(
            root.path(),
            "12:pids:/user.slice\n1:name=systemd:/user.slice/session-2.scope\n",
            1000,
            &limits(Some(64), None),
        )
        .unwrap_err();
        assert_eq!(refusal, Unenforceable::NotCgroupV2);
    }

    #[test]
    fn a_missing_controller_names_the_one_the_limit_needs() {
        let (root, _) = tree("cpu memory\n");
        let refusal =
            delegated_base(root.path(), IN_A_SCOPE, 1000, &limits(Some(64), None)).unwrap_err();
        assert!(
            matches!(
                refusal,
                Unenforceable::Controller {
                    controller: "pids",
                    ..
                }
            ),
            "{refusal}"
        );
        // The memory cap alone needs only the memory controller.
        assert!(
            delegated_base(root.path(), IN_A_SCOPE, 1000, &limits(None, Some(1 << 30))).is_ok()
        );
        let (root, _) = tree("pids\n");
        let refusal = delegated_base(
            root.path(),
            IN_A_SCOPE,
            1000,
            &limits(Some(64), Some(1 << 30)),
        )
        .unwrap_err();
        assert!(
            matches!(
                refusal,
                Unenforceable::Controller {
                    controller: "memory",
                    ..
                }
            ),
            "{refusal}"
        );
    }

    #[test]
    fn only_empty_leaves_of_ended_boxes_are_swept() {
        let base = tempfile::tempdir().unwrap();
        // A pid above the kernel's maximum is never alive.
        let stale = base.path().join(format!("{LEAF_PREFIX}4194305"));
        let alive = base
            .path()
            .join(format!("{LEAF_PREFIX}{}", std::process::id()));
        let foreign = base.path().join("app.slice");
        // pid 1 is always alive, so its leaf belongs to a box that may still be running.
        let other_alive = base.path().join(format!("{LEAF_PREFIX}1"));
        std::fs::create_dir(&other_alive).unwrap();
        let stale_with_members = base.path().join(format!("{LEAF_PREFIX}4194306"));
        for directory in [&stale, &alive, &foreign, &stale_with_members] {
            std::fs::create_dir(directory).unwrap();
        }
        // A regular directory that is not empty stands in for a cgroup that still has members.
        std::fs::write(stale_with_members.join("member"), "").unwrap();
        sweep_stale_leaves(base.path());
        assert!(!stale.exists());
        assert!(alive.exists() && foreign.exists() && stale_with_members.exists());
        assert!(other_alive.exists(), "a live box's empty leaf stays");
    }

    #[test]
    fn a_grant_that_reaches_the_cgroup_tree_or_the_service_manager_is_an_escape() {
        use containment::{Operation, Scope};
        let user = service_managers(1000);
        let escapes = |operation, scope, path: &str| {
            escape(operation, scope, Path::new(path), &user).is_some()
        };
        // Writing the cgroup tree, inside it or through a directory grant that encloses it.
        assert!(escapes(Operation::Write, Scope::Root, "/sys/fs/cgroup"));
        assert!(escapes(
            Operation::Write,
            Scope::File,
            "/sys/fs/cgroup/user.slice/cgroup.procs"
        ));
        assert!(escapes(Operation::Write, Scope::Root, "/sys"));
        assert!(escapes(Operation::Write, Scope::Root, "/"));
        // A file grant above the tree names only that file, and reading the tree moves nothing.
        assert!(!escapes(Operation::Write, Scope::File, "/sys/fs"));
        assert!(!escapes(Operation::Read, Scope::Root, "/sys/fs/cgroup"));
        assert!(!escapes(Operation::Write, Scope::Root, "/sys/fs/cgroupx"));
        // Any grant on the user's runtime directory: a read-only bind still lets a process connect
        // to the user manager, or to a socket it starts a program behind.
        for operation in [
            Operation::Read,
            Operation::Write,
            Operation::List,
            Operation::Exec,
            Operation::Metadata,
        ] {
            assert!(
                escapes(operation, Scope::Root, "/run/user/1000"),
                "{operation:?}"
            );
            assert!(escapes(operation, Scope::Root, "/run"), "{operation:?}");
        }
        for path in [
            "/run/user/1000/bus",
            "/run/user/1000/systemd/private",
            "/run/user/1000/podman/podman.sock",
        ] {
            assert!(escapes(Operation::Read, Scope::File, path), "{path}");
        }
        // The directory's own entry, another user's directory, a sibling name, a deny, and the
        // system manager for a user that is not root reach no service manager.
        assert!(!escapes(Operation::Read, Scope::Dir, "/run/user/1000"));
        assert!(escapes(
            Operation::Read,
            Scope::Dir,
            "/run/user/1000/systemd"
        ));
        assert!(!escapes(Operation::Read, Scope::Root, "/run/user/1001"));
        assert!(!escapes(Operation::Read, Scope::Root, "/run/user/10000"));
        assert!(!escapes(Operation::Deny, Scope::Root, "/run/user/1000"));
        assert!(!escapes(Operation::Read, Scope::Root, "/run/systemd"));
        // For root, the system manager's sockets count too.
        let root = service_managers(0);
        let root_escapes =
            |path: &str| escape(Operation::Read, Scope::Root, Path::new(path), &root).is_some();
        assert!(root_escapes("/run/systemd"));
        assert!(root_escapes("/run/systemd/private"));
        assert!(root_escapes("/run/dbus"));
        assert!(root_escapes("/run/user/0"));
        assert!(!root_escapes("/run/systemd/journal"));
    }

    #[test]
    fn a_file_system_that_is_not_cgroup_v2_is_refused() {
        let directory = tempfile::tempdir().unwrap();
        assert_eq!(
            mounted_writable_cgroup2(directory.path()),
            Err(Unenforceable::NotCgroupV2)
        );
    }

    #[test]
    fn a_launcher_limit_is_noted_carried_over_or_refused() {
        let check_with = |delegated: &str, files: &[(&str, &str)], limits: ResourceLimits| {
            let (root, base) = tree(delegated);
            // A limit on the user's service itself still bounds the box's cgroup below it.
            std::fs::write(base.join("memory.max"), "1073741824\n").unwrap();
            std::fs::write(base.join("pids.max"), "64\n").unwrap();
            for (at, value) in files {
                std::fs::write(base.join(at), value).unwrap();
            }
            launcher_limits(
                root.path(),
                IN_A_SCOPE,
                &base,
                1000,
                &limits,
                &launched_in(IN_A_SCOPE),
            )
        };
        let check = |files: &[(&str, &str)], limits| check_with("memory pids cpu\n", files, limits);
        let gib = 1 << 30;
        let capped = with_cpu(limits(Some(64), Some(gib)), 1000);
        let processes_only = limits(Some(64), None);
        let memory_only = limits(None, Some(gib));
        // Unlimited, or no controller file at that level: nothing to note.
        assert_eq!(check(&[], capped), Ok(Launcher::default()));
        assert_eq!(
            check(
                &[
                    ("app.slice/memory.max", "max\n"),
                    ("app.slice/run-1.scope/pids.max", "max\n"),
                    ("app.slice/run-1.scope/cpu.max", "max 100000\n"),
                ],
                processes_only
            ),
            Ok(Launcher::default())
        );
        // The box caps that resource at or below the launcher's limit: start, and note it.
        for (at, value, limits) in [
            ("app.slice/run-1.scope/pids.max", "75739\n", processes_only),
            ("app.slice/memory.max", "8589934592\n", capped),
            ("app.slice/run-1.scope/memory.high", "8589934592\n", capped),
            ("app.slice/run-1.scope/cpu.max", "200000 100000\n", capped),
            ("app.slice/run-1.scope/cpu.max", "100000 100000\n", capped),
            ("app.slice/run-1.scope/memory.swap.max", "0\n", capped),
        ] {
            let launcher =
                check(&[(at, value)], limits).unwrap_or_else(|refusal| panic!("{at}: {refusal}"));
            let knob = at.rsplit_once('/').unwrap().1;
            assert!(
                launcher.notes.len() == 1
                    && launcher.notes[0].contains(knob)
                    && launcher.notes[0].contains(value.trim())
                    && launcher.carried.is_empty(),
                "{at}: {launcher:?}"
            );
        }
        // The box sets no cap there: its cgroup carries the launcher's limit over, and says so.
        // systemd's default scope `TasksMax` is the common case.
        for (at, value, limits) in [
            ("app.slice/run-1.scope/pids.max", "75739\n", memory_only),
            ("app.slice/memory.max", "8589934592\n", processes_only),
            (
                "app.slice/run-1.scope/memory.swap.max",
                "8589934592\n",
                processes_only,
            ),
            (
                "app.slice/run-1.scope/cpu.max",
                "50000 100000\n",
                processes_only,
            ),
        ] {
            let launcher =
                check(&[(at, value)], limits).unwrap_or_else(|refusal| panic!("{at}: {refusal}"));
            let knob = at.rsplit_once('/').unwrap().1;
            assert_eq!(
                launcher.carried,
                vec![Carried {
                    knob,
                    value: value.trim().to_string()
                }],
                "{at}"
            );
            assert!(
                launcher.notes.len() == 1 && launcher.notes[0].contains("carries that limit over"),
                "{at}: {launcher:?}"
            );
        }
        // Nested launcher cgroups: the tighter limit is the one carried over.
        let nested = check(
            &[
                ("app.slice/pids.max", "500\n"),
                ("app.slice/run-1.scope/pids.max", "75739\n"),
                ("app.slice/cpu.max", "50000 100000\n"),
                ("app.slice/run-1.scope/cpu.max", "20000 10000\n"),
            ],
            memory_only,
        )
        .unwrap();
        assert_eq!(
            nested.carried,
            vec![
                Carried {
                    knob: "pids.max",
                    value: "500".to_string()
                },
                Carried {
                    knob: "cpu.max",
                    value: "50000 100000".to_string()
                },
            ]
        );
        // The box can't carry a limit over when the user's service doesn't delegate its controller.
        let undelegated = check_with(
            "memory\n",
            &[("app.slice/run-1.scope/pids.max", "75739\n")],
            memory_only,
        )
        .unwrap_err();
        assert!(
            undelegated
                .to_string()
                .contains("does not delegate the `pids` controller"),
            "{undelegated}"
        );
        // The box's own cap is larger: the workload would leave the launcher's limit.
        for (at, value, key) in [
            (
                "app.slice/run-1.scope/memory.max",
                "536870912\n",
                "`limits.memory`",
            ),
            (
                "app.slice/run-1.scope/pids.max",
                "32\n",
                "`limits.processes`",
            ),
            (
                "app.slice/run-1.scope/cpu.max",
                "50000 100000\n",
                "`limits.cpu`",
            ),
        ] {
            let refusal = check(&[(at, value)], capped).unwrap_err();
            let knob = at.rsplit_once('/').unwrap().1;
            assert!(
                matches!(&refusal, Unenforceable::LauncherLimit { knob: k, .. } if *k == knob),
                "{at}: {refusal}"
            );
            let text = refusal.to_string();
            assert!(
                text.contains(at.rsplit_once('/').unwrap().0) && text.contains(key),
                "{text}"
            );
        }
    }

    /// Where [`place`] leaves a box its launcher started below `user@<uid>.service`.
    fn launched_in(proc_self_cgroup: &str) -> Placement {
        Placement {
            proc_self_cgroup: proc_self_cgroup.to_string(),
            moved: None,
            left: Vec::new(),
        }
    }

    #[test]
    fn a_box_moved_into_a_scope_is_judged_by_the_limits_it_left_not_by_its_scope() {
        // Over SSH: started in a session scope, then moved by the user's systemd.
        let session = "/user.slice/user-1000.slice/session-3.scope";
        let placed = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/\
                      strands-box-7.scope\n";
        let (root, base) = tree("memory pids cpu\n");
        let scope = base.join("app.slice/strands-box-7.scope");
        std::fs::create_dir_all(&scope).unwrap();
        let slice = root.path().join("user.slice/user-1000.slice");
        std::fs::create_dir_all(slice.join("session-3.scope")).unwrap();
        let placement = Placement {
            proc_self_cgroup: placed.to_string(),
            moved: Some(("strands-box-7.scope".to_string(), session.to_string())),
            left: left_for(session, cgroup_path(placed).unwrap()),
        };
        assert_eq!(placement.left, vec![session.to_string()]);
        let check = |limits| launcher_limits(root.path(), placed, &base, 1000, &limits, &placement);
        let gib = 1 << 30;
        // systemd's default `TasksMax` on the new scope is not the launcher's: the box's own cap
        // replaces it, and it is not carried over when the box sets none.
        std::fs::write(scope.join("pids.max"), "4915\n").unwrap();
        assert_eq!(check(limits(Some(8192), None)), Ok(Launcher::default()));
        assert_eq!(check(limits(None, Some(gib))), Ok(Launcher::default()));
        // A limit on the session the box left still counts, as a launcher's would.
        std::fs::write(slice.join("session-3.scope/memory.max"), "536870912\n").unwrap();
        let refusal = check(limits(None, Some(gib))).unwrap_err();
        assert!(
            matches!(
                &refusal,
                Unenforceable::LauncherLimit {
                    knob: "memory.max",
                    ..
                }
            ),
            "{refusal}"
        );
        let carried = check(limits(Some(64), None)).unwrap();
        assert_eq!(
            carried.carried,
            vec![Carried {
                knob: "memory.max",
                value: "536870912".to_string()
            }]
        );
        // The user manager's `app.slice` the scope sits in is left too, and still judged.
        std::fs::remove_file(slice.join("session-3.scope/memory.max")).unwrap();
        std::fs::write(base.join("app.slice/memory.max"), "536870912\n").unwrap();
        let refusal = check(limits(None, Some(gib))).unwrap_err();
        assert!(
            matches!(&refusal, Unenforceable::LauncherLimit { knob: "memory.max", cgroup, .. }
                if cgroup.ends_with("app.slice")),
            "{refusal}"
        );
        std::fs::write(slice.join("session-3.scope/memory.max"), "max\n").unwrap();
        std::fs::remove_file(base.join("app.slice/memory.max")).unwrap();
        // The slice above both is a common ancestor, which bounds the box wherever it is.
        std::fs::write(slice.join("memory.max"), "536870912\n").unwrap();
        assert_eq!(check(limits(None, Some(gib))), Ok(Launcher::default()));
    }

    #[test]
    fn a_box_asks_to_be_moved_only_from_outside_and_trusts_only_the_move_it_reads_back() {
        let session = "0::/user.slice/user-1000.slice/session-3.scope\n";
        let scope = "strands-box-7.scope";
        let service = "/user.slice/user-1000.slice/user@1000.service";
        // Already below the user's service: nothing to ask, and nothing left behind.
        assert_eq!(
            where_launched(IN_A_SCOPE, 1000),
            Ok(Some(launched_in(IN_A_SCOPE)))
        );
        assert_eq!(where_launched(session, 1000), Ok(None));
        // Anywhere else, the box refuses before it talks to the user's systemd.
        for (launched, own) in [
            (
                "0::/system.slice/runner.service\n",
                "/system.slice/runner.service",
            ),
            (
                "0::/user.slice/user-1001.slice/session-3.scope\n",
                "/user.slice/user-1001.slice/session-3.scope",
            ),
        ] {
            assert_eq!(
                where_launched(launched, 1000),
                Err(Unenforceable::NotALogin {
                    own: own.to_string(),
                    uid: 1000
                })
            );
        }
        assert_eq!(
            where_launched("12:pids:/user.slice\n", 1000),
            Err(Unenforceable::NotCgroupV2)
        );
        // Moved where it asked: the read-back is what the box's cgroup is built from.
        let placed = format!("0::{service}/app.slice/{scope}\n");
        assert_eq!(
            confirm_move(session, placed.clone(), 1000, scope.to_string()),
            Ok(Placement {
                proc_self_cgroup: placed,
                moved: Some((
                    scope.to_string(),
                    "/user.slice/user-1000.slice/session-3.scope".to_string()
                )),
                left: vec!["/user.slice/user-1000.slice/session-3.scope".to_string()],
            })
        );
        // Anywhere else, systemd's word is not enough.
        for after in [
            format!("0::{service}/app.slice/strands-box-8.scope\n"),
            "0::/user.slice/user-1000.slice/session-3.scope\n".to_string(),
            format!("0::/user.slice/user-1000.slice/{scope}\n"),
        ] {
            let refusal =
                confirm_move(session, after.clone(), 1000, scope.to_string()).unwrap_err();
            assert!(
                matches!(&refusal, Unenforceable::Unplaced { own, .. }
                    if own == "/user.slice/user-1000.slice/session-3.scope"),
                "{after}: {refusal}"
            );
            assert!(
                refusal.to_string().contains("but this process's cgroup is"),
                "{refusal}"
            );
        }
    }

    #[test]
    fn a_box_moves_itself_only_out_of_its_users_own_login_session() {
        for own in [
            "/user.slice/user-1000.slice/session-3.scope",
            // logind names a session without a seat with a letter, as cron's can be.
            "/user.slice/user-1000.slice/session-c12.scope",
        ] {
            assert!(in_a_login_session(own, 1000), "{own}");
        }
        for own in [
            // A service, which can set network, device and I/O controls on its cgroup.
            "/system.slice/amazon-ssm-agent.service",
            "/system.slice/runner.service",
            "/",
            // Another user's session is not this user's.
            "/user.slice/user-1001.slice/session-3.scope",
            "/user.slice/user-10000.slice/session-3.scope",
            // Below a session, or only resembling one, is not the session logind made.
            "/user.slice/user-1000.slice/session-3.scope/inner",
            "/user.slice/user-1000.slice/session-.scope",
            "/user.slice/user-1000.slice/session-3.service",
            "/user.slice/user-1000.slice/session-3/x.scope",
            "/machine.slice/user.slice/user-1000.slice/session-3.scope",
            // A user's slice itself, or a unit an administrator put there.
            "/user.slice/user-1000.slice",
            "/user.slice/user-1000.slice/agent.service",
        ] {
            assert!(!in_a_login_session(own, 1000), "{own}");
        }
        let refusal = Unenforceable::NotALogin {
            own: "/system.slice/runner.service".to_string(),
            uid: 1000,
        }
        .to_string();
        assert!(
            refusal.contains("`/system.slice/runner.service`")
                && refusal.contains("not a login session of user 1000")
                && refusal
                    .contains("`XDG_RUNTIME_DIR=/run/user/1000 systemd-run --user --scope --`")
                && refusal.contains("loginctl enable-linger"),
            "{refusal}"
        );
    }

    #[test]
    fn only_the_scope_the_box_asked_for_below_its_users_service_confirms_the_move() {
        let scope = "strands-box-7.scope";
        let service = "/user.slice/user-1000.slice/user@1000.service";
        assert!(placed_in(
            &format!("{service}/app.slice/{scope}"),
            1000,
            scope
        ));
        for own in [
            format!("{service}/app.slice/strands-box-8.scope"),
            format!("{service}/app.slice/{scope}/inner"),
            format!("/user.slice/user-1000.slice/{scope}"),
            format!("/user.slice/user-1001.slice/user@1001.service/app.slice/{scope}"),
            format!("/user.slice/user-1000.slice/xuser@1000.service/app.slice/{scope}"),
        ] {
            assert!(!placed_in(&own, 1000, scope), "{own}");
        }
        assert!(below_user_service(service, 1000));
        assert!(!below_user_service(
            "/user.slice/user-1000.slice/session-3.scope",
            1000
        ));
        // Leaving a cgroup leaves each one up to where the paths meet, outermost first.
        assert_eq!(
            left_for("/a/b/c/d", "/a/b/x/y"),
            vec!["/a/b/c".to_string(), "/a/b/c/d".to_string()]
        );
        assert_eq!(left_for("/", "/a/b"), Vec::<String>::new());
        assert_eq!(left_for("/a/b", "/a/b/c"), Vec::<String>::new());
    }

    fn with_cpu(limits: ResourceLimits, millis: u64) -> ResourceLimits {
        ResourceLimits {
            cpu: NonZeroU64::new(millis),
            ..limits
        }
    }

    #[test]
    fn the_soft_memory_limit_and_cpu_quota_follow_the_caps() {
        assert_eq!(memory_high(10 << 30, 90), 9 * (1 << 30));
        assert_eq!(memory_high(10 << 30, 80), 8 * (1 << 30));
        assert_eq!(memory_high(10 << 30, 100), 10 << 30);
        assert_eq!(memory_high(u64::MAX, 100), u64::MAX);
        assert_eq!(cpu_quota(500), 50_000);
        assert_eq!(cpu_quota(2000), 200_000);
        assert_eq!(cpu_quota(10), 1_000);
    }

    #[test]
    fn a_memory_kill_blames_the_box_limit_only_when_the_limit_ran_out() {
        assert_eq!(memory_kill(0, 0), MemoryKill::None);
        assert_eq!(memory_kill(3, 0), MemoryKill::None);
        assert_eq!(memory_kill(1, 2), MemoryKill::AtTheLimit);
        // A kill with no out-of-memory event at the box's own limit came from elsewhere.
        assert_eq!(memory_kill(0, 1), MemoryKill::Elsewhere);
    }

    #[test]
    fn a_pids_file_reads_as_a_number_or_max_and_nothing_else() {
        assert_eq!(parse_count(b"12\n"), Some(Count::Number(12)));
        assert_eq!(parse_count(b"0"), Some(Count::Number(0)));
        assert_eq!(parse_count(b"max\n"), Some(Count::Max));
        assert_eq!(parse_count(b""), None);
        assert_eq!(parse_count(b"\n"), None);
        assert_eq!(parse_count(b"12 \n"), None);
        assert_eq!(parse_count(b"-1\n"), None);
        assert_eq!(parse_count(b"18446744073709551616\n"), None);
    }

    #[test]
    fn event_counts_read_whole_keys_only() {
        let events = "low 0\nhigh 0\nmax 12\noom 3\noom_kill 2\noom_group_kill 1\n";
        assert_eq!(event_count(events, "oom_kill"), Some(2));
        assert_eq!(event_count(events, "max"), Some(12));
        assert_eq!(event_count(events, "oom_killer"), None);
        assert_eq!(event_count("oom_group_kill 1\n", "oom"), None);
        assert_eq!(event_count("max_depth 3\n", "max"), None);
        assert_eq!(event_count("populated 1\nfrozen 0\n", "populated"), Some(1));
    }
}
