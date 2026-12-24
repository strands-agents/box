//! The Linux namespace launcher backend.

pub(crate) mod authority;
mod filesystem_queries;
#[cfg(feature = "native-filesystem-policy")]
mod native_filesystem;
pub(crate) mod netns;
pub(crate) mod probe;
pub(crate) mod reaper;
pub(crate) mod syscall;
pub(crate) mod view;

#[cfg(test)]
mod grant_identity_tests;

#[cfg(test)]
mod failure_tests;

use crate::ContainmentConfig;
use crate::backend::{ContainmentBackend, SupportInfo};
use crate::error::ContainmentError;
use crate::floors::require_bounded_grant;
use crate::model::{
    BackendOverride, IpcMode, Network, Operation, ProcessInfoMode, Scope, SignalMode,
};
use crate::platform::Platform;

/// This backend's mechanism name, as reported by `SupportInfo` and carried in
/// every `ApplyFailed` it produces.
pub(crate) const MECHANISM: &str = "namespace";

/// Contains a process using Linux namespaces plus a static seccomp filter.
#[derive(Debug)]
pub(crate) struct NamespaceBackend {
    /// Whether this identity may create a user namespace, measured at
    /// construction so `support_info` reports a fact rather than a hope.
    user_namespace_permitted: bool,
}

impl NamespaceBackend {
    /// Measure the host once and build the backend.
    pub(crate) fn new() -> Self {
        Self {
            user_namespace_permitted: probe::user_namespace_is_permitted(),
        }
    }

    /// Build a backend with the probe result supplied, for tests that need to
    /// exercise the unsupported arm on a host that happens to permit namespaces.
    #[cfg(test)]
    fn with_probe_result(user_namespace_permitted: bool) -> Self {
        Self {
            user_namespace_permitted,
        }
    }
}

impl ContainmentBackend for NamespaceBackend {
    fn validate_config(&self, config: &ContainmentConfig) -> Result<(), ContainmentError> {
        // A wrong-mechanism override is a caller error, not a hint: it names a
        // backend whose semantics this one does not implement.
        match config.backend_override() {
            BackendOverride::None => {}
            other => {
                return Err(ContainmentError::UnsupportedCapability {
                    capability: format!("backend override {other:?}"),
                    backend: MECHANISM.to_string(),
                });
            }
        }

        // The namespaces this backend creates deliver isolation unconditionally, so a request for
        // unrestricted reach cannot be honoured -- it would be over-enforced, and the caller would
        // never learn.
        if config.signal_mode() != SignalMode::Isolated {
            return Err(unenforceable(
                "SignalMode::AllowAll: a PID namespace isolates signal delivery \
                 unconditionally, so unrestricted signalling cannot be delivered",
            ));
        }
        if config.process_info_mode() != ProcessInfoMode::Isolated {
            return Err(unenforceable(
                "ProcessInfoMode::AllowAll: the view mounts a fresh /proc, so \
                 host process visibility cannot be delivered",
            ));
        }
        if config.ipc_mode() != IpcMode::SharedMemoryOnly {
            return Err(unenforceable(
                "IpcMode::Full: an IPC namespace separates SysV objects and POSIX \
                 message queues unconditionally",
            ));
        }

        // `AllowAll` is the operator's `contain_egress = false` trust grant: this leaf joins the host
        // network namespace (see `enter_namespaces`) rather than a private, routeless one, so the
        // host's routes are already present and there is nothing to lower here. `Blocked` and
        // `Localhost` are set up in `apply`.

        if let Network::Localhost { connect, listen } = config.network()
            && let Some(port) = listen.iter().find(|port| connect.contains(port))
        {
            return Err(unenforceable(&format!(
                "Localhost listen port {port}: the port is also a connect port, and that port's \
                 listener already holds it inside the namespace"
            )));
        }

        // Breadth before cell.
        for granted in config.authorizations() {
            require_bounded_grant(
                granted,
                config.operator_home(),
                config.credential_store_exempts(granted),
            )?;
        }

        // After breadth, and unreachable through the vocabulary, which refuses the pair: kept as
        // this backend's own last safe point.
        for granted in config.authorizations() {
            if granted.operation == Operation::Exec && granted.scope == Scope::Dir {
                return Err(ContainmentError::UnsupportedCapability {
                    capability: format!(
                        "execute grant on the directory entry '{}': a directory has no bytes to \
                         execute; grant the tree at Root scope or each program at File scope",
                        granted.resolved.display()
                    ),
                    backend: MECHANISM.to_string(),
                });
            }
        }

        require_no_configured_devices(config)?;

        crate::grants::require_read_for_writes(
            &config
                .authorizations()
                .iter()
                .map(|grant| (grant.resolved.as_path(), grant.operation, grant.scope))
                .collect::<Vec<_>>(),
        )?;

        // Refuse a plan that cannot be built before any irreversible step runs.
        view::MountView::plan(config)?;

        // Same for the filter: a request whose filter will not compile must fail
        // here, not after the mount view is live.
        syscall::SyscallPolicy::for_config(config.network()).compile()?;

        Ok(())
    }

    fn apply(
        &self,
        config: &ContainmentConfig,
        egress_handoff: Option<&std::os::unix::net::UnixStream>,
        confirm_fd: Option<std::os::fd::RawFd>,
        native_filesystem_handoff: Option<&std::os::unix::net::UnixStream>,
    ) -> Result<(), ContainmentError> {
        if native_filesystem_handoff.is_some() && !config.receiving_mounts().is_empty() {
            return Err(unenforceable(
                "incoming mounts cannot be combined with native filesystem policy checks",
            ));
        }
        // Repeat live pathname validation at this backend's last safe point, per the
        // `ContainmentBackend` contract.
        config.require_live_path_identities()?;
        require_no_configured_devices(config)?;

        // Build the plan and compile both filters before anything irreversible.
        let view = view::MountView::plan(config)?;
        let policy = syscall::SyscallPolicy::for_config(config.network());
        #[cfg(feature = "native-filesystem-policy")]
        let policy = policy.with_native_filesystem(native_filesystem_handoff.is_some());
        #[cfg(not(feature = "native-filesystem-policy"))]
        if native_filesystem_handoff.is_some() {
            return Err(unenforceable(
                "native filesystem interception is absent from this build",
            ));
        }
        let filters = policy.compile()?;

        // --- From here every step is irreversible for this process.

        // `AllowAll` (contain_egress = false) joins the host network namespace; every other mode gets
        // a private, routeless one. Decided before the unshare, which cannot be undone.
        let join_host_network = matches!(config.network(), Network::AllowAll);
        enter_namespaces(join_host_network)?;

        // The egress listener is created *before* the mount view, while the network namespace is
        // new and nothing else has run.
        //
        // One descriptor per granted port, in grant order, because one `recvmsg` carries one
        // descriptor and that order is the wire contract. A socket's network namespace is fixed
        // when the socket is created, so none of them can be bound anywhere else.
        let mut listeners = Vec::new();
        let mut connector = None;
        match config.network() {
            Network::Localhost { connect, listen } => {
                // Without a handoff the endpoint would be bound and unreachable: the box could
                // never accept on it, so every request would hang rather than fail.
                let handoff = egress_handoff.ok_or_else(|| {
                    apply_failure(
                        "Network::Localhost needs an egress handoff socket: the \
                         proxy endpoint can only be bound inside the workload's \
                         network namespace, so the listening descriptor has to reach \
                         the box for anything to accept on it"
                            .to_string(),
                    )
                })?;
                netns::bring_up_loopback()?;
                for port in connect {
                    let listener = netns::listen_on_loopback(*port)?;
                    netns::send_descriptor(handoff, &listener)?;
                    listeners.push(listener);
                }
                // PID 1 creates each inbound connection's socket in this namespace, on the box's
                // request, and the box connects it. The workload's copy of the handoff closes at its
                // `exec`.
                if !listen.is_empty() {
                    use std::os::fd::AsRawFd as _;
                    netns::close_on_exec(handoff.as_raw_fd())?;
                    connector = Some(reaper::Connector {
                        handoff: handoff.as_raw_fd(),
                    });
                }
            }
            // `Blocked` gets the namespace and no listener, so there is no route.
            Network::Blocked => {}
            // `AllowAll` joined the host network namespace in `enter_namespaces` (no `CLONE_NEWNET`),
            // so the host's routes are already present: no loopback to bring up and no descriptor to
            // hand off. The mount view and the other namespaces below still apply.
            Network::AllowAll => {}
        };

        // The PID namespace must exist *before* the view is built, because mounting a fresh `/proc`
        // requires the caller to be inside the PID namespace that procfs will describe.
        let mut keep = vec![0, 1, 2];
        if let Some(handoff) = native_filesystem_handoff {
            use std::os::fd::AsRawFd as _;
            keep.push(handoff.as_raw_fd());
        }
        keep.extend(confirm_fd);
        {
            use std::os::fd::AsRawFd as _;
            keep.extend(listeners.iter().map(|listener| listener.as_raw_fd()));
        }
        keep.extend(connector.as_ref().map(|connector| connector.handoff));
        let filesystem_handoff =
            establish_pid_namespace_and_reaper(&view, &keep, confirm_fd, connector)?;

        // Only the workload process reaches here, in the pivoted view.
        authority::drop_all_capabilities()?;
        authority::set_no_new_privileges()?;
        #[cfg(feature = "native-filesystem-policy")]
        if let Some(handoff) = native_filesystem_handoff {
            native_filesystem::handoff(&filters.filesystem_queries, &filesystem_handoff, handoff)
                .map_err(|error| {
                apply_failure(format!(
                    "registering native filesystem interception: {error}"
                ))
            })?;
        }
        if native_filesystem_handoff.is_none() {
            filesystem_queries::install(&filters.filesystem_queries, &filesystem_handoff).map_err(
                |source| apply_failure(format!("installing filesystem query mediation: {source}")),
            )?;
        }
        drop(filesystem_handoff);
        install_syscall_filters(&filters)?;

        // Every listener belongs to a relay, and each relay lives in the box.
        drop(listeners);

        Ok(())
    }

    fn support_info(&self) -> SupportInfo {
        let details = if self.user_namespace_permitted {
            "Linux namespaces available (user namespace creation measured)"
        } else {
            "Linux namespace launcher unavailable: this identity may not create a \
             user namespace"
        };

        SupportInfo {
            is_supported: self.user_namespace_permitted,
            platform: Platform::Linux,
            mechanism: MECHANISM.to_string(),
            details: details.to_string(),
        }
    }
}

fn require_no_configured_devices(config: &ContainmentConfig) -> Result<(), ContainmentError> {
    use std::os::unix::fs::MetadataExt as _;

    for granted in config.authorizations() {
        let mode = std::fs::metadata(&granted.resolved)
            .map_err(|source| {
                apply_failure(format!(
                    "reading configured path '{}': {source}",
                    granted.resolved.display()
                ))
            })?
            .mode();
        if is_device_mode(mode) && !is_fixed_device_grant(granted) {
            return Err(ContainmentError::UnsupportedCapability {
                capability: format!(
                    "configured device grant on '{}'",
                    granted.original.display()
                ),
                backend: MECHANISM.to_string(),
            });
        }
    }
    Ok(())
}

fn is_fixed_device_grant(granted: &crate::model::PathGrant) -> bool {
    const FIXED_DEVICES: &[&str] = &["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"];

    granted.original == granted.resolved
        && FIXED_DEVICES
            .iter()
            .any(|device| granted.resolved == std::path::Path::new(device))
}

fn is_device_mode(mode: libc::mode_t) -> bool {
    mode & libc::S_IFMT == libc::S_IFCHR || mode & libc::S_IFMT == libc::S_IFBLK
}

fn install_syscall_filters(filters: &syscall::SyscallFilters) -> Result<(), ContainmentError> {
    seccompiler::apply_filter(&filters.permit).map_err(|source| {
        apply_failure(format!("installing the namespace permit filter: {source}"))
    })?;
    seccompiler::apply_filter(&filters.restrictions).map_err(|source| {
        apply_failure(format!(
            "installing the namespace restriction filter: {source}"
        ))
    })
}

/// A refusal naming a request this backend cannot lower exactly.
fn unenforceable(capability: &str) -> ContainmentError {
    ContainmentError::UnsupportedCapability {
        capability: capability.to_string(),
        backend: MECHANISM.to_string(),
    }
}

/// Enter the user namespace, then the mount, network, IPC, and UTS namespaces.
fn enter_namespaces(join_host_network: bool) -> Result<(), ContainmentError> {
    // Read the credentials BEFORE the unshare.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    enter_namespaces_using(
        join_host_network,
        uid,
        gid,
        |flags| {
            // SAFETY: one syscall with scalar flags. Irreversible for this process.
            if unsafe { libc::unshare(flags) } == 0 {
                Ok(())
            } else {
                Err(std::io::Error::last_os_error())
            }
        },
        |path, value| std::fs::write(path, value),
    )
}

/// Keep setup ordering and refusal reporting testable without changing the caller's namespaces.
fn enter_namespaces_using(
    join_host_network: bool,
    uid: libc::uid_t,
    gid: libc::gid_t,
    mut unshare: impl FnMut(libc::c_int) -> std::io::Result<()>,
    mut write: impl FnMut(&str, &str) -> std::io::Result<()>,
) -> Result<(), ContainmentError> {
    if let Err(error) = unshare(libc::CLONE_NEWUSER) {
        return Err(apply_failure(format!(
            "creating a user namespace: {error}; this backend reported support, so a \
             failure here means the host's policy changed since the probe"
        )));
    }

    write("/proc/self/setgroups", "deny").map_err(|source| {
        apply_failure(format!(
            "denying setgroups: {source}; supplementary-group expansion must be \
             refused before the GID map is written"
        ))
    })?;
    write("/proc/self/uid_map", &format!("0 {uid} 1"))
        .map_err(|source| apply_failure(format!("writing the UID map: {source}")))?;
    write("/proc/self/gid_map", &format!("0 {gid} 1"))
        .map_err(|source| apply_failure(format!("writing the GID map: {source}")))?;

    // One `unshare` for the rest: the kernel applies them atomically, so a partial
    // set is not a state this process can be left in. `CLONE_NEWNET` gives a private, routeless
    // network namespace; `join_host_network` (the operator's `contain_egress = false` trust grant)
    // omits it so the leaf shares the host's network namespace and its routes. Every other namespace
    // still applies, so the grant is network-only.
    let mut remaining = libc::CLONE_NEWNS | libc::CLONE_NEWIPC | libc::CLONE_NEWUTS;
    if !join_host_network {
        remaining |= libc::CLONE_NEWNET;
    }
    if let Err(error) = unshare(remaining) {
        return Err(apply_failure(format!(
            "creating the mount, IPC, UTS{} namespaces: {error}",
            if join_host_network {
                ""
            } else {
                ", and network"
            }
        )));
    }

    Ok(())
}

/// The setup failure byte for namespace construction.
const APPLY_FAILURE_BYTE: u8 = 3;
/// The namespace reaper completed its own setup.
const REAPER_READY_BYTE: u8 = 6;

/// Report setup status through the inherited descriptor.
fn write_confirm_byte(confirm_fd: Option<std::os::fd::RawFd>, byte: u8) {
    let Some(fd) = confirm_fd else { return };
    loop {
        // SAFETY: `byte` is one readable byte; `fd` is the inherited status writer.
        let written = unsafe { libc::write(fd, (&byte as *const u8).cast::<libc::c_void>(), 1) };
        if written == -1
            && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
        {
            continue;
        }
        return;
    }
}

/// Release a supervisor's copy while the workload retains the failure channel.
fn close_confirm_descriptor(descriptor: Option<std::os::fd::RawFd>) {
    if let Some(descriptor) = descriptor {
        // SAFETY: this process owns its inherited copy of the descriptor.
        if unsafe { libc::close(descriptor) } == -1
            && std::io::Error::last_os_error().raw_os_error() != Some(libc::EINTR)
        {
            write_confirm_byte(Some(descriptor), APPLY_FAILURE_BYTE);
            // SAFETY: an unclosed setup writer must not survive into the wait loop.
            unsafe { libc::_exit(127) };
        }
    }
}

/// Retry interrupted waits and propagate only a normal reaper exit.
fn reaper_exit_code(mut wait: impl FnMut(&mut libc::c_int) -> std::io::Result<()>) -> libc::c_int {
    let mut status = 0;
    loop {
        match wait(&mut status) {
            Ok(()) => break,
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => continue,
            Err(_) => return 125,
        }
    }
    if libc::WIFEXITED(status) {
        libc::WEXITSTATUS(status)
    } else {
        125
    }
}

fn close_reaper_descriptors(keep: &[libc::c_int], confirm_fd: Option<libc::c_int>) {
    if let Err(error) = authority::close_inherited_descriptors(keep) {
        diagnostics::diag!(
            H0501,
            "namespace reaper could not close descriptors: {error}"
        );
        write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
        // SAFETY: PID 1 exits before the workload starts, terminating the namespace.
        unsafe { libc::_exit(127) };
    }
}

fn protect_reaper_memory(confirm_fd: Option<libc::c_int>) {
    if let Err(error) = authority::refuse_process_memory_access() {
        diagnostics::diag!(
            H0501,
            "namespace reaper could not refuse process-memory access \
             ({error:?}); killing the namespace rather than starting a workload \
             from a reachable PID 1"
        );
        write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
        // SAFETY: PID 1 exiting kills the namespace before any workload starts.
        unsafe { libc::_exit(127) };
    }
}

fn drop_reaper_authority(confirm_fd: Option<libc::c_int>) {
    let dropped = authority::drop_all_capabilities();
    let locked = authority::set_no_new_privileges();
    if dropped.is_err() || locked.is_err() {
        write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
        diagnostics::diag!(
            H0501,
            "namespace reaper could not drop its own authority \
             ({dropped:?}, {locked:?}); killing the namespace rather than \
             supervising from a privileged PID 1"
        );
        // The workload is already running with the view, but PID 1 would keep capabilities —
        // the exact escape this closes.
        unsafe { libc::_exit(127) };
    }
}

fn establish_pid_namespace_and_reaper(
    view: &view::MountView,
    keep: &[libc::c_int],
    confirm_fd: Option<std::os::fd::RawFd>,
    connector: Option<reaper::Connector>,
) -> Result<std::os::unix::net::UnixStream, ContainmentError> {
    use std::os::fd::AsRawFd as _;
    let proc = filesystem_queries::open_proc()
        .map_err(|source| apply_failure(format!("pinning the launcher process view: {source}")))?;
    let (parent_control, reaper_control) = std::os::unix::net::UnixStream::pair()
        .map_err(|source| apply_failure(format!("creating reaper lifetime channel: {source}")))?;
    let (query_parent, query_workload) = std::os::unix::net::UnixStream::pair()
        .map_err(|source| apply_failure(format!("creating filesystem query handoff: {source}")))?;
    // SAFETY: a single syscall with a constant argument. Affects children only.
    if unsafe { libc::unshare(libc::CLONE_NEWPID) } != 0 {
        return Err(apply_failure(format!(
            "creating a PID namespace: {}",
            std::io::Error::last_os_error()
        )));
    }

    // SAFETY: forking a process that will become namespace PID 1. The child does
    // only syscall-level work before it either execs the workload or supervises.
    let reaper = unsafe { libc::fork() };
    if reaper == -1 {
        return Err(apply_failure(format!(
            "forking the namespace reaper: {}",
            std::io::Error::last_os_error()
        )));
    }

    if reaper > 0 {
        drop(reaper_control);
        drop(query_workload);
        let preserved = [
            0,
            1,
            2,
            proc.as_raw_fd(),
            query_parent.as_raw_fd(),
            parent_control.as_raw_fd(),
        ];
        let mut preserved = preserved.to_vec();
        preserved.extend(confirm_fd);
        let hardened = authority::close_inherited_descriptors(&preserved)
            .and_then(|_| authority::retain_workload_memory_access())
            .and_then(|_| authority::set_no_new_privileges())
            .and_then(|_| authority::refuse_process_memory_access());
        if let Err(error) = hardened {
            diagnostics::diag!(
                H0502,
                "filesystem query supervisor could not drop authority: {error}"
            );
            write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
            // SAFETY: exit closes an incomplete lifetime handshake or triggers the armed parent-death signal.
            unsafe { libc::_exit(127) };
        }
        if !reaper::confirm_parent_death(&parent_control) {
            write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
            // SAFETY: exit closes an incomplete lifetime handshake or triggers the armed parent-death signal.
            unsafe { libc::_exit(127) };
        }
        drop(parent_control);
        close_confirm_descriptor(confirm_fd);
        // The original caller retains only scoped process inspection and the notification channel.
        let code = filesystem_queries::supervise(reaper, proc, query_parent);
        // SAFETY: exiting the launcher process with the run's status.
        unsafe { libc::_exit(code) };
    }

    // Namespace PID 1.
    drop(proc);
    drop(query_parent);
    drop(parent_control);
    if !reaper::arm_parent_death(&reaper_control) {
        write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
        // SAFETY: no workload can start without a live launcher.
        unsafe { libc::_exit(127) };
    }
    drop(reaper_control);
    if let Err(error) = view.materialize() {
        // Printed because the reaper cannot return a `Result`: without this, a
        // failure here is only exit 127 and the cause is invisible.
        diagnostics::diag!(H0501, "namespace reaper could not build the view: {error}");
        write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
        // SAFETY: PID 1 exiting kills the namespace, which is the right response to
        // being unable to build the boundary at all.
        unsafe { libc::_exit(127) };
    }

    // Close the reaper's inherited descriptors before forking, so the workload does
    // not inherit them a second time through PID 1.
    let mut keep = keep.to_vec();
    keep.push(query_workload.as_raw_fd());
    close_reaper_descriptors(&keep, confirm_fd);
    protect_reaper_memory(confirm_fd);

    // Fork the workload.
    let workload = unsafe { libc::fork() };
    if workload == -1 {
        write_confirm_byte(confirm_fd, APPLY_FAILURE_BYTE);
        // SAFETY: PID 1 exiting kills the namespace, which is the correct
        // response to being unable to start the workload at all.
        unsafe { libc::_exit(126) };
    }

    if workload > 0 {
        // Still PID 1.
        drop(query_workload);
        drop_reaper_authority(confirm_fd);

        write_confirm_byte(confirm_fd, REAPER_READY_BYTE);
        close_confirm_descriptor(confirm_fd);

        // Supervise, then exit. Exiting is what makes the kernel terminate every
        // survivor in the namespace.
        let code = reaper::supervise(workload, connector);
        // SAFETY: terminating namespace PID 1.
        unsafe { libc::_exit(code) };
    }

    // The workload process — the only one that returns `Ok`.
    Ok(query_workload)
}

/// An apply failure carrying this backend's mechanism name.
fn apply_failure(reason: String) -> ContainmentError {
    ContainmentError::ApplyFailed {
        backend: MECHANISM.to_string(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    mod terminal;

    use super::*;

    /// The most `/proc` entries a fresh PID namespace shows before host processes count as visible.
    const MAX_VISIBLE_PIDS_IN_FRESH_NAMESPACE: usize = 8;

    /// The default request shape this backend accepts: every reach mode isolated,
    /// which is also `ContainmentConfig::new`'s default.
    #[test]
    fn receiving_mounts_refuse_a_native_filesystem_handoff_before_setup() {
        let temporary = tempfile::tempdir().unwrap();
        let path = temporary.path().canonicalize().unwrap().join("selected");
        std::fs::create_dir(&path).unwrap();
        let directory = std::fs::File::open(&path).unwrap();
        let config = ContainmentConfig::new()
            .receive_mounts_from(&path, &directory)
            .unwrap();
        let (handoff, _other) = std::os::unix::net::UnixStream::pair().unwrap();
        // The absent path bounds both calls before any namespace operation, even if the
        // incompatibility guard regresses. The guarded call must refuse this combination first.
        std::fs::rename(&path, path.with_file_name("moved")).unwrap();
        let error = NamespaceBackend::new()
            .apply(&config, None, None, Some(&handoff))
            .unwrap_err();
        assert!(
            error.to_string().contains(
                "incoming mounts cannot be combined with native filesystem policy checks"
            ),
            "{error}"
        );
        let error = NamespaceBackend::new()
            .apply(&config, None, None, None)
            .unwrap_err();
        assert!(
            error
                .to_string()
                .contains("cannot inspect approved incoming mount"),
            "{error}"
        );
    }

    fn acceptable() -> ContainmentConfig {
        ContainmentConfig::new()
    }

    #[test]
    fn support_info_names_the_namespace_mechanism() {
        let info = NamespaceBackend::new().support_info();
        assert_eq!(info.mechanism, "namespace");
        assert_eq!(info.platform, Platform::Linux);
    }

    /// A host that forbids user namespaces must report unsupported, so
    /// `checked_backend` refuses before `apply` can be reached.
    #[test]
    fn a_host_that_forbids_user_namespaces_reports_unsupported() {
        let backend = NamespaceBackend::with_probe_result(false);
        let info = backend.support_info();

        assert!(!info.is_supported);
        assert!(
            info.details.contains("may not create"),
            "the refusal must name its cause: {}",
            info.details
        );
    }

    #[test]
    fn a_host_that_permits_user_namespaces_reports_supported() {
        let info = NamespaceBackend::with_probe_result(true).support_info();
        assert!(info.is_supported);
    }

    /// The default config is exactly what the box builds, minus its grants, so
    /// this is the shape that must validate.
    #[test]
    fn the_default_isolated_request_validates() {
        let backend = NamespaceBackend::with_probe_result(true);
        backend
            .validate_config(&acceptable())
            .expect("the default all-isolated request must validate");
    }

    #[test]
    fn direct_and_decoded_writes_require_full_read_coverage() {
        let backend = NamespaceBackend::with_probe_result(true);
        let directory = tempfile::tempdir().expect("a project");
        let project = directory
            .path()
            .canonicalize()
            .expect("the project resolves");
        let file = project.join("output");
        std::fs::write(&file, "contents").expect("an output file");
        for (write, scope) in [(&project, Scope::Root), (&file, Scope::File)] {
            let config = acceptable()
                .allow_prepared(
                    ContainmentConfig::prepare_filesystem_path(write).expect("a prepared path"),
                    Operation::Write,
                    scope,
                )
                .expect("a write grant can precede a read grant");
            let decoded = ContainmentConfig::from_json(&config.to_json().expect("serialize"))
                .expect("a structurally valid configuration");
            for candidate in [config, decoded] {
                assert!(matches!(
                    backend.validate_config(&candidate),
                    Err(ContainmentError::WriteOnlyUnsupported { path, .. }) if path == *write
                ));
                let listed = candidate
                    .clone()
                    .allow(&project, Operation::Read, Scope::Dir)
                    .expect("directory entries");
                assert!(matches!(
                    backend.validate_config(&listed),
                    Err(ContainmentError::WriteOnlyUnsupported { .. })
                ));
                let readable = candidate
                    .allow(&project, Operation::Read, Scope::Root)
                    .expect("explicit content reads");
                backend
                    .validate_config(&readable)
                    .expect("read-write access");
            }
        }
    }

    /// Each unrestricted reach mode is refused rather than over-enforced.
    #[test]
    fn every_unrestricted_reach_mode_is_refused() {
        let backend = NamespaceBackend::with_probe_result(true);

        for (label, config) in [
            ("signal", acceptable().set_signal_mode(SignalMode::AllowAll)),
            (
                "process info",
                acceptable().set_process_info_mode(ProcessInfoMode::AllowAll),
            ),
            ("ipc", acceptable().set_ipc_mode(IpcMode::Full)),
        ] {
            let error = backend.validate_config(&config).expect_err(label);

            assert!(
                matches!(error, ContainmentError::UnsupportedCapability { .. }),
                "{label}: expected an unsupported-capability refusal, got {error:?}"
            );
        }
    }

    /// `AllowAll` is the operator's `contain_egress = false` trust grant: the leaf joins the host
    /// network namespace (no `CLONE_NEWNET`) instead of a private routeless one, so the host's routes
    /// are already present. It validates rather than being refused.
    #[test]
    fn host_network_grant_validates() {
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .set_network(Network::AllowAll)
            .expect("AllowAll is a valid network to request");

        backend
            .validate_config(&config)
            .expect("AllowAll joins the host network namespace and must validate");
    }

    /// `Localhost` is the network the box actually uses, and it must validate.
    #[test]
    fn proxy_only_validates() {
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .set_network(Network::localhost().connect(33085))
            .expect("one served localhost port");

        backend
            .validate_config(&config)
            .expect("Localhost is this backend's supported network");
    }

    #[test]
    fn a_listen_port_validates() {
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .set_network(Network::localhost().connect(33085).listen(8080))
            .expect("a listen port is a valid request to make");

        backend
            .validate_config(&config)
            .expect("a listen port has a lowering");
    }

    #[test]
    fn a_listen_port_that_is_also_a_connect_port_is_refused() {
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .set_network(Network::localhost().connect(33085).listen(33085))
            .expect("the vocabulary does not compare the two lists");

        let error = backend
            .validate_config(&config)
            .expect_err("the connect port's listener already holds the port");

        assert!(
            matches!(error, ContainmentError::UnsupportedCapability { .. }),
            "got {error:?}"
        );
    }

    /// A wrong-mechanism override names a backend whose semantics this one does
    /// not implement.
    #[test]
    fn a_wrong_mechanism_override_is_refused() {
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable().with_backend_override(BackendOverride::Seatbelt {
            extensions_enabled: false,
        });

        let error = backend
            .validate_config(&config)
            .expect_err("a Seatbelt override must not be accepted here");

        assert!(
            matches!(error, ContainmentError::UnsupportedCapability { .. }),
            "got {error:?}"
        );
    }

    /// Validation refuses an unbuildable view *before* any irreversible step, so a missing
    /// dependency is a readable refusal rather than a failed `execve` inside an already-pivoted
    /// namespace.
    #[test]
    fn a_grant_whose_view_cannot_be_planned_is_refused_during_validation() {
        let backend = NamespaceBackend::with_probe_result(true);
        let directory = tempfile::tempdir().expect("tempdir");
        let path = directory.path().join("target");
        std::fs::write(&path, b"file").expect("write");

        let config = acceptable()
            .allow(&path, Operation::Read, Scope::File)
            .expect("file grant");

        std::fs::remove_file(&path).expect("remove");
        std::fs::create_dir(&path).expect("mkdir");

        let error = backend
            .validate_config(&config)
            .expect_err("an unplannable view must be refused during validation");

        assert!(
            matches!(error, ContainmentError::ApplyFailed { .. }),
            "got {error:?}"
        );
    }

    /// A directory grant on a system root is refused before anything irreversible.
    #[test]
    fn a_directory_grant_on_a_system_root_is_refused() {
        let backend = NamespaceBackend::with_probe_result(true);

        for root in ["/", "/etc", "/usr", "/home", "/var"] {
            let config = acceptable()
                .allow(root, Operation::Read, Scope::Root)
                .expect("the grant itself is well-formed — that is the point")
                .allow(root, Operation::Write, Scope::Root)
                .expect("the grant itself is well-formed — that is the point");

            let error = backend.validate_config(&config).expect_err(&format!(
                "a read-write subtree grant on '{root}' must be refused"
            ));

            assert!(
                matches!(error, ContainmentError::GrantTooBroad { .. }),
                "'{root}': expected a too-broad refusal, got {error:?}"
            );
        }
    }

    /// A *file* inside a system root is still grantable — the floor bounds subtrees, not individual
    /// files.
    #[test]
    fn a_file_inside_a_system_root_is_still_grantable() {
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .allow("/bin/sh", Operation::Read, Scope::File)
            .expect("file read grant")
            .allow("/bin/sh", Operation::Exec, Scope::File)
            .expect("file exec grant");

        backend
            .validate_config(&config)
            .expect("a single file inside a system root must remain grantable");
    }

    #[test]
    fn fixed_character_device_grants_are_accepted() {
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .allow("/dev/null", Operation::Read, Scope::File)
            .expect("the vocabulary permits a file grant");
        backend
            .validate_config(&config)
            .expect("the fixed utility device must remain available");
    }

    #[test]
    fn a_fixed_device_exception_does_not_extend_to_a_symlink_alias() {
        let directory = tempfile::tempdir().unwrap();
        let alias = directory.path().join("null-alias");
        std::os::unix::fs::symlink("/dev/null", &alias).unwrap();
        let config = ContainmentConfig::new()
            .allow(&alias, Operation::Read, Scope::File)
            .unwrap();
        let error = NamespaceBackend::with_probe_result(true)
            .validate_config(&config)
            .unwrap_err();
        assert!(matches!(
            error,
            ContainmentError::UnsupportedCapability { .. }
        ));
        assert!(
            error.to_string().contains("configured device grant"),
            "{error}"
        );
    }

    #[test]
    fn other_configured_character_device_grants_are_refused() {
        let device = std::path::Path::new("/dev/full");
        if !device.exists() {
            println!("skipping: {} is absent on this host", device.display());
            return;
        }
        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .allow(device, Operation::Read, Scope::File)
            .expect("the vocabulary permits a file grant");
        let error = backend
            .validate_config(&config)
            .expect_err("a configured non-scaffold device must fail");
        assert!(matches!(
            error,
            ContainmentError::UnsupportedCapability { .. }
        ));
    }

    #[test]
    fn fixed_utility_devices_remain_in_the_scaffold() {
        let view = view::MountView::plan(&acceptable()).expect("the view plans");
        for device in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
            assert!(view.entries().iter().any(|entry| {
                entry.target == std::path::Path::new(device)
                    && entry.origin == view::MountOrigin::Scaffold
            }));
        }
    }

    #[test]
    fn character_and_block_device_modes_are_classified_as_devices() {
        assert!(is_device_mode(libc::S_IFCHR));
        assert!(is_device_mode(libc::S_IFBLK));
        assert!(!is_device_mode(libc::S_IFREG));
        assert!(!is_device_mode(libc::S_IFDIR));
    }

    /// **An execute grant on a directory entry is refused, and an exec tree validates.** The
    /// vocabulary refuses `Dir`, so this backend's own check never sees one; `Root` plans one
    /// executable read-only bind.
    #[test]
    fn an_execute_grant_at_dir_scope_is_refused_and_an_exec_tree_validates() {
        let directory = tempfile::tempdir().expect("tempdir");
        let tree = directory.path().join("tools");
        std::fs::create_dir(&tree).expect("an exec tree");

        let error = acceptable()
            .allow(&tree, Operation::Exec, Scope::Dir)
            .expect_err("a directory entry has no bytes to execute");
        let text = error.to_string();
        assert!(
            text.contains("Exec at Dir") && text.contains(&tree.display().to_string()),
            "the refusal must name the cell it rejected: {text}"
        );

        let backend = NamespaceBackend::with_probe_result(true);
        let config = acceptable()
            .allow(&tree, Operation::Exec, Scope::Root)
            .expect("an exec tree is a legal cell");
        backend
            .validate_config(&config)
            .expect("an exec tree validates on this backend");
        let view = view::MountView::plan(&config).expect("and plans");
        let entry = view
            .entries()
            .iter()
            .find(|entry| entry.target == tree.canonicalize().expect("canonical"))
            .expect("the tree is bound");
        assert!(entry.executable && !entry.writable);
    }

    /// **`List` and a future-file refusal are refused by name at validation**, before anything
    /// irreversible runs, because this backend has no lowering for either.
    #[test]
    fn the_cells_without_a_lowering_are_refused_by_name_at_validation() {
        let backend = NamespaceBackend::with_probe_result(true);
        let directory = tempfile::tempdir().expect("tempdir");

        let listed = acceptable()
            .allow(directory.path(), Operation::List, Scope::Root)
            .expect("the vocabulary accepts List at Root");
        let error = backend
            .validate_config(&listed)
            .expect_err("List has no lowering in a mount view");
        assert!(
            matches!(error, ContainmentError::UnsupportedCapability { .. })
                && error.to_string().contains("list grant"),
            "got {error:?}"
        );

        let future = directory.path().join("not-yet-written.env");
        let refused = acceptable()
            .allow(directory.path(), Operation::Read, Scope::Root)
            .expect("a read tree")
            .refuse(&future, Scope::File)
            .expect("the vocabulary accepts a future file");
        let error = backend
            .validate_config(&refused)
            .expect_err("a future file has no overmount target");
        assert!(
            matches!(error, ContainmentError::UnsupportedCapability { .. })
                && error.to_string().contains("file refusal"),
            "got {error:?}"
        );
    }

    /// The errno `execve` answers for `path` inside the calling process, or 0 when it ran.
    ///
    /// **A file that is not a program tells the mount flag apart.** A no-exec mount answers `EACCES`
    /// before the bytes are looked at; a runnable mount answers `ENOEXEC` after. So no runnable
    /// image has to be in the view for the probe to measure the flag.
    fn execve_errno(path: &std::path::Path) -> i32 {
        use std::os::unix::ffi::OsStrExt as _;
        let path = std::ffi::CString::new(path.as_os_str().as_bytes()).expect("no NUL");
        let argv = [path.as_ptr(), std::ptr::null()];
        let envp = [std::ptr::null()];
        // SAFETY: every pointer is NUL-terminated and outlives the call; on success the process is
        // replaced, which the file's contents make impossible.
        unsafe { libc::execve(path.as_ptr(), argv.as_ptr(), envp.as_ptr()) };
        std::io::Error::last_os_error().raw_os_error().unwrap_or(0)
    }

    /// **A read tree confers no exec and an exec tree does**, at the kernel.
    #[test]
    fn a_read_tree_confers_no_exec_and_an_exec_tree_does() {
        super::failure_tests::in_fresh_process(|| {
            use std::os::unix::fs::PermissionsExt as _;

            if !the_host_can_build_a_view() {
                println!("skipping: this host cannot build a namespace mount view");
                return;
            }
            let directory = tempfile::tempdir().expect("tempdir");
            let read_tree = directory.path().join("read");
            let exec_tree = directory.path().join("exec");
            for tree in [&read_tree, &exec_tree] {
                std::fs::create_dir(tree).expect("a tree");
                let program = tree.join("prog");
                std::fs::write(&program, "not a program").expect("a file that is not a program");
                std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
                    .expect("the execute bits, so only the mount can refuse");
            }
            let config = ContainmentConfig::new()
                .allow(&read_tree, Operation::Read, Scope::Root)
                .expect("a read tree")
                .allow(&exec_tree, Operation::Exec, Scope::Root)
                .expect("an exec tree");
            let read_program = read_tree.join("prog");
            let exec_program = exec_tree.join("prog");

            // SAFETY: the child applies containment and exits; it never returns into test-harness code.
            let child = unsafe { libc::fork() };
            assert_ne!(child, -1, "fork failed");
            if child == 0 {
                let backend = NamespaceBackend::with_probe_result(true);
                if let Err(error) = backend.apply(&config, None, None, None) {
                    eprintln!("apply failed: {error}");
                    // SAFETY: terminating the child.
                    unsafe { libc::_exit(20) };
                }
                let read_answer = execve_errno(&read_program);
                let exec_answer = execve_errno(&exec_program);
                eprintln!("read-tree errno={read_answer}; exec-tree errno={exec_answer}");
                let code = if read_answer != libc::EACCES {
                    21
                } else if exec_answer != libc::ENOEXEC {
                    22
                } else {
                    0
                };
                // SAFETY: terminating the workload with the verdict.
                unsafe { libc::_exit(code) };
            }
            let mut status = 0;
            // SAFETY: waiting on this process's own child.
            unsafe { libc::waitpid(child, &mut status, 0) };
            assert!(libc::WIFEXITED(status), "the child must exit normally");
            assert_eq!(
                libc::WEXITSTATUS(status),
                0,
                "20 = apply failed, 21 = A FILE UNDER A READ TREE WAS NOT REFUSED WITH EACCES, \
                 22 = a file under an exec tree was not reached (ENOEXEC expected)"
            );
        });
    }

    /// **A workload marks its own output executable inside the box, and the mount decides whether it
    /// runs.** The sequence is a linker's own: read the file-creation mask, then add the execute bits
    /// that mask leaves. `execve` still answers `EACCES` under a plain writable bind, and reaches the
    /// bytes only where an `exec` list also granted the tree. That pair is what a compiled language's
    /// test step needs: it writes a binary and then runs it.
    ///
    /// `umask` has no failing return, so a refused call reads as a mask of every bit and the mode
    /// change then adds nothing. This test measures the bits, not the call's answer, because that is
    /// the only way the refusal shows.
    #[test]
    fn a_workload_marks_its_own_output_executable_and_only_an_exec_grant_runs_it() {
        use std::os::unix::fs::PermissionsExt as _;

        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }
        let directory = tempfile::tempdir().expect("tempdir");
        let built = directory.path().join("built");
        let runnable = directory.path().join("runnable");
        for tree in [&built, &runnable] {
            std::fs::create_dir(tree).expect("a tree");
            // No execute bit: the workload adds it inside the box, which is the point.
            std::fs::write(tree.join("output"), "not a program").expect("build output");
            std::fs::set_permissions(tree.join("output"), std::fs::Permissions::from_mode(0o644))
                .expect("a plain output file");
        }
        let config = ContainmentConfig::new()
            .allow(&built, Operation::Write, Scope::Root)
            .expect("a write root")
            .allow(&runnable, Operation::Write, Scope::Root)
            .expect("a write root")
            .allow(&runnable, Operation::Exec, Scope::Root)
            .expect("the warned pair");
        let built_output = built.join("output");
        let runnable_output = runnable.join("output");

        // SAFETY: the child applies containment and exits; it never returns into test-harness code.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");
        if child == 0 {
            let backend = NamespaceBackend::with_probe_result(true);
            if let Err(error) = backend.apply(&config, None, None, None) {
                eprintln!("apply failed: {error}");
                // SAFETY: terminating the child.
                unsafe { libc::_exit(20) };
            }
            // `fchmodat` by path rather than `fchmod` on a descriptor: a sibling test forks while a
            // write descriptor of this file is open, its child inherits the descriptor, and `execve`
            // then answers `ETXTBSY` instead of the mount's own answer. A path-based `chmod(2)` has
            // no ARM64 number, so `fchmodat` is the spelling the permit table names on both.
            let mark = |path: &std::path::Path| {
                // SAFETY: reading the mask by setting it and setting it back, which is the only way
                // to read it and is what a linker does.
                let mask = unsafe { libc::umask(0) };
                // SAFETY: restoring the value just read.
                unsafe { libc::umask(mask) };
                let current = match std::fs::metadata(path) {
                    Ok(metadata) => metadata.permissions().mode(),
                    Err(error) => {
                        eprintln!("metadata {}: {error}", path.display());
                        return false;
                    }
                };
                let marked = current | (0o111 & !mask);
                let spelled = std::ffi::CString::new(std::os::unix::ffi::OsStrExt::as_bytes(
                    path.as_os_str(),
                ))
                .expect("no NUL");
                // SAFETY: the pointer is a NUL-terminated string that outlives the call.
                let answered = unsafe {
                    libc::syscall(libc::SYS_fchmodat, libc::AT_FDCWD, spelled.as_ptr(), marked)
                };
                if answered != 0 {
                    eprintln!(
                        "fchmodat {}: {}",
                        path.display(),
                        std::io::Error::last_os_error()
                    );
                    return false;
                }
                match std::fs::metadata(path) {
                    Ok(meta) => meta.permissions().mode() & 0o111 == 0o111,
                    Err(error) => {
                        eprintln!("metadata {}: {error}", path.display());
                        false
                    }
                }
            };
            // A sibling test in this module forks while a write descriptor of one of these files is
            // briefly open, its child inherits the descriptor, and `execve` then answers `ETXTBSY`
            // rather than the mount's own answer. That is the harness, not containment, so the probe
            // waits for the descriptor to go rather than reading it as a verdict.
            let settled = |path: &std::path::Path| {
                for _ in 0..200 {
                    let answered = execve_errno(path);
                    if answered != libc::ETXTBSY {
                        return answered;
                    }
                    std::thread::sleep(std::time::Duration::from_millis(10));
                }
                libc::ETXTBSY
            };
            let code = if !mark(&built_output) {
                21
            } else if settled(&built_output) != libc::EACCES {
                22
            } else if !mark(&runnable_output) {
                23
            } else if settled(&runnable_output) != libc::ENOEXEC {
                24
            } else {
                0
            };
            // SAFETY: terminating the workload with the verdict.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "20 = apply failed, 21 = MARKING A WRITABLE BIND'S OUTPUT EXECUTABLE WAS REFUSED, \
             22 = A WRITABLE BIND RAN A FILE IT MUST REFUSE, 23 = marking the exec tree's output \
             executable was refused, 24 = an exec tree did not reach the bytes (ENOEXEC expected)"
        );
    }

    /// **The warned pair holds at the kernel in both nestings.** A write root inside an exec tree
    /// stays writable and runnable; an exec tree inside a write root is writable and runnable while
    /// the rest of the write root stays no-exec.
    #[test]
    fn the_warned_pair_is_writable_and_runnable_at_the_kernel_in_both_nestings() {
        use std::os::unix::fs::PermissionsExt as _;

        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }
        let directory = tempfile::tempdir().expect("tempdir");
        let not_a_program = |path: &std::path::Path| {
            std::fs::write(path, "not a program").expect("a file that is not a program");
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755))
                .expect("the execute bits, so only the mount can refuse");
        };
        // Shape one: the exec tree encloses the write root.
        let tree = directory.path().join("tools");
        let corner = tree.join("cache");
        std::fs::create_dir_all(&corner).expect("an exec tree with a writable corner");
        not_a_program(&tree.join("prog"));
        not_a_program(&corner.join("prog"));
        // Shape two: the write root encloses the exec tree.
        let project = directory.path().join("project");
        let output = project.join("target");
        std::fs::create_dir_all(&output).expect("a write root with build output");
        not_a_program(&project.join("prog"));
        not_a_program(&output.join("prog"));
        let config = ContainmentConfig::new()
            .allow(&tree, Operation::Exec, Scope::Root)
            .expect("the exec tree")
            .allow(&corner, Operation::Write, Scope::Root)
            .expect("the write root inside it")
            .allow(&project, Operation::Write, Scope::Root)
            .expect("the write root")
            .allow(&output, Operation::Exec, Scope::Root)
            .expect("the exec tree inside it");

        // SAFETY: the child applies containment and exits; it never returns into test-harness code.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");
        if child == 0 {
            let backend = NamespaceBackend::with_probe_result(true);
            if let Err(error) = backend.apply(&config, None, None, None) {
                eprintln!("apply failed: {error}");
                // SAFETY: terminating the child.
                unsafe { libc::_exit(20) };
            }
            let writes = |path: &std::path::Path| std::fs::write(path, "written").is_ok();
            let code = if !writes(&corner.join("written")) {
                21
            } else if execve_errno(&corner.join("prog")) != libc::ENOEXEC {
                22
            } else if execve_errno(&tree.join("prog")) != libc::ENOEXEC {
                23
            } else if !writes(&output.join("written")) {
                24
            } else if execve_errno(&output.join("prog")) != libc::ENOEXEC {
                25
            } else if execve_errno(&project.join("prog")) != libc::EACCES {
                26
            } else if !writes(&project.join("written")) {
                27
            } else {
                0
            };
            // SAFETY: terminating the workload with the verdict.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "20 = apply failed, 21 = THE WRITE ROOT INSIDE THE EXEC TREE WAS NOT WRITABLE, \
             22 = a file in that write root was not runnable, 23 = a file in the exec tree was not \
             runnable, 24 = THE EXEC TREE INSIDE THE WRITE ROOT WAS NOT WRITABLE, 25 = a file in \
             that exec tree was not runnable, 26 = A FILE IN THE WRITE ROOT OUTSIDE THE EXEC TREE \
             WAS RUNNABLE, 27 = the write root lost its write"
        );
    }

    /// **A refused file reads empty and refuses a write**, while its sibling keeps the tree's reach.
    #[test]
    fn a_refused_file_reads_empty_and_refuses_a_write() {
        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }
        let directory = tempfile::tempdir().expect("tempdir");
        let tree = directory.path().join("project");
        std::fs::create_dir(&tree).expect("a project");
        let secret = tree.join(".env");
        let sibling = tree.join("notes.txt");
        std::fs::write(&secret, "TOKEN=1").expect("the refused file");
        std::fs::write(&sibling, "notes").expect("its sibling");
        let config = ContainmentConfig::new()
            .allow(&tree, Operation::Read, Scope::Root)
            .expect("the tree reads")
            .allow(&tree, Operation::Write, Scope::Root)
            .expect("and writes")
            .refuse(&secret, Scope::File)
            .expect("one file refused inside it");

        // SAFETY: the child applies containment and exits; it never returns into test-harness code.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");
        if child == 0 {
            let backend = NamespaceBackend::with_probe_result(true);
            if let Err(error) = backend.apply(&config, None, None, None) {
                eprintln!("apply failed: {error}");
                // SAFETY: terminating the child.
                unsafe { libc::_exit(20) };
            }
            let secret_bytes = std::fs::read(&secret);
            let secret_writable = std::fs::OpenOptions::new()
                .write(true)
                .open(&secret)
                .is_ok();
            let sibling_bytes = std::fs::read(&sibling).unwrap_or_default();
            let sibling_writable = std::fs::OpenOptions::new()
                .append(true)
                .open(&sibling)
                .is_ok();
            let code = match secret_bytes {
                Ok(bytes) if !bytes.is_empty() => 21,
                Err(_) => 22,
                Ok(_) if secret_writable => 23,
                Ok(_) if sibling_bytes != b"notes" => 24,
                Ok(_) if !sibling_writable => 25,
                Ok(_) => 0,
            };
            // SAFETY: terminating the workload with the verdict.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "20 = apply failed, 21 = THE REFUSED FILE'S BYTES WERE READABLE, 22 = the refused file \
             was absent rather than empty, 23 = THE REFUSED FILE WAS WRITABLE, 24 = the sibling lost \
             its bytes, 25 = the sibling lost its write"
        );
    }

    /// Run `probe` in a forked child with `filters` installed, and answer its exit code.
    fn in_filtered_child(filters: &syscall::SyscallFilters, probe: impl FnOnce() -> i32) -> i32 {
        in_child(|| {
            if install_syscall_filters(filters).is_err() {
                return 40;
            }
            probe()
        })
    }

    fn in_child(probe: impl FnOnce() -> i32) -> i32 {
        // SAFETY: the child runs the probe and exits without returning to the test harness.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");
        if child == 0 {
            let code = probe();
            // SAFETY: terminating the child with the verdict.
            unsafe { libc::_exit(code) };
        }
        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        assert_eq!(unsafe { libc::waitpid(child, &mut status, 0) }, child);
        assert!(
            libc::WIFEXITED(status),
            "the probe child must exit normally rather than be signalled: {status}"
        );
        libc::WEXITSTATUS(status)
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_access_distinguishes_readable_and_missing_files_under_the_filters() {
        let directory = tempfile::tempdir().expect("create the access fixture");
        let present = directory.path().join("present");
        std::fs::write(&present, b"readable").expect("write the access fixture");
        let present = std::ffi::CString::new(present.as_os_str().as_encoded_bytes()).unwrap();
        let missing = std::ffi::CString::new(
            directory
                .path()
                .join("missing")
                .as_os_str()
                .as_encoded_bytes(),
        )
        .unwrap();
        let probe = || {
            for mode in [libc::F_OK, libc::R_OK] {
                // SAFETY: the live C string names this test's existing readable file.
                if unsafe { libc::syscall(libc::SYS_access, present.as_ptr(), mode) } != 0 {
                    return 10;
                }
            }
            // SAFETY: the live C string names an absent child of the same test directory.
            let result = unsafe { libc::syscall(libc::SYS_access, missing.as_ptr(), libc::F_OK) };
            if result != -1 || std::io::Error::last_os_error().raw_os_error() != Some(libc::ENOENT)
            {
                return 11;
            }
            0
        };
        assert_eq!(probe(), 0, "the unfiltered access control must work");
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        assert_eq!(
            in_filtered_child(&filters, probe),
            0,
            "10 = an existing readable file was refused, 11 = a missing file did not report ENOENT, 40 = filter installation failed"
        );
    }

    #[cfg(target_arch = "x86_64")]
    #[test]
    fn x86_thread_setup_is_permitted_without_other_arch_commands() {
        let mut fs_base: libc::c_ulong = 0;
        // SAFETY: the kernel writes the current thread's base into a valid output slot.
        let current = unsafe { libc::syscall(libc::SYS_arch_prctl, 0x1003_u64, &mut fs_base) };
        assert_eq!(current, 0, "the unfiltered thread-state query must work");
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            for high in [0_u64, 1_u64 << 32] {
                // SAFETY: restoring the existing base preserves this child's thread-local state.
                if unsafe { libc::syscall(libc::SYS_arch_prctl, high | 0x1002, fs_base) } != 0 {
                    return 10;
                }
                for operation in [0x1003_u64, 0x1004_u64, 0x7fff_ffff_u64] {
                    let mut observed: libc::c_ulong = 0;
                    // SAFETY: queries receive a valid output slot; the unknown command has no effect.
                    let result = unsafe {
                        libc::syscall(libc::SYS_arch_prctl, high | operation, &mut observed)
                    };
                    if result != -1
                        || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                    {
                        return 11;
                    }
                }
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = thread setup refused, 11 = another architecture command was not denied, 40 = filter installation failed"
        );
    }

    /// The filter refuses the two calls that replace a mount namespace's root or detach a mount,
    /// which the kernel itself would accept in a nested user and mount namespace.
    #[test]
    fn the_filters_refuse_replacing_a_root_or_detaching_a_mount() {
        fn probe(absent: &std::ffi::CStr) -> i32 {
            // A nested user and mount namespace holds the capability the kernel checks first,
            // so a call the filter passes reaches the path lookup and reports the absent name.
            // SAFETY: the forked child changes only its own namespaces.
            if unsafe { libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) } != 0 {
                return 30;
            }
            let mut refused = 0;
            for (bit, number) in [(1, libc::SYS_pivot_root), (2, libc::SYS_umount2)] {
                // SAFETY: the live C string names an absent path, so neither call changes a mount.
                let result = unsafe {
                    if number == libc::SYS_pivot_root {
                        libc::syscall(number, absent.as_ptr(), absent.as_ptr())
                    } else {
                        libc::syscall(number, absent.as_ptr(), 0)
                    }
                };
                match (result, std::io::Error::last_os_error().raw_os_error()) {
                    (-1, Some(libc::ENOENT)) => {}
                    (-1, Some(libc::EPERM)) => refused |= bit,
                    _ => return 31,
                }
            }
            refused
        }

        let temporary = tempfile::tempdir().expect("create the fixture directory");
        let absent = std::ffi::CString::new(
            temporary
                .path()
                .join("absent")
                .as_os_str()
                .as_encoded_bytes(),
        )
        .expect("the path holds no NUL");
        let outcomes = "0 = the kernel received both calls, 1 = pivot_root was refused, \
                        2 = umount2 was refused, 3 = both were refused, 31 = an unexpected \
                        result, 40 = filter installation failed";

        let unfiltered = in_child(|| probe(&absent));
        if unfiltered == 30 {
            println!("skipping: this host refuses a nested user and mount namespace");
            return;
        }
        assert_eq!(unfiltered, 0, "the unfiltered control: {outcomes}");

        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        assert_eq!(
            in_filtered_child(&filters, || probe(&absent)),
            3,
            "{outcomes}"
        );
    }

    #[test]
    fn the_event_loop_timer_call_is_permitted_under_the_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            // SAFETY: timerfd_create only answers with a descriptor, and the child exits next.
            let fd = unsafe { libc::syscall(libc::SYS_timerfd_create, libc::CLOCK_MONOTONIC, 0) };
            if fd < 0 {
                return match std::io::Error::last_os_error().raw_os_error() {
                    Some(errno) if errno == libc::EPERM => 10,
                    Some(_) => 11,
                    None => 12,
                };
            }
            // SAFETY: closing the descriptor this child just opened.
            unsafe { libc::close(fd as libc::c_int) };
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = TIMERFD_CREATE WAS REFUSED WITH EPERM, so uSockets' us_create_timer returns \
             null and Bun panics before the agent runs, 11 = refused with another errno, \
             12 = refused with no errno, 40 = installing the filters failed"
        );
    }

    #[test]
    fn a_child_is_awaited_with_waitid_under_the_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            let waitid = |idtype: libc::idtype_t, id: libc::c_long, options: libc::c_int| {
                // SAFETY: an all-zero siginfo_t is a valid output buffer.
                let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
                // SAFETY: the kernel writes only into the live siginfo_t; rusage is null.
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_waitid,
                        idtype,
                        id,
                        &mut info,
                        options,
                        std::ptr::null_mut::<libc::rusage>(),
                    )
                };
                (result, info)
            };
            let refused = |result: libc::c_long| {
                result != 0 && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
            };
            // SAFETY: the grandchild only exits.
            let child = unsafe { libc::fork() };
            if child == -1 {
                return 13;
            }
            if child == 0 {
                // SAFETY: terminating the grandchild with a known status.
                unsafe { libc::_exit(7) };
            }
            let (result, _) = waitid(
                libc::P_ALL,
                0,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            );
            if result != 0 {
                return if refused(result) { 10 } else { 14 };
            }
            // SAFETY: opening a descriptor for this process's own child.
            let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, child, 0) };
            if pidfd < 0 {
                return 15;
            }
            let (result, info) = waitid(libc::P_PIDFD, pidfd, libc::WEXITED | libc::WNOWAIT);
            // SAFETY: closing the descriptor this child just opened.
            unsafe { libc::close(pidfd as libc::c_int) };
            // SAFETY: the kernel filled a CLD_EXITED record for a child.
            if result != 0 || unsafe { info.si_pid() } != child {
                return if refused(result) { 11 } else { 16 };
            }
            let (result, info) = waitid(libc::P_PID, child.into(), libc::WEXITED);
            // SAFETY: the kernel filled a CLD_EXITED record for a child.
            if result != 0 || unsafe { info.si_status() } != 7 {
                return if refused(result) { 12 } else { 17 };
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10/11/12 = WAITID WAS REFUSED WITH EPERM for P_ALL with WNOHANG, P_PIDFD, or P_PID, \
             so Go's os/exec fails every child it starts and gh cannot run git, \
             13 = fork failed, 14/16/17 = waitid failed with another errno or a wrong record, \
             15 = pidfd_open failed, 40 = installing the filters failed"
        );
    }

    #[test]
    fn a_name_is_created_without_replacing_one_with_renameat2_under_the_filters() {
        let directory = tempfile::tempdir().expect("create the rename fixture");
        let name = |leaf: &str| {
            std::ffi::CString::new(directory.path().join(leaf).as_os_str().as_encoded_bytes())
                .unwrap()
        };
        let (first, second, taken, third) =
            (name("first"), name("second"), name("taken"), name("third"));
        let (fourth, fifth) = (name("fourth"), name("fifth"));
        for leaf in ["first", "taken"] {
            std::fs::write(directory.path().join(leaf), leaf).expect("write a rename fixture");
        }
        let kept = directory.path().join("kept");
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            let renameat2 = |old: &std::ffi::CString, new: &std::ffi::CString, flags: u64| {
                // SAFETY: both C strings stay live and name this test's own fixture folder.
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_renameat2,
                        libc::AT_FDCWD,
                        old.as_ptr(),
                        libc::AT_FDCWD,
                        new.as_ptr(),
                        flags,
                    )
                };
                if result == 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error().raw_os_error())
                }
            };
            let noreplace = u64::from(libc::RENAME_NOREPLACE);
            let exchange = u64::from(libc::RENAME_EXCHANGE);
            let whiteout = u64::from(libc::RENAME_WHITEOUT);
            if renameat2(&first, &second, 0).is_err() {
                return 10;
            }
            // The kernel, not the filter, answers a taken name: EEXIST, never EPERM.
            if renameat2(&second, &taken, noreplace) != Err(Some(libc::EEXIST)) {
                return 11;
            }
            if renameat2(&second, &third, noreplace).is_err() {
                return 12;
            }
            if renameat2(&third, &taken, exchange) != Err(Some(libc::EPERM)) {
                return 13;
            }
            if renameat2(&third, &second, whiteout) != Err(Some(libc::EPERM)) {
                return 14;
            }
            // The kernel reads the flags as an unsigned int, so the filter matches their low 32
            // bits: a high bit neither refuses NOREPLACE nor hides EXCHANGE or WHITEOUT.
            let high = 1_u64 << 32;
            if renameat2(&third, &fourth, high | noreplace).is_err() {
                return 16;
            }
            if renameat2(&fourth, &taken, high | exchange) != Err(Some(libc::EPERM)) {
                return 17;
            }
            if renameat2(&fourth, &fifth, high | whiteout) != Err(Some(libc::EPERM)) {
                return 18;
            }
            // tempfile's persist_noclobber is the call uv's cache lock makes.
            let persisted = tempfile::NamedTempFile::new_in(directory.path())
                .map_err(|_| ())
                .and_then(|file| file.persist_noclobber(&kept).map_err(|_| ()));
            if persisted.is_err() {
                return 15;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = renameat2 with no flags failed, 11 = RENAME_NOREPLACE onto a taken name did not \
             fail with EEXIST (EPERM means the filter refused it, so tempfile cannot persist a \
             file and uv cannot take its cache lock), 12 = RENAME_NOREPLACE onto a free name \
             failed, 13/14 = RENAME_EXCHANGE or RENAME_WHITEOUT was not refused with EPERM, \
             15 = tempfile's persist_noclobber failed, 16 = a high flag bit refused \
             RENAME_NOREPLACE, 17/18 = a high flag bit let RENAME_EXCHANGE or RENAME_WHITEOUT \
             through, 40 = installing the filters failed"
        );
        assert!(kept.is_file(), "persist_noclobber must create its new name");
    }

    #[test]
    fn a_file_lists_its_attribute_names_but_reads_no_value_under_the_filters() {
        let directory = tempfile::tempdir().expect("create the xattr fixture");
        let file = directory.path().join("wheel.whl");
        std::fs::write(&file, "wheel").expect("write the xattr fixture");
        let path = std::ffi::CString::new(file.as_os_str().as_encoded_bytes()).unwrap();
        let held = std::fs::File::open(&file).expect("open the xattr fixture");
        let descriptor = std::os::fd::AsRawFd::as_raw_fd(&held);
        let name = c"user.box";
        // Give the file an attribute before the filters go on, so the names come back non-empty and
        // `getxattr` has a value to refuse. ext4 and tmpfs from Linux 6.6 accept a `user.` name; a
        // filesystem that refuses it leaves the file with none, and the name check below is skipped.
        // SAFETY: both strings and the value stay live for the call.
        let labelled =
            unsafe { libc::setxattr(path.as_ptr(), name.as_ptr(), b"hello".as_ptr().cast(), 5, 0) }
                == 0;
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            let answer = |result: libc::ssize_t| {
                if result >= 0 {
                    Ok(())
                } else {
                    Err(std::io::Error::last_os_error().raw_os_error())
                }
            };
            let mut names = [0_u8; 256];
            // SAFETY: the path stays live, and the buffer is writable for its whole length.
            let listed =
                unsafe { libc::listxattr(path.as_ptr(), names.as_mut_ptr().cast(), names.len()) };
            if answer(listed).is_err() {
                return 10;
            }
            let listed = usize::try_from(listed).unwrap_or_default();
            if labelled
                && !names[..listed]
                    .split(|byte| *byte == 0)
                    .any(|n| n == b"user.box")
            {
                return 14;
            }
            // SAFETY: the path stays live, and a null buffer of size 0 asks only for the length.
            if answer(unsafe { libc::llistxattr(path.as_ptr(), std::ptr::null_mut(), 0) }).is_err()
            {
                return 11;
            }
            // SAFETY: the descriptor is the parent's open file, inherited by this child.
            if answer(unsafe { libc::flistxattr(descriptor, std::ptr::null_mut(), 0) }).is_err() {
                return 12;
            }
            // SAFETY: both strings stay live, and a null buffer of size 0 asks only for the length.
            let value =
                unsafe { libc::getxattr(path.as_ptr(), name.as_ptr(), std::ptr::null_mut(), 0) };
            if answer(value) != Err(Some(libc::EPERM)) {
                return 13;
            }
            0
        });
        drop(held);
        assert_eq!(
            outcome, 0,
            "10/11/12 = listxattr, llistxattr or flistxattr was refused (EPERM fails Python's \
             shutil.copy2, which treats only ENOTSUP, ENODATA and EINVAL as no attributes), \
             13 = getxattr was not refused with EPERM, 14 = listxattr did not return the \
             fixture's user.box name"
        );
    }

    #[test]
    fn a_workload_passes_a_descriptor_over_a_unix_socket_under_the_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            let refused = || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
            let mut pair = [0; 2];
            // SAFETY: the kernel writes two descriptors into the live array.
            if unsafe { libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) }
                != 0
            {
                return 13;
            }
            let mut pipe = [0; 2];
            // SAFETY: the kernel writes two descriptors into the live array.
            if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return 14;
            }
            // SAFETY: CMSG_SPACE computes a size from a scalar.
            let space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<libc::c_int>() as u32) };
            let mut control = vec![0_u8; space as usize];
            let mut byte = *b"x";
            let mut part = libc::iovec {
                iov_base: byte.as_mut_ptr().cast(),
                iov_len: 1,
            };
            // SAFETY: an all-zero msghdr is a valid empty message.
            let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
            message.msg_iov = &mut part;
            message.msg_iovlen = 1;
            message.msg_control = control.as_mut_ptr().cast();
            message.msg_controllen = control.len() as _;
            // SAFETY: the control buffer holds one header with room for one descriptor.
            unsafe {
                let header = libc::CMSG_FIRSTHDR(&message);
                (*header).cmsg_level = libc::SOL_SOCKET;
                (*header).cmsg_type = libc::SCM_RIGHTS;
                (*header).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<libc::c_int>() as u32) as _;
                libc::CMSG_DATA(header)
                    .cast::<libc::c_int>()
                    .write_unaligned(pipe[1]);
            }
            // SAFETY: the message, its byte, and its control buffer stay live for the call.
            if unsafe { libc::sendmsg(pair[0], &message, 0) } != 1 {
                return if refused() { 10 } else { 15 };
            }
            control.fill(0);
            let mut received = [0_u8];
            let mut incoming = libc::iovec {
                iov_base: received.as_mut_ptr().cast(),
                iov_len: 1,
            };
            message.msg_iov = &mut incoming;
            message.msg_controllen = control.len() as _;
            // SAFETY: the same live buffers, now written by the kernel.
            if unsafe { libc::recvmsg(pair[1], &mut message, libc::MSG_CMSG_CLOEXEC) } != 1
                || received != *b"x"
            {
                return if refused() { 11 } else { 16 };
            }
            // SAFETY: the kernel wrote one SCM_RIGHTS header into the control buffer.
            let passed = unsafe {
                let header = libc::CMSG_FIRSTHDR(&message);
                if header.is_null() || (*header).cmsg_type != libc::SCM_RIGHTS {
                    return 17;
                }
                libc::CMSG_DATA(header)
                    .cast::<libc::c_int>()
                    .read_unaligned()
            };
            // The received descriptor is the pipe's write end: a byte through it reaches the pipe.
            // SAFETY: writing one byte from a live buffer, and reading it into another.
            let mut read = [0_u8];
            if unsafe { libc::write(passed, b"y".as_ptr().cast(), 1) } != 1
                || unsafe { libc::read(pipe[0], read.as_mut_ptr().cast(), 1) } != 1
                || read != *b"y"
            {
                return 12;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10/11 = sendmsg or recvmsg was refused (Chromium stops when its processes cannot \
             pass descriptors), 12 = the received descriptor did not reach the pipe, 13/14 = \
             fixture setup failed, 15/16 = sendmsg or recvmsg failed otherwise, 17 = no \
             SCM_RIGHTS header arrived"
        );
    }

    #[test]
    fn a_workload_signals_its_own_child_with_kill_but_not_its_process_group_under_the_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            // Pid 0 is the caller's process group, which in a box holds the trampoline outside the
            // namespace. Signal 0 delivers nothing, so an unrefused call here harms no test.
            // SAFETY: a single syscall with scalar arguments.
            if unsafe { libc::kill(0, 0) } != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 14;
            }
            // SAFETY: the grandchild only pauses until the signal ends it.
            let child = unsafe { libc::fork() };
            if child == -1 {
                return 12;
            }
            if child == 0 {
                loop {
                    // SAFETY: waiting for a signal; the default SIGTERM action ends the process.
                    unsafe { libc::pause() };
                }
            }
            // SAFETY: signalling this probe's own child.
            if unsafe { libc::kill(child, libc::SIGTERM) } != 0 {
                let refused = std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
                // SAFETY: the grandchild is still this probe's child; end it before reporting.
                unsafe { libc::syscall(libc::SYS_tgkill, child, child, libc::SIGKILL) };
                return if refused { 10 } else { 13 };
            }
            let mut status = 0;
            // SAFETY: waiting on this probe's own child.
            if unsafe { libc::waitpid(child, &mut status, 0) } != child
                || !libc::WIFSIGNALED(status)
                || libc::WTERMSIG(status) != libc::SIGTERM
            {
                return 11;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = kill was refused (a harness cannot stop a program it started), 11 = the child \
             did not end from SIGTERM, 12 = fork failed, 13 = kill failed otherwise, 14 = \
             kill(0, ..) was not refused with EPERM (it would reach the trampoline's group)"
        );
    }

    #[test]
    fn a_workload_drops_its_capabilities_with_capset_under_the_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            // Version 3 of the capability ABI, for this thread, and two empty three-word data
            // structs: every set cleared, as Chromium's helpers clear theirs.
            let header: [u32; 2] = [0x2008_0522, 0];
            let data = [0_u32; 6];
            // SAFETY: `capset` reads one live header and two live three-word data structs.
            if unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } != 0 {
                return if std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
                    10
                } else {
                    11
                };
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = capset was refused (Chromium stops when a helper cannot drop its \
             capabilities), 11 = capset failed otherwise"
        );
    }

    #[test]
    fn select_waits_on_held_descriptors_under_the_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || {
            let mut pipe = [0; 2];
            // SAFETY: the kernel writes two descriptors into the live array.
            if unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
                return 13;
            }
            // SAFETY: writing one byte from a live buffer into this child's own pipe.
            if unsafe { libc::write(pipe[1], b"x".as_ptr().cast(), 1) } != 1 {
                return 14;
            }
            let ready = |result: libc::c_long, set: &libc::fd_set| -> Option<i32> {
                if result == -1 {
                    return Some(
                        if std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM) {
                            10
                        } else {
                            11
                        },
                    );
                }
                // SAFETY: reading a bit of a live, initialized set.
                (result != 1 || !unsafe { libc::FD_ISSET(pipe[0], set) }).then_some(12)
            };
            let readable = || {
                // SAFETY: an all-zero fd_set is an empty set.
                let mut set: libc::fd_set = unsafe { std::mem::zeroed() };
                // SAFETY: the pipe's read end is far below FD_SETSIZE.
                unsafe { libc::FD_SET(pipe[0], &mut set) };
                set
            };
            // glibc's select(), which issues pselect6 on ARM64 and whichever call it picks on x86.
            let mut set = readable();
            let mut timeout = libc::timeval {
                tv_sec: 0,
                tv_usec: 0,
            };
            let null = std::ptr::null_mut::<libc::fd_set>();
            // SAFETY: every pointer is live or null for the duration of the call.
            let result = unsafe { libc::select(pipe[0] + 1, &mut set, null, null, &mut timeout) };
            if let Some(code) = ready(result.into(), &set) {
                return code;
            }
            let mut set = readable();
            let timeout = libc::timespec {
                tv_sec: 0,
                tv_nsec: 0,
            };
            // SAFETY: every pointer is live or null; a null sigmask argument leaves the mask alone.
            let result = unsafe {
                libc::syscall(
                    libc::SYS_pselect6,
                    pipe[0] + 1,
                    &mut set,
                    null,
                    null,
                    &timeout,
                    std::ptr::null::<libc::c_void>(),
                )
            };
            if let Some(code) = ready(result, &set) {
                return code + 10;
            }
            #[cfg(target_arch = "x86_64")]
            {
                let mut set = readable();
                let mut timeout = libc::timeval {
                    tv_sec: 0,
                    tv_usec: 0,
                };
                // SAFETY: every pointer is live or null for the duration of the call.
                let result = unsafe {
                    libc::syscall(
                        libc::SYS_select,
                        pipe[0] + 1,
                        &mut set,
                        null,
                        null,
                        &mut timeout,
                    )
                };
                if let Some(code) = ready(result, &set) {
                    return code + 20;
                }
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10/20/30 = glibc select / raw pselect6 / raw x86 select WAS REFUSED WITH EPERM, so \
             cargo's vendored libcurl fails every download with 'Unrecoverable error in \
             select/poll'; 11/21/31 = refused with another errno; 12/22/32 = the readable pipe \
             was not reported; 13/14 = pipe setup failed; 40 = installing the filters failed"
        );
    }

    #[test]
    fn permit_and_restriction_filters_refuse_unapproved_calls() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || unsafe {
            if libc::syscall(0x7fff_ffff_i64) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 10;
            }
            if libc::syscall(
                libc::SYS_pkey_mprotect,
                std::ptr::null_mut::<libc::c_void>(),
                0,
                libc::PROT_EXEC,
                0,
            ) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 11;
            }
            if libc::syscall(
                libc::SYS_seccomp,
                u32::MAX,
                0,
                std::ptr::null_mut::<libc::c_void>(),
            ) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 12;
            }
            if libc::syscall(libc::SYS_memfd_create, c"w2-probe".as_ptr(), 0) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 13;
            }
            if libc::syscall(
                libc::SYS_execveat,
                -1,
                c"".as_ptr(),
                std::ptr::null::<*const libc::c_char>(),
                std::ptr::null::<*const libc::c_char>(),
                libc::AT_EMPTY_PATH,
            ) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 14;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = unnamed call passed, 11 = pkey_mprotect passed, 12 = seccomp passed, \
             13 = memfd_create passed, 14 = execveat AT_EMPTY_PATH passed"
        );
    }

    #[test]
    fn scoped_workload_permits_accept_only_approved_arguments() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || unsafe {
            let mut pipe = [-1; 2];
            if libc::pipe2(pipe.as_mut_ptr(), 0) != 0 {
                return 10;
            }
            libc::close(pipe[0]);
            libc::close(pipe[1]);

            if libc::setresgid(!0, !0, !0) != 0 {
                return 11;
            }
            if libc::setresgid(!0, 1, !0) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 12;
            }
            if libc::setresuid(0, 1, 0) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 13;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = pipe2 refused, 11 = approved setresgid refused, \
             12 = unapproved setresgid passed, 13 = unapproved setresuid passed"
        );
    }

    #[test]
    fn vectored_stdio_write_is_permitted_without_permitting_vectored_read() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || unsafe {
            let mut pipe = [-1; 2];
            if libc::pipe2(pipe.as_mut_ptr(), 0) != 0 {
                return 10;
            }
            let first = b"{";
            let second = b"}\n";
            let buffers = [
                libc::iovec {
                    iov_base: first.as_ptr().cast_mut().cast(),
                    iov_len: first.len(),
                },
                libc::iovec {
                    iov_base: second.as_ptr().cast_mut().cast(),
                    iov_len: second.len(),
                },
            ];
            if libc::writev(pipe[1], buffers.as_ptr(), buffers.len() as libc::c_int) != 3 {
                return 11;
            }

            let mut vectored_byte = 0_u8;
            let read_buffer = libc::iovec {
                iov_base: (&raw mut vectored_byte).cast(),
                iov_len: 1,
            };
            if libc::readv(pipe[0], &raw const read_buffer, 1) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 12;
            }

            let mut received = [0_u8; 3];
            if libc::read(pipe[0], received.as_mut_ptr().cast(), received.len()) != 3
                || received != *b"{}\n"
            {
                return 13;
            }
            libc::close(pipe[0]);
            libc::close(pipe[1]);
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = pipe2 failed, 11 = writev failed, 12 = readv did not return EPERM, \
             13 = scalar read did not receive the complete payload"
        );
    }

    #[test]
    fn resource_usage_of_self_and_children_passes_both_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || unsafe {
            let mut usage: libc::rusage = std::mem::zeroed();
            if libc::getrusage(libc::RUSAGE_SELF, &raw mut usage) != 0 {
                return 10;
            }
            if usage.ru_maxrss <= 0 {
                return 11;
            }
            if libc::getrusage(libc::RUSAGE_CHILDREN, &raw mut usage) != 0 {
                return 12;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = getrusage(RUSAGE_SELF) refused, 11 = the usage record was not filled, \
             12 = getrusage(RUSAGE_CHILDREN) refused"
        );
    }

    #[test]
    fn duplicating_a_standard_stream_passes_both_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || unsafe {
            for descriptor in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
                let duplicate = libc::dup(descriptor);
                if duplicate < 0 {
                    return 10 + descriptor;
                }
                libc::close(duplicate);
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10, 11, 12 = dup refused on stdin, stdout, stderr; CPython's is_valid_fd() is \
             that call on Linux, and a refusal leaves sys.stdout None"
        );
    }

    #[test]
    fn setting_the_file_mode_mask_passes_both_filters() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || unsafe {
            let previous = libc::umask(0);
            if previous == libc::mode_t::MAX {
                return 10;
            }
            if libc::umask(previous) != 0 {
                return 11;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = umask(0) refused, 11 = the mask read back was not the one just set; pip's \
             current_umask() is that pair, and a refusal fails every wheel install"
        );
    }

    #[test]
    fn setpgid_permits_only_self_group_creation() {
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");
        let outcome = in_filtered_child(&filters, || unsafe {
            let inherited_group = libc::getpgid(0);
            if inherited_group == -1 {
                return 10;
            }
            if libc::setpgid(0, inherited_group) != -1
                || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
            {
                return 11;
            }
            if libc::setpgid(0, 0) != 0 {
                return 12;
            }

            let mut pipe = [-1; 2];
            if libc::pipe2(pipe.as_mut_ptr(), 0) != 0 {
                return 13;
            }
            let child = libc::fork();
            if child == -1 {
                libc::close(pipe[0]);
                libc::close(pipe[1]);
                return 14;
            }
            if child == 0 {
                libc::close(pipe[1]);
                let mut byte = 0_u8;
                libc::read(pipe[0], (&raw mut byte).cast(), 1);
                libc::close(pipe[0]);
                libc::_exit(0);
            }

            libc::close(pipe[0]);
            let child_process_refused = libc::setpgid(child, 0) == -1
                && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
            libc::close(pipe[1]);
            let mut status = 0;
            let reaped = libc::waitpid(child, &mut status, 0) == child
                && libc::WIFEXITED(status)
                && libc::WEXITSTATUS(status) == 0;
            if !reaped {
                return 15;
            }
            if !child_process_refused {
                return 16;
            }
            0
        });
        assert_eq!(
            outcome, 0,
            "10 = getpgid failed, 11 = nonzero group passed, 12 = self group refused, \
             13 = pipe2 failed, 14 = fork failed, 15 = child cleanup failed, \
             16 = child process-group change passed"
        );
    }

    #[test]
    fn every_network_mode_refuses_other_socket_families() {
        for network in [
            Network::Blocked,
            Network::Localhost {
                connect: vec![8080],
                listen: Vec::new(),
            },
            Network::AllowAll,
        ] {
            let filters = syscall::SyscallPolicy::for_config(&network)
                .compile()
                .expect("the filters compile");
            let outcome = in_filtered_child(&filters, || unsafe {
                for family in [libc::AF_UNIX, libc::AF_INET] {
                    let socket = libc::socket(family, libc::SOCK_STREAM, 0);
                    if socket == -1 {
                        return 10;
                    }
                    libc::close(socket);
                }
                if libc::socket(libc::AF_NETLINK, libc::SOCK_RAW, 0) != -1
                    || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                {
                    return 11;
                }
                let mut pair = [-1; 2];
                if libc::socketpair(libc::AF_UNIX, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) != 0 {
                    return 12;
                }
                libc::close(pair[0]);
                libc::close(pair[1]);
                for family in [libc::AF_INET, libc::AF_TIPC] {
                    if libc::socketpair(family, libc::SOCK_STREAM, 0, pair.as_mut_ptr()) != -1
                        || std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM)
                    {
                        return 13;
                    }
                }
                0
            });
            assert_eq!(
                outcome, 0,
                "10 = AF_UNIX or AF_INET refused, 11 = another socket family passed, \
                 12 = AF_UNIX socketpair refused, 13 = AF_INET or AF_TIPC socketpair passed"
            );
        }
    }

    /// **Only a sandbox on the surrounding OS's network is permitted `sendmmsg`**, and every
    /// network mode refuses `recvmmsg`.
    #[test]
    fn only_the_surrounding_network_mode_permits_sendmmsg() {
        for (network, permitted) in [
            (Network::Blocked, false),
            (
                Network::Localhost {
                    connect: vec![8080],
                    listen: Vec::new(),
                },
                false,
            ),
            (Network::AllowAll, true),
        ] {
            let filters = syscall::SyscallPolicy::for_config(&network)
                .compile()
                .expect("the filters compile");
            // SAFETY: each call acts on a socket this child makes, and passes no message to read.
            let outcome = in_filtered_child(&filters, || unsafe {
                let refused = |answer: libc::c_int| {
                    answer == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
                };
                let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM, 0);
                if socket == -1 {
                    return 10;
                }
                // No message: a permitted call sends nothing and answers 0, and the filter
                // answers a refused one before the kernel reads the arguments.
                let sent = libc::sendmmsg(socket, std::ptr::null_mut(), 0, 0);
                if permitted && sent != 0 || !permitted && !refused(sent) {
                    return 11;
                }
                let received = libc::recvmmsg(
                    socket,
                    std::ptr::null_mut(),
                    0,
                    libc::MSG_DONTWAIT,
                    std::ptr::null_mut(),
                );
                if !refused(received) {
                    return 12;
                }
                0
            });
            assert_eq!(
                outcome, 0,
                "{network:?}: 10 = AF_INET socket refused, 11 = sendmmsg answered against the \
                 mode, 12 = recvmmsg passed"
            );
        }
    }

    /// Whether this host lets the launcher build a mount view at all, measured once.
    fn the_host_can_build_a_view() -> bool {
        static USABLE: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
        *USABLE.get_or_init(|| {
            // SAFETY: the child makes syscalls and `_exit`s only — no allocation, no
            // formatting, no panic — per this module's post-fork rule.
            let child = unsafe { libc::fork() };
            if child < 0 {
                // Unmeasurable rather than refused. Let the test run and report its own
                // failure instead of skipping on a probe that never happened.
                return true;
            }

            if child == 0 {
                // SAFETY: syscall-only child.
                unsafe {
                    let namespaces = libc::CLONE_NEWUSER | libc::CLONE_NEWNS | libc::CLONE_NEWPID;
                    if libc::unshare(namespaces) != 0 {
                        libc::_exit(10);
                    }
                    let inner = libc::fork();
                    if inner < 0 {
                        libc::_exit(12);
                    }
                    if inner == 0 {
                        let fstype = c"proc".as_ptr();
                        let target = c"/proc".as_ptr();
                        if libc::mount(fstype, target, fstype, 0, std::ptr::null()) != 0 {
                            libc::_exit(11);
                        }
                        libc::_exit(0);
                    }
                    let mut inner_status = 0;
                    libc::waitpid(inner, &mut inner_status, 0);
                    let mounted =
                        libc::WIFEXITED(inner_status) && libc::WEXITSTATUS(inner_status) == 0;
                    libc::_exit(if mounted { 0 } else { 11 });
                }
            }

            let mut status = 0;
            // SAFETY: waiting on this process's own child.
            unsafe { libc::waitpid(child, &mut status, 0) };
            libc::WIFEXITED(status) && libc::WEXITSTATUS(status) == 0
        })
    }

    /// **Writable memory can become executable, so a JIT runtime runs.** A kernel-level check,
    /// because the filter's *effect* is the claim. `pkey_mprotect` stays refused: a runtime maps
    /// executable memory through `mmap` and `mprotect` instead.
    #[test]
    fn writable_memory_can_become_executable() {
        if !probe::user_namespace_is_permitted() {
            println!("skipping: this host forbids user namespaces");
            return;
        }
        let filters = syscall::SyscallPolicy::for_config(&Network::Blocked)
            .compile()
            .expect("the filters compile");

        let outcome = in_filtered_child(&filters, || {
            // SAFETY: every call is a plain memory-management syscall on this child's own address
            // space, and the child `_exit`s without touching the parent's state.
            unsafe {
                let page = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE | libc::PROT_EXEC,
                    libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                    -1,
                    0,
                );
                if page == libc::MAP_FAILED {
                    return 10;
                }
                if libc::mprotect(page, 4096, libc::PROT_READ | libc::PROT_EXEC) != 0 {
                    return 11;
                }
                if libc::syscall(libc::SYS_pkey_mprotect, page, 4096, libc::PROT_EXEC, -1) == 0 {
                    return 12;
                }
            }
            0
        });

        assert_eq!(
            outcome, 0,
            "10 = mmap(W|X) refused, 11 = mprotect(PROT_EXEC) refused, \
             12 = pkey_mprotect(PROT_EXEC) succeeded"
        );
    }

    /// `Blocked` — the DEFAULT network mode — actually blocks, at the kernel.
    #[test]
    fn blocked_mode_leaves_no_route_at_all() {
        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }

        // A listener in the HOST namespace.
        let host_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("host listener");
        let host_port = host_listener.local_addr().expect("addr").port();

        let directory = tempfile::tempdir().expect("tempdir");
        // `Blocked` is the default, stated explicitly here so the test does not
        // silently become a `Localhost` test if the default ever changes.
        let config = ContainmentConfig::new()
            .set_network(Network::Blocked)
            .expect("Blocked is a valid request")
            .allow(directory.path(), Operation::Read, Scope::Root)
            .expect("grant a directory");

        // SAFETY: the child applies containment and exits; it never returns into
        // test-harness code.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");

        if child == 0 {
            let backend = NamespaceBackend::with_probe_result(true);
            if backend.apply(&config, None, None, None).is_err() {
                // SAFETY: terminating the child.
                unsafe { libc::_exit(30) };
            }

            // Only the workload process reaches here, already contained.
            let host_reachable = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([127, 0, 0, 1], host_port)),
                std::time::Duration::from_secs(2),
            )
            .is_ok();
            let external_reachable = std::net::TcpStream::connect_timeout(
                &std::net::SocketAddr::from(([169, 254, 169, 254], 80)),
                std::time::Duration::from_secs(2),
            )
            .is_ok();

            // SAFETY: terminating the workload with the verdict.
            unsafe {
                libc::_exit(match (host_reachable, external_reachable) {
                    (false, false) => 0,
                    (true, _) => 31,
                    (_, true) => 32,
                })
            };
        }

        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "Blocked did not block (30=apply failed,              31=THE HOST'S OWN LOOPBACK LISTENER WAS REACHABLE,              32=an external address was reachable)"
        );
    }

    /// `AllowAll` joins the host network namespace and keeps the PID, mount, IPC, UTS, and user namespaces.
    #[test]
    fn allow_all_joins_the_host_network_and_keeps_the_other_namespaces() {
        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }

        let host_listener = std::net::TcpListener::bind("127.0.0.1:0").expect("host listener");
        let host_port = host_listener.local_addr().expect("addr").port();

        let host_namespaces: Vec<(&str, std::path::PathBuf)> =
            ["net", "pid", "mnt", "ipc", "uts", "user"]
                .into_iter()
                .map(|kind| {
                    let link = std::fs::read_link(format!("/proc/self/ns/{kind}"))
                        .expect("read a host namespace link");
                    (kind, link)
                })
                .collect();

        let directory = tempfile::tempdir().expect("tempdir");
        let granted = directory.path().join("granted.txt");
        std::fs::write(&granted, b"granted").expect("write granted");
        let ungranted = directory.path().join("ungranted.txt");
        std::fs::write(&ungranted, b"ungranted").expect("write ungranted");
        let config = ContainmentConfig::new()
            .set_network(Network::AllowAll)
            .expect("AllowAll is a valid request")
            .allow(&granted, Operation::Read, Scope::File)
            .expect("read grant");

        // SAFETY: the child applies containment and exits; it never returns into
        // test-harness code.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");

        if child == 0 {
            let backend = NamespaceBackend::with_probe_result(true);
            if let Err(error) = backend.apply(&config, None, None, None) {
                eprintln!("apply failed: {error}");
                // SAFETY: terminating the child.
                unsafe { libc::_exit(40) };
            }

            // Only the workload process reaches here, already contained.
            let code = {
                let host_reachable = std::net::TcpStream::connect_timeout(
                    &std::net::SocketAddr::from(([127, 0, 0, 1], host_port)),
                    std::time::Duration::from_secs(2),
                )
                .is_ok();
                let mut namespace_code = 0;
                for (kind, host_link) in &host_namespaces {
                    let Ok(link) = std::fs::read_link(format!("/proc/self/ns/{kind}")) else {
                        namespace_code = 42;
                        break;
                    };
                    let shared = link == *host_link;
                    if shared != (*kind == "net") {
                        namespace_code = if *kind == "net" { 43 } else { 44 };
                        break;
                    }
                }
                let visible = std::fs::read_dir("/proc")
                    .map(|entries| {
                        entries
                            .flatten()
                            .filter(|entry| {
                                entry
                                    .file_name()
                                    .to_str()
                                    .is_some_and(|name| name.parse::<u32>().is_ok())
                            })
                            .count()
                    })
                    .unwrap_or(usize::MAX);
                let granted_readable = std::fs::read(&granted).is_ok();
                let ungranted_readable = std::fs::read(&ungranted).is_ok();
                let host_readable = std::fs::read("/etc/passwd").is_ok();

                if !host_reachable {
                    41
                } else if namespace_code != 0 {
                    namespace_code
                } else if visible > MAX_VISIBLE_PIDS_IN_FRESH_NAMESPACE {
                    45
                } else if !granted_readable {
                    46
                } else if ungranted_readable || host_readable {
                    47
                } else {
                    0
                }
            };

            // SAFETY: terminating the workload with the verdict.
            unsafe { libc::_exit(code) };
        }

        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        drop(host_listener);
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "AllowAll did not deliver its shape (40=apply failed, \
             41=the host's loopback listener was unreachable, 42=a namespace link was unreadable, \
             43=the network namespace was not the host's, \
             44=ANOTHER NAMESPACE WAS SHARED WITH THE HOST, 45=HOST PROCESSES WERE VISIBLE, \
             46=the granted path was unreachable, 47=AN UNGRANTED PATH WAS READABLE)"
        );
    }

    #[test]
    fn one_object_cannot_execute_after_a_separate_write_mapping() {
        use std::os::fd::AsRawFd as _;

        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }

        let file = tempfile::NamedTempFile::new().expect("temporary file");
        file.as_file().set_len(4096).expect("size temporary file");
        let path = file.path().to_path_buf();
        let config = ContainmentConfig::new()
            .allow(&path, Operation::Write, Scope::File)
            .expect("grant the writable file");

        // SAFETY: the child applies containment, maps its granted file, and exits.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");

        if child == 0 {
            let backend = NamespaceBackend::with_probe_result(true);
            if backend.apply(&config, None, None, None).is_err() {
                // SAFETY: terminating the child.
                unsafe { libc::_exit(20) };
            }

            let opened = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&path)
                .expect("open granted file");
            // SAFETY: both mappings use one valid file descriptor and one page.
            let code = unsafe {
                let writable = libc::mmap(
                    std::ptr::null_mut(),
                    4096,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_SHARED,
                    opened.as_raw_fd(),
                    0,
                );
                if writable == libc::MAP_FAILED {
                    21
                } else {
                    std::ptr::write_volatile(writable.cast::<u8>(), 0xc3);
                    let executable = libc::mmap(
                        std::ptr::null_mut(),
                        4096,
                        libc::PROT_READ | libc::PROT_EXEC,
                        libc::MAP_SHARED,
                        opened.as_raw_fd(),
                        0,
                    );
                    if executable != libc::MAP_FAILED {
                        22
                    } else if std::io::Error::last_os_error().raw_os_error() != Some(libc::EPERM) {
                        23
                    } else {
                        0
                    }
                }
            };
            // SAFETY: terminating the child with the verdict.
            unsafe { libc::_exit(code) };
        }

        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "20 = apply failed, 21 = write mapping failed, \
             22 = executable mapping succeeded, 23 = refusal was not EPERM"
        );
    }

    /// The whole sequence, at the kernel, in one test.
    #[test]
    fn apply_delivers_every_property_it_claims() {
        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }

        // A granted file the workload must be able to read, and an ungranted one it must not reach.
        let directory = tempfile::tempdir().expect("tempdir");
        let granted = directory.path().join("granted.txt");
        std::fs::write(&granted, b"granted").expect("write granted");
        let ungranted = directory.path().join("ungranted.txt");
        std::fs::write(&ungranted, b"ungranted").expect("write ungranted");

        let config = ContainmentConfig::new()
            .allow(&granted, Operation::Read, Scope::File)
            .expect("read grant");

        let granted_path = granted.clone();
        let ungranted_path = ungranted.clone();

        // SAFETY: the child applies containment and exits; it never returns into
        // test-harness code.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");

        if child == 0 {
            let backend = NamespaceBackend::with_probe_result(true);
            // No handoff: this test asserts the filesystem, process, and authority properties, and
            // the request below is `Blocked` by default so no egress endpoint is created.
            if let Err(error) = backend.apply(&config, None, None, None) {
                // Printed rather than swallowed: exit code 20 says "apply failed" and this says
                // why, which is the difference between a five-minute diagnosis and an afternoon of
                // bisecting namespaces.
                eprintln!("apply failed: {error}");
                // SAFETY: terminating the child.
                unsafe { libc::_exit(20) };
            }

            // Only the workload process reaches here, already contained.
            let code = {
                let granted_readable = std::fs::read(&granted_path).is_ok();
                let ungranted_readable = std::fs::read(&ungranted_path).is_ok();
                let host_readable = std::fs::read("/etc/passwd").is_ok();

                let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
                let capabilities_clear = ["CapEff:", "CapBnd:", "CapAmb:"].iter().all(|field| {
                    status
                        .lines()
                        .find_map(|line| line.strip_prefix(field))
                        .map(|value| value.trim().chars().all(|c| c == '0'))
                        .unwrap_or(false)
                });

                // A fresh /proc in a fresh PID namespace holds only this namespace's processes, so
                // the count is tiny.
                let visible = std::fs::read_dir("/proc")
                    .map(|entries| {
                        entries
                            .flatten()
                            .filter(|entry| {
                                entry
                                    .file_name()
                                    .to_str()
                                    .is_some_and(|name| name.parse::<u32>().is_ok())
                            })
                            .count()
                    })
                    .unwrap_or(usize::MAX);

                // SAFETY: these calls only reassert or probe identities inside this user namespace.
                let credential_reassertions_work =
                    unsafe { libc::setresuid(0, 0, 0) == 0 && libc::setresgid(!0, !0, !0) == 0 };
                // SAFETY: the filter must refuse each unapproved identity form before the kernel
                // can apply it.
                let credential_widening_refused = unsafe {
                    let uid_refused = libc::setresuid(0, 1, 0) == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
                    let gid_refused = libc::setresgid(!0, 1, !0) == -1
                        && std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM);
                    uid_refused && gid_refused
                };

                // SAFETY: probing that a nested namespace remains available.
                let can_unshare = unsafe { libc::unshare(libc::CLONE_NEWUSER) } == 0;

                if !granted_readable {
                    21 // a granted path must be present
                } else if ungranted_readable {
                    22 // an ungranted path must not be
                } else if host_readable {
                    23 // the host root must be gone
                } else if !capabilities_clear {
                    24 // setup authority must not survive
                } else if visible > MAX_VISIBLE_PIDS_IN_FRESH_NAMESPACE {
                    25 // host processes must not be visible
                } else if !credential_reassertions_work {
                    26 // approved credential forms must work
                } else if !credential_widening_refused {
                    27 // unapproved credential forms must fail
                } else if !can_unshare {
                    28 // the workload must be able to create a nested namespace
                } else {
                    0
                }
            };

            // SAFETY: terminating the workload with the verdict.
            unsafe { libc::_exit(code) };
        }

        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "containment did not deliver a claimed property \
             (20=apply failed, 21=granted path unreachable, \
             22=UNGRANTED PATH READABLE, 23=HOST FILESYSTEM READABLE, \
             24=capabilities survived, 25=host processes visible, \
             26=approved credential form failed, 27=unapproved credential form passed, \
             28=nested namespace creation failed)"
        );
    }

    /// Refused files and trees leave their metadata-only ancestor empty and read-only.
    #[test]
    fn a_refusal_beneath_a_metadata_only_directory_establishes() {
        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }
        let directory = tempfile::Builder::new()
            .prefix("metadata-refusal-")
            .tempdir_in("/tmp")
            .expect("tempdir under the writable sandbox scaffold");
        let project = directory.path().join("project");
        std::fs::create_dir(&project).expect("project directory");
        let project = project.canonicalize().expect("the project resolves");
        let refused = project.join("box/private");
        std::fs::create_dir_all(&refused).expect("the refused tree");
        let secret = refused.join("record");
        std::fs::write(&secret, b"record").expect("write the refused file");
        let refused_file = project.join("files/record");
        let refused_root_file = project.join("files/nested/record");
        std::fs::create_dir_all(refused_root_file.parent().unwrap()).expect("refused file parents");
        std::fs::write(&refused_file, b"file record").expect("refused file");
        std::fs::write(&refused_root_file, b"root file record").expect("root-scoped refused file");
        let opened = std::fs::File::open(&refused_file).expect("open protected refusal");
        let opened_root =
            std::fs::File::open(&refused_root_file).expect("open protected root refusal");
        std::fs::write(project.join("unlisted"), b"unlisted").expect("unlisted host file");
        let outside_refused = directory.path().join("outside-denied");
        let outside_protected = directory.path().join("outside-protected");
        std::fs::write(&outside_refused, b"outside denied").expect("outside refusal");
        std::fs::write(&outside_protected, b"outside protected").expect("outside protection");
        let outside_opened =
            std::fs::File::open(&outside_protected).expect("open outside protection");
        let sibling = project.join("planted");
        let nested_sibling = project.join("box/planted");
        let scratch = std::path::Path::new("/tmp").join(format!(
            "{}-scratch",
            directory.path().file_name().unwrap().to_string_lossy()
        ));
        let config = ContainmentConfig::new()
            .allow(&project, Operation::Metadata, Scope::Dir)
            .expect("metadata grant")
            .protect_write(&refused_file, &opened)
            .expect("write protection also covered by the refusal")
            .protect_write(&refused_root_file, &opened_root)
            .expect("write protection with a single refusal")
            .allow(&outside_protected, Operation::Read, Scope::File)
            .expect("read the outside protected control")
            .protect_write(&outside_protected, &outside_opened)
            .expect("write protection outside the empty directory")
            .refuse(&refused, Scope::Root)
            .expect("the refused tree")
            .refuse(&secret, Scope::File)
            .expect("the covered refusal")
            .refuse(&refused_file, Scope::File)
            .expect("the refused file")
            .refuse(&refused_file, Scope::File)
            .expect("the repeated file refusal")
            .refuse(&refused_root_file, Scope::Root)
            .expect("the root-scoped refused file")
            .refuse(&outside_refused, Scope::File)
            .expect("refusal outside the empty directory");

        for outer_read_write in [false, true] {
            let config = if outer_read_write {
                config
                    .clone()
                    .allow(directory.path(), Operation::Read, Scope::Root)
                    .expect("read the outer directory")
                    .allow(directory.path(), Operation::Write, Scope::Root)
                    .expect("write the outer directory")
            } else {
                config.clone()
            };
            // SAFETY: the child applies containment and exits; it never returns into
            // test-harness code.
            let child = unsafe { libc::fork() };
            assert_ne!(child, -1, "fork failed");
            if child == 0 {
                let backend = NamespaceBackend::with_probe_result(true);
                if let Err(error) = backend.apply(&config, None, None, None) {
                    eprintln!("apply failed: {error}");
                    // SAFETY: terminating the child.
                    unsafe { libc::_exit(20) };
                }
                let code = if !std::fs::read_dir(&project)
                    .is_ok_and(|mut entries| entries.next().is_none())
                {
                    28
                } else if std::fs::metadata(&project).is_err()
                    || std::env::set_current_dir(&project).is_err()
                {
                    29
                } else if std::fs::read(&secret).is_ok() {
                    22
                } else if std::fs::write(refused.join("planted"), b"planted").is_ok() {
                    23
                } else if !std::fs::write(&sibling, b"planted")
                    .is_err_and(|error| error.raw_os_error() == Some(libc::EROFS))
                {
                    24
                } else if !std::fs::write(&nested_sibling, b"planted")
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                {
                    25
                } else if std::fs::write(&scratch, b"scratch").is_err()
                    || std::fs::read(&scratch).ok().as_deref() != Some(b"scratch")
                {
                    26
                } else if [&refused_file, &refused_root_file].iter().any(|path| {
                    !std::fs::read(path)
                        .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                        || !std::fs::write(path, b"changed")
                            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
                }) {
                    27
                } else if std::fs::read(&outside_refused).ok().as_deref() != Some(b"")
                    || std::fs::read(&outside_protected).ok().as_deref()
                        != Some(b"outside protected")
                    || [&outside_refused, &outside_protected].iter().any(|path| {
                        !std::fs::write(path, b"changed")
                            .is_err_and(|error| error.raw_os_error() == Some(libc::EROFS))
                    })
                {
                    30
                } else {
                    0
                };
                // SAFETY: terminating the workload with the verdict.
                unsafe { libc::_exit(code) };
            }

            let mut status = 0;
            // SAFETY: waiting on this process's own child.
            unsafe { libc::waitpid(child, &mut status, 0) };
            assert!(libc::WIFEXITED(status), "the child must exit normally");
            assert_eq!(
                libc::WEXITSTATUS(status),
                0,
                "outer_read_write={outer_read_write}; 20=apply failed, 22=REFUSED FILE READABLE, 23=REFUSED TREE WRITABLE, \
                 24=metadata parent not read-only, 25=denied parent not absent, \
                 26=unrelated sandbox scratch unavailable, 27=refused file not absent, \
                 28=metadata parent exposes names, 29=metadata parent cannot be entered or stated, \
                 30=outside refusal or protection changed"
            );
        }
        assert!(!refused.join("planted").exists());
        assert!(!sibling.exists());
        assert!(!nested_sibling.exists());
        assert!(!scratch.exists());
        assert_eq!(std::fs::read(&secret).unwrap(), b"record");
        assert_eq!(std::fs::read(&refused_file).unwrap(), b"file record");
        assert_eq!(
            std::fs::read(&refused_root_file).unwrap(),
            b"root file record"
        );
        assert_eq!(std::fs::read(&outside_refused).unwrap(), b"outside denied");
        assert_eq!(
            std::fs::read(&outside_protected).unwrap(),
            b"outside protected"
        );
    }

    /// The macOS discovery and runtime-service fields leave Linux mounts and filters unchanged.
    #[test]
    fn linux_validate_states_its_handling_of_macos_only_leaf_fields() {
        let home = tempfile::tempdir().expect("home");
        let workspace = home.path().join("workspace");
        let state = workspace.join(".strands-box");
        std::fs::create_dir_all(&state).expect("box state");
        let agent_shaped = ContainmentConfig::new()
            .anchored_at(home.path())
            .allow(&workspace, Operation::Read, Scope::Root)
            .expect("read grant")
            .allow(&workspace, Operation::Write, Scope::Root)
            .expect("write grant");
        let leaf = agent_shaped
            .clone()
            .allow_discovery(home.path())
            .deny_discovery(&state)
            .allow_runtime_services();

        NamespaceBackend::with_probe_result(true)
            .validate_config(&leaf)
            .expect("a leaf with every macOS-only field must validate on Linux");

        let leaf_view = view::MountView::plan(&leaf).expect("the leaf view plans");
        let agent_view = view::MountView::plan(&agent_shaped).expect("the agent view plans");
        assert_eq!(
            leaf_view.entries(),
            agent_view.entries(),
            "a macOS-only leaf field changed the Linux mount view"
        );
        assert!(
            leaf_view
                .entries()
                .iter()
                .filter(|entry| entry.writable && entry.origin == view::MountOrigin::Grant)
                .all(|entry| !entry.executable),
            "discovery or runtime-service fields made a writable grant executable"
        );
        syscall::SyscallPolicy::for_config(leaf.network())
            .compile()
            .expect("the leaf filters compile from the network alone");
    }

    /// The workload retains the status writer, and the reaper reports view failures.
    #[test]
    fn the_workload_retains_the_status_writer_and_the_reaper_reports_failures() {
        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }
        assert_eq!(
            APPLY_FAILURE_BYTE, 3,
            "this crate's apply-failure byte value"
        );

        let directory = tempfile::tempdir().expect("tempdir");
        let granted = directory.path().join("granted.txt");
        std::fs::write(&granted, b"granted").expect("write granted");
        let builds = ContainmentConfig::new()
            .allow(&granted, Operation::Read, Scope::File)
            .expect("read grant");
        // A write protection outside every grant has no mountpoint in the view. The trigger relies on
        // `validate_config` accepting it; if validation refuses it, pick another materialize failure.
        let protected = directory.path().join("protected.txt");
        std::fs::write(&protected, b"protected").expect("write protected");
        let opened = std::fs::File::open(&protected).expect("open protected");
        let fails = builds
            .clone()
            .protect_write(&protected, &opened)
            .expect("write protection");

        for (label, config, expected_bytes, expected_status) in [
            ("view built", &builds, vec![REAPER_READY_BYTE, 42], 0),
            ("view failed", &fails, vec![APPLY_FAILURE_BYTE], 127),
        ] {
            let mut pipe = [-1; 2];
            // SAFETY: a plain pipe for this test's own status bytes.
            assert_eq!(
                unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
                0,
                "pipe2"
            );
            let [reader, writer] = pipe;

            // SAFETY: the child applies containment and exits; it never returns into
            // test-harness code.
            let child = unsafe { libc::fork() };
            assert_ne!(child, -1, "fork failed");

            if child == 0 {
                // SAFETY: closing the child's copy of the read end.
                unsafe { libc::close(reader) };
                let backend = NamespaceBackend::with_probe_result(true);
                if let Err(error) = backend.apply(config, None, Some(writer), None) {
                    eprintln!("apply failed: {error}");
                    // SAFETY: terminating the child.
                    unsafe { libc::_exit(50) };
                }
                write_confirm_byte(Some(writer), 42);
                // SAFETY: the workload exits at once.
                unsafe { libc::_exit(0) };
            }

            // SAFETY: closing the parent's copy of the write end, so the read below meets EOF.
            unsafe { libc::close(writer) };
            let mut received = Vec::new();
            {
                use std::io::Read as _;
                use std::os::fd::FromRawFd as _;
                // SAFETY: `reader` is this test's own read end, and the `File` takes ownership.
                let mut reader = unsafe { std::fs::File::from_raw_fd(reader) };
                reader
                    .read_to_end(&mut received)
                    .expect("read status bytes");
            }
            let mut status = 0;
            // SAFETY: waiting on this process's own child.
            unsafe { libc::waitpid(child, &mut status, 0) };
            assert!(
                libc::WIFEXITED(status),
                "{label}: the child must exit normally"
            );
            assert_eq!(
                libc::WEXITSTATUS(status),
                expected_status,
                "{label}: wrong exit status (50 = apply returned an error before the reaper ran)"
            );
            received.sort_unstable();
            assert_eq!(received, expected_bytes, "{label}: wrong status bytes");
        }
    }

    #[test]
    fn the_workload_retains_the_setup_writer_until_executable_launch() {
        if !the_host_can_build_a_view() {
            println!("skipping: this host cannot build a namespace mount view");
            return;
        }

        let mut pipe = [-1; 2];
        // SAFETY: a plain pipe for this test's own status byte.
        assert_eq!(
            unsafe { libc::pipe2(pipe.as_mut_ptr(), libc::O_CLOEXEC) },
            0,
            "pipe2"
        );
        let [reader, writer] = pipe;

        // SAFETY: the child applies containment. Only the contained workload returns.
        let child = unsafe { libc::fork() };
        assert_ne!(child, -1, "fork failed");

        if child == 0 {
            // SAFETY: closing the child's copy of the read end.
            unsafe { libc::close(reader) };
            let backend = NamespaceBackend::with_probe_result(true);
            if let Err(error) = backend.apply(&ContainmentConfig::new(), None, Some(writer), None) {
                eprintln!("apply failed: {error}");
                // SAFETY: terminating the child.
                unsafe { libc::_exit(50) };
            }
            // SAFETY: `F_GETFD` reads the inherited descriptor flags.
            let flags = unsafe { libc::fcntl(writer, libc::F_GETFD) };
            if flags == -1 || flags & libc::FD_CLOEXEC == 0 {
                // SAFETY: terminating the child after an invalid descriptor lifetime.
                unsafe { libc::_exit(70) };
            }
            write_confirm_byte(Some(writer), APPLY_FAILURE_BYTE);
            // SAFETY: the workload exits after reporting its simulated preparation failure.
            unsafe { libc::_exit(0) };
        }

        // SAFETY: closing the parent's copy of the write end.
        unsafe { libc::close(writer) };
        {
            use std::io::Read as _;
            use std::os::fd::FromRawFd as _;

            // SAFETY: `reader` is this test's own read end, and the `File` takes ownership.
            let mut reader = unsafe { std::fs::File::from_raw_fd(reader) };
            let mut received = Vec::new();
            reader
                .read_to_end(&mut received)
                .expect("read setup status");
            received.sort_unstable();
            assert_eq!(received, [APPLY_FAILURE_BYTE, REAPER_READY_BYTE]);
        }

        let mut status = 0;
        // SAFETY: waiting on this process's own child.
        unsafe { libc::waitpid(child, &mut status, 0) };
        assert!(libc::WIFEXITED(status), "the child must exit normally");
        assert_eq!(
            libc::WEXITSTATUS(status),
            0,
            "70 means the workload lost its close-on-exec setup writer"
        );
    }
}
