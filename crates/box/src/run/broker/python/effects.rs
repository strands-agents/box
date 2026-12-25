//! Filesystem effects of a Monty script: admission through policy, the reach floor, and the effect.

use std::io::{self, Read as _, Write as _};
use std::path::Path;
use std::sync::Arc;

use monty_types::{
    ExcType, ExtFunctionResult, MontyException, MontyFileHandle, MontyObject, MontyPath,
    OsFunctionCall, ResourceError, stat_result,
};
use policy::{FsResult, RenameDestination, ScriptPermit, ScriptPolicyInterceptor, ScriptRefusal};

use super::clock::{date_today, datetime_now, unix_seconds_now, urandom};
use crate::run::broker::held::{HeldPath, Unreached};
use crate::run::broker::reach::Reach;
use crate::run::telemetry::{DecisionRecorder, EffectiveDecision, ObservationCapture};

pub(super) struct MontyPep<'p> {
    pub(super) policy: ScriptPolicyInterceptor<'p>,
    pub(super) recorder: Arc<DecisionRecorder>,
    /// Scan entries this script may still examine, across all of its scans.
    pub(super) scan_budget: std::sync::atomic::AtomicUsize,
}

impl<'p> MontyPep<'p> {
    fn admit(&self, call: &OsFunctionCall) -> Result<ScriptPermit<'p>, ScriptRefusal> {
        self.policy.admit(call)
    }

    /// Admit a rename; what is bound at the destination is read only after the floor approves it.
    fn admit_rename(
        &self,
        call: &OsFunctionCall,
        reach: &Reach,
        dst_spelled: &str,
    ) -> Result<
        (
            std::path::PathBuf,
            std::path::PathBuf,
            ScriptPermit<'p>,
            RenameDestination,
        ),
        ScriptRefusal,
    > {
        let mut judged = RenameDestination::Unbound;
        let (source, destination, permit) = self.policy.admit_rename(call, |_| {
            judged = match reach.approve_mutation(&named_path(reach, dst_spelled), dst_spelled) {
                Ok(approved) => RenameDestination::bound_at(&approved),
                // The floor refuses this destination after admission, so nothing is read there.
                Err(_) => RenameDestination::Unbound,
            };
            judged
        })?;
        Ok((source, destination, permit, judged))
    }
}

/// Admit one suspension, perform it if permitted, and report the outcome.
pub(super) fn admit_and_perform(
    interceptor: &MontyPep<'_>,
    mut call: OsFunctionCall,
    reach: &Reach,
) -> Result<ExtFunctionResult, MontyException> {
    // Keep the script's spelling for error messages and reach checks.
    let spelled = call
        .fs_primary_path()
        .map(str::to_string)
        .unwrap_or_else(|| call.name().to_string());

    // One decision on a scan's root cannot bound the subtree it returns, so the box walks the tree
    // itself and admits each listing and each entry as the script's own `listdir` and `stat` would be.
    if let OsFunctionCall::Scan(args) = &call {
        return super::scan::serve(interceptor, args, reach);
    }

    // A rename authorizes two endpoints, so keep both authored spellings before rooting — each
    // refusal must name the endpoint the script actually wrote, not the box's derived path.
    let rename_spellings = if let OsFunctionCall::Rename(args) = &call {
        Some((args.src.as_str().to_string(), args.dst.as_str().to_string()))
    } else {
        None
    };

    // Monty has no working directory of its own. Resolve relative paths before admission.
    let authored = call.clone();
    root_paths(&mut call, reach);
    let subject = monty_decision_subject(&call, &interceptor.policy);

    // A rename does not classify in `admit` (its two identities are authorized separately). It is
    // admitted through `admit_rename`, then both endpoints are floored before the move runs.
    if let Some((src_spelled, dst_spelled)) = rename_spellings {
        return perform_rename(
            interceptor,
            &call,
            &authored,
            reach,
            &src_spelled,
            &dst_spelled,
        );
    }

    // A denial is re-spelled for the same reason the floor's refusals are: admission
    // judges the rooted path, so the adapter's own message names a path the script never wrote.
    let capture = ObservationCapture::begin();
    let admitted = interceptor.admit(&call);
    let determined = capture.last();
    let permit = match admitted {
        Ok(permit) => permit,
        Err(refusal) => {
            let legs: Vec<(&str, &str)> = call
                .fs_primary_path()
                .map(|rooted| (rooted, spelled.as_str()))
                .into_iter()
                .collect();
            let denial = respell(refusal, &interceptor.policy, &authored, &legs);
            if let Some(subject) = subject {
                interceptor.recorder.record(EffectiveDecision::gate_deny(
                    subject.action,
                    subject.resource,
                    "monty-policy",
                    denial.message().unwrap_or("the policy refused the effect"),
                    determined.as_ref(),
                ));
            }
            return Err(denial);
        }
    };

    if permit.path().is_none() {
        // No path, no filesystem effect: `os.urandom` is answered from the host's entropy, and a
        // clock read, which the VM answers itself under the default `OsPolicy`, from the system
        // clock in UTC; any other no-path call fails closed.
        let answer = match &call {
            OsFunctionCall::DateToday => MontyObject::date(date_today()),
            OsFunctionCall::DateTimeNow(zone) => MontyObject::datetime(datetime_now(zone.as_ref())),
            OsFunctionCall::Time(_) => MontyObject::float(unix_seconds_now()),
            OsFunctionCall::Urandom(args) => match urandom(args.size) {
                Ok(bytes) => bytes,
                Err(refused) => {
                    record(permit, FsResult::Failed);
                    return Err(refused);
                }
            },
            _ => {
                record(permit, FsResult::Failed);
                return Err(MontyException::new(
                    ExcType::RuntimeError,
                    Some(format!(
                        "{}: not supported by this box's Python (Monty)",
                        call.name()
                    )),
                ));
            }
        };
        record(permit, FsResult::Completed);
        return Ok(ExtFunctionResult::Return(answer));
    }

    // Check the script's path against its allowed roots before accessing the host file.
    let named = named_path(reach, &spelled);
    let approved = match if mutates_authority(&call) {
        reach.approve_mutation(&named, &spelled)
    } else {
        reach.approve(&named, &spelled)
    } {
        Ok(approved) => approved,
        Err(refused) => {
            if let Some(subject) = subject {
                interceptor
                    .recorder
                    .record(EffectiveDecision::enforcement_deny(
                        subject.action,
                        subject.resource,
                        "reach-floor",
                        refused.to_string(),
                    ));
            }
            // Refused by the floor, *after* policy allowed it — which is the point: policy
            // cannot widen this. A metadata read of a path the host cannot resolve is an answer
            // (docs/design/decisions.md#temporal-rules-are-enforced-against-recorded-history).
            record(
                permit,
                if refused.is_unresolved() && is_metadata_read(&call) {
                    FsResult::Completed
                } else {
                    FsResult::Failed
                },
            );
            return Err(MontyException::new(
                ExcType::PermissionError,
                Some(refused.to_string()),
            ));
        }
    };

    if let Some(subject) = subject {
        interceptor.recorder.record(EffectiveDecision::gate_permit(
            subject.action,
            subject.resource,
            "monty-policy",
            determined.as_ref(),
        ));
    }
    let (result, resume_with) = perform(&call, &approved);
    record(permit, result);
    Ok(resume_with)
}

fn mutates_authority(call: &OsFunctionCall) -> bool {
    match call {
        OsFunctionCall::ReadText(_)
        | OsFunctionCall::ReadBytes(_)
        | OsFunctionCall::Stat(_)
        | OsFunctionCall::Exists(_)
        | OsFunctionCall::IsFile(_)
        | OsFunctionCall::IsDir(_)
        | OsFunctionCall::IsSymlink(_)
        | OsFunctionCall::Iterdir(_)
        | OsFunctionCall::Resolve(_)
        | OsFunctionCall::Absolute(_)
        | OsFunctionCall::Scan(_) => false,
        OsFunctionCall::Open(args) => !matches!(args.mode, monty_types::FileMode::Read(_)),
        OsFunctionCall::WriteText(_)
        | OsFunctionCall::AppendText(_)
        | OsFunctionCall::WriteBytes(_)
        | OsFunctionCall::AppendBytes(_)
        | OsFunctionCall::WriteBytesAt(_)
        | OsFunctionCall::CreateExclusive(_)
        | OsFunctionCall::Mkdir(_)
        | OsFunctionCall::Unlink(_)
        | OsFunctionCall::Rmdir(_)
        | OsFunctionCall::Rename(_) => true,
        OsFunctionCall::Getenv(_)
        | OsFunctionCall::GetEnviron
        | OsFunctionCall::DateToday
        | OsFunctionCall::DateTimeNow(_)
        | OsFunctionCall::Urandom(_)
        | OsFunctionCall::Time(_)
        | OsFunctionCall::Sleep(_)
        | OsFunctionCall::SystemSleep(_)
        | OsFunctionCall::AsyncSleep(_)
        | OsFunctionCall::AsyncSystemSleep(_)
        | OsFunctionCall::Import(_)
        | OsFunctionCall::ImportStubs(_)
        | OsFunctionCall::GetTypeHints(_) => false,
    }
}

struct MontyDecisionSubject {
    action: &'static str,
    resource: String,
}

fn monty_decision_subject(
    call: &OsFunctionCall,
    interceptor: &ScriptPolicyInterceptor<'_>,
) -> Option<MontyDecisionSubject> {
    let subject = |path: &MontyPath, action| {
        Some(MontyDecisionSubject {
            action,
            resource: interceptor.reported(path.as_str()),
        })
    };
    match call {
        OsFunctionCall::ReadText(path)
        | OsFunctionCall::ReadBytes(path)
        | OsFunctionCall::Stat(path)
        | OsFunctionCall::Exists(path)
        | OsFunctionCall::IsFile(path)
        | OsFunctionCall::IsDir(path)
        | OsFunctionCall::IsSymlink(path)
        | OsFunctionCall::Iterdir(path)
        | OsFunctionCall::Resolve(path)
        | OsFunctionCall::Absolute(path) => subject(path, r#"Box::Action::"fs:read""#),
        OsFunctionCall::WriteText(args) | OsFunctionCall::AppendText(args) => {
            subject(&args.path, r#"Box::Action::"fs:write""#)
        }
        OsFunctionCall::WriteBytes(args) | OsFunctionCall::AppendBytes(args) => {
            subject(&args.path, r#"Box::Action::"fs:write""#)
        }
        OsFunctionCall::WriteBytesAt(args) => subject(&args.path, r#"Box::Action::"fs:write""#),
        OsFunctionCall::Open(args) => subject(
            &args.path,
            match args.mode {
                monty_types::FileMode::Read(_) => r#"Box::Action::"fs:read""#,
                _ => r#"Box::Action::"fs:write""#,
            },
        ),
        OsFunctionCall::Mkdir(args) if !args.parents => {
            subject(&args.path, r#"Box::Action::"fs:write""#)
        }
        OsFunctionCall::Unlink(path) | OsFunctionCall::Rmdir(path) => {
            subject(path, r#"Box::Action::"fs:delete""#)
        }
        OsFunctionCall::Rename(args) => subject(&args.dst, r#"Box::Action::"fs:move""#),
        OsFunctionCall::Mkdir(_)
        | OsFunctionCall::Scan(_)
        | OsFunctionCall::CreateExclusive(_)
        | OsFunctionCall::Import(_)
        | OsFunctionCall::ImportStubs(_)
        | OsFunctionCall::GetTypeHints(_)
        | OsFunctionCall::Getenv(_)
        | OsFunctionCall::GetEnviron
        | OsFunctionCall::DateToday
        | OsFunctionCall::DateTimeNow(_)
        | OsFunctionCall::Urandom(_)
        | OsFunctionCall::Time(_)
        | OsFunctionCall::Sleep(_)
        | OsFunctionCall::SystemSleep(_)
        | OsFunctionCall::AsyncSleep(_)
        | OsFunctionCall::AsyncSystemSleep(_) => None,
    }
}

/// Report a refusal in the spelling the caller used, not the path the box derived.
fn respell(
    refusal: ScriptRefusal,
    interceptor: &ScriptPolicyInterceptor<'_>,
    authored: &OsFunctionCall,
    legs: &[(&str, &str)],
) -> MontyException {
    match refusal {
        ScriptRefusal::Denied(decision) => {
            let spelled = legs
                .iter()
                .find(|(rooted, _)| interceptor.reported(rooted) == decision.resource())
                .or(legs.first())
                .map_or_else(
                    || decision.resource().to_string(),
                    |(_, spelled)| (*spelled).to_string(),
                );
            MontyException::new(
                ExcType::PermissionError,
                Some(decision.naming(spelled).to_string()),
            )
        }
        ScriptRefusal::Unsupported(_) => authored.on_no_handler(),
    }
}

/// Resolve an authored path in the interpreter namespace before translating the home mount.
fn named_path(reach: &Reach, spelled: &str) -> std::path::PathBuf {
    let absolute = reach.absolute(spelled);
    strands_shell::vfs::normalize(absolute.to_str().expect("UTF-8 interpreter path")).into()
}

/// Give policy the startup identity for each named path in the call.
fn root_paths(call: &mut OsFunctionCall, reach: &Reach) {
    let rooted = |path: &MontyPath| {
        let named = named_path(reach, path.as_str());
        MontyPath::new(reach.host_identity(&named).to_string_lossy().into_owned())
    };
    match call {
        OsFunctionCall::Exists(path)
        | OsFunctionCall::IsFile(path)
        | OsFunctionCall::IsDir(path)
        | OsFunctionCall::IsSymlink(path)
        | OsFunctionCall::ReadText(path)
        | OsFunctionCall::ReadBytes(path)
        | OsFunctionCall::Stat(path)
        | OsFunctionCall::Iterdir(path)
        | OsFunctionCall::Resolve(path)
        | OsFunctionCall::Absolute(path)
        | OsFunctionCall::Unlink(path)
        | OsFunctionCall::Rmdir(path) => *path = rooted(path),
        OsFunctionCall::WriteText(args) | OsFunctionCall::AppendText(args) => {
            args.path = rooted(&args.path);
        }
        OsFunctionCall::WriteBytes(args) | OsFunctionCall::AppendBytes(args) => {
            args.path = rooted(&args.path);
        }
        OsFunctionCall::WriteBytesAt(args) => args.path = rooted(&args.path),
        OsFunctionCall::Open(args) => args.path = rooted(&args.path),
        OsFunctionCall::CreateExclusive(args) => args.path = rooted(&args.path),
        OsFunctionCall::Mkdir(args) => args.path = rooted(&args.path),
        OsFunctionCall::Scan(args) => args.path = rooted(&args.path),
        // Both endpoints, because both are judged and both are acted on.
        OsFunctionCall::Rename(args) => {
            args.src = rooted(&args.src);
            args.dst = rooted(&args.dst);
        }
        // No path to root. An environment read and a host module are refused at admission, and a
        // clock read, entropy, and a sleep touch no file.
        OsFunctionCall::Import(_)
        | OsFunctionCall::ImportStubs(_)
        | OsFunctionCall::GetTypeHints(_)
        | OsFunctionCall::Getenv(_)
        | OsFunctionCall::GetEnviron
        | OsFunctionCall::DateToday
        | OsFunctionCall::DateTimeNow(_)
        | OsFunctionCall::Urandom(_)
        | OsFunctionCall::Time(_)
        | OsFunctionCall::Sleep(_)
        | OsFunctionCall::SystemSleep(_)
        | OsFunctionCall::AsyncSleep(_)
        | OsFunctionCall::AsyncSystemSleep(_) => {}
    }
}

/// Perform one admitted effect against the resolved path, following no symbolic link in it.
fn perform(call: &OsFunctionCall, path: &Path) -> (FsResult, ExtFunctionResult) {
    let held = match HeldPath::reach(path) {
        Ok(held) => held,
        // A predicate answers false for a path it cannot reach, as `os.path.exists` does.
        Err(unreached) if is_predicate(call) => {
            return (
                answered(&unreached),
                ExtFunctionResult::Return(MontyObject::bool(false)),
            );
        }
        Err(unreached) if matches!(call, OsFunctionCall::Stat(_)) => {
            return (
                answered(&unreached),
                io_exception(&unreached.into_error()).into(),
            );
        }
        Err(unreached) => {
            return (
                FsResult::Failed,
                io_exception(&unreached.into_error()).into(),
            );
        }
    };
    let is_kind = |kind: libc::mode_t| {
        held.stat()
            .is_ok_and(|metadata| metadata.st_mode & libc::S_IFMT == kind)
    };
    // Approval admits no symbolic link at the leaf, so one found here was swapped in afterwards.
    let leaf_answered = || {
        if is_kind(libc::S_IFLNK) {
            FsResult::Failed
        } else {
            FsResult::Completed
        }
    };
    match call {
        OsFunctionCall::ReadText(_) => match read(&held) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => (
                    FsResult::Completed,
                    ExtFunctionResult::Return(MontyObject::string(text)),
                ),
                Err(_) => (
                    FsResult::Failed,
                    io_exception(&io::Error::new(
                        io::ErrorKind::InvalidData,
                        "stream did not contain valid UTF-8",
                    ))
                    .into(),
                ),
            },
            Err(exception) => (FsResult::Failed, exception.into()),
        },
        OsFunctionCall::WriteText(args) => put(&held, WRITE_FLAGS, args.data.as_bytes()),
        // `open()` returns a handle, which is a *value*: path, mode, position. The
        // interpreter's file methods suspend again for each read or write, so handing one
        OsFunctionCall::Open(args) => {
            // The open-time effect is the host's: `"w"` empties the file, `"w"` and `"a"` create a
            // missing one, and a read of a missing file raises here, as in CPython.
            let opened = if args.mode.truncate() {
                held.open(libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC)
                    .map(drop)
            } else if args.mode.create() {
                held.open(libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT)
                    .map(drop)
            } else {
                held.stat().map(drop)
            };
            match opened {
                Ok(()) => (
                    FsResult::DescriptorIssued,
                    ExtFunctionResult::Return(MontyObject::file_handle(MontyFileHandle {
                        path: args.path.as_str().to_string(),
                        mode: args.mode,
                        position: 0,
                    })),
                ),
                Err(error) if args.mode.create() => (FsResult::Failed, io_exception(&error).into()),
                Err(_) => (
                    FsResult::Failed,
                    io_exception(&io::Error::new(
                        io::ErrorKind::NotFound,
                        format!("{}: no such file or directory", args.path.as_str()),
                    ))
                    .into(),
                ),
            }
        }
        OsFunctionCall::Exists(_) => (
            leaf_answered(),
            ExtFunctionResult::Return(MontyObject::bool(held.stat().is_ok())),
        ),
        OsFunctionCall::IsFile(_) => (
            leaf_answered(),
            ExtFunctionResult::Return(MontyObject::bool(is_kind(libc::S_IFREG))),
        ),
        OsFunctionCall::IsDir(_) => (
            leaf_answered(),
            ExtFunctionResult::Return(MontyObject::bool(is_kind(libc::S_IFDIR))),
        ),
        // `create_dir`, never `create_dir_all`: the recursive form would create ancestors
        // policy never judged. The adapter refuses `Mkdir { parents: true }` for the same
        OsFunctionCall::Mkdir(_) => match held.create_directory() {
            Ok(()) => (
                FsResult::Completed,
                ExtFunctionResult::Return(MontyObject::none()),
            ),
            Err(error) => (FsResult::Failed, io_exception(&error).into()),
        },
        OsFunctionCall::Unlink(_) => match held.remove_file() {
            Ok(()) => (
                FsResult::Completed,
                ExtFunctionResult::Return(MontyObject::none()),
            ),
            Err(error) => (FsResult::Failed, io_exception(&error).into()),
        },
        OsFunctionCall::Rmdir(_) => match held.remove_directory() {
            Ok(()) => (
                FsResult::Completed,
                ExtFunctionResult::Return(MontyObject::none()),
            ),
            Err(error) => (FsResult::Failed, io_exception(&error).into()),
        },
        OsFunctionCall::ReadBytes(_) => match read(&held) {
            Ok(bytes) => (
                FsResult::Completed,
                ExtFunctionResult::Return(MontyObject::bytes(bytes)),
            ),
            Err(exception) => (FsResult::Failed, exception.into()),
        },
        OsFunctionCall::WriteBytes(args) => put(&held, WRITE_FLAGS, &args.data),
        OsFunctionCall::WriteBytesAt(args) => put_at(&held, args.offset, &args.data),
        OsFunctionCall::AppendText(args) => put(&held, APPEND_FLAGS, args.data.as_bytes()),
        OsFunctionCall::AppendBytes(args) => put(&held, APPEND_FLAGS, &args.data),
        // Enumeration returns entry NAMES only — never a resolved host path.
        OsFunctionCall::Iterdir(_) => match held.entry_names() {
            Ok(names) => (
                FsResult::Completed,
                ExtFunctionResult::Return(MontyObject::list(
                    names
                        .into_iter()
                        .map(MontyObject::string)
                        .collect::<Vec<_>>(),
                )),
            ),
            Err(error) => (FsResult::Failed, io_exception(&error).into()),
        },
        // The leaf's own metadata, so this answers the question about the link itself. A missing
        // path is not a symlink, matching `os.path.islink`.
        OsFunctionCall::IsSymlink(_) => (
            leaf_answered(),
            ExtFunctionResult::Return(MontyObject::bool(is_kind(libc::S_IFLNK))),
        ),
        // `Stat` returns the fields the Shell's `FileStat` carries, and **normalizes**
        // `uid`/`gid`/`nlink` to a fixed value so no host identity leaks.
        OsFunctionCall::Stat(_) => match held.stat() {
            Ok(metadata) => (
                leaf_answered(),
                ExtFunctionResult::Return(normalized_stat(&metadata)),
            ),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::NotFound | io::ErrorKind::PermissionDenied
                ) =>
            {
                (FsResult::Completed, io_exception(&error).into())
            }
            Err(error) => (FsResult::Failed, io_exception(&error).into()),
        },
        _ => (
            FsResult::Failed,
            MontyException::new(
                ExcType::RuntimeError,
                Some(format!(
                    "{}: not supported by this box's Python (Monty)",
                    call.name()
                )),
            )
            .into(),
        ),
    }
}

/// The outcome of a metadata read that did not reach its parent
/// (docs/design/decisions.md#temporal-rules-are-enforced-against-recorded-history).
fn answered(unreached: &Unreached) -> FsResult {
    match unreached {
        Unreached::Answered(_) => FsResult::Completed,
        Unreached::Refused(_) => FsResult::Failed,
    }
}

fn is_metadata_read(call: &OsFunctionCall) -> bool {
    is_predicate(call) || matches!(call, OsFunctionCall::Stat(_))
}

fn is_predicate(call: &OsFunctionCall) -> bool {
    matches!(
        call,
        OsFunctionCall::Exists(_)
            | OsFunctionCall::IsFile(_)
            | OsFunctionCall::IsDir(_)
            | OsFunctionCall::IsSymlink(_)
    )
}

/// A `stat_result` from the leaf's metadata, with `uid`/`gid`/`nlink` fixed.
#[allow(clippy::unnecessary_cast)]
fn normalized_stat(metadata: &libc::stat) -> MontyObject {
    const NORMALIZED_UID: i64 = 0;
    const NORMALIZED_GID: i64 = 0;
    const NORMALIZED_NLINK: i64 = 1;
    let seconds = |secs: i64, nanos: i64| secs as f64 + nanos as f64 / 1_000_000_000.0;
    stat_result(
        metadata.st_mode as i64,
        metadata.st_ino as i64,
        metadata.st_dev as i64,
        NORMALIZED_NLINK,
        NORMALIZED_UID,
        NORMALIZED_GID,
        metadata.st_size as i64,
        seconds(metadata.st_atime as i64, metadata.st_atime_nsec as i64),
        seconds(metadata.st_mtime as i64, metadata.st_mtime_nsec as i64),
        seconds(metadata.st_ctime as i64, metadata.st_ctime_nsec as i64),
    )
}

/// How a write opens the leaf: create it if absent and truncate it, as CPython `"w"`/`"wb"` do.
const WRITE_FLAGS: libc::c_int = libc::O_WRONLY | libc::O_CREAT | libc::O_TRUNC;

/// How an append opens the leaf: `O_APPEND` and never truncating, with `O_CREAT` to make a
/// missing file, as CPython `"a"` and `"ab"` do.
const APPEND_FLAGS: libc::c_int = libc::O_WRONLY | libc::O_APPEND | libc::O_CREAT;

/// The held file's bytes, or `MemoryError` for a file larger than one script allocation.
///
/// The supervisor allocates these bytes outside the interpreter's tracker, so the size is checked
/// before the read and the read stops one byte past the limit.
fn read(held: &HeldPath) -> Result<Vec<u8>, MontyException> {
    read_within(held, super::SCRIPT_MAX_ALLOCATION)
}

/// The held file's bytes, or `MemoryError` for a file larger than `limit` bytes.
fn read_within(held: &HeldPath, limit: usize) -> Result<Vec<u8>, MontyException> {
    let too_large = |used: u64| {
        let used = usize::try_from(used).unwrap_or(usize::MAX);
        MontyException::new(
            ExcType::MemoryError,
            Some(ResourceError::Memory { limit, used }.to_string()),
        )
    };
    let file = held
        .open(libc::O_RDONLY)
        .map_err(|error| io_exception(&error))?;
    let size = file.metadata().map_err(|error| io_exception(&error))?.len();
    if size > limit as u64 {
        return Err(too_large(size));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(size).unwrap_or(limit));
    file.take((limit as u64).saturating_add(1))
        .read_to_end(&mut bytes)
        .map_err(|error| io_exception(&error))?;
    if bytes.len() > limit {
        return Err(too_large(bytes.len() as u64));
    }
    Ok(bytes)
}

pub(super) fn io_exception(error: &io::Error) -> MontyException {
    MontyException::new(ExcType::OSError, Some(error.to_string()))
}

/// Record a permit's outcome, warning to stderr if the durable write was not confirmed.
fn record(permit: ScriptPermit<'_>, result: FsResult) {
    if permit.record(result).is_err() {
        ::diagnostics::diag!(P0301, "policy outcome recording was not confirmed");
    }
}

/// Open the leaf with `flags` and write all of `data`, and say how the write ended.
///
/// **A failure to open is `Failed`, and a failure after the open is `Indeterminate`.** EISDIR,
/// ENOENT and EACCES fail at the open, so nothing happened, and the Shell records the same
/// failure as an `::error`. A rule keyed on the event kind must read both doors alike, because
/// the workload picks the door. Once the descriptor is issued, `O_TRUNC` has emptied the file or
/// `O_APPEND` may have taken part of `data`, so a failed `write_all` left it in an unknown state.
/// Every write and append goes through here, so this is the one place the rule is written. The
/// success value is the byte length of `data`, which is what each of the four calls returns.
fn put(held: &HeldPath, flags: libc::c_int, data: &[u8]) -> (FsResult, ExtFunctionResult) {
    let mut file = match held.open(flags) {
        Ok(file) => file,
        Err(error) => return (FsResult::Failed, io_exception(&error).into()),
    };
    match file.write_all(data) {
        Ok(()) => (
            FsResult::Completed,
            ExtFunctionResult::Return(MontyObject::int(data.len().try_into().unwrap_or(i64::MAX))),
        ),
        Err(error) => (FsResult::Indeterminate, io_exception(&error).into()),
    }
}

/// Overwrite `data` at `offset` in the existing leaf, as a binary file handle's write does.
///
/// **No create, no truncate, and no gap.** The handle's `open` already created or emptied the
/// file, so a missing leaf is a failure, and an offset past the end is refused before any byte
/// is written, so one sandbox byte cannot grow a host file by the whole offset. Outcomes follow
/// [`put`]: a refusal before writing is `Failed`, and a failed write is `Indeterminate`.
fn put_at(held: &HeldPath, offset: u64, data: &[u8]) -> (FsResult, ExtFunctionResult) {
    use std::os::unix::fs::FileExt as _;

    let file = match held.open(libc::O_WRONLY) {
        Ok(file) => file,
        Err(error) => return (FsResult::Failed, io_exception(&error).into()),
    };
    match file.metadata() {
        Ok(metadata) if offset <= metadata.len() => {}
        Ok(_) => {
            return (
                FsResult::Failed,
                io_exception(&io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "writing past the end of a file is not supported",
                ))
                .into(),
            );
        }
        Err(error) => return (FsResult::Failed, io_exception(&error).into()),
    }
    match file.write_all_at(data, offset) {
        Ok(()) => (
            FsResult::Completed,
            ExtFunctionResult::Return(MontyObject::int(data.len().try_into().unwrap_or(i64::MAX))),
        ),
        Err(error) => (FsResult::Indeterminate, io_exception(&error).into()),
    }
}

/// Admit and perform a rename, whose two endpoints are authorized and floored separately.
///
/// `Rename` does not classify in `admit` (its two identities need separate decisions), so it is
/// admitted through `admit_rename`, which decides both under `fs:move` and a bound destination
/// under `fs:delete`. Both endpoints are then floored on their canonical identity by
/// `Reach::approve` before the move runs, so neither the source nor the destination can resolve
/// outside the box's reachable set.
fn perform_rename(
    interceptor: &MontyPep<'_>,
    call: &OsFunctionCall,
    authored: &OsFunctionCall,
    reach: &Reach,
    src_spelled: &str,
    dst_spelled: &str,
) -> Result<ExtFunctionResult, MontyException> {
    let subject = monty_decision_subject(call, &interceptor.policy);
    let capture = ObservationCapture::begin();
    let admitted = interceptor.admit_rename(call, reach, dst_spelled);
    let determined = capture.last();
    let (source, destination, permit, judged_destination) = match admitted {
        Ok(admitted) => admitted,
        Err(refusal) => {
            let legs = match call {
                OsFunctionCall::Rename(args) => vec![
                    (args.src.as_str(), src_spelled),
                    (args.dst.as_str(), dst_spelled),
                ],
                _ => Vec::new(),
            };
            let denial = respell(refusal, &interceptor.policy, authored, &legs);
            if let Some(subject) = subject {
                interceptor.recorder.record(EffectiveDecision::gate_deny(
                    subject.action,
                    subject.resource,
                    "monty-policy",
                    denial.message().unwrap_or("the policy refused the effect"),
                    determined.as_ref(),
                ));
            }
            return Err(denial);
        }
    };

    let approved_src = match reach.approve_mutation(&named_path(reach, src_spelled), src_spelled) {
        Ok(approved) => approved,
        Err(refused) => {
            interceptor
                .recorder
                .record(EffectiveDecision::enforcement_deny(
                    r#"Box::Action::"fs:move""#,
                    interceptor
                        .policy
                        .reported(source.to_string_lossy().as_ref()),
                    "reach-floor",
                    refused.to_string(),
                ));
            record(permit, FsResult::Failed);
            return Err(MontyException::new(
                ExcType::PermissionError,
                Some(refused.to_string()),
            ));
        }
    };
    let approved_dst = match reach.approve_mutation(&named_path(reach, dst_spelled), dst_spelled) {
        Ok(approved) => approved,
        Err(refused) => {
            interceptor
                .recorder
                .record(EffectiveDecision::enforcement_deny(
                    r#"Box::Action::"fs:move""#,
                    interceptor
                        .policy
                        .reported(destination.to_string_lossy().as_ref()),
                    "reach-floor",
                    refused.to_string(),
                ));
            record(permit, FsResult::Failed);
            return Err(MontyException::new(
                ExcType::PermissionError,
                Some(refused.to_string()),
            ));
        }
    };

    let (result, resume_with) =
        match rename_approved(&approved_src, &approved_dst, judged_destination) {
            Ok(()) => (
                FsResult::Completed,
                ExtFunctionResult::Return(MontyObject::none()),
            ),
            Err(error)
                if error.kind() == io::ErrorKind::AlreadyExists
                    && judged_destination == RenameDestination::Unbound =>
            {
                interceptor
                    .recorder
                    .record(EffectiveDecision::enforcement_deny(
                        r#"Box::Action::"fs:move""#,
                        interceptor
                            .policy
                            .reported(destination.to_string_lossy().as_ref()),
                        "admission-window",
                        STALE_DESTINATION,
                    ));
                record(permit, FsResult::Failed);
                return Err(MontyException::new(
                    ExcType::PermissionError,
                    Some(format!("{dst_spelled}: {STALE_DESTINATION}")),
                ));
            }
            Err(error) => (FsResult::Failed, io_exception(&error).into()),
        };
    if let Some(subject) = subject {
        interceptor.recorder.record(EffectiveDecision::gate_permit(
            subject.action,
            subject.resource,
            "monty-policy",
            determined.as_ref(),
        ));
    }
    record(permit, result);
    Ok(resume_with)
}

const STALE_DESTINATION: &str = "filesystem identity changed during effect admission";

/// Move one approved path without replacing a destination admission read as unbound.
fn rename_approved(source: &Path, destination: &Path, judged: RenameDestination) -> io::Result<()> {
    let source = HeldPath::of(source)?;
    let destination = HeldPath::of(destination)?;
    match judged {
        RenameDestination::Unbound => source.rename_to_new(&destination),
        RenameDestination::File | RenameDestination::Directory => source.rename_to(&destination),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use monty_types::unstable::{self, MontyNode};

    /// The node a result returned, or the result itself.
    fn returned(result: ExtFunctionResult) -> Result<MontyNode, ExtFunctionResult> {
        match result {
            ExtFunctionResult::Return(value) => Ok(unstable::root_node(&value).clone()),
            other => Err(other),
        }
    }

    use std::path::PathBuf;

    use monty_types::{
        GetenvArgs, MkdirCallArgs, PathBytesDataArgs, PathStringDataArgs, RenameCallArgs,
        WriteBytesAtArgs,
    };
    use policy::{Decision, DecisionObserver, GovernedBox, Policy, PolicyEngine, Principal};

    use crate::run::telemetry::{EffectiveRule, EffectiveVerdict, PolicyDecisionObserver};
    use crate::test_support::open_policy;

    use crate::run::broker::python::tests::{fixture, permissive};

    /// The canonical box home of a fixture.
    fn home(root: &tempfile::TempDir) -> PathBuf {
        root.path()
            .canonicalize()
            .expect("the root resolves")
            .join("home")
    }

    #[test]
    fn monty_uses_the_recorded_home_for_relative_and_absolute_names() {
        let temporary = tempfile::tempdir().unwrap();
        let root = temporary.path().canonicalize().unwrap();
        let home = root.join("actual");
        let visible = root.join("visible");
        std::fs::create_dir(&home).unwrap();
        std::os::unix::fs::symlink(&home, &visible).unwrap();
        std::fs::write(home.join("notes"), "sample").unwrap();
        let reach = Reach::over(&visible, Some(&home), None).unwrap();
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("fixture.dw"),
            text: r#"permit(principal, action == Box::Action::"fs:read", resource)
                     when { context.input.path == "~/notes" };
                     permit(principal, action == Box::Action::"fs:move", resource)
                     when { context.input.path == "~/notes" || context.input.path == "~/archive" };"#
                .into(),
        }]);
        let mut pep = interceptor(&policy);
        pep.policy = pep.policy.reporting_under(&home);
        for path in [
            PathBuf::from("notes"),
            visible.join("notes"),
            home.join("notes"),
        ] {
            let call = OsFunctionCall::ReadText(MontyPath::new(path.to_str().unwrap().to_owned()));
            let value = admit_and_perform(&pep, call, &reach).expect("the policy permits notes");
            assert!(matches!(returned(value), Ok(MontyNode::String(text)) if text == "sample"));
        }

        let rename = OsFunctionCall::Rename(RenameCallArgs {
            src: MontyPath::new("notes".to_owned()),
            dst: MontyPath::new(visible.join("archive").to_str().unwrap().to_owned()),
        });
        let value = admit_and_perform(&pep, rename, &reach).expect("the policy permits the move");
        assert!(matches!(returned(value), Ok(MontyNode::None)));
        assert!(!home.join("notes").exists());
        assert_eq!(
            std::fs::read_to_string(home.join("archive")).unwrap(),
            "sample"
        );
    }

    /// A relative spelling means the same file it means in the Shell.
    #[test]
    fn every_relative_path_is_rooted_at_the_box_home() {
        let (root, reach) = fixture();
        let home = home(&root);

        let mut read = OsFunctionCall::ReadText(MontyPath::new("notes.txt".to_string()));
        root_paths(&mut read, &reach);
        assert_eq!(
            read.fs_primary_path(),
            Some(home.join("notes.txt").to_str().expect("UTF-8")),
            "a bare name must resolve against the working directory"
        );

        let mut write = OsFunctionCall::WriteText(PathStringDataArgs {
            path: MontyPath::new("out.txt".to_string()),
            data: "x".to_string(),
        });
        root_paths(&mut write, &reach);
        assert_eq!(
            write.fs_primary_path(),
            Some(home.join("out.txt").to_str().expect("UTF-8"))
        );

        let mut positional = write_bytes_at("out.bin", 0, b"x");
        root_paths(&mut positional, &reach);
        assert_eq!(
            positional.fs_primary_path(),
            Some(home.join("out.bin").to_str().expect("UTF-8"))
        );

        // Both endpoints, because both are judged and both are acted on.
        let mut rename = OsFunctionCall::Rename(RenameCallArgs {
            src: MontyPath::new("before".to_string()),
            dst: MontyPath::new("after".to_string()),
        });
        root_paths(&mut rename, &reach);
        let OsFunctionCall::Rename(args) = &rename else {
            unreachable!("the variant is unchanged");
        };
        assert_eq!(args.src.as_str(), home.join("before").to_str().unwrap());
        assert_eq!(args.dst.as_str(), home.join("after").to_str().unwrap());

        // An absolute spelling already names what it means, mount point included.
        let mut mounted =
            OsFunctionCall::ReadText(MontyPath::new("/workspace/main.rs".to_string()));
        root_paths(&mut mounted, &reach);
        assert_eq!(mounted.fs_primary_path(), Some("/workspace/main.rs"));

        // No path to root, and nothing to rewrite.
        let mut env = OsFunctionCall::Getenv(GetenvArgs {
            key: "HOME".to_string(),
            default: MontyObject::none(),
        });
        root_paths(&mut env, &reach);
        assert!(matches!(env, OsFunctionCall::Getenv(_)));
    }

    /// End to end, the rooted relative path is what the effect reads.
    #[test]
    fn a_relative_read_inside_the_home_is_performed() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("notes.txt"), "hello").expect("a file in the home");
        let policy = permissive();
        let interceptor = interceptor(&policy);

        let result = admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new("notes.txt".to_string())),
            &reach,
        )
        .expect("a permitted read inside the home is performed");

        match returned(result) {
            Ok(MontyNode::String(text)) => assert_eq!(text, "hello"),
            other => panic!("a permitted read must return the file's text: {other:?}"),
        }
    }

    /// The floor refuses a non-canonical spelling **after** policy allowed it.
    #[cfg(unix)]
    #[test]
    fn a_symlink_out_of_the_home_is_refused_in_the_callers_spelling() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::write(resolved.join("outside.pem"), "s").expect("a file outside the set");
        std::os::unix::fs::symlink(resolved.join("outside.pem"), home(&root).join("link"))
            .expect("a link out of the home");
        let policy = permissive();
        let recorder = DecisionRecorder::discarding();
        let interceptor = MontyPep {
            policy: ScriptPolicyInterceptor::new(
                &policy,
                Principal::agent(),
                GovernedBox::assigned("codex"),
            ),
            recorder: Arc::clone(&recorder),
            scan_budget: super::super::scan::MAX_SCAN_ENTRIES.into(),
        };

        let refusal = admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new("link".to_string())),
            &reach,
        )
        .expect_err("a link out of the reachable set is not the identity policy judged");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        let message = refusal.message().unwrap_or_default().to_string();
        assert!(
            message.starts_with("link: "),
            "the refusal must name the spelling the script used: {message}"
        );
        assert!(
            message.contains("not the identity policy judged"),
            "the refusal must come from canonicity, or a missing rooting step would read the \
             same: {message}"
        );
        assert!(
            !message.contains("outside.pem"),
            "the path behind the link must not leak into the refusal: {message}"
        );
        let recorded = recorder.recorded();
        let [decision] = recorded.as_slice() else {
            panic!("the Monty PEP must submit exactly one effective decision");
        };
        let (action, resource, rule, verdict, reason) = decision.parts();
        assert_eq!(action, r#"Box::Action::"fs:read""#);
        assert!(resource.ends_with("/home/link"), "{resource}");
        assert_eq!(
            rule,
            &crate::run::telemetry::EffectiveRule::Enforcement("reach-floor")
        );
        assert_eq!(verdict, crate::run::telemetry::EffectiveVerdict::Deny);
        assert!(reason.is_some_and(|reason| reason.contains("not the identity policy judged")));
    }

    /// A link between two paths *inside* the home cannot launder a path-scoped rule.
    #[cfg(unix)]
    #[test]
    fn an_intra_home_symlink_cannot_launder_a_scoped_read() {
        let (root, reach) = fixture();
        let home = home(&root);
        std::fs::create_dir(home.join("public")).expect("the public directory");
        std::fs::create_dir(home.join("private")).expect("the private directory");
        std::fs::write(home.join("private/secret"), "s").expect("the secret");
        std::os::unix::fs::symlink(home.join("private/secret"), home.join("public/alias"))
            .expect("a link from public to private");
        let policy = permissive();
        let interceptor = interceptor(&policy);

        let spelled = home.join("public/alias").display().to_string();
        let refusal = admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new(spelled.clone())),
            &reach,
        )
        .expect_err("a public spelling of a private file is not the identity policy judged");

        let message = refusal.message().unwrap_or_default().to_string();
        assert!(
            message.starts_with(&format!("{spelled}: ")),
            "the refusal names the spelling the script used: {message}"
        );
        assert!(
            message.contains("not the identity policy judged"),
            "the refusal must come from canonicity: nothing else sees this link, because both \
             ends are inside the reachable set: {message}"
        );
        assert!(
            !message.contains("secret"),
            "the private path must not leak into the refusal: {message}"
        );
    }

    /// A path with a link in it gets one refusal, whether or not the link's target exists.
    #[test]
    fn a_refusal_through_a_link_is_the_same_for_a_missing_target() {
        let refusals = |target_exists: bool| {
            let (root, reach) = fixture();
            let home = home(&root);
            let outside = root.path().canonicalize().expect("the root resolves");
            if target_exists {
                for folder in [home.join("folder"), outside.join("folder")] {
                    std::fs::create_dir(&folder).expect("a target folder");
                    std::fs::write(folder.join("file"), "x").expect("a target file");
                }
            }
            for (target, link) in [
                (PathBuf::from("folder"), "inside"),
                (home.join("folder"), "absolute"),
                (outside.join("folder"), "outside"),
                (PathBuf::from("inside"), "chain"),
            ] {
                std::os::unix::fs::symlink(target, home.join(link)).expect("a link");
            }
            let policy = permissive();
            let interceptor = interceptor(&policy);
            let mut refusals = Vec::new();
            for link in ["inside", "absolute", "outside", "chain"] {
                for path in [link.to_string(), format!("{link}/file")] {
                    let named = || MontyPath::new(path.clone());
                    for call in [
                        OsFunctionCall::ReadText(named()),
                        OsFunctionCall::Iterdir(named()),
                        OsFunctionCall::Exists(named()),
                        OsFunctionCall::IsSymlink(named()),
                        OsFunctionCall::Stat(named()),
                        OsFunctionCall::Unlink(named()),
                        OsFunctionCall::WriteText(PathStringDataArgs {
                            path: named(),
                            data: "y".to_string(),
                        }),
                    ] {
                        let refusal = admit_and_perform(&interceptor, call, &reach)
                            .expect_err("a path with a link in it is refused");
                        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
                        assert_eq!(
                            refusal.message().unwrap_or_default(),
                            format!(
                                "{path}: resolves to a different path, so it is not the identity \
                                 policy judged"
                            ),
                            "target exists: {target_exists}"
                        );
                        refusals.push(refusal.message().map(str::to_string));
                    }
                }
            }
            refusals
        };
        assert_eq!(refusals(true), refusals(false));
    }

    /// **A dangling symlink inside the home cannot be written through.**
    ///
    /// `box/AGENTS.md` names this one of two escapes pinned by a test that must not be deleted.
    #[cfg(unix)]
    #[test]
    fn a_dangling_symlink_cannot_be_written_through() {
        let (root, reach) = fixture();
        let home = home(&root);
        let resolved = root.path().canonicalize().expect("the root resolves");

        // Outside every reachable root, and absent — so the link dangles.
        let target = resolved.join("OPERATOR_OWNED.txt");
        assert!(!target.exists(), "the fixture target must start absent");
        std::os::unix::fs::symlink(&target, home.join("escape.txt"))
            .expect("plant the dangling link inside the home");

        let policy = permissive();
        let interceptor = interceptor(&policy);

        let spelled = home.join("escape.txt").display().to_string();
        let refusal = admit_and_perform(
            &interceptor,
            OsFunctionCall::WriteText(PathStringDataArgs {
                path: MontyPath::new(spelled.clone()),
                data: "PWNED".to_string(),
            }),
            &reach,
        )
        .expect_err("a write through a dangling link must not be performed");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        let message = refusal.message().unwrap_or_default().to_string();
        assert!(
            message.starts_with(&format!("{spelled}: ")),
            "the refusal names the spelling the script used: {message}"
        );
        assert!(
            !target.exists(),
            "SANDBOX ESCAPE: the box wrote outside every reachable root through a dangling \
             link — {} now exists",
            target.display()
        );
    }

    /// The floor is beneath policy, and a path outside every root is refused whatever policy says.
    #[test]
    fn a_path_outside_every_reachable_root_is_refused() {
        let (_root, reach) = fixture();
        let policy = permissive();
        let interceptor = interceptor(&policy);

        let refusal = admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new("/etc/passwd".to_string())),
            &reach,
        )
        .expect_err("no permit may open a path outside the box home and every declared bind");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert!(
            refusal
                .message()
                .unwrap_or_default()
                .starts_with("/etc/passwd: "),
            "the refusal names the caller's spelling: {refusal:?}"
        );
    }

    /// PolicyEngine decides first, and its refusal names the caller's spelling too.
    #[test]
    fn a_denied_effect_is_refused_by_policy_in_the_callers_spelling() {
        let (root, reach) = fixture();
        let home = home(&root);
        std::fs::write(home.join("notes.txt"), "hello").expect("a file in the home");
        let policy = open_policy(Vec::<Policy>::new());
        let interceptor = interceptor(&policy);

        for spelling in ["notes.txt", "./notes.txt", "sub/../notes.txt"] {
            let refusal = admit_and_perform(
                &interceptor,
                OsFunctionCall::ReadText(MontyPath::new(spelling.to_string())),
                &reach,
            )
            .expect_err("absent policy is default-deny, and a reachable path does not change that");

            let message = refusal.message().unwrap_or_default().to_string();
            assert!(
                message.starts_with(&format!(
                    "policy denied this operation on '{spelling}' [default-deny]"
                )),
                "the refusal must name what the script wrote: {message}"
            );
            assert!(
                !message.contains(home.to_str().expect("UTF-8")),
                "the box home must not reach a script through a refusal: {message}"
            );
            assert!(
                !message.contains("not the identity policy judged"),
                "a policy denial must not be reported as the floor's refusal: {message}"
            );
        }
    }

    /// **A rename refusal names the endpoint policy refused**, in the caller's spelling.
    #[test]
    fn a_rename_refusal_names_the_refused_endpoint() {
        for (forbidden, spelled) in [("b.txt", "sub/../b.txt"), ("a.txt", "./a.txt")] {
            let (root, reach) = fixture();
            let home = home(&root);
            std::fs::write(home.join("a.txt"), "hello").expect("a file in the home");
            let policy = open_policy(vec![Policy {
                origin: PathBuf::from("<test>"),
                text: format!(
                    r#"permit(principal, action, resource);
                       @id("no-{forbidden}")
                       forbid(principal, action == Box::Action::"fs:move", resource)
                       when {{ context.input.path like "*/{forbidden}" }};"#
                ),
            }]);
            let refusal = admit_and_perform(
                &interceptor(&policy),
                OsFunctionCall::Rename(RenameCallArgs {
                    src: MontyPath::new("./a.txt".to_string()),
                    dst: MontyPath::new("sub/../b.txt".to_string()),
                }),
                &reach,
            )
            .expect_err("one endpoint is forbidden");
            assert_eq!(
                refusal.message(),
                Some(
                    format!(
                        "policy denied this operation on '{spelled}' [policy: no-{forbidden}]."
                    )
                    .as_str()
                ),
            );
            assert!(home.join("a.txt").exists() && !home.join("b.txt").exists());
        }
    }

    /// **An unsupported call is refused in the caller's spelling**, whatever bytes the path holds.
    #[test]
    fn an_unsupported_call_is_refused_in_the_callers_spelling() {
        let (root, reach) = fixture();
        let home = home(&root);
        let policy = permissive();
        for spelling in ["no\u{a0}te/deep", "back\\slash/deep", "quo'te/deep"] {
            let refusal = admit_and_perform(
                &interceptor(&policy),
                OsFunctionCall::Mkdir(MkdirCallArgs {
                    path: MontyPath::new(spelling.to_string()),
                    parents: true,
                    exist_ok: false,
                }),
                &reach,
            )
            .expect_err("a recursive mkdir is not admitted");
            let message = refusal.message().unwrap_or_default().to_string();
            assert!(
                !message.contains(home.to_str().expect("UTF-8")),
                "the box home must not reach a script through a refusal: {message}"
            );
            assert!(message.contains("deep"), "{message}");
        }
    }

    #[test]
    fn a_read_denial_preserves_paths_in_policy_annotations() {
        assert_annotation_paths_preserved(OsFunctionCall::ReadText(MontyPath::new(
            "notes.txt".to_string(),
        )));
    }

    #[test]
    fn a_rename_denial_preserves_paths_in_policy_annotations() {
        assert_annotation_paths_preserved(OsFunctionCall::Rename(RenameCallArgs {
            src: MontyPath::new("notes.txt".to_string()),
            dst: MontyPath::new("moved.txt".to_string()),
        }));
    }

    fn assert_annotation_paths_preserved(call: OsFunctionCall) {
        let (root, reach) = fixture();
        let home = home(&root);
        let path = home.join("notes.txt");
        std::fs::write(&path, "hello").expect("a file in the home");
        let path = path.display().to_string();
        let id = format!("path:{path}");
        let description = format!("Protect {path}. Reference (Permission denied: '{path}').");
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: format!(
                "@id({}) @description({}) forbid(principal, action, resource);",
                serde_json::to_string(&id).expect("a quoted ID"),
                serde_json::to_string(&description).expect("a quoted description"),
            ),
        }]);

        let refusal = admit_and_perform(&interceptor(&policy), call, &reach)
            .expect_err("the policy denies the operation");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert_eq!(
            refusal.message(),
            Some(
                format!(
                    "policy denied this operation on 'notes.txt' [policy: {id}]: {description}"
                )
                .as_str()
            )
        );
        assert_eq!(
            std::fs::read_to_string(&path).expect("the source remains"),
            "hello"
        );
        assert!(!home.join("moved.txt").exists());
    }

    /// A Monty policy enforcement point that discards telemetry.
    fn interceptor(policy: &PolicyEngine) -> MontyPep<'_> {
        MontyPep {
            policy: ScriptPolicyInterceptor::new(
                policy,
                Principal::agent(),
                GovernedBox::assigned("codex"),
            ),
            recorder: DecisionRecorder::discarding(),
            scan_budget: super::super::scan::MAX_SCAN_ENTRIES.into(),
        }
    }

    /// The same enforcement point, with the recorder it submits to.
    fn recording_interceptor(policy: &PolicyEngine) -> (MontyPep<'_>, Arc<DecisionRecorder>) {
        let recorder = DecisionRecorder::discarding();
        (
            MontyPep {
                policy: ScriptPolicyInterceptor::new(
                    policy,
                    Principal::agent(),
                    GovernedBox::assigned("codex"),
                ),
                recorder: Arc::clone(&recorder),
                scan_budget: super::super::scan::MAX_SCAN_ENTRIES.into(),
            },
            recorder,
        )
    }

    /// **A Monty record names the authored policy that decided the effect.** The gate's own label
    /// said only that the interpreter asked; an audit reader needs the rule that answered.
    #[test]
    fn a_monty_record_names_the_policy_that_decided_the_effect() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("ok.txt"), "kept").expect("a fixture file");
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: r#"
                @id("read-the-fixture") @description("one file")
                permit(principal, action == Box::Action::"fs:read", resource)
                when { context.input.path like "*/ok.txt" };
            "#
            .to_string(),
        }])
        .observed_by(Arc::new(PolicyDecisionObserver));
        let (interceptor, recorder) = recording_interceptor(&policy);

        admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new("ok.txt".to_string())),
            &reach,
        )
        .expect("the authored permit admits the read");
        admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new("elsewhere.txt".to_string())),
            &reach,
        )
        .expect_err("no permit names elsewhere.txt");

        let recorded = recorder.recorded();
        assert_eq!(recorded.len(), 2);

        let (action, _, rule, verdict, _) = recorded[0].parts();
        assert_eq!(action, r#"Box::Action::"fs:read""#);
        assert!(
            matches!(rule, EffectiveRule::Policy(_)),
            "the permit names the authored rule rather than the gate: {rule:?}"
        );
        assert_eq!(verdict, EffectiveVerdict::Permit);
        assert_eq!(recorded[0].cause().as_str(), "permitted");
        let [attribution] = recorded[0].attribution() else {
            panic!("one determining policy");
        };
        assert_eq!(
            attribution.annotation_id.as_deref(),
            Some("read-the-fixture")
        );
        assert!(!attribution.token.is_empty());

        // A refusal no rule named still reports its class, and names no policy.
        let (_, _, _, verdict, _) = recorded[1].parts();
        assert_eq!(verdict, EffectiveVerdict::Deny);
        assert_eq!(recorded[1].cause().as_str(), "no_match");
        assert!(recorded[1].attribution().is_empty());
    }

    /// The floor's own refusal keeps the floor's label, because the policy permit it overrode is not
    /// what decided. A deny-only floor sits beneath policy and never beside it.
    #[test]
    fn a_floor_refusal_over_a_policy_permit_keeps_the_floor_label() {
        let (root, reach) = fixture();
        let outside = root
            .path()
            .canonicalize()
            .expect("the root resolves")
            .join("outside.pem");
        std::fs::write(&outside, "s").expect("a file outside the set");
        std::os::unix::fs::symlink(&outside, home(&root).join("link")).expect("a symlink out");
        let policy = permissive().observed_by(Arc::new(PolicyDecisionObserver));
        let (interceptor, recorder) = recording_interceptor(&policy);

        admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new("link".to_string())),
            &reach,
        )
        .expect_err("the floor refuses a link out of the reachable set");

        let recorded = recorder.recorded();
        assert_eq!(recorded.len(), 1);
        let (_, _, rule, verdict, _) = recorded[0].parts();
        assert_eq!(*rule, EffectiveRule::Enforcement("reach-floor"));
        assert_eq!(verdict, EffectiveVerdict::Deny);
        assert_eq!(recorded[0].cause().as_str(), "enforcement");
        assert!(
            recorded[0].attribution().is_empty(),
            "the permit the floor overrode is not what decided"
        );
    }

    /// `os.listdir` returns entry names for a permitted directory.
    #[test]
    fn iterdir_lists_entry_names() {
        let (root, reach) = fixture();
        std::fs::create_dir(home(&root).join("sub")).expect("a subdir");
        std::fs::write(home(&root).join("sub/a.txt"), "a").expect("a file");
        std::fs::write(home(&root).join("sub/b.txt"), "b").expect("a file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Iterdir(MontyPath::new("sub".to_string())),
            &reach,
        )
        .expect("a permitted listdir is performed");

        let ExtFunctionResult::Return(value) = result else {
            panic!("iterdir must return a list: {result:?}");
        };
        let entries = value
            .as_ref()
            .items()
            .unwrap_or_else(|| panic!("iterdir must return a list: {value:?}"));
        let mut names: Vec<String> = entries
            .iter()
            .map(|entry| match entry.as_str() {
                Some(name) => name.to_string(),
                None => panic!("each entry must be a name string: {entry:?}"),
            })
            .collect();
        names.sort();
        assert_eq!(names, ["a.txt", "b.txt"]);
    }

    /// `open(p, "rb").read()` returns the file's bytes.
    #[test]
    fn read_bytes_returns_file_contents() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("b.bin"), [1u8, 2, 3]).expect("a file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::ReadBytes(MontyPath::new("b.bin".to_string())),
            &reach,
        )
        .expect("a permitted binary read is performed");

        assert!(matches!(
            returned(result),
            Ok(MontyNode::Bytes(ref bytes)) if bytes == &[1, 2, 3]));
    }

    /// `open(p, "wb").write(...)` writes the bytes and reports the count.
    #[test]
    fn write_bytes_writes_and_reports_the_count() {
        let (root, reach) = fixture();
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::WriteBytes(PathBytesDataArgs {
                path: MontyPath::new("out.bin".to_string()),
                data: vec![9, 9, 9, 9],
            }),
            &reach,
        )
        .expect("a permitted binary write is performed");

        assert!(matches!(returned(result), Ok(MontyNode::Int(4))));
        assert_eq!(
            std::fs::read(home(&root).join("out.bin")).expect("the file was written"),
            vec![9, 9, 9, 9]
        );
    }

    fn write_bytes_at(name: &str, offset: u64, data: &[u8]) -> OsFunctionCall {
        OsFunctionCall::WriteBytesAt(WriteBytesAtArgs {
            path: MontyPath::new(name.to_string()),
            offset,
            data: data.to_vec(),
        })
    }

    /// A binary handle's write overwrites bytes at its cursor and reports the count.
    #[test]
    fn write_bytes_at_overwrites_in_place_and_reports_the_count() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("out.bin"), b"abcdef").expect("a file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            write_bytes_at("out.bin", 2, b"XY"),
            &reach,
        )
        .expect("a permitted positional write is performed");

        assert!(matches!(returned(result), Ok(MontyNode::Int(2))));
        assert_eq!(
            std::fs::read(home(&root).join("out.bin")).expect("the file is readable"),
            b"abXYef"
        );
    }

    /// A write at an offset past the end is refused, so one byte cannot grow a file by the offset.
    #[test]
    fn write_bytes_at_refuses_a_gap_past_the_end() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("out.bin"), b"ab").expect("a file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            write_bytes_at("out.bin", 5, b"Z"),
            &reach,
        )
        .expect("the write is admitted and attempted");

        assert!(
            matches!(
                returned(result),
                Err(ExtFunctionResult::Error(ref error)) if error.exc_type() == ExcType::OSError
            ),
            "a gap past the end is refused"
        );
        assert_eq!(
            std::fs::read(home(&root).join("out.bin")).expect("the file is readable"),
            b"ab"
        );
    }

    /// A positional write does not create the file it names: its `open` already did.
    #[test]
    fn write_bytes_at_does_not_create_a_missing_file() {
        let (root, reach) = fixture();
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            write_bytes_at("absent.bin", 0, b"Z"),
            &reach,
        )
        .expect("the write is admitted and attempted");

        assert!(
            matches!(returned(result), Err(ExtFunctionResult::Error(_))),
            "a missing file is not created"
        );

        assert!(!home(&root).join("absent.bin").exists());
    }

    /// A positional write is an `fs:write`, so a `forbid` on writes refuses it.
    #[test]
    fn write_bytes_at_is_judged_as_a_write() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("out.bin"), b"abcdef").expect("a file");
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: r#"permit(principal, action, resource);
                     @id("no-writes")
                     forbid(principal, action == Box::Action::"fs:write", resource);"#
                .to_string(),
        }]);

        let refusal = admit_and_perform(
            &interceptor(&policy),
            write_bytes_at("out.bin", 0, b"XY"),
            &reach,
        )
        .expect_err("a forbidden write is refused");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert!(
            refusal.message().unwrap_or_default().contains("no-writes"),
            "the write rule refused it: {refusal:?}"
        );
        assert_eq!(
            std::fs::read(home(&root).join("out.bin")).expect("the file is readable"),
            b"abcdef"
        );
    }

    /// A positional write meets the mutation floor: host trust stays readable and is not changed.
    #[test]
    fn write_bytes_at_cannot_change_what_the_floor_protects_from_mutation() {
        let (root, reach) = fixture();
        let trust = home(&root).join("roots.pem");
        std::fs::write(&trust, b"trusted").expect("a trust file");
        let reach = reach.with_upstream_trust(std::slice::from_ref(&trust));
        let policy = permissive();

        admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::ReadBytes(MontyPath::new("roots.pem".to_string())),
            &reach,
        )
        .expect("a read of host trust stays reachable");
        let refusal = admit_and_perform(
            &interceptor(&policy),
            write_bytes_at("roots.pem", 0, b"forged!"),
            &reach,
        )
        .expect_err("the floor refuses a change to host trust");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert_eq!(
            std::fs::read(&trust).expect("the file is readable"),
            b"trusted"
        );
    }

    /// `open(p, "a")` appends and does not truncate.
    #[test]
    fn append_text_does_not_truncate() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("log.txt"), "one\n").expect("seed the file");
        let policy = permissive();

        admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::AppendText(PathStringDataArgs {
                path: MontyPath::new("log.txt".to_string()),
                data: "two\n".to_string(),
            }),
            &reach,
        )
        .expect("a permitted append is performed");

        assert_eq!(
            std::fs::read_to_string(home(&root).join("log.txt")).expect("read back"),
            "one\ntwo\n"
        );
    }

    fn open_in(mode: monty_types::FileMode, name: &str, reach: &Reach) {
        let policy = permissive();
        admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Open(monty_types::OpenCallArgs {
                path: MontyPath::new(name.to_string()),
                mode,
            }),
            reach,
        )
        .expect("a permitted open is performed");
    }

    /// `open(p, "w")` and `open(p, "wb")` empty an existing file before any write.
    #[test]
    fn an_open_for_writing_truncates_an_existing_file() {
        for binary in [false, true] {
            let (root, reach) = fixture();
            std::fs::write(home(&root).join("notes.txt"), "old\n").expect("seed the file");

            open_in(monty_types::FileMode::Write(binary), "notes.txt", &reach);

            assert_eq!(
                std::fs::read(home(&root).join("notes.txt")).expect("read back"),
                b""
            );
        }
    }

    /// `open(p, "w")` and `open(p, "a")` create a missing file with no write.
    #[test]
    fn an_open_for_writing_or_appending_creates_a_missing_file() {
        for mode in [
            monty_types::FileMode::Write(false),
            monty_types::FileMode::Append(false),
        ] {
            let (root, reach) = fixture();

            open_in(mode, "fresh.txt", &reach);

            assert_eq!(
                std::fs::read(home(&root).join("fresh.txt")).expect("the file was created"),
                b""
            );
        }
    }

    /// `open(p, "a")` keeps the contents of an existing file.
    #[test]
    fn an_open_for_appending_keeps_an_existing_file() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("log.txt"), "one\n").expect("seed the file");

        open_in(monty_types::FileMode::Append(false), "log.txt", &reach);

        assert_eq!(
            std::fs::read_to_string(home(&root).join("log.txt")).expect("read back"),
            "one\n"
        );
    }

    /// `os.path.islink` is false for a regular file.
    #[test]
    fn is_symlink_is_false_for_a_regular_file() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("plain.txt"), "x").expect("a file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::IsSymlink(MontyPath::new("plain.txt".to_string())),
            &reach,
        )
        .expect("a permitted islink is performed");

        assert!(matches!(returned(result), Ok(MontyNode::Bool(false))));
    }

    /// `os.stat` normalizes `uid`/`gid`/`nlink` and keeps the real size.
    #[test]
    fn stat_normalizes_identity_and_keeps_size() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("f.txt"), "hello").expect("a file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Stat(MontyPath::new("f.txt".to_string())),
            &reach,
        )
        .expect("a permitted stat is performed");

        let ExtFunctionResult::Return(value) = result else {
            panic!("stat must return a StatResult: {result:?}");
        };
        let MontyNode::NamedTuple {
            field_names,
            values,
            ..
        } = unstable::node(value.as_ref())
        else {
            panic!("stat must return a StatResult: {value:?}");
        };
        let field = |name: &str| {
            let index = field_names
                .iter()
                .position(|candidate| candidate == name)
                .unwrap_or_else(|| panic!("StatResult has field {name}"));
            unstable::child(value.as_ref(), values[index]).as_int()
        };
        assert!(field("st_nlink") == Some(1), "nlink is normalized");
        assert!(field("st_uid") == Some(0), "uid is normalized");
        assert!(field("st_gid") == Some(0), "gid is normalized");
        assert!(field("st_size") == Some(5), "size is the real size");
    }

    /// `os.rename` moves a file between two permitted names inside the home.
    #[test]
    fn rename_moves_a_file_within_the_home() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("before.txt"), "data").expect("a file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("before.txt".to_string()),
                dst: MontyPath::new("after.txt".to_string()),
            }),
            &reach,
        )
        .expect("a permitted rename is performed");

        assert!(matches!(returned(result), Ok(MontyNode::None)));
        assert!(
            !home(&root).join("before.txt").exists(),
            "the source name is gone"
        );
        assert_eq!(
            std::fs::read_to_string(home(&root).join("after.txt")).expect("read back"),
            "data"
        );
    }

    /// A rename whose **destination** resolves out of the home is refused, and no move runs.
    #[cfg(unix)]
    #[test]
    fn rename_refuses_a_destination_out_of_the_home() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::write(home(&root).join("secret.txt"), "s").expect("a file inside");
        std::fs::write(resolved.join("outside.txt"), "o").expect("a file outside");
        std::os::unix::fs::symlink(resolved.join("outside.txt"), home(&root).join("escape"))
            .expect("a link out of the home");
        let policy = permissive();

        let refusal = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("secret.txt".to_string()),
                dst: MontyPath::new("escape".to_string()),
            }),
            &reach,
        )
        .expect_err("a rename onto a link out of the home is refused");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert!(
            refusal.message().unwrap_or_default().starts_with("escape"),
            "the refusal names the caller's destination spelling: {refusal:?}"
        );
        assert!(
            home(&root).join("secret.txt").exists(),
            "the source did not move"
        );
        assert_eq!(
            std::fs::read_to_string(resolved.join("outside.txt")).expect("read back"),
            "o",
            "the target outside the home is untouched"
        );
    }

    /// A rename whose **source** resolves out of the home is refused, and no destination is made.
    #[cfg(unix)]
    #[test]
    fn rename_refuses_a_source_out_of_the_home() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::write(resolved.join("outside.txt"), "o").expect("a file outside");
        std::os::unix::fs::symlink(resolved.join("outside.txt"), home(&root).join("pull"))
            .expect("a link out of the home");
        let policy = permissive();

        let refusal = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("pull".to_string()),
                dst: MontyPath::new("here.txt".to_string()),
            }),
            &reach,
        )
        .expect_err("a rename from a link out of the home is refused");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert!(
            refusal.message().unwrap_or_default().starts_with("pull"),
            "the refusal names the caller's source spelling: {refusal:?}"
        );
        assert!(
            !home(&root).join("here.txt").exists(),
            "no destination was created"
        );
    }

    /// A rename cannot launder a denied read into a permitted new name.
    #[test]
    fn rename_refuses_when_the_source_read_is_denied() {
        let (root, reach) = fixture();
        let home = home(&root);
        std::fs::write(home.join("secret.txt"), "classified").expect("a file");
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: format!(
                r#"
permit(principal == Box::Agent::"self", action == Box::Action::"fs:read", resource)
when {{ context.input.path like "{}/*shared-*" }};
permit(principal == Box::Agent::"self", action == Box::Action::"fs:move", resource);
"#,
                home.display()
            ),
        }]);

        let refusal = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("secret.txt".to_string()),
                dst: MontyPath::new("shared-secret.txt".to_string()),
            }),
            &reach,
        )
        .expect_err("a source read denial must refuse the rename");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert!(
            home.join("secret.txt").exists(),
            "the source must remain when its read denial blocks the rename"
        );
        assert!(
            !home.join("shared-secret.txt").exists(),
            "the destination must not be created when the rename is refused"
        );
    }

    /// Absent policy is default-deny for a newly-performed effect (enumerate here).
    #[test]
    fn a_new_effect_denied_by_policy_is_refused() {
        let (root, reach) = fixture();
        std::fs::create_dir(home(&root).join("d")).expect("a dir");
        let policy = open_policy(Vec::<Policy>::new());

        let refusal = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Iterdir(MontyPath::new("d".to_string())),
            &reach,
        )
        .expect_err("absent policy denies enumerate");

        assert!(
            !refusal
                .message()
                .unwrap_or_default()
                .contains("not the identity policy judged"),
            "a policy denial must not be reported as the floor's refusal: {refusal:?}"
        );
    }

    /// Absent policy denies a rename, and neither endpoint changes.
    #[test]
    fn a_rename_denied_by_policy_moves_nothing() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("a.txt"), "a").expect("a file");
        let policy = open_policy(Vec::<Policy>::new());

        admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("a.txt".to_string()),
                dst: MontyPath::new("b.txt".to_string()),
            }),
            &reach,
        )
        .expect_err("absent policy denies the move");

        assert!(
            home(&root).join("a.txt").exists(),
            "the source is unchanged"
        );
        assert!(
            !home(&root).join("b.txt").exists(),
            "no destination was created"
        );
    }

    /// The rename legs whose outcome a rule can key on: the action, the path, and a label for the
    /// probe file that shows the rule fired. The source is `payload.txt` and the destination is
    /// `protected.txt`. The source move records an outcome only when the rename fails.
    const RENAME_HISTORY_LEGS: [(&str, &str, &str); 4] = [
        ("fs:read", "payload.txt", "fs:read"),
        ("fs:move", "payload.txt", "source-fs:move"),
        ("fs:move", "protected.txt", "fs:move"),
        ("fs:delete", "protected.txt", "fs:delete"),
    ];

    fn rename_history_policy(home: &Path, delete_policy: &str) -> String {
        let mut rules = format!(
            r#"
permit(principal, action == Box::Action::"fs:read", resource);
permit(principal, action == Box::Action::"fs:write", resource);
permit(principal, action == Box::Action::"fs:move", resource);
{delete_policy}
"#
        );
        for (action, name, label) in RENAME_HISTORY_LEGS {
            for event in ["error", "completed", "indeterminate"] {
                let kind = if event == "error" {
                    "error"
                } else {
                    "response"
                };
                let output = if event == "error" {
                    String::new()
                } else {
                    format!(r#", output.result: Box::FsResponseResult::"{event}""#)
                };
                rules.push_str(&format!(r#"
forbid(principal, action == Box::Action::"fs:write", resource)
when {{ context.input.path == "{probe}" }}
when temporal {{ formerly within 300s Box::Action::"{action}"::{kind}{{ input.path: "{path}"{output} }} }};
"#,
                    probe = home.join(format!("probe-{label}-{event}")).display(),
                    path = home.join(name).display(),
                ));
            }
        }
        rules
    }

    fn assert_rename_history(
        policy: &PolicyEngine,
        home: &Path,
        outcome: Option<&str>,
        deleted: bool,
    ) {
        for (action, _, label) in RENAME_HISTORY_LEGS {
            for event in ["error", "completed", "indeterminate"] {
                let probe = policy::PathResolver::over([home.to_path_buf()])
                    .expect("fixture root")
                    .approve_virtual(&home.join(format!("probe-{label}-{event}")))
                    .expect("fixture probe");
                let (decision, _) = policy.decide(
                    &GovernedBox::assigned("codex"),
                    &Principal::agent(),
                    &policy::Request::Fs {
                        path: &probe,
                        operation: policy::FsOperation::WriteContent,
                    },
                );
                let delete_recorded = action != "fs:delete" || deleted;
                let source_move_recorded = label != "source-fs:move" || outcome == Some("error");
                let event_matches = Some(event) == outcome;
                let expected = delete_recorded && source_move_recorded && event_matches;
                assert_eq!(
                    !matches!(decision, Decision::Allow { .. }),
                    expected,
                    "unexpected {label} {event} history: {decision:?}"
                );
            }
        }
    }

    struct RenameDestinationWriter {
        destination: PathBuf,
        created: std::sync::atomic::AtomicBool,
    }

    impl DecisionObserver for RenameDestinationWriter {
        fn observed(&self, action: &str, resource: &str, decision: &Decision) {
            if action == r#"Box::Action::"fs:move""#
                && resource.ends_with("/protected.txt")
                && matches!(decision, Decision::Allow { .. })
                && !self.created.swap(true, std::sync::atomic::Ordering::SeqCst)
            {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&self.destination)
                    .expect("the destination was absent during admission");
                file.write_all(b"keep destination")
                    .expect("write the destination");
            }
        }
    }

    fn rename_destination_window(delete_policy: &str) {
        let (root, reach) = fixture();
        let home = home(&root);
        std::fs::write(home.join("payload.txt"), "keep source").expect("source");
        let writer = Arc::new(RenameDestinationWriter {
            destination: home.join("protected.txt"),
            created: std::sync::atomic::AtomicBool::new(false),
        });
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<rename-window>"),
            text: rename_history_policy(&home, delete_policy),
        }])
        .observed_by(writer.clone());
        let (interceptor, recorder) = recording_interceptor(&policy);
        let outcome = admit_and_perform(
            &interceptor,
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("payload.txt".to_string()),
                dst: MontyPath::new("protected.txt".to_string()),
            }),
            &reach,
        );
        assert!(writer.created.load(std::sync::atomic::Ordering::SeqCst));
        let destination = std::fs::read_to_string(home.join("protected.txt")).expect("destination");
        assert_eq!(
            outcome.as_ref().err().map(MontyException::exc_type),
            Some(ExcType::PermissionError),
            "destination created during admission must survive: {outcome:?}, contents {destination:?}"
        );
        assert_eq!(destination, "keep destination");
        assert_eq!(
            std::fs::read_to_string(home.join("payload.txt")).expect("source survives"),
            "keep source"
        );
        assert_eq!(
            outcome.unwrap_err().message(),
            Some("protected.txt: filesystem identity changed during effect admission")
        );
        assert_rename_history(&policy, &home, Some("error"), false);
        let recorded = recorder.recorded();
        let verdicts: Vec<_> = recorded
            .iter()
            .filter_map(|entry| {
                let (action, _, _, verdict, _) = entry.parts();
                (action == r#"Box::Action::"fs:move""#).then_some(verdict)
            })
            .collect();
        assert_eq!(
            verdicts,
            vec![EffectiveVerdict::Deny],
            "the refused move must record one denial and no permit"
        );
    }

    #[test]
    fn rename_destination_window_without_delete_permit_is_refused() {
        rename_destination_window("");
    }

    #[test]
    fn rename_destination_window_with_delete_forbid_is_refused() {
        rename_destination_window(
            r#"
permit(principal, action == Box::Action::"fs:delete", resource);
forbid(principal, action == Box::Action::"fs:delete", resource);
"#,
        );
    }

    fn rename_control(preexisting: bool, delete_policy: &str, permitted: bool) {
        let (root, reach) = fixture();
        let home = home(&root);
        std::fs::write(home.join("payload.txt"), "source").expect("source");
        if preexisting {
            std::fs::write(home.join("protected.txt"), "destination").expect("destination");
        }
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<rename-control>"),
            text: rename_history_policy(&home, delete_policy),
        }]);
        let (interceptor, recorder) = recording_interceptor(&policy);
        let result = admit_and_perform(
            &interceptor,
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("payload.txt".to_string()),
                dst: MontyPath::new("protected.txt".to_string()),
            }),
            &reach,
        );
        if permitted {
            assert!(matches!(
                returned(result.expect("rename succeeds")),
                Ok(MontyNode::None)
            ));
            assert!(!home.join("payload.txt").exists());
            assert_eq!(
                std::fs::read_to_string(home.join("protected.txt")).expect("destination"),
                "source"
            );
            assert_rename_history(&policy, &home, Some("completed"), preexisting);
        } else {
            assert_eq!(result.unwrap_err().exc_type(), ExcType::PermissionError);
            assert_eq!(
                std::fs::read_to_string(home.join("payload.txt")).expect("source"),
                "source"
            );
            assert_eq!(
                std::fs::read_to_string(home.join("protected.txt")).expect("destination"),
                "destination"
            );
            assert_rename_history(&policy, &home, None, false);
        }
        let recorded = recorder.recorded();
        assert_eq!(recorded.len(), 1, "one effective rename decision");
        assert_eq!(
            recorded[0].parts().3,
            if permitted {
                EffectiveVerdict::Permit
            } else {
                EffectiveVerdict::Deny
            }
        );
    }

    #[test]
    fn rename_to_absent_destination_needs_no_delete_permit() {
        rename_control(false, "", true);
    }

    #[test]
    fn rename_explicitly_authorized_overwrite_records_completion() {
        rename_control(
            true,
            r#"permit(principal, action == Box::Action::"fs:delete", resource);"#,
            true,
        );
    }

    #[test]
    fn rename_existing_destination_without_delete_permit_is_refused() {
        rename_control(true, "", false);
    }

    #[test]
    fn rename_existing_destination_with_delete_forbid_is_refused() {
        rename_control(
            true,
            r#"
permit(principal, action == Box::Action::"fs:delete", resource);
forbid(principal, action == Box::Action::"fs:delete", resource);
"#,
            false,
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn rename_unsupported_operation_never_falls_back_to_replacement() {
        const CHILD_ERROR: &str = "BOX_RENAME_TEST_ERRNO";
        let Ok(error) = std::env::var(CHILD_ERROR) else {
            for error in [libc::ENOSYS, libc::EINVAL, libc::EOPNOTSUPP] {
                let output = std::process::Command::new(std::env::current_exe().expect("test image"))
                    .args(["--exact", "run::broker::python::effects::tests::rename_unsupported_operation_never_falls_back_to_replacement", "--nocapture"])
                    .env(CHILD_ERROR, error.to_string())
                    .output().expect("child test");
                assert!(
                    output.status.success(),
                    "errno {error}: {}{}",
                    String::from_utf8_lossy(&output.stdout),
                    String::from_utf8_lossy(&output.stderr)
                );
            }
            return;
        };
        let error: u32 = error.parse().expect("test errno");
        let (root, reach) = fixture();
        let home = home(&root);
        std::fs::write(home.join("payload.txt"), "source").expect("source");
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<unsupported-rename>"),
            text: rename_history_policy(&home, ""),
        }]);
        let mut filter = [
            libc::sock_filter {
                code: 0x20,
                jt: 0,
                jf: 0,
                k: 0,
            },
            libc::sock_filter {
                code: 0x15,
                jt: 0,
                jf: 1,
                k: libc::SYS_renameat2 as u32,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ERRNO | error,
            },
            libc::sock_filter {
                code: 0x06,
                jt: 0,
                jf: 0,
                k: libc::SECCOMP_RET_ALLOW,
            },
        ];
        let program = libc::sock_fprog {
            len: filter.len() as u16,
            filter: filter.as_mut_ptr(),
        };
        // SAFETY: this disposable child installs an initialized filter on its own test thread.
        unsafe {
            libc::alarm(30);
            assert_eq!(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0), 0);
            assert_eq!(libc::prctl(libc::PR_SET_SECCOMP, 2, &program), 0);
        }
        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Rename(RenameCallArgs {
                src: MontyPath::new("payload.txt".to_string()),
                dst: MontyPath::new("protected.txt".to_string()),
            }),
            &reach,
        )
        .expect("the broker returns the operating system error");
        let ExtFunctionResult::Error(exception) = result else {
            panic!("unsupported rename succeeded: {result:?}");
        };
        assert_eq!(exception.exc_type(), ExcType::OSError);
        let reported = exception.message().expect("operating system error");
        let expected = io::Error::from_raw_os_error(error as i32).to_string();
        let unavailable_flag = io::Error::from_raw_os_error(libc::EINVAL).to_string();
        assert!(
            reported == expected || (error == libc::ENOSYS as u32 && reported == unavailable_flag),
            "unexpected operating system error: {reported}"
        );
        assert_eq!(
            std::fs::read_to_string(home.join("payload.txt")).expect("source survives"),
            "source"
        );
        assert!(
            !home.join("protected.txt").exists(),
            "no ordinary rename fallback may run"
        );
        assert_rename_history(&policy, &home, Some("error"), false);
        rename_control(
            true,
            r#"permit(principal, action == Box::Action::"fs:delete", resource);"#,
            true,
        );
    }

    /// `Resolve`/`Absolute` stay refused — they would return a host path.
    #[test]
    fn resolve_and_absolute_stay_refused() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("f.txt"), "x").expect("a file");
        let policy = permissive();

        for call in [
            OsFunctionCall::Resolve(MontyPath::new("f.txt".to_string())),
            OsFunctionCall::Absolute(MontyPath::new("f.txt".to_string())),
        ] {
            let name = call.name().to_string();
            let result = admit_and_perform(&interceptor(&policy), call, &reach)
                .expect("admission allows, but perform declines");
            match result {
                ExtFunctionResult::Error(exception) => assert!(
                    exception
                        .message()
                        .unwrap_or_default()
                        .contains("not supported by this box's Python (Monty)"),
                    "{name} must stay refused, not return a path"
                ),
                other => panic!("{name} must not return a value: {other:?}"),
            }
        }
    }

    /// `open(p, "ab")` appends bytes and does not truncate.
    #[test]
    fn append_bytes_does_not_truncate() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("log.bin"), [1u8, 2]).expect("seed the file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::AppendBytes(PathBytesDataArgs {
                path: MontyPath::new("log.bin".to_string()),
                data: vec![3, 4],
            }),
            &reach,
        )
        .expect("a permitted append is performed");

        assert!(matches!(returned(result), Ok(MontyNode::Int(2))));
        assert_eq!(
            std::fs::read(home(&root).join("log.bin")).expect("read back"),
            vec![1, 2, 3, 4]
        );
    }

    /// A performed effect whose I/O fails returns an `OSError`, not a broker failure.
    #[test]
    fn read_bytes_of_a_missing_file_returns_an_os_error() {
        let (_root, reach) = fixture();
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::ReadBytes(MontyPath::new("absent.bin".to_string())),
            &reach,
        )
        .expect("admission allows a reachable path; perform fails on the missing file");

        match result {
            ExtFunctionResult::Error(exception) => {
                assert_eq!(exception.exc_type(), ExcType::OSError);
            }
            other => panic!("a missing file must raise an OSError, not return a value: {other:?}"),
        }
    }

    /// A file larger than one script allocation raises `MemoryError` from its size, before the
    /// supervisor allocates or reads its bytes.
    #[test]
    fn a_read_larger_than_one_allocation_raises_memory_error() {
        let (root, reach) = fixture();
        let sparse = std::fs::File::create(home(&root).join("big.bin")).expect("a file");
        // Far enough past the limit that the size in the message is the file's, not the read's.
        let size = 4 * super::super::SCRIPT_MAX_ALLOCATION as u64;
        sparse
            .set_len(size)
            .expect("a sparse file four times the limit");
        let policy = permissive();

        for call in [
            OsFunctionCall::ReadBytes(MontyPath::new("big.bin".to_string())),
            OsFunctionCall::ReadText(MontyPath::new("big.bin".to_string())),
        ] {
            let result = admit_and_perform(&interceptor(&policy), call, &reach)
                .expect("admission allows a reachable path; perform refuses the size");
            match result {
                ExtFunctionResult::Error(exception) => {
                    assert_eq!(exception.exc_type(), ExcType::MemoryError);
                    let limit = super::super::SCRIPT_MAX_ALLOCATION;
                    let used = usize::try_from(size).expect("the size fits");
                    assert_eq!(
                        exception.message(),
                        Some(ResourceError::Memory { limit, used }.to_string().as_str()),
                        "the size is checked against one allocation, before the read"
                    );
                }
                other => panic!("an oversized read must raise MemoryError: {other:?}"),
            }
        }
    }

    /// The largest limit there is reads a file whole.
    #[test]
    fn a_read_within_the_largest_limit_returns_the_file() {
        let (root, _reach) = fixture();
        std::fs::write(home(&root).join("small.bin"), b"all of it").expect("a file");
        let Ok(held) = HeldPath::reach(&home(&root).join("small.bin")) else {
            panic!("the file is reachable");
        };
        match read_within(&held, usize::MAX) {
            Ok(bytes) => assert_eq!(bytes, b"all of it"),
            Err(_) => panic!("a read within the largest limit raised"),
        }
    }

    /// A file that holds more than the size it reports raises `MemoryError` once the read passes
    /// the limit, and the supervisor reads no further.
    #[test]
    fn a_read_that_outgrows_its_reported_size_stops_one_byte_past_the_limit() {
        use std::io::Write as _;
        use std::os::unix::ffi::OsStrExt as _;

        // Small, so the case moves little data; the limit a script gets is pinned by
        // `a_read_larger_than_one_allocation_raises_memory_error`.
        const LIMIT: usize = 64 * 1024;
        // More than the limit and all a pipe can hold, so a read that goes on takes every byte.
        const OFFERED: usize = 4 * 1024 * 1024;
        let (root, _reach) = fixture();
        // A named pipe reports a size of 0 whatever a writer sends through it.
        let pipe = home(&root).join("grows.bin");
        let name = std::ffi::CString::new(pipe.as_os_str().as_bytes()).expect("a C string");
        // SAFETY: `name` is a valid C string for the length of the call.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0, "mkfifo");
        let (done, finished) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let mut writer = std::fs::OpenOptions::new()
                .write(true)
                .open(&pipe)
                .expect("the read opens the other end");
            let block = vec![0_u8; 64 * 1024];
            let mut taken = 0;
            while taken < OFFERED {
                match writer.write(&block) {
                    Ok(wrote) => taken += wrote,
                    Err(_) => break,
                }
            }
            let _ = done.send(taken);
        });
        let Ok(held) = HeldPath::reach(&home(&root).join("grows.bin")) else {
            panic!("the pipe is reachable");
        };

        match read_within(&held, LIMIT) {
            Err(exception) => assert_eq!(exception.exc_type(), ExcType::MemoryError),
            Ok(bytes) => panic!("a read past the limit returned {} bytes", bytes.len()),
        }
        let taken = finished
            .recv_timeout(std::time::Duration::from_secs(60))
            .expect("the writer sees the read end close");
        assert!(
            taken < OFFERED,
            "the read took all {taken} bytes it was offered"
        );
    }

    /// The floor refuses a new single-path effect through a symlink out of the home, in the
    /// caller's spelling — the same deny-only floor the read/write arms share.
    #[cfg(unix)]
    #[test]
    fn read_bytes_through_a_symlink_out_of_the_home_is_refused() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::write(resolved.join("outside.bin"), [7u8]).expect("a file outside");
        std::os::unix::fs::symlink(resolved.join("outside.bin"), home(&root).join("link.bin"))
            .expect("a link out of the home");
        let policy = permissive();

        let refusal = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::ReadBytes(MontyPath::new("link.bin".to_string())),
            &reach,
        )
        .expect_err("a binary read through a link out of the home is refused");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
        assert!(
            refusal
                .message()
                .unwrap_or_default()
                .starts_with("link.bin"),
            "the refusal names the caller's spelling: {refusal:?}"
        );
    }

    /// `Stat` reports the real size and a regular-file mode, not just the normalized identity.
    #[test]
    fn stat_reports_real_size_and_file_type() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("g.txt"), "abcd").expect("a 4-byte file");
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Stat(MontyPath::new("g.txt".to_string())),
            &reach,
        )
        .expect("a permitted stat is performed");

        let ExtFunctionResult::Return(value) = result else {
            panic!("stat must return a StatResult: {result:?}");
        };
        let MontyNode::NamedTuple {
            field_names,
            values,
            ..
        } = unstable::node(value.as_ref())
        else {
            panic!("stat must return a StatResult: {value:?}");
        };
        let field = |name: &str| {
            let index = field_names
                .iter()
                .position(|candidate| candidate == name)
                .unwrap_or_else(|| panic!("StatResult has field {name}"));
            unstable::child(value.as_ref(), values[index]).as_int()
        };
        assert!(field("st_size") == Some(4), "size is the real size");
        // The mode carries the regular-file type bit (S_IFREG, 0o100000), a real value.
        let Some(mode) = field("st_mode") else {
            panic!("st_mode is an int");
        };
        assert_eq!(
            mode & 0o170_000,
            0o100_000,
            "st_mode carries the regular-file type bits"
        );
    }

    /// The approved directory, swapped for a link out of the home after approval and before the
    /// effect, so every effect below runs in the window a racing workload wins.
    fn swap_for_a_link_after_approval(
        root: &tempfile::TempDir,
        reach: &Reach,
    ) -> (PathBuf, PathBuf) {
        let resolved = root.path().canonicalize().expect("the root resolves");
        let inside = home(root).join("dir");
        std::fs::create_dir(&inside).expect("a directory in the home");
        std::fs::write(inside.join("f.txt"), "inside").expect("a file in the home");
        std::fs::create_dir(resolved.join("outside")).expect("a directory outside the set");
        std::fs::write(resolved.join("outside/f.txt"), "secret").expect("a file outside the set");
        std::fs::create_dir(resolved.join("outside/sub")).expect("a directory outside the set");
        let approved = reach
            .approve(&inside.join("f.txt"), "dir/f.txt")
            .expect("the floor approves the path before the swap");
        std::fs::rename(&inside, home(root).join("dir-moved")).expect("move the directory away");
        std::os::unix::fs::symlink(resolved.join("outside"), &inside).expect("a link out");
        (approved, resolved.join("outside"))
    }

    /// A stat of a missing file, or of a path under a regular file, raises and records `Completed`.
    #[test]
    fn a_stat_of_a_missing_path_records_completed() {
        let dir = tempfile::tempdir().expect("a scratch dir");
        let base = dir.path().canonicalize().expect("the scratch dir resolves");
        std::fs::write(base.join("notes.txt"), "x").expect("a regular file");
        for missing in [base.join("absent.txt"), base.join("notes.txt/child")] {
            let (result, returned) = perform(
                &OsFunctionCall::Stat(MontyPath::new(missing.to_string_lossy().into_owned())),
                &missing,
            );
            assert_eq!(result, FsResult::Completed, "{}", missing.display());
            assert!(
                !matches!(returned, ExtFunctionResult::Return(_)),
                "the script sees that {} is missing",
                missing.display()
            );
        }
    }

    /// A stat that the host refuses for permission raises and records `Completed`, as the Shell does.
    #[test]
    fn a_stat_the_host_refuses_for_permission_records_completed() {
        use std::os::unix::fs::PermissionsExt as _;
        // SAFETY: `geteuid` reads the calling process's effective user id and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root ignores a directory's permission bits");
            return;
        }
        let dir = tempfile::tempdir().expect("a scratch dir");
        let base = dir.path().canonicalize().expect("the scratch dir resolves");
        let locked = base.join("locked");
        std::fs::create_dir(&locked).expect("a directory");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .expect("lock the directory");
        let target = locked.join("f.txt");
        let (result, _) = perform(
            &OsFunctionCall::Stat(MontyPath::new(target.to_string_lossy().into_owned())),
            &target,
        );
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o700))
            .expect("unlock the directory");
        assert_eq!(result, FsResult::Completed);
    }

    /// A predicate that an ancestor swap refuses answers false and records `Failed`.
    #[test]
    fn a_predicate_refused_by_an_ancestor_swap_records_failed() {
        let path = |leaf: &str| MontyPath::new(format!("dir/{leaf}"));
        for call in [
            OsFunctionCall::Exists(path("f.txt")),
            OsFunctionCall::IsFile(path("f.txt")),
            OsFunctionCall::IsDir(path("f.txt")),
            OsFunctionCall::IsSymlink(path("f.txt")),
        ] {
            let (root, reach) = fixture();
            let (approved, _outside) = swap_for_a_link_after_approval(&root, &reach);
            let (result, resumed) = perform(&call, &approved);
            assert_eq!(result, FsResult::Failed, "{}", call.name());
            assert!(
                matches!(returned(resumed), Ok(MontyNode::Bool(false))),
                "{} answers false",
                call.name()
            );
        }
    }

    /// A predicate of a missing path answers false and records `Completed`.
    #[test]
    fn a_predicate_of_a_missing_path_records_completed() {
        let dir = tempfile::tempdir().expect("a scratch dir");
        let base = dir.path().canonicalize().expect("the scratch dir resolves");
        std::fs::write(base.join("notes.txt"), "x").expect("a regular file");
        for missing in [base.join("absent.txt"), base.join("notes.txt/child")] {
            let call =
                OsFunctionCall::Exists(MontyPath::new(missing.to_string_lossy().into_owned()));
            let (result, resumed) = perform(&call, &missing);
            assert_eq!(result, FsResult::Completed, "{}", missing.display());
            assert!(matches!(returned(resumed), Ok(MontyNode::Bool(false))));
        }
    }

    /// A `read_metadata` budget counts each `os.stat()` of a missing path.
    #[test]
    fn a_read_metadata_budget_counts_stats_of_missing_paths() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("ok.txt"), "kept").expect("a fixture file");
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: r#"
                permit(principal, action == Box::Action::"fs:read", resource);
                @id("metadata-budget")
                forbid(principal, action == Box::Action::"fs:read", resource)
                when { context.input.operation == Box::FsReadOperation::"read_content" }
                when temporal {
                    exists (total: Long). (
                        (count for (t: Timepoint). where (
                            formerly within 3600s (
                                Box::Action::"fs:read"::response{ input.path: _, input.operation: Box::FsReadOperation::"read_metadata" } && tp(t)
                            )
                        )) == total
                        && total >= 3
                    )
                };
            "#
            .to_string(),
        }]);
        let interceptor = interceptor(&policy);
        let stat = |name: &str| {
            let _ = admit_and_perform(
                &interceptor,
                OsFunctionCall::Stat(MontyPath::new(name.to_string())),
                &reach,
            );
        };
        let read = || {
            admit_and_perform(
                &interceptor,
                OsFunctionCall::ReadText(MontyPath::new("ok.txt".to_string())),
                &reach,
            )
        };

        stat("absent-1.txt");
        stat("absent-2.txt");
        assert!(
            read().is_ok(),
            "two answered stats do not spend a budget of three"
        );
        stat("absent-3.txt");
        assert!(
            read().is_err(),
            "three answered stats spend a budget of three"
        );
    }

    /// A policy that permits every read and refuses a content read once `cap` metadata reads answered.
    fn metadata_budget(cap: usize) -> PolicyEngine {
        open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: format!(
                r#"
                permit(principal, action == Box::Action::"fs:read", resource);
                @id("metadata-budget")
                forbid(principal, action == Box::Action::"fs:read", resource)
                when {{ context.input.operation == Box::FsReadOperation::"read_content" }}
                when temporal {{
                    exists (total: Long). (
                        (count for (t: Timepoint). where (
                            formerly within 3600s (
                                Box::Action::"fs:read"::response{{ input.path: _, input.operation: Box::FsReadOperation::"read_metadata" }} && tp(t)
                            )
                        )) == total
                        && total >= {cap}
                    )
                }};
            "#
            ),
        }])
    }

    /// Whether `calls` spend a metadata budget of their own count, so a read of `kept` is refused.
    fn calls_spend_the_budget(reach: &Reach, kept: &Path, calls: Vec<OsFunctionCall>) -> bool {
        let policy = metadata_budget(calls.len());
        let interceptor = interceptor(&policy);
        for call in calls {
            let _ = admit_and_perform(&interceptor, call, reach);
        }
        admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new(kept.to_string_lossy().into_owned())),
            reach,
        )
        .is_err()
    }

    fn stat(path: &str) -> OsFunctionCall {
        OsFunctionCall::Stat(MontyPath::new(path.to_string()))
    }

    /// A stat of a path beneath this box's own state spends nothing, however it is spelled.
    #[test]
    fn a_stat_beneath_the_box_state_spends_nothing() {
        let root = tempfile::tempdir().expect("a fixture root");
        let shared = root.path().canonicalize().expect("the root resolves");
        let box_root = shared.join("boxes/codex");
        std::fs::create_dir_all(box_root.join("private")).expect("this box's private directory");
        std::os::unix::fs::symlink(box_root.join("private"), shared.join("link"))
            .expect("a link into the private directory");
        let kept = shared.join("ok.txt");
        std::fs::write(&kept, "kept").expect("a fixture file");
        let reach = crate::test_support::with_operator_home(&shared, || {
            Reach::over_box(&shared, Some(&shared), Some(&shared), &box_root, &[], &[])
                .expect("the reachable set is usable")
        });
        std::fs::write(box_root.join("private/x"), "state").expect("a file in box state");
        std::os::unix::fs::symlink(box_root.join("private/nodir"), shared.join("dangle"))
            .expect("a dangling link into box state");
        for probe in [
            box_root.join("private/x"),
            box_root.join("private/nodir/x"),
            shared.join("link/nodir/x"),
            shared.join("dangle"),
            shared.join("dangle/x"),
        ] {
            assert!(
                !calls_spend_the_budget(&reach, &kept, vec![stat(probe.to_str().expect("UTF-8"))]),
                "{} must not spend the budget",
                probe.display()
            );
        }
    }

    /// A stat outside the reachable set spends nothing.
    #[test]
    fn a_stat_outside_the_reachable_set_spends_nothing() {
        let (root, reach) = fixture();
        let kept = home(&root).join("ok.txt");
        std::fs::write(&kept, "kept").expect("a fixture file");
        let outside = root
            .path()
            .canonicalize()
            .expect("the root resolves")
            .join("outside-dir/x");
        assert!(!calls_spend_the_budget(
            &reach,
            &kept,
            vec![stat(outside.to_str().expect("UTF-8"))],
        ));
    }

    /// A metadata read under a folder that does not exist spends the budget.
    #[test]
    fn a_metadata_read_under_a_missing_folder_spends_the_budget() {
        let path = |leaf: &str| MontyPath::new(format!("absent-dir/{leaf}"));
        let (root, reach) = fixture();
        let kept = home(&root).join("ok.txt");
        std::fs::write(&kept, "kept").expect("a fixture file");
        assert!(calls_spend_the_budget(
            &reach,
            &kept,
            vec![
                OsFunctionCall::Stat(path("1")),
                OsFunctionCall::Stat(path("2")),
                OsFunctionCall::Stat(path("3")),
            ],
        ));
        assert!(calls_spend_the_budget(
            &reach,
            &kept,
            vec![
                OsFunctionCall::Exists(path("x")),
                OsFunctionCall::IsFile(path("x")),
                OsFunctionCall::IsDir(path("x")),
                OsFunctionCall::IsSymlink(path("x")),
            ],
        ));
    }

    /// A metadata read under a folder the host cannot search spends the budget.
    #[test]
    fn a_metadata_read_under_an_unsearchable_folder_spends_the_budget() {
        use std::os::unix::fs::PermissionsExt;
        // SAFETY: `geteuid` reads the calling process's effective user id and cannot fail.
        if unsafe { libc::geteuid() } == 0 {
            eprintln!("skipping: root searches every folder");
            return;
        }
        let (root, reach) = fixture();
        let kept = home(&root).join("ok.txt");
        std::fs::write(&kept, "kept").expect("a fixture file");
        let locked = home(&root).join("locked");
        std::fs::create_dir_all(locked.join("inner")).expect("a folder to lock");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000))
            .expect("lock the folder");
        let spent = calls_spend_the_budget(&reach, &kept, vec![stat("locked/inner/f.txt")]);
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
            .expect("unlock the folder");
        assert!(spent);
    }

    /// A metadata read through a symbolic link inside the home spends nothing.
    #[test]
    fn a_metadata_read_through_a_link_in_the_home_spends_nothing() {
        let (root, reach) = fixture();
        let home = home(&root);
        let kept = home.join("ok.txt");
        std::fs::write(&kept, "kept").expect("a fixture file");
        std::fs::create_dir(home.join("real")).expect("a real folder");
        std::os::unix::fs::symlink(home.join("real"), home.join("link"))
            .expect("a link to the folder");
        std::os::unix::fs::symlink(home.join("nowhere"), home.join("dangle"))
            .expect("a dangling link");
        for probe in ["link/x", "link/nodir/x", "dangle", "dangle/x"] {
            assert!(
                !calls_spend_the_budget(&reach, &kept, vec![stat(probe)]),
                "{probe} must not spend the budget"
            );
        }
    }

    /// A content read under a folder that does not exist records an error.
    #[test]
    fn a_content_read_under_a_missing_folder_records_an_error() {
        let (root, reach) = fixture();
        let kept = home(&root).join("ok.txt");
        std::fs::write(&kept, "kept").expect("a fixture file");
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: r#"
                permit(principal, action == Box::Action::"fs:read", resource);
                @id("content-budget")
                forbid(principal, action == Box::Action::"fs:read", resource)
                when { context.input.path like "*/ok.txt" }
                when temporal {
                    formerly within 3600s (
                        Box::Action::"fs:read"::response{ input.path: _, input.operation: Box::FsReadOperation::"read_content" }
                    )
                };
            "#
            .to_string(),
        }]);
        let interceptor = interceptor(&policy);
        let _ = admit_and_perform(
            &interceptor,
            OsFunctionCall::ReadText(MontyPath::new("absent-dir/x".to_string())),
            &reach,
        );
        assert!(
            admit_and_perform(
                &interceptor,
                OsFunctionCall::ReadText(MontyPath::new(kept.to_string_lossy().into_owned())),
                &reach,
            )
            .is_ok()
        );
    }

    /// A metadata read whose leaf was swapped for a link after approval records `Failed`.
    #[test]
    fn a_metadata_read_of_a_leaf_swapped_for_a_link_records_failed() {
        let path = || MontyPath::new("f.txt".to_string());
        for call in [
            OsFunctionCall::Stat(path()),
            OsFunctionCall::Exists(path()),
            OsFunctionCall::IsFile(path()),
            OsFunctionCall::IsDir(path()),
            OsFunctionCall::IsSymlink(path()),
        ] {
            let (root, reach) = fixture();
            let leaf = home(&root).join("f.txt");
            std::fs::write(&leaf, "inside").expect("a file in the home");
            let approved = reach
                .approve(&leaf, "f.txt")
                .expect("the floor approves the path before the swap");
            std::fs::remove_file(&leaf).expect("remove the file");
            std::os::unix::fs::symlink(home(&root).join("elsewhere"), &leaf)
                .expect("a link in its place");
            let (result, _) = perform(&call, &approved);
            assert_eq!(result, FsResult::Failed, "{}", call.name());
        }
    }

    /// No effect follows a directory that a workload swapped for a link after approval.
    #[test]
    fn an_ancestor_swapped_for_a_link_after_approval_is_never_followed() {
        let path = |leaf: &str| MontyPath::new(format!("dir/{leaf}"));
        let calls = [
            OsFunctionCall::ReadText(path("f.txt")),
            OsFunctionCall::ReadBytes(path("f.txt")),
            OsFunctionCall::WriteText(PathStringDataArgs {
                path: path("f.txt"),
                data: "x".to_string(),
            }),
            OsFunctionCall::WriteBytes(PathBytesDataArgs {
                path: path("f.txt"),
                data: vec![1],
            }),
            OsFunctionCall::AppendText(PathStringDataArgs {
                path: path("f.txt"),
                data: "x".to_string(),
            }),
            OsFunctionCall::AppendBytes(PathBytesDataArgs {
                path: path("f.txt"),
                data: vec![1],
            }),
            OsFunctionCall::Stat(path("f.txt")),
            OsFunctionCall::Unlink(path("f.txt")),
            OsFunctionCall::Mkdir(MkdirCallArgs {
                path: path("new"),
                parents: false,
                exist_ok: false,
            }),
            OsFunctionCall::Rmdir(path("sub")),
            OsFunctionCall::Iterdir(path("sub")),
        ];
        for call in calls {
            let (root, reach) = fixture();
            let (approved, outside) = swap_for_a_link_after_approval(&root, &reach);
            let approved = match &call {
                OsFunctionCall::Rmdir(_) | OsFunctionCall::Iterdir(_) => {
                    approved.with_file_name("sub")
                }
                OsFunctionCall::Mkdir(_) => approved.with_file_name("new"),
                _ => approved,
            };

            let (result, resumed) = perform(&call, &approved);

            assert_ne!(
                result,
                FsResult::Completed,
                "{} followed the link",
                call.name()
            );
            assert!(
                matches!(resumed, ExtFunctionResult::Error(_)),
                "{} must raise, not return",
                call.name()
            );
            assert_eq!(
                std::fs::read_to_string(outside.join("f.txt")).expect("the outside file survives"),
                "secret",
                "{} reached the file outside the set",
                call.name()
            );
            assert!(
                outside.join("sub").is_dir(),
                "{} removed a directory outside",
                call.name()
            );
            assert!(
                !outside.join("new").exists(),
                "{} created a directory outside",
                call.name()
            );
        }

        for call in [
            OsFunctionCall::Exists(path("f.txt")),
            OsFunctionCall::IsFile(path("f.txt")),
        ] {
            let (root, reach) = fixture();
            let (approved, _) = swap_for_a_link_after_approval(&root, &reach);
            assert!(
                matches!(
                    returned(perform(&call, &approved).1),
                    Ok(MontyNode::Bool(false))
                ),
                "{} answered about the file outside the set",
                call.name()
            );
        }
    }

    /// No effect follows a leaf that a workload swapped for a link after approval.
    #[test]
    fn a_leaf_swapped_for_a_link_after_approval_is_never_followed() {
        let leaf = || MontyPath::new("f.txt".to_string());
        let calls = [
            OsFunctionCall::ReadText(leaf()),
            OsFunctionCall::ReadBytes(leaf()),
            OsFunctionCall::WriteText(PathStringDataArgs {
                path: leaf(),
                data: "x".to_string(),
            }),
            OsFunctionCall::WriteBytes(PathBytesDataArgs {
                path: leaf(),
                data: vec![1],
            }),
            OsFunctionCall::AppendText(PathStringDataArgs {
                path: leaf(),
                data: "x".to_string(),
            }),
            OsFunctionCall::AppendBytes(PathBytesDataArgs {
                path: leaf(),
                data: vec![1],
            }),
        ];
        for call in calls {
            let (root, reach) = fixture();
            let resolved = root.path().canonicalize().expect("the root resolves");
            let inside = home(&root).join("f.txt");
            std::fs::write(&inside, "inside").expect("a file in the home");
            std::fs::write(resolved.join("outside.txt"), "secret").expect("a file outside");
            let approved = reach
                .approve(&inside, "f.txt")
                .expect("the floor approves the path before the swap");
            std::fs::remove_file(&inside).expect("remove the approved file");
            std::os::unix::fs::symlink(resolved.join("outside.txt"), &inside).expect("a link out");

            let (result, resumed) = perform(&call, &approved);

            assert_ne!(
                result,
                FsResult::Completed,
                "{} followed the link",
                call.name()
            );
            assert!(
                matches!(resumed, ExtFunctionResult::Error(_)),
                "{} must raise, not return",
                call.name()
            );
            assert_eq!(
                std::fs::read_to_string(resolved.join("outside.txt"))
                    .expect("the outside file survives"),
                "secret",
                "{} reached the file outside the set",
                call.name()
            );
        }

        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        let inside = home(&root).join("f.txt");
        std::fs::write(&inside, "inside").expect("a file in the home");
        std::fs::write(resolved.join("outside.txt"), "secret").expect("a file outside");
        let approved = reach.approve(&inside, "f.txt").expect("approved");
        std::fs::remove_file(&inside).expect("remove the approved file");
        std::os::unix::fs::symlink(resolved.join("outside.txt"), &inside).expect("a link out");
        let answer = |call| returned(perform(&call, &approved).1);
        assert!(matches!(
            answer(OsFunctionCall::IsSymlink(leaf())),
            Ok(MontyNode::Bool(true))
        ));
        assert!(matches!(
            answer(OsFunctionCall::IsFile(leaf())),
            Ok(MontyNode::Bool(false))
        ));
    }

    /// An ancestor the operator may search but not list is still walked to its leaf.
    #[test]
    fn a_search_only_ancestor_is_still_walked() {
        use std::os::unix::fs::PermissionsExt as _;
        let (root, _) = fixture();
        let locked = home(&root).join("locked");
        std::fs::create_dir(&locked).expect("a directory in the home");
        std::fs::write(locked.join("f.txt"), "inside").expect("a file in it");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o311))
            .expect("make the directory search-only");

        let read = perform(
            &OsFunctionCall::ReadText(MontyPath::new("locked/f.txt".to_string())),
            &locked.join("f.txt"),
        );

        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755))
            .expect("restore the directory");
        assert!(
            matches!(returned(read.1), Ok(MontyNode::String(ref text)) if text == "inside"),
            "a search-only ancestor must not refuse the walk"
        );
    }

    /// A rename never lands in a directory that a workload swapped for a link after approval.
    #[test]
    fn a_rename_never_lands_in_a_directory_swapped_for_a_link() {
        let (root, reach) = fixture();
        let (approved, outside) = swap_for_a_link_after_approval(&root, &reach);
        let source = home(&root).join("dir-moved/f.txt");

        let renamed = rename_approved(
            &source,
            &approved.with_file_name("moved.txt"),
            RenameDestination::Unbound,
        );

        assert!(renamed.is_err(), "the rename followed the link");
        assert!(
            !outside.join("moved.txt").exists(),
            "the file landed outside the set"
        );
        assert!(source.exists(), "the source did not move");
    }

    /// `os.mkdir('d')` at a single level under an `fs:write` permit creates one directory.
    #[test]
    fn mkdir_creates_a_single_directory() {
        let (root, reach) = fixture();
        let policy = permissive();

        let result = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Mkdir(MkdirCallArgs {
                path: MontyPath::new("d".to_string()),
                parents: false,
                exist_ok: false,
            }),
            &reach,
        )
        .expect("a permitted single-level mkdir is performed");

        assert!(matches!(returned(result), Ok(MontyNode::None)));
        assert!(home(&root).join("d").is_dir(), "one directory was created");
    }

    /// `os.unlink` and `os.rmdir` remove a file and a directory under an `fs:delete` permit.
    #[test]
    fn unlink_and_rmdir_delete_within_the_home() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("gone.txt"), "x").expect("a file to remove");
        std::fs::create_dir(home(&root).join("gone-dir")).expect("a directory to remove");
        let policy = permissive();

        let unlinked = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Unlink(MontyPath::new("gone.txt".to_string())),
            &reach,
        )
        .expect("a permitted unlink is performed");
        assert!(matches!(returned(unlinked), Ok(MontyNode::None)));
        assert!(!home(&root).join("gone.txt").exists(), "the file is gone");

        let removed = admit_and_perform(
            &interceptor(&policy),
            OsFunctionCall::Rmdir(MontyPath::new("gone-dir".to_string())),
            &reach,
        )
        .expect("a permitted rmdir is performed");
        assert!(matches!(returned(removed), Ok(MontyNode::None)));
        assert!(
            !home(&root).join("gone-dir").exists(),
            "the directory is gone"
        );
    }

    /// `os.path.exists`, `Path.is_file`, and `Path.is_dir` each answer from real metadata.
    #[test]
    fn metadata_predicates_answer_from_real_metadata() {
        let (root, reach) = fixture();
        std::fs::write(home(&root).join("f.txt"), "x").expect("a file");
        std::fs::create_dir(home(&root).join("sub")).expect("a directory");
        let policy = permissive();

        let answer = |call| {
            admit_and_perform(&interceptor(&policy), call, &reach)
                .expect("a permitted metadata read is performed")
        };

        // `exists` is true for a present name and false for an absent one.
        assert!(matches!(
            returned(answer(OsFunctionCall::Exists(MontyPath::new(
                "f.txt".to_string()
            )))),
            Ok(MontyNode::Bool(true))
        ));
        assert!(matches!(
            returned(answer(OsFunctionCall::Exists(MontyPath::new(
                "absent".to_string()
            )))),
            Ok(MontyNode::Bool(false))
        ));

        // `is_file` distinguishes the file from the directory.
        assert!(matches!(
            returned(answer(OsFunctionCall::IsFile(MontyPath::new(
                "f.txt".to_string()
            )))),
            Ok(MontyNode::Bool(true))
        ));
        assert!(matches!(
            returned(answer(OsFunctionCall::IsFile(MontyPath::new(
                "sub".to_string()
            )))),
            Ok(MontyNode::Bool(false))
        ));

        // `is_dir` distinguishes the directory from the file.
        assert!(matches!(
            returned(answer(OsFunctionCall::IsDir(MontyPath::new(
                "sub".to_string()
            )))),
            Ok(MontyNode::Bool(true))
        ));
        assert!(matches!(
            returned(answer(OsFunctionCall::IsDir(MontyPath::new(
                "f.txt".to_string()
            )))),
            Ok(MontyNode::Bool(false))
        ));
    }

    /// **An environment read is refused**, because the box projects credential phantoms into the
    /// environment and the schema cannot name that authority.
    #[test]
    fn an_environment_read_is_refused_in_the_callers_spelling() {
        let (root, reach) = fixture();
        let home = home(&root);
        let policy = permissive();

        for call in [
            OsFunctionCall::Getenv(GetenvArgs {
                key: "HOME".to_string(),
                default: MontyObject::none(),
            }),
            OsFunctionCall::GetEnviron,
        ] {
            let name = call.name().to_string();
            let refusal = admit_and_perform(&interceptor(&policy), call, &reach)
                .expect_err("an environment read is not admitted, whatever policy says");
            let message = refusal.message().unwrap_or_default().to_string();
            assert!(
                message.contains(&name),
                "the refusal must name the environment call the script used: {message}"
            );
            assert!(
                !message.contains(home.to_str().expect("UTF-8")),
                "the box home must not reach a script through a refusal: {message}"
            );
        }
    }

    // The recorded `FsResult` is what a temporal rule later reads (`output.result`), so pin the
    // outcome `perform` reports per arm directly: reads, a rename, and a write or append that
    // fails to open are `Failed`; a write that fails after the descriptor was issued is
    // `Indeterminate`; success is `Completed`.

    /// A read that cannot complete records `Failed`.
    #[test]
    fn a_failed_read_records_failed() {
        let dir = tempfile::tempdir().expect("a scratch dir");
        let missing = dir
            .path()
            .canonicalize()
            .expect("the scratch dir resolves")
            .join("absent.bin");
        let (result, _) = perform(
            &OsFunctionCall::ReadBytes(MontyPath::new(missing.to_string_lossy().into_owned())),
            &missing,
        );
        assert_eq!(result, FsResult::Failed);
    }

    /// A write that cannot open its target records `Failed`, whichever arm made it.
    ///
    /// A directory target fails at the open (EISDIR), so nothing was written and the Shell door
    /// records the same failure as an `::error`.
    #[test]
    fn a_write_that_fails_to_open_records_failed() {
        let dir = tempfile::tempdir().expect("a scratch dir");
        let target = dir
            .path()
            .canonicalize()
            .expect("the scratch dir resolves")
            .join("a_directory");
        std::fs::create_dir(&target).expect("the directory");
        let path = MontyPath::new(target.to_string_lossy().into_owned());
        for call in [
            OsFunctionCall::WriteBytes(PathBytesDataArgs {
                path: path.clone(),
                data: vec![1, 2, 3],
            }),
            OsFunctionCall::WriteText(PathStringDataArgs {
                path,
                data: "abc".to_string(),
            }),
        ] {
            let (result, _) = perform(&call, &target);
            assert_eq!(result, FsResult::Failed, "{}", call.name());
        }
    }

    /// An append that cannot open its target records `Failed`, for the same reason.
    #[test]
    fn an_append_that_fails_to_open_records_failed() {
        let dir = tempfile::tempdir().expect("a scratch dir");
        let target = dir
            .path()
            .canonicalize()
            .expect("the scratch dir resolves")
            .join("a_directory");
        std::fs::create_dir(&target).expect("the directory");
        let (result, _) = perform(
            &OsFunctionCall::AppendBytes(PathBytesDataArgs {
                path: MontyPath::new(target.to_string_lossy().into_owned()),
                data: vec![1],
            }),
            &target,
        );
        assert_eq!(result, FsResult::Failed);
    }

    /// A write or append that fails after the descriptor was issued records `Indeterminate`.
    ///
    /// `/dev/full` opens, then refuses every byte with ENOSPC. `O_TRUNC` has already run by then,
    /// so a write can leave a truncated file, and "nothing happened" would be false.
    #[cfg(target_os = "linux")]
    #[test]
    fn a_write_that_fails_after_the_open_records_indeterminate() {
        let target = std::path::Path::new("/dev/full");
        let path = MontyPath::new(target.to_string_lossy().into_owned());
        for call in [
            OsFunctionCall::WriteBytes(PathBytesDataArgs {
                path: path.clone(),
                data: vec![1, 2, 3],
            }),
            OsFunctionCall::WriteText(PathStringDataArgs {
                path: path.clone(),
                data: "abc".to_string(),
            }),
            OsFunctionCall::AppendBytes(PathBytesDataArgs {
                path,
                data: vec![1],
            }),
        ] {
            let (result, _) = perform(&call, target);
            assert_eq!(result, FsResult::Indeterminate, "{}", call.name());
        }
    }

    /// **One failed write is one event kind through either door.** A rule keyed on `::error`
    /// guards a path against a probe whichever interpreter the workload picks; before this, the
    /// Shell recorded `error` and Monty recorded `response`, so the rule held on one door only.
    #[test]
    fn a_failed_write_trips_an_error_keyed_rule_through_either_door() {
        const TRIPWIRE: &str = r#"permit(principal, action, resource);
forbid(principal, action == Box::Action::"fs:write", resource)
when temporal { formerly within 3600s ( Box::Action::"fs:write"::error{ input.path: _ } ) };"#;

        for door in ["python", "shell"] {
            let (root, reach) = fixture();
            let home = home(&root);
            let policy = Arc::new(open_policy(vec![Policy {
                origin: PathBuf::from("door-parity.dw"),
                text: TRIPWIRE.to_string(),
            }]));
            std::fs::create_dir(home.join("a_directory")).expect("the directory");
            let python = interceptor(&policy);
            let write_to = |name: &str| {
                admit_and_perform(
                    &python,
                    OsFunctionCall::WriteText(PathStringDataArgs {
                        path: MontyPath::new(home.join(name).to_string_lossy().into_owned()),
                        data: "x".to_string(),
                    }),
                    &reach,
                )
            };
            write_to("control.txt").expect("no failure is in history, so a write is permitted");

            match door {
                "python" => {
                    let failed = write_to("a_directory").expect("the write is admitted");
                    assert!(
                        !matches!(failed, ExtFunctionResult::Return(_)),
                        "a write onto a directory fails"
                    );
                }
                _ => {
                    let source = home.to_string_lossy().into_owned();
                    let filesystem = Arc::new(
                        box_shell::Filesystem::serving(
                            crate::run::broker::shell::shell_filesystem().expect("a filesystem"),
                            &[(source.as_str(), "/work")],
                        )
                        .expect("a filesystem"),
                    );
                    let adapter = policy::ShellPolicyInterceptor::into_handle(
                        Arc::clone(&policy),
                        Principal::agent(),
                        GovernedBox::assigned("codex"),
                    );
                    let mut shell = box_shell::ShellKernel::over(filesystem, adapter).shell();
                    let runtime = tokio::runtime::Builder::new_current_thread()
                        .enable_all()
                        .build()
                        .expect("a runtime");
                    let output = tokio::task::LocalSet::new().block_on(&runtime, async {
                        shell.run("echo x > /work/a_directory").await
                    });
                    assert_ne!(output.status, 0, "{}", output.stderr);
                }
            }

            let refusal = write_to("after.txt").expect_err(&format!(
                "a failed {door} write must trip the error-keyed rule"
            ));
            assert_eq!(refusal.exc_type(), ExcType::PermissionError, "{door}");
        }
    }

    /// An open for writing that cannot open its path records `Failed` and raises at the open.
    #[test]
    fn a_failed_open_for_writing_records_failed() {
        let dir = tempfile::tempdir().expect("a scratch dir");
        let target = dir
            .path()
            .canonicalize()
            .expect("the scratch dir resolves")
            .join("a_directory");
        std::fs::create_dir(&target).expect("the directory");
        for mode in [
            monty_types::FileMode::Write(false),
            monty_types::FileMode::Append(false),
        ] {
            let (result, returned) = perform(
                &OsFunctionCall::Open(monty_types::OpenCallArgs {
                    path: MontyPath::new(target.to_string_lossy().into_owned()),
                    mode,
                }),
                &target,
            );
            assert_eq!(result, FsResult::Failed);
            let ExtFunctionResult::Error(exception) = returned else {
                panic!("a failed open raises");
            };
            assert_eq!(
                exception,
                io_exception(&io::Error::from_raw_os_error(libc::EISDIR)),
                "{mode:?}"
            );
        }
    }

    /// A successful read and a successful write both record `Completed`.
    #[test]
    fn a_successful_effect_records_completed() {
        let dir = tempfile::tempdir().expect("a scratch dir");
        let existing = dir
            .path()
            .canonicalize()
            .expect("the scratch dir resolves")
            .join("f.bin");
        std::fs::write(&existing, [1u8]).expect("seed a file");
        let (read_result, _) = perform(
            &OsFunctionCall::ReadBytes(MontyPath::new(existing.to_string_lossy().into_owned())),
            &existing,
        );
        assert_eq!(read_result, FsResult::Completed);

        let fresh = dir
            .path()
            .canonicalize()
            .expect("the scratch dir resolves")
            .join("out.bin");
        let (write_result, _) = perform(
            &OsFunctionCall::WriteBytes(PathBytesDataArgs {
                path: MontyPath::new(fresh.to_string_lossy().into_owned()),
                data: vec![9],
            }),
            &fresh,
        );
        assert_eq!(write_result, FsResult::Completed);
    }

    #[test]
    fn a_clock_read_returns_a_real_value_not_none() {
        let (_root, reach) = fixture();
        let policy = permissive();
        let ix = interceptor(&policy);

        let today =
            admit_and_perform(&ix, OsFunctionCall::DateToday, &reach).expect("date.today()");
        match returned(today) {
            Ok(MontyNode::Date(date)) => {
                assert!(date.year >= 2024, "a real date, not None: {}", date.year);
            }
            other => panic!("DateToday must return a Date, got {other:?}"),
        }

        let now = admit_and_perform(&ix, OsFunctionCall::DateTimeNow(None), &reach)
            .expect("datetime.now()");
        match returned(now) {
            Ok(MontyNode::DateTime(datetime)) => {
                assert_eq!(datetime.offset_seconds, None, "a naive now() has no offset");
                assert!(datetime.year >= 2024);
            }
            other => panic!("DateTimeNow must return a DateTime, got {other:?}"),
        }
    }
}
