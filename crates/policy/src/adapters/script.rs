//! Adapter from the policy facade to Monty's OS-call suspension seam.
//!
//! | | Shell adapter | this adapter |
//! |---|---|---|
//! | what arrives | `EffectAttempt` (the Shell already resolved it) | `OsFunctionCall` (a caller's spelling) |
//! | 1. classify | the granular `FsOperation` | `classify`, which also resolves the path |
//! | 2. decide | `PolicyEngine::decide` | `PolicyEngine::decide` |
//! | 3. permit or refuse | `Ok(EffectPermit)` / `Err(PermissionDenied)` | `Ok(ScriptPermit)` / `Err(ScriptRefusal)` |
//! | report | `EffectPermit::record_outcome` | [`ScriptPermit::record`] |
//! | unmapped input | denied | denied — and a *compile* error, see `classify` |
//!
//! [`Mediated`]: https://docs.rs/strands-shell

use std::path::{Path, PathBuf};

use monty_types::{ExcType, FileMode, MontyException, OsFunctionCall};

use crate::GovernedBox;
use crate::outcome::FsResult;
use crate::path::{ApprovedPath, normalize_virtual};
use crate::request::FsOperation;
use crate::{Decision, Outcome, PolicyEngine, Principal, Request, RequestId};

/// Binds one policy and Script principal to Monty's OS-call seam.
pub struct ScriptPolicyInterceptor<'p> {
    policy: &'p PolicyEngine,
    principal: Principal,
    /// Integration metadata for the box this boundary serves.
    governed: GovernedBox,
    /// The operator home a reported path is abbreviated against, when there is one.
    ///
    /// **Both interpreters must report the SAME spelling, or a rule cannot be authored.** The Shell
    /// reports `~/<relative>`; without this, a Python `fs:*` request carried the host path, so one
    /// `context.input.path` meant two different things depending on which alias served the request.
    /// That is fail-closed for a `permit` and **fail-open for a `forbid`**: a
    /// `forbid fs:read when path like "~/.ssh/*"` matched through `bin/zsh` and matched nothing
    /// through `bin/python3`.
    home: Option<std::path::PathBuf>,
}

/// One admitted Monty OS call, and the resolved identity it was admitted for.
#[must_use = "an admitted effect must report its outcome, or history loses it"]
#[derive(Debug)]
pub struct ScriptPermit<'p> {
    policy: &'p PolicyEngine,
    principal: Principal,
    /// Integration metadata for the box this boundary serves.
    governed: GovernedBox,
    admitted: Admitted,
    request_id: Option<RequestId>,
    source_move_id: Option<RequestId>,
    source_read_id: Option<RequestId>,
    removal_id: Option<RequestId>,
    /// Whether an outcome has been submitted, so `Drop` does not submit a second one.
    reported: bool,
}

/// What a permit remembers in order to record history.
#[derive(Debug)]
enum Admitted {
    /// A filesystem effect, against the path that was admitted.
    Filesystem {
        path: ApprovedPath,
        operation: FsOperation,
    },
    /// A rename whose source also owes its read outcome, and its move outcome when the rename fails.
    Rename {
        source_read_path: ApprovedPath,
        target_path: ApprovedPath,
        destination_removal: Option<FsOperation>,
    },
    /// A call with no resource a rule can name: a clock read, entropy, or a sleep.
    Ungoverned,
}

impl<'p> ScriptPolicyInterceptor<'p> {
    /// Bind a policy and principal to the seam.
    pub fn new(policy: &'p PolicyEngine, principal: Principal, governed: GovernedBox) -> Self {
        Self {
            policy,
            principal,
            governed,
            home: None,
        }
    }

    /// Report every path under `home` as `~/<relative>`, matching the Shell adapter.
    ///
    /// **Consuming, and both adapters must agree.** A path attribute whose spelling depends on which
    /// interpreter served the request cannot be authored against, and the asymmetry is fail-open for
    /// a `forbid`.
    #[must_use]
    pub fn reporting_under(mut self, home: impl Into<std::path::PathBuf>) -> Self {
        self.home = Some(home.into());
        self
    }

    /// Admit one suspended OS call.
    pub fn admit(&self, call: &OsFunctionCall) -> Result<ScriptPermit<'p>, ScriptRefusal> {
        let admitted = Self::classify(call, self.home.as_deref())
            .ok_or_else(|| ScriptRefusal::Unsupported(call.on_no_handler()))?;

        let admission = match &admitted {
            Admitted::Filesystem { path, operation } => self.policy.admit(
                &self.governed,
                &self.principal,
                &Request::Fs {
                    path,
                    operation: *operation,
                },
            ),
            Admitted::Rename { .. } => unreachable!("rename is admitted through admit_rename"),
            // The one kind admitted with no decision. See `Admitted::Ungoverned`.
            Admitted::Ungoverned => return Ok(self.permit(admitted, None)),
        };

        let request_id = admission.map_err(ScriptRefusal::Denied)?;
        Ok(self.permit(admitted, Some(request_id)))
    }

    /// The spelling a decision names for `path`.
    #[must_use]
    pub fn reported(&self, path: &str) -> String {
        resolve(path, self.home.as_deref()).reported().into_owned()
    }

    /// Issue a permit for an already-authorized effect.
    fn permit(&self, admitted: Admitted, request_id: Option<RequestId>) -> ScriptPermit<'p> {
        ScriptPermit {
            policy: self.policy,
            principal: self.principal.clone(),
            governed: self.governed.clone(),
            admitted,
            request_id,
            source_move_id: None,
            source_read_id: None,
            removal_id: None,
            reported: false,
        }
    }

    /// Resolve a call into the identity and verbs policy judges it under.
    fn classify(call: &OsFunctionCall, home: Option<&std::path::Path>) -> Option<Admitted> {
        let fs = |path: &str, operation| {
            Some(Admitted::Filesystem {
                path: resolve(path, home),
                operation,
            })
        };

        match call {
            // --- content reads ---
            OsFunctionCall::ReadText(p) | OsFunctionCall::ReadBytes(p) => {
                fs(p.as_str(), FsOperation::ReadContent)
            }

            // --- metadata reads ---
            //
            // `Stat` is metadata, not content: it is `read_metadata`, not
            // `read_content`. Upstream's glue maps it alongside content reads, which
            // makes an `fs:stat`-shaped rule permit `exists()` while refusing
            // `stat()`. Metadata is the enumeration channel and gets its own
            // operation so a rule can allow probing layout without disclosing bytes.
            //
            // `IsSymlink` answers a question about the link itself, without following
            // it. The vocabulary does not separate follow from no-follow — it starts
            // coarse — so every probe is one `read_metadata`.
            OsFunctionCall::Stat(p)
            | OsFunctionCall::Exists(p)
            | OsFunctionCall::IsFile(p)
            | OsFunctionCall::IsDir(p)
            | OsFunctionCall::IsSymlink(p) => fs(p.as_str(), FsOperation::ReadMetadata),

            // `resolve()` / `absolute()` perform no I/O — they are lexical path
            // arithmetic — but they answer a question about the namespace, so they are
            // metadata reads rather than content reads.
            OsFunctionCall::Resolve(p) | OsFunctionCall::Absolute(p) => {
                fs(p.as_str(), FsOperation::ReadMetadata)
            }

            // --- enumeration ---
            OsFunctionCall::Iterdir(p) => fs(p.as_str(), FsOperation::Enumerate),
            // `os.scandir`, `os.walk`, and `glob` read a bounded subtree in one call, returning
            // each entry's kind. One decision on the root cannot bound the descendants it
            // discloses, so the scan is refused here. A host serves it by admitting each listing
            // as an `Iterdir` and each entry as a `Stat`, as Shell `find` does.
            OsFunctionCall::Scan(_) => None,

            // --- content writes ---
            //
            // Writes, appends, and creating opens are one `write_content`: the
            // vocabulary does not separate create from truncate.
            OsFunctionCall::WriteText(a) => fs(a.path.as_str(), FsOperation::WriteContent),
            OsFunctionCall::WriteBytes(a) => fs(a.path.as_str(), FsOperation::WriteContent),
            OsFunctionCall::AppendText(a) => fs(a.path.as_str(), FsOperation::WriteContent),
            OsFunctionCall::AppendBytes(a) => fs(a.path.as_str(), FsOperation::WriteContent),
            // A binary file handle's write at its cursor changes content in place.
            OsFunctionCall::WriteBytesAt(a) => fs(a.path.as_str(), FsOperation::WriteContent),

            // `open()` is judged by its mode, and a read-write mode grants both
            // capabilities, so it is admitted as the write it is: authorizing it as a
            // read would disclose a mutation under a read-only permit.
            OsFunctionCall::Open(a) => fs(a.path.as_str(), open_effect(a.mode)),
            // Exclusive creation carries host permission bits that `write_content` does not
            // name, and no caller of this adapter performs it, so it is refused.
            OsFunctionCall::CreateExclusive(_) => None,

            // --- namespace mutation ---
            //
            // `Mkdir` names one path, so one decision covers it. `parents=True` does
            // not: it creates every missing ancestor, and admitting the leaf would let
            // a host doing the natural `create_dir_all(permit.path())` create
            // `/w/a` and `/w/a/b` with no decision at all. Refusing is the only
            // fail-closed answer available here, because `ScriptPermit` carries no way
            // to tell the caller "this one, but not recursively" — an obligation the
            // API cannot express is not an obligation.
            //
            // A script wanting a tree should create each level, which yields one
            // decision per directory. Admitting the whole walk would need a pair-style
            // attempt carrying every path, which the policy vocabulary does not have.
            OsFunctionCall::Mkdir(a) if a.parents => None,
            OsFunctionCall::Mkdir(a) => fs(a.path.as_str(), FsOperation::CreateDir),
            // Unlinking acts on the name, not on whatever it points at, so removing a
            // file and removing a directory stay distinct verbs.
            OsFunctionCall::Unlink(p) => fs(p.as_str(), FsOperation::RemoveFile),
            OsFunctionCall::Rmdir(p) => fs(p.as_str(), FsOperation::RemoveDir),

            // A rename has two identities and permission to move the source does not
            // carry permission to create the target. The caller admits each side, so
            // the pair is not classified here — see
            // [`ScriptPolicyInterceptor::admit_rename`].
            OsFunctionCall::Rename(_) => None,

            // --- environment ---
            //
            // `os.getenv("X")` and `os.environ` are **REFUSED**, not authorized.
            //
            // There is no `env:read` action in `policy/schema/actions.cedarschema`, so
            // there is no way to say "may read the environment" — and the obvious
            // workaround is unsound. Authorizing it as a read of a synthetic path like
            // `/<env>/X` fails because a script can *spell* that path:
            // `normalize_virtual_path("/<env>/X")` returns it unchanged, so one name
            // would cover two different effects. A rule meant for environment variables
            // would silently also permit a file read, and a broad `fs:read` rule would
            // silently permit reading the whole environment. Two effects sharing one
            // name is exactly the confusion an allowlist exists to prevent.
            //
            // Refusing is the fail-closed answer while the vocabulary is missing, and it
            // matters here specifically: the box projects credential *phantoms* into the
            // workload's environment (`box/src/boundary.rs`, `project_credentials`), so
            // "who may read the environment" is a real authorization question and not
            // one to answer by accident. The phantoms are not the secrets — the proxy
            // swaps them back at the boundary — but binding names and phantom values
            // are still not free to hand out.
            //
            // The fix is a schema addition (an `env:read` action over a variable-name
            // resource), after which this becomes an ordinary `fs`-style arm. Until then
            // a script that needs a value should be given it as a `MontyRun` input.
            // Pinned by `an_environment_read_is_refused_while_the_schema_cannot_name_it`.
            OsFunctionCall::Getenv(_) | OsFunctionCall::GetEnviron => None,

            // --- host modules ---
            //
            // A module, its stubs, or a host callable's type hints, served from a host search
            // path. The vocabulary names no module resource, so each is refused; a host that
            // serves no modules answers with `OsFunctionCall::no_handler_result` instead.
            OsFunctionCall::Import(_)
            | OsFunctionCall::ImportStubs(_)
            | OsFunctionCall::GetTypeHints(_) => None,

            // --- not governed ---
            OsFunctionCall::DateToday
            | OsFunctionCall::DateTimeNow(_)
            | OsFunctionCall::Time(_)
            | OsFunctionCall::Urandom(_)
            | OsFunctionCall::Sleep(_)
            | OsFunctionCall::SystemSleep(_)
            | OsFunctionCall::AsyncSleep(_)
            | OsFunctionCall::AsyncSystemSleep(_) => Some(Admitted::Ungoverned),
            // No catch-all arm, deliberately. `OsFunctionCall` is not `non_exhaustive`,
            // so this match is exhaustive and a variant added upstream is a *compile
            // error* here rather than a runtime denial. That is stronger than failing
            // closed: the new operation cannot reach a build at all until someone
            // states what it is. If upstream ever marks the enum `non_exhaustive`, add
            // `_ => None` — denied — and not a permissive default.
        }
    }

    /// Admit a rename, whose source content and two identities are authorized separately.
    ///
    /// `bound_at` answers what the rename replaces at the destination it is given, and the caller
    /// reads it only at a destination its floor approved.
    pub fn admit_rename(
        &self,
        call: &OsFunctionCall,
        bound_at: impl FnOnce(&Path) -> RenameDestination,
    ) -> Result<(PathBuf, PathBuf, ScriptPermit<'p>), ScriptRefusal> {
        let OsFunctionCall::Rename(args) = call else {
            return Err(ScriptRefusal::Unsupported(call.on_no_handler()));
        };

        let home = self.home.as_deref();
        let source = resolve(args.src.as_str(), home);
        let destination = resolve(args.dst.as_str(), home);

        let authorize = |request: &Request<'_>| {
            self.policy
                .admit(&self.governed, &self.principal, request)
                .map_err(ScriptRefusal::Denied)
        };

        // The source is being removed from its name, which is a write to it. It is decided
        // first, as Shell, native Linux and macOS do, so a refusal by any other rule still
        // leaves the source's `fs:move::request` in history for a watch to see.
        let source_move_id = authorize(&Request::Fs {
            path: &source,
            operation: FsOperation::Rename,
        })?;

        // A move of the source name still makes the source's bytes reachable through the
        // destination. Without this leg, a `forbid fs:read` on the source is laundered by a
        // permitted rename and a later read from the new name.
        let source_read_id = authorize(&Request::Fs {
            path: &source,
            operation: FsOperation::ReadContent,
        })?;

        // A name bound at the destination is removed by the rename, so that removal is
        // decided as `fs:delete` on the destination before the move onto it.
        let destination_removal = bound_at(destination.as_path()).removal();
        let removal_id = if let Some(removal) = destination_removal {
            let removal_id = authorize(&Request::Fs {
                path: &destination,
                operation: removal,
            })?;
            Some(removal_id)
        } else {
            None
        };

        let destination_id = authorize(&Request::Fs {
            path: &destination,
            operation: FsOperation::Rename,
        })?;

        let permit = ScriptPermit {
            policy: self.policy,
            principal: self.principal.clone(),
            governed: self.governed.clone(),
            admitted: Admitted::Rename {
                source_read_path: source.clone(),
                target_path: destination.clone(),
                destination_removal,
            },
            request_id: Some(destination_id),
            source_move_id: Some(source_move_id),
            source_read_id: Some(source_read_id),
            removal_id,
            reported: false,
        };
        Ok((
            source.as_path().to_path_buf(),
            destination.as_path().to_path_buf(),
            permit,
        ))
    }
}

/// What a rename finds bound at its destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RenameDestination {
    /// No name is bound, so the rename removes nothing.
    Unbound,
    /// A file, symlink, or other non-directory is bound.
    File,
    /// A directory is bound.
    Directory,
}

impl RenameDestination {
    /// Read what is bound at `path` without following a final symlink.
    ///
    /// An error other than not-found reports a file, so the removal leg is raised.
    #[must_use]
    pub fn bound_at(path: &Path) -> Self {
        match std::fs::symlink_metadata(path) {
            Ok(bound) if bound.is_dir() => Self::Directory,
            Ok(_) => Self::File,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Self::Unbound,
            Err(_) => Self::File,
        }
    }

    fn removal(self) -> Option<FsOperation> {
        match self {
            Self::Unbound => None,
            Self::File => Some(FsOperation::RemoveFile),
            Self::Directory => Some(FsOperation::RemoveDir),
        }
    }
}

/// Why a call was not admitted.
#[derive(Debug, Clone)]
pub enum ScriptRefusal {
    /// The call is not one this adapter admits.
    Unsupported(MontyException),
    /// Policy refused the effect.
    Denied(Decision),
}

impl ScriptRefusal {
    /// The `PermissionError` a script receives when this adapter renders the refusal itself.
    #[must_use]
    pub fn into_exception(self) -> MontyException {
        match self {
            Self::Unsupported(exception) => exception,
            Self::Denied(decision) => {
                MontyException::new(ExcType::PermissionError, Some(decision.to_string()))
            }
        }
    }
}

impl ScriptPermit<'_> {
    /// The resolved **virtual** path this effect was admitted for.
    #[must_use]
    pub fn path(&self) -> Option<&Path> {
        match &self.admitted {
            Admitted::Filesystem { path, .. } => Some(path.as_path()),
            Admitted::Rename { target_path, .. } => Some(target_path.as_path()),
            Admitted::Ungoverned => None,
        }
    }

    /// Report how the effect ended, submitting it as history.
    pub fn record(mut self, result: FsResult) -> Result<(), crate::PolicyError> {
        // Claim the report before submitting, so the `Drop` below does not submit a
        // second, contradictory outcome for the same effect.
        self.reported = true;
        self.submit(result)
    }

    fn record_fs_outcome(
        &self,
        request_id: &RequestId,
        path: &ApprovedPath,
        operation: FsOperation,
        result: FsResult,
    ) -> Result<(), crate::PolicyError> {
        let reported = path.reported();
        self.policy.record(
            &self.governed,
            &self.principal,
            request_id,
            &Outcome::Fs {
                path: std::path::Path::new(reported.as_ref()),
                operation,
                result,
            },
        )
    }

    /// Submit one outcome as history.
    fn submit(&self, result: FsResult) -> Result<(), crate::PolicyError> {
        let Some(request_id) = self.request_id.as_ref() else {
            // Ungoverned calls never submitted a policy request.
            return Ok(());
        };
        match &self.admitted {
            Admitted::Filesystem { path, operation } => {
                self.record_fs_outcome(request_id, path, *operation, result)
            }
            Admitted::Rename {
                source_read_path,
                target_path,
                destination_removal,
            } => {
                if let Some(source_read_id) = &self.source_read_id {
                    self.record_fs_outcome(
                        source_read_id,
                        source_read_path,
                        FsOperation::ReadContent,
                        result,
                    )?;
                }
                // **A failed rename records `::error` against the source's move as well.** A
                // completed rename reports one move, on the destination, as the Shell and the
                // native broker do, so the source move stays request-only on success.
                if result.response_result().is_none()
                    && let Some(source_move_id) = &self.source_move_id
                {
                    self.record_fs_outcome(
                        source_move_id,
                        source_read_path,
                        FsOperation::Rename,
                        result,
                    )?;
                }
                if let Some((removal, removal_id)) =
                    destination_removal.as_ref().zip(self.removal_id.as_ref())
                {
                    self.record_fs_outcome(removal_id, target_path, *removal, result)?;
                }
                self.record_fs_outcome(request_id, target_path, FsOperation::Rename, result)
            }
            // Nothing to report: an ungoverned call has no filesystem identity.
            Admitted::Ungoverned => Ok(()),
        }
    }
}

impl Drop for ScriptPermit<'_> {
    /// Record an admitted effect whose outcome was never reported.
    fn drop(&mut self) {
        if !self.reported && self.submit(FsResult::Indeterminate).is_err() {
            diagnostics::diag!(P0301, "policy outcome recording was not confirmed");
        }
    }
}

/// The path policy decides on, normalized so `.` and `..` cannot alias it.
///
/// This is the approval, and it is deliberately lexical. A script path lives in the
/// interpreter's **virtual** namespace, so `std::fs::canonicalize` would answer about a
/// different namespace. The normalizer is shared with
/// [`PathResolver::approve_virtual`](crate::PathResolver::approve_virtual), so the two
/// cannot drift.
///
/// It follows no symlink. The crate's `AGENTS.md` records that gap and names the two
/// directions it runs in; the host compares its own canonical result against this value
/// and refuses a difference.
fn resolve(path: &str, home: Option<&std::path::Path>) -> ApprovedPath {
    ApprovedPath::under_home(normalize_virtual(path), home)
}

/// The operation an `open()` mode performs. Every writing mode — write, append, and
/// `r+` update — is one `write_content`.
fn open_effect(mode: FileMode) -> FsOperation {
    match mode {
        FileMode::Read(_) => FsOperation::ReadContent,
        FileMode::Write(_)
        | FileMode::WriteUpdate(_)
        | FileMode::Append(_)
        | FileMode::AppendUpdate(_)
        | FileMode::ReadUpdate(_) => FsOperation::WriteContent,
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::PathBuf;
    use std::sync::{Arc, mpsc};
    use std::time::Duration;

    use dogwood_local_engine::fault_injection::{FaultInjector, FaultPoint};
    use monty_types::{MontyPath, PathStringDataArgs};

    use super::*;
    use crate::Policy;
    use crate::rerun;
    use crate::test_engine;

    const WARNING: &str = "policy: warning[P0301]: policy outcome recording was not confirmed";

    struct ReleaseOnDrop(Arc<FaultInjector>);

    impl Drop for ReleaseOnDrop {
        fn drop(&mut self) {
            self.0.release();
        }
    }

    fn sources() -> Vec<Policy> {
        vec![Policy {
            origin: PathBuf::from("script-store-faults.dw"),
            text: r#"permit(principal == Box::Agent::"self", action == Box::Action::"fs:write", resource);"#
                .to_string(),
        }]
    }

    fn write_text(path: &Path, data: &str) -> OsFunctionCall {
        OsFunctionCall::WriteText(PathStringDataArgs {
            path: MontyPath::new(path.to_str().expect("utf-8 path").to_string()),
            data: data.to_string(),
        })
    }

    fn interceptor(policy: &PolicyEngine) -> ScriptPolicyInterceptor<'_> {
        ScriptPolicyInterceptor::new(
            policy,
            Principal::agent(),
            GovernedBox::assigned("test-box"),
        )
    }

    #[test]
    fn a_rename_drop_records_each_uncertain_outcome_with_its_own_leg_id() {
        use crate::adapters::correlation_tests::{assert_pair, events, id};
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let policy = test_engine::open(
            vec![Policy {
                origin: PathBuf::from("rename-correlation.dw"),
                text: r#"
                permit(principal, action == Box::Action::"fs:read", resource);
                permit(principal, action == Box::Action::"fs:move", resource);
                permit(principal, action == Box::Action::"fs:delete", resource);
            "#
                .to_string(),
            }],
            &path,
        )
        .expect("policy opens");
        let call = OsFunctionCall::Rename(monty_types::RenameCallArgs {
            src: MontyPath::new("/work/source".to_string()),
            dst: MontyPath::new("/work/target".to_string()),
        });
        let (_, _, permit) = interceptor(&policy)
            .admit_rename(&call, |_| RenameDestination::File)
            .expect("all rename legs admitted");
        drop(permit);
        drop(policy);
        let events = events(&path);
        assert_eq!(events.len(), 7, "four requests and three existing outcomes");
        assert_pair(&events[1], &events[4]);
        assert_pair(&events[2], &events[5]);
        assert_pair(&events[3], &events[6]);
        assert_eq!(
            events[..4]
                .iter()
                .map(id)
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            4
        );
        assert!(
            events[4..].iter().all(|event| id(event) != id(&events[0])),
            "the source mutation remains request-only"
        );
    }

    /// A policy that permits every Box action, so only the adapter can refuse.
    fn permit_all(directory: &Path) -> PolicyEngine {
        test_engine::open(
            vec![Policy {
                origin: PathBuf::from("permit-all.dw"),
                text: "permit(principal, action, resource);".to_string(),
            }],
            &directory.join("dogwood.redb"),
        )
        .expect("policy opens")
    }

    /// A binary handle's positional write is judged as a content write on its path.
    #[test]
    fn a_positional_write_is_admitted_only_as_a_write() {
        let history = tempfile::tempdir().expect("history directory");
        let policy = test_engine::open(sources(), &history.path().join("dogwood.redb"))
            .expect("policy opens");
        let call = OsFunctionCall::WriteBytesAt(monty_types::WriteBytesAtArgs {
            path: MontyPath::new("/work/out.bin".to_string()),
            offset: 2,
            data: b"XY".to_vec(),
        });

        let permit = interceptor(&policy)
            .admit(&call)
            .expect("an fs:write permit admits it");
        assert_eq!(permit.path(), Some(Path::new("/work/out.bin")));
        permit.record(FsResult::Completed).expect("history records");

        let read_only = tempfile::tempdir().expect("history directory");
        let policy = test_engine::open(
            vec![Policy {
                origin: PathBuf::from("read-only.dw"),
                text: r#"permit(principal, action == Box::Action::"fs:read", resource);"#
                    .to_string(),
            }],
            &read_only.path().join("dogwood.redb"),
        )
        .expect("policy opens");
        assert!(
            matches!(
                interceptor(&policy).admit(&call),
                Err(ScriptRefusal::Denied(_))
            ),
            "a read permit does not admit a write"
        );
    }

    /// Calls the vocabulary cannot bound are refused even when every action is permitted.
    #[test]
    fn a_subtree_scan_exclusive_create_and_host_module_are_refused() {
        let history = tempfile::tempdir().expect("history directory");
        let policy = permit_all(history.path());
        let calls = [
            OsFunctionCall::Scan(monty_types::ScanArgs::listing(
                MontyPath::new("/work".to_string()),
                None,
                false,
            )),
            OsFunctionCall::CreateExclusive(monty_types::CreateExclusiveCallArgs {
                path: MontyPath::new("/work/new".to_string()),
                mode: "w".parse().expect("the mode parses"),
                permissions: 0o600,
            }),
            OsFunctionCall::Import(monty_types::ImportArgs::new("requests")),
            OsFunctionCall::ImportStubs(vec!["requests".to_string()]),
            OsFunctionCall::GetTypeHints(monty_types::TypeHintsTarget::Function(
                "fetch".to_string(),
            )),
        ];
        for call in calls {
            assert!(
                matches!(
                    interceptor(&policy).admit(&call),
                    Err(ScriptRefusal::Unsupported(_))
                ),
                "{} must be refused",
                call.name()
            );
        }
    }

    /// A rename that another rule refuses at the source's read still leaves the source's
    /// `fs:move::request` in history, as a Shell `mv` does, so a rule that watches the source by its
    /// original path fires on the denied attempt.
    #[test]
    fn a_rename_refused_at_the_source_read_still_records_the_source_move_request() {
        use crate::adapters::correlation_tests::events;
        let history = tempfile::tempdir().expect("history directory");
        let path = history.path().join("dogwood.redb");
        let policy = test_engine::open(
            vec![Policy {
                origin: PathBuf::from("rename-watch.dw"),
                text: r#"
                permit(principal, action, resource);
                @id("no_secret_read")
                forbid(principal, action == Box::Action::"fs:read", resource)
                when { context.input.path == "/work/secret" };
                @id("after_a_secret_move_attempt")
                forbid(principal, action == Box::Action::"fs:write", resource)
                when temporal {
                    formerly within 1h Box::Action::"fs:move"::request{ input.path: "/work/secret" }
                };
            "#
                .to_string(),
            }],
            &path,
        )
        .expect("policy opens");
        let interceptor = interceptor(&policy);
        let call = OsFunctionCall::Rename(monty_types::RenameCallArgs {
            src: MontyPath::new("/work/secret".to_string()),
            dst: MontyPath::new("/work/x".to_string()),
        });
        let write = write_text(Path::new("/work/other"), "data");

        assert!(
            interceptor.admit(&write).is_ok(),
            "no move attempt is in history yet"
        );
        assert!(
            matches!(
                interceptor.admit_rename(&call, |_| RenameDestination::Unbound),
                Err(ScriptRefusal::Denied(_))
            ),
            "the source read is forbidden"
        );
        let Err(denied) = interceptor.admit(&write) else {
            panic!("the watch fires on the refused attempt");
        };
        let denied = denied.into_exception();
        let message = format!("{denied:?}");
        assert!(message.contains("after_a_secret_move_attempt"), "{message}");
        drop(interceptor);
        drop(policy);
        let requests: Vec<(String, String)> = events(&path)
            .into_iter()
            .filter(|event| event.kind() == "request" && event.action() == "fs:move")
            .map(
                |event| match event.field_path(&["input".to_string(), "path".to_string()]) {
                    Some(dogwood_language::Value::String(path)) => {
                        (event.action().to_string(), path.to_string())
                    }
                    other => panic!("a request names its path: {other:?}"),
                },
            )
            .collect();
        assert_eq!(
            requests,
            vec![("fs:move".to_string(), "/work/secret".to_string())],
            "the refused rename leaves the source move request"
        );
    }

    /// A failed rename records `::error` against the source's read and move legs as well as the
    /// destination's, and a completed rename leaves the source move request-only, so a tripwire
    /// counting failed probes of a source sees a `Path.rename` and a count of moves sees one.
    #[test]
    fn a_failed_rename_records_its_errors_against_the_source_and_a_completed_one_does_not() {
        use crate::adapters::correlation_tests::events;
        for (result, kind) in [
            (FsResult::Completed, "response"),
            (FsResult::Failed, "error"),
        ] {
            let history = tempfile::tempdir().expect("history directory");
            let path = history.path().join("dogwood.redb");
            let policy = test_engine::open(
                vec![Policy {
                    origin: PathBuf::from("rename-outcomes.dw"),
                    text: r#"
                    permit(principal, action == Box::Action::"fs:read", resource);
                    permit(principal, action == Box::Action::"fs:move", resource);
                "#
                    .to_string(),
                }],
                &path,
            )
            .expect("policy opens");
            let call = OsFunctionCall::Rename(monty_types::RenameCallArgs {
                src: MontyPath::new("/work/source".to_string()),
                dst: MontyPath::new("/work/target".to_string()),
            });
            let (_, _, permit) = interceptor(&policy)
                .admit_rename(&call, |_| RenameDestination::Unbound)
                .expect("all three rename legs admitted");
            permit.record(result).expect("rename records");
            drop(policy);
            let outcomes: Vec<(String, String, String)> = events(&path)
                .into_iter()
                .filter(|event| event.kind() != "request")
                .map(|event| {
                    let path = match event.field_path(&["input".to_string(), "path".to_string()]) {
                        Some(dogwood_language::Value::String(path)) => path.to_string(),
                        other => panic!("an outcome names its path: {other:?}"),
                    };
                    (event.kind().to_string(), event.action().to_string(), path)
                })
                .collect();
            let expected =
                |action: &str, path: &str| (kind.to_string(), action.to_string(), path.to_string());
            let mut want = vec![expected("fs:read", "/work/source")];
            if kind == "error" {
                want.push(expected("fs:move", "/work/source"));
            }
            want.push(expected("fs:move", "/work/target"));
            assert_eq!(outcomes, want, "{result:?}");
        }
    }

    #[test]
    fn a_slow_store_holds_the_effect_until_decide_returns() {
        let history = tempfile::tempdir().expect("history directory");
        let workspace = tempfile::tempdir().expect("workspace");
        let target = workspace.path().join("held.txt");
        let faults = Arc::new(FaultInjector::new());
        let engine = crate::dogwood::DogwoodEngine::open_with_faults(
            &history.path().join("dogwood.redb"),
            Arc::clone(&faults),
        )
        .expect("history opens");
        let policy = PolicyEngine::open_over(sources(), Vec::new(), engine).expect("policy opens");
        let interceptor = interceptor(&policy);
        let call = write_text(&target, "after the verdict");
        let (performed, effects) = mpsc::channel();

        faults.arm(FaultPoint::AppendBeforeCommit);
        std::thread::scope(|scope| {
            let _release = ReleaseOnDrop(Arc::clone(&faults));
            scope.spawn(|| {
                let permit = interceptor.admit(&call).expect("the write is permitted");
                fs::write(
                    permit.path().expect("a filesystem permit carries its path"),
                    "after the verdict",
                )
                .expect("the effect runs");
                permit
                    .record(FsResult::Completed)
                    .expect("the outcome records");
                performed.send(()).expect("the test is waiting");
            });
            assert!(
                faults.wait_until_reached(Duration::from_secs(30)),
                "the decision must reach the store's append"
            );
            assert!(
                matches!(
                    effects.recv_timeout(Duration::from_millis(200)),
                    Err(mpsc::RecvTimeoutError::Timeout)
                ),
                "no verdict may return while the store blocks"
            );
            assert!(
                !target.exists(),
                "the effect must not run before the decision is durable"
            );
            faults.release();
            effects
                .recv_timeout(Duration::from_secs(30))
                .expect("the decision completes once the store resumes");
        });

        assert_eq!(
            fs::read_to_string(&target).expect("the effect ran once the store resumed"),
            "after the verdict"
        );
    }

    #[test]
    fn a_failed_record_returns_the_store_fault_to_the_caller() {
        let history = tempfile::tempdir().expect("history directory");
        let workspace = tempfile::tempdir().expect("workspace");
        let target = workspace.path().join("written.txt");
        let policy = test_engine::open(sources(), &history.path().join("dogwood.redb"))
            .expect("policy opens");
        let interceptor = interceptor(&policy);
        let permit = interceptor
            .admit(&write_text(&target, "kept"))
            .expect("the write is permitted");
        fs::write(
            permit.path().expect("a filesystem permit carries its path"),
            "kept",
        )
        .expect("the effect runs");

        policy.poison_store_for_test();

        let error = permit
            .record(FsResult::Completed)
            .expect_err("a store fault must reach the caller");
        assert!(error.to_string().contains("poisoned"), "{error}");
        let refusal = interceptor
            .admit(&write_text(&target, "again"))
            .expect_err("nothing is admitted after the store fault");
        assert!(
            refusal
                .into_exception()
                .message()
                .unwrap_or_default()
                .ends_with(" because the request could not be evaluated."),
        );
    }

    #[test]
    #[ignore = "runs only as the child process that a_failed_record_warns_once_and_names_no_path starts through rerun::stderr_of"]
    fn two_permits_meet_a_failed_store() {
        let history = tempfile::tempdir().expect("history directory");
        let workspace = tempfile::tempdir().expect("workspace");
        let secret = workspace.path().join("api-key.txt");
        let policy = test_engine::open(sources(), &history.path().join("dogwood.redb"))
            .expect("policy opens");
        let interceptor = interceptor(&policy);
        let reported = interceptor
            .admit(&write_text(&secret, "hunter2"))
            .expect("the first write is permitted");
        let dropped = interceptor
            .admit(&write_text(&secret, "hunter2"))
            .expect("the second write is permitted");

        policy.poison_store_for_test();

        assert!(reported.record(FsResult::Completed).is_err());
        drop(dropped);
    }

    #[test]
    fn a_failed_record_warns_once_and_names_no_path() {
        let stderr = rerun::stderr_of(&rerun::test_name(
            module_path!(),
            "two_permits_meet_a_failed_store",
        ));
        let warnings: Vec<&str> = stderr
            .lines()
            // The adapters' only warning; every other policy line is the engine's own.
            .filter(|line| line.contains("policy outcome recording was not confirmed"))
            .collect();
        assert_eq!(warnings, vec![WARNING], "{stderr}");
        assert!(
            !stderr.contains("api-key") && !stderr.contains("hunter2"),
            "{stderr}"
        );
    }
}
