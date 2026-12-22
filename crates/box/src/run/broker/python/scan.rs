//! Subtree scans (`os.scandir`, `os.walk`, `Path.walk`, `Path.glob`, `Path.rglob`), walked by
//! the box one decision at a time.
//!
//! | Scan step | Admitted as | Decision |
//! |---|---|---|
//! | Describe a path | `os.stat` on it | `fs:read` `read_metadata` |
//! | List a directory | `os.listdir` on it, then `os.stat` on each entry | `fs:read` `enumerate`, then `read_metadata` for each entry |
//!
//! Monty's `collect_scan` decides which directories a scan reads, honouring its depth and glob
//! pattern. A listing that policy or the reach floor refuses reads as an empty directory, and an
//! entry it refuses to describe is left out, as Shell `find` skips both. A refused or missing root
//! fails the whole scan.

use std::sync::atomic::Ordering;

use monty_types::scan::{EntryInfo, Listing, ScanArgs, ScanSource, collect_scan};
use monty_types::{
    ExcType, ExtFunctionResult, MontyException, MontyObject, MontyPath, OsFunctionCall,
};

use super::effects::{MontyPep, admit_and_perform};
use crate::run::broker::reach::Reach;

/// Most decisions one script's scans make in total, so scans cannot flood history.
pub(super) const MAX_SCAN_ENTRIES: usize = 10_000;

/// Most entries one scan's selector visits, bounding work over listings already admitted.
const MAX_SCAN_VISITS: usize = 100_000;

/// Most bytes of glob state one scan may hold, bounding a pathological pattern.
const MAX_SCAN_STATE_BYTES: usize = 64 * 1024 * 1024;

/// Walk the subtree `args` names, admitting each step, and answer with what was admitted.
pub(super) fn serve(
    interceptor: &MontyPep<'_>,
    args: &ScanArgs,
    reach: &Reach,
) -> Result<ExtFunctionResult, MontyException> {
    let mut source = GovernedTree {
        interceptor,
        reach,
        root: args.path.as_str(),
        bytes: 0,
        visits: 0,
        root_failure: None,
    };
    let reply = collect_scan(args, &mut source)?;
    // A refused root is the script's own error, as a refused `listdir` is: `os.scandir` raises it,
    // a walk hands it to `onerror`, and a glob skips it, as CPython does for an unreadable root.
    if let Some(failure) = source.root_failure {
        return Err(failure);
    }
    match reply {
        Some(reply) => Ok(ExtFunctionResult::Return(reply.into_object())),
        None => Err(MontyException::new(
            ExcType::FileNotFoundError,
            Some(format!("{}: no such file or directory", args.path.as_str())),
        )),
    }
}

/// The real tree under a scan's root, read through policy and the reach floor.
struct GovernedTree<'s, 'p> {
    interceptor: &'s MontyPep<'p>,
    reach: &'s Reach,
    /// The root as the script spelled it, so each step is spelled as a `listdir` of it would be.
    root: &'s str,
    bytes: usize,
    visits: usize,
    /// Why the root could not be described or listed, when it could not.
    root_failure: Option<MontyException>,
}

impl GovernedTree<'_, '_> {
    /// The script-side spelling of `relative`, a path below the root (`""` is the root).
    fn spelled(&self, relative: &str) -> String {
        match relative {
            "" => self.root.to_string(),
            _ if self.root.is_empty() => relative.to_string(),
            _ if self.root.ends_with('/') => format!("{}{relative}", self.root),
            _ => format!("{}/{relative}", self.root),
        }
    }

    /// Spend one unit of the script's scan budget, or fail the scan once it is spent.
    ///
    /// **Charged before the decision it pays for**, so a script's scans make at most
    /// `MAX_SCAN_ENTRIES` decisions however many scans it runs or entries a directory holds.
    fn charge_decision(&self) -> Result<(), MontyException> {
        let spent = self.interceptor.scan_budget.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |left| left.checked_sub(1),
        );
        // Not an `OSError`, so a walk or glob raises it rather than reading a partial tree.
        spent.map(drop).map_err(|_| {
            MontyException::new(
                ExcType::RuntimeError,
                Some(format!(
                    "script exceeded its limit of {MAX_SCAN_ENTRIES} scan decisions; list each \
                     directory instead"
                )),
            )
        })
    }

    /// Admit and perform one call, remembering why the root failed when it names the root.
    ///
    /// A refusal always counts; a performed call that failed counts only when `failed_counts`, so
    /// a root whose `stat` finds nothing reads as missing rather than as an error.
    fn step(
        &mut self,
        relative: &str,
        call: OsFunctionCall,
        failed_counts: bool,
    ) -> Result<Option<MontyObject>, MontyException> {
        self.charge_decision()?;
        let failure = match admit_and_perform(self.interceptor, call, self.reach) {
            Ok(ExtFunctionResult::Return(value)) => return Ok(Some(value)),
            Ok(ExtFunctionResult::Error(error)) if failed_counts => error,
            Ok(_) => return Ok(None),
            Err(refusal) => refusal,
        };
        if relative.is_empty() && self.root_failure.is_none() {
            self.root_failure = Some(failure);
        }
        Ok(None)
    }

    /// Describe one path through an `os.stat`, as Shell `find` describes each path it visits.
    fn describe(&mut self, relative: &str) -> Result<Option<EntryInfo>, MontyException> {
        let spelled = MontyPath::new(self.spelled(relative));
        let Some(stat) = self.step(relative, OsFunctionCall::Stat(spelled), false)? else {
            return Ok(None);
        };
        let kind = stat
            .as_ref()
            .items()
            .and_then(|fields| fields.first()?.as_int())
            .and_then(|mode| libc::mode_t::try_from(mode).ok())
            .map(|mode| mode & libc::S_IFMT);
        Ok(kind.map(|kind| EntryInfo {
            is_dir: kind == libc::S_IFDIR,
            is_file: kind == libc::S_IFREG,
            // The floor admits no symbolic link, so a described entry is never one.
            is_symlink: kind == libc::S_IFLNK,
        }))
    }
}

impl ScanSource for GovernedTree<'_, '_> {
    type Error = MontyException;

    fn list(&mut self, dir: &str) -> Result<Option<Listing>, MontyException> {
        let spelled = MontyPath::new(self.spelled(dir));
        let Some(names) = self.step(dir, OsFunctionCall::Iterdir(spelled), true)? else {
            return Ok(None);
        };
        let names: Vec<String> = names
            .as_ref()
            .items()
            .unwrap_or_default()
            .iter()
            .filter_map(|name| name.as_str().map(str::to_string))
            .collect();
        let mut entries = Vec::with_capacity(names.len());
        for name in names {
            let relative = if dir.is_empty() {
                name.clone()
            } else {
                format!("{dir}/{name}")
            };
            // An entry the box may not describe is left out, as a listing omits nothing else.
            if let Some(info) = self.describe(&relative)? {
                entries.push((name, info));
            }
        }
        Ok(Some(entries.into()))
    }

    fn lookup(&mut self, path: &str) -> Result<Option<EntryInfo>, MontyException> {
        self.describe(path)
    }

    /// Bounds the selector's work over listings already admitted; decisions are charged in `step`.
    fn visit(&mut self) -> Result<(), MontyException> {
        self.visits += 1;
        if self.visits > MAX_SCAN_VISITS {
            return Err(MontyException::new(
                ExcType::RuntimeError,
                Some(format!(
                    "scan exceeded its limit of {MAX_SCAN_VISITS} entries visited"
                )),
            ));
        }
        Ok(())
    }

    fn charge(&mut self, bytes: usize) -> Result<(), MontyException> {
        self.bytes = self.bytes.saturating_add(bytes);
        if self.bytes > MAX_SCAN_STATE_BYTES {
            return Err(MontyException::new(
                ExcType::MemoryError,
                Some("scan pattern exceeded its memory limit".to_string()),
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use monty_types::scan::{ScanReply, parse_scan_reply};
    use policy::{GovernedBox, Policy, PolicyEngine, Principal, ScriptPolicyInterceptor};

    use super::*;
    use crate::run::broker::python::tests::{fixture, permissive};
    use crate::run::telemetry::DecisionRecorder;
    use crate::test_support::open_policy;

    fn home(root: &tempfile::TempDir) -> PathBuf {
        root.path()
            .canonicalize()
            .expect("the root resolves")
            .join("home")
    }

    fn interceptor(policy: &PolicyEngine) -> MontyPep<'_> {
        MontyPep {
            policy: ScriptPolicyInterceptor::new(
                policy,
                Principal::agent(),
                GovernedBox::assigned("codex"),
            ),
            recorder: DecisionRecorder::discarding(),
            scan_budget: MAX_SCAN_ENTRIES.into(),
        }
    }

    /// A tree under the home: `d/a.txt`, `d/sub/b.txt`, and `d/secret/key`.
    fn tree(home: &Path) {
        std::fs::create_dir_all(home.join("d/sub")).expect("a subdirectory");
        std::fs::create_dir_all(home.join("d/secret")).expect("a secret directory");
        std::fs::write(home.join("d/a.txt"), "a").expect("a file");
        std::fs::write(home.join("d/sub/b.txt"), "b").expect("a nested file");
        std::fs::write(home.join("d/secret/key"), "k").expect("a secret file");
    }

    fn walk(
        policy: &PolicyEngine,
        reach: &Reach,
        budget: usize,
    ) -> Result<Vec<String>, MontyException> {
        let args = ScanArgs::listing(MontyPath::new("d".to_string()), None, false);
        let interceptor = interceptor(policy);
        interceptor.scan_budget.store(budget, Ordering::Relaxed);
        let ExtFunctionResult::Return(reply) = serve(&interceptor, &args, reach)? else {
            panic!("a scan answers with a value");
        };
        let Ok(ScanReply::Tree(entries)) = parse_scan_reply(&reply) else {
            panic!("a listing scan answers with a tree");
        };
        Ok(entries.into_iter().map(|entry| entry.path).collect())
    }

    fn forbidding(rule: &str) -> PolicyEngine {
        open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: format!("permit(principal, action, resource);\n{rule}"),
        }])
    }

    /// Under a permissive policy, a scan returns the whole tree with each entry's kind.
    #[test]
    fn a_scan_returns_the_tree_it_may_read() {
        let (root, reach) = fixture();
        tree(&home(&root));

        let paths = walk(&permissive(), &reach, MAX_SCAN_ENTRIES).expect("the scan is served");

        assert_eq!(
            paths,
            ["", "a.txt", "secret", "secret/key", "sub", "sub/b.txt"]
        );
    }

    /// **A rule about a directory inside the tree still applies**, because each listing is its
    /// own decision: the forbidden directory's contents are left out and the rest is walked.
    #[test]
    fn a_forbidden_listing_inside_the_tree_is_left_out() {
        let (root, reach) = fixture();
        tree(&home(&root));
        let policy = forbidding(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
               when { context.input.operation == Box::FsReadOperation::"enumerate" && context.input.path like "*/secret" };"#,
        );

        let paths = walk(&policy, &reach, MAX_SCAN_ENTRIES).expect("the scan is served");

        assert_eq!(paths, ["", "a.txt", "secret", "sub", "sub/b.txt"]);
    }

    /// **A rule about one entry still applies**, because each entry is described by its own
    /// metadata decision: an entry the script may not stat is not in the reply.
    #[test]
    fn a_forbidden_entry_inside_the_tree_is_left_out() {
        let (root, reach) = fixture();
        tree(&home(&root));
        let policy = forbidding(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
               when { context.input.path like "*/secret/key" };"#,
        );

        let paths = walk(&policy, &reach, MAX_SCAN_ENTRIES).expect("the scan is served");

        assert_eq!(paths, ["", "a.txt", "secret", "sub", "sub/b.txt"]);
    }

    /// **Each step is its own decision, and only one**: a scan of the tree records one decision
    /// for each path it describes and one more for each directory it lists, as Shell `find` does.
    #[test]
    fn a_scan_records_one_decision_per_described_path_and_per_listed_directory() {
        let (root, reach) = fixture();
        let home = home(&root);
        tree(&home);
        let policy = permissive();
        let interceptor = interceptor(&policy);
        let args = ScanArgs::listing(MontyPath::new("d".to_string()), None, false);

        serve(&interceptor, &args, &reach).expect("the scan is served");

        let prefix = format!("{}/", home.display());
        let mut decided: Vec<String> = interceptor
            .recorder
            .recorded()
            .iter()
            .map(|record| {
                let (action, resource, _, _, _) = record.parts();
                assert_eq!(action, r#"Box::Action::"fs:read""#);
                resource
                    .strip_prefix(&prefix)
                    .unwrap_or(resource)
                    .to_string()
            })
            .collect();
        decided.sort();
        assert_eq!(
            decided,
            [
                "d",
                "d",
                "d/a.txt",
                "d/secret",
                "d/secret",
                "d/secret/key",
                "d/sub",
                "d/sub",
                "d/sub/b.txt"
            ]
        );
    }

    /// The documented limit is the one the box enforces.
    #[test]
    fn the_scan_budget_is_the_documented_ten_thousand_decisions() {
        assert_eq!(MAX_SCAN_ENTRIES, 10_000);
        let page = include_str!("../../../../../../docs/user/monty.md");
        assert!(page.contains("10,000 scan decisions in total"));
    }

    /// A root the script may not list fails the scan with the refusal, as `os.listdir` would.
    #[test]
    fn a_refused_root_raises_the_refusal() {
        let (root, reach) = fixture();
        tree(&home(&root));
        let policy = forbidding(
            r#"forbid(principal, action == Box::Action::"fs:read", resource)
               when { context.input.operation == Box::FsReadOperation::"enumerate" && context.input.path like "*/d" };"#,
        );

        let refusal = walk(&policy, &reach, MAX_SCAN_ENTRIES).expect_err("the root is refused");

        assert_eq!(refusal.exc_type(), ExcType::PermissionError);
    }

    /// A missing root raises `FileNotFoundError`.
    #[test]
    fn a_missing_root_raises_file_not_found() {
        let (_root, reach) = fixture();

        let refusal = walk(&permissive(), &reach, MAX_SCAN_ENTRIES).expect_err("there is no root");

        assert_eq!(refusal.exc_type(), ExcType::FileNotFoundError);
    }

    /// **The budget bounds decisions, not visits**: a scan stops before the decision that would
    /// overspend it, and a scan on a spent budget makes no decision at all.
    #[test]
    fn a_scan_makes_no_decision_beyond_the_scripts_budget() {
        let (root, reach) = fixture();
        tree(&home(&root));
        let policy = permissive();
        let args = ScanArgs::listing(MontyPath::new("d".to_string()), None, false);

        // The tree takes nine decisions: see the per-step test.
        let full = interceptor(&policy);
        full.scan_budget.store(9, Ordering::Relaxed);
        serve(&full, &args, &reach).expect("nine decisions fit a budget of nine");
        assert_eq!(full.recorder.recorded().len(), 9);

        let short = interceptor(&policy);
        short.scan_budget.store(4, Ordering::Relaxed);
        let refusal = serve(&short, &args, &reach).expect_err("nine decisions exceed four");
        assert_eq!(refusal.exc_type(), ExcType::RuntimeError);
        assert_eq!(
            short.recorder.recorded().len(),
            4,
            "the cap bounds decisions"
        );

        for _ in 0..3 {
            serve(&short, &args, &reach).expect_err("the budget is spent");
        }
        assert_eq!(
            short.recorder.recorded().len(),
            4,
            "a spent budget makes no more decisions"
        );
    }

    /// The budget is the script's, so a second scan spends what the first one left.
    #[test]
    fn scans_share_one_budget_across_the_script() {
        let (root, reach) = fixture();
        tree(&home(&root));
        let policy = permissive();
        let interceptor = interceptor(&policy);
        interceptor.scan_budget.store(17, Ordering::Relaxed);
        let args = ScanArgs::listing(MontyPath::new("d".to_string()), None, false);

        serve(&interceptor, &args, &reach).expect("the first scan's nine decisions fit");
        let refusal = serve(&interceptor, &args, &reach).expect_err("the second does not");

        assert_eq!(refusal.exc_type(), ExcType::RuntimeError);
    }
}
