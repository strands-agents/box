//! The reachable set: what the interpreters may name, and the one resolver over it.
//!
//! One directory has one name for every participant. The agent's home keeps its host path,
//! because an environment variable must be true for the process that reads it: the workload's
//! own syscalls resolve these strings directly, so the Shell must report the same one or the agent
//! reads two names for one directory.
//!
//! **`HOME` and the working directory are two questions.** `HOME` is the agent's home, which is the
//! operator's own unless `[agent] env.HOME` names another directory, and every participant reads the
//! same string for it. `PWD` is the workspace, because that is where the operator's policy names
//! paths — so [`Reach::working_directory`] answers `PWD` and relative-path rooting, and
//! [`Reach::home_variable`] answers `HOME`.
//!
//! The accessors stay separate because the agent's home and the operator home answer different
//! questions. The interpreters report paths under the operator home relative to that home, so
//! checked-in policy remains portable.
//!
//! [`Reach`] holds that set once and both interpreters share it, so the two cannot
//! drift. It also holds the one [`PathResolver`], which is the floor **beneath** policy:
//! it translates the visible home prefix into its canonical host identity, refuses
//! other non-canonical spellings, and refuses an identity outside every
//! declared root. Policy decides first; this cannot widen what policy allowed,
//! and no `permit` can open it.

use std::borrow::Cow;
use std::fmt;
use std::io;
use std::path::{Component, Path, PathBuf};

use policy::{PathRefusal, PathResolver};

use crate::record::config::AuthoritySource;
use crate::record::layout::{disk_identity, has_ancestor_among, lies_within};
use crate::run::broker::invalid_input;
use crate::run::commands::CommandMutationRefusal;

/// The set of paths the interpreters may name, and the resolver that admits one.
#[derive(Debug)]
pub(super) struct Reach {
    /// The agent's home, at its host path. One string for the workload, the Shell, and Monty.
    home: String,

    /// The canonical host identity that backs the home's visible spelling.
    home_source: String,

    /// The one resolver over every hosted filesystem root.
    resolver: PathResolver,

    /// The deny floor: roots no path may resolve into, whatever policy says.
    forbidden: Vec<PathBuf>,

    /// The on-disk identities of the deny floor's roots that existed when the set was declared.
    forbidden_identities: Vec<(u64, u64)>,

    /// The exact authority-source identities that this run loaded.
    forbidden_exactly: Vec<AuthoritySource>,

    commands: std::sync::Arc<crate::run::commands::ConfiguredCommands>,
    installation: Option<std::sync::Arc<crate::run::installation::TrustedInstallation>>,

    /// The host trust the egress gateway reads, which no interpreter may change.
    upstream_trust: Vec<PathBuf>,

    /// The on-disk identities of the host trust paths that existed when the set was declared.
    upstream_trust_identities: Vec<(u64, u64)>,

    /// The on-disk identities of each host trust path and its existing ancestors.
    upstream_trust_enclosing: Vec<(u64, u64)>,

    /// The host paths `[protected]` names, which no interpreter may change.
    protected: crate::record::config::protected::Protected,

    /// The on-disk identities of the protected paths that existed when the set was declared.
    protected_identities: Vec<(u64, u64)>,

    /// The on-disk identities of each protected path and its existing ancestors, sorted.
    protected_enclosing: Vec<(u64, u64)>,

    /// The operator home both interpreters may name under policy.
    shared: Option<String>,

    /// The directory a relative path means: the workspace, when the box has one.
    working: Option<String>,

    /// Canonical agent receiving roots retained from the run's filesystem approval.
    receiving: Vec<String>,
}

impl Reach {
    /// Declare the reachable set from the agent's home, the operator home, and the workspace.
    #[cfg(test)]
    pub(super) fn over(
        home: &Path,
        operator_home: Option<&Path>,
        working: Option<&Path>,
    ) -> io::Result<Self> {
        Self::over_with_floor(home, operator_home, working, None, &[], &[])
    }

    pub(super) fn over_box(
        home: &Path,
        operator_home: Option<&Path>,
        working: Option<&Path>,
        box_root: &Path,
        protected_sources: &[AuthoritySource],
        receiving: &[PathBuf],
    ) -> io::Result<Self> {
        Self::over_with_floor(
            home,
            operator_home,
            working,
            Some(box_root),
            protected_sources,
            receiving,
        )
    }

    fn over_with_floor(
        home: &Path,
        operator_home: Option<&Path>,
        working: Option<&Path>,
        box_root: Option<&Path>,
        protected_sources: &[AuthoritySource],
        receiving: &[PathBuf],
    ) -> io::Result<Self> {
        let home_text = utf8(home, "the agent's home")?;

        let canonical_home = home.canonicalize().map_err(|source| {
            invalid_input(format!(
                "the agent's home {home_text} could not be resolved: {source}"
            ))
        })?;
        let home_source = utf8(&canonical_home, "the resolved home")?;

        if home_text != home_source
            && receiving
                .iter()
                .any(|root| canonical_home.starts_with(root) || root.starts_with(&canonical_home))
        {
            return Err(invalid_input(format!(
                "the agent's home {home_text} resolves to {home_source} and overlaps a receiving directory; use the resolved home path"
            )));
        }

        let mut forbidden = forbidden_roots();
        if let Some(box_root) = box_root {
            let canonical = box_root.canonicalize().map_err(|source| {
                invalid_input(format!(
                    "the box directory {} could not be resolved: {source}",
                    box_root.display()
                ))
            })?;
            if !forbidden.contains(&canonical) {
                forbidden.push(canonical);
            }
        }
        // The operator home first, so the resolver's own roots read widest-first. The order does
        // not decide anything: `PathResolver` admits a path under any root.
        let shared = match operator_home {
            Some(shared) => {
                let canonical = shared.canonicalize().map_err(|source| {
                    invalid_input(format!(
                        "the operator home {} could not be resolved: {source}",
                        shared.display()
                    ))
                })?;
                Some(canonical)
            }
            None => None,
        };
        let mut roots = Vec::new();
        if let Some(shared) = &shared {
            roots.push(shared.clone());
        }
        if !roots.iter().any(|root| canonical_home.starts_with(root)) {
            roots.push(canonical_home.clone());
        }
        if let Some(working) = working {
            let canonical = working.canonicalize().map_err(|source| {
                invalid_input(format!(
                    "the workspace directory {} could not be resolved: {source}",
                    working.display()
                ))
            })?;
            if !roots.iter().any(|root| canonical.starts_with(root)) {
                roots.push(canonical);
            }
        }
        // These paths already passed the agent's receiving-root approval; preserve that spelling.
        let receiving = receiving
            .iter()
            .map(|root| utf8(root, "an approved receiving directory"))
            .collect::<io::Result<Vec<_>>>()?;
        for root in &receiving {
            let root = Path::new(root);
            if !roots.iter().any(|existing| root.starts_with(existing)) {
                roots.push(root.to_path_buf());
            }
        }
        let mut resolver = PathResolver::over(roots).map_err(|refusal| {
            invalid_input(format!("the reachable set is unusable: {refusal}"))
        })?;
        // **A rule reads `~/<relative>`, so a checked-in policy holds in every clone.**
        //
        if let Some(shared) = &shared {
            resolver = resolver.reporting_under(shared.clone());
        }

        // **Refused rather than corrected, on two counts.**
        //
        let working_text = match working {
            Some(workspace) => {
                let text = utf8(workspace, "the workspace directory")?;
                let canonical = workspace.canonicalize().map_err(|source| {
                    invalid_input(format!(
                        "the workspace directory {text} could not be resolved: {source}"
                    ))
                })?;
                if canonical != workspace {
                    return Err(invalid_input(format!(
                        "the workspace directory is {text} but resolves to {}; the interpreters \
                         would name one directory with two strings",
                        canonical.display()
                    )));
                }
                if resolver.approve_host(&canonical).is_err() {
                    return Err(invalid_input(format!(
                        "the workspace directory {text} is outside this box's reachable set, so \
                         every relative path through an interpreter would be refused"
                    )));
                }
                Some(text)
            }
            None => None,
        };

        Ok(Self {
            home: home_text,
            home_source,
            resolver,
            forbidden_identities: forbidden
                .iter()
                .filter_map(|root| disk_identity(root))
                .collect(),
            forbidden,
            forbidden_exactly: protected_sources.to_vec(),
            commands: std::sync::Arc::default(),
            installation: None,
            upstream_trust: Vec::new(),
            upstream_trust_identities: Vec::new(),
            upstream_trust_enclosing: Vec::new(),
            protected: crate::record::config::protected::Protected::NONE,
            protected_identities: Vec::new(),
            protected_enclosing: Vec::new(),
            shared: shared
                .map(|home| utf8(&home, "the operator home"))
                .transpose()?,
            working: working_text,
            receiving,
        })
    }

    pub(super) fn with_commands(
        mut self,
        commands: std::sync::Arc<crate::run::commands::ConfiguredCommands>,
    ) -> Self {
        self.commands = commands;
        self
    }

    pub(super) fn with_installation(
        mut self,
        installation: std::sync::Arc<crate::run::installation::TrustedInstallation>,
    ) -> Self {
        self.installation = Some(installation);
        self
    }

    pub(super) fn with_upstream_trust(mut self, upstream_trust: &[PathBuf]) -> Self {
        // The identities are taken once, as the deny floor's are. Judging each trust path with
        // `lies_within` stats it and each ancestor per mutation: with `SSL_CERT_DIR=/etc/ssl/certs`
        // (366 trust paths) that measured about 6.5 ms per mutation, against 20 µs without them.
        let mut identities = Vec::new();
        let mut enclosing = Vec::new();
        for trust in upstream_trust {
            identities.extend(disk_identity(trust));
            enclosing.extend(trust.ancestors().filter_map(disk_identity));
        }
        for set in [&mut identities, &mut enclosing] {
            set.sort_unstable();
            set.dedup();
        }
        self.upstream_trust = upstream_trust.to_vec();
        self.upstream_trust_identities = identities;
        self.upstream_trust_enclosing = enclosing;
        self
    }

    /// Keep every interpreter from changing a path `[protected]` names, outside its exceptions.
    pub(super) fn with_protected(
        mut self,
        protected: &crate::record::config::protected::Protected,
    ) -> Self {
        // The identities are taken once, as the host trust's are, so a mutation costs a lookup per
        // ancestor rather than one per protected path.
        let mut identities: Vec<_> = protected
            .paths
            .iter()
            .filter_map(|path| disk_identity(path))
            .collect();
        let mut enclosing: Vec<_> = protected
            .paths
            .iter()
            .flat_map(|path| path.ancestors().filter_map(disk_identity))
            .collect();
        for set in [&mut identities, &mut enclosing] {
            set.sort_unstable();
            set.dedup();
        }
        self.protected = protected.clone();
        self.protected_identities = identities;
        self.protected_enclosing = enclosing;
        self
    }

    /// Whether changing `path` would change, replace, or move a protected path: `path` is one or
    /// lies within one, or encloses one, by spelling or on-disk identity. Inside an exception, only
    /// a second name for a protected path itself counts.
    fn changes_protected(&self, path: &Path) -> bool {
        if self.protected.paths.is_empty() {
            return false;
        }
        if self.protected.excepts(path) {
            return disk_identity(path)
                .is_some_and(|id| self.protected_identities.binary_search(&id).is_ok());
        }
        self.protected
            .paths
            .iter()
            .any(|protected| path.starts_with(protected) || protected.starts_with(path))
            || has_ancestor_among(path, &self.protected_identities)
            || disk_identity(path)
                .is_some_and(|id| self.protected_enclosing.binary_search(&id).is_ok())
    }

    /// Whether changing `path` would change, replace, or move the host trust the gateway reads:
    /// `path` is a trust path or lies within one, or encloses one, by spelling or on-disk identity.
    fn changes_upstream_trust(&self, path: &Path) -> bool {
        if self.upstream_trust.is_empty() {
            return false;
        }
        let enclosing = &self.upstream_trust_enclosing;
        self.upstream_trust
            .iter()
            .any(|trust| path.starts_with(trust) || trust.starts_with(path))
            || has_ancestor_among(path, &self.upstream_trust_identities)
            || disk_identity(path).is_some_and(|id| enclosing.binary_search(&id).is_ok())
    }

    /// The directory a relative path means, and what the interpreters report as `PWD`.
    pub(super) fn working_directory(&self) -> &str {
        self.working.as_deref().unwrap_or(&self.home)
    }

    /// The agent's home, at its host path.
    #[cfg(test)]
    pub(super) fn home(&self) -> &str {
        &self.home
    }

    /// The home a reported path is abbreviated against, when this box shares one.
    pub(super) fn reported_home(&self) -> Option<&str> {
        self.shared.as_deref()
    }

    /// The string every participant must read from `HOME`.
    pub(super) fn home_variable(&self) -> &str {
        &self.home
    }

    /// The absolute name a relative spelling means, resolved against the working
    /// directory.
    pub(super) fn absolute(&self, spelled: &str) -> PathBuf {
        let named = Path::new(spelled);
        if named.is_absolute() {
            named.to_path_buf()
        } else {
            // The working directory, not the home, so a relative path means the same file for
            // the script interpreter as it does for the Shell.
            Path::new(self.working_directory()).join(named)
        }
    }

    /// Every root the hosted Shell must bind to the same host path.
    pub(super) fn shell_binds(&self) -> Vec<(&str, &str)> {
        let mut roots = Vec::new();
        for candidate in [
            self.shared.as_deref().map(|path| (path, path)),
            Some((self.home_source.as_str(), self.home.as_str())),
            self.working.as_deref().map(|path| (path, path)),
        ]
        .into_iter()
        .flatten()
        .chain(
            self.receiving
                .iter()
                .map(|root| (root.as_str(), root.as_str())),
        ) {
            if roots
                .iter()
                .any(|(_, destination)| Path::new(candidate.1).starts_with(destination))
            {
                continue;
            }
            roots.push(candidate);
        }
        roots
    }

    /// Whether this name is backed by a host object at all.
    pub(super) fn names_a_host_path(&self, named: &Path) -> bool {
        self.is_inside_the_set(named)
    }

    /// Approve one interpreter path, returning the host path an effect may act on.
    pub(super) fn approve(&self, named: &Path, reported_as: &str) -> Result<PathBuf, Refused> {
        self.approve_with_source_access(named, reported_as, false)
    }

    /// Approve a path for an operation that can change its bytes or identity.
    pub(super) fn approve_mutation(
        &self,
        named: &Path,
        reported_as: &str,
    ) -> Result<PathBuf, Refused> {
        self.approve_with_source_access(named, reported_as, true)
    }

    /// Translate the visible home prefix using its identity recorded at startup.
    pub(super) fn host_identity<'a>(&'a self, named: &'a Path) -> Cow<'a, Path> {
        if self.home != self.home_source
            && let Ok(relative) = named.strip_prefix(&self.home)
        {
            let source = Path::new(&self.home_source);
            if relative.as_os_str().is_empty() {
                return Cow::Borrowed(source);
            }
            return Cow::Owned(source.join(relative));
        }
        Cow::Borrowed(named)
    }

    fn approve_with_source_access(
        &self,
        named: &Path,
        reported_as: &str,
        mutates: bool,
    ) -> Result<PathBuf, Refused> {
        if mutates
            && self
                .installation
                .as_ref()
                .is_some_and(|installation| installation.refuses_mutation(named))
        {
            return Err(Refused::new(reported_as, TRUSTED_EXECUTABLE));
        }
        if mutates && let Some(refusal) = self.commands.mutation_refusal(named) {
            return Err(Refused::new(reported_as, command_mutation_reason(refusal)));
        }
        if mutates && self.changes_upstream_trust(named) {
            return Err(Refused::new(reported_as, UPSTREAM_TRUST));
        }
        if mutates && self.changes_protected(named) {
            return Err(Refused::new(reported_as, PROTECTED_PATH));
        }
        if !self.is_inside_the_set(named) {
            return Err(Refused::new(reported_as, OUTSIDE_THE_SET));
        }
        let identity = self.host_identity(named);
        let approved = self
            .resolver
            .approve_host(&identity)
            .map(|approved| approved.as_path().to_path_buf())
            .map_err(|refusal| {
                let mut refused = Refused::new(reported_as, reason(&refusal));
                refused.unresolved = matches!(refusal, PathRefusal::Unresolvable { .. })
                    && self.is_an_unresolved_answer(&identity);
                refused
            })?;
        // **The deny floor, applied last and on the canonical identity.**
        //
        self.refuse_forbidden(&approved, reported_as, mutates)?;
        Ok(approved)
    }

    /// Refuse a canonical path that resolves into a root no policy may open.
    fn refuse_forbidden(
        &self,
        approved: &Path,
        reported_as: &str,
        mutates: bool,
    ) -> Result<(), Refused> {
        if mutates
            && self
                .installation
                .as_ref()
                .is_some_and(|installation| installation.refuses_mutation(approved))
        {
            return Err(Refused::new(reported_as, TRUSTED_EXECUTABLE));
        }
        if mutates && let Some(refusal) = self.commands.mutation_refusal(approved) {
            return Err(Refused::new(reported_as, command_mutation_reason(refusal)));
        }
        if mutates && self.changes_upstream_trust(approved) {
            return Err(Refused::new(reported_as, UPSTREAM_TRUST));
        }
        if mutates && self.changes_protected(approved) {
            return Err(Refused::new(reported_as, PROTECTED_PATH));
        }
        // The authority this run loaded is trusted Box state wherever it sits, so no operation
        // reaches it; changing its enclosing directory is refused too. It keeps its own reason, so
        // the operator learns which file the run loaded rather than which root refused it.
        if self
            .forbidden_exactly
            .iter()
            .any(|forbidden| forbidden.path() == approved || forbidden.matches(approved))
        {
            return Err(Refused::new(reported_as, AUTHORITY_SOURCE));
        }
        if mutates
            && self
                .forbidden_exactly
                .iter()
                .any(|forbidden| lies_within(forbidden.path(), approved))
        {
            return Err(Refused::new(reported_as, AUTHORITY_SOURCE));
        }

        // No exception for a home: `layout::refuse_home_in_box_state` refuses one here first.
        if self.forbidden.iter().any(|root| approved.starts_with(root))
            || has_ancestor_among(approved, &self.forbidden_identities)
        {
            return Err(Refused::new(reported_as, BENEATH_THE_FLOOR));
        }
        if mutates
            && self
                .forbidden
                .iter()
                .any(|root| lies_within(root, approved))
        {
            return Err(Refused::new(reported_as, ENCLOSES_BOX_STATE));
        }
        Ok(())
    }

    /// Whether a path the resolver could not resolve crosses no symbolic link and lies beneath no deny floor.
    fn is_an_unresolved_answer(&self, identity: &Path) -> bool {
        if identity
            .components()
            .any(|component| !matches!(component, Component::RootDir | Component::Normal(_)))
        {
            return false;
        }
        let mut prefix = PathBuf::new();
        for component in identity.components() {
            prefix.push(component);
            match std::fs::symlink_metadata(&prefix) {
                Ok(metadata) if metadata.file_type().is_symlink() => return false,
                Ok(_) => {}
                Err(_) => break,
            }
        }
        self.refuse_forbidden(identity, "", false).is_ok()
    }

    /// Whether `named` lies under a root of this box's reachable set.
    fn is_inside_the_set(&self, named: &Path) -> bool {
        [
            Some(self.home.as_str()),
            self.shared.as_deref(),
            self.working.as_deref(),
        ]
        .into_iter()
        .flatten()
        .chain(self.receiving.iter().map(String::as_str))
        .any(|root| named.starts_with(root))
    }
}

/// The one refusal every path outside the set gets, spelled once.
const OUTSIDE_THE_SET: &str = "outside this box's home and every declared bind";

/// The one refusal a path beneath the deny floor gets.
const BENEATH_THE_FLOOR: &str = "resolves into trusted Box state, which no policy may open";

const ENCLOSES_BOX_STATE: &str =
    "contains trusted Box state, so no policy may change this directory";

const TRUSTED_EXECUTABLE: &str = "cannot change a trusted Box executable or its path";

const PROTECTED_PATH: &str =
    "is or holds a path that `[protected]` names, which no policy may change";

const CONFIGURED_COMMAND: &str =
    "is a configured tool command or its ancestor, which this run does not allow to change";

#[cfg(any(target_os = "macos", target_os = "linux"))]
const CONFIGURED_COMMAND_ALIAS: &str =
    "contains a hard link to a configured tool command, so this mutation is not allowed";

#[cfg(any(target_os = "macos", target_os = "linux"))]
const COMMAND_SCAN_INCOMPLETE: &str =
    "cannot finish checking for configured tool command hard links";

fn command_mutation_reason(refusal: CommandMutationRefusal) -> Cow<'static, str> {
    match refusal {
        CommandMutationRefusal::CommandOrAncestor => CONFIGURED_COMMAND.into(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        CommandMutationRefusal::HardLinkAlias => CONFIGURED_COMMAND_ALIAS.into(),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        CommandMutationRefusal::IncompleteScan(error) => {
            format!("{COMMAND_SCAN_INCOMPLETE}: {error}").into()
        }
    }
}

const UPSTREAM_TRUST: &str = "is or holds host trust that `SSL_CERT_FILE` or `SSL_CERT_DIR` names for \
     the egress gateway, which no policy may change";

const AUTHORITY_SOURCE: &str =
    "resolves to an authority source that this run loaded, which no policy may open or change";

/// The roots no interpreter path may resolve into, whatever policy permits.
fn forbidden_roots() -> Vec<PathBuf> {
    crate::record::layout::reserved_host_roots()
}

/// Why the reachable set refused a path, named in the caller's own spelling.
#[derive(Debug)]
pub(super) struct Refused {
    /// The spelling the caller used.
    requested: String,

    /// What is wrong with it, in the operator's and the agent's terms.
    reason: Cow<'static, str>,

    /// Whether the host could not resolve the path, beneath no deny floor and through no symbolic link.
    unresolved: bool,
}

impl Refused {
    fn new(requested: &str, reason: impl Into<Cow<'static, str>>) -> Self {
        Self {
            requested: requested.to_string(),
            reason: reason.into(),
            unresolved: false,
        }
    }

    /// Whether the refusal only reports that the host could not resolve the path.
    pub(super) fn is_unresolved(&self) -> bool {
        self.unresolved
    }
}

impl fmt::Display for Refused {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}: {}", self.requested, self.reason)
    }
}

/// Carry a resolver refusal into the words a caller reads.
fn reason(refusal: &PathRefusal) -> &'static str {
    match refusal {
        PathRefusal::NotAbsolute(_) => "is not an absolute path",
        PathRefusal::NotCanonical { .. } => {
            "resolves to a different path, so it is not the identity policy judged"
        }
        PathRefusal::Unreachable(_) => OUTSIDE_THE_SET,
        PathRefusal::Unresolvable { .. } => "cannot be resolved to a path this box acts on",
        // Neither can arise once `Reach::over` has built the resolver, and both are
        // reported there instead. Answered rather than ignored, because a silent
        PathRefusal::NoRoot | PathRefusal::RootNotAbsolute(_) => {
            "cannot be judged, because this box declares no reachable root"
        }
    }
}

fn utf8(path: &Path, description: &str) -> io::Result<String> {
    path.to_str().map(str::to_owned).ok_or_else(|| {
        invalid_input(format!(
            "{description} is not valid UTF-8: {}",
            path.display()
        ))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// An agent home, the whole reachable set for a box with no workspace.
    fn fixture() -> (tempfile::TempDir, Reach) {
        let root = tempfile::tempdir().expect("a fixture root");
        let resolved = root.path().canonicalize().expect("the root resolves");
        let home = resolved.join("home");
        std::fs::create_dir(&home).expect("the agent's home");

        let reach = Reach::over(&home, None, None).expect("the reachable set is usable");
        (root, reach)
    }

    /// **The home is named by its own host path, and it is the only entry.** The second half of
    /// this asserted a bind at `/workspace`.
    #[test]
    fn the_home_keeps_its_host_path_and_is_the_only_bind() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");

        assert_eq!(
            reach.home(),
            resolved.join("home").to_str().expect("UTF-8"),
            "the home must be named by its host path for every participant"
        );
        assert_eq!(
            reach.shell_binds(),
            [(reach.home(), reach.home())],
            "one entry, the home at its own path: a renamed mount point cannot exist"
        );
    }

    #[test]
    fn a_path_outside_the_reachable_set_is_refused_in_the_callers_spelling() {
        let (_root, reach) = fixture();

        let refused = reach
            .approve(Path::new("/etc/passwd"), "/etc/passwd")
            .expect_err("outside the set");
        assert_eq!(
            refused.to_string(),
            format!("/etc/passwd: {OUTSIDE_THE_SET}")
        );
        assert!(
            !reach.names_a_host_path(Path::new("/etc/passwd")),
            "a path outside the set is backed by no host object"
        );
    }

    /// The refusal must name what the caller wrote, not a path derived from it.
    #[test]
    fn a_refusal_names_the_spelling_the_caller_used() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");

        let refused = reach
            .approve(&reach.absolute("absent/f.txt"), "absent/f.txt")
            .expect_err("a missing parent cannot be resolved");
        assert!(
            refused.to_string().starts_with("absent/f.txt: "),
            "the caller's spelling must lead the refusal: {refused}"
        );
        assert!(
            !refused
                .to_string()
                .contains(resolved.to_str().expect("UTF-8")),
            "the resolved host path must not leak into the refusal: {refused}"
        );
    }

    /// A symlink is refused, because the path policy judged is not the path the effect would
    /// touch.
    #[cfg(unix)]
    #[test]
    fn a_symlink_whose_spelling_is_not_its_identity_is_refused() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::write(resolved.join("home/secret"), "s").expect("a secret in the home");
        std::os::unix::fs::symlink(resolved.join("home/secret"), resolved.join("home/link"))
            .expect("a link beside the secret it names");

        let named = resolved.join("home/link");
        let refused = reach
            .approve(&named, named.to_str().expect("UTF-8"))
            .expect_err("a link is not its own identity, however reachable both ends are");
        assert!(
            refused
                .to_string()
                .contains("not the identity policy judged"),
            "the refusal must say the spelling is not the identity: {refused}"
        );
    }

    /// A relative spelling means the same file it means in the Shell, because both
    /// resolve it against the working directory.
    #[test]
    fn a_relative_spelling_resolves_against_the_working_directory() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::write(resolved.join("home/notes.txt"), "n").expect("a file in the home");

        assert_eq!(
            reach.absolute("notes.txt"),
            resolved.join("home/notes.txt"),
            "a relative path must resolve against the working directory, not the root"
        );
        let approved = reach
            .approve(&reach.absolute("notes.txt"), "notes.txt")
            .expect("a relative path inside the home is reachable");
        assert_eq!(approved, resolved.join("home/notes.txt"));
        let already_absolute = resolved.join("home/notes.txt");
        assert_eq!(
            reach.absolute(already_absolute.to_str().expect("UTF-8")),
            already_absolute,
            "an absolute spelling is already what it means"
        );
    }

    /// A new leaf is approved, because a create names a path that does not exist yet.
    #[test]
    fn a_new_leaf_inside_the_home_is_approved() {
        let (root, reach) = fixture();
        let resolved = root.path().canonicalize().expect("the root resolves");
        let requested = resolved.join("home/new.txt");

        let approved = reach
            .approve(&requested, requested.to_str().expect("UTF-8"))
            .expect("a create inside the home is reachable");
        assert_eq!(approved, requested);
    }

    /// An ancestor symlink may spell the visible home, while effects use its canonical identity.
    #[cfg(unix)]
    #[test]
    fn an_ancestor_symlink_spelling_binds_to_the_canonical_home_identity() {
        let root = tempfile::tempdir().expect("a fixture root");
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::create_dir(resolved.join("real")).expect("real parent");
        std::fs::create_dir(resolved.join("real/home")).expect("the agent's home");
        std::os::unix::fs::symlink(resolved.join("real"), resolved.join("visible"))
            .expect("visible parent");
        let visible = resolved.join("visible/home");
        let canonical = resolved.join("real/home");

        let reach = Reach::over(&visible, None, None).expect("the visible home is reachable");
        assert_eq!(reach.home(), visible.to_str().expect("UTF-8"));
        assert_eq!(
            reach.shell_binds(),
            [(
                canonical.to_str().expect("UTF-8"),
                visible.to_str().expect("UTF-8")
            )]
        );
        assert_eq!(
            reach
                .approve(
                    &visible.join("new.txt"),
                    visible.join("new.txt").to_str().expect("UTF-8"),
                )
                .expect("the visible spelling resolves"),
            canonical.join("new.txt")
        );
    }

    /// A non-canonical spelling of the box home, offered as the workspace, is
    /// refused rather than silently corrected, so the interpreters cannot name one directory two
    /// ways.
    #[cfg(unix)]
    #[test]
    fn a_non_canonical_workspace_spelling_of_the_home_is_refused() {
        let root = tempfile::tempdir().expect("a fixture root");
        let resolved = root.path().canonicalize().expect("the root resolves");
        let home = resolved.join("home");
        std::fs::create_dir(&home).expect("the box home");
        // A second spelling of the home, through a symlink beside it.
        std::os::unix::fs::symlink(&home, resolved.join("visible")).expect("a link to the home");
        let visible = resolved.join("visible");

        let refusal = Reach::over(&home, None, Some(&visible))
            .expect_err("a workspace that resolves to a different string is refused");
        let message = refusal.to_string();
        assert!(
            message.contains("resolves to") && message.contains("two strings"),
            "the refusal must say the spelling resolves to another, not silently accept it: \
             {message}"
        );
    }

    // ── The deny floor ─────────────────────────────────────────────────────────

    /// A `Reach` whose home is the operator home itself, over a caller-selected box directory that
    /// holds this box's stored policy.
    fn operator_home_fixture() -> (tempfile::TempDir, Reach) {
        let operator = tempfile::tempdir().expect("an operator home");
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let private = resolved.join("boxes/codex/private");
        std::fs::create_dir_all(&private).expect("this box's private tree");
        std::fs::write(private.join("policy.dw"), "// the stored rules\n").expect("its policy");
        std::fs::create_dir_all(resolved.join("workspace/service")).expect("a workspace");

        let reach = crate::test_support::with_operator_home(&resolved, || {
            Reach::over_box(
                &resolved,
                Some(&resolved),
                None,
                &resolved.join("boxes/codex"),
                &[],
                &[],
            )
            .expect("the reachable set is usable")
        });
        (operator, reach)
    }

    /// **A path inside the box directory is refused, and no policy is consulted.**
    ///
    /// This is the sharpest hazard of interpreter reach: the interpreters see the whole
    #[test]
    fn a_path_inside_the_box_directory_is_beneath_the_floor() {
        let (operator, reach) = operator_home_fixture();
        let resolved = operator.path().canonicalize().expect("resolves");
        let target = resolved.join("boxes/codex/private/policy.dw");

        let refusal = crate::test_support::with_operator_home(&resolved, || {
            reach
                .approve(&target, target.to_str().expect("UTF-8"))
                .expect_err("this box's stored policy must be unreachable")
        })
        .to_string();
        assert!(
            refusal.contains(BENEATH_THE_FLOOR),
            "the refusal must say the floor refused it, not that policy did: {refusal}"
        );
    }

    /// The box directory itself is refused, not merely its contents, whether the caller reads it
    /// or changes it.
    #[test]
    fn the_box_directory_itself_is_beneath_the_floor_for_every_operation() {
        let (operator, reach) = operator_home_fixture();
        let resolved = operator.path().canonicalize().expect("resolves");
        let target = resolved.join("boxes/codex");
        let spelled = target.to_str().expect("UTF-8");

        crate::test_support::with_operator_home(&resolved, || {
            assert!(
                reach.approve(&target, spelled).is_err(),
                "the box directory holds this box's state, so reading it must be refused"
            );
            assert!(
                reach.approve_mutation(&target, spelled).is_err(),
                "the box directory holds this box's state, so changing it must be refused"
            );
        });
    }

    /// **The floor makes no exception for a home**: a home declared inside the box directory
    /// reaches nothing there.
    #[test]
    fn a_home_inside_trusted_box_state_reaches_nothing_there() {
        let operator = tempfile::tempdir().expect("an operator home");
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let box_root = resolved.join("boxes/codex");
        let home = box_root.join("home");
        std::fs::create_dir_all(&home).expect("a home inside the box directory");

        for target in [home.clone(), home.join("note.txt")] {
            let reach = crate::test_support::with_operator_home(&resolved, || {
                Reach::over_box(&home, Some(&resolved), None, &box_root, &[], &[])
                    .expect("the reachable set is declarable")
            });
            let spelled = target.to_str().expect("UTF-8");
            let refusal = crate::test_support::with_operator_home(&resolved, || {
                reach.approve(&target, spelled)
            })
            .err()
            .unwrap_or_else(|| panic!("{spelled} must be beneath the floor"))
            .to_string();
            assert!(refusal.contains(BENEATH_THE_FLOOR), "{spelled}: {refusal}");
        }
    }

    /// Only a path under a missing folder, through no link and beneath no deny floor, is unresolved.
    #[test]
    fn only_a_plain_path_under_a_missing_folder_is_unresolved() {
        let (operator, reach) = operator_home_fixture();
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let private = resolved.join("boxes/codex/private");
        std::fs::create_dir(resolved.join("real")).expect("a real folder");
        std::os::unix::fs::symlink(resolved.join("real"), resolved.join("link"))
            .expect("a link in the home");
        std::os::unix::fs::symlink(private.join("nodir"), resolved.join("dangle"))
            .expect("a dangling link into box state");
        let unresolved = |target: PathBuf| {
            let spelled = target.to_str().expect("UTF-8").to_string();
            crate::test_support::with_operator_home(&resolved, || reach.approve(&target, &spelled))
                .err()
                .unwrap_or_else(|| panic!("{spelled} must be refused"))
                .is_unresolved()
        };

        assert!(unresolved(resolved.join("absent-dir/x")));
        assert!(unresolved(resolved.join("absent-dir/deeper/x")));
        for target in [
            private.join("nodir/x"),
            resolved.join("link/nodir/x"),
            resolved.join("link/x"),
            resolved.join("dangle"),
            resolved.join("dangle/x"),
            resolved.join("boxes/codex/private/policy.dw"),
            resolved.join("absent-dir/../boxes/codex/private/policy.dw"),
        ] {
            let spelled = target.display().to_string();
            assert!(!unresolved(target), "{spelled} must not be unresolved");
        }
    }

    /// **A box directory in the macOS data-volume spelling is still beneath the floor** for a path
    /// that names its private state in the ordinary spelling.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_data_volume_box_directory_is_still_beneath_the_floor() {
        let operator = tempfile::tempdir().expect("an operator home");
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let box_directory = resolved.join("boxes/codex");
        std::fs::create_dir_all(box_directory.join("private")).expect("the box's private state");
        let target = box_directory.join("private/record.json");
        std::fs::write(&target, "{}").expect("a record");
        let data_volume =
            Path::new("/System/Volumes/Data").join(box_directory.strip_prefix("/").unwrap());

        let reach = crate::test_support::with_operator_home(&resolved, || {
            Reach::over_box(&resolved, Some(&resolved), None, &data_volume, &[], &[])
                .expect("the reachable set is declarable")
        });
        let spelled = target.to_str().expect("UTF-8");
        let refusal =
            crate::test_support::with_operator_home(&resolved, || reach.approve(&target, spelled))
                .err()
                .unwrap_or_else(|| panic!("{spelled} must be beneath the floor"))
                .to_string();
        assert!(refusal.contains(BENEATH_THE_FLOOR), "{spelled}: {refusal}");
    }

    /// A symlink into the box directory is refused — **by the resolver, not by the floor.**
    ///
    /// Measured 2026-08-18 by deleting the floor: this test still passed, because
    #[test]
    fn a_symlink_into_the_box_directory_is_refused() {
        let (operator, reach) = operator_home_fixture();
        let resolved = operator.path().canonicalize().expect("resolves");
        let link = resolved.join("workspace/service/shortcut");
        std::os::unix::fs::symlink(resolved.join("boxes/codex/private"), &link)
            .expect("plant the link");

        let target = link.join("policy.dw");
        assert!(
            crate::test_support::with_operator_home(&resolved, || reach
                .approve(&target, target.to_str().expect("UTF-8"),))
            .is_err(),
            "a link into the box directory must be refused on its canonical identity"
        );
    }

    /// **A sibling box's authority under the reachable set passes the floor**, so policy decides:
    /// only this run's own sources and trusted Box state sit beneath it, whatever a directory is
    /// called.
    #[test]
    fn a_sibling_boxs_authority_passes_the_floor_and_policy_decides() {
        let (operator, reach) = operator_home_fixture();
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let sibling = resolved.join("workspace/service/.strands-box");
        std::fs::create_dir_all(&sibling).expect("a sibling box's directory");
        std::fs::write(sibling.join("policy.dw"), "permit(...)").expect("its policy");

        for target in [sibling.clone(), sibling.join("policy.dw")] {
            let spelled = target.to_str().expect("UTF-8");
            reach
                .approve(&target, spelled)
                .unwrap_or_else(|error| panic!("{spelled} is policy's to decide: {error}"));
            reach
                .approve_mutation(&target, spelled)
                .unwrap_or_else(|error| panic!("{spelled} is policy's to decide: {error}"));
        }
    }

    /// **A loaded authority source is beneath the floor wherever it sits**, so a policy read from
    /// beside the project is no more readable than one under it.
    #[test]
    fn a_loaded_authority_source_is_beneath_the_floor_wherever_it_sits() {
        let operator = tempfile::tempdir().expect("an operator home");
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let policy = resolved.join("workspace/policy.dw");
        std::fs::create_dir_all(resolved.join("workspace")).expect("a workspace");
        std::fs::write(&policy, "permit(...)").expect("a policy beside the project");
        let (source, _text) =
            AuthoritySource::read(&policy, "policy").expect("the authority loads");
        std::fs::create_dir(resolved.join("box")).expect("a box directory");
        let reach = crate::test_support::with_operator_home(&resolved, || {
            Reach::over_box(
                &resolved,
                Some(&resolved),
                None,
                &resolved.join("box"),
                &[source],
                &[],
            )
            .expect("the reachable set is usable")
        });

        let refusal = reach
            .approve(&policy, policy.to_str().expect("UTF-8"))
            .expect_err("the loaded policy must be unreadable through the interpreters")
            .to_string();
        assert!(refusal.contains(AUTHORITY_SOURCE), "{refusal}");
        assert!(
            !refusal.contains(BENEATH_THE_FLOOR),
            "a source outside any product directory does not borrow that reason: {refusal}"
        );
        // The enclosing directory keeps its own refusal, and keeps its own reason: a read is fine,
        // and only an operation that could change the source's identity is refused.
        let enclosing = resolved.join("workspace");
        reach
            .approve(&enclosing, enclosing.to_str().expect("UTF-8"))
            .expect("the directory beside the policy stays reachable");
        let refusal = reach
            .approve_mutation(&enclosing, enclosing.to_str().expect("UTF-8"))
            .expect_err("the directory holding a loaded source may not be changed")
            .to_string();
        assert!(refusal.contains(AUTHORITY_SOURCE), "{refusal}");
    }

    /// **A policy loaded in the macOS data-volume spelling still guards its directory** against a
    /// change named in the ordinary spelling.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_data_volume_authority_source_still_guards_its_directory() {
        let operator = tempfile::tempdir().expect("an operator home");
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let enclosing = resolved.join("workspace");
        std::fs::create_dir_all(&enclosing).expect("a workspace");
        std::fs::write(enclosing.join("policy.dw"), "permit(...)").expect("a policy");
        let policy = Path::new("/System/Volumes/Data")
            .join(enclosing.join("policy.dw").strip_prefix("/").unwrap());
        let (source, _text) =
            AuthoritySource::read(&policy, "policy").expect("the authority loads");
        std::fs::create_dir(resolved.join("box")).expect("a box directory");
        let reach = crate::test_support::with_operator_home(&resolved, || {
            Reach::over_box(
                &resolved,
                Some(&resolved),
                None,
                &resolved.join("box"),
                &[source],
                &[],
            )
            .expect("the reachable set is usable")
        });

        let refusal = reach
            .approve_mutation(&enclosing, enclosing.to_str().expect("UTF-8"))
            .expect_err("the directory holding a loaded source may not be changed")
            .to_string();
        assert!(refusal.contains(AUTHORITY_SOURCE), "{refusal}");
    }

    /// **A configuration `--config` named outside the workspace is protected identically**: the
    /// source is refused for every operation, and the directory holding it may not be changed.
    #[test]
    fn a_config_loaded_from_outside_the_workspace_is_beneath_the_floor() {
        let operator = tempfile::tempdir().expect("an operator home");
        let resolved = operator.path().canonicalize().expect("the home resolves");
        let authority = resolved.join("elsewhere/authority");
        std::fs::create_dir_all(&authority).expect("the authority directory");
        std::fs::create_dir_all(resolved.join("workspace")).expect("a workspace");
        let config = authority.join("control.toml");
        std::fs::write(&config, "name = \"elsewhere\"\n").expect("a configuration");
        let (source, _text) = AuthoritySource::read(&config, "config").expect("the config loads");
        std::fs::create_dir(resolved.join("box")).expect("a box directory");
        let reach = crate::test_support::with_operator_home(&resolved, || {
            Reach::over_box(
                &resolved,
                Some(&resolved),
                Some(&resolved.join("workspace")),
                &resolved.join("box"),
                &[source],
                &[],
            )
            .expect("the reachable set is usable")
        });

        let spelled = config.to_str().expect("UTF-8");
        for outcome in [
            reach.approve(&config, spelled),
            reach.approve_mutation(&config, spelled),
        ] {
            let refusal = outcome
                .expect_err("the loaded configuration is beneath the floor")
                .to_string();
            assert!(refusal.contains(AUTHORITY_SOURCE), "{refusal}");
        }
        let spelled = authority.to_str().expect("UTF-8");
        reach
            .approve(&authority, spelled)
            .expect("the directory holding the configuration stays readable");
        let refusal = reach
            .approve_mutation(&authority, spelled)
            .expect_err("the directory holding the configuration may not be changed")
            .to_string();
        assert!(refusal.contains(AUTHORITY_SOURCE), "{refusal}");
    }

    /// An ordinary workspace path is still reachable, so the floor is a floor and not a wall.
    #[test]
    fn an_ordinary_project_path_is_still_reachable() {
        let (operator, reach) = operator_home_fixture();
        let resolved = operator.path().canonicalize().expect("resolves");
        let target = resolved.join("workspace/service");

        assert!(
            crate::test_support::with_operator_home(&resolved, || reach
                .approve(&target, target.to_str().expect("UTF-8"),))
            .is_ok(),
            "the floor must refuse only trusted Box state and the sources this run loaded"
        );
    }
}

#[cfg(test)]
mod private_tree_mutation_tests {
    use super::*;

    fn fixture() -> (tempfile::TempDir, Reach, PathBuf) {
        let temporary = tempfile::tempdir().expect("fixture directory");
        let home = temporary.path().canonicalize().expect("canonical fixture");
        let box_root = home.join("grandparent/parent/dummy-box");
        std::fs::create_dir_all(box_root.join("private/child")).expect("dummy directories");
        std::fs::create_dir_all(home.join("sibling")).expect("sibling directory");
        let reach =
            Reach::over_box(&home, None, None, &box_root, &[], &[]).expect("reachable fixture");
        (temporary, reach, box_root)
    }

    fn refused_by_floor(reach: &Reach, named: &Path, reason: &str) {
        let direct = reach.refuse_forbidden(named, "dummy", true);
        let resolved = reach.approve_mutation(named, "dummy");
        assert!(
            direct.is_err(),
            "direct mutation validation accepted {named:?}"
        );
        assert!(
            resolved.is_err(),
            "resolved mutation validation accepted {named:?}"
        );
        assert_eq!(direct.unwrap_err().to_string(), format!("dummy: {reason}"));
        assert_eq!(
            resolved.unwrap_err().to_string(),
            format!("dummy: {reason}")
        );
    }

    #[test]
    fn parent_mutation_is_refused() {
        let (_temporary, reach, box_root) = fixture();
        refused_by_floor(&reach, box_root.parent().unwrap(), ENCLOSES_BOX_STATE);
    }

    #[test]
    fn grandparent_mutation_is_refused() {
        let (_temporary, reach, box_root) = fixture();
        refused_by_floor(
            &reach,
            box_root.parent().unwrap().parent().unwrap(),
            ENCLOSES_BOX_STATE,
        );
    }

    #[cfg(unix)]
    #[test]
    fn ancestor_mutation_through_a_second_spelling_is_refused() {
        let (temporary, reach, box_root) = fixture();
        let home = temporary.path().canonicalize().unwrap();
        for (name, ancestor) in [
            ("parent-alias", box_root.parent().unwrap()),
            (
                "grandparent-alias",
                box_root.parent().unwrap().parent().unwrap(),
            ),
        ] {
            let alias = home.join(name);
            std::os::unix::fs::symlink(ancestor, &alias).expect("ancestor alias");
            assert!(!box_root.starts_with(&alias));
            assert_eq!(disk_identity(&alias), disk_identity(ancestor));
            let refusal = reach
                .refuse_forbidden(&alias, "dummy", true)
                .expect_err("the ancestor identity must remain protected");
            assert_eq!(refusal.to_string(), format!("dummy: {ENCLOSES_BOX_STATE}"));
            assert!(reach.refuse_forbidden(&alias, "dummy", false).is_ok());
        }
    }

    #[test]
    fn protected_root_mutation_is_refused() {
        let (_temporary, reach, box_root) = fixture();
        refused_by_floor(&reach, &box_root, BENEATH_THE_FLOOR);
    }

    #[test]
    fn protected_descendant_mutation_is_refused() {
        let (_temporary, reach, box_root) = fixture();
        refused_by_floor(&reach, &box_root.join("private/child"), BENEATH_THE_FLOOR);
    }

    #[test]
    fn ancestor_non_mutating_access_is_accepted() {
        let (_temporary, reach, box_root) = fixture();
        for ancestor in [
            box_root.parent().unwrap(),
            box_root.parent().unwrap().parent().unwrap(),
        ] {
            assert!(reach.refuse_forbidden(ancestor, "dummy", false).is_ok());
            assert_eq!(reach.approve(ancestor, "dummy").unwrap(), ancestor);
        }
    }

    #[test]
    fn unaffected_sibling_mutation_is_accepted() {
        let (temporary, reach, _box_root) = fixture();
        let sibling = temporary.path().canonicalize().unwrap().join("sibling");
        assert!(reach.refuse_forbidden(&sibling, "dummy", true).is_ok());
        assert_eq!(reach.approve_mutation(&sibling, "dummy").unwrap(), sibling);
    }
}

#[cfg(all(test, any(target_os = "macos", target_os = "linux")))]
mod linked_command_mutation_tests {
    use super::*;
    use std::collections::BTreeMap;
    use std::os::unix::fs::PermissionsExt as _;
    use std::sync::Arc;

    use crate::record::config::Record;
    use crate::record::config::process::ProcessSpec;
    use crate::run::commands::ConfiguredCommands;

    fn fixture() -> (tempfile::TempDir, Reach, PathBuf) {
        let temporary = tempfile::tempdir().expect("fixture directory");
        let home = temporary.path().canonicalize().expect("canonical fixture");
        let tools = home.join("tools");
        let staging = home.join("staging/nested");
        std::fs::create_dir(&tools).expect("tool directory");
        std::fs::create_dir_all(&staging).expect("alias directory");
        std::fs::create_dir(home.join("output")).expect("unrelated directory");
        let command = tools.join("reader");
        std::fs::write(&command, "#!/bin/sh\nexit 0\n").expect("fixture command");
        std::fs::set_permissions(&command, std::fs::Permissions::from_mode(0o755))
            .expect("executable command");
        std::fs::hard_link(&command, staging.join("alias")).expect("preexisting hard link");
        let record = Record {
            enforcement: Default::default(),
            version: crate::record::config::RECORD_VERSION,
            experimental_features: Default::default(),
            file_attributes: false,
            monty: true,
            gateway: Default::default(),
            limits: Default::default(),
            box_id: "linked-command-reach".to_string(),
            box_dir: home.join("box-state"),
            name: "linked-command-reach".to_string(),
            policy: None,
            agent: None,
            tool: BTreeMap::from([(
                "reader".to_string(),
                ProcessSpec {
                    file_watching: false,
                    mach: Default::default(),
                    native_filesystem_policy: None,
                    command: vec![command.display().to_string()],
                    workspace: None,
                    env: Default::default(),
                    filesystem: Default::default(),
                    network: None,
                    grammar: None,
                    ingress: Vec::new(),
                },
            )]),
            egress: Default::default(),
            remote_mcp: Default::default(),
            mcp: Default::default(),
            contained_mcp: Default::default(),
            telemetry: Default::default(),
            secret_source: Default::default(),
            protected: Default::default(),
        };
        let commands = ConfiguredCommands::load(&record).expect("linked command is admitted");
        let reach = Reach::over(&home, None, None)
            .expect("reachable fixture")
            .with_commands(Arc::new(commands));
        (temporary, reach, home)
    }

    fn mutation_refused_for(reach: &Reach, named: &Path, reported_as: &str, reason: &str) {
        for result in [
            reach.approve_mutation(named, reported_as).map(|_| ()),
            reach.refuse_forbidden(named, reported_as, true),
        ] {
            assert_eq!(
                result.expect_err("mutation is refused").to_string(),
                format!("{reported_as}: {reason}")
            );
        }
    }

    /// **Host trust the gateway reads is beneath the floor for a change, whatever policy permits.**
    /// A write to the file, to a hard link to it, or into a named directory, and a change to the
    /// directory that holds them are refused; reading stays reachable.
    #[test]
    fn host_trust_refuses_mutation_and_stays_readable() {
        let (_temporary, reach, home) = fixture();
        std::fs::create_dir(home.join("trust")).expect("a trust directory");
        std::fs::create_dir(home.join("trust/certs")).expect("a certificate directory");
        std::fs::write(home.join("trust/roots.pem"), "").expect("a trust file");
        std::fs::hard_link(home.join("trust/roots.pem"), home.join("output/alias.pem"))
            .expect("a hard link to it");
        let reach =
            reach.with_upstream_trust(&[home.join("trust/roots.pem"), home.join("trust/certs")]);
        for (relative, reported_as) in [
            ("trust/roots.pem", "roots.pem"),
            ("output/alias.pem", "alias.pem"),
            ("trust/certs/new.pem", "new.pem"),
            ("trust", "trust"),
        ] {
            mutation_refused_for(&reach, &home.join(relative), reported_as, UPSTREAM_TRUST);
        }
        assert_eq!(
            reach
                .approve(&home.join("trust/roots.pem"), "roots.pem")
                .expect("reading remains reachable"),
            home.join("trust/roots.pem")
        );
        reach
            .approve_mutation(&home.join("output/other.pem"), "other.pem")
            .expect("an unrelated write remains reachable");
    }

    /// **A protected path is beneath the floor for a change, whatever policy permits, outside its
    /// exceptions.** A write to a file in it, to a protected file or a hard link to one, a path not
    /// there yet, the directory itself, a folder above it, and a folder above an exception are
    /// refused; reading stays reachable, and so does a change inside an exception or elsewhere.
    #[test]
    fn a_protected_path_refuses_mutation_outside_its_exceptions() {
        let (_temporary, reach, home) = fixture();
        std::fs::create_dir_all(home.join("state/box/profiles/p")).expect("a protected tree");
        std::fs::create_dir_all(home.join("state/box/storage/a")).expect("an excepted tree");
        std::fs::write(home.join("state/box/profiles/p/policy.dw"), "").expect("a protected file");
        std::fs::write(home.join("output/profile.toml"), "").expect("a protected file entry");
        std::fs::hard_link(
            home.join("output/profile.toml"),
            home.join("output/alias.toml"),
        )
        .expect("a hard link to it");
        let reach = reach.with_protected(&crate::record::config::protected::Protected {
            paths: vec![
                home.join("state/box"),
                home.join("absent/bin"),
                home.join("output/profile.toml"),
            ],
            except: vec![home.join("state/box/storage/a")],
        });
        for (relative, reported_as) in [
            ("state/box/profiles/p/policy.dw", "policy.dw"),
            ("output/profile.toml", "profile.toml"),
            ("output/alias.toml", "alias.toml"),
            ("state/box/new.toml", "new.toml"),
            ("state/box", "box"),
            ("state", "state"),
            ("state/box/storage", "storage"),
            ("absent/bin", "bin"),
            ("absent", "absent"),
        ] {
            mutation_refused_for(&reach, &home.join(relative), reported_as, PROTECTED_PATH);
        }
        assert_eq!(
            reach
                .approve(&home.join("state/box/profiles/p/policy.dw"), "policy.dw")
                .expect("reading remains reachable"),
            home.join("state/box/profiles/p/policy.dw")
        );
        for relative in [
            "state/box/storage/a",
            "state/box/storage/a/settings.json",
            "output/other.txt",
        ] {
            reach
                .approve_mutation(&home.join(relative), relative)
                .unwrap_or_else(|refusal| panic!("{relative} stays changeable: {refusal}"));
        }

        // A folder above a protected path, reached under a second name, is refused by identity.
        std::os::unix::fs::symlink(home.join("state"), home.join("output/state-alias"))
            .expect("a second name for the folder");
        mutation_refused_for(
            &reach,
            &home.join("output/state-alias"),
            "state-alias",
            PROTECTED_PATH,
        );

        // An exception replaced by a link to a protected folder excepts nothing it points to.
        std::fs::remove_dir(home.join("state/box/storage/a")).expect("the exception is removed");
        std::os::unix::fs::symlink(
            home.join("state/box/profiles"),
            home.join("state/box/storage/a"),
        )
        .expect("a link where the exception was");
        // A hard link inside an exception to a protected file is still that file.
        std::fs::create_dir(home.join("state/box/storage/b")).expect("a second exception");
        std::fs::hard_link(
            home.join("output/profile.toml"),
            home.join("state/box/storage/b/profile.toml"),
        )
        .expect("a hard link inside the exception");
        let reach = reach.with_protected(&crate::record::config::protected::Protected {
            paths: vec![home.join("state/box"), home.join("output/profile.toml")],
            except: vec![
                home.join("state/box/storage/a"),
                home.join("state/box/storage/b"),
            ],
        });
        mutation_refused_for(
            &reach,
            &home.join("state/box/storage/b/profile.toml"),
            "profile.toml",
            PROTECTED_PATH,
        );
        reach
            .approve_mutation(&home.join("state/box/storage/b/other"), "other")
            .expect("the rest of the exception stays changeable");

        let target = home.join("state/box/profiles/p/policy.dw");
        assert_eq!(
            reach
                .refuse_forbidden(&target, "policy.dw", true)
                .expect_err("the link's target stays protected")
                .to_string(),
            format!("policy.dw: {PROTECTED_PATH}")
        );
    }

    /// **Stated limit: policy alone decides a read or a change of a `reads` or `deny` path of a
    /// secret source through an interpreter**, and the program of the source keeps its refusal.
    #[test]
    fn the_interpreters_leave_a_path_of_a_secret_source_to_policy() {
        let temporary = tempfile::tempdir().expect("fixture directory");
        let home = temporary.path().canonicalize().expect("canonical fixture");
        std::fs::create_dir_all(home.join(".config/op")).expect("the folder of the vault");
        // The folder of a socket that is not there yet.
        for folder in ["tools", ".op"] {
            std::fs::create_dir(home.join(folder)).expect("a folder");
        }
        std::fs::write(home.join(".config/op/config"), "").expect("the settings of the vault");
        let program = home.join("tools/op");
        std::fs::write(&program, "#!/bin/sh\nexit 0\n").expect("the program of the source");
        std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755))
            .expect("executable program");
        let entries = BTreeMap::from([(
            "op".to_string(),
            crate::record::config::secret_source::SecretSourceEntry {
                command: vec![program.display().to_string(), "{ref}".to_string()],
                reads: vec![home.join(".config/op").display().to_string()],
                deny: vec![home.join(".op/socket").display().to_string()],
                ..Default::default()
            },
        )]);
        let commands =
            ConfiguredCommands::of_secret_sources(&entries).expect("the source is admitted");
        let reach = Reach::over(&home, None, None)
            .expect("reachable fixture")
            .with_commands(Arc::new(commands));
        // The program is refused, so the passes below are not for want of the commands.
        mutation_refused_for(
            &reach,
            &program,
            "tools/op",
            "is a configured tool command or its ancestor, which this run does not allow to change",
        );
        for relative in [".config/op/config", ".config/op", ".op/socket", ".op"] {
            reach
                .approve_mutation(&home.join(relative), relative)
                .unwrap_or_else(|refusal| {
                    panic!("{relative}: a floor refuses the change: {refusal}")
                });
            reach
                .refuse_forbidden(&home.join(relative), relative, true)
                .unwrap_or_else(|refusal| {
                    panic!("{relative}: a floor refuses the change: {refusal}")
                });
        }
        reach
            .approve(&home.join(".config/op/config"), ".config/op/config")
            .expect("a read stays with policy");
    }

    #[test]
    fn known_command_paths_keep_the_precise_mutation_refusal() {
        let (_temporary, reach, home) = fixture();
        for (relative, reported_as) in [
            ("tools/reader", "tools/reader"),
            ("tools", "tools"),
            ("", "home"),
        ] {
            mutation_refused_for(
                &reach,
                &home.join(relative),
                reported_as,
                "is a configured tool command or its ancestor, which this run does not allow to change",
            );
        }
    }

    #[test]
    fn a_preexisting_command_alias_and_its_ancestors_refuse_mutation() {
        let (_temporary, reach, home) = fixture();
        for (relative, reason) in [
            ("staging", CONFIGURED_COMMAND_ALIAS),
            ("staging/nested", CONFIGURED_COMMAND_ALIAS),
            ("staging/nested/alias", CONFIGURED_COMMAND),
        ] {
            let named = home.join(relative);
            assert_eq!(
                reach
                    .approve(&named, relative)
                    .expect("reading remains reachable"),
                named
            );
            mutation_refused_for(&reach, &named, relative, reason);
        }
    }

    #[test]
    fn unrelated_directory_and_new_destination_mutations_remain_reachable() {
        let (_temporary, reach, home) = fixture();
        for relative in ["output", "output/new"] {
            let named = home.join(relative);
            assert_eq!(
                reach
                    .approve_mutation(&named, relative)
                    .expect("an unrelated mutation remains reachable"),
                named
            );
            assert!(reach.refuse_forbidden(&named, relative, true).is_ok());
        }
    }

    #[test]
    fn an_unreadable_directory_cannot_be_cleared_for_mutation() {
        let (_temporary, reach, home) = fixture();
        let named = home.join("output");
        std::fs::write(named.join("ordinary"), "ordinary contents").expect("directory entry");
        std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o000))
            .expect("remove directory access");
        let inaccessible = std::fs::read_dir(&named).is_err();
        let results = [
            reach.approve_mutation(&named, "output").map(|_| ()),
            reach.refuse_forbidden(&named, "output", true),
        ];
        std::fs::set_permissions(&named, std::fs::Permissions::from_mode(0o755))
            .expect("restore fixture access");
        if !inaccessible {
            eprintln!(
                "skipping: this identity can enumerate the mode-000 directory, so the refusal is unmeasured"
            );
            return;
        }
        for result in results {
            let refusal = result
                .expect_err("an incomplete alias scan must refuse the mutation")
                .to_string();
            assert!(
                refusal.starts_with(&format!(
                    "output: {COMMAND_SCAN_INCOMPLETE}: directory inspection failed: "
                )),
                "{refusal}"
            );
        }
    }

    #[test]
    fn an_incomplete_scan_reports_its_cause_without_claiming_to_find_a_command() {
        let (_temporary, reach, home) = fixture();
        let named = home.join("output");
        let mut nested = named.clone();
        for _ in 0..128 {
            nested.push("d");
            std::fs::create_dir(&nested).expect("directory beyond the inspection depth");
        }
        assert_eq!(
            reach
                .approve(&named, "output")
                .expect("reading remains reachable"),
            named
        );
        mutation_refused_for(
            &reach,
            &named,
            "output",
            &format!(
                "{COMMAND_SCAN_INCOMPLETE}: directory inspection failed: directory depth exceeds 128"
            ),
        );
        mutation_refused_for(&reach, &home.join("tools"), "tools", CONFIGURED_COMMAND);
    }
}

#[cfg(test)]
mod receiving_tests {
    use super::*;

    #[test]
    fn aliased_home_requires_canonical_spelling_for_overlapping_storage() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let home = root.join("home");
        let nested = home.join("storage");
        let alias = root.join("alias");
        let state = root.join("state");
        std::fs::create_dir_all(&nested).unwrap();
        std::fs::create_dir(&state).unwrap();
        std::os::unix::fs::symlink(&home, &alias).unwrap();
        for selected in [&root, &home, &nested] {
            let result = Reach::over_box(
                &alias,
                None,
                None,
                &state,
                &[],
                std::slice::from_ref(selected),
            );
            assert!(
                result
                    .err()
                    .unwrap()
                    .to_string()
                    .contains("use the resolved home path")
            );
        }
        assert!(Reach::over_box(&alias, None, None, &state, &[], &[]).is_ok());
    }

    /// A receiving root joins every hosted view without admitting adjacent paths or hiding floors.
    #[test]
    fn receiving_roots_join_the_resolver_membership_and_shell_binds() {
        let directory = tempfile::tempdir().unwrap();
        let root = directory.path().canonicalize().unwrap();
        let home = root.join("home");
        let workspace = root.join("workspace");
        let state = root.join("state");
        let selected = root.join("selected");
        let neighbor = root.join("selected-neighbor");
        for path in [&home, &workspace, &state, &selected, &neighbor] {
            std::fs::create_dir(path).unwrap();
            std::fs::write(path.join("value"), "fixture").unwrap();
        }
        let policy = workspace.join("policy.dw");
        std::fs::write(&policy, "permit(principal, action, resource);").unwrap();
        let (authority, _) = AuthoritySource::read(&policy, "policy").unwrap();
        std::fs::hard_link(&policy, selected.join("authority-alias")).unwrap();
        std::os::unix::fs::symlink(&neighbor, selected.join("escape")).unwrap();
        std::os::unix::fs::symlink(&state, selected.join("state-alias")).unwrap();
        let reach = Reach::over_box(
            &home,
            Some(&home),
            Some(&workspace),
            &state,
            &[authority],
            std::slice::from_ref(&selected),
        )
        .unwrap();
        let value = selected.join("value");
        assert!(reach.names_a_host_path(&value));
        assert_eq!(reach.approve(&value, "value").unwrap(), value);
        assert_eq!(reach.approve_mutation(&value, "value").unwrap(), value);
        let selected_text = selected.to_str().unwrap();
        assert!(
            reach
                .shell_binds()
                .contains(&(selected_text, selected_text))
        );
        assert!(!reach.names_a_host_path(&neighbor));
        for path in [
            neighbor.join("value"),
            selected.join("escape/value"),
            selected.join("authority-alias"),
            selected.join("state-alias/value"),
        ] {
            assert!(
                reach.approve(&path, "refused").is_err(),
                "{}",
                path.display()
            );
            assert!(
                reach.approve_mutation(&path, "refused").is_err(),
                "{}",
                path.display()
            );
        }
        let ordinary =
            Reach::over_box(&home, Some(&home), Some(&workspace), &state, &[], &[]).unwrap();
        assert!(!ordinary.names_a_host_path(&value));
        assert!(ordinary.approve(&value, "unselected").is_err());
        assert!(
            !ordinary
                .shell_binds()
                .contains(&(selected_text, selected_text))
        );
    }
}
