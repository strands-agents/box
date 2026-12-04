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

use policy::{PathPermit, PathRefusal, PathResolver, PolicyEngine};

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

    /// Every spelling of each credential store under the operator home and the agent's home.
    credential_store_paths: Vec<PathBuf>,

    /// The same spellings, folded the way a case-insensitive volume compares names.
    credential_stores: Vec<PathBuf>,

    /// The box's policy, whose permits that name a path in a store lift the floor for that path.
    policy: Option<std::sync::Arc<PolicyEngine>>,

    /// The store permits this run has disclosed on stderr, so a rule a reload adds is disclosed too.
    disclosed: std::sync::Mutex<std::collections::BTreeSet<String>>,

    commands: std::sync::Arc<crate::run::commands::ConfiguredCommands>,
    installation: Option<std::sync::Arc<crate::run::installation::TrustedInstallation>>,

    /// The host trust the egress gateway reads, which no interpreter may change.
    upstream_trust: Vec<PathBuf>,

    /// The on-disk identities of the host trust paths that existed when the set was declared.
    upstream_trust_identities: Vec<(u64, u64)>,

    /// The on-disk identities of each host trust path and its existing ancestors.
    upstream_trust_enclosing: Vec<(u64, u64)>,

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
        let mut credential_stores: Vec<PathBuf> = Vec::new();
        for home in shared.iter().chain(std::iter::once(&canonical_home)) {
            for store in containment::credential_store_anchors(home) {
                if !credential_stores.contains(&store) {
                    credential_stores.push(store);
                }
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
            credential_stores: credential_stores
                .iter()
                .map(|store| folded(store))
                .collect(),
            credential_store_paths: credential_stores,
            policy: None,
            disclosed: std::sync::Mutex::default(),
            commands: std::sync::Arc::default(),
            installation: None,
            upstream_trust: Vec::new(),
            upstream_trust_identities: Vec::new(),
            upstream_trust_enclosing: Vec::new(),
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

    /// Lift the credential floor for each store path that a `permit` in `policy` names exactly.
    pub(super) fn with_policy(mut self, policy: std::sync::Arc<PolicyEngine>) -> Self {
        self.policy = Some(policy);
        self
    }

    /// Each installed permit that names a path in a credential store, with that store as a rule
    /// spells it.
    pub(super) fn store_permits(&self) -> Vec<(PathPermit, String)> {
        let Some(policy) = &self.policy else {
            return Vec::new();
        };
        let stores: Vec<String> = self
            .credential_store_paths
            .iter()
            .map(|store| self.spelled_for_policy(store))
            .collect();
        policy
            .path_permits()
            .into_iter()
            .filter_map(|permit| {
                let store = stores
                    .iter()
                    .find(|store| names_in_store(&permit, store))?
                    .clone();
                Some((permit, store))
            })
            .collect()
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
        if !self.is_inside_the_set(named) {
            return Err(Refused::new(reported_as, OUTSIDE_THE_SET));
        }
        let identity = named
            .strip_prefix(&self.home)
            .map(|relative| Path::new(&self.home_source).join(relative))
            .unwrap_or_else(|_| named.to_path_buf());
        let approved = self
            .resolver
            .approve_host(&identity)
            .map(|approved| approved.as_path().to_path_buf())
            .map_err(|refusal| {
                // A store answers the same whether or not the named path inside it exists.
                if let Err(refused) = self.refuse_credential_store(&identity, reported_as, mutates)
                {
                    return refused;
                }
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

        self.refuse_credential_store(approved, reported_as, mutates)
    }

    /// Refuse a path in a credential store that no `permit` names exactly, and a change to a
    /// directory that holds a store.
    fn refuse_credential_store(
        &self,
        approved: &Path,
        reported_as: &str,
        mutates: bool,
    ) -> Result<(), Refused> {
        let in_store = self.is_in_a_credential_store(approved);
        if in_store && self.store_lift(approved, mutates).is_none() {
            return Err(Refused::new(reported_as, CREDENTIAL_STORE));
        }
        if mutates
            && !in_store
            && self
                .stores_inside(approved, false)
                .iter()
                .any(|store| self.store_lift(store, true).is_none())
        {
            return Err(Refused::new(reported_as, ENCLOSES_CREDENTIAL_STORE));
        }
        Ok(())
    }

    /// Refuse a rename that carries credential-store content out of the store a `permit` opened.
    ///
    /// `destination` is `None` when the Shell names a path the host does not back.
    pub(super) fn refuse_store_relocation(
        &self,
        source: &Path,
        destination: Option<&Path>,
        reported_as: &str,
    ) -> Result<(), Refused> {
        if !self.is_in_a_credential_store(source) {
            // A directory that holds a lifted store carries it along, and no rule that names a path
            // inside the store covers the directory, so moving it takes the store out of the floor.
            return if self.stores_inside(source, true).is_empty() {
                Ok(())
            } else {
                Err(Refused::new(reported_as, CREDENTIAL_STORE_PARENT_MOVE))
            };
        }
        let (Some(store), Some(destination)) = (self.store_lift(source, true), destination) else {
            return Err(Refused::new(reported_as, CREDENTIAL_STORE_RELOCATION));
        };
        if self
            .store_lift(destination, true)
            .is_none_or(|other| other != store)
        {
            return Err(Refused::new(reported_as, CREDENTIAL_STORE_RELOCATION));
        }
        // A rename inside the store must not make content readable that no `fs:read` permit opens
        // where it is now. A directory carries paths no single check names, so it moves only while
        // no `fs:read` permit opens anything in its store.
        let exposes = if std::fs::symlink_metadata(source).is_ok_and(|metadata| metadata.is_dir()) {
            self.store_permits().iter().any(|(permit, named)| {
                *named == store && permit.actions().iter().any(|action| action == "fs:read")
            })
        } else {
            self.store_lift(destination, false).is_some()
                && self.store_lift(source, false).is_none()
        };
        if exposes {
            Err(Refused::new(reported_as, CREDENTIAL_STORE_EXPOSURE))
        } else {
            Ok(())
        }
    }

    /// Every credential store inside `approved`: by folded spelling (absent stores included, unless
    /// `existing_only`) and, for a directory, by where each existing store resolves now, whatever
    /// spelling made it.
    fn stores_inside(&self, approved: &Path, existing_only: bool) -> Vec<PathBuf> {
        let spelled = folded(approved);
        let mut inside: Vec<PathBuf> = if existing_only {
            Vec::new()
        } else {
            self.credential_store_paths
                .iter()
                .zip(&self.credential_stores)
                .filter(|(_, store)| store.starts_with(&spelled))
                .map(|(store, _)| store.clone())
                .collect()
        };
        if std::fs::symlink_metadata(approved).is_ok_and(|metadata| metadata.is_dir()) {
            inside.extend(self.credential_store_paths.iter().filter_map(|store| {
                store
                    .canonicalize()
                    .ok()
                    .filter(|resolved| resolved != approved && resolved.starts_with(approved))
            }));
        }
        inside
    }

    /// The store, as a rule spells it, that a `permit` opens `approved` in for this kind of
    /// operation: `fs:write` for a change and `fs:read` otherwise.
    fn store_lift(&self, approved: &Path, mutates: bool) -> Option<String> {
        let action = if mutates { "fs:write" } else { "fs:read" };
        let spelled = self.spelled_for_policy(approved);
        let (permit, store) = self.store_permits().into_iter().find(|(permit, store)| {
            permit.actions().iter().any(|named| named == action)
                && (spelled == *store || spelled.starts_with(&format!("{store}/")))
                && permit.matches(&spelled)
        })?;
        // A rule a reload installed lifts the floor only once the operator can read it on stderr.
        let _ = self.disclose_new(&[(permit, store.clone())], &mut ::diagnostics::stderr());
        Some(store)
    }

    /// Write one line for each store permit in `permits` that this run has not yet disclosed.
    pub(super) fn disclose_new(
        &self,
        permits: &[(PathPermit, String)],
        output: &mut dyn std::io::Write,
    ) -> io::Result<()> {
        let mut disclosed = self
            .disclosed
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for (permit, store) in permits {
            let spelling: String = permit
                .spelling()
                .chars()
                .flat_map(char::escape_default)
                .collect();
            let line = format!(
                "policy: {} opens {spelling} in the credential store {store} to the Shell and \
                 Python ({})",
                permit.rule(),
                permit.actions().join(", ")
            );
            if disclosed.insert(line.clone()) {
                output.write_all(::diagnostics::diag!(text B0216, "{line}").as_bytes())?;
            }
        }
        Ok(())
    }

    /// `path` as a rule reads it: `~/…` under the operator home, and as it is otherwise.
    fn spelled_for_policy(&self, path: &Path) -> String {
        match self
            .shared
            .as_deref()
            .and_then(|home| path.strip_prefix(home).ok())
        {
            Some(relative) if relative.as_os_str().is_empty() => "~".to_string(),
            Some(relative) => format!("~/{}", relative.display()),
            None => path.display().to_string(),
        }
    }

    /// Whether `approved` is a credential store or lies inside one, by folded spelling or by the
    /// on-disk identity each store has now.
    fn is_in_a_credential_store(&self, approved: &Path) -> bool {
        let spelled = folded(approved);
        if self
            .credential_stores
            .iter()
            .any(|store| spelled.starts_with(store))
        {
            return true;
        }
        // Read at decision time, so a store made later, or under another spelling, still counts.
        let identities: Vec<(u64, u64)> = self
            .credential_store_paths
            .iter()
            .filter_map(|store| disk_identity(store))
            .collect();
        has_ancestor_among(approved, &identities)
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

const CREDENTIAL_STORE: &str = "resolves into a credential store, which no policy may open \
     unless a `permit` names this path inside the store, with no wildcard above it";

const ENCLOSES_CREDENTIAL_STORE: &str =
    "contains a credential store, so no policy may change this directory";

const CREDENTIAL_STORE_PARENT_MOVE: &str = "holds a credential store, so no policy may move this \
     directory; move its other contents instead";

const CREDENTIAL_STORE_RELOCATION: &str = "would move credential-store content outside the \
     store that a `permit` opened it in";

const CREDENTIAL_STORE_EXPOSURE: &str = "would move credential-store content to a path that an \
     `fs:read` permit opens, which no `fs:read` permit opens where it is now";

/// `path` case-folded, with each letter that Unicode case folding maps to ASCII replaced by that
/// ASCII, so a store matches every spelling a case-insensitive volume treats as the same name.
fn folded(path: &Path) -> PathBuf {
    let mut text = String::new();
    for character in path.to_string_lossy().chars() {
        match character {
            '\u{17F}' => text.push('s'),
            '\u{212A}' => text.push('k'),
            '\u{130}' => text.push('i'),
            '\u{DF}' | '\u{1E9E}' => text.push_str("ss"),
            '\u{FB00}' => text.push_str("ff"),
            '\u{FB01}' => text.push_str("fi"),
            '\u{FB02}' => text.push_str("fl"),
            '\u{FB03}' => text.push_str("ffi"),
            '\u{FB04}' => text.push_str("ffl"),
            '\u{FB05}' | '\u{FB06}' => text.push_str("st"),
            other => text.extend(other.to_lowercase()),
        }
    }
    PathBuf::from(text)
}

/// Whether `permit` names only paths at or inside `store`, which a rule spells as `store`.
///
/// A pattern names a store only when its text before the first wildcard is inside the store, so a
/// wildcard can never reach a store from above it.
fn names_in_store(permit: &PathPermit, store: &str) -> bool {
    let fixed = permit.fixed_text();
    let inside = format!("{store}/");
    if fixed.starts_with(&inside) {
        return true;
    }
    // A literal with no wildcard names exactly one path, and that may be the store itself.
    fixed == store && permit.spelling() == store
}

/// The one refusal a path beneath the deny floor gets.
const BENEATH_THE_FLOOR: &str = "resolves into trusted Box state, which no policy may open";

const ENCLOSES_BOX_STATE: &str =
    "contains trusted Box state, so no policy may change this directory";

const TRUSTED_EXECUTABLE: &str = "cannot change a trusted Box executable or its path";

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
mod credential_store_tests {
    use super::*;

    /// An operator home holding two credential stores and an ordinary file, with a box beside them.
    struct Fixture {
        operator: tempfile::TempDir,
        home: PathBuf,
        box_root: PathBuf,
    }

    fn fixture() -> Fixture {
        let operator = tempfile::tempdir().expect("an operator home");
        let home = operator.path().canonicalize().expect("the home resolves");
        let box_root = home.join("boxes/codex");
        std::fs::create_dir_all(&box_root).expect("a box directory");
        for store in [".ssh", ".aws", ".config"] {
            std::fs::create_dir_all(home.join(store)).expect("a store");
        }
        std::fs::write(home.join(".ssh/id_rsa"), "key").expect("a key");
        std::fs::write(home.join(".aws/config"), "[default]\n").expect("a config");
        std::fs::write(home.join(".aws/credentials"), "secret").expect("a credential");
        std::fs::write(home.join("notes.txt"), "notes").expect("an ordinary file");
        Fixture {
            operator,
            home,
            box_root,
        }
    }

    /// A permit on every path under the home, which no rule naming a store needs to repeat.
    const HOME_WIDE: &str = r#"
        permit (principal, action in [Box::Action::"fs:read", Box::Action::"fs:write",
            Box::Action::"fs:delete", Box::Action::"fs:move"], resource)
        when { context.input.path == "~" || context.input.path like "~/*" };
    "#;

    impl Fixture {
        fn policy(&self, text: &str) -> std::sync::Arc<PolicyEngine> {
            static NEXT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);
            let index = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            std::sync::Arc::new(
                PolicyEngine::open_staged(
                    &policy::Operator::unanchored(),
                    vec![policy::Policy {
                        origin: PathBuf::from("policy.dw"),
                        text: text.to_string(),
                    }],
                    &self.operator.path().join(format!("history-{index}.redb")),
                )
                .expect("the policy loads"),
            )
        }

        fn reach_in(&self, home: &Path, text: &str) -> Reach {
            let policy = self.policy(text);
            crate::test_support::with_operator_home(&self.home, || {
                Reach::over_box(home, Some(&self.home), None, &self.box_root, &[], &[])
                    .expect("the reachable set is declarable")
                    .with_policy(policy)
            })
        }

        fn reach(&self, text: &str) -> Reach {
            self.reach_in(&self.home, text)
        }

        fn read(&self, reach: &Reach, relative: &str) -> Result<PathBuf, String> {
            let target = self.home.join(relative);
            crate::test_support::with_operator_home(&self.home, || reach.approve(&target, relative))
                .map_err(|refused| refused.to_string())
        }

        fn change(&self, reach: &Reach, relative: &str) -> Result<PathBuf, String> {
            let target = self.home.join(relative);
            crate::test_support::with_operator_home(&self.home, || {
                reach.approve_mutation(&target, relative)
            })
            .map_err(|refused| refused.to_string())
        }
    }

    fn refused_as(outcome: Result<PathBuf, String>, reason: &str, what: &str) {
        let refusal = outcome.expect_err(what);
        assert!(refusal.contains(reason), "{what}: {refusal}");
    }

    /// A permit on `actions` for the paths `condition` names.
    fn permit(actions: &str, condition: &str) -> String {
        format!("permit (principal, action in [{actions}], resource) when {{ {condition} }};\n")
    }

    const READ: &str = r#"Box::Action::"fs:read""#;
    const WRITE: &str = r#"Box::Action::"fs:write""#;

    #[test]
    fn a_credential_store_is_refused_when_a_permit_encloses_the_home() {
        let fixture = fixture();
        let reach = fixture.reach(HOME_WIDE);
        refused_as(
            fixture.read(&reach, ".ssh/id_rsa"),
            CREDENTIAL_STORE,
            "a key read",
        );
        refused_as(
            fixture.read(&reach, ".ssh"),
            CREDENTIAL_STORE,
            "the store itself",
        );
        refused_as(
            fixture.change(&reach, ".aws/config"),
            CREDENTIAL_STORE,
            "a config write",
        );
        refused_as(
            fixture.read(&reach, ".netrc"),
            CREDENTIAL_STORE,
            "an absent store",
        );
        fixture
            .read(&reach, "notes.txt")
            .expect("an ordinary file reads");
        fixture
            .change(&reach, "notes.txt")
            .expect("an ordinary file changes");
        fixture.read(&reach, "").expect("the home itself lists");
    }

    #[test]
    fn a_read_permit_naming_a_file_in_a_store_reads_that_file_alone() {
        let fixture = fixture();
        let text = format!(
            "{HOME_WIDE}{}",
            permit(READ, r#"context.input.path == "~/.aws/config""#)
        );
        let reach = fixture.reach(&text);
        fixture
            .read(&reach, ".aws/config")
            .expect("the named file reads");
        refused_as(
            fixture.read(&reach, ".aws/credentials"),
            CREDENTIAL_STORE,
            "a sibling the rule does not name",
        );
        refused_as(
            fixture.read(&reach, ".aws"),
            CREDENTIAL_STORE,
            "the store directory",
        );
        refused_as(
            fixture.change(&reach, ".aws/config"),
            CREDENTIAL_STORE,
            "a read permit changes",
        );
        refused_as(
            fixture.read(&reach, ".ssh/id_rsa"),
            CREDENTIAL_STORE,
            "another store",
        );
        refused_as(
            fixture.read(&reach, ".AWS/config"),
            CREDENTIAL_STORE,
            "another spelling of the named file",
        );
    }

    #[test]
    fn a_pattern_inside_a_store_lifts_the_floor_for_what_it_matches() {
        let fixture = fixture();
        let text = format!(
            "{HOME_WIDE}{}",
            permit(READ, r#"context.input.path like "~/.aws/*""#)
        );
        let reach = fixture.reach(&text);
        fixture
            .read(&reach, ".aws/config")
            .expect("a matching file");
        fixture
            .read(&reach, ".aws/credentials")
            .expect("another matching file");
        refused_as(
            fixture.read(&reach, ".aws"),
            CREDENTIAL_STORE,
            "the store directory, which the pattern does not match",
        );
    }

    #[test]
    fn a_write_permit_changes_a_store_and_does_not_read_it() {
        let fixture = fixture();
        let text = format!(
            "{HOME_WIDE}{}",
            permit(WRITE, r#"context.input.path like "~/.aws/*""#)
        );
        let reach = fixture.reach(&text);
        fixture
            .change(&reach, ".aws/config")
            .expect("the named store changes");
        refused_as(
            fixture.read(&reach, ".aws/config"),
            CREDENTIAL_STORE,
            "write implies read",
        );
    }

    #[test]
    fn a_change_needs_a_write_permit_whatever_else_a_rule_permits() {
        let fixture = fixture();
        let text = format!(
            "{HOME_WIDE}{}",
            permit(
                r#"Box::Action::"fs:delete", Box::Action::"fs:move""#,
                r#"context.input.path like "~/.aws/*""#
            )
        );
        let reach = fixture.reach(&text);
        refused_as(
            fixture.change(&reach, ".aws/config"),
            CREDENTIAL_STORE,
            "a delete and move permit",
        );
    }

    #[test]
    fn a_wildcard_above_a_store_never_reaches_it() {
        let fixture = fixture();
        for condition in [
            r#"context.input.path like "~/*""#,
            r#"context.input.path like "~/.aw*""#,
            r#"context.input.path like "~/.aws*""#,
            r#"context.input.path like "*/.aws/config""#,
            r#"context.input.path like "*""#,
        ] {
            let text = format!("{}{}", permit(READ, condition), permit(WRITE, condition));
            let reach = fixture.reach(&text);
            refused_as(
                fixture.read(&reach, ".aws/config"),
                CREDENTIAL_STORE,
                condition,
            );
            refused_as(
                fixture.change(&reach, ".aws/config"),
                CREDENTIAL_STORE,
                condition,
            );
            assert!(reach.store_permits().is_empty(), "{condition}");
        }
    }

    #[test]
    fn a_negated_comparison_a_forbid_and_an_unless_clause_lift_nothing() {
        let fixture = fixture();
        let text = format!(
            r#"{HOME_WIDE}
            permit (principal, action == Box::Action::"fs:read", resource)
            when {{ !(context.input.path == "~/.ssh/id_rsa") }};
            permit (principal, action == Box::Action::"fs:read", resource)
            when {{ context.input.path like "~/project/*" }}
            unless {{ context.input.path == "~/.aws/config" }};
            forbid (principal, action == Box::Action::"fs:read", resource)
            when {{ context.input.path == "~/.aws/credentials" }};
            "#
        );
        let reach = fixture.reach(&text);
        for relative in [".ssh/id_rsa", ".aws/config", ".aws/credentials"] {
            refused_as(fixture.read(&reach, relative), CREDENTIAL_STORE, relative);
        }
    }

    #[test]
    fn a_lifted_path_is_still_decided_by_policy_and_a_forbid_still_wins() {
        let fixture = fixture();
        let text = format!(
            "{}{}",
            permit(READ, r#"context.input.path like "~/.aws/*""#),
            r#"forbid (principal, action == Box::Action::"fs:read", resource)
               when { context.input.path == "~/.aws/credentials" };"#
        );
        let reach = fixture.reach(&text);
        // The floor no longer refuses either file, so the decision is the policy's.
        fixture.read(&reach, ".aws/config").expect("lifted");
        fixture
            .read(&reach, ".aws/credentials")
            .expect("lifted, and the forbid decides it");
    }

    #[test]
    fn a_reload_moves_the_floor_with_the_policy() {
        let fixture = fixture();
        let policy = fixture.policy(&permit(READ, r#"context.input.path == "~/.aws/config""#));
        let reach = crate::test_support::with_operator_home(&fixture.home, || {
            Reach::over_box(
                &fixture.home,
                Some(&fixture.home),
                None,
                &fixture.box_root,
                &[],
                &[],
            )
            .expect("the reachable set is declarable")
            .with_policy(std::sync::Arc::clone(&policy))
        });
        fixture.read(&reach, ".aws/config").expect("lifted");
        policy
            .reload(&[policy::Policy {
                origin: PathBuf::from("policy.dw"),
                text: HOME_WIDE.to_string(),
            }])
            .expect("the reload installs");
        refused_as(
            fixture.read(&reach, ".aws/config"),
            CREDENTIAL_STORE,
            "after the naming rule is gone",
        );
    }

    #[test]
    fn a_linked_store_is_refused_at_the_directory_it_names() {
        let fixture = fixture();
        let target = fixture.home.join("dotfiles/kube");
        std::fs::create_dir_all(&target).expect("a link target");
        std::fs::write(target.join("config"), "token").expect("a kube config");
        std::os::unix::fs::symlink(&target, fixture.home.join(".kube")).expect("a linked store");
        let text = format!(
            "{HOME_WIDE}{}",
            permit(READ, r#"context.input.path like "~/.kube/*""#)
        );
        let reach = fixture.reach(&text);
        refused_as(
            fixture.read(&reach, "dotfiles/kube/config"),
            CREDENTIAL_STORE,
            "the store's target, which the rule does not name",
        );
        refused_as(
            fixture.change(&reach, "dotfiles"),
            ENCLOSES_CREDENTIAL_STORE,
            "its parent",
        );
        fixture
            .read(&reach, ".kube/config")
            .expect_err("the link spelling is refused too");
    }

    #[test]
    fn a_link_planted_into_a_store_reaches_nothing() {
        let fixture = fixture();
        std::os::unix::fs::symlink(fixture.home.join(".ssh/id_rsa"), fixture.home.join("key"))
            .expect("a planted link");
        let reach = fixture.reach(HOME_WIDE);
        fixture
            .read(&reach, "key")
            .expect_err("a link into a store is refused");
    }

    #[test]
    fn a_directory_that_holds_a_store_cannot_be_changed() {
        let fixture = fixture();
        let text = format!(
            "{HOME_WIDE}{}",
            permit(
                WRITE,
                r#"context.input.path == "~/.aws" || context.input.path like "~/.aws/*""#
            )
        );
        let reach = fixture.reach(&text);
        refused_as(
            fixture.change(&reach, ".config"),
            ENCLOSES_CREDENTIAL_STORE,
            "~/.config",
        );
        fixture
            .read(&reach, ".config")
            .expect("the directory still lists");
        fixture
            .change(&reach, ".config/settings.json")
            .expect("a file beside the store changes");
        fixture
            .change(&reach, ".aws")
            .expect("a store a write permit names changes itself");
    }

    #[test]
    fn a_store_is_refused_in_every_letter_case_whether_or_not_it_exists() {
        let fixture = fixture();
        let reach = fixture.reach(HOME_WIDE);
        refused_as(
            fixture.change(&reach, ".KUBE"),
            CREDENTIAL_STORE,
            "an absent store, upper case",
        );
        refused_as(
            fixture.change(&reach, ".KUBE/config"),
            CREDENTIAL_STORE,
            "a file in an absent store, upper case",
        );
        refused_as(
            fixture.change(&reach, ".Aws/config"),
            CREDENTIAL_STORE,
            "mixed case",
        );
        refused_as(
            fixture.read(&reach, ".SSH/id_rsa"),
            CREDENTIAL_STORE,
            "a read in upper case",
        );
    }

    #[test]
    fn a_store_is_refused_under_each_unicode_spelling_that_folds_to_its_name() {
        let fixture = fixture();
        std::fs::remove_dir_all(fixture.home.join(".aws")).expect("an absent store");
        let reach = fixture.reach(HOME_WIDE);
        for spelling in [
            ".aw\u{17F}",
            ".aw\u{17F}/config",
            ".\u{DF}h/authorized_keys",
            ".\u{212A}ube/config",
            "Library/Application Support/\u{FB01}refox/profiles.ini",
        ] {
            refused_as(fixture.change(&reach, spelling), CREDENTIAL_STORE, spelling);
        }
    }

    #[test]
    fn a_store_linked_after_startup_is_refused_where_it_resolves() {
        let fixture = fixture();
        let reach = fixture.reach(HOME_WIDE);
        let target = fixture.home.join("dotfiles/kube");
        std::fs::create_dir_all(&target).expect("a link target");
        std::fs::write(target.join("config"), "token").expect("a kube config");
        std::os::unix::fs::symlink(&target, fixture.home.join(".kube")).expect("a late link");
        refused_as(
            fixture.read(&reach, "dotfiles/kube/config"),
            CREDENTIAL_STORE,
            "the late store's target",
        );
        refused_as(
            fixture.change(&reach, "dotfiles"),
            ENCLOSES_CREDENTIAL_STORE,
            "the directory that now holds it",
        );
    }

    #[test]
    fn a_missing_path_in_a_store_answers_like_a_present_one() {
        let fixture = fixture();
        let reach = fixture.reach(HOME_WIDE);
        refused_as(
            fixture.read(&reach, ".gnupg/x"),
            CREDENTIAL_STORE,
            "an absent store",
        );
        refused_as(
            fixture.read(&reach, ".aws/missing"),
            CREDENTIAL_STORE,
            "a missing file",
        );
    }

    #[test]
    fn a_parent_of_a_lifted_store_cannot_be_moved_out_of_it() {
        let fixture = fixture();
        let parent = fixture.home.join("Library/Application Support/Google");
        std::fs::create_dir_all(parent.join("Chrome")).expect("a store with a parent");
        std::fs::write(parent.join("Chrome/Cookies"), "cookies").expect("a profile file");
        let chrome = "~/Library/Application Support/Google/Chrome";
        let text = format!(
            "{HOME_WIDE}{}{}",
            permit(
                READ,
                &format!(
                    r#"context.input.path == "{chrome}" || context.input.path like "{chrome}/*""#
                )
            ),
            permit(
                WRITE,
                &format!(
                    r#"context.input.path == "{chrome}" || context.input.path like "{chrome}/*""#
                )
            ),
        );
        let reach = fixture.reach(&text);
        std::fs::create_dir_all(fixture.home.join("project")).expect("a destination parent");
        let google = fixture
            .change(&reach, "Library/Application Support/Google")
            .expect("a parent that holds only a lifted store passes the enclosure check");
        let elsewhere = fixture.change(&reach, "project").expect("a destination");
        reach
            .refuse_store_relocation(&google, Some(&elsewhere), "project")
            .expect_err("moving the parent would carry the Chrome profile out of the store");
        reach
            .refuse_store_relocation(&google, None, "/tmp/g")
            .expect_err("a destination the host does not back is refused too");
        let notes = fixture
            .change(&reach, "notes.txt")
            .expect("an ordinary file");
        reach
            .refuse_store_relocation(&notes, Some(&elsewhere), "project")
            .expect("a rename with no store inside it is not judged");
    }

    #[test]
    fn a_directory_that_holds_no_store_yet_can_be_renamed() {
        let fixture = fixture();
        let agent_home = fixture.home.join("agent-home");
        std::fs::create_dir_all(agent_home.join(".config/app")).expect("a config with no store");
        let config = agent_home.join(".config");
        // Each absent store anchor under the directory, opened for changes by name.
        let opened: Vec<String> = containment::credential_store_anchors(&agent_home)
            .into_iter()
            .filter(|store| store.starts_with(&config))
            .map(|store| {
                let spelled = format!(
                    "~/{}",
                    store
                        .strip_prefix(&fixture.home)
                        .expect("under the home")
                        .display()
                );
                format!(r#"context.input.path == "{spelled}""#)
            })
            .collect();
        assert!(!opened.is_empty(), "a store anchor under ~/.config");
        let text = format!("{HOME_WIDE}{}", permit(WRITE, &opened.join(" || ")));
        let reach = fixture.reach_in(&agent_home, &text);
        let held = fixture
            .change(&reach, "agent-home/.config")
            .expect("the directory holds only absent, lifted store anchors");
        let backup = fixture
            .change(&reach, "agent-home/.config/app")
            .expect("a destination that holds no store");
        reach
            .refuse_store_relocation(&held, Some(&backup), "agent-home/.config.bak")
            .expect("no store exists inside it, so nothing leaves a store");
        // Once a store exists inside it, the same rename is refused.
        std::fs::create_dir_all(agent_home.join(".config/gcloud")).expect("a store appears");
        reach
            .refuse_store_relocation(&held, Some(&backup), "agent-home/.config.bak")
            .expect_err("a directory that now holds a store cannot be moved");
    }

    #[test]
    fn a_write_permit_cannot_move_its_contents_out() {
        let fixture = fixture();
        let cache = fixture.home.join(".aws/sso/cache");
        std::fs::create_dir_all(&cache).expect("a cache");
        std::fs::write(cache.join("token.json"), "token").expect("a token");
        let text = format!(
            "{HOME_WIDE}{}",
            permit(WRITE, r#"context.input.path like "~/.aws/sso/cache/*""#)
        );
        let reach = fixture.reach(&text);
        let source = fixture
            .change(&reach, ".aws/sso/cache/token.json")
            .expect("the source");
        let outside = fixture
            .change(&reach, "stolen.json")
            .expect("the destination");
        let inside = fixture
            .change(&reach, ".aws/sso/cache/renamed.json")
            .expect("inside");
        reach
            .refuse_store_relocation(&source, Some(&outside), "stolen.json")
            .expect_err("a file leaves the store");
        reach
            .refuse_store_relocation(&source, None, "/tmp/stolen.json")
            .expect_err("a file leaves for a path the host does not back");
        refused_as(
            fixture.change(&reach, ".aws/sso/cache"),
            CREDENTIAL_STORE,
            "the directory itself, which the pattern does not match",
        );
        reach
            .refuse_store_relocation(&source, Some(&inside), "renamed.json")
            .expect("a rename inside what the rule names stays allowed");
        let notes = fixture
            .change(&reach, "notes.txt")
            .expect("an ordinary file");
        reach
            .refuse_store_relocation(&notes, Some(&outside), "stolen.json")
            .expect("an ordinary rename is not judged");
    }

    #[test]
    fn a_rename_inside_a_store_cannot_make_write_only_content_readable() {
        let fixture = fixture();
        let cache = fixture.home.join(".aws/sso/cache");
        std::fs::create_dir_all(&cache).expect("a cache");
        std::fs::write(cache.join("token.json"), "token").expect("a token");
        let text = format!(
            "{HOME_WIDE}{}{}",
            permit(WRITE, r#"context.input.path like "~/.aws/sso/cache/*""#),
            permit(
                &format!("{READ}, {WRITE}"),
                r#"context.input.path == "~/.aws/config""#
            ),
        );
        let reach = fixture.reach(&text);
        refused_as(
            fixture.read(&reach, ".aws/sso/cache/token.json"),
            CREDENTIAL_STORE,
            "the token is write-only",
        );
        let source = fixture
            .change(&reach, ".aws/sso/cache/token.json")
            .expect("the source");
        let readable = fixture
            .change(&reach, ".aws/config")
            .expect("a destination a read permit opens");
        let refusal = reach
            .refuse_store_relocation(&source, Some(&readable), ".aws/config")
            .expect_err("the rename would make the token readable");
        assert!(
            refusal.to_string().contains(CREDENTIAL_STORE_EXPOSURE),
            "{refusal}"
        );
        let unread = fixture
            .change(&reach, ".aws/sso/cache/renamed.json")
            .expect("a destination no read permit opens");
        reach
            .refuse_store_relocation(&source, Some(&unread), "renamed.json")
            .expect("a rename that exposes nothing stays allowed");
        let readable_source = fixture
            .change(&reach, ".aws/config")
            .expect("a readable file");
        reach
            .refuse_store_relocation(&readable_source, Some(&unread), "renamed.json")
            .expect("readable content may move where it is not readable");
    }

    #[test]
    fn a_directory_inside_a_store_with_a_read_permit_cannot_be_renamed() {
        let fixture = fixture();
        std::fs::create_dir_all(fixture.home.join(".aws/sso/cache")).expect("a cache");
        let text = format!(
            "{HOME_WIDE}{}{}",
            permit(WRITE, r#"context.input.path like "~/.aws/sso/*""#),
            permit(READ, r#"context.input.path like "~/.aws/cli/*""#),
        );
        let reach = fixture.reach(&text);
        let directory = fixture
            .change(&reach, ".aws/sso/cache")
            .expect("the directory");
        let destination = fixture
            .change(&reach, ".aws/sso/moved")
            .expect("a destination");
        let refusal = reach
            .refuse_store_relocation(&directory, Some(&destination), ".aws/sso/moved")
            .expect_err("a directory could carry content to a readable path");
        assert!(
            refusal.to_string().contains(CREDENTIAL_STORE_EXPOSURE),
            "{refusal}"
        );
    }

    #[test]
    fn a_declared_home_carries_its_own_stores() {
        let fixture = fixture();
        let agent_home = fixture.home.join("agent-home");
        std::fs::create_dir_all(agent_home.join(".ssh")).expect("a store in the declared home");
        std::fs::write(agent_home.join(".ssh/id_rsa"), "key").expect("a key");
        let reach = fixture.reach_in(&agent_home, HOME_WIDE);
        refused_as(
            fixture.read(&reach, "agent-home/.ssh/id_rsa"),
            CREDENTIAL_STORE,
            "a key under the declared home",
        );
        let text = format!(
            "{HOME_WIDE}{}",
            permit(READ, r#"context.input.path == "~/agent-home/.ssh/id_rsa""#)
        );
        let named = fixture.reach_in(&agent_home, &text);
        fixture
            .read(&named, "agent-home/.ssh/id_rsa")
            .expect("a store under the declared home reads when a permit names it");
    }

    #[test]
    fn a_store_permit_is_disclosed_once_and_a_reloaded_one_when_it_first_lifts() {
        let fixture = fixture();
        let policy = fixture.policy(&permit(READ, r#"context.input.path == "~/.aws/config""#));
        let reach = crate::test_support::with_operator_home(&fixture.home, || {
            Reach::over_box(
                &fixture.home,
                Some(&fixture.home),
                None,
                &fixture.box_root,
                &[],
                &[],
            )
            .expect("the reachable set is declarable")
            .with_policy(std::sync::Arc::clone(&policy))
        });
        let mut startup = Vec::new();
        reach
            .disclose_new(&reach.store_permits(), &mut startup)
            .expect("a disclosure");
        let startup = String::from_utf8(startup).expect("UTF-8");
        assert!(
            startup.contains("opens ~/.aws/config in the credential store ~/.aws"),
            "{startup}"
        );
        let mut again = Vec::new();
        reach
            .disclose_new(&reach.store_permits(), &mut again)
            .expect("a disclosure");
        assert!(again.is_empty(), "a disclosed rule is not repeated");
        policy
            .reload(&[policy::Policy {
                origin: PathBuf::from("policy.dw"),
                text: permit(READ, r#"context.input.path == "~/.netrc""#),
            }])
            .expect("the reload installs");
        let mut reloaded = Vec::new();
        reach
            .disclose_new(&reach.store_permits(), &mut reloaded)
            .expect("a disclosure");
        let reloaded = String::from_utf8(reloaded).expect("UTF-8");
        assert!(reloaded.contains("opens ~/.netrc"), "{reloaded}");
    }

    #[test]
    fn only_a_permit_that_names_a_store_path_is_disclosed() {
        let fixture = fixture();
        let text = format!(
            "{HOME_WIDE}{}{}",
            permit(READ, r#"context.input.path == "~/.aws/config""#),
            permit(READ, r#"context.input.path like "~/project/*""#),
        );
        let reach = fixture.reach(&text);
        let disclosed: Vec<(String, String)> = reach
            .store_permits()
            .into_iter()
            .map(|(permit, store)| (permit.spelling(), store))
            .collect();
        assert_eq!(
            disclosed,
            vec![("~/.aws/config".to_string(), "~/.aws".to_string())]
        );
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
