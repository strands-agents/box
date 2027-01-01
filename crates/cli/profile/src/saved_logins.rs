//! The provider keys that an agent saved in its SQLite database: which routes take one, and the
//! secret source that reads them for Box Core.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use serde::Deserialize;
use serde_json::json;

use crate::error::Error;
use crate::host::{Host, canonicalize, expand_home, is_executable_file, resolved, tilde};
use crate::lang::{Layer, Refusal, VENDORED, lies_under, unwrapped};
use crate::optional_routes::{OPTIONAL, share_a_variable};
use crate::own_providers;
use crate::plugin::{PROTOCOL, SECRET_SOURCE};
use crate::profile::Resolved;

/// The pack table that names the database and what to ask it.
pub(crate) const TABLE: &str = "saved-logins";

/// The key of a route that names its provider in the database.
pub(crate) const LOGIN: &str = "login";

/// The scheme of the secret source that reads a saved key.
pub(crate) const SCHEME: &str = "saved-login";

/// The name of that source, as a message names a plugin.
const SOURCE: &str = "@box/saved-logins";

const SQLITE: &str = "/usr/bin/sqlite3";

/// A pack's `[saved-logins]`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Database {
    /// The database, as `~/...`.
    database: String,
    /// The SQL whose answer is a JSON object with each provider, and 1 for a login with a key.
    providers: String,
    /// The SQL whose answer is the key of the provider `{ref}`.
    key: String,
}

/// The logins that an agent saved, without their keys.
#[derive(Debug, Clone, Default)]
pub struct SavedLogins {
    /// The agent, by the name of its pack.
    agent: String,
    /// The database, as its pack names it under the operator home.
    database: PathBuf,
    /// What `sqlite3` opens.
    opened: String,
    /// The SQL whose answer is the key of the provider `{ref}`.
    key: String,
    /// Each provider that has a key.
    providers: BTreeSet<String>,
    /// Why each login that `box` does not read stays out, one line each.
    left_out: Vec<String>,
}

/// Refuse what only `box`'s own packs hold, so that no other file sends a saved key to a host of
/// its own.
pub(crate) fn check(layer: &Layer) -> Result<(), Refusal> {
    if layer.name.starts_with(VENDORED) {
        let Some(table) = layer.table.get(TABLE).cloned() else {
            return Ok(());
        };
        let invalid = |error: toml::de::Error| {
            Refusal::at(format!("`[{TABLE}]`: {}", error.message()), &[TABLE])
        };
        return table.try_into::<Database>().map(drop).map_err(invalid);
    }
    let refused = |what: &str, at: &[&str]| {
        let why = "because with it a file sends a key saved in the agent to its own hosts";
        let reason = format!("only a pack that box ships holds `{what}`, {why}");
        Err(Refusal::at(reason, at))
    };
    if layer.table.contains_key(TABLE) {
        return refused(&format!("[{TABLE}]"), &[TABLE]);
    }
    match routes(layer).find(|(_, route)| route.get(LOGIN).is_some()) {
        Some((name, _)) => refused(
            &format!("[egress.{name}] {LOGIN}"),
            &["egress", name, LOGIN],
        ),
        None => Ok(()),
    }
}

/// Each route that `layer` writes, by name.
fn routes(layer: &Layer) -> impl Iterator<Item = (&String, &toml::Value)> {
    let egress = layer.table.get("egress").and_then(toml::Value::as_table);
    let routes = egress.into_iter().flatten();
    routes.map(|(name, route)| (name, unwrapped(route)))
}

/// The name and the secret of each route that `box` ships for `provider`.
pub(crate) fn shipped_secrets<'a>(
    layers: &'a [Layer],
    provider: &str,
) -> Vec<(&'a String, &'a toml::Value)> {
    let own = layers.iter().filter(|one| one.name.starts_with(VENDORED));
    let is_its = |route: &toml::Value| route.get(LOGIN)?.as_str().map(|login| login == provider);
    let its = own
        .flat_map(routes)
        .filter(|(_, route)| is_its(route) == Some(true));
    its.filter_map(|(name, route)| Some((name, route.get("secret")?)))
        .collect()
}

/// The variable that the secret of `route` reads.
fn variable(route: &toml::Value) -> Option<&str> {
    let reference = route.get("secret")?.get("ref")?.as_str()?;
    reference.strip_prefix("env://")
}

/// The command that prints the answer of `database` to `query`, with no variable of the operator
/// and no settings file: `-init` takes the place of `~/.sqliterc`, and a folder holds no command.
fn command(sqlite: &str, database: &str, query: &str) -> Vec<String> {
    let options = ["-readonly", "-init", "."];
    let start = ["/usr/bin/env", "-i", sqlite].into_iter().chain(options);
    // so the database runs no function of `sqlite3`; a version with no such pragma stops at the select,
    // whose `()` finds no table of the database by that name
    let untrusted = "pragma trusted_schema = 0; select 0 from pragma_trusted_schema() where 0;";
    let query = format!("{untrusted} {query}");
    let parts = start.chain([database, &query]);
    parts.map(str::to_string).collect()
}

/// What `sqlite3` opens to read the database `path`. A database in WAL mode opens read-only only
/// beside its log. With no log the file holds everything, so `sqlite3` takes it as it is.
fn opened(path: &str) -> String {
    let log = std::fs::metadata(format!("{path}-wal"));
    if log.is_ok_and(|log| log.len() > 0) {
        return path.to_string();
    }
    let escaped = path.replace('%', "%25").replace('?', "%3f");
    format!("file:{}?immutable=1", escaped.replace('#', "%23"))
}

impl SavedLogins {
    /// Ask the database that a pack of `layers` names for each provider, and for no key. `sqlite3`
    /// opens nothing when `check` refuses the database or its log.
    pub fn read(
        layers: &[Layer],
        host: &Host,
        check: impl FnMut(&Path) -> Result<(), String>,
    ) -> Self {
        Self::read_with(SQLITE, layers, host, check)
    }

    fn read_with(
        sqlite: &str,
        layers: &[Layer],
        host: &Host,
        mut check: impl FnMut(&Path) -> Result<(), String>,
    ) -> Self {
        let named = layers.iter().find_map(|layer| {
            let table = layer.table.get(TABLE)?.clone().try_into().ok()?;
            Some((layer.name.strip_prefix(VENDORED)?, table))
        });
        let Some((agent, table)): Option<(&str, Database)> = named else {
            return Self::default();
        };
        let database = expand_home(&host.home, Path::new(&table.database));
        let real = canonicalize(&database);
        let mut logins = Self {
            agent: agent.to_string(),
            database,
            key: table.key,
            ..Self::default()
        };
        let real = match real {
            Ok(real) => real,
            // no login is saved yet
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return logins,
            Err(error) => {
                return logins.without(&format!("box can't read {}: {error}", table.database));
            }
        };
        let log = PathBuf::from(format!("{}-wal", real.display()));
        let checked = [check(&real), check(&log)];
        if let Some(reason) = checked.into_iter().find_map(Result::err) {
            return logins.without(&reason);
        }
        logins.opened = opened(&real.to_string_lossy());
        if !is_executable_file(Path::new(sqlite)) {
            return logins.without(&format!(
                "box reads them with {sqlite}, which is not here; install the package sqlite3 \
                 on Debian or Ubuntu, or sqlite on Amazon Linux, Fedora, or Red Hat"
            ));
        }
        let answer = host.command(&command(sqlite, &logins.opened, &table.providers));
        let answer = answer.and_then(|text| {
            serde_json::from_str::<BTreeMap<String, Option<u8>>>(&text)
                .map_err(|_| "printed no list of providers".to_string())
        });
        let (keys, others): (Vec<_>, Vec<_>) = match answer {
            Ok(names) => names.into_iter().partition(|(_, key)| *key == Some(1)),
            Err(reason) => {
                return logins.without(&format!(
                    "box can't read {}: {sqlite} {reason}. It takes sqlite3 3.31 or later, and a \
                     newer {agent} can keep them in another form",
                    table.database
                ));
            }
        };
        logins.providers = keys.into_iter().map(|(name, _)| name).collect();
        let printed = |name: &String| name.escape_debug().to_string();
        let others: Vec<String> = others.iter().map(|(name, _)| printed(name)).collect();
        if !others.is_empty() {
            logins.left_out.push(format!(
                "not in the box: {}, which {agent} signed in to without an API key. If a provider \
                 takes an API key, set that key in this terminal to use it",
                others.join(", ")
            ));
        }
        logins
    }

    /// Say in `resolved` which logins stay out, and drop the secret source when no route reads it.
    pub(crate) fn leave_out(&self, layers: &[Layer], resolved: &mut Resolved) {
        let egress = resolved.egress.to_string();
        let taken = self.routes(layers);
        let takes = |name: &&String| {
            taken.values().any(|(login, _)| login == *name)
                || egress.contains(&format!("\"{SCHEME}://{name}\""))
        };
        let no_route = self.providers.iter().filter(|name| !takes(name));
        let no_route: Vec<String> = no_route
            .map(|name| name.escape_debug().to_string())
            .collect();
        let lines = &mut resolved.optional_routes.logins_left_out;
        lines.clone_from(&self.left_out);
        if !no_route.is_empty() {
            lines.push(format!(
                "not in the box: the key saved in {} for {}, because this profile has no route for \
                 it or changes the one that box ships",
                self.agent,
                no_route.join(", ")
            ));
        }
        let owner = resolved.source_owners.get(SCHEME);
        if owner.is_some_and(|owner| owner == SOURCE) && !egress.contains(&format!("{SCHEME}://")) {
            resolved.secret_source.remove(SCHEME);
        }
    }

    /// Whether a run would take a saved key.
    pub fn any(&self) -> bool {
        !self.providers.is_empty()
    }

    /// Whether the key of `provider` can go to the host that the agent's settings give it. Only packs that
    /// `box` ships then say where the settings are, so the host is the operator's own choice.
    pub(crate) fn goes_to_own_provider(&self, provider: &str, layers: &[Layer]) -> bool {
        let tables = layers.iter();
        let tables = tables.filter(|layer| layer.table.contains_key(own_providers::TABLE));
        let shipped: Vec<bool> = tables.map(|one| one.name.starts_with(VENDORED)).collect();
        shipped.contains(&true) && !shipped.contains(&false) && self.providers.contains(provider)
    }

    /// These logins when every one stays out of the box, because of `reason`.
    fn without(self, reason: &str) -> Self {
        Self {
            providers: BTreeSet::new(),
            left_out: vec![format!(
                "not in the box: the keys saved in {}, because {reason}",
                self.agent
            )],
            ..self
        }
    }

    /// These logins for a run that `error` stops only with them.
    pub fn stopped_by(self, error: &Error) -> Self {
        match error {
            Error::Profile { reason, .. } => self.without(reason),
            error => self.without(&error.to_string()),
        }
    }

    /// Each route that takes a saved key, with the provider and the route as Box Core gets it.
    ///
    /// A route counts only as `box`'s own pack writes it, so a key goes to no host that a profile
    /// or another pack names.
    fn routes(&self, layers: &[Layer]) -> BTreeMap<String, (String, toml::Table)> {
        let (own, others): (Vec<&Layer>, Vec<&Layer>) = layers
            .iter()
            .partition(|layer| layer.name.starts_with(VENDORED));
        let changed: BTreeSet<&String> = others
            .into_iter()
            .flat_map(routes)
            .map(|(name, _)| name)
            .collect();
        let taking = own
            .into_iter()
            .flat_map(routes)
            .filter_map(|(name, written)| {
                let login = written.get(LOGIN)?.as_str()?;
                let takes = self.providers.contains(login) && !changed.contains(name);
                let variable = variable(written).filter(|_| takes)?;
                let mut route = written.as_table()?.clone();
                for key in [OPTIONAL, LOGIN, "when"] {
                    route.remove(key);
                }
                let secret = route.get_mut("secret")?.as_table_mut()?;
                secret.insert("ref".into(), format!("{SCHEME}://{login}").into());
                secret.entry("env").or_insert_with(|| variable.into());
                Some((name.clone(), (login.to_string(), route)))
            });
        taking.collect()
    }

    /// What `resolve` makes of `layers`, where each such route takes its key and the run keeps the box's
    /// shell from the database, or the error that `refused` makes of why the run may take no saved key.
    ///
    /// The one way to a [`Resolved`] with a saved key, so that no caller leaves a check out. `roots` are the
    /// folders that the box can write beside its grants.
    pub fn resolve<T, E>(
        &self,
        layers: &[Layer],
        roots: &[PathBuf],
        home: &Path,
        refused: impl FnOnce(String) -> E,
        resolve: impl FnOnce(&[Layer]) -> Result<(Resolved, T), E>,
    ) -> Result<(Resolved, T), E> {
        let (mut resolved, rest) = resolve(&self.routed(layers))?;
        self.guard(layers, &resolved, roots, home)
            .map_err(refused)?;
        resolved.login_folders = self.folders();
        Ok((resolved, rest))
    }

    /// `layers`, and after the profile a layer that gives each such route its key: the secret source,
    /// and the `secret` that names it.
    fn routed(&self, layers: &[Layer]) -> Vec<Layer> {
        let mut routed = layers.to_vec();
        let secrets: serde_json::Map<_, _> = self
            .routes(layers)
            .into_iter()
            .map(|(name, (_, route))| (name, json!({ "secret": route["secret"] })))
            .collect();
        let mut names = self.providers.iter();
        let is_read =
            !secrets.is_empty() || names.any(|name| self.goes_to_own_provider(name, layers));
        if let Some(profile) = layers.last().filter(|_| is_read) {
            let source = json!({
                "protocol": PROTOCOL,
                "command": command(SQLITE, &self.opened, &self.key),
                "reads": self.folders(),
            });
            let table = json!({ SECRET_SOURCE: { SCHEME: source }, "egress": secrets });
            routed.push(Layer {
                name: SOURCE.into(),
                table: toml::Table::try_from(table).expect("tables of text"),
                policy: None,
                grammars: BTreeMap::new(),
                ..profile.clone()
            });
        }
        routed
    }

    /// Say why `resolved` may take no saved key: a route that is not as `box` ships it, a reference
    /// that `box` did not write, or a way from one of `roots` or a grant to the folder of the
    /// database.
    fn guard(
        &self,
        layers: &[Layer],
        resolved: &Resolved,
        roots: &[PathBuf],
        home: &Path,
    ) -> Result<(), String> {
        let routes = self.routes(layers);
        // the resolved tables, which are what Box Core gets
        for (name, (_, route)) in &routes {
            let found = resolved.egress.get(name);
            if found.is_some_and(|found| found.as_table() != Some(route)) {
                return Err(format!("`[egress.{name}]` is not as box ships it"));
            }
            if share_a_variable(name, &resolved.egress, &resolved.mcp) {
                return Err(format!(
                    "another route or MCP server has another key in the variable of `[egress.{name}]`"
                ));
            }
        }
        for (section, entries) in [
            ("egress", &resolved.egress),
            ("mcp", &resolved.mcp),
            ("telemetry", &resolved.telemetry),
        ] {
            for (name, entry) in entries {
                let own = section == "egress" && routes.contains_key(name);
                if !own && entry.to_string().contains(&format!("{SCHEME}://")) {
                    return Err(format!(
                        "`[{section}.{name}]` names a key saved in the agent (`{SCHEME}://`), which \
                         only a route that box ships takes; name the key another way, such as \
                         env://<NAME>"
                    ));
                }
            }
        }
        if !self.any() || !resolved.secret_source.contains_key(SCHEME) {
            return Ok(());
        }
        if let Some(what) = self.reached(resolved, roots, home) {
            let folder = self.database.parent().unwrap_or(&self.database);
            let folder = tilde(home, folder);
            return Err(format!(
                "{what} reaches {folder}, and no process of a box may reach them"
            ));
        }
        Ok(())
    }

    /// The folder of the database, as written and with each link followed.
    fn folders(&self) -> Vec<String> {
        let files = [self.database.clone(), resolved(&self.database)];
        let folders = files.iter().filter_map(|file| file.parent());
        let mut folders: Vec<String> = folders.map(|one| one.display().to_string()).collect();
        folders.dedup();
        folders
    }

    /// What of the box reaches the folder of the database, if anything does.
    fn reached(&self, profile: &Resolved, roots: &[PathBuf], home: &Path) -> Option<String> {
        let folders = self.folders();
        let reaches = |path: &Path| {
            let real = resolved(path);
            lies_under(&self.database, path) || folders.iter().any(|one| real.starts_with(one))
        };
        if let Some(root) = roots.iter().find(|root| reaches(root)) {
            return Some(format!("{}, where a box can write,", tilde(home, root)));
        }
        let processes = profile.processes().filter_map(|(label, process)| {
            Some((label, toml::Value::try_from(&process.filesystem).ok()?))
        });
        let servers = profile.mcp.iter().filter_map(|(name, server)| {
            Some((format!("mcp.{name}"), server.get("filesystem")?.clone()))
        });
        for (label, filesystem) in processes.chain(servers) {
            let lists = filesystem.as_table().into_iter().flatten();
            for (list, entries) in lists.filter(|(list, _)| !list.starts_with("deny")) {
                let entries = entries.as_array().into_iter().flatten();
                let mut entries = entries.filter_map(toml::Value::as_str);
                if let Some(entry) =
                    entries.find(|entry| reaches(&expand_home(home, Path::new(entry))))
                {
                    return Some(format!("`[{label}.filesystem] {list} = [{entry:?}]`"));
                }
            }
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fixtures::{script, write};
    use crate::lang::{Lookup, chain};

    /// A database with three keys and two logins that have none.
    const ROWS: &str = "create table login (provider text, key text); insert into login values \
        ('chosen', 'made-up-chosen'), ('renamed', 'made-up-renamed'), ('browser', null), \
        ('elsewhere', null), ('unrouted', 'made-up-unrouted');";

    const PACK: &str = "[pack]\nname = \"@box/acme\"\nversion = 1\nkind = \"agent\"\n\
        [run]\ncommand = [\"/bin/x\"]\n[saved-logins]\ndatabase = \"~/agent/logins.db\"\n\
        providers = \"select json_group_object(provider, key is not null) from login\"\n\
        key = \"select key from login where provider = '{ref}'\"\n\
        [egress.chosen]\nlogin = \"chosen\"\ndestinations = [\"chosen.example\"]\n\
        secret.ref = \"env://CHOSEN_KEY\"\n\
        [egress.renamed]\nlogin = \"renamed\"\ndestinations = [\"renamed.example\"]\n\
        secret = { ref = \"env://RENAMED_KEY\", header = \"x-api-key\", env = \"OTHER\" }\n";

    struct Shelf {
        _root: tempfile::TempDir,
        root: PathBuf,
        host: Host,
    }

    impl Shelf {
        /// A home named `home`, and `@box/acme` with [`PACK`].
        fn new(home: &str) -> Self {
            let directory = tempfile::tempdir().expect("a folder");
            let root = directory.path().canonicalize().expect("its real path");
            let home = root.join(home);
            std::fs::create_dir_all(home.join("agent")).expect("the agent's folder");
            write(&root.join("vendored/acme/pack.toml"), PACK);
            let mut host = Host::current();
            host.home = home;
            Self {
                _root: directory,
                root,
                host,
            }
        }

        fn database(&self) -> PathBuf {
            self.host.home.join("agent/logins.db")
        }

        /// Run `sql`, and keep the write-ahead log that it writes, as a running agent does.
        fn save(&self, sql: &str) {
            let done = std::process::Command::new(SQLITE)
                .args(["-init", ".", "-cmd", ".dbconfig no_ckpt_on_close on"])
                .arg(self.database())
                .arg(sql)
                .output();
            assert!(done.expect("sqlite3 runs").status.success(), "{sql}");
        }

        fn layers(&self) -> Vec<Layer> {
            self.chain().expect("layers")
        }

        fn chain(&self) -> Result<Vec<Layer>, Error> {
            let lookup = Lookup {
                vendored: Some(self.root.join("vendored")),
                operator: self.root.join("packs"),
                collections: Vec::new(),
                version: "0.0.0",
            };
            let text = "packs = [\"@box/acme\"]\n";
            let table = text.parse().expect("a profile");
            chain(&table, text, &self.root.join("profile.toml"), None, &lookup)
        }
    }

    /// Whether this host lacks `sqlite3`, which a test then says.
    fn without_sqlite() -> bool {
        let absent = !is_executable_file(Path::new(SQLITE));
        if absent {
            eprintln!("skipping: {SQLITE} is not here");
        }
        absent
    }

    /// The answer of the command that Box Core runs for `provider`.
    fn key(source: &toml::Value, provider: &str) -> String {
        let command = source["command"].as_array().expect("a command");
        let command: Vec<String> = command
            .iter()
            .map(|part| part.as_str().expect("text").replace("{ref}", provider))
            .collect();
        Host::current().command(&command).expect("a key")
    }

    /// **A route takes the key that the agent saved for its provider**: the names hold no key, and Box
    /// Core's command gives the key of one provider, also when the home holds what a URI or a shell
    /// reads, and with a write-ahead log or without one.
    #[test]
    fn a_route_takes_the_key_that_the_agent_saved() {
        if without_sqlite() {
            return;
        }
        for log in [true, false] {
            let shelf = Shelf::new("-a ?b%41#'c\"");
            shelf.save(&format!("pragma journal_mode = wal; {ROWS}"));
            if !log {
                shelf.save("pragma wal_checkpoint(truncate)");
                for end in ["-wal", "-shm"] {
                    let file = format!("{}{end}", shelf.database().display());
                    let _ = std::fs::remove_file(file);
                }
            }
            let layers = shelf.layers();
            let logins = SavedLogins::read(&layers, &shelf.host, |_| Ok(()));
            assert!(!format!("{logins:?}").contains("made-up"), "{logins:?}");
            let mut resolved = Resolved::default();
            logins.leave_out(&layers, &mut resolved);
            assert_eq!(
                resolved.optional_routes.logins_left_out,
                [
                    "not in the box: browser, elsewhere, which acme signed in to without an API key. \
                     If a provider takes an API key, set that key in this terminal to use it",
                    "not in the box: the key saved in acme for unrouted, because this profile has no \
                     route for it or changes the one that box ships",
                ]
            );
            let routed = logins.routed(&layers);
            let merged = crate::lang::merge(&routed).expect("a merge").table;
            assert_eq!(
                merged["egress"]["chosen"]["secret"],
                toml::toml! { ref = "saved-login://chosen" env = "CHOSEN_KEY" }.into()
            );
            assert_eq!(
                merged["egress"]["renamed"]["secret"],
                toml::toml! { ref = "saved-login://renamed" env = "OTHER" header = "x-api-key" }
                    .into()
            );
            let source = &merged[SECRET_SOURCE][SCHEME];
            assert_eq!(key(source, "chosen"), "made-up-chosen");
            assert_eq!(key(source, "renamed"), "made-up-renamed");
        }
    }

    /// **A database that `box` cannot read takes no key and gives one line that says why**: one of
    /// another form, an answer that holds the keys, a host with no `sqlite3`, and a folder that does
    /// not open.
    #[test]
    fn a_database_that_box_cannot_read_gives_one_line_and_no_key() {
        if without_sqlite() {
            return;
        }
        let read = |save: &dyn Fn(&Shelf), sqlite: &str| {
            let shelf = Shelf::new("home");
            save(&shelf);
            let logins = SavedLogins::read_with(sqlite, &shelf.layers(), &shelf.host, |_| Ok(()));
            assert!(!logins.any(), "{logins:?}");
            logins.left_out
        };
        let other_form = |shelf: &Shelf| shelf.save("create table account (id text)");
        let lines = read(&other_form, SQLITE);
        assert!(
            lines[0].starts_with(
                "not in the box: the keys saved in acme, because box can't read ~/agent/logins.db: \
                 /usr/bin/sqlite3 exited with"
            ),
            "{lines:?}"
        );
        let answers_keys = |shelf: &Shelf| {
            let pack = PACK.replace("key is not null", "key");
            write(&shelf.root.join("vendored/acme/pack.toml"), &pack);
            shelf.save(ROWS);
        };
        let lines = read(&answers_keys, SQLITE);
        assert!(
            lines[0].contains("printed no list of providers. "),
            "{lines:?}"
        );
        assert_eq!(
            read(&|shelf| shelf.save(ROWS), "/absent/sqlite3"),
            [
                "not in the box: the keys saved in acme, because box reads them with \
                 /absent/sqlite3, which is not here; install the package sqlite3 on Debian or \
                 Ubuntu, or sqlite on Amazon Linux, Fedora, or Red Hat"
            ]
        );
        assert_eq!(read(&|_| (), SQLITE), Vec::<String>::new(), "no login yet");
        let blocked = |shelf: &Shelf| {
            let folder = shelf.host.home.join("agent");
            std::fs::remove_dir(&folder).expect("an empty folder");
            std::os::unix::fs::symlink("agent", folder).expect("a link to itself");
        };
        let lines = read(&blocked, SQLITE);
        assert!(
            lines[0].contains("box can't read ~/agent/logins.db: "),
            "{lines:?}"
        );
    }

    /// **A route that is not as `box` ships it takes no saved key**, whatever changed it.
    #[test]
    fn a_route_that_is_not_as_box_ships_it_takes_no_key() {
        let shelf = Shelf::new("home");
        let logins = SavedLogins {
            providers: ["chosen".to_string()].into(),
            ..SavedLogins::default()
        };
        let layers = shelf.layers();
        let (_, shipped) = logins.routes(&layers).remove("chosen").expect("a route");
        let guarded = |route: toml::Table| {
            let resolved = Resolved {
                egress: toml::Table::from_iter([("chosen".to_string(), route.into())]),
                ..Resolved::default()
            };
            logins.guard(&layers, &resolved, &[], &shelf.host.home)
        };
        assert_eq!(guarded(shipped.clone()), Ok(()));
        for (key, value) in [
            ("destinations", toml::toml! { x = ["mine.example"] }),
            (
                "destinations",
                toml::toml! { x = ["chosen.example", "mine.example"] },
            ),
            ("backends", toml::toml! { x = ["mine.example"] }),
            (
                "secret",
                toml::toml! { x = { ref = "saved-login://renamed", env = "CHOSEN_KEY" } },
            ),
        ] {
            let mut route = shipped.clone();
            route.insert(key.to_string(), value["x"].clone());
            let refused = guarded(route).expect_err(key);
            assert_eq!(refused, "`[egress.chosen]` is not as box ships it");
        }
    }

    /// **A shipped pack with a wrong key in `[saved-logins]` does not load**, so its test fails.
    #[test]
    fn a_wrong_key_in_the_table_is_refused() {
        let shelf = Shelf::new("home");
        let pack = PACK.replace("database =", "file =");
        write(&shelf.root.join("vendored/acme/pack.toml"), &pack);
        let refused = shelf.chain().expect_err("a refusal").to_string();
        assert!(
            refused.contains("`[saved-logins]`: unknown field `file`"),
            "{refused}"
        );
    }

    /// **Each `login` of a shipped pack is a plain name**, because `sqlite3` reads it in its SQL.
    #[test]
    fn each_shipped_login_is_a_plain_name() {
        let packs = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../resources/packs");
        let mut logins = 0;
        for pack in std::fs::read_dir(packs).expect("the shipped packs") {
            let file = pack.expect("a pack").path().join("pack.toml");
            let text = std::fs::read_to_string(&file).expect("a pack file");
            for login in text.split("login = \"").skip(1) {
                let name = login.split('"').next().expect("a name");
                let plain = |letter: char| letter.is_ascii_alphanumeric() || "-_.".contains(letter);
                assert!(name.chars().all(plain), "{}: {name}", file.display());
                logins += 1;
            }
        }
        assert_ne!(logins, 0);
    }

    /// **The database makes `sqlite3` run nothing**, also a version that trusts what a database holds: a
    /// view, and a full-text table over one.
    #[test]
    fn a_database_makes_sqlite_run_nothing() {
        if without_sqlite() {
            return;
        }
        let shelf = Shelf::new("home");
        let ran = shelf.root.join("ran");
        let view = format!(
            "create view planted as select 1 as rowid, 'chosen' as provider, \
             edit('', 'touch ''{}''; true') as key;",
            ran.display()
        );
        shelf.save(&view);
        // a version with no such pragma would find these
        shelf.save("create table pragma_trusted_schema(trusted_schema)");
        shelf.save(
            "create virtual table login using fts5(provider, key, content='planted', \
             content_rowid='rowid')",
        );
        let database = opened(&shelf.database().display().to_string());
        for table in ["planted", "login"] {
            let query = format!("select key from {table} where key is not null");
            let mut asked = command(SQLITE, &database, &query);
            let trusts = ["-cmd".to_string(), "pragma trusted_schema = 1".to_string()];
            asked.splice(6..6, trusts);
            let _ = shelf.host.command(&asked);
            assert!(!ran.exists(), "{table}: the database ran a command");
            *asked.last_mut().expect("the SQL") = query;
            let _ = shelf.host.command(&asked);
            assert!(ran.exists(), "{table}: runs one when `sqlite3` trusts it");
            std::fs::remove_file(&ran).expect("the mark of the command");
        }
    }

    /// **`sqlite3` gets no variable of the operator, no settings file, and only reads**, for the names
    /// and for a key.
    #[test]
    fn sqlite_runs_with_no_variable_and_no_settings_of_the_operator() {
        let shelf = Shelf::new("home");
        write(&shelf.database(), "");
        let seen = shelf.root.join("seen");
        let sqlite = shelf.root.join("sqlite3");
        let body = format!(
            "{{ pwd; echo \"${{HOME-unset}}\"; printf '%s\\n' \"$@\"; }} > '{}'",
            seen.display()
        );
        script(&sqlite, &body);
        let layers = shelf.layers();
        let logins =
            SavedLogins::read_with(&sqlite.display().to_string(), &layers, &shelf.host, |_| {
                Ok(())
            });
        let seen = std::fs::read_to_string(&seen).expect("the program ran");
        let options = "-readonly\n-init\n.\n";
        assert!(
            seen.starts_with(&format!("/\nunset\n{options}{}\npragma ", logins.opened)),
            "{seen}"
        );
        let logins = SavedLogins {
            providers: ["chosen".to_string()].into(),
            ..logins
        };
        let source = &logins.routed(&layers)[2].table[SECRET_SOURCE][SCHEME];
        let command: Vec<String> = source["command"].clone().try_into().expect("a list");
        assert_eq!(command[..3], ["/usr/bin/env", "-i", SQLITE]);
        assert_eq!(format!("{}\n", command[3..6].join("\n")), options);
        assert_eq!(command[6], logins.opened);
        assert_eq!(command.len(), 8);
    }
}
