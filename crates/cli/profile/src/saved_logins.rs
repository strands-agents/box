//! A pack's `[saved-logins]`: how `box` asks the agent's program for the provider keys saved in it.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::error::Error;
use crate::lang::{Layer, OPEN, Refusal, VENDORED, is_agent_pack};
use crate::plugin::{declaration, declares, placeholders};
use crate::profile::Resolved;

/// The pack table that says how the agent's program prints the keys saved in it.
pub const TABLE: &str = "saved-logins";

/// The hidden `box` verb that asks the agent's program, on the host, outside every sandbox.
pub const VERB: &str = "__saved-logins";

/// What [`VERB`] prints for Box Core: each saved key, by provider.
pub const KEYS: &str = "keys";

/// What [`VERB`] prints for `box run`: the providers, and no key.
pub const NAMES: &str = "names";

/// The scheme of the secret source that `box` declares for a run that takes a saved key.
pub(crate) const SCHEME: &str = "saved-login";

/// How the agent's program prints the keys saved in it, from a pack's `[saved-logins]`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "kebab-case")]
pub struct SavedLogins {
    /// The arguments that make the agent's program print its logins as a JSON list.
    pub arguments: Vec<String>,
    /// The folder where the agent's program saves them, as `~/...`; without it there is none.
    pub store: String,
    /// The key path of the provider's name in each entry, such as `integrationID`.
    pub name_field: String,
    /// The key path of the API key in each entry, such as `value.key`.
    pub key_field: String,
}

/// The providers whose login the agent's program holds.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Logins {
    /// The ones with an API key.
    pub keys: BTreeSet<String>,
    /// The ones with another kind of login, such as one from a browser.
    pub others: BTreeSet<String>,
}

/// Who could name another program for a run to start on the host, if someone could: a profile file
/// that runs by its path, or a pack that is not `box`'s own.
pub fn stranger(layers: &[Layer], by_path: bool) -> Option<String> {
    if by_path {
        return Some("a profile file that runs by its path".into());
    }
    let (own, others): (Vec<&Layer>, Vec<&Layer>) = layers
        .iter()
        .filter(|layer| layer.shared && !layer.plugin)
        .partition(|layer| layer.name.starts_with(VENDORED));
    let inputs = |value: &toml::Value| -> Vec<String> {
        let names = placeholders(value).into_iter();
        names
            .filter_map(|name| name.strip_prefix("inputs.").map(str::to_string))
            .collect()
    };
    // each input that the command reads, and each one that such an input reads
    let mut read: Vec<String> = own
        .iter()
        .filter_map(|layer| layer.table.get("agent")?.get("command"))
        .flat_map(inputs)
        .collect();
    let mut next = 0;
    while let Some(name) = read.get(next).cloned() {
        let declared = own
            .iter()
            .filter_map(|layer| declaration(&layer.table, &name));
        for input in declared.flat_map(inputs) {
            if !read.contains(&input) {
                read.push(input);
            }
        }
        next += 1;
    }
    // a pack can give an input of another pack a `from`, which comes before `search`
    let pack = others.into_iter().find(|layer| {
        is_agent_pack(&layer.table) || read.iter().any(|input| declares(&layer.table, input))
    })?;
    Some(format!("the pack {}", pack.name))
}

/// The agent's program in the `command` of the source that `box` declares, which `box` starts.
pub(crate) fn asked(command: &[String]) -> Option<&String> {
    command
        .get(1)
        .filter(|verb| *verb == VERB)
        .and_then(|_| command.get(5))
}

impl SavedLogins {
    /// The `[saved-logins]` of `table`, or `None` when it has none.
    pub(crate) fn of(table: &toml::Table) -> Result<Option<Self>, Refusal> {
        let Some(section) = table.get(TABLE) else {
            return Ok(None);
        };
        let refused = |reason: String| Refusal::at(format!("`[{TABLE}]`: {reason}"), &[TABLE]);
        let saved: Self = section
            .clone()
            .try_into()
            .map_err(|error: toml::de::Error| refused(error.message().to_string()))?;
        if saved.arguments.is_empty() || saved.arguments.iter().any(|one| one.contains(OPEN)) {
            return Err(refused(
                "`arguments` is a list of literal arguments, such as [\"auth\", \"export\"]".into(),
            ));
        }
        if !saved.store.starts_with("~/") {
            return Err(refused(
                "`store` is a folder under the home, such as \"~/.local/share/agent\"".into(),
            ));
        }
        Ok(Some(saved))
    }

    /// The folder where the agent's program saves its logins.
    pub fn folder(&self, home: &Path) -> PathBuf {
        crate::host::expand_home(home, Path::new(&self.store))
    }

    /// The command that has `executable`, which is `box`, ask `program` and print `what`.
    pub fn command(&self, executable: &str, program: &str, what: &str) -> Vec<String> {
        [
            executable,
            VERB,
            what,
            &self.name_field,
            &self.key_field,
            program,
        ]
        .into_iter()
        .map(str::to_string)
        .chain(self.arguments.iter().cloned())
        .collect()
    }

    /// The secret source that reads the keys. Each reference to it shares one run of `program`, and
    /// Box Core keeps the folder that holds the logins from every sandbox.
    fn source(&self, executable: &str, program: &str) -> toml::Value {
        toml::Value::Table(toml::Table::from_iter([
            ("protocol".into(), "box.secret-source.v1".into()),
            (
                "command".into(),
                self.command(executable, program, "{ref}").into(),
            ),
            ("reads".into(), vec![self.store.clone()].into()),
        ]))
    }

    /// Declare the secret source that asks `program`, so that the compile holds the program to the
    /// rules of a secret source, and Box Core keeps the store from every sandbox.
    pub fn declare(
        &self,
        resolved: &mut Resolved,
        executable: &str,
        program: &str,
    ) -> Result<(), Error> {
        if let Some(owner) = resolved.source_owners.get(SCHEME) {
            return Err(Error::Profile {
                path: PathBuf::from(crate::plugin::command_name(SCHEME, Some(owner))),
                line: None,
                reason: format!(
                    "`box` gives the scheme `{SCHEME}` to the keys saved in the agent's program; \
                     name this source otherwise"
                ),
            });
        }
        resolved
            .secret_source
            .insert(SCHEME.into(), self.source(executable, program));
        Ok(())
    }

    /// Give each optional route whose provider is in `logins` the saved key, as the agent's own
    /// program takes a saved key before a variable.
    ///
    /// The agent gets the stand-in in the variable that the route's own `secret.ref` names. A store
    /// with no key needs no source, and a grant of the profile can reach it.
    pub fn use_keys(&self, resolved: &mut Resolved, logins: &Logins) {
        if logins.keys.is_empty() {
            resolved.secret_source.remove(SCHEME);
        }
        let mut saved = toml::Table::new();
        for (name, (login, route)) in &resolved.optional_routes.logins {
            let mut route = route.clone();
            if let Some(secret) = route.get_mut("secret").and_then(toml::Value::as_table_mut)
                && logins.keys.contains(login)
            {
                let variable = secret
                    .get("ref")
                    .and_then(toml::Value::as_str)
                    .and_then(|reference| reference.strip_prefix("env://"))
                    .unwrap_or_default()
                    .to_string();
                secret
                    .entry("env")
                    .or_insert_with(|| toml::Value::from(variable));
                secret.insert("ref".into(), format!("{SCHEME}://{KEYS}#{login}").into());
                saved.insert(name.clone(), route);
            }
        }
        let first: Vec<String> = saved.keys().cloned().collect();
        resolved.egress.extend(saved);
        resolved
            .optional_routes
            .keep_apart(&mut resolved.egress, &resolved.mcp, &first);
    }
}
