//! A pack's `[own-server]`: the agent's program also runs as the server that the agent calls.

use std::path::PathBuf;

use crate::host;
use crate::lang::{Input, OPEN, PASSED_OVER, Refusal};
use crate::program::shebang;

/// The pack table that makes the agent a client of its own server.
pub const TABLE: &str = "own-server";

/// The keys of `[own-server]`, each one required but the last two.
const KEYS: &[&str] = &[
    "arguments",
    "port-flag",
    "ready-key",
    "client-flag",
    "password-variable",
    "direct-commands",
    "starts-its-own",
];

/// The variables that name what the agent runs, reaches, or writes, which the password cannot take.
const REFUSED_VARIABLES: &[&str] = &["HOME", "PATH", "SHELL", "TMPDIR"];

/// How the agent's program serves its own client, from a pack's `[own-server]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnServer {
    /// The arguments that start the agent's program as its server, such as `serve --stdio`.
    pub arguments: Vec<String>,
    /// The server's flag before the loopback port that `box` picks, such as `--port`.
    pub port_flag: String,
    /// The key of the server's URL in its first line on standard output, a JSON object.
    pub ready_key: String,
    /// The client's flag before the server's URL, such as `--server`.
    pub client_flag: String,
    /// The variable that carries the run's password to the server and the client.
    pub password_variable: String,
    /// The agent's commands that call no server, each as its words, such as `debug paths`.
    pub direct_commands: Vec<Vec<String>>,
    /// The agent's commands that start the server themselves, on port 0, by running the agent's
    /// program again, such as `acp`.
    pub starts_its_own: Vec<Vec<String>>,
}

impl OwnServer {
    /// The `[own-server]` of `table`, or `None` when it has none.
    pub(crate) fn of(table: &toml::Table) -> Result<Option<Self>, Refusal> {
        let Some(section) = table.get(TABLE) else {
            return Ok(None);
        };
        let toml::Value::Table(section) = section else {
            return Err(Refusal::at(format!("`[{TABLE}]` is a table"), &[TABLE]));
        };
        if let Some(key) = section.keys().find(|key| !KEYS.contains(&key.as_str())) {
            return Err(Refusal::at(
                crate::locate::unknown_key(&format!("`[{TABLE}]`"), key, KEYS),
                &[TABLE, key],
            ));
        }
        let text = |key: &str| -> Result<String, Refusal> {
            match section.get(key) {
                Some(toml::Value::String(value)) => literal(key, value).map(str::to_string),
                Some(_) => Err(Refusal::at(
                    format!("`{TABLE}.{key}` is a string"),
                    &[TABLE, key],
                )),
                None => Err(Refusal::at(format!("`[{TABLE}]` needs `{key}`"), &[TABLE])),
            }
        };
        let arguments = match section.get("arguments") {
            Some(toml::Value::Array(items)) if !items.is_empty() => items
                .iter()
                .map(|item| match item {
                    toml::Value::String(value) => literal("arguments", value).map(str::to_string),
                    _ => Err(Refusal::at(
                        format!("`{TABLE}.arguments` is a list of strings"),
                        &[TABLE, "arguments"],
                    )),
                })
                .collect::<Result<Vec<String>, Refusal>>()?,
            Some(_) => {
                return Err(Refusal::at(
                    format!(
                        "`{TABLE}.arguments` is a list of the arguments that start the server, \
                         such as [\"serve\"]"
                    ),
                    &[TABLE, "arguments"],
                ));
            }
            None => {
                return Err(Refusal::at(
                    format!("`[{TABLE}]` needs `arguments`"),
                    &[TABLE],
                ));
            }
        };
        let own = Self {
            arguments,
            port_flag: flag("port-flag", text("port-flag")?)?,
            ready_key: text("ready-key")?,
            client_flag: flag("client-flag", text("client-flag")?)?,
            password_variable: text("password-variable")?,
            direct_commands: commands(section, "direct-commands")?,
            starts_its_own: commands(section, "starts-its-own")?,
        };
        let variable = &own.password_variable;
        let named = variable
            .chars()
            .next()
            .is_some_and(|first| first.is_ascii_alphabetic() || first == '_')
            && variable
                .chars()
                .all(|part| part.is_ascii_alphanumeric() || part == '_');
        if !named {
            return Err(Refusal::at(
                format!(
                    "`{TABLE}.password-variable` is the name of an environment variable, such as \
                     AGENT_PASSWORD"
                ),
                &[TABLE, "password-variable"],
            ));
        }
        if REFUSED_VARIABLES.contains(&variable.as_str())
            || strands_box::reserved_env(variable).is_some()
        {
            return Err(Refusal::at(
                format!(
                    "`{TABLE}.password-variable` cannot be {variable}, which the agent or the box \
                     relies on; name the variable that the server reads its password from"
                ),
                &[TABLE, "password-variable"],
            ));
        }
        if own.ready_key.is_empty() || own.ready_key.contains(char::is_whitespace) {
            return Err(Refusal::at(
                format!("`{TABLE}.ready-key` is one JSON key, such as \"url\""),
                &[TABLE, "ready-key"],
            ));
        }
        Ok(Some(own))
    }
}

/// The agent's commands under `key` in `section`, each split into its words; none when the key is
/// absent.
fn commands(section: &toml::Table, key: &str) -> Result<Vec<Vec<String>>, Refusal> {
    let refused = || {
        Refusal::at(
            format!(
                "`{TABLE}.{key}` is a list of the agent's commands, each its words with no flag, \
                 such as [\"debug paths\"]"
            ),
            &[TABLE, key],
        )
    };
    let Some(value) = section.get(key) else {
        return Ok(Vec::new());
    };
    let toml::Value::Array(items) = value else {
        return Err(refused());
    };
    items
        .iter()
        .map(|item| {
            let toml::Value::String(command) = item else {
                return Err(refused());
            };
            let words: Vec<String> = literal(key, command)?
                .split_whitespace()
                .map(str::to_string)
                .collect();
            if words.is_empty()
                || words
                    .iter()
                    .any(|word| word.starts_with('-') || word.contains(','))
            {
                return Err(refused());
            }
            Ok(words)
        })
        .collect()
}

/// The real path of the agent's program `program`, which Box Core would start from `found`, or why
/// no own server can run with it. `box` is the first program of the command, and only that one does
/// Box Core find on `PATH`, follow through a link, and start through the interpreters of its `#!`
/// line.
pub(crate) fn compiled_program(
    program: &str,
    found: Option<PathBuf>,
    inputs: &[Input],
) -> Result<String, String> {
    let found = found
        .filter(|found| host::is_executable_file(found))
        .ok_or_else(|| format!("no `{program}` that the agent can start"))?;
    let real = host::resolved(&found);
    if shebang(&real).is_empty() {
        return host::utf8(&real).map_err(|error| error.to_string());
    }
    let name = program.rsplit('/').next().unwrap_or_default();
    let remedy = match inputs.iter().find(|input| input.value == program) {
        Some(input) => format!(
            ". Set `{}` in your profile's `[options]` to the compiled program that the script \
             starts",
            input.name
        ),
        None => String::new(),
    };
    Err(format!(
        "no compiled `{name}` that the agent can start{PASSED_OVER}{} (a script, which the box \
         cannot start){remedy}",
        found.display()
    ))
}

/// `value`, refused when it is empty or names a placeholder: `box` copies each one as written.
fn literal<'a>(key: &str, value: &'a str) -> Result<&'a str, Refusal> {
    if value.is_empty() || value.contains(OPEN) {
        return Err(Refusal::at(
            format!("`{TABLE}.{key}` holds literal text, which `box` passes as written"),
            &[TABLE, key],
        ));
    }
    Ok(value)
}

/// `value`, refused when it is not one command-line flag such as `--port`.
fn flag(key: &str, value: String) -> Result<String, Refusal> {
    let one_flag = value.starts_with('-')
        && value.len() > 1
        && !value.contains('=')
        && !value.contains(char::is_whitespace);
    if !one_flag {
        return Err(Refusal::at(
            format!("`{TABLE}.{key}` is one flag, such as \"--port\""),
            &[TABLE, key],
        ));
    }
    Ok(value)
}

#[cfg(test)]
mod tests {
    use super::*;

    const OPENCODE: &str = "[own-server]\narguments = [\"serve\", \"--stdio\"]\n\
        port-flag = \"--port\"\nready-key = \"url\"\nclient-flag = \"--server\"\n\
        password-variable = \"OPENCODE_PASSWORD\"\n";

    fn of(text: &str) -> Result<Option<OwnServer>, String> {
        OwnServer::of(&toml::from_str(text).expect("the table parses"))
            .map_err(|refusal| refusal.reason)
    }

    /// **`[own-server]` reads each key as written, and a table without it has no own server.**
    #[test]
    fn own_server_reads_each_key() {
        let listed = format!(
            "{OPENCODE}direct-commands = [\"serve\", \"debug  paths\"]\nstarts-its-own = [\"acp\"]\n"
        );
        assert_eq!(
            of(&listed)
                .expect("the lists of commands load")
                .map(|own| (own.direct_commands, own.starts_its_own)),
            Some((
                vec![
                    vec!["serve".to_string()],
                    vec!["debug".into(), "paths".into()]
                ],
                vec![vec!["acp".to_string()]]
            ))
        );
        assert_eq!(
            of(OPENCODE).expect("OpenCode's table loads"),
            Some(OwnServer {
                arguments: vec!["serve".into(), "--stdio".into()],
                port_flag: "--port".into(),
                ready_key: "url".into(),
                client_flag: "--server".into(),
                password_variable: "OPENCODE_PASSWORD".into(),
                direct_commands: Vec::new(),
                starts_its_own: Vec::new(),
            })
        );
        assert_eq!(of("[run]\n").expect("no table"), None);
    }

    /// **A missing key, a placeholder, a flag that is not one flag, and a password variable that
    /// names what the agent relies on are refused.**
    #[test]
    fn own_server_refuses_what_box_could_not_pass_as_written() {
        let swapped = |old: &str, new: &str| of(&OPENCODE.replace(old, new)).expect_err(new);
        for (old, new, said) in [
            ("ready-key = \"url\"\n", "", "needs `ready-key`"),
            (
                "\"--stdio\"",
                "\"${{ inputs.opencode.path }}\"",
                "literal text",
            ),
            ("\"--port\"", "\"port\"", "one flag"),
            ("\"--server\"", "\"--server=x\"", "one flag"),
            ("\"OPENCODE_PASSWORD\"", "\"HOME\"", "cannot be HOME"),
            (
                "\"OPENCODE_PASSWORD\"",
                "\"HTTPS_PROXY\"",
                "cannot be HTTPS_PROXY",
            ),
            (
                "\"OPENCODE_PASSWORD\"",
                "\"A-B\"",
                "name of an environment variable",
            ),
            ("[\"serve\", \"--stdio\"]", "[]", "list of the arguments"),
            ("password-variable", "port", "unknown"),
            (
                "password-variable",
                "direct-commands = [\"--help\"]\npassword-variable",
                "each its words with no flag",
            ),
            (
                "password-variable",
                "direct-commands = [\"\"]\npassword-variable",
                "literal text",
            ),
            (
                "password-variable",
                "direct-commands = [\"a,b\"]\npassword-variable",
                "each its words with no flag",
            ),
            (
                "password-variable",
                "direct-commands = \"acp\"\npassword-variable",
                "a list of the agent's commands",
            ),
        ] {
            let refusal = swapped(old, new);
            assert!(refusal.contains(said), "{new}: {refusal}");
        }
    }
}
