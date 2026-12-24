//! A pack's `[own-server]`: the agent's program starts itself again as the server that it calls.

use std::path::PathBuf;

use crate::host;
use crate::lang::{Input, PASSED_OVER, Refusal};
use crate::program::shebang;

/// The pack table for an agent that is a client of its own server.
pub const TABLE: &str = "own-server";

/// How the agent's program serves its own client, from a pack's `[own-server]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnServer {
    /// The flag before the port 0 that the agent's program starts its server on, such as `--port`.
    pub port_flag: String,
}

impl OwnServer {
    /// The `[own-server]` of `table`, or `None` when it has none.
    pub(crate) fn of(table: &toml::Table) -> Result<Option<Self>, Refusal> {
        const KEY: &str = "port-flag";
        let Some(section) = table.get(TABLE) else {
            return Ok(None);
        };
        let toml::Value::Table(section) = section else {
            return Err(Refusal::at(format!("`[{TABLE}]` is a table"), &[TABLE]));
        };
        if let Some(key) = section.keys().find(|key| *key != KEY) {
            return Err(Refusal::at(
                crate::locate::unknown_key(&format!("`[{TABLE}]`"), key, &[KEY]),
                &[TABLE, key],
            ));
        }
        let Some(value) = section.get(KEY) else {
            return Err(Refusal::at(format!("`[{TABLE}]` needs `{KEY}`"), &[TABLE]));
        };
        value
            .as_str()
            .filter(|flag| {
                flag.starts_with('-')
                    && flag.len() > 1
                    && !flag.contains(|c: char| c == '=' || c.is_whitespace())
            })
            .map(|flag| {
                Some(Self {
                    port_flag: flag.to_string(),
                })
            })
            .ok_or_else(|| {
                Refusal::at(
                    format!("`{TABLE}.{KEY}` is one flag, such as \"--port\""),
                    &[TABLE, KEY],
                )
            })
    }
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

#[cfg(test)]
mod tests {
    use super::*;

    /// **`[own-server]` holds one flag**, and a table that says anything else is refused.
    #[test]
    fn own_server_holds_one_flag() {
        let of = |text: &str| {
            OwnServer::of(&toml::from_str(text).expect("the table parses"))
                .map(|own| own.map(|own| own.port_flag))
                .map_err(|refusal| refusal.reason)
        };
        assert_eq!(of("[run]\n"), Ok(None));
        assert_eq!(
            of("[own-server]\nport-flag = \"--port\"\n"),
            Ok(Some("--port".into()))
        );
        for (table, said) in [
            ("own-server = 1", "is a table"),
            ("[own-server]\n", "needs `port-flag`"),
            ("[own-server]\nport = 1\n", "unknown"),
            ("[own-server]\nport-flag = 1\n", "one flag"),
            ("[own-server]\nport-flag = \"port\"\n", "one flag"),
            ("[own-server]\nport-flag = \"--port=0\"\n", "one flag"),
            ("[own-server]\nport-flag = \"--port 0\"\n", "one flag"),
        ] {
            let refused = of(table).expect_err(table);
            assert!(refused.contains(said), "{table}: {refused}");
        }
    }
}
