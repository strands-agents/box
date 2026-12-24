//! A pack's `[own-server]`: the agent's program starts itself again as the server that it calls.

use crate::lang::Refusal;

/// The pack table for an agent that is a client of its own server.
pub const TABLE: &str = "own-server";

/// How the agent's own server learns its port, from a pack's `[own-server]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnServer {
    /// The variable that holds the run's port on macOS.
    pub port_variable: String,
}

impl OwnServer {
    /// The `[own-server]` of `table`, or `None` when it has none.
    pub(crate) fn of(table: &toml::Table) -> Result<Option<Self>, Refusal> {
        const KEY: &str = "port-variable";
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
            .filter(|name| {
                !name.is_empty()
                    && !name.starts_with(|c: char| c.is_ascii_digit())
                    && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
            })
            .map(|name| {
                Some(Self {
                    port_variable: name.to_string(),
                })
            })
            .ok_or_else(|| {
                Refusal::at(
                    format!("`{TABLE}.{KEY}` is the name of a variable, such as \"ACME_PORT\""),
                    &[TABLE, KEY],
                )
            })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **`[own-server]` names one variable**, and a table that says anything else is refused.
    #[test]
    fn own_server_names_one_variable() {
        let of = |text: &str| {
            OwnServer::of(&toml::from_str(text).expect("the table parses"))
                .map(|own| own.map(|own| own.port_variable))
                .map_err(|refusal| refusal.reason)
        };
        assert_eq!(of("[run]\n"), Ok(None));
        assert_eq!(
            of("[own-server]\nport-variable = \"ACME_PORT\"\n"),
            Ok(Some("ACME_PORT".into()))
        );
        for (table, said) in [
            ("own-server = 1", "is a table"),
            ("[own-server]\n", "needs `port-variable`"),
            ("[own-server]\nport = 1\n", "unknown"),
            ("[own-server]\nport-variable = 1\n", "name of a variable"),
            ("[own-server]\nport-variable = \"\"\n", "name of a variable"),
            (
                "[own-server]\nport-variable = \"1PORT\"\n",
                "name of a variable",
            ),
            (
                "[own-server]\nport-variable = \"A=B\"\n",
                "name of a variable",
            ),
        ] {
            let refused = of(table).expect_err(table);
            assert!(refused.contains(said), "{table}: {refused}");
        }
    }
}
