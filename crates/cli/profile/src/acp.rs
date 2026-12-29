//! `[acp]`: the agent answers an editor over the Agent Client Protocol (ACP) on its stdin and stdout.

use crate::lang::Refusal;

/// The table of an agent pack or a profile whose agent speaks ACP.
pub const TABLE: &str = "acp";

/// When the agent speaks ACP, from `[acp]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Acp {
    /// In each run: the table has no `argument`.
    Always,
    /// In a run with this argument.
    With(String),
    /// In no run: `argument = false`.
    Never,
}

impl Acp {
    /// The `[acp]` of `table`, or `None` when it has none.
    pub(crate) fn of(table: &toml::Table) -> Result<Option<Self>, Refusal> {
        const KEY: &str = "argument";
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
        match section.get(KEY) {
            None => Ok(Some(Self::Always)),
            Some(toml::Value::Boolean(false)) => Ok(Some(Self::Never)),
            Some(toml::Value::String(argument)) if !argument.is_empty() => {
                Ok(Some(Self::With(argument.clone())))
            }
            Some(_) => Err(Refusal::at(
                format!(
                    "`{TABLE}.{KEY}` is an argument of the agent, such as \"acp\", or `false` for an \
                     agent that does not speak ACP"
                ),
                &[TABLE, KEY],
            )),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **`[acp]` names one argument or none**, and a table that says anything else is refused.
    #[test]
    fn acp_names_one_argument_or_none() {
        let of = |text: &str| {
            Acp::of(&toml::from_str(text).expect("the table parses"))
                .map_err(|refusal| refusal.reason)
        };
        assert_eq!(of("[run]\n"), Ok(None));
        assert_eq!(of("[acp]\n"), Ok(Some(Acp::Always)));
        assert_eq!(of("[acp]\nargument = false\n"), Ok(Some(Acp::Never)));
        assert_eq!(
            of("[acp]\nargument = \"acp\"\n"),
            Ok(Some(Acp::With("acp".into())))
        );
        for (table, said) in [
            ("acp = true", "is a table"),
            ("[acp]\narguments = [\"acp\"]\n", "unknown"),
            ("[acp]\nargument = \"\"\n", "is an argument of the agent"),
            ("[acp]\nargument = true\n", "is an argument of the agent"),
        ] {
            let refused = of(table).expect_err(table);
            assert!(refused.contains(said), "{table}: {refused}");
        }
    }
}
