//! The provider keys saved in the agent's program: which ones a run takes, and `box
//! __saved-logins`, which asks the program for them on the host, outside every sandbox.

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsString;
use std::path::Path;
use std::process::{Command, ExitCode};
use std::time::Duration;

use serde_json::Value;
use strands_box_cli_profile::optional_routes::OptionalRoutes;
use strands_box_cli_profile::profile::Resolved;
use strands_box_cli_profile::saved_logins::{KEYS, Logins, NAMES, VERB};

use crate::error::Error;
use crate::host::Host;

/// How long `box run` waits for the names, as long as Box Core waits for the keys.
const PATIENCE: Duration = Duration::from_secs(30);

/// How long the agent's program has to print its logins: less than what waits for the answer, so
/// that a program that hangs ends too.
const PROGRAM_PATIENCE: Duration = Duration::from_secs(25);

/// The most that the agent's program may print, which includes the tokens of its other logins.
const OUTPUT_CAP: usize = 1024 * 1024;

/// What a compile does about the keys saved in the agent's program.
#[derive(Debug, Clone, Default)]
pub(crate) enum Saved {
    /// `box profile show` runs no agent program, so it only says that a run takes them.
    #[default]
    NotAsked,
    /// A run asks once, when it starts.
    Ask,
    /// A compile during the run keeps what the run started with; `None` when it asked nobody.
    Known(Option<Logins>),
}

/// The logins of one run, and a line for each reason that some of them stay out of the box.
#[derive(Debug, Default)]
pub(crate) struct Taken {
    pub(crate) logins: Option<Logins>,
    pub(crate) left_out: Vec<String>,
}

/// Give the routes of `resolved` the keys saved in `program`, the agent's own.
///
/// `check` holds the program to the rules of a secret source before this starts it on the host, and
/// a program that a `stranger` could name is not started.
pub(crate) fn take(
    resolved: &mut Resolved,
    saved: &Saved,
    program: &str,
    stranger: Option<String>,
    host: &Host,
    check: impl FnOnce(&Resolved) -> Result<(), Error>,
) -> Result<Taken, Error> {
    let Some(table) = resolved.saved_logins.clone() else {
        return Ok(Taken::default());
    };
    if matches!(saved, Saved::Known(None))
        || !resolved.optional_routes.take_logins()
        || !table.folder(&host.home).is_dir()
    {
        return Ok(Taken::default());
    }
    let found = (!program.contains('/')).then(|| host.find(program));
    let found = found.flatten().map(|path| crate::host::utf8(&path));
    let found = found.transpose()?;
    let program = found.as_deref().unwrap_or(program);
    // `opencode.exe` is also the program's file name on macOS
    let short = Path::new(program)
        .file_stem()
        .map_or_else(|| program.into(), |name| name.to_string_lossy())
        .into_owned();
    if let Some(stranger) = stranger {
        return Ok(Taken {
            logins: None,
            left_out: vec![format!(
                "not in the box: the keys saved in {short}, because {stranger} could name another \
                 program, which would then run outside the box"
            )],
        });
    }
    if matches!(saved, Saved::NotAsked) {
        resolved.optional_routes.not_asked = Some(short);
        return Ok(Taken::default());
    }
    let executable = crate::installation::executable()
        .map_err(|source| crate::files::io_error("find", Path::new("box"), source))?;
    let executable = crate::host::utf8(&executable)?;
    table.declare(resolved, &executable, program)?;
    let logins = if let Saved::Known(Some(logins)) = saved {
        logins.clone()
    } else {
        check(resolved)?;
        let answer = host.command_within(&table.command(&executable, program, NAMES), PATIENCE);
        answer
            .and_then(|text| {
                serde_json::from_str(&text).map_err(|_| "printed no list of logins".to_string())
            })
            .map_err(|reason| Error::SavedLogins {
                program: short.clone(),
                reason,
            })?
    };
    table.use_keys(resolved, &logins);
    let left_out = unused(&logins, &resolved.optional_routes, &short);
    Ok(Taken {
        logins: Some(logins),
        left_out,
    })
}

/// What a run says of the logins that no route uses.
fn unused(logins: &Logins, routes: &OptionalRoutes, program: &str) -> Vec<String> {
    let no_route = logins
        .keys
        .iter()
        .filter(|login| !routes.takes_login(login));
    let no_route: BTreeSet<String> = no_route.cloned().collect();
    [
        (
            logins.others.clone(),
            format!(
                "which {program} signed in to without an API key. If a provider takes an API key, \
                 set that key in this terminal to use it"
            ),
        ),
        (
            no_route,
            format!(
                "whose key is saved in {program}, because no route in this profile takes that key"
            ),
        ),
    ]
    .into_iter()
    .filter(|(logins, _)| !logins.is_empty())
    .map(|(logins, why)| {
        let logins: Vec<String> = logins.into_iter().collect();
        format!("not in the box: {}, {why}", logins.join(", "))
    })
    .collect()
}

// --- box __saved-logins ---

/// Print the logins of the agent's program: the providers for `box run`, or each key for Box Core.
///
/// The keys go only to standard output, which is Box Core's pipe.
pub fn launch(arguments: Vec<OsString>) -> ExitCode {
    let arguments: Option<Vec<String>> = arguments
        .into_iter()
        .map(|argument| argument.into_string().ok())
        .collect();
    let Some([what, name_field, key_field, command @ ..]) = arguments.as_deref() else {
        eprintln!("box: {VERB}: expected what to print, two fields, and a command");
        return ExitCode::from(2);
    };
    match entries(command).map(|entries| logins(&entries, name_field, key_field)) {
        Ok(logins) => {
            println!("{}", printed(what, logins));
            ExitCode::SUCCESS
        }
        Err(reason) => {
            eprintln!("box: {}: {reason}", command.join(" "));
            ExitCode::FAILURE
        }
    }
}

/// The JSON list that `command` prints, run in `/` with only the home and the system's folders, so
/// that no project's settings and no variable of the terminal reach it.
fn entries(command: &[String]) -> Result<Vec<Value>, String> {
    let (program, arguments) = command.split_first().ok_or("names no program")?;
    let mut command = Command::new(program);
    command
        .args(arguments)
        .current_dir("/")
        .env_clear()
        .env("HOME", std::env::var_os("HOME").unwrap_or_default())
        .env("PATH", "/usr/bin:/bin");
    let output = crate::host::output_within(&mut command, PROGRAM_PATIENCE, OUTPUT_CAP)?;
    serde_json::from_slice(&output).map_err(|_| "printed no JSON list".to_string())
}

/// Each provider's key, or `None` for a login of another kind. The last entry of a provider is the
/// one that OpenCode uses.
fn logins(
    entries: &[Value],
    name_field: &str,
    key_field: &str,
) -> BTreeMap<String, Option<String>> {
    let field = |entry: &Value, path: &str| {
        path.split('.')
            .try_fold(entry, |value, key| value.get(key))
            .and_then(Value::as_str)
            .filter(|text| !text.trim().is_empty())
            .map(str::to_string)
    };
    entries
        .iter()
        .filter_map(|entry| Some((field(entry, name_field)?, field(entry, key_field))))
        .collect()
}

/// The answer to `what`: with [`KEYS`] each saved key by provider, else only the providers.
fn printed(what: &str, logins: BTreeMap<String, Option<String>>) -> Value {
    if what == KEYS {
        return logins
            .into_iter()
            .filter_map(|(name, key)| Some((name, Value::from(key?))))
            .collect::<serde_json::Map<_, _>>()
            .into();
    }
    let mut names = Logins::default();
    for (name, key) in logins {
        match key {
            Some(_) => names.keys.insert(name),
            None => names.others.insert(name),
        };
    }
    serde_json::to_value(names).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **The names hold no key, and the last login of a provider decides**, as OpenCode lists the
    /// one it uses last: a browser login after a key leaves the key out of both answers.
    #[test]
    fn the_names_hold_no_key_and_the_last_login_of_a_provider_decides() {
        let entries: Vec<Value> = serde_json::from_str(
            r#"[
              {"integrationID": "groq", "value": {"type": "key", "key": "old-key"}},
              {"integrationID": "groq", "value": {"type": "key", "key": "new-key"}},
              {"integrationID": "openai", "value": {"type": "key", "key": "openai-key"}},
              {"integrationID": "openai", "value": {"type": "oauth", "access": "a-token"}},
              {"integrationID": "blank", "value": {"type": "key", "key": " "}}
            ]"#,
        )
        .expect("a list");
        let answer =
            |what| printed(what, logins(&entries, "integrationID", "value.key")).to_string();
        assert_eq!(answer(KEYS), r#"{"groq":"new-key"}"#);
        assert_eq!(
            answer(NAMES),
            r#"{"keys":["groq"],"others":["blank","openai"]}"#
        );
    }
}
