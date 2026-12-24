//! How an MCP server that `npx` starts takes no code from the project and still runs there.

use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::files::{holds, io_error, open_real_directory, read_regular};
use crate::host::{expand_home, utf8};
use crate::storage_files::write_beside;

/// The launcher that npm brings.
pub(crate) const PROGRAM: &str = "npx";

/// The variable that holds the project's folder.
const PROJECT: &str = "BOX_NPX_PROJECT";

/// npm's settings file.
const NPMRC: &str = ".npmrc";

/// The npm setting that names a registry, alone or after a scope and `:`.
const REGISTRY: &str = "registry";

/// The name of `SCRIPT_SHELL` beside the launcher cache, where no server writes.
const FILE: &str = "npx-script-shell";

/// npm's script shell, which takes the server from the launcher cache to the project and leaves
/// any other script where npm starts it.
const SCRIPT_SHELL: &str = r#"#!/bin/sh
if [ . -ef "$npm_config_cache" ]; then
    cd "$BOX_NPX_PROJECT" || exit
    export INIT_CWD="$BOX_NPX_PROJECT"
fi
exec /bin/sh "$@"
"#;

/// The script shell of a server whose launcher cache is `cache`.
pub(crate) fn script_shell(cache: &Path) -> PathBuf {
    cache.with_file_name(FILE)
}

/// The variables that `npx` and `SCRIPT_SHELL` read to run a server in `project`.
pub(crate) fn env(script_shell: &Path, project: &Path) -> Result<[(String, String); 2], String> {
    let text = |path| utf8(path).map_err(|error| error.to_string());
    Ok([
        ("npm_config_script_shell".into(), text(script_shell)?),
        (PROJECT.into(), text(project)?),
    ])
}

/// Why `box` doesn't start the server `table` with `npx`: its command names a program that the project
/// has from another package, and anyone can publish a package of that name.
pub(crate) fn unclear_package(table: &toml::Table) -> Option<String> {
    let project = table.get("env")?.get(PROJECT)?.as_str()?;
    let words = table.get("command")?.as_array()?.iter().skip(1);
    let name = words
        .filter_map(toml::Value::as_str)
        .find(|word| !word.starts_with('-') || *word == "-p" || word.starts_with("--package"))?;
    let packages = Path::new(project).join("node_modules");
    let unclear = !name.starts_with('-')
        && !name.contains(['/', '@'])
        && packages.join(".bin").join(name).exists()
        && !packages.join(name).join("package.json").exists();
    unclear.then(|| {
        format!(
            "runs `npx {name}`, and the project has a program of that name but no package \
             {name:?}, so npx would download another one; name its package with `-p <package>`"
        )
    })
}

/// Why `box` doesn't start the server `table` with `npx`: only the project's `.npmrc`, which the agent
/// can change, names the registry of its package, so npm would ask the public one for that name.
pub(crate) fn project_registry(table: &toml::Table, home: &Path) -> Option<String> {
    let env = |name: &str| {
        let mut set = table.get("env")?.as_table()?.iter();
        let (_, value) = set.find(|(own, _)| own.eq_ignore_ascii_case(name))?;
        value.as_str().filter(|value| !value.is_empty())
    };
    let project = read_regular(&Path::new(env(PROJECT)?).join(NPMRC)).ok()?;
    let command: Option<Vec<&str>> = table
        .get("command")?
        .as_array()?
        .iter()
        .map(toml::Value::as_str)
        .collect();
    let (options, packages) = options_and_packages(&command?);
    if options.iter().any(|option| option.contains("registry")) {
        return None;
    }
    let user = env("npm_config_userconfig").map_or_else(
        || env("HOME").map_or(home, Path::new).join(NPMRC),
        PathBuf::from,
    );
    let mut readable = ["read", "read_file"]
        .into_iter()
        .filter_map(|list| table.get("filesystem")?.get(list)?.as_array())
        .flatten()
        .filter_map(toml::Value::as_str);
    let user = readable
        .any(|entry| user.starts_with(expand_home(home, Path::new(entry))))
        .then(|| read_regular(&user).ok())
        .flatten()
        .unwrap_or_default();
    packages.into_iter().find_map(|package| {
        let (key, registry) = registry_of(&project, package)?;
        let own = env("npm_config_registry").filter(|own| key == REGISTRY || !is_public(own));
        let own =
            own.is_some() || registry_of(&user, package).is_some_and(|(_, own)| !is_public(own));
        (!is_public(registry) && !own).then(|| {
            format!(
                "runs {package} with `npx`, and only the project's {NPMRC} sets `{key}` for it, \
                 which the agent can change; set `npm_config_registry` in the server's `env`, or \
                 put the line in ~/{NPMRC} and give the server `read_file = [\"~/{NPMRC}\"]`"
            )
        })
    })
}

/// The options of `npx` in `command`, and each package that it takes: those of `-p`, or else the first
/// other word.
fn options_and_packages<'a>(command: &[&'a str]) -> (Vec<&'a str>, Vec<&'a str>) {
    let (mut options, mut packages) = (Vec::new(), Vec::new());
    let mut words = command.iter().skip(1);
    while let Some(word) = words.next() {
        if matches!(*word, "-p" | "--package") {
            packages.extend(words.next());
        } else if let Some(package) = word.strip_prefix("--package=") {
            packages.push(package);
        } else if word.starts_with('-') {
            options.push(*word);
        } else {
            if packages.is_empty() {
                packages.push(*word);
            }
            break;
        }
    }
    (options, packages)
}

/// The line of the npm settings `text` that names the registry of `package`, as its key and value.
fn registry_of<'a>(text: &'a str, package: &str) -> Option<(String, &'a str)> {
    let quotes = ['"', '\''];
    let value = |key: &str| {
        let lines = text.lines().filter_map(|line| line.split_once('='));
        let (_, value) = lines
            .filter(|(own, _)| own.trim().trim_matches(quotes) == key)
            .last()?;
        let value = value.split([';', '#']).next()?.trim().trim_matches(quotes);
        (!value.is_empty()).then_some(value)
    };
    let scope = package.starts_with('@').then(|| package.split_once('/'));
    let scope = scope
        .flatten()
        .map(|(scope, _)| format!("{scope}:{REGISTRY}"));
    scope
        .into_iter()
        .chain([REGISTRY.to_string()])
        .find_map(|key| value(&key).map(|value| (key, value)))
}

/// Whether `registry` is the one that npm asks when no setting names another.
fn is_public(registry: &str) -> bool {
    registry.trim_end_matches('/') == "https://registry.npmjs.org"
}

/// Write the script shell of the `npx` cache in `caches`, if it has one.
pub fn write_script_shell(caches: &[PathBuf], base: &Path) -> Result<(), Error> {
    let Some(cache) = caches.iter().find(|cache| cache.ends_with(PROGRAM)) else {
        return Ok(());
    };
    let path = script_shell(cache);
    // On Linux, a replaced file can stop a server that another box is starting.
    if holds(&path, SCRIPT_SHELL) {
        return Ok(());
    }
    let directory = open_real_directory(path.parent().unwrap_or(base), base)?;
    write_beside(&directory, FILE, 0o700, SCRIPT_SHELL)
        .map_err(|source| io_error("write", &path, source))
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::MetadataExt as _;

    use super::*;

    #[test]
    fn the_script_shell_is_replaced_only_when_its_text_changes() {
        let home = tempfile::tempdir().expect("a home");
        let caches = [home.path().join("mcp-cache/npx")];
        let path = script_shell(&caches[0]);
        let written = || {
            write_script_shell(&caches, home.path()).expect("a script shell");
            std::fs::metadata(&path).expect("a file").ino()
        };
        let first = written();
        assert_eq!(first, written(), "an unchanged file stays");
        std::fs::write(&path, "an earlier version").expect("other text");
        written();
        assert!(holds(&path, SCRIPT_SHELL));
    }
}
