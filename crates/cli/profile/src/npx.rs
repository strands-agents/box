//! How an MCP server that `npx` starts takes no code from the project and still runs there.

use std::path::{Path, PathBuf};

use crate::compile::without_parent_steps;
use crate::error::Error;
use crate::files::{holds, io_error, open_real_directory, read_small};
use crate::host::{canonical, expand_home, utf8};
use crate::lang::lies_under;
use crate::storage_files::write_beside;

/// The launcher that npm brings.
pub(crate) const PROGRAM: &str = "npx";

/// The variable that holds the folder of the project where the agent starts.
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

/// The variables that `npx` and `SCRIPT_SHELL` read to run a server in `start`.
pub(crate) fn env(script_shell: &Path, start: &Path) -> Result<[(String, String); 2], String> {
    let text = |path| utf8(path).map_err(|error| error.to_string());
    Ok([
        ("npm_config_script_shell".into(), text(script_shell)?),
        (PROJECT.into(), text(start)?),
    ])
}

/// The folder where the server `table` starts, then each folder above it in `project`, where `npx` finds
/// packages and settings outside a box.
fn folders<'a>(table: &'a toml::Table, project: &Path) -> Option<impl Iterator<Item = &'a Path>> {
    let start = Path::new(table.get("env")?.get(PROJECT)?.as_str()?);
    Some(
        start
            .ancestors()
            .take_while(move |folder| folder.starts_with(project)),
    )
}

/// Why `box` doesn't start the server `table` with `npx`: the agent fills in a word that npx reads, or
/// its package is a path into the project or from it, or, without a version, the command names a local
/// package of the project, or a program that the project has from another package, and anyone can
/// publish a package of that name.
pub(crate) fn unclear_package(table: &toml::Table, project: &Path, home: &Path) -> Option<String> {
    let (options, packages, has_variable) = options_and_packages(table)?;
    if has_variable {
        return Some(
            "tells `npx` what to run with a variable, and the agent fills in its value, so it could \
             start another package; write that word out"
                .into(),
        );
    }
    let folders: Vec<&Path> = folders(table, project)?.collect();
    let start = folders.first()?;
    let is_named = options.iter().any(|it| matches!(*it, "p" | "package"));
    let own: Vec<_> = folders.iter().map(|folder| own_package(folder)).collect();
    let modules = folders.iter().map(|folder| folder.join("node_modules"));
    let modules: Vec<PathBuf> = modules.collect();
    packages.into_iter().find_map(|package| {
        if let Some(path) = path_of(package) {
            let path = expand_home(home, Path::new(path));
            let full = without_parent_steps(&start.join(&path).display().to_string());
            let why = if lies_under(Path::new(&full), project) {
                "and that path leads into the project, where the agent can change it; declare the \
                 server in your profile"
            } else if path.is_relative() {
                "which box starts outside the project; write the full path, and add that folder to \
                 the server's `read` and `write`"
            } else {
                return None;
            };
            return Some(format!("runs {package} with `npx`, {why}"));
        }
        if package.trim_start_matches('@').contains('@') {
            return None;
        }
        let mut real = modules.iter().filter_map(|it| canonical(&it.join(package)));
        // a workspace and `npm link` link a package's own folder there, and pnpm one below `node_modules`
        let linked = real.any(|real| {
            let mut below = real.strip_prefix(project).unwrap_or(&real).iter();
            real.is_dir() && !below.any(|part| part == "node_modules")
        });
        let local = linked
            || own.iter().any(|(name, programs)| {
                name.as_deref() == Some(package)
                    || !is_named && programs.iter().any(|program| program == package)
            });
        if local {
            return Some(format!(
                "runs {package} with `npx`, and the project has a local package of that name, so npx \
                 would download another one; write its version, such as `{package}@1.2.3`, to \
                 download it, or declare the server in your profile"
            ));
        }
        let has = |file: &str| modules.iter().any(|modules| modules.join(file).exists());
        let program = !is_named
            && !package.contains('/')
            && has(&format!(".bin/{package}"))
            && !has(&format!("{package}/package.json"));
        program.then(|| {
            format!(
                "runs `npx {package}`, and the project has a program of that name but no package \
                 {package:?}, so npx would download another one; name its package with \
                 `-p <package>`, or write the version, such as `{package}@1.2.3`"
            )
        })
    })
}

/// The path that `package` is, alone or after a name and `@`, as npm reads it.
fn path_of(package: &str) -> Option<&str> {
    if package.starts_with(['.', '/']) || package.starts_with("~/") {
        return Some(package);
    }
    let after_name = || path_of(package.get(1..)?.split_once('@')?.1);
    package.strip_prefix("file:").or_else(after_name)
}

/// The name of the project's own package, and each program that its `package.json` gives it.
fn own_package(project: &Path) -> (Option<String>, Vec<String>) {
    let text = read_small(&project.join("package.json")).unwrap_or_default();
    let manifest: serde_json::Value = serde_json::from_str(&text).unwrap_or_default();
    let name = manifest["name"].as_str();
    let programs = match &manifest["bin"] {
        serde_json::Value::Object(programs) => programs.keys().cloned().collect(),
        // one path is a program with the package's name, without its scope
        serde_json::Value::String(_) => {
            let program = name.and_then(|name| name.rsplit('/').next());
            program.map(str::to_string).into_iter().collect()
        }
        _ => Vec::new(),
    };
    (name.map(str::to_string), programs)
}

/// Why `box` doesn't start the server `table` with `npx`: only the project's `.npmrc`, which the agent
/// can change, names the registry of its package, so npm would ask the public one for that name.
pub(crate) fn project_registry(table: &toml::Table, project: &Path, home: &Path) -> Option<String> {
    let env = |name: &str| {
        let mut set = table.get("env")?.as_table()?.iter();
        let (_, value) = set.find(|(own, _)| own.eq_ignore_ascii_case(name))?;
        value.as_str().filter(|value| !value.is_empty())
    };
    let settings = folders(table, project)?.map(|folder| read_small(&folder.join(NPMRC)));
    let settings: Vec<String> = settings.flatten().collect();
    let (options, packages, _) = options_and_packages(table)?;
    // `--registry`, or `--@acme:registry`
    if options.iter().any(|option| option.ends_with(REGISTRY)) {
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
        .then(|| read_small(&user).ok())
        .flatten()
        .unwrap_or_default();
    packages.into_iter().find_map(|package| {
        let user_names_one = registry_of(&user, package).is_some_and(|(_, own)| !is_public(own));
        let is_named = |key: &str| {
            let own = env("npm_config_registry");
            user_names_one || own.is_some_and(|own| key == REGISTRY || !is_public(own))
        };
        let mut registries = settings.iter().filter_map(|it| registry_of(it, package));
        let (key, _) =
            registries.find(|(key, registry)| !is_public(registry) && !is_named(key))?;
        Some(format!(
            "runs {package} with `npx`, and only the project's {NPMRC} sets `{key}` for it, which the \
             agent can change; set `npm_config_registry` in the server's `env`, or put the line in \
             ~/{NPMRC} and give the server `read_file = [\"~/{NPMRC}\"]`"
        ))
    })
}

/// What the command of `table` tells `npx`: the name of each option, each package (those of `-p`, or
/// else the first word that is no option and no option's value), and whether one of these words has a
/// variable.
fn options_and_packages(table: &toml::Table) -> Option<(Vec<&str>, Vec<&str>, bool)> {
    let (mut options, mut packages, mut has_variable) = (Vec::new(), Vec::new(), false);
    let (program, words) = table.get("command")?.as_array()?.split_first()?;
    if !Path::new(program.as_str()?).ends_with(PROGRAM) {
        return None;
    }
    let words = words.iter().filter_map(toml::Value::as_str);
    // `box` writes `*` for a word with a variable
    let mut words = words.inspect(|word| has_variable |= *word == "*");
    while let Some(word) = words.next() {
        if !word.starts_with('-') {
            if packages.is_empty() {
                packages.push(word);
            }
            break;
        }
        let option = word.trim_start_matches('-');
        let (name, value) = option.split_once('=').unzip();
        let name = name.unwrap_or(option);
        options.push(name);
        match name {
            "p" | "package" => packages.extend(value.or_else(|| words.next())),
            // npx and npm take the next word as the value of these
            "c" | "C" | "cache" | "call" | "loglevel" | "n" | "node-arg" | "node-options"
            | "npm" | "prefix" | "registry" | "script-shell" | "shell" | "tag" | "userconfig"
            | "w" | "workspace"
                if value.is_none() =>
            {
                words.next();
            }
            _ => {}
        }
    }
    Some((options, packages, has_variable))
}

/// The line of the npm settings `text` that names the registry of `package`, as its key and value.
fn registry_of<'a>(text: &'a str, package: &str) -> Option<(String, &'a str)> {
    let quotes = ['"', '\''];
    let value = |key: &str| {
        let mut lines = text.lines().filter_map(|line| line.split_once('='));
        let (_, value) = lines.rfind(|(own, _)| own.trim().trim_matches(quotes) == key)?;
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
