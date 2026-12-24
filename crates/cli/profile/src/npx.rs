//! How an MCP server that `npx` starts takes no code from the project and still runs there.

use std::path::{Path, PathBuf};

use crate::error::Error;
use crate::files::{holds, io_error, open_real_directory};
use crate::host::utf8;
use crate::storage_files::write_beside;

/// The launcher that npm brings.
pub(crate) const PROGRAM: &str = "npx";

/// The variable that holds the project's folder.
const PROJECT: &str = "BOX_NPX_PROJECT";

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
