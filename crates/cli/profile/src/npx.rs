//! How an MCP server that `npx` starts takes no code from the project and still runs there.

use std::path::{Path, PathBuf};
use std::sync::LazyLock;

use regex::Regex;

use crate::error::Error;
use crate::files::{holds, io_error, open_real_directory, read_small};
use crate::host::{canonical, expand_home, tilde, utf8};
use crate::lang::lies_under;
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

/// npm's script shell, which takes the server from the launcher cache to the project, starts no
/// program that the project holds or names, and leaves any other script where npm starts it.
const SCRIPT_SHELL: &str = r#"#!/bin/sh
if [ . -ef "$npm_config_cache" ]; then
    # npm before 9.1 calls it with `-c -- <command>`, and later ones with `-c <command>`
    [ "$2" != -- ] || shift
    # no shell reads the name: it can come from the project, and npm before 11.19 doesn't escape it
    box_name=$npm_lifecycle_script
    box_words=${2#"$box_name"}
    case $box_name in [\"\']*) box_name=${box_name#?} box_name=${box_name%?} ;; esac
    box_program=$(command -v "$box_name")
    # npm puts the folder of a program that it found first on PATH; any other name can come from a
    # package of the project, unless the entry itself gives it, with `-p` or as a full path
    [ -n "$npm_config_package" ] || [ "${box_name#/}" != "$box_name" ] ||
        [ "$box_program" = "${PATH%%:*}/$box_name" ] || box_program=
    [ "$box_words" != "$2" ] && "$npm_node_execpath" -e '
        const { lstatSync, readlinkSync, statSync } = require("fs");
        const { resolve } = require("path");
        const [program, folder] = process.argv.slice(1);
        const inode = ({ dev, ino }) => `${dev}:${ino}`;
        const project = inode(statSync(folder, { bigint: true }));
        // ends with 1 when a folder or a link on the way from the real folder `at` is in the project
        const follow = (at, [name, ...names]) => {
            if (name === undefined) return;
            const path = resolve(at, name);
            const file = lstatSync(path, { bigint: true });
            if (file.isSymbolicLink()) {
                const link = readlinkSync(path);
                return follow(link.startsWith("/") ? "/" : at, [...link.split("/"), ...names]);
            }
            if (inode(file) === project) process.exit(1);
            follow(path, names);
        };
        if (!program.startsWith("/")) process.exit(1);
        follow("/", program.split("/"));
    ' -- "$box_program" "$BOX_NPX_PROJECT" || {
        echo "box: npx found no $box_name outside your project, and the agent can change what is in it" >&2
        exit 126
    }
    # npm leaves `[` and `{` bare, and a value of the agent stays one word; dash has no option B
    set -f
    (set +B) 2>/dev/null && set +B
    eval "set -- $box_words"
    cd "$BOX_NPX_PROJECT" || exit
    export INIT_CWD="$BOX_NPX_PROJECT"
    # by its path, because a second search can find a file that the agent made in the meantime
    exec "$box_program" "$@"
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

/// What an `npx` command runs, as npm reads it.
#[derive(Default)]
struct Run<'a> {
    packages: Vec<Package<'a>>,
    /// Whether `-p` names the packages, so that the word after the options is a program.
    by_option: bool,
    /// The registries that its options name, as lines of an `.npmrc`.
    registries: String,
}

enum Package<'a> {
    /// A name in a registry, with no version.
    Named(&'a str),
    /// A name in a registry, and a version after it.
    Versioned(&'a str),
    /// An address on another host, or a full path.
    Elsewhere,
}

/// Why `box` doesn't start the server `table` with `npx`: it can't tell what the command runs, or npm
/// would ask a public registry for a name that only the project has, and anyone can publish one there.
pub(crate) fn unclear_package(table: &toml::Table, home: &Path) -> Option<String> {
    let project = variable(table, PROJECT).map(Path::new);
    let server_home = variable(table, "HOME").map_or(home, Path::new);
    // a path into the project, so that the reason comes before the run; `SCRIPT_SHELL` stops the rest
    let is_local = |word: &str| {
        let path = expand_home(server_home, Path::new(word));
        project.is_some_and(|project| lies_under(&path, project))
    };
    let words = own_words(table)?;
    let run = match Run::read(words.iter().map(String::as_str), is_local) {
        Ok(run) => run,
        Err(reason) => return Some(reason),
    };
    let project = project?;
    let of_npm = npm_projects(project);
    let unclear = run.packages.iter().find_map(|package| {
        let Package::Named(package) = *package else {
            return None;
        };
        // npm looks for a program up to `/`
        project.ancestors().find_map(|folder| {
            let place = tilde(home, folder);
            local_in(
                folder,
                &place,
                package,
                run.by_option,
                of_npm.contains(&folder),
            )
        })
    });
    let mut settings = of_npm.iter().filter(|folder| **folder != home);
    unclear.or_else(|| settings.find_map(|folder| project_registry(&run, table, home, folder)))
}

/// The folders whose package, installed packages, and `.npmrc` npm can use when it starts in `start`: that
/// folder, the nearest with a package or a `node_modules`, and each workspace root above it.
fn npm_projects(start: &Path) -> Vec<&Path> {
    let mut above = start.ancestors();
    let nearest = above.find(|folder| {
        folder.join("package.json").exists() || folder.join("node_modules").is_dir()
    });
    // npm takes the first root that lists `nearest`; `box` asks each one, which can only skip a server more
    let roots = above.filter(|folder| !manifest(folder)["workspaces"].is_null());
    std::iter::once(start).chain(nearest).chain(roots).collect()
}

/// Why npx would download another package than the `package` that `folder`, shown as `place`, holds itself.
/// Where npm doesn't look for packages, `of_npm` is false and only a program counts.
fn local_in(
    folder: &Path,
    place: &str,
    package: &str,
    by_option: bool,
    of_npm: bool,
) -> Option<String> {
    let installed = folder.join("node_modules");
    let program =
        !by_option && !package.contains('/') && installed.join(".bin").join(package).exists();
    if !program && !of_npm {
        return None;
    }
    let (name, programs) = own_package(folder);
    let real = canonical(&installed.join(package)).filter(|real| real.is_dir());
    // a workspace and `npm link` link a package's own folder there, and pnpm one below `node_modules`
    let linked = real.as_ref().is_some_and(|real| {
        let mut below = real.strip_prefix(folder).unwrap_or(real).iter();
        !below.any(|part| part == "node_modules")
    });
    let local = linked
        || name.as_deref() == Some(package)
        || !by_option && programs.iter().any(|program| program == package);
    if local {
        return Some(format!(
            "runs {package} with `npx`, and {place} has a local package of that name, so npx would download \
             another one; write its version, such as `{package}@1.2.3`, to download it, or declare the \
             server in your profile"
        ));
    }
    (program && !installed.join(package).join("package.json").exists()).then(|| {
        format!(
            "runs `npx {package}`, and {place} has a program of that name but no package {package:?}, so \
             npx would download another one; name its package with `-p <package>`, or write the version, \
             such as `{package}@1.2.3`"
        )
    })
}

/// The value that `table` sets for the variable `name`, when it is not empty; npm reads its own
/// variables in any case, and takes the last one.
fn variable<'a>(table: &'a toml::Table, name: &str) -> Option<&'a str> {
    let mut set = table.get("env")?.as_table()?.iter();
    let of_npm = name.starts_with("npm_config_");
    let (_, value) =
        set.rfind(|(own, _)| *own == name || of_npm && own.eq_ignore_ascii_case(name))?;
    value.as_str().filter(|value| !value.is_empty())
}

/// The words that `npx` reads in the command of `table`, or `None` when another program runs.
fn own_words(table: &toml::Table) -> Option<Vec<String>> {
    let (program, words) = table.get("command")?.as_array()?.split_first()?;
    // npm takes each of these variables for the option of its name
    let options = [
        ("npm_config_package", "--package"),
        ("npm_config_node_options", "--node-options"),
    ];
    let set = options.iter().filter_map(|(name, option)| {
        variable(table, name).map(|value| format!("{option}={value}"))
    });
    let words = words.iter().filter_map(toml::Value::as_str);
    let is_npx = Path::new(program.as_str()?).ends_with(PROGRAM);
    is_npx.then(|| set.chain(words.map(str::to_string)).collect())
}

impl<'a> Run<'a> {
    /// Read `words`, or say why `box` can't tell what they run, and what to write.
    fn read(
        mut words: impl Iterator<Item = &'a str>,
        is_local: impl Fn(&str) -> bool,
    ) -> Result<Self, String> {
        let mut run = Self::default();
        let mut next = || {
            match words.next() {
            // `box` writes `*` for a word with a variable
            Some("*") => Err(
                "lets the agent choose what `npx` runs, through a variable; write out that word and \
                 each one before it, or declare the server in your profile"
                    .to_string(),
            ),
            Some(word) => Ok(word),
            None => Err(
                "gives `npx` nothing to run; add the package, such as `tickets@1.2.3`, or after \
                 `-p <package>` the name of its program"
                    .into(),
            ),
        }
        };
        let last = loop {
            let word = next()?;
            let (option, value) = match word.split_once('=') {
                Some((option, value)) => (option, Some(value)),
                None => match word {
                    "-p" | "--package" | "--prefix" | "--registry" | "--loglevel"
                    | "--node-options" => (word, Some(next()?)),
                    _ => (word, None),
                },
            };
            match (option, value) {
                ("--", None) => break next()?,
                (_, None | Some("true" | "false")) if SWITCHES.contains(&option) => {}
                ("-y" | "-q" | "--quiet" | "-s" | "--silent" | "--verbose", None) => {}
                ("--node-options", Some(value)) if NODE_LIMIT.is_match(value) => {}
                // npx reads such a next word as an option, which can take the word after it
                (_, Some(value)) if option == word && value.starts_with('-') => {
                    return Err(unknown_option(option));
                }
                ("--loglevel", Some(_)) => {}
                (_, Some(url)) if REGISTRY_OPTION.is_match(&format!("{option}={url}")) => {
                    run.registries += &format!("{}={url}\n", &option[2..]);
                }
                ("--prefix", Some(folder))
                    if folder.starts_with(['/', '~']) && !is_local(folder) => {}
                ("-p" | "--package", Some(package)) => {
                    run.packages.push(Package::read(package, &is_local)?);
                    run.by_option = true;
                }
                _ if word.starts_with('-') => return Err(unknown_option(option)),
                _ => break word,
            }
        };
        let package = Package::read(last, &is_local);
        if !run.by_option {
            run.packages.push(package?);
            return Ok(run);
        }
        match package {
            Ok(Package::Named(name)) if !name.contains('/') => Ok(run),
            _ => Err(
                "needs the name of a program after `npx -p <package>`, such as `tickets`, with no \
                 scope, version, or path"
                    .into(),
            ),
        }
    }
}

/// The options that npm takes for a switch, so that no word after one is its value.
const SWITCHES: [&str; 7] = [
    "--audit",
    "--fund",
    "--ignore-scripts",
    "--legacy-peer-deps",
    "--prefer-offline",
    "--prefer-online",
    "--yes",
];

/// The reason for an option that `box` doesn't know, or knows only with another value.
fn unknown_option(option: &str) -> String {
    let what = match option {
        "--prefix" => "takes only with a full path outside the project",
        "--node-options" => "takes only with a limit, such as `--max-old-space-size=4096`",
        _ if option.ends_with(REGISTRY) => {
            "takes only with `=` and an address such as `https://npm.example.com`"
        }
        _ => "doesn't know, so it can't tell what runs",
    };
    format!(
        "has the npx option {option}, which box {what}; leave it out, or declare the server in your \
         profile"
    )
}

/// `--registry` or `--@acme:registry`, `=`, and the start of an address with a host.
static REGISTRY_OPTION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^--(?:@[^/:]+:)?registry=[a-z]+://[^/?#]").expect("a pattern"));

/// A Node option that sets a limit; a flag can make Node write the environment to a file.
static NODE_LIMIT: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^--max[a-z_-]+=[0-9]+$").expect("a pattern"));

/// The end of a word that npm takes for a file, in npm's own pattern.
static ARCHIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)[.](?:tgz|tar.gz|tar)$").expect("a pattern"));

/// Each form of a package that `box` knows, in the characters that every npm reads in the same way.
static PACKAGE: LazyLock<Regex> = LazyLock::new(|| {
    let form = r"(?x) ^ (?:
          (?<path> ~?/ (?: [\w.@+\ (),'&-]* [\w@+(),'&-] /? )* )     # /srv/tickets
        | (?: (?:git\+)? https:// | (?:github|gitlab|bitbucket): ) .*
        | [[:word:]][[:word:].-]* / [[:word:].-]+ (?: \# .* )?       # acme/tickets, on GitHub
        | (?<name> (?: @[[:word:].-]+ / )? [[:word:]][[:word:].-]* ) # @acme/tickets@1.2.3
          (?: @ (?<version> [[:word:]^~<>=] [^/:\n]* ) )?
    ) $";
    Regex::new(form).expect("a pattern")
});

impl<'a> Package<'a> {
    /// What npm takes `word` for, or why `box` doesn't start it.
    fn read(word: &'a str, is_local: &impl Fn(&str) -> bool) -> Result<Self, String> {
        let form = PACKAGE.captures(word);
        let part = |name| Some(form.as_ref()?.name(name)?.as_str());
        let is_known = match part("path") {
            Some(path) => !is_local(path),
            // npm takes `tickets.tgz` for a file, and a person means one by `tools/tickets.tgz`
            None => form.is_some() && (word.contains("://") || !ARCHIVE.is_match(word)),
        };
        match (part("name"), part("version")) {
            (Some(name), Some(_)) if is_known => Ok(Self::Versioned(name)),
            (Some(name), None) if is_known => Ok(Self::Named(name)),
            (None, _) if is_known => Ok(Self::Elsewhere),
            // the word stays out of the reason: an address can hold a password
            _ => Err(
                "runs a package from the project, where the agent can change it, or one written in a \
                 way that box doesn't know; use a name, such as `tickets@1.2.3`, an address, such as \
                 `github:acme/tickets`, or a full path outside the project, or declare the server in \
                 your profile"
                    .into(),
            ),
        }
    }
}

/// The `package.json` of `folder`, or null.
fn manifest(folder: &Path) -> serde_json::Value {
    let text = read_small(&folder.join("package.json")).unwrap_or_default();
    // npm reads one with a byte-order mark too
    serde_json::from_str(text.trim_start_matches('\u{feff}')).unwrap_or_default()
}

/// The name of the project's own package, and each program that its `package.json` gives it.
fn own_package(project: &Path) -> (Option<String>, Vec<String>) {
    let manifest = manifest(project);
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

/// Why `box` doesn't start the server `table` with `npx`: only the `.npmrc` of `project` names the registry
/// of its package, and npm doesn't read it in the box, so it would ask the public one for that name.
fn project_registry(
    run: &Run<'_>,
    table: &toml::Table,
    home: &Path,
    project: &Path,
) -> Option<String> {
    let env = |name| variable(table, name);
    let file = project.join(NPMRC);
    let project = read_small(&file).ok()?;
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
    let set = env("npm_config_registry").map(|url| format!("{REGISTRY}={url}\n"));
    // npm's settings in its own order, where a later line wins
    let settings = |project: &str| {
        let set = set.as_deref().unwrap_or_default();
        format!("{user}\n{project}\n{set}{}", run.registries)
    };
    let (in_box, in_project) = (settings(""), settings(&project));
    run.packages.iter().find_map(|package| {
        let (Package::Named(package) | Package::Versioned(package)) = *package else {
            return None;
        };
        let asks_public = registry_of(&in_box, package).is_none_or(|(_, url)| is_public(url));
        let (key, url) = registry_of(&in_project, package)?;
        (asks_public && !is_public(url)).then(|| {
            format!(
                "runs {package} with `npx`, and only {} sets `{key}` for it, which npx doesn't read in \
                 the box; set `npm_config_registry` in the server's `env`, or put the line in ~/{NPMRC} \
                 and give the server `read_file = [\"~/{NPMRC}\"]`",
                tilde(home, &file)
            )
        })
    })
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
    use std::os::unix::fs::{MetadataExt as _, PermissionsExt, symlink};
    use std::process::Command;

    use super::*;

    /// The script shell starts the program that npm found, in the project and with its words, unless
    /// the agent can change a file or a link on the way to it, or which name npm looks for.
    #[test]
    fn the_script_shell_starts_no_program_of_the_project() {
        let path = std::env::var_os("PATH").unwrap_or_default();
        let mut folders = std::env::split_paths(&path);
        let Some(node) = folders.find_map(|folder| canonical(&folder.join("node"))) else {
            eprintln!("skipping: no node on PATH");
            return;
        };
        let home = tempfile::tempdir().expect("a home");
        let home = canonical(home.path()).expect("a real path");
        let [cache, project] = ["mcp-cache/npx", "project"].map(|name| home.join(name));
        for folder in ["mcp-cache/npx/own", "outside", "project/tool"] {
            let file = home.join(folder).join("cli.js");
            std::fs::create_dir_all(home.join(folder)).expect("a folder");
            let program = "#!/bin/sh\npwd; printf '%s\\n' \"$INIT_CWD\" \"$@\"\n";
            std::fs::write(&file, program).expect("a program");
            std::fs::set_permissions(&file, PermissionsExt::from_mode(0o755)).expect("a mode");
        }
        let bin = home.join("bin");
        std::fs::create_dir(&bin).expect("a folder on PATH");
        for (target, link) in [
            ("../mcp-cache/npx/own/cli.js", "bin/own"),
            // `npm link` in a folder of the project
            ("project/tool", "linked"),
            ("../linked/cli.js", "bin/linked"),
            // a link in the project, which leads out of it only for now
            ("../outside", "project/hop"),
            ("../project/hop/cli.js", "bin/through"),
            ("../project/later.js", "bin/later"),
        ] {
            symlink(target, home.join(link)).expect("a link");
        }
        write_script_shell(std::slice::from_ref(&cache), &home).expect("a script shell");
        let run_with = |folder: &Path, name: &str, args: &[&str], (key, value): (&str, &str)| {
            let output = Command::new(script_shell(&cache))
                .args(args)
                .env("npm_lifecycle_script", name)
                .env(key, value)
                .current_dir(folder)
                .env("npm_config_cache", &cache)
                .env("npm_node_execpath", &node)
                .env(PROJECT, &project)
                .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
                .output()
                .expect("a shell");
            let text = String::from_utf8_lossy(&output.stdout).into_owned();
            (output.status.code(), text)
        };
        let run =
            |folder: &Path, name: &str, args: &[&str]| run_with(folder, name, args, ("_", ""));
        let started = "--port\na b\n$(x) *\n{a,b}\n[o]wn\n";
        let started = format!("{0}\n{0}\n{started}", project.display());
        // npm 10 gives the name as it is, and later ones quote it
        for name in ["own", "\"own\"", "'own'"] {
            // npm puts no quotes around the last two
            let command = format!("{name} --port 'a b' '$(x) *' {{a,b}} [o]wn");
            for args in [&["-c", &command][..], &["-c", "--", &command]] {
                let ran = run(&cache, name, args);
                assert_eq!(ran, (Some(0), started.clone()), "{args:?}");
            }
        }
        for name in [
            "linked",
            "through",
            "later",
            "absent",
            "$(touch made)",
            "\"$(touch made)\"",
        ] {
            let ran = run(&cache, name, &["-c", name]);
            assert_eq!(ran, (Some(126), String::new()), "{name}");
        }
        assert!(!cache.join("made").exists(), "a name is no shell text");
        let ran = run(&cache, "own", &["-c", "exec own"]);
        assert_eq!(ran, (Some(126), String::new()), "a form it can't read");
        for (file, code) in [("outside/cli.js", 0), ("linked/cli.js", 126)] {
            let file = home.join(file).display().to_string();
            assert_eq!(run(&cache, &file, &["-c", &file]).0, Some(code), "{file}");
        }
        // on PATH, but in no folder that npm put there
        assert_eq!(run(&cache, "uname", &["-c", "uname"]).0, Some(126));
        let by_option = ("npm_config_package", "own@1.0.0");
        for (name, expected) in [("uname", 0), ("linked", 126)] {
            let (code, _) = run_with(&cache, name, &["-c", name], by_option);
            assert_eq!(code, Some(expected), "with `-p`, the entry names {name}");
        }
        let (code, _) = run(&home.join("outside"), "linked", &["-c", "linked"]);
        assert_eq!(code, Some(0), "npm starts any other script as it is");
    }

    /// npm takes a package and an `.npmrc` from the nearest folder with a package and from its workspace root,
    /// and a program from every folder above the project.
    #[test]
    fn a_folder_above_the_project_counts_for_what_npm_takes_from_it() {
        const ROOT: &str = r#"{"workspaces": ["packages/*"]}"#;
        const NAMED: &str = r#"{"name": "tickets"}"#;
        const NAMED_ROOT: &str = r#"{"name": "tickets", "workspaces": []}"#;
        const LINE: &str = "@acme:registry=https://npm.example.com/";
        const REGISTRY: Option<&str> = Some("only ~/shop/.npmrc sets `@acme:registry`");
        const LOCAL: Option<&str> = Some("~/shop has a local package of that name");
        const PROGRAM: Option<&str> = Some("~/shop/kit has a program of that name");
        let settings = ("shop/.npmrc", LINE);
        let app = ("shop/kit/app/package.json", "{}");
        for (package, files, expected) in [
            (
                "@acme/x",
                &[app, settings, ("shop/package.json", ROOT)][..],
                REGISTRY,
            ),
            (
                "@acme/x",
                &[app, settings, ("shop/package.json", "{}")],
                None,
            ),
            // the nearest folder with a package, or with a `node_modules`
            (
                "@acme/x",
                &[settings, ("shop/package.json", "{}")],
                REGISTRY,
            ),
            (
                "@acme/x",
                &[
                    settings,
                    ("shop/package.json", "{}"),
                    ("shop/kit/node_modules/x", ""),
                ],
                None,
            ),
            // a nearer root, which may not list the project
            (
                "@acme/x",
                &[
                    app,
                    settings,
                    ("shop/kit/package.json", ROOT),
                    ("shop/package.json", ROOT),
                ],
                REGISTRY,
            ),
            (
                "@acme/x",
                &[
                    app,
                    settings,
                    ("shop/package.json", "\u{feff}{\"workspaces\": []}"),
                ],
                REGISTRY,
            ),
            // the user's own, which has a check of its own
            ("@acme/x", &[(".npmrc", LINE), ("package.json", ROOT)], None),
            ("tickets", &[app, ("shop/package.json", NAMED)], None),
            ("tickets", &[app, ("shop/package.json", NAMED_ROOT)], LOCAL),
            // the root's one, also with a folder of that name in the project
            (
                "tickets",
                &[
                    app,
                    ("shop/package.json", NAMED_ROOT),
                    ("shop/kit/app/node_modules/tickets/package.json", "{}"),
                ],
                LOCAL,
            ),
            (
                "tickets",
                &[app, ("shop/kit/node_modules/.bin/tickets", "")],
                PROGRAM,
            ),
            (
                "tickets",
                &[app, ("shop/kit/node_modules/tickets/x", "")],
                None,
            ),
        ] {
            let home = tempfile::tempdir().expect("a home");
            let home = canonical(home.path()).expect("a real path");
            let project = home.join("shop/kit/app");
            std::fs::create_dir_all(&project).expect("the project");
            for (file, text) in files {
                let file = home.join(file);
                std::fs::create_dir_all(file.parent().expect("a folder")).expect("a folder");
                std::fs::write(file, text).expect("a file");
            }
            let table = format!(
                "command = ['npx', '-y', '{package}']\nenv = {{ KEY = 'k', {PROJECT} = '{}' }}",
                project.display()
            );
            let table = toml::from_str(&table).expect("a server");
            let reason = unclear_package(&table, &home);
            let holds = match (&reason, expected) {
                (Some(reason), Some(expected)) => reason.contains(expected),
                (reason, expected) => reason.is_none() && expected.is_none(),
            };
            assert!(holds, "{package}, {files:?}: {reason:?}");
        }
    }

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
