use crate::support::*;

/// The login files under `home` that the shipped denials packs name, by default location.
const LOGIN_FILES: [&str; 13] = [
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".npmrc",
    ".config/.npmrc",
    ".config/pnpm/auth.ini",
    ".config/pnpm/rc",
    ".bunfig.toml",
    ".config/.bunfig.toml",
    ".yarnrc.yml",
    ".yarnrc",
    ".git-credentials",
    ".config/git/credentials",
    ".config/gh/hosts.yml",
];
const UV_LOGIN_FILE: &str = ".local/share/uv/credentials/credentials.toml";

fn agent_deny(generated: &Trialed) -> Vec<String> {
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    string_list(file["agent"]["filesystem"].get("deny"))
}

/// A Linux trial with cargo, git, node, npm, gh, and uv as tools.
fn every_tool(host: &FakeHost) -> Trial {
    let bin = host.home().join("tools/bin");
    for program in ["gh", "uv"] {
        binary(&bin.join(program));
    }
    host.trial()
        .with("claude")
        .with("bedrock")
        .with("gh")
        .with("uv")
        .os("linux")
        .search_path(format!("{}:{}", bin.display(), host.search_path()))
}

/// **Each tool pack keeps its tool's login files from the agent**: a profile that runs cargo, git,
/// node, gh, and uv denies the agent every login file those tools keep under the home folder.
#[test]
fn each_tool_pack_denies_the_agent_its_tools_login_files() {
    let host = FakeHost::new();
    let home = host.home();
    for file in LOGIN_FILES.iter().chain([&UV_LOGIN_FILE]) {
        write(&home.join(file), "dummy-token");
    }
    let generated = every_tool(&host).generate().expect("a configuration");
    let deny = agent_deny(&generated);
    for file in LOGIN_FILES.iter().chain([&UV_LOGIN_FILE]) {
        assert!(deny.contains(&text(&home.join(file))), "{file}: {deny:?}");
    }
}

/// **An agent grant on a folder that holds a tool's login file is refused, even before the file
/// exists; a folder beside the file is not**: the tool can write its login during the run, and a
/// deny does not follow a file made then.
#[test]
fn an_agent_grant_on_a_folder_that_holds_a_login_file_is_refused_and_one_beside_it_is_not() {
    let host = FakeHost::new();
    let home = host.home();
    let registry = home.join(".cargo/registry");
    std::fs::create_dir_all(&registry).expect("a registry folder");
    for (broad, held) in [
        (home.join(".cargo"), ".cargo/credentials.toml"),
        (home.join(".config"), ".config/git/credentials"),
        (home.clone(), ".git-credentials"),
    ] {
        std::fs::create_dir_all(&broad).expect("the folder");
        pack(
            &host,
            "wide",
            &format!("[agent.filesystem]\nread = [\"{}\"]\n", broad.display()),
        );
        let refusal = format!(
            "{:?}",
            every_tool(&host)
                .with("wide")
                .generate()
                .expect_err("a refusal")
        );
        for part in [
            text(&home.join(held)),
            "is optional, so it can be absent or made again".to_string(),
            format!("{} holds it", broad.display()),
        ] {
            assert!(refusal.contains(&part), "{part}: {refusal}");
        }
    }
    pack(
        &host,
        "wide",
        &format!("[agent.filesystem]\nread = [\"{}\"]\n", registry.display()),
    );
    let generated = every_tool(&host)
        .with("wide")
        .generate()
        .expect("a folder beside the login file");
    let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
    let read = string_list(file["agent"]["filesystem"].get("read"));
    assert!(read.contains(&text(&registry)), "read: {read:?}");
}

/// **The denials follow the variables that move each login file**, so a tool whose files are
/// elsewhere is covered there, and its default folder is free to grant.
#[test]
fn the_denials_follow_the_variables_that_move_each_login_file() {
    let host = FakeHost::new();
    let home = host.home();
    let moved = [
        ("CARGO_HOME", "cargo-home", "cargo-home/credentials.toml"),
        ("NPM_CONFIG_USERCONFIG", "npm/userconfig", "npm/userconfig"),
        (
            "XDG_CONFIG_HOME",
            "xdg-config",
            "xdg-config/git/credentials",
        ),
        ("XDG_CONFIG_HOME", "xdg-config", "xdg-config/pnpm/auth.ini"),
        ("XDG_CONFIG_HOME", "xdg-config", "xdg-config/.bunfig.toml"),
        ("GH_CONFIG_DIR", "gh-config", "gh-config/hosts.yml"),
        (
            "XDG_DATA_HOME",
            "xdg-data",
            "xdg-data/uv/credentials/credentials.toml",
        ),
    ];
    // The rustup proxies stay where the search path finds them.
    let mut trial = every_tool(&host);
    for (variable, value, file) in moved {
        write(&home.join(file), "dummy-token");
        trial = trial.variable(variable, text(&home.join(value)));
    }
    pack(
        &host,
        "wide",
        &format!(
            "[agent.filesystem]\nread = [\"{}\"]\n",
            home.join(".cargo").display()
        ),
    );
    let generated = trial.with("wide").generate().expect("a configuration");
    let deny = agent_deny(&generated);
    for (_, _, file) in moved {
        assert!(deny.contains(&text(&home.join(file))), "{file}: {deny:?}");
    }
}

/// **A tool's denials come only with its tool**: a profile with no tools denies the agent none of
/// these files, and takes a grant on a folder that holds one.
#[test]
fn a_profile_without_a_tool_gets_none_of_its_denials() {
    let host = FakeHost::new();
    let home = host.home();
    for file in LOGIN_FILES {
        write(&home.join(file), "dummy-token");
    }
    pack(
        &host,
        "wide",
        &format!(
            "[agent.filesystem]\nread = [\"{}\"]\n",
            home.join(".cargo").display()
        ),
    );
    let generated = host
        .trial()
        .with("claude")
        .with("bedrock")
        .tools(Vec::<String>::new())
        .with("wide")
        .generate()
        .expect("a configuration");
    let deny = agent_deny(&generated);
    for file in LOGIN_FILES {
        assert!(!deny.contains(&text(&home.join(file))), "{file}: {deny:?}");
    }
}

/// **On macOS the pnpm login files are denied in `~/Library/Preferences/pnpm` and under
/// `XDG_CONFIG_HOME`**, the two places pnpm keeps them there, and Linux gets no entry in `~/Library`.
#[test]
fn on_macos_the_pnpm_login_files_are_denied_in_library_preferences_and_under_xdg_config_home() {
    let host = FakeHost::new();
    let home = host.home();
    let library = [
        "Library/Preferences/pnpm/auth.ini",
        "Library/Preferences/pnpm/rc",
    ];
    let moved = ["xdg-config/pnpm/auth.ini", "xdg-config/pnpm/rc"];
    for file in library.iter().chain(&moved) {
        write(&home.join(file), "dummy-token");
    }
    let node = |os: &'static str| {
        let generated = host
            .trial()
            .with("claude")
            .with("bedrock")
            .os(os)
            .variable("XDG_CONFIG_HOME", text(&home.join("xdg-config")))
            .tools(["node"])
            .generate()
            .expect("a configuration");
        agent_deny(&generated)
    };
    let macos = node("macos");
    for file in library.iter().chain(&moved) {
        assert!(macos.contains(&text(&home.join(file))), "{file}: {macos:?}");
    }
    let linux = node("linux");
    for file in moved {
        assert!(linux.contains(&text(&home.join(file))), "{file}: {linux:?}");
    }
    for file in library {
        assert!(
            !linux.contains(&text(&home.join(file))),
            "{file}: {linux:?}"
        );
    }
}

/// **Each tool pack alone brings its own denials, where the host's variables put each file**: a
/// profile with one tool denies the agent that tool's login files and no other tool's.
#[test]
fn each_tool_pack_alone_brings_its_own_denials_where_the_variables_put_them() {
    let cargo = ["cargo-home/credentials.toml", "cargo-home/credentials"];
    let git = [".git-credentials", "xdg-config/git/credentials"];
    let gh = ["gh-config/hosts.yml"];
    let node = [
        "npm/userconfig",
        ".npmrc",
        "xdg-config/.npmrc",
        "xdg-config/pnpm/auth.ini",
        "xdg-config/pnpm/rc",
        ".bunfig.toml",
        "xdg-config/.bunfig.toml",
        ".yarnrc.yml",
        ".yarnrc",
    ];
    let uv = ["xdg-data/uv/credentials/credentials.toml"];
    let every: Vec<&str> = [&cargo[..], &git, &gh, &node, &uv].concat();
    let cases: [(&str, Vec<&str>); 13] = [
        ("cargo", cargo.to_vec()),
        ("git", git.to_vec()),
        ("go", git.to_vec()),
        ("gh", [&git[..], &gh].concat()),
        ("node", node.to_vec()),
        ("npm", node.to_vec()),
        ("npx", node.to_vec()),
        ("pnpm", node.to_vec()),
        ("pnpx", node.to_vec()),
        ("yarn", node.to_vec()),
        ("bunx", node.to_vec()),
        ("uv", uv.to_vec()),
        ("uvx", uv.to_vec()),
    ];
    for (tool, expected) in cases {
        let host = FakeHost::new();
        let home = host.home();
        for file in &every {
            write(&home.join(file), "dummy-token");
        }
        let mut trial = host
            .trial()
            .with("claude")
            .with("bedrock")
            .os("linux")
            .tools([tool]);
        for (variable, value) in [
            ("CARGO_HOME", "cargo-home"),
            ("NPM_CONFIG_USERCONFIG", "npm/userconfig"),
            ("XDG_CONFIG_HOME", "xdg-config"),
            ("GH_CONFIG_DIR", "gh-config"),
            ("XDG_DATA_HOME", "xdg-data"),
        ] {
            trial = trial.variable(variable, text(&home.join(value)));
        }
        let deny = agent_deny(&trial.generate().expect("a configuration"));
        for file in &every {
            assert_eq!(
                deny.contains(&text(&home.join(file))),
                expected.contains(file),
                "{tool}, {file}: {deny:?}"
            );
        }
    }
}

/// **Every entry is optional**: with no login file on the host, the agent's `deny` names none of
/// them, so a run on Linux, where a `deny` path must exist, still starts.
#[test]
fn with_no_login_file_the_agent_deny_names_none_of_them() {
    let host = FakeHost::new();
    let home = host.home();
    let generated = every_tool(&host)
        .with("uvx")
        .generate()
        .expect("a configuration");
    let deny = agent_deny(&generated);
    let listed = LOGIN_FILES.iter().chain([&UV_LOGIN_FILE]);
    for file in listed.chain(&["Library/Preferences/pnpm/auth.ini"]) {
        assert!(!deny.contains(&text(&home.join(file))), "{file}: {deny:?}");
    }
    assert!(
        deny.iter().all(|path| !path.contains("credentials")),
        "{deny:?}"
    );
}
