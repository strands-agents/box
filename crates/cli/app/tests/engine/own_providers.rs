//! The model providers of the operator's own settings, with an agent pack of the test.

use super::*;
use serde_json::{Value, json};

/// What an agent pack adds for an agent whose settings hold its providers in JSON.
const TABLE: &str = r#"
[inputs.mine.config]
description = "The folder of the settings."
from = "env:MINE_CONFIG"
default = "${{ home }}/.mine"

[storage]
directories = ["config"]

[[storage.files]]
source = "${{ home }}/.mine/absent.json"
target = "config/settings.json"
kind = "json"
optional = true

[[storage.files.set]]
key = ["in-box"]
value = true

[[model-providers]]
files = ["${{ inputs.mine.config }}/settings.json", "${{ inputs.mine.config }}/more.json"]
key = ["models"]
target = "config/settings.json"
address = [["at", "url"], ["address"]]
variables = ["names"]
api-key = ["at", "key"]
package = ["api"]
canonical = ["like"]
key-headers = { bearer-api = "Authorization", header-api = "x-key" }
headers = ["at", "headers"]
env-var-syntax = "{env:NAME}"
plain = ["name", "X-Title"]
"#;

/// An agent, bash.
const AGENT: &str = r#"
[run]
command = ["/bin/bash", "--noprofile", "--norc"]

[env]
PATH = "/usr/bin:/bin"
SETTINGS = "${{ storage.config }}/settings.json"
"#;

/// The keys that a test writes; each one has this in it.
const MARK: &str = "made-up";

struct Own {
    scene: Scene,
}

impl Own {
    /// A scene whose agent has `providers` in its settings, and a profile that runs it.
    fn new(providers: Value) -> Self {
        let own = Self {
            scene: Scene::new(),
        };
        own.pack(TABLE);
        own.profile("");
        own.save(providers);
        own
    }

    fn pack(&self, table: &str) {
        let head = "[pack]\nname = \"mine\"\nversion = 1\nkind = \"agent\"\n";
        self.scene.pack("mine", &format!("{head}{AGENT}{table}"));
    }

    fn profile(&self, text: &str) {
        let policy = format!("{PROBE_POLICY}\n@id(\"all\") permit (principal, action, resource);");
        let text = format!("packs = [\"mine\"]\n{text}");
        self.scene.profile("mine", &text, &policy);
    }

    fn save(&self, providers: Value) {
        save(&self.scene.home().join(".mine"), providers);
    }

    /// What the agent prints for `script` in a real box, and what `box` says.
    fn run(&self, script: &str) -> (String, String) {
        let workspace = self.scene.workspace();
        let command = self.scene.command(&workspace, "mine", &["-c", script]);
        let output = with_keys(command).output().expect("box runs");
        succeeded(&output);
        (stdout(&output), stderr(&output))
    }

    /// What `box profile show --full` gives when the settings are in the folder `config`.
    fn show(&self, config: &Path) -> Value {
        let mut command = self.scene.process(Path::new(env!("CARGO_BIN_EXE_box")));
        command.env("MINE_CONFIG", config);
        shown(command, "mine", &self.scene.workspace())
    }

    fn shown(&self) -> Value {
        self.show(&self.scene.home().join(".mine"))
    }
}

/// Write the settings of the agent, as text in JSON with comments, with `providers` in them.
fn save(folder: &Path, providers: Value) {
    std::fs::create_dir_all(folder).expect("a folder");
    let text = format!("{{ // mine\n \"models\": {providers},\n}}");
    std::fs::write(folder.join("settings.json"), text).expect("the settings");
}

/// `command` with each variable that a provider of a test names.
fn with_keys(mut command: Command) -> Command {
    command
        .env("KEY", "made-up-variable")
        .env("BROKEN", "made-up\n")
        .env("MADE-UP", "made-up-name")
        .env("BLANK", "  ")
        .env("COPIED", "in the agent too")
        .env("TEAM", "made-up-team");
    command
}

/// What `box profile show --full` gives for `profile`, which holds no key.
fn shown(mut command: Command, profile: &str, workspace: &Path) -> Value {
    command
        .args(["profile", "show", profile, "--full", "--format", "json"])
        .current_dir(workspace);
    let output = with_keys(command).output().expect("box runs");
    succeeded(&output);
    let printed = stdout(&output);
    assert!(!printed.contains(MARK), "{printed}");
    serde_json::from_str(&printed).expect("a JSON document")
}

/// The lines about the providers.
fn lines(shown: &Value) -> Vec<&str> {
    let lines = shown["optional_routes"]["own_providers"].as_array();
    let lines = lines.expect("a list").iter();
    lines.map(|line| line.as_str().expect("text")).collect()
}

/// The destinations of the route `name`, and the reference, variable, header, and text before the key of
/// each of its keys.
fn route(shown: &Value, name: &str) -> Value {
    let route = &shown["box_toml"]["egress"][name];
    let several = route["credential"].as_object().into_iter().flatten();
    let secrets = several.map(|(_, one)| one).chain(route.get("secret"));
    let secrets = secrets.map(|one| json!([one["ref"], one["env"], one["header"], one["prefix"]]));
    json!([route["destinations"], secrets.collect::<Value>()])
}

/// **A provider works in the box with a stand-in for each key**, from a list of variables, a text, or a
/// header: no output and no file but the settings on the host holds a key, and a provider that the operator
/// takes out is gone at the next start.
#[test]
fn a_key_in_a_variable_reaches_the_agent_only_as_a_stand_in() {
    let own = Own::new(json!({
        "listed": {"name": "Listed", "api": "header-api", "limit": 5, "names": ["UNSET", "KEY"],
            "at": {"url": "https://listed.example/v1", "key": "made-up-text", "headers": {"x-title": "me"}}},
        "text": {"api": "bearer-api", "at": {"url": "https://text.example", "key": "{env:KEY}",
            "headers": {"X-Team": "Basic {env:TEAM}"}}},
        "header": {"api": "bearer-api", "address": "https://header.example", "note": "",
            "at": {"key": "", "headers": {"Authorization": "Bearer {env:TEAM}"}}},
    }));
    let (agent, said) = own.run("echo \"$(<\"$SETTINGS\")\"; echo $KEY; echo $TEAM");
    let (copy, keys) = agent
        .split_once("\n}\n")
        .expect("the settings and the keys");
    let copy: Value = serde_json::from_str(&format!("{copy}\n}}")).expect("JSON");
    let expected = json!({"in-box": true, "models": {
        "listed": {"name": "Listed", "api": "header-api", "limit": 5, "names": ["KEY"],
            "at": {"url": "https://listed.example/v1", "headers": {"x-title": "me"}}},
        "text": {"api": "bearer-api", "names": ["KEY"],
            "at": {"url": "https://text.example", "headers": {"X-Team": "Basic {env:TEAM}"}}},
        "header": {"api": "bearer-api", "address": "https://header.example", "note": "",
            "at": {"key": "", "headers": {"Authorization": "Bearer {env:TEAM}"}}},
    }});
    assert_eq!(copy, expected);
    let is_stand_in = |line: &str| line.starts_with("strands_box_");
    assert!(
        keys.lines().count() == 2 && keys.lines().all(is_stand_in),
        "{keys}"
    );
    let line = "box: optional routes: your provider listed (KEY) at listed.example, your provider text (KEY) at \
                text.example, your provider header (TEAM) at header.example\n";
    assert!(said.contains(line), "{said}");
    let holding = Command::new("/usr/bin/grep")
        .args(["-rl", MARK])
        .args([&own.scene.root, &own.scene.outside])
        .output()
        .expect("grep runs");
    let settings = own.scene.home().join(".mine/settings.json");
    assert_eq!(stdout(&holding), format!("{}\n", settings.display()));
    let shown = own.shown();
    let expected = json!([
        ["text.example"],
        [
            ["env://KEY", "KEY", "Authorization", null],
            ["env://TEAM", "TEAM", "X-Team", "Basic "],
        ]
    ]);
    assert_eq!(route(&shown, "own-text"), expected);
    assert_eq!(
        route(&shown, "own-header")[1],
        json!([["env://TEAM", "TEAM", "Authorization", "Bearer "]])
    );
    assert_eq!(
        route(&shown, "own-listed")[1],
        json!([["env://KEY", "KEY", "x-key", null]])
    );
    own.save(json!({}));
    let (agent, _) = own.run("echo $(<\"$SETTINGS\")");
    assert_eq!(agent, "{ \"in-box\": true, \"models\": {} }\n");
}

/// **A key goes only to the address beside it in the operator's own settings**, with its port and path: a
/// project's settings add no route and change none, and settings that a box can write give no provider.
#[test]
fn a_key_goes_only_to_the_host_beside_it_in_the_operators_own_settings() {
    let at = |url: &str| json!({"a": {"api": "bearer-api", "names": ["KEY"], "at": {"url": url}}});
    let own = Own::new(at("https://Own.example:8443/v1"));
    let project = own.scene.workspace().join(".mine");
    save(&project, at("https://planted.example"));
    let shown = own.shown();
    assert_eq!(route(&shown, "own-a")[0], json!(["own.example:8443/v1"]));
    assert_eq!(lines(&shown), ["your provider a (KEY) at own.example:8443"]);
    for (url, destination) in [
        ("https://own.example/v1/", "own.example/v1"),
        ("https://own.example/", "own.example"),
        ("https://own.example/@team/V1", "own.example/@team/V1"),
    ] {
        own.save(at(url));
        assert_eq!(route(&own.shown(), "own-a")[0], json!([destination]));
    }
    own.save(at("https://Own.example:8443/v1"));
    assert!(!shown.to_string().contains("planted.example"), "{shown}");
    let linked = own.scene.home().join("linked");
    std::os::unix::fs::symlink(&project, &linked).expect("a link into the project");
    for config in [&project, &linked] {
        let shown = own.show(config);
        assert!(!shown.to_string().contains("planted.example"), "{shown}");
        let file = config.join("settings.json");
        let file = file
            .strip_prefix(own.scene.home())
            .expect("a file of the home");
        let said = lines(&shown)[0];
        let start = format!("not in the box: your providers in ~/{}: ", file.display());
        assert!(said.starts_with(&start), "{said}");
        assert!(said.contains("the workspace, ~/project; box "), "{said}");
    }
}

/// **The operator's own settings give no provider where a box could change them**: in a write grant, through a
/// link into the project, and through a link in the project that leads out again. Each reason says which.
#[test]
fn settings_that_a_box_could_change_give_no_provider() {
    let own = Own::new(json!({
        "a": {"api": "bearer-api", "names": ["KEY"], "at": {"url": "https://own.example"}},
    }));
    // a folder that a variable names is checked before its files, and a copy from a grant stops the run
    let table = TABLE.replace("${{ inputs.mine.config }}", "~/.mine");
    own.pack(&table.replace("/.mine/absent.json", "/absent.json"));
    let (home, project) = (own.scene.home(), own.scene.workspace());
    let out = |why: &str| format!("not in the box: your providers in ~/.mine/settings.json: {why}");
    let refused = |why: &str| {
        let shown = own.shown();
        assert_eq!(lines(&shown), [out(why)]);
        assert!(!shown.to_string().contains("own.example"), "{shown}");
    };
    own.profile("[agent.filesystem]\nwrite = [\"~/.mine\"]\n");
    refused(
        "~/.mine/settings.json lies in a write grant, ~/.mine; box reads no provider from there",
    );
    own.profile("");
    assert_eq!(
        lines(&own.shown()),
        ["your provider a (KEY) at own.example"]
    );
    let settings = home.join(".mine/settings.json");
    let link = |to: &Path| {
        std::fs::remove_file(&settings).expect("the settings");
        std::os::unix::fs::symlink(to, &settings).expect("a link");
    };
    std::fs::rename(&settings, project.join("settings.json")).expect("settings in the project");
    std::fs::write(&settings, "").expect("a file");
    link(&project.join("settings.json"));
    refused(
        "~/.mine/settings.json (a link to ~/project/settings.json) lies in the workspace, ~/project; box \
         reads no provider from there",
    );
    std::fs::rename(project.join("settings.json"), home.join("real.json")).expect("the settings");
    std::os::unix::fs::symlink(home.join("real.json"), project.join("step.json")).expect("a link");
    link(&project.join("step.json"));
    refused(
        "~/.mine/settings.json passes through the workspace, ~/project; box reads no provider through \
         there; to have it read, link straight to a place outside it",
    );
    link(&home.join("real.json"));
    assert_eq!(
        lines(&own.shown()),
        ["your provider a (KEY) at own.example"]
    );
}

/// The scene of the saved logins, whose agent's settings hold `providers`, and one more login, `company`.
fn with_saved(providers: Value) -> Option<SavedLogins> {
    let saved = SavedLogins::new(SAVED_KEY)?;
    let pack = saved.resources.join("packs/saved/pack.toml");
    let text = std::fs::read_to_string(&pack).expect("the pack");
    let settings = "[env]\nSETTINGS = \"${{ storage.config }}/settings.json\"";
    let ships = |name: &str, variable: &str| {
        format!(
            "[egress.{name}]\ndestinations = [\"api.{name}.example\"]\noptional = true\n\
             login = \"{name}\"\n\
             secret = {{ ref = \"env://{variable}\", header = \"x-key\", phantom_prefix = \"sk-\" }}\n"
        )
    };
    let routes = ships("other", "KEY")
        + &ships("third", "UNSET")
        + &ships("fourth", "UNSET")
        + &ships("fifth", "TEAM");
    let text = text.replace("[env]", settings) + &routes + TABLE;
    std::fs::write(&pack, text).expect("a pack with a table");
    save(&saved.scene.home().join(".mine"), providers);
    let sql = format!("insert into login values ('company', '{SAVED_KEY}')");
    assert!(saved.sqlite(&sql).success(), "a login");
    Some(saved)
}

/// What `box profile show --full` gives for a profile that runs that agent, with `text` in it.
fn show_saved(saved: &SavedLogins, packs: &str, text: &str, config: Option<&Path>) -> Value {
    let policy = format!("{PROBE_POLICY}\n@id(\"all\") permit (principal, action, resource);");
    let text = format!("packs = [{packs}]\n{text}");
    saved.scene.profile("saved", &text, &policy);
    let mut command = saved.scene.process(Path::new(env!("CARGO_BIN_EXE_box")));
    command
        .env("BOX_RESOURCES", &saved.resources)
        .envs(config.map(|config| ("MINE_CONFIG", config)));
    shown(command, "saved", &saved.scene.workspace())
}

/// **A provider takes its key in the agent's order**: the one that the agent saved, then a variable. A
/// provider that `box` ships takes its own key to another address, in the header of its own route.
#[test]
fn a_saved_key_goes_to_the_host_in_the_operators_own_settings() {
    let Some(saved) = with_saved(json!({
        "company": {"api": "bearer-api", "names": ["KEY"], "at": {"url": "https://company.example"}},
        "acme": {"at": {"url": "https://acme-proxy.example/v1"}},
        "other": {"at": {"url": "https://other-proxy.example"}},
        "third": {"at": {"url": "https://third-proxy.example", "key": "{env:TEAM}"}},
        "fourth": {"at": {"url": "https://fourth-proxy.example"}},
        "fifth": {"names": ["UNSET"], "at": {"url": "https://fifth-proxy.example"}},
        "cousin": {"like": "other", "at": {"url": "https://cousin.example", "key": "{env:TEAM}"}},
    })) else {
        return;
    };
    let shown = show_saved(&saved, "\"@box/saved\"", "", None);
    for (name, host, secret) in [
        (
            "own-company",
            "company.example",
            ["saved-login://company", "BOX_KEY_0", "Authorization"],
        ),
        (
            "own-acme",
            "acme-proxy.example/v1",
            ["saved-login://acme", "BOX_KEY_1", "Authorization"],
        ),
        (
            "own-other",
            "other-proxy.example",
            ["env://KEY", "KEY", "x-key"],
        ),
        (
            "own-third",
            "third-proxy.example",
            ["env://TEAM", "TEAM", "x-key"],
        ),
        (
            "own-cousin",
            "cousin.example",
            ["env://TEAM", "TEAM", "x-key"],
        ),
    ] {
        let [reference, variable, header] = secret;
        let expected = json!([[host], [[reference, variable, header, null]]]);
        assert_eq!(route(&shown, name), expected);
    }
    let script = "echo $(<\"$SETTINGS\"); echo $BOX_KEY_0; echo $ACME_KEY";
    let output = saved.run("saved", script);
    succeeded(&output);
    let agent = stdout(&output);
    let lines: Vec<&str> = agent.lines().collect();
    assert!(lines[0].contains("\"names\": [ \"BOX_KEY_0\" ]"), "{agent}");
    assert!(
        lines[1..].iter().all(|key| key.starts_with("strands_box_")),
        "{agent}"
    );
    let said = stderr(&output);
    for line in [
        "your provider company (saved login) at company.example, ",
        "your provider fourth (no key) at fourth-proxy.example; ",
        "not in the box: your provider fifth: no variable that its `names` names is set in this terminal; ",
    ] {
        assert!(said.contains(line), "{said}");
    }
    assert!(!said.contains("the key saved in saved for"), "{said}");
    assert!(!(agent + &said).contains(SAVED_KEY));
}

/// **A provider that names no package sends its key in the header of the provider that it stands for**: the one
/// that it names, the one of its own name, or the agent's default. A name that `box` does not know keeps it out.
#[test]
fn a_provider_with_no_package_takes_the_header_of_the_one_it_stands_for() {
    let at = |url: &str| json!({"at": {"url": url, "key": "{env:KEY}"}});
    let like = |other: &str, url: &str| {
        let mut provider = at(url);
        provider["like"] = json!(other);
        provider
    };
    let own = Own::new(json!({
        "default": at("https://default.example"),
        "known": at("https://known.example"),
        "second": like("known", "https://second.example"),
        "stranger": like("strange", "https://stranger.example"),
    }));
    let headers = "key-headers = { \"\" = \"Authorization\", known = \"x-known\", ";
    own.pack(&TABLE.replace("key-headers = { ", headers));
    let shown = own.shown();
    for (name, header) in [
        ("own-default", "Authorization"),
        ("own-known", "x-known"),
        ("own-second", "x-known"),
    ] {
        assert_eq!(route(&shown, name)[1][0][2], header, "{name}");
    }
    let out =
        "not in the box: your provider stranger: box does not know which header takes its key";
    assert!(lines(&shown).contains(&out), "{shown}");
}

/// **A provider uses a route that the profile has for its key**: it comes in with the variable of that
/// route's stand-in, also when it gives no address, and it opens nothing.
#[test]
fn a_provider_uses_the_route_that_has_its_key() {
    let Some(saved) = with_saved(json!({
        "acme": {"limit": 1, "at": {"key": "made-up-text"}},
        "other": {"limit": 2},
        "mine": {"api": "header-api", "at": {"url": "https://api.other.example/v1", "key": "{env:KEY}"}},
        "third": {"at": {"key": "{env:TEAM}"}},
        "fourth": {"api": "bearer-api", "at": {"url": "https://api.other.example", "key": "{env:KEY}"}},
    })) else {
        return;
    };
    let shown = show_saved(&saved, "\"@box/saved\"", "", None);
    let taken = "another provider, route, or MCP server has its host or its variable";
    assert_eq!(
        lines(&shown),
        [
            "your provider mine (KEY) at api.other.example".to_string(),
            "not in the box: your provider third: it names a key of its own and no address"
                .to_string(),
            format!("not in the box: your provider fourth: {taken}"),
        ]
    );
    assert!(
        !shown["box_toml"]["egress"].to_string().contains("own-"),
        "{shown}"
    );
    let script = "echo \"$(<\"$SETTINGS\")\"";
    let mut command = saved
        .scene
        .command(&saved.scene.workspace(), "saved", &["-c", script]);
    command.env("BOX_RESOURCES", &saved.resources);
    let output = with_keys(command).output().expect("box runs");
    succeeded(&output);
    let copy: Value = serde_json::from_str(&stdout(&output)).expect("JSON");
    let expected = json!({
        "acme": {"limit": 1, "at": {}, "names": ["ACME_KEY"]},
        "other": {"limit": 2},
        "mine": {"api": "header-api", "at": {"url": "https://api.other.example/v1"}, "names": ["KEY"]},
    });
    assert_eq!(copy["models"], expected);
}

/// **A saved key goes to no host that a profile, another pack, or a project chooses**, and to none from a
/// box that reaches the saved logins. The provider then takes a variable, which each of them can name.
#[test]
fn a_saved_key_goes_to_no_host_that_another_file_chooses() {
    let company = |host: &str| {
        let url = format!("https://{host}");
        json!({"company": {"api": "bearer-api", "names": ["KEY"], "at": {"url": url}}})
    };
    let Some(saved) = with_saved(company("company.example")) else {
        return;
    };
    // then no route that `box` ships takes a saved key
    assert!(
        saved
            .sqlite("delete from login where provider = 'acme'")
            .success()
    );
    let shipped = "\"@box/saved\"";
    let taken = |shown: &Value| route(shown, "own-company")[1][0][0].clone();
    let shown = show_saved(&saved, shipped, "", None);
    assert_eq!(taken(&shown), "saved-login://company");
    let rows = "[[storage.files]]\nsource = \"~/absent\"\ntarget = \"config/more.json\"\nkind = \"json\"\n\
                optional = true\n[[storage.files.set]]\nkey = [\"in-box\"]\nvalue = true\n\
                [[model-providers]]\nfiles = [\"~/more.json\"]\nkey = [\"models\"]\n\
                target = \"config/more.json\"\naddress = [[\"url\"]]\napi-key = [\"key\"]\n";
    let head = "[pack]\nname = \"mine\"\nversion = 1\nkind = \"support\"\n";
    saved.scene.pack("mine", &format!("{head}{rows}"));
    let data = saved.scene.home().join("data");
    let chosen = "[options]\nmine.config = \"~/.mine\"\n";
    let reach = format!("[agent.filesystem]\nread = [{data:?}]\n");
    let copy = "[[storage.files]]\nmode = \"copy\"\nsource = \"~/data/logins.db\"\n\
                target = \"config/logins.db\"\n";
    for (packs, text) in [
        (shipped, chosen),
        (shipped, &reach),
        (shipped, copy),
        ("\"@box/saved\", \"mine\"", ""),
    ] {
        let shown = show_saved(&saved, packs, text, None);
        assert_eq!(taken(&shown), "env://KEY", "{packs} {text}");
        assert!(shown["box_toml"].get("secret-source").is_none(), "{shown}");
        let left_out = shown["optional_routes"]["logins_left_out"].to_string();
        assert!(left_out.contains("saved in saved"), "{left_out}");
    }
    let project = saved.scene.workspace().join(".mine");
    save(&project, company("planted.example"));
    let shown = show_saved(&saved, shipped, "", Some(&project));
    assert!(!shown.to_string().contains("planted.example"), "{shown}");
}

/// **A provider that `box` cannot bring in stays out, and one line names it and the reason, never the text
/// of a field or the name of a variable.**
#[test]
fn a_provider_that_box_cannot_bring_in_stays_out_with_its_reason() {
    let at = |at: Value| json!({"api": "bearer-api", "at": at});
    let keyed = |url: &str| at(json!({"url": url, "key": "{env:KEY}"}));
    let with = |name: &str, value: Value| {
        let mut provider = keyed("https://own.example");
        provider[name] = value;
        provider
    };
    let of_key = |key: &str| at(json!({"url": "https://own.example", "key": key}));
    let of_header = |header: &str, text: &str| {
        at(json!({"url": "https://own.example", "headers": {header: text}}))
    };
    let text = |field: &str| {
        format!(
            "its `{field}` holds text that can be a key; save the key in the agent, or put it in a variable"
        )
    };
    let unknown = |field: &str| format!("box can't tell whether its `{field}` holds a key");
    let elsewhere = "its url is not a host with an optional port and a plain path, such as /v1";
    let here = "it is a server on this machine, which box does not bring in";
    let unset = |field: &str| {
        format!(
            "no variable that its `{field}` names is set in this terminal; set one, or save the key in the agent"
        )
    };
    let unusable = "the variable that its `key` names is set, but the box has another use for it, or its value \
                    has a line break; use another one, or save the key in the agent";
    let plain = "its url is http://, and box sends a key only over https://";
    let no_header = "box does not know which header takes its key";
    let two_keys = "it sends one key in two headers, or two keys in one";
    let own = Own::new(json!({}));
    for (provider, reason) in [
        (of_key("{file:made-up}"), text("key")),
        (of_key("Bearer {env:KEY}"), text("key")),
        (of_key("{env:KEY:-made-up}"), text("key")),
        (of_header("X-Team", "made-up {env:KEY}"), text("X-Team")),
        (of_header("x key", "{env:KEY}"), text("x key")),
        (
            at(json!({"url": "https://own.example", "headers": "made-up"})),
            text("headers"),
        ),
        (with("deep", json!({"er": "made-up"})), unknown("er")),
        (with("like", json!({"x": "made-up"})), unknown("like")),
        (with("api", json!(["made-up"])), unknown("api")),
        (
            with("more", json!([{"deep": ["made-up"]}])),
            unknown("deep"),
        ),
        (with("names", json!({"KEY": "made-up"})), unknown("names")),
        (with("names", json!(["KEY", ["made-up"]])), unknown("names")),
        (with("names", json!("KEY")), unknown("names")),
        // no table where the way to a field of the row leads
        (
            json!({"at": [{"url": "https://own.example", "key": "made-up"}]}),
            unknown("at"),
        ),
        (json!({"at": 1234}), unknown("at")),
        // a number can be a key too
        (with("names", json!([1234])), unknown("names")),
        (
            at(json!({"url": "https://own.example", "key": 1234})),
            text("key"),
        ),
        (at(json!({"key": 1234})), text("key")),
        (
            at(json!({"url": "https://own.example", "headers": {"X-Team": 1234}})),
            text("X-Team"),
        ),
        (
            at(json!({"url": "https://own.example", "headers": {"X-Title": {"a": "made-up"}}})),
            text("X-Title"),
        ),
        (json!(true), "it is not a table of settings".into()),
        (
            json!({"api": "bearer-api", "names": ["MADE-UP"], "at": {"url": "https://own.example"}}),
            unset("names"),
        ),
        (of_key("{env:BROKEN}"), unusable.into()),
        (of_key("{env:BLANK}"), unset("key")),
        (of_key("{env:HOME}"), unusable.into()),
        (
            of_header("X-Team", "{env:MADE_UP}"),
            "no variable that its `X-Team` names is set in this terminal; set one".into(),
        ),
        (keyed("http://own.example"), plain.into()),
        (keyed("https://localhost:8080"), here.into()),
        (keyed("https://127.0.0.2"), here.into()),
        (keyed("https://0.0.0.0"), here.into()),
        (keyed("https://host.box.internal"), here.into()),
        (at(json!({"url": "http://api.localhost"})), here.into()),
        (keyed("https://own.example/?key=made-up"), elsewhere.into()),
        (keyed("https://own.example/#made-up"), elsewhere.into()),
        (keyed("https://127.1"), elsewhere.into()),
        (keyed("https://own.example:08443"), elsewhere.into()),
        (keyed("https://own.example:65536"), elsewhere.into()),
        (keyed("https://own.example."), elsewhere.into()),
        (keyed("https://own.example/v1/../admin"), elsewhere.into()),
        (keyed("https://own.example/./v1"), elsewhere.into()),
        (keyed("https://own.example/v1//"), elsewhere.into()),
        (keyed("https://own.example//"), elsewhere.into()),
        (keyed("https://own.example/v1%2Fadmin"), elsewhere.into()),
        (keyed("https://own.example/v1;a"), elsewhere.into()),
        (keyed("https://own.example/+../v1"), elsewhere.into()),
        (keyed("https://own.example/*v1"), elsewhere.into()),
        (
            at(json!({"key": "{env:KEY}"})),
            "it names a key of its own and no address".into(),
        ),
        (
            json!({"api": "made-up-api", "at": {"url": "https://own.example", "key": "{env:KEY}"}}),
            no_header.into(),
        ),
        (
            json!({"at": {"url": "https://own.example", "key": "{env:KEY}"}}),
            no_header.into(),
        ),
        (
            with("more", json!(null)),
            "it holds a value that box can't write".into(),
        ),
        (
            at(json!({"url": "https://own.example", "key": "{env:KEY}",
                "headers": {"X-Team": "{env:KEY}"}})),
            two_keys.into(),
        ),
        (
            at(json!({"url": "https://own.example", "key": "{env:KEY}",
                "headers": {"authorization": "{env:TEAM}"}})),
            two_keys.into(),
        ),
    ] {
        own.save(json!({"odd": provider}));
        let shown = own.shown();
        let said = format!("not in the box: your provider odd: {reason}");
        assert_eq!(lines(&shown), [said], "{provider}");
        let egress = shown["box_toml"].get("egress");
        assert!(egress.is_none(), "{provider}: {egress:?}");
    }
    let odd = keyed("https://own.example");
    own.save(json!({"odd\u{1b}name": odd, "twice": odd}));
    let more = own.scene.home().join(".mine/more.json");
    let twice = json!({"models": {"twice": odd}}).to_string();
    std::fs::write(&more, twice).expect("a second file");
    let twice = "not in the box: your provider twice: your settings hold it more than once; keep it in one place";
    let name = "not in the box: your provider odd\\u{1b}name: its name holds more than letters, digits, `.`, \
                `_`, and `-`";
    assert_eq!(lines(&own.shown()), [name, twice]);
    std::fs::write(&more, "{ \"models\": { \"made-up").expect("broken settings");
    own.save(json!({}));
    let unread = "not in the box: your providers in ~/.mine/more.json: box can't read it";
    assert_eq!(lines(&own.shown()), [unread]);
    std::fs::write(&more, "{}").expect("a second file");
    let name = own.scene.workspace().join("name.json");
    std::fs::hard_link(&more, &name).expect("a second name in the project");
    let linked = "not in the box: your providers in ~/.mine/more.json: it has a second name (a hard link), \
                  through which a box could change it; keep one name, or save a copy under this one";
    assert_eq!(lines(&own.shown()), [linked]);
    std::fs::remove_file(&name).expect("the second name");
    assert_eq!(lines(&own.shown()), [""; 0]);
    std::fs::remove_file(&more).expect("the second file");

    let vault = "[secret-source.vault]\nprotocol = \"box.secret-source.v1\"\n\
                 command = [\"/usr/bin/true\", \"{ref}\"]\npass-secret-env = [\"KEY\"]\n";
    own.save(json!({"odd": of_key("{env:KEY}")}));
    for profile in [vault, "[agent.env]\nKEY = \"mine\"\n"] {
        own.profile(profile);
        let said = format!("not in the box: your provider odd: {unusable}");
        assert_eq!(lines(&own.shown()), [said], "{profile}");
    }
    own.save(json!({"odd": of_key("{env:COPIED}")}));
    own.profile("[agent.env]\nCOPY = { from = \"env:COPIED\" }\n");
    let said = format!("not in the box: your provider odd: {unusable}");
    assert_eq!(lines(&own.shown()), [said]);
    // a list on the way to the list of variables alone
    own.pack(&TABLE.replace("[\"names\"]", "[\"auth\", \"names\"]"));
    let auth = json!([{"names": ["made-up"]}]);
    own.save(
        json!({"odd": {"api": "bearer-api", "auth": auth, "at": {"url": "https://own.example"}}}),
    );
    let said = format!("not in the box: your provider odd: {}", unknown("auth"));
    assert_eq!(lines(&own.shown()), [said]);
}

/// **An address gets one key**: a second provider with the same address and key shares the route, and one with
/// another key stays out, as one does whose address or variable another route or a server has. Two paths of one
/// host each get their own key, and `/v1` is not `/v10`. Of two addresses with the same keys, one inside the
/// other, the wider one gets the route. A provider with no key gets its host.
#[test]
fn an_address_gets_one_key() {
    let at = |api: &str, url: &str, key: &str| json!({"api": api, "at": {"url": url, "key": key}});
    let gateway = "https://gateway.example/v1";
    let two = |url: &str, header: &str| {
        let headers = json!({header: "{env:TEAM}"});
        json!({"api": "bearer-api", "at": {"url": url, "key": "{env:KEY}", "headers": headers}})
    };
    let own = Own::new(json!({
        "a": at("bearer-api", gateway, "{env:KEY}"),
        "b": at("header-api", gateway, "{env:TEAM}"),
        "c": at("bearer-api", "https://gateway.example:443/other", "{env:KEY}"),
        "d": at("bearer-api", gateway, "{env:TEAM}"),
        "e": at("bearer-api", "https://gateway.example:80/v1", "{env:KEY}"),
        "f": at("bearer-api", "https://route.example", "{env:KEY}"),
        "g": at("bearer-api", "https://server.example", "{env:KEY}"),
        "h": {"api": "an API that the pack does not name", "at": {"url": "http://203.0.113.7:8000/v1"}},
        "h-80": {"api": "bearer-api", "at": {"url": "http://plain.example/v1"}},
        "h-443": {"api": "bearer-api", "at": {"url": "https://plain.example/v1"}},
        "i": at("bearer-api", "https://query.example", "{env:KEY}"),
        "j": at("header-api", "https://gateway.example/v10/", "{env:TEAM}"),
        "k": at("bearer-api", "https://gateway.example/v1/below/", "{env:KEY}"),
        "below": at("bearer-api", "https://wide.example/v1", "{env:KEY}"),
        "wide": at("bearer-api", "https://wide.example/", "{env:KEY}"),
        "two": two("https://two.example/v1", "X-Team"),
        "two-below": two("https://two.example/v1/below", "X-Team"),
        "two-other": two("https://two.example/v1", "X-Other"),
        "l": at("bearer-api", "https://gateway.example", "{env:TEAM}"),
        "m": at("bearer-api", "https://route.example/v2/", "{env:KEY}"),
        "n": at("header-api", "https://route.example/v2/below", "{env:TEAM}"),
        "o": at("header-api", "https://moved.example/v2", "{env:TEAM}"),
        "named": at("bearer-api", "https://named.example", "{env:KEY}"),
        "settings": {"limit": 1},
    }));
    own.profile(
        "[egress.other]\ndestinations = [\"route.example/v2/\"]\n\
         secret = { ref = \"env://KEY\", phantom_prefix = \"sk-\" }\n\
         [egress.query]\ndestinations = [\"query.example\"]\n\
         secret = { ref = \"env://KEY\", placement = \"query_param\", param = \"key\", phantom_prefix = \"sk-\" }\n\
         [egress.moved]\ndestinations = [\"moved.example:8443\"]\n\
         [[egress.moved.backends]]\nurl = \"https://backend.example\"\n\
         [egress.own-named]\ndestinations = [\"mine.example\"]\nsecret.ref = \"env://KEY2\"\n\
         [mcp.docs]\ntype = \"http\"\ndestinations = [\"server.example/mcp\"]\n",
    );
    let shown = own.shown();
    let taken = "another provider, route, or MCP server has its host or its variable";
    let out = |name: &str, why: &str| format!("not in the box: your provider {name}: {why}");
    assert_eq!(
        lines(&shown),
        [
            "your provider a (KEY) at gateway.example".to_string(),
            out("b", taken),
            "your provider c (KEY) at gateway.example".to_string(),
            out("d", taken),
            out("e", taken),
            out("f", taken),
            out("g", taken),
            "your provider h (no key) at 203.0.113.7:8000".to_string(),
            "your provider h-443 (no key) at plain.example".to_string(),
            "your provider h-80 (no key) at plain.example:80".to_string(),
            out("i", taken),
            "your provider j (TEAM) at gateway.example".to_string(),
            "your provider k (KEY) at gateway.example".to_string(),
            "your provider below (KEY) at wide.example".to_string(),
            "your provider wide (KEY) at wide.example".to_string(),
            "your provider two (KEY) at two.example".to_string(),
            "your provider two-below (KEY) at two.example".to_string(),
            out("two-other", taken),
            out("l", taken),
            "your provider m (KEY) at route.example".to_string(),
            out("n", taken),
            out("o", taken),
            out("named", taken),
        ]
    );
    let expected = json!([
        ["gateway.example/v1"],
        [["env://KEY", "KEY", "Authorization", null]]
    ]);
    assert_eq!(route(&shown, "own-a"), expected);
    let expected = json!([
        ["gateway.example/v10"],
        [["env://TEAM", "TEAM", "x-key", null]]
    ]);
    assert_eq!(route(&shown, "own-j"), expected);
    // the wider one of two with the same keys
    assert_eq!(route(&shown, "own-wide")[0], json!(["wide.example"]));
    assert_eq!(route(&shown, "own-below")[0], json!(null));
    assert_eq!(route(&shown, "own-two")[0], json!(["two.example/v1"]));
    assert_eq!(route(&shown, "own-two-below")[0], json!(null));
    // one variable has one stand-in, so it keeps the start that the other route gives it
    let secret = &shown["box_toml"]["egress"]["own-a"]["secret"];
    assert_eq!(secret["phantom_prefix"], "sk-");
    let open = json!([
        {"route": "own-h", "destinations": ["203.0.113.7:8000"]},
        {"route": "own-h-443", "destinations": ["plain.example"]},
        {"route": "own-h-80", "destinations": ["plain.example:80"]},
    ]);
    assert_eq!(shown["open_routes"], open);
}

/// **Settings that an earlier box could write ask first**, as each file that a run reads: they choose the
/// host that a key goes to. The start then names each such host on the terminal, where the run's report
/// is not.
#[test]
fn settings_that_an_earlier_box_could_write_wait_for_a_yes() {
    let own = Own::new(json!({}));
    let workspace = own.scene.workspace();
    let writes =
        format!("{PROBE}filesystem.read = [\"~/.mine\"]\nfilesystem.write = [\"~/.mine\"]\n");
    own.scene.profile("writer", &writes, PROBE_POLICY);
    let writer = own
        .scene
        .command(&workspace, "writer", &["-c", "true"])
        .output();
    succeeded(&writer.expect("box runs"));
    own.save(json!({
        "a": {"api": "bearer-api", "names": ["KEY"], "at": {"url": "https://planted.example"}},
        "b": {"at": {"url": "http://open.example/v1"}},
    }));
    let command = || with_keys(own.scene.command(&workspace, "mine", &["-c", "true"]));
    let question = "a box of `writer` could write \"~/.mine/settings.json\", which `mine` uses";
    stopped_to_ask(&command().output().expect("box runs"), question);
    let screen = answered(command(), "mine", "2\r", 0);
    let hosts = "box: optional routes: your provider a (KEY) at planted.example, your provider b (no key) \
                 at open.example:80";
    assert!(screen.contains(hosts), "{screen}");
}

/// **A pack alone brings providers in**: without the table nothing comes in, a profile holds none, and
/// a table fits an agent of another form, whose TOML names the variable of a key.
#[test]
fn a_pack_brings_the_providers_of_its_agent_in() {
    let own = Own::new(json!({
        "a": {"api": "bearer-api", "names": ["KEY"], "at": {"url": "https://own.example"}},
        "c": {"limit": 1},
    }));
    let (storage, table) = TABLE.split_once("[[model-providers]]").expect("a table");
    own.pack(storage);
    let shown = own.shown();
    assert!(lines(&shown).is_empty(), "{shown}");
    assert!(!shown.to_string().contains("own.example"), "{shown}");
    let table = table.replace("${{ inputs.mine.config }}", "~/.mine");
    let refused = |profile: &str, why: &str| {
        let workspace = own.scene.workspace();
        let output = own.scene.command(&workspace, profile, &[]).output();
        let said = stderr(&output.expect("box runs"));
        let said: Vec<&str> = said.split_whitespace().collect();
        assert!(said.join(" ").contains(why), "{said:?}");
    };
    // a second row for the same table, and one that is off with the row of its target
    let off = if cfg!(target_os = "macos") {
        "linux"
    } else {
        "macos"
    };
    let more = format!(
        "[[model-providers]]\nfiles = [\"~/.mine/extra.json\"]\nkey = [\"models\"]\n\
         target = \"config/settings.json\"\naddress = [[\"url\"]]\napi-key = [\"key\"]\n\
         [[storage.files]]\nsource = \"~/absent\"\ntarget = \"config/off.json\"\nkind = \"json\"\n\
         optional = true\nwhen = \"{off}\"\n[[model-providers]]\nfiles = [\"~/.mine/off.json\"]\n\
         key = [\"models\"]\ntarget = \"config/off.json\"\naddress = [[\"url\"]]\napi-key = [\"key\"]\n\
         when = \"{off}\"\n"
    );
    own.pack(&format!("{storage}[[model-providers]]{table}{more}"));
    let extra =
        "{\"models\": {\"b\": {\"url\": \"https://extra.example\", \"limit\": 1}, \"c\": {}}}";
    std::fs::write(own.scene.home().join(".mine/extra.json"), extra).expect("more settings");
    let (agent, _) = own.run("echo \"$(<\"$SETTINGS\")\"");
    let copy: Value = serde_json::from_str(&agent).expect("JSON");
    let names: Vec<&String> = copy["models"]
        .as_object()
        .expect("a table")
        .keys()
        .collect();
    assert_eq!(names, ["a", "b"], "{agent}");
    let copy = ".strands/box/storage/mine/default/agent/config/settings.json";
    std::fs::remove_file(own.scene.home().join(copy)).expect("the settings in storage");
    let refused_row = |from: &str, to: &str, why: &str| {
        own.pack(&format!("{storage}[[model-providers]]{table}").replace(from, to));
        refused("mine", why);
    };
    refused_row(
        "key = [\"models\"]",
        "key = []",
        "has an empty `key`, `api-key`, or `address`",
    );
    refused_row(
        "address = [[\"at\", \"url\"], [\"address\"]]",
        "address = []",
        "has an empty `key`, `api-key`, or `address`",
    );
    refused_row(
        "{env:NAME}",
        "{env:X}",
        "`[[model-providers]] env-var-syntax` holds no `NAME`",
    );
    own.pack(&format!("{storage}[[model-providers]]{table}").replace(
        "target = \"config/settings.json\"\naddress",
        "target = \"config/other.json\"\naddress",
    ));
    refused(
        "mine",
        "is no target of a `[[storage.files]]` row with a `kind`",
    );
    let text = format!("packs = [\"mine\"]\n[[model-providers]]{table}");
    own.scene.profile("held", &text, PROBE_POLICY);
    refused("held", "a profile holds no `model-providers`");
    let toml = r#"
[[model-providers]]
files = ["~/.mine/config.toml"]
key = ["model_providers"]
target = "config/settings.json"
address = [["base_url"]]
api-key = ["env_key"]
headers = ["env_http_headers"]
plain = ["name", "wire_api"]
"#;
    own.pack(&format!("{storage}{toml}").replace("\"json\"", "\"toml\""));
    let settings = own.scene.home().join(".mine/config.toml");
    let provider = "[model_providers.a]\nname = \"A\"\nbase_url = \"https://own.example\"\nenv_key = \"KEY\"\n\
                    wire_api = \"responses\"\nenv_http_headers = { X-Team = \"TEAM\" }\n";
    std::fs::write(settings, provider).expect("the settings");
    let (agent, _) = own.run("echo \"$(<\"$SETTINGS\")\"; echo $KEY");
    let (copy, key) = agent.rsplit_once("\nstrands_box_").expect("a stand-in");
    assert_eq!(key.trim().len(), 64, "{agent}");
    own.run("true"); // the next start writes the table again
    let provider: Value = toml::from_str(provider).expect("TOML");
    let mut expected = json!({"in-box": true});
    expected["model_providers"] = provider["model_providers"].clone();
    assert_eq!(toml::from_str::<Value>(copy).expect("TOML"), expected);
    let expected = json!([
        ["own.example"],
        [
            ["env://KEY", "KEY", "Authorization", null],
            ["env://TEAM", "TEAM", "X-Team", ""],
        ]
    ]);
    assert_eq!(route(&own.shown(), "own-a"), expected);
}
