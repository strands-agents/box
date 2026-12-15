use crate::support::*;

/// One shipped agent pack, and how to start a trial of it.
type AgentTrial = (&'static str, fn(&FakeHost) -> Trial);

/// **Every shipped agent reads the system library folders on Linux, and none does on macOS.** A
/// runtime that loads a system library its program does not declare, such as Kiro CLI's node with
/// `libstdc++.so.6`, otherwise does not start on Linux.
#[test]
fn every_agent_reads_the_system_library_folders_on_linux_only() {
    let host = FakeHost::new();
    let folders = ["/lib", "/usr/lib", "/lib64", "/usr/lib64"];
    let agents: [AgentTrial; 4] = [
        ("claude", |host| host.trial().with("claude").with("bedrock")),
        ("codex", |host| {
            host.trial().with("codex").with("bedrock-mantle")
        }),
        ("kiro", |host| {
            host.trial().with("kiro").option("kiro.sign-in", "api-key")
        }),
        ("pi", |host| host.trial().with("pi").with("bedrock")),
    ];
    for (agent, trial) in agents {
        for os in ["linux", "macos"] {
            let generated = trial(&host).os(os).generate().expect("a configuration");
            let file: toml::Value = toml::from_str(generated.box_toml()).expect("TOML");
            let read = string_list(file["agent"]["filesystem"].get("read"));
            // The box resolves links, so on a host where /lib links to usr/lib the two are one entry.
            for folder in folders {
                let Ok(resolved) = std::fs::canonicalize(folder) else {
                    continue;
                };
                let resolved = resolved.display().to_string();
                assert_eq!(
                    read.contains(&resolved),
                    os == "linux",
                    "{agent} on {os}, {folder}: {read:?}"
                );
            }
        }
    }
}
