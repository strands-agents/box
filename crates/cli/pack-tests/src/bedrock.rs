//! The `@box/bedrock` and `@box/bedrock-mantle` packs: how the box signs in to Bedrock.

use crate::support::*;

/// Each agent and the Bedrock pack it uses, and the host that pack routes.
const AGENTS: [(&str, &str, &str); 3] = [
    (
        "claude",
        "bedrock",
        "bedrock-runtime.us-west-2.amazonaws.com",
    ),
    (
        "codex",
        "bedrock",
        "bedrock-runtime.us-west-2.amazonaws.com",
    ),
    (
        "codex",
        "bedrock-mantle",
        "bedrock-mantle.us-west-2.api.aws",
    ),
];

#[test]
fn the_next_steps_ask_for_a_key_only_when_the_profile_picks_one() {
    let host = FakeHost::new();
    for (agent, pack, endpoint) in AGENTS {
        let steps = |auth: Option<&str>| {
            let mut profile = host.profile().with(agent).with(pack).force(true);
            if agent == "codex" && pack == "bedrock" {
                profile = profile.option("codex.host", "amazon-bedrock-runtime");
            }
            if let Some(auth) = auth {
                profile = profile.option("bedrock.sign-in", auth);
            }
            profile.create().expect("a profile").next_steps(false)
        };
        let signed = steps(None);
        assert!(!signed.contains("AWS_BEARER_TOKEN_BEDROCK"), "{signed}");
        assert!(
            signed.contains("The bedrock route signs with your default AWS identity."),
            "{signed}"
        );
        let keyed = steps(Some("api-key"));
        assert!(
            keyed.contains(&format!(
                "Put the key for {endpoint} in AWS_BEARER_TOKEN_BEDROCK."
            )),
            "{keyed}"
        );
    }
}

#[test]
fn a_new_bedrock_profile_saves_its_sign_in_so_a_later_default_does_not_move_it() {
    let host = FakeHost::new();
    for (agent, pack, _) in AGENTS {
        let mut profile = host.profile().with(agent).with(pack).force(true);
        if agent == "codex" && pack == "bedrock" {
            profile = profile.option("codex.host", "amazon-bedrock-runtime");
        }
        let created = profile
            .policy("open")
            .answer(None)
            .expect("answers without a terminal")
            .create()
            .expect("a profile");
        let file: toml::Table = toml::from_str(created.text()).expect("TOML");
        assert!(
            file["options"]["bedrock"]
                .get("sign-in")
                .and_then(toml::Value::as_str)
                .is_some(),
            "{agent} {pack}: {}",
            created.text()
        );
    }
}
