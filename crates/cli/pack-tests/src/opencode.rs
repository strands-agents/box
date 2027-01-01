use crate::support::*;

/// **A prompt reaches OpenCode's own free models only when the profile turns them on**: OpenCode can
/// send an early prompt to one of them although the user's settings name another model.
#[test]
fn opencodes_free_models_are_off_until_the_profile_turns_them_on() {
    let host = FakeHost::new();
    binary(&host.brew().join("bin/opencode"));
    let trial = || host.trial().with("opencode");
    for (trial, on) in [
        (trial(), false),
        (trial().option("opencode.free-models", "true"), true),
    ] {
        let generated = trial.generate().expect("a configuration");
        let file = box_toml(&generated);
        let off = file["agent"]["env"].get("OPENCODE_DISABLE_FREE_MODELS");
        assert_eq!(off.is_none(), on, "{}", generated.box_toml());
        assert_eq!(
            generated.policy().contains("\"opencode.ai\""),
            on,
            "{}",
            generated.policy()
        );
    }
}
