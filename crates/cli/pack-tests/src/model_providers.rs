//! The provider packs with `optional` routes: `@box/model-providers`, and `@box/anthropic`,
//! `@box/bedrock`, and `@box/openai` with `<provider>.optional`.

use std::collections::{BTreeMap, BTreeSet};

use crate::support::*;

/// A profile `pi` with the provider `packs` and `options`.
fn profile(packs: &[&str], options: &[(&str, &str)]) -> FakeHost {
    let host = FakeHost::new();
    let profile = host.profile().with("pi").policy("@box/scoped");
    let profile = packs.iter().fold(profile, |one, pack| one.with(*pack));
    let profile = options
        .iter()
        .fold(profile, |one, (name, value)| one.option(*name, *value));
    let profile = profile.create().expect("a profile");
    profile.write(false).expect("a write");
    host
}

/// The routes to model hosts that Box Core takes when the terminal holds `variables`.
fn routes(host: &FakeHost, variables: &[&str]) -> Vec<String> {
    let variables: Vec<_> = variables.iter().map(|one| (*one, "a-test-value")).collect();
    let launcher = host.launcher().environment(&variables);
    let preview = launcher.preview("pi", &host.project()).expect("a box");
    let file: toml::Table = toml::from_str(&preview.box_toml).expect("a box.toml");
    let egress = file.get("egress").and_then(toml::Value::as_table);
    let names = egress.into_iter().flat_map(toml::Table::keys);
    names.cloned().collect()
}

/// **Each provider whose key your terminal holds comes into the box, and the rest stay out.** Without the
/// option, a provider pack keeps its route, as for Codex.
#[test]
fn a_box_routes_each_provider_pack_whose_key_the_host_holds() {
    const PACKS: [&str; 3] = ["bedrock", "anthropic", "openai"];
    let optional = PACKS.map(|pack| format!("{pack}.optional"));
    let mut options: Vec<(&str, &str)> =
        optional.iter().map(|one| (one.as_str(), "true")).collect();
    let host = profile(&PACKS, &options);
    assert!(routes(&host, &[]).is_empty());
    assert_eq!(routes(&host, &["ANTHROPIC_API_KEY"]), ["anthropic"]);
    assert_eq!(
        routes(&host, &["AWS_PROFILE", "OPENAI_API_KEY"]),
        ["bedrock", "openai"]
    );
    options.push(("bedrock.sign-in", "api-key"));
    let host = profile(&PACKS, &options);
    assert!(routes(&host, &["AWS_PROFILE"]).is_empty());
    assert_eq!(
        routes(&host, &["AWS_BEARER_TOKEN_BEDROCK"]),
        ["bedrock-api-key"]
    );
    let host = profile(&PACKS, &[]);
    assert_eq!(routes(&host, &[]), ["anthropic", "bedrock", "openai"]);
}

/// The routes of `@box/model-providers`.
fn shipped() -> toml::Table {
    let pack = resources().join("packs/model-providers/pack.toml");
    let pack = std::fs::read_to_string(pack).expect("the pack");
    let mut pack: toml::Table = toml::from_str(&pack).expect("a TOML file");
    let egress = pack.remove("egress").expect("the routes");
    egress.try_into().expect("a table")
}

/// The variable that holds the key of `route`.
fn variable(route: &toml::Value) -> &str {
    let reference = route["secret"]["ref"].as_str().expect("a reference");
    reference.strip_prefix("env://").expect("a variable")
}

/// **Box Core takes the shipped routes all at once**, though two of them can share a host or a variable, and
/// each host has a route. A route of your own for one of their hosts replaces the shipped one.
#[test]
fn a_box_routes_each_shipped_model_provider_whose_key_the_host_holds() {
    let host = profile(&["model-providers"], &[]);
    let shipped = shipped();
    let every: BTreeSet<&str> = shipped.values().map(variable).collect();
    let taken = routes(&host, &every.into_iter().collect::<Vec<_>>());
    let hosts = |names: &mut dyn Iterator<Item = &String>| -> BTreeSet<String> {
        names
            .flat_map(|name| string_list(shipped[name].get("destinations")))
            .collect()
    };
    assert_eq!(hosts(&mut taken.iter()), hosts(&mut shipped.keys()));
    assert_eq!(routes(&host, &["GROQ_API_KEY"]), ["groq"]);
    let profile = host.home().join(".strands/box/profiles/pi/profile.toml");
    let text = std::fs::read_to_string(&profile).expect("the profile");
    let mine = "[egress.mine]\ndestinations = [\"api.groq.com\"]\nsecret.ref = \"env://MY_KEY\"\n";
    write(&profile, &format!("{text}\n{mine}"));
    assert_eq!(routes(&host, &["GROQ_API_KEY", "MY_KEY"]), ["mine"]);
}

/// **No provider of the shipped pack gets another company's key**: the pack takes no variable of a
/// provider with its own pack, and one variable goes to one company's domain.
#[test]
fn each_shipped_model_provider_gets_its_own_key_at_its_own_host() {
    let shipped = shipped();
    let mut domains: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for route in shipped.values() {
        for destination in string_list(route.get("destinations")) {
            let host = destination.split('/').next().unwrap_or_default();
            let mut labels: Vec<&str> = host.rsplitn(3, '.').take(2).collect();
            labels.reverse();
            let domains = domains.entry(variable(route)).or_default();
            domains.insert(labels.join("."));
        }
    }
    for own_pack in [
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "AWS_BEARER_TOKEN_BEDROCK",
    ] {
        assert!(!domains.contains_key(own_pack), "{own_pack}");
    }
    let several = domains.iter().filter(|(_, domains)| domains.len() > 1);
    let several = several.map(|(variable, domains)| {
        let domains: Vec<&str> = domains.iter().map(String::as_str).collect();
        format!("{variable}: {}", domains.join(", "))
    });
    assert_eq!(
        several.collect::<Vec<_>>(),
        // One company with two domains, most of them one for China and one for elsewhere
        [
            "ALIBABA_TOKEN_PLAN_API_KEY: qianwenaiapi.com, qwencloudapi.com",
            "COHERE_API_KEY: cohere.ai, cohere.com",
            "KIMI_API_KEY: kimi.ai, kimi.com",
            "MINIMAX_API_KEY: minimax.cn, minimax.io",
            "MOONSHOT_API_KEY: moonshot.ai, moonshot.cn",
            "STEPFUN_API_KEY: stepfun.ai, stepfun.com",
            "TENCENT_TOKEN_PLAN_API_KEY: tencentcloudmaas.com, tencentmaas.com",
            "ZHIPU_API_KEY: bigmodel.cn, z.ai",
        ]
    );
}
