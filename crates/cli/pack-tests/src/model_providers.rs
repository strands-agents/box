//! The provider packs with `optional` routes: `@box/model-providers`, and `@box/anthropic`,
//! `@box/bedrock`, and `@box/openai` with `<provider>.optional`.

use std::collections::{BTreeMap, BTreeSet};

use crate::support::*;

/// **Each provider whose key your machine holds comes into the box, and the rest stay out**, as
/// OpenCode on your machine offers each provider it finds a key for: a variable that holds more
/// than spaces, or for Bedrock one of the AWS variables that OpenCode checks. A profile in your AWS
/// files is no key, because OpenCode reads them only for the names in its sign-in form. Without the
/// option, a provider pack keeps its route, as for Codex. No route is `optional` in `box.toml`, so a
/// key that fails stops the box.
#[test]
fn a_box_routes_each_provider_pack_whose_key_the_host_holds() {
    const PROVIDERS: [&str; 4] = ["anthropic", "bedrock", "bedrock-api-key", "openai"];
    const OPTIONAL: [(&str, &str); 3] = [
        ("bedrock.optional", "true"),
        ("anthropic.optional", "true"),
        ("openai.optional", "true"),
    ];
    let host = FakeHost::new();
    let routes = |variables: &[(&str, &str)], options: &[(&str, &str)]| -> Vec<String> {
        let mut trial = host
            .trial()
            .with("pi")
            .with("bedrock")
            .with("anthropic")
            .with("openai");
        for (name, value) in options {
            trial = trial.option(*name, *value);
        }
        for (name, value) in variables {
            trial = trial.variable(name, *value);
        }
        let generated = trial.generate().expect("a configuration");
        let egress = box_toml(&generated)
            .get("egress")
            .and_then(toml::Value::as_table)
            .cloned()
            .unwrap_or_default();
        for (name, route) in &egress {
            for key in ["optional", "key-variables"] {
                assert!(route.get(key).is_none(), "{name}: {route}");
            }
        }
        egress
            .keys()
            .filter(|name| PROVIDERS.contains(&name.as_str()))
            .cloned()
            .collect()
    };
    let none = Vec::<String>::new();
    assert_eq!(routes(&[], &OPTIONAL), none);
    assert_eq!(
        routes(&[("OPENAI_API_KEY", "a-test-value")], &OPTIONAL),
        ["openai"]
    );
    assert_eq!(
        routes(&[("OPENAI_API_KEY", " ")], &OPTIONAL),
        none,
        "a key of only spaces is no key"
    );
    assert_eq!(
        routes(
            &[
                ("ANTHROPIC_API_KEY", "a-test-value"),
                ("AWS_PROFILE", "work")
            ],
            &OPTIONAL
        ),
        ["anthropic", "bedrock"]
    );
    for variable in [
        "AWS_PROFILE",
        "AWS_ACCESS_KEY_ID",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
        "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
        "AWS_CONTAINER_CREDENTIALS_FULL_URI",
    ] {
        assert_eq!(
            routes(&[(variable, "a-test-value")], &OPTIONAL),
            ["bedrock"],
            "{variable}"
        );
    }
    write(
        &host.home().join(".aws/config"),
        "[default]\nregion = us-west-2\n[profile dev]\nsso_session = corp\n",
    );
    write(&host.home().join(".aws/credentials"), "[work]\n");
    assert_eq!(
        routes(&[], &OPTIONAL),
        none,
        "a profile in the AWS files is no key"
    );
    let api_key = [
        OPTIONAL[0],
        OPTIONAL[1],
        OPTIONAL[2],
        ("bedrock.sign-in", "api-key"),
    ];
    assert_eq!(
        routes(&[("AWS_PROFILE", "work")], &api_key),
        none,
        "the API key sign-in takes only its token"
    );
    assert_eq!(
        routes(&[("AWS_BEARER_TOKEN_BEDROCK", "a-test-value")], &api_key),
        ["bedrock-api-key"]
    );
    assert_eq!(routes(&[], &[]), ["anthropic", "bedrock", "openai"]);
}

/// **A box takes a route for each of the shipped model providers whose key your machine holds, and
/// Box Core takes them all at once**, though two of them can share a host or a variable. A route of
/// your own for one of their hosts replaces the shipped one.
#[test]
fn a_box_routes_each_shipped_model_provider_whose_key_the_host_holds() {
    let host = FakeHost::new();
    let routes = |variables: &[(&str, &str)]| -> Vec<String> {
        let preview = host
            .launcher()
            .environment(variables)
            .preview("pi", &host.project())
            .expect("a configuration that Box Core takes");
        toml::from_str::<toml::Table>(&preview.box_toml)
            .expect("a box.toml")
            .get("egress")
            .and_then(toml::Value::as_table)
            .into_iter()
            .flat_map(toml::Table::keys)
            .cloned()
            .collect()
    };
    host.profile()
        .with("pi")
        .with("model-providers")
        .policy("@box/scoped")
        .create()
        .expect("a profile")
        .write(false)
        .expect("a write");
    assert_eq!(routes(&[]), Vec::<String>::new());
    assert_eq!(routes(&[("GROQ_API_KEY", "a-test-value")]), ["groq"]);
    let pack: toml::Table = toml::from_str(
        &std::fs::read_to_string(resources().join("packs/model-providers/pack.toml"))
            .expect("the pack"),
    )
    .expect("a TOML file");
    let shipped = pack["egress"].as_table().expect("the routes");
    let every: BTreeMap<&str, &str> = shipped
        .values()
        .map(|route| {
            let reference = route["secret"]["ref"].as_str().expect("a reference");
            let variable = reference.strip_prefix("env://").expect("a variable");
            (variable, "a-test-value")
        })
        .collect();
    let every: Vec<(&str, &str)> = every.into_iter().collect();
    let hosts = |names: &mut dyn Iterator<Item = &String>| -> BTreeSet<String> {
        names
            .flat_map(|name| string_list(shipped[name.as_str()].get("destinations")))
            .collect()
    };
    let taken = routes(&every);
    assert_eq!(
        hosts(&mut taken.iter()),
        hosts(&mut shipped.keys()),
        "a host with no route"
    );
    let profile = host.home().join(".strands/box/profiles/pi/profile.toml");
    let mut text = std::fs::read_to_string(&profile).expect("the profile");
    text.push_str(
        "\n[egress.mine]\ndestinations = [\"api.groq.com\"]\nsecret.ref = \"env://MY_KEY\"\n",
    );
    write(&profile, &text);
    assert_eq!(
        routes(&[("GROQ_API_KEY", "a-test-value"), ("MY_KEY", "a-test-value")]),
        ["mine"]
    );
}

/// **No provider of the shipped pack gets another company's key**: the pack takes no variable of a
/// provider with its own pack, and one variable goes to one company's domain. The widely used
/// providers' keys go where their API documentation says, in the header that it names.
#[test]
fn each_shipped_model_provider_gets_its_own_key_at_its_own_host() {
    let pack: toml::Table = toml::from_str(
        &std::fs::read_to_string(resources().join("packs/model-providers/pack.toml"))
            .expect("the pack"),
    )
    .expect("a TOML file");
    let mut domains: BTreeMap<&str, BTreeSet<String>> = BTreeMap::new();
    for route in pack["egress"].as_table().expect("the routes").values() {
        let reference = route["secret"]["ref"].as_str().expect("a reference");
        let variable = reference.strip_prefix("env://").expect("a variable");
        for destination in string_list(route.get("destinations")) {
            let host = destination.split('/').next().unwrap_or_default();
            let labels: Vec<&str> = host.rsplitn(3, '.').take(2).collect();
            let domain = labels.into_iter().rev().collect::<Vec<_>>().join(".");
            domains.entry(variable).or_default().insert(domain);
        }
    }
    for own_pack in [
        "ANTHROPIC_API_KEY",
        "OPENAI_API_KEY",
        "AWS_BEARER_TOKEN_BEDROCK",
    ] {
        assert!(!domains.contains_key(own_pack), "{own_pack}");
    }
    let several: Vec<&str> = domains
        .iter()
        .filter(|(_, domains)| domains.len() > 1)
        .map(|(variable, _)| *variable)
        .collect();
    assert_eq!(
        several,
        // One company with two domains, most of them one for China and one for elsewhere
        [
            "ALIBABA_TOKEN_PLAN_API_KEY",
            "COHERE_API_KEY",
            "KIMI_API_KEY",
            "MINIMAX_API_KEY",
            "MOONSHOT_API_KEY",
            "STEPFUN_API_KEY",
            "TENCENT_TOKEN_PLAN_API_KEY",
            "ZHIPU_API_KEY",
        ]
    );
    for (route, variable, hosts, header) in [
        (
            "openrouter",
            "OPENROUTER_API_KEY",
            &["openrouter.ai"][..],
            None,
        ),
        ("groq", "GROQ_API_KEY", &["api.groq.com"], None),
        ("deepseek", "DEEPSEEK_API_KEY", &["api.deepseek.com"], None),
        ("mistral", "MISTRAL_API_KEY", &["api.mistral.ai"], None),
        ("xai", "XAI_API_KEY", &["api.x.ai"], None),
        ("cerebras", "CEREBRAS_API_KEY", &["api.cerebras.ai"], None),
        (
            "togetherai",
            "TOGETHER_API_KEY",
            &["api.together.xyz"],
            None,
        ),
        ("huggingface", "HF_TOKEN", &["router.huggingface.co"], None),
        (
            "google-3",
            "GEMINI_API_KEY",
            &["generativelanguage.googleapis.com"],
            Some("x-goog-api-key"),
        ),
        (
            "opencode-messages",
            "OPENCODE_API_KEY",
            &["opencode.ai/inference/anthropic/v1"],
            Some("x-api-key"),
        ),
    ] {
        let route = &pack["egress"][route];
        assert_eq!(string_list(route.get("destinations")), hosts);
        let secret = &route["secret"];
        assert_eq!(
            secret["ref"].as_str(),
            Some(format!("env://{variable}").as_str())
        );
        assert_eq!(
            secret.get("header").and_then(toml::Value::as_str),
            header,
            "{variable}"
        );
    }
}
