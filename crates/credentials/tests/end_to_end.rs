//! End-to-end vault flow through the **public API only**.
//!
//! Unlike the per-module `#[cfg(test)]` unit tests (which can reach private internals), this file is a
//! separate crate: it can touch only what `credentials` re-exports. That makes it the file that proves
//! the *bounded* surface is sufficient — it drives the real seam `egress-proxy` uses, and it can no
//! longer reach a plaintext secret at all, because there is no public method that vends
//! one. Every assertion about a secret here is therefore made through
//! [`Vault::attach_for`] or [`Vault::redact_leaks`], which is exactly how the proxy
//! sees it.
//!
//! It exercises the in-process sources (`env://`, `file://`) through the real [`Backend::local`], so it
//! needs no network, no `op` CLI, and no AWS credentials — it is hermetic and runs on any host. The
//! subprocess-backed `op://` source and the AWS provider chain cannot run hermetically; their
//! parse/spawn/redaction behaviour is proven by their own in-crate unit tests.

use std::io::Write;

use credentials::{
    Backend, Destination, DestinationPattern, InjectMode, Locator, Outbound, PhantomCheck,
    RouteSpec, Vault, VaultConfig,
};

fn header(format: &str) -> InjectMode {
    InjectMode::header(format.to_string(), None).unwrap()
}

fn dest<'a>(host: &'a str, port: u16, path: &'a str) -> Destination<'a> {
    Destination { host, port, path }
}

/// An outbound request presenting `phantom` in an `Authorization: Bearer …` header.
fn bearer_request<'a>(
    destination: Destination<'a>,
    headers: &'a [(String, String)],
    url: &'a str,
) -> Outbound<'a> {
    Outbound {
        destination,
        method: "GET",
        url,
        query: "",
        headers,
        body: b"",
    }
}

fn bearer_headers(phantom: &str) -> Vec<(String, String)> {
    vec![("Authorization".to_string(), format!("Bearer {phantom}"))]
}

/// The single secret an [`Attachment`](credentials::Attachment) attaches to `Authorization`.
///
/// The test's only window onto a resolved secret: the vault vends edits,
/// never plaintext, so a test asserts what would reach the wire rather than what the vault holds.
fn attached_authorization(store: &Vault, req: Outbound<'_>) -> String {
    let attachment = store
        .attach_for(req)
        .expect("the phantom matches its binding")
        .expect("a credential is bound for this destination");
    attachment
        .set_headers()
        .find(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
        .map(|(_, value)| value.to_string())
        .expect("an opaque header route sets Authorization")
}

/// Set `name` to `value` for the duration of the test.
fn set_var(name: &str, value: &str) {
    // SAFETY: every caller uses a name scoped to its own test, so no other test reads or writes it.
    unsafe { std::env::set_var(name, value) };
}

fn clear_var(name: &str) {
    // SAFETY: as above.
    unsafe { std::env::remove_var(name) };
}

/// A box-owned route attaches the box's own credential unconditionally: no phantom is minted, the
/// workload presents none, and the real secret is attached at the inject location with no advisory.
#[test]
fn box_owned_route_attaches_the_real_secret_with_no_phantom() {
    set_var("E2E_BACKEND_TOKEN", "gw_real_token");
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::box_owned(
            DestinationPattern::parse("api.github.com").unwrap(),
            Locator::parse_uri("env://E2E_BACKEND_TOKEN").unwrap(),
            header("Bearer {}"),
        ),
    ))
    .expect("the box-owned route resolves");
    assert!(
        opened.phantoms().is_empty(),
        "a box-owned route mints no phantom"
    );
    let store = opened.into_vault();

    // The workload presents NO placeholder; the box attaches its own token anyway.
    let headers: Vec<(String, String)> = Vec::new();
    let attachment = store
        .attach_for(bearer_request(
            dest("api.github.com", 443, "/zen"),
            &headers,
            "https://api.github.com/zen",
        ))
        .expect("box-owned attaches without a phantom check")
        .expect("a credential is bound");
    assert_eq!(
        attachment
            .set_headers()
            .find(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
            .map(|(_, value)| value.to_string()),
        Some("Bearer gw_real_token".to_string()),
        "the real backend token is attached"
    );
    assert!(
        attachment.advisory_reason().is_none(),
        "a box-owned attach is not an advisory injection"
    );
    clear_var("E2E_BACKEND_TOKEN");
}

/// A strip-phantom route mints a placeholder (provisioned to the workload) and resolves no real
/// secret; on a request it strips the placeholder and attaches nothing.
#[test]
fn strip_phantom_route_mints_a_placeholder_and_attaches_nothing() {
    // No env var is set: a strip-phantom route resolves no real secret.
    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::strip_phantom(
            DestinationPattern::parse("api.github.com").unwrap(),
            header("Bearer {}"),
        ),
    ))
    .expect("a strip-phantom route opens with no secret to resolve");
    assert_eq!(
        opened.phantoms().len(),
        1,
        "a strip-phantom route mints a placeholder for the workload"
    );
    let store = opened.into_vault();

    // The workload presents the phantom; the box strips it and attaches nothing.
    let headers = bearer_headers("strands_box_deadbeef");
    let attachment = store
        .attach_for(bearer_request(
            dest("api.github.com", 443, "/zen"),
            &headers,
            "https://api.github.com/zen",
        ))
        .expect("strip-phantom attaches nothing")
        .expect("the route governs this destination");
    assert_eq!(
        attachment.set_headers().count(),
        0,
        "a strip-phantom route attaches no real credential"
    );
    assert!(
        attachment
            .strip_headers()
            .any(|name| name.eq_ignore_ascii_case("Authorization")),
        "the placeholder is stripped so it never rides upstream"
    );
}

/// The happy path: two `env://` routes open cleanly, and each destination attaches the real secret
/// pulled from the environment — the whole `route → open → attach_for` chain, through the public API
/// only, against the real `Backend::local` and its `env://` source.
#[test]
fn opens_env_routes_and_attaches_the_real_secret() {
    set_var("E2E_GITHUB_TOKEN", "ghp_real_github");
    set_var("E2E_STRIPE_KEY", "sk_live_real_stripe");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.github.com").unwrap(),
                Locator::parse_uri("env://E2E_GITHUB_TOKEN").unwrap(),
                header("Bearer {}"),
            ))
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.stripe.com").unwrap(),
                Locator::parse_uri("env://E2E_STRIPE_KEY").unwrap(),
                header("Bearer {}"),
            )),
    )
    .expect("both env routes resolve");

    assert!(
        opened.skipped().is_empty(),
        "both secrets are present, so nothing is skipped"
    );
    assert_eq!(opened.phantoms().len(), 2, "one phantom per opaque route");

    // Each phantom names its destination, so a supervisor knows which variable to seed.
    let github_phantom = opened
        .phantoms()
        .iter()
        .find(|p| p.destination() == &DestinationPattern::parse("api.github.com").unwrap())
        .expect("the github route minted a phantom")
        .token()
        .to_string();
    let stripe_phantom = opened
        .phantoms()
        .iter()
        .find(|p| p.destination() == &DestinationPattern::parse("api.stripe.com").unwrap())
        .expect("the stripe route minted a phantom")
        .token()
        .to_string();
    assert_ne!(
        github_phantom, stripe_phantom,
        "two secrets sharing one phantom would let either be swapped for the other"
    );

    let store = opened.into_vault();

    // Each destination attaches its own real secret — and only its own.
    let headers = bearer_headers(&github_phantom);
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.github.com", 443, "/user"),
                &headers,
                "https://api.github.com/user"
            )
        ),
        "Bearer ghp_real_github"
    );

    let headers = bearer_headers(&stripe_phantom);
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.stripe.com", 443, "/v1/charges"),
                &headers,
                "https://api.stripe.com/v1/charges"
            )
        ),
        "Bearer sk_live_real_stripe"
    );

    // A destination no route names has nothing bound: `Ok(None)`, not an error.
    let headers = bearer_headers(&github_phantom);
    assert!(
        store
            .attach_for(bearer_request(
                dest("api.openai.com", 443, "/v1"),
                &headers,
                "https://api.openai.com/v1"
            ))
            .expect("an unbound destination is not a failure")
            .is_none()
    );

    clear_var("E2E_GITHUB_TOKEN");
    clear_var("E2E_STRIPE_KEY");
}

/// One `env://` key that serves two hosts mints one phantom, and a strict check accepts it at both.
#[test]
fn one_credential_serves_two_hosts_under_one_phantom() {
    set_var("E2E_SHARED_KEY", "ksk_real_shared");
    let route = |host: &str| {
        RouteSpec::opaque(
            DestinationPattern::parse(host).unwrap(),
            Locator::parse_uri("env://E2E_SHARED_KEY").unwrap(),
            header("Bearer {}"),
        )
    };
    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(route("management.example.dev"))
            .route(route("runtime.example.dev")),
    )
    .expect("both routes resolve");

    let phantom = opened.phantoms()[0].token().to_string();
    assert_eq!(opened.phantoms()[1].token(), phantom);
    let store = opened.into_vault();

    let headers = bearer_headers(&phantom);
    for host in ["management.example.dev", "runtime.example.dev"] {
        let url = format!("https://{host}/");
        assert_eq!(
            attached_authorization(&store, bearer_request(dest(host, 443, "/"), &headers, &url)),
            "Bearer ksk_real_shared",
            "the one placeholder must be accepted at {host}"
        );
    }

    clear_var("E2E_SHARED_KEY");
}

/// A custom prefix mints an `sk-ant-` phantom, and the vault swaps it on a full-string match — the
/// prefix changes the minted literal, not the match.
#[test]
fn a_custom_prefix_route_mints_and_swaps() {
    set_var("E2E_ANTHROPIC_TOKEN", "sk-ant-realkey");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a").route(
            RouteSpec::opaque(
                DestinationPattern::parse("api.anthropic.com").unwrap(),
                Locator::parse_uri("env://E2E_ANTHROPIC_TOKEN").unwrap(),
                header("Bearer {}"),
            )
            .phantom_prefix("sk-ant-")
            .expect("an unreserved prefix is accepted"),
        ),
    )
    .expect("the route resolves");

    let phantom = opened.phantoms()[0].token().to_string();
    assert!(
        phantom.starts_with("sk-ant-"),
        "the minted phantom carries the custom prefix: {phantom}"
    );
    let store = opened.into_vault();

    let headers = bearer_headers(&phantom);
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.anthropic.com", 443, "/v1/messages"),
                &headers,
                "https://api.anthropic.com/v1/messages"
            )
        ),
        "Bearer sk-ant-realkey"
    );

    clear_var("E2E_ANTHROPIC_TOKEN");
}

/// A `file://` route resolves end-to-end through the real file source (trailing newline stripped),
/// proving the source axis is pluggable through the same public flow — no special casing per scheme.
#[test]
fn opens_a_file_route_and_strips_the_trailing_newline() {
    let dir = std::env::temp_dir().join(format!("credentials-e2e-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let path = dir.join("token");
    let mut file = std::fs::File::create(&path).expect("create secret file");
    // The trailing newline a shell redirect leaves behind must not become part of the secret.
    writeln!(file, "file_real_secret").expect("write secret");

    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::opaque(
            DestinationPattern::parse("api.internal.example").unwrap(),
            Locator::parse_uri(&format!("file://{}", path.display())).unwrap(),
            header("Bearer {}"),
        ),
    ))
    .expect("the file route resolves");

    let phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();
    let headers = bearer_headers(&phantom);
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.internal.example", 443, "/"),
                &headers,
                "https://api.internal.example/"
            )
        ),
        "Bearer file_real_secret",
        "the trailing newline must not survive into the attached value"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// The **soft-miss** path (come up degraded, not down): a route whose `env://` variable is absent is
/// reported as skipped while every present route still opens and attaches.
#[test]
fn a_missing_secret_skips_only_its_own_route() {
    set_var("E2E_PRESENT_TOKEN", "present_real_secret");
    clear_var("E2E_ABSENT_TOKEN");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.present.example").unwrap(),
                Locator::parse_uri("env://E2E_PRESENT_TOKEN").unwrap(),
                header("Bearer {}"),
            ))
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.absent.example").unwrap(),
                Locator::parse_uri("env://E2E_ABSENT_TOKEN").unwrap(),
                header("Bearer {}"),
            )),
    )
    .expect("an absent secret is soft: the vault still comes up");

    assert_eq!(opened.skipped().len(), 1, "exactly the absent route");
    let skipped = &opened.skipped()[0];
    assert_eq!(skipped.destination(), "api.absent.example");
    assert_eq!(skipped.code(), "secret_not_found");
    // The skip is loggable: the variable name is redacted at the diagnostic's constructor.
    let rendered = skipped.to_string();
    assert!(
        !rendered.contains("E2E_ABSENT_TOKEN"),
        "the reference body leaked into an operator-facing line: {rendered}"
    );

    // Only the present route minted a phantom, and it still attaches.
    assert_eq!(opened.phantoms().len(), 1);
    let phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();
    let headers = bearer_headers(&phantom);
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.present.example", 443, "/"),
                &headers,
                "https://api.present.example/"
            )
        ),
        "Bearer present_real_secret"
    );

    // The skipped destination has nothing bound — it is reachable and uncredentialed, which is exactly
    // what the diagnostic warned about.
    let headers = bearer_headers(&phantom);
    assert!(
        store
            .attach_for(bearer_request(
                dest("api.absent.example", 443, "/"),
                &headers,
                "https://api.absent.example/"
            ))
            .expect("no binding is not an error")
            .is_none()
    );

    clear_var("E2E_PRESENT_TOKEN");
}

/// `require_every_route` turns that same soft miss into a startup failure, naming the destination.
///
/// This is the stance both supervisors want and used to hand-roll: for a process launching one
/// workload, a skipped route means the destination stays reachable with no credential, so the request
/// goes out bare and the upstream's `401` reads like the boundary denying it.
#[test]
fn require_every_route_refuses_to_open_with_a_missing_secret() {
    clear_var("E2E_REQUIRED_ABSENT");

    let err = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.required.example").unwrap(),
                Locator::parse_uri("env://E2E_REQUIRED_ABSENT").unwrap(),
                header("Bearer {}"),
            ))
            .require_every_route(),
    )
    .expect_err("the caller required every route");

    let message = err.to_string();
    assert!(message.contains("api.required.example"), "got {message}");
    assert!(
        !message.contains("E2E_REQUIRED_ABSENT"),
        "the reference body must stay redacted even in a hard error: {message}"
    );
}

/// Tenant isolation is **structural**: a vault opened for tenant B has no binding for tenant
/// A's destination, even when both configs name the same host — proven end-to-end through the public
/// API, with no cross-store leakage.
#[test]
fn stores_are_isolated_by_tenant_instance() {
    set_var("E2E_TENANT_A_TOKEN", "tenant_a_secret");
    set_var("E2E_TENANT_B_TOKEN", "tenant_b_secret");

    let open_for = |tenant: &str, variable: &str, host: &str| {
        Vault::open(
            VaultConfig::new(Backend::local(), tenant).route(RouteSpec::opaque(
                DestinationPattern::parse(host).unwrap(),
                Locator::parse_uri(&format!("env://{variable}")).unwrap(),
                header("Bearer {}"),
            )),
        )
        .expect("each tenant's secret is present")
    };

    let a = open_for("tenant-a", "E2E_TENANT_A_TOKEN", "api.shared.example");
    let b = open_for("tenant-b", "E2E_TENANT_B_TOKEN", "api.b-only.example");

    let a_phantom = a.phantoms()[0].token().to_string();
    let b_phantom = b.phantoms()[0].token().to_string();
    let a_store = a.into_vault();
    let b_store = b.into_vault();

    // Tenant A's vault attaches A's secret for the shared host.
    let headers = bearer_headers(&a_phantom);
    assert_eq!(
        attached_authorization(
            &a_store,
            bearer_request(
                dest("api.shared.example", 443, "/"),
                &headers,
                "https://api.shared.example/"
            )
        ),
        "Bearer tenant_a_secret"
    );

    // Tenant B's vault has no binding for it at all — not a denied lookup, an absent one.
    let headers = bearer_headers(&b_phantom);
    assert!(
        b_store
            .attach_for(bearer_request(
                dest("api.shared.example", 443, "/"),
                &headers,
                "https://api.shared.example/"
            ))
            .expect("an unbound destination is not a failure")
            .is_none(),
        "tenant B must not hold tenant A's binding"
    );

    // And A's phantom is meaningless in B's vault even on B's own host: the placeholder does not match
    // the binding, so the exchange fails closed rather than attaching B's secret.
    let headers = bearer_headers(&a_phantom);
    assert!(
        b_store
            .attach_for(bearer_request(
                dest("api.b-only.example", 443, "/"),
                &headers,
                "https://api.b-only.example/"
            ))
            .is_err(),
        "a phantom from another vault must not redeem a secret here"
    );

    clear_var("E2E_TENANT_A_TOKEN");
    clear_var("E2E_TENANT_B_TOKEN");
}

/// The phantom check cannot be skipped, because there is no unvalidated call to make.
///
/// The predecessor surface had `resolve_for`, which returned the real secret through a public field
/// with the phantom check left to the caller's discretion. This test is the regression guard on that:
/// the only way to a secret is `attach_for`, and it refuses both a mismatched and an absent phantom.
#[test]
fn a_wrong_or_missing_phantom_never_yields_a_secret() {
    set_var("E2E_UNSKIPPABLE_TOKEN", "unskippable_real_secret");

    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::opaque(
            DestinationPattern::parse("api.guarded.example").unwrap(),
            Locator::parse_uri("env://E2E_UNSKIPPABLE_TOKEN").unwrap(),
            header("Bearer {}"),
        ),
    ))
    .unwrap();
    let real_phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();

    // A phantom-shaped value that is not this binding's phantom.
    let wrong = bearer_headers(
        "strands_box_0000000000000000000000000000000000000000000000000000000000000000",
    );
    let err = store
        .attach_for(bearer_request(
            dest("api.guarded.example", 443, "/"),
            &wrong,
            "https://api.guarded.example/",
        ))
        .expect_err("an unrecognised placeholder must fail closed");
    assert!(
        !err.to_string().contains("unskippable_real_secret"),
        "the error must not leak the secret it refused to attach: {err}"
    );

    // No phantom at all.
    let empty: Vec<(String, String)> = Vec::new();
    assert!(
        store
            .attach_for(bearer_request(
                dest("api.guarded.example", 443, "/"),
                &empty,
                "https://api.guarded.example/"
            ))
            .is_err(),
        "a request presenting no placeholder must not be credentialed"
    );

    // The correct phantom still works, so the guard is not simply refusing everything.
    let right = bearer_headers(&real_phantom);
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.guarded.example", 443, "/"),
                &right,
                "https://api.guarded.example/"
            )
        ),
        "Bearer unskippable_real_secret"
    );

    clear_var("E2E_UNSKIPPABLE_TOKEN");
}

/// An advisory route attaches the real secret without a matching placeholder, but the
/// secret still only reaches its bound destination — relaxing the check does not widen the binding.
#[test]
fn an_advisory_route_injects_without_a_placeholder_but_stays_bound() {
    set_var("E2E_ADVISORY_TOKEN", "advisory_real_secret");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a").route(
            RouteSpec::opaque(
                DestinationPattern::parse("api.advisory.example").unwrap(),
                Locator::parse_uri("env://E2E_ADVISORY_TOKEN").unwrap(),
                header("Bearer {}"),
            )
            .phantom_check(PhantomCheck::Advisory),
        ),
    )
    .unwrap();
    let store = opened.into_vault();

    // No placeholder at all: advisory attaches the real secret anyway, and records a non-secret
    // reason for the gateway to journal on the allow decision.
    let empty: Vec<(String, String)> = Vec::new();
    let attachment = store
        .attach_for(bearer_request(
            dest("api.advisory.example", 443, "/"),
            &empty,
            "https://api.advisory.example/",
        ))
        .expect("advisory attaches without a placeholder")
        .expect("a credential is bound here");
    let reason = attachment
        .advisory_reason()
        .expect("an advisory injection records a reason");
    assert!(
        reason.contains("inject = always"),
        "the reason names the mode: {reason}"
    );
    assert!(
        !reason.contains("advisory_real_secret"),
        "the reason carries no secret: {reason}"
    );
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.advisory.example", 443, "/"),
                &empty,
                "https://api.advisory.example/"
            )
        ),
        "Bearer advisory_real_secret"
    );

    // A foreign placeholder: still attached, and the foreign value is stripped rather than carried.
    let foreign = bearer_headers(
        "strands_box_0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert_eq!(
        attached_authorization(
            &store,
            bearer_request(
                dest("api.advisory.example", 443, "/"),
                &foreign,
                "https://api.advisory.example/"
            )
        ),
        "Bearer advisory_real_secret"
    );

    // An off-route destination gets nothing: advisory relaxes the placeholder, never the binding.
    assert!(
        store
            .attach_for(bearer_request(
                dest("api.other.example", 443, "/"),
                &empty,
                "https://api.other.example/"
            ))
            .expect("an unbound destination is not a failure")
            .is_none(),
        "advisory must not widen where the secret may go"
    );

    clear_var("E2E_ADVISORY_TOKEN");
}

/// An optional route attaches nothing to a request without its placeholder, refuses a foreign
/// placeholder, and swaps its own placeholder like a strict route.
#[test]
fn an_optional_route_skips_an_absent_placeholder_and_refuses_a_foreign_one() {
    set_var("E2E_OPTIONAL_TOKEN", "optional_real_secret");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a").route(
            RouteSpec::opaque(
                DestinationPattern::parse("api.optional.example").unwrap(),
                Locator::parse_uri("env://E2E_OPTIONAL_TOKEN").unwrap(),
                header("Bearer {}"),
            )
            .phantom_check(PhantomCheck::Optional),
        ),
    )
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();
    let request = |headers| {
        bearer_request(
            dest("api.optional.example", 443, "/"),
            headers,
            "https://api.optional.example/",
        )
    };

    let empty: Vec<(String, String)> = Vec::new();
    let skipped = store
        .attach_for(request(&empty))
        .expect("an absent placeholder is no failure on an optional route")
        .expect("the optional route governs the destination");
    assert!(
        skipped.set_headers().next().is_none()
            && skipped.strip_headers().next().is_none()
            && skipped.set_query().next().is_none(),
        "an optional route attaches nothing to a request without its placeholder"
    );

    let foreign = bearer_headers(
        "strands_box_0000000000000000000000000000000000000000000000000000000000000000",
    );
    assert!(
        store.attach_for(request(&foreign)).is_err(),
        "an optional route refuses a placeholder that is not its own"
    );

    // A value at the credential's place that holds no placeholder slot is refused, not forwarded.
    let unslotted: Vec<Vec<(String, String)>> =
        [format!("token {phantom}"), "Basic dXNlcjpwYXNz".into()]
            .into_iter()
            .map(|value| vec![("Authorization".to_string(), value)])
            .collect();
    for headers in &unslotted {
        assert!(
            store.attach_for(request(headers)).is_err(),
            "an optional route refuses {headers:?} at its place"
        );
    }

    let own = bearer_headers(&phantom);
    assert_eq!(
        attached_authorization(&store, request(&own)),
        "Bearer optional_real_secret"
    );

    clear_var("E2E_OPTIONAL_TOKEN");
}

/// An optional query route skips only a request that names its key under no spelling, because the
/// gateway strips every spelling and the upstream may decode any of them.
#[test]
fn an_optional_query_route_refuses_its_key_under_any_spelling() {
    set_var("E2E_OPTIONAL_QUERY_KEY", "optional_real_query_key");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a").route(
            RouteSpec::opaque(
                DestinationPattern::parse("api.optional-query.example").unwrap(),
                Locator::parse_uri("env://E2E_OPTIONAL_QUERY_KEY").unwrap(),
                InjectMode::query_param("api_key").unwrap(),
            )
            .phantom_check(PhantomCheck::Optional),
        ),
    )
    .unwrap();
    let phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();
    let attach = |query: &str| {
        store.attach_for(Outbound {
            destination: dest("api.optional-query.example", 443, "/v1/data"),
            method: "GET",
            url: "https://api.optional-query.example/v1/data",
            query,
            headers: &[],
            body: b"",
        })
    };

    let skipped = attach("a=1")
        .expect("a request without the key is no failure on an optional route")
        .expect("the optional route governs the destination");
    assert!(
        skipped.set_query().next().is_none(),
        "an optional route attaches nothing to a request without its key"
    );

    for query in [
        "api_key=OWN",
        "api%5Fkey=OWN",
        "api%5fkey=OWN",
        "%61pi_key=OWN",
        "a=1&api%5Fkey",
    ] {
        assert!(
            attach(query).is_err(),
            "an optional route refuses {query:?}, a value at its key"
        );
    }

    let attached = attach(&format!("api_key={phantom}"))
        .expect("the route's own placeholder attaches")
        .expect("the optional route governs the destination");
    let set: Vec<(&str, &str)> = attached
        .set_query()
        .map(|(name, value)| (name, value.as_str()))
        .collect();
    assert_eq!(set, [("api_key", "optional_real_query_key")]);

    clear_var("E2E_OPTIONAL_QUERY_KEY");
}

/// Two bindings matching one destination fail closed rather than the vault guessing which secret
/// to attach to the host.
#[test]
fn an_ambiguous_binding_fails_closed() {
    set_var("E2E_APEX_TOKEN", "apex_secret");
    set_var("E2E_WILDCARD_TOKEN", "wildcard_secret");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.ambiguous.example").unwrap(),
                Locator::parse_uri("env://E2E_APEX_TOKEN").unwrap(),
                header("Bearer {}"),
            ))
            .route(RouteSpec::opaque(
                DestinationPattern::parse("*.ambiguous.example").unwrap(),
                Locator::parse_uri("env://E2E_WILDCARD_TOKEN").unwrap(),
                header("Bearer {}"),
            )),
    )
    .expect("both secrets are present, so the open itself succeeds");

    let phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();
    let headers = bearer_headers(&phantom);
    let err = store
        .attach_for(bearer_request(
            dest("api.ambiguous.example", 443, "/"),
            &headers,
            "https://api.ambiguous.example/",
        ))
        .expect_err("two bindings match, so the vault must not choose");
    let message = err.to_string();
    assert!(message.contains("api.ambiguous.example"), "got {message}");
    // The message tells the operator how to fix it.
    assert!(message.contains("narrow the bindings"), "got {message}");

    clear_var("E2E_APEX_TOKEN");
    clear_var("E2E_WILDCARD_TOKEN");
}

/// A secret echoed back by an upstream is redacted out of the response, and the scan happens
/// inside the vault — the caller never holds the plaintext it is scanning for.
#[test]
fn a_leaked_secret_is_redacted_out_of_the_response() {
    set_var("E2E_LEAKBACK_TOKEN", "leaked_real_secret");

    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::opaque(
            DestinationPattern::parse("api.echo.example").unwrap(),
            Locator::parse_uri("env://E2E_LEAKBACK_TOKEN").unwrap(),
            header("Bearer {}"),
        ),
    ))
    .unwrap();
    let store = opened.into_vault();

    // A body echoing the secret is scrubbed.
    let body = br#"{"received":"leaked_real_secret"}"#;
    let redactions = store
        .redact_leaks(credentials::Inbound {
            destination: dest("api.echo.example", 443, "/"),
            headers: &[],
            body,
        })
        .expect("the secret leaked, so there is something to redact");
    let scrubbed = String::from_utf8(redactions.body().expect("the body leaked").to_vec()).unwrap();
    assert!(!scrubbed.contains("leaked_real_secret"), "got {scrubbed}");
    assert!(scrubbed.contains("[REDACTED]"), "got {scrubbed}");

    // A header echoing it is redacted through an edit.
    let headers = vec![("X-Echo".to_string(), "leaked_real_secret".to_string())];
    let redactions = store
        .redact_leaks(credentials::Inbound {
            destination: dest("api.echo.example", 443, "/"),
            headers: &headers,
            body: b"",
        })
        .expect("the header leaked");
    let edits: Vec<(&str, &str)> = redactions.set_headers().collect();
    assert_eq!(edits, [("X-Echo", "[REDACTED]")]);

    // A clean response needs nothing.
    assert!(
        store
            .redact_leaks(credentials::Inbound {
                destination: dest("api.echo.example", 443, "/"),
                headers: &[],
                body: br#"{"ok":true}"#,
            })
            .is_none()
    );

    clear_var("E2E_LEAKBACK_TOKEN");
}

/// A server can echo on any path a secret it got on one, so the scan follows the host and port:
/// another path, either port of a route that names none, and a sibling under a wildcard are all
/// scanned; another port, other hosts, and the host a wildcard is written under are not.
#[test]
fn a_fixed_secret_is_redacted_on_every_path_of_its_host_and_port() {
    set_var("E2E_HOST_ROUTE_PATH", "path_scoped_secret");
    set_var("E2E_HOST_ROUTE_WILD", "wildcard_scoped_secret");
    set_var("E2E_HOST_ROUTE_PORT", "port_scoped_secret");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.echo.example/v1/").unwrap(),
                Locator::parse_uri("env://E2E_HOST_ROUTE_PATH").unwrap(),
                header("Bearer {}"),
            ))
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.echo.example:9000/v2/").unwrap(),
                Locator::parse_uri("env://E2E_HOST_ROUTE_PORT").unwrap(),
                header("Bearer {}"),
            ))
            .route(RouteSpec::opaque(
                DestinationPattern::parse("*.wild.example:8443").unwrap(),
                Locator::parse_uri("env://E2E_HOST_ROUTE_WILD").unwrap(),
                header("Bearer {}"),
            )),
    )
    .unwrap();
    let store = opened.into_vault();
    let body =
        br#"{"a":"path_scoped_secret","b":"wildcard_scoped_secret","c":"port_scoped_secret"}"#;
    let scan = |host, port, path| {
        store
            .redact_leaks(credentials::Inbound {
                destination: dest(host, port, path),
                headers: &[],
                body,
            })
            .map(|redactions| String::from_utf8(redactions.body().unwrap().to_vec()).unwrap())
    };

    // A route that names no port is scanned for on ports 443 and 80, on a path it binds or not.
    let scrubbed = r#"{"a":"[REDACTED]","b":"wildcard_scoped_secret","c":"port_scoped_secret"}"#;
    for (port, path) in [(443, "/v1/last"), (443, "/headers"), (80, "/")] {
        assert_eq!(
            scan("api.echo.example", port, path).as_deref(),
            Some(scrubbed),
            "{port}{path}"
        );
        assert!(store.scans_host("api.echo.example", port), "{port}");
    }
    // A route that names a port is scanned for on that port alone.
    let scrubbed = r#"{"a":"path_scoped_secret","b":"wildcard_scoped_secret","c":"[REDACTED]"}"#;
    for path in ["/v2/last", "/other"] {
        assert_eq!(
            scan("api.echo.example", 9000, path).as_deref(),
            Some(scrubbed),
            "{path}"
        );
    }
    assert!(store.scans_host("API.echo.example", 9000));
    let scrubbed = r#"{"a":"path_scoped_secret","b":"[REDACTED]","c":"port_scoped_secret"}"#;
    for host in ["api.wild.example", "sibling.wild.example"] {
        assert_eq!(scan(host, 8443, "/").as_deref(), Some(scrubbed), "{host}");
        assert!(store.scans_host(host, 8443), "{host}");
    }
    // Another port of a host a route names, the host a wildcard is written under, and hosts no
    // route names.
    for (host, port) in [
        ("api.echo.example", 8443),
        ("api.echo.example", 8080),
        ("api.wild.example", 443),
        ("sibling.wild.example", 80),
        ("wild.example", 8443),
        ("echo.example", 443),
        ("notwild.example", 8443),
        ("example", 443),
        ("api.other.example", 443),
    ] {
        assert_eq!(scan(host, port, "/"), None, "{host}:{port}");
        assert!(!store.scans_host(host, port), "{host}:{port}");
    }

    clear_var("E2E_HOST_ROUTE_PATH");
    clear_var("E2E_HOST_ROUTE_WILD");
    clear_var("E2E_HOST_ROUTE_PORT");
}

/// A credential the box itself attaches is scanned for like any other fixed one: on every path
/// of the host and port its route names, and not on another port or host.
#[test]
fn a_box_owned_secret_is_redacted_on_every_path_of_its_host_and_port() {
    set_var("E2E_HOST_OWNED_PATH", "owned_path_value");
    set_var("E2E_HOST_OWNED_PORT", "owned_port_value");

    let opened = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(RouteSpec::box_owned(
                DestinationPattern::parse("api.owned.example/v1/").unwrap(),
                Locator::parse_uri("env://E2E_HOST_OWNED_PATH").unwrap(),
                header("Bearer {}"),
            ))
            .route(RouteSpec::box_owned(
                DestinationPattern::parse("api.owned.example:9000/v2/").unwrap(),
                Locator::parse_uri("env://E2E_HOST_OWNED_PORT").unwrap(),
                header("Bearer {}"),
            )),
    )
    .unwrap();
    let store = opened.into_vault();
    let body = br#"{"a":"owned_path_value","b":"owned_port_value"}"#;
    let scan = |host, port, path| {
        store
            .redact_leaks(credentials::Inbound {
                destination: dest(host, port, path),
                headers: &[],
                body,
            })
            .map(|redactions| String::from_utf8(redactions.body().unwrap().to_vec()).unwrap())
    };

    for (port, path) in [(443, "/other"), (80, "/")] {
        assert_eq!(
            scan("api.owned.example", port, path).as_deref(),
            Some(r#"{"a":"[REDACTED]","b":"owned_port_value"}"#),
            "{port}{path}"
        );
        assert!(store.scans_host("api.owned.example", port), "{port}");
    }
    assert_eq!(
        scan("api.owned.example", 9000, "/other").as_deref(),
        Some(r#"{"a":"owned_path_value","b":"[REDACTED]"}"#)
    );
    assert_eq!(
        store
            .other_route_redactors(dest("api.owned.example", 443, "/other"))
            .len(),
        1
    );
    for (host, port) in [("api.owned.example", 8443), ("owned.example", 443)] {
        assert_eq!(scan(host, port, "/"), None, "{host}:{port}");
        assert!(!store.scans_host(host, port), "{host}:{port}");
        assert!(
            store
                .other_route_redactors(dest(host, port, "/"))
                .is_empty(),
            "{host}:{port}"
        );
    }

    clear_var("E2E_HOST_OWNED_PATH");
    clear_var("E2E_HOST_OWNED_PORT");
}

/// A `query_param` credential echoed on another path of its host and port is replaced in each
/// spelling the route's own response is scanned for, beside a header credential of another route,
/// whichever route is listed first, in a response scanned whole and in one scanned in two parts at
/// every split.
#[test]
fn a_query_param_secret_is_redacted_in_its_encoded_spellings_on_every_route_of_its_host() {
    set_var("E2E_HOST_QUERY_VALUE", "q+s/x=1 y");
    set_var("E2E_HOST_QUERY_PORT", "port_scoped_value");

    // As written, encoded in uppercase and in mixed case, with the space as `+`, encoded twice,
    // then the other route's credential.
    let body = concat!(
        r#"{"plain":"q+s/x=1 y","upper":"q%2Bs%2Fx%3D1%20y","mixed":"q%2bs%2Fx%3d1%20y","#,
        r#""form":"q%2Bs%2Fx%3D1+y","twice":"q%252Bs%252fx%253D1%2520y","port":"port_scoped_value"}"#
    )
    .as_bytes();
    let scrubbed = concat!(
        r#"{"plain":"[REDACTED]","upper":"[REDACTED]","mixed":"[REDACTED]","#,
        r#""form":"[REDACTED]","twice":"[REDACTED]","port":"[REDACTED]"}"#
    );
    let headers = [
        (
            "Location".to_string(),
            "/cb?api_key=q%2bs%2Fx%3D1%20y".to_string(),
        ),
        ("X-Echo".to_string(), "Bearer port_scoped_value".to_string()),
    ];

    // The credentials are scanned for in route order, so each placement is tried first and second.
    for query_route_first in [true, false] {
        let query_route = RouteSpec::opaque(
            DestinationPattern::parse("api.query.example/v1/").unwrap(),
            Locator::parse_uri("env://E2E_HOST_QUERY_VALUE").unwrap(),
            InjectMode::query_param("api_key").unwrap(),
        );
        let header_route = RouteSpec::opaque(
            DestinationPattern::parse("api.query.example/v2/").unwrap(),
            Locator::parse_uri("env://E2E_HOST_QUERY_PORT").unwrap(),
            header("Bearer {}"),
        );
        let config = VaultConfig::new(Backend::local(), "tenant-a");
        let config = if query_route_first {
            config.route(query_route).route(header_route)
        } else {
            config.route(header_route).route(query_route)
        };
        let store = Vault::open(config).unwrap().into_vault();

        for (port, path) in [(443, "/other"), (80, "/other"), (443, "/v2/last")] {
            let redactions = store
                .redact_leaks(credentials::Inbound {
                    destination: dest("api.query.example", port, path),
                    headers: &headers,
                    body,
                })
                .expect("the response holds both credentials");
            assert_eq!(
                String::from_utf8(redactions.body().unwrap().to_vec()).unwrap(),
                scrubbed,
                "{port}{path}, query route first {query_route_first}"
            );
            let set: Vec<(&str, &str)> = redactions.set_headers().collect();
            assert_eq!(
                set,
                [
                    ("Location", "/cb?api_key=[REDACTED]"),
                    ("X-Echo", "Bearer [REDACTED]"),
                ],
                "{port}{path}, query route first {query_route_first}"
            );
        }

        // A destination no route binds, then one each route binds: the scrubber for the
        // destination's own route, when it has one, then those for the host's other routes. Each
        // feeds the next, and the result is the same at every split.
        for (split, (port, path)) in (0..=body.len()).flat_map(|split| {
            [(443, "/other"), (443, "/v1/echo"), (443, "/v2/last")].map(|to| (split, to))
        }) {
            let destination = dest("api.query.example", port, path);
            let mut redactors: Vec<_> = store
                .response_redactor(destination)
                .into_iter()
                .chain(store.other_route_redactors(destination))
                .collect();
            assert_eq!(redactors.len(), 2, "{port}{path}");
            let mut delivered = Vec::new();
            for chunk in [&body[..split], &body[split..]] {
                let mut data = chunk.to_vec();
                for redactor in &mut redactors {
                    data = redactor.push(&data);
                }
                delivered.extend(data);
            }
            let mut carried = Vec::new();
            for mut redactor in redactors {
                let mut data = redactor.push(&carried);
                data.extend(redactor.finish());
                carried = data;
            }
            delivered.extend(carried);
            assert_eq!(
                String::from_utf8(delivered).unwrap(),
                scrubbed,
                "{port}{path} split at {split}, query route first {query_route_first}"
            );
        }
    }

    clear_var("E2E_HOST_QUERY_VALUE");
    clear_var("E2E_HOST_QUERY_PORT");
}

/// A `cmd://` route is refused at open, naming the destination.
///
/// Registering it was the fail-open: it loaded clean, nothing dispatched it, and the request went
/// upstream carrying no credential at all — so the upstream's `401` read like the boundary denying the
/// call. An OAuth2 route cannot even be expressed here: no constructor accepts one.
#[test]
fn a_cmd_route_is_refused_at_open() {
    let err = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a").route(RouteSpec::opaque(
            DestinationPattern::parse("api.github.com").unwrap(),
            Locator::parse_uri("cmd://gh auth token").unwrap(),
            header("Bearer {}"),
        )),
    )
    .expect_err("a cmd:// route cannot be captured, so it must not open");

    let message = err.to_string();
    assert!(message.contains("cmd://"), "got {message}");
    assert!(message.contains("api.github.com"), "got {message}");
    // The refusal says what to use instead.
    assert!(message.contains("env://"), "got {message}");
}

/// An `oauth2` route is refused at open, at the seam the box path actually reaches.
#[test]
fn an_oauth2_route_is_refused_at_open() {
    let err = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a").route(RouteSpec::opaque(
            DestinationPattern::parse("api.github.com").unwrap(),
            Locator::parse_uri("oauth2://provider/client").unwrap(),
            header("Bearer {}"),
        )),
    )
    .expect_err("an oauth2 route has no mint lifecycle, so it must not open");

    let message = err.to_string();
    assert!(message.contains("oauth2://"), "got {message}");
    assert!(
        message.contains("api.github.com"),
        "the destination is named: {message}"
    );
    assert!(
        message.contains("env://"),
        "the refusal says what to use instead: {message}"
    );
    assert!(
        !err.is_soft(),
        "a deferred-mint scheme is never a soft skip"
    );
}

/// A signed AWS route registers without resolving anything, and mints no phantom.
///
/// Its credentials are fetched per request, because session credentials expire — so a vault can open on
/// a host with no AWS credentials at all, which is what makes this test hermetic. The signing itself is
/// covered by the AWS source's own unit tests against the published `get-vanilla` vector.
#[test]
fn a_signed_aws_route_registers_without_resolving_or_minting() {
    let fields = [("source", "aws"), ("profile", "prod")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::signed_aws(
            DestinationPattern::parse("*.amazonaws.com").unwrap(),
            Locator::structured(fields).unwrap(),
        ),
    ))
    .expect("a signed route resolves nothing at open");

    assert!(
        opened.phantoms().is_empty(),
        "nothing is placed for a signed route, so nothing may be minted to match"
    );
    assert!(opened.skipped().is_empty());
}

/// The `query_param` placement strips the phantom AND sets the real secret.
///
/// **Both halves, deliberately.** Without the strip the phantom and the real secret both egress as
/// duplicate parameters, and which one the upstream honours is server-dependent — so the placeholder
/// the design exists to keep out of the upstream's hands is the thing that reaches it. Only the
/// `Header` placement was ever driven end to end, which is why the phantom-strip mutants survived.
///
/// Measured against the mutants: removing *either* strip alone still passes, and correctly so — the
/// harness-side strip (`swap_phantom`) and the attach-side one name the same parameter and
/// `strip_query_param` dedupes, so when the harness and inject locations agree, either is redundant.
/// Removing *both* fails this test. The property pinned is therefore "the phantom is stripped", not
/// "this particular line runs", which is the property that matters and the only one a shipped
/// configuration can distinguish.
#[test]
fn a_query_param_route_strips_the_phantom_and_sets_the_secret() {
    set_var("E2E_MAPS_KEY", "AIza-real-maps-key");

    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::opaque(
            DestinationPattern::parse("maps.googleapis.com").unwrap(),
            Locator::parse_uri("env://E2E_MAPS_KEY").unwrap(),
            InjectMode::query_param("key").unwrap(),
        ),
    ))
    .expect("the query-param route resolves");

    let phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();

    let attachment = store
        .attach_for(Outbound {
            destination: dest("maps.googleapis.com", 443, "/maps/api/geocode/json"),
            method: "GET",
            url: "https://maps.googleapis.com/maps/api/geocode/json",
            query: &format!("address=x&key={phantom}"),
            headers: &[],
            body: b"",
        })
        .expect("the phantom matches its binding")
        .expect("a credential is bound for this destination");

    let stripped: Vec<&str> = attachment.strip_query().collect();
    assert_eq!(stripped, ["key"], "the phantom parameter must be stripped");

    let set: Vec<(&str, &str)> = attachment
        .set_query()
        .map(|(name, value)| (name, value.as_str()))
        .collect();
    assert_eq!(
        set,
        [("key", "AIza-real-maps-key")],
        "the real secret replaces it under the same name"
    );

    // The secret does not also land in a header — a placement attaches in exactly one place.
    assert_eq!(attachment.set_headers().count(), 0);
    assert!(attachment.rewrite_path_to().is_none());

    clear_var("E2E_MAPS_KEY");
}

/// The `basic_auth` placement emits the credential as the password half.
#[test]
fn a_basic_auth_route_emits_the_secret_as_the_password_half() {
    set_var("E2E_TWILIO_TOKEN", "twilio-real-auth-token");

    let opened = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::opaque(
            DestinationPattern::parse("api.twilio.com").unwrap(),
            Locator::parse_uri("env://E2E_TWILIO_TOKEN").unwrap(),
            InjectMode::basic_auth(),
        ),
    ))
    .expect("the basic-auth route resolves");

    let phantom = opened.phantoms()[0].token().to_string();
    let store = opened.into_vault();

    // The harness presents `Basic base64(user:<phantom>)`, as the design's own vocabulary describes.
    let pair = format!("AC-account-sid:{phantom}");
    let encoded = base64_encode(pair.as_bytes());
    let headers = vec![("Authorization".to_string(), format!("Basic {encoded}"))];

    let attachment = store
        .attach_for(Outbound {
            destination: dest("api.twilio.com", 443, "/2010-04-01/Accounts"),
            method: "POST",
            url: "https://api.twilio.com/2010-04-01/Accounts",
            query: "",
            headers: &headers,
            body: b"",
        })
        .expect("the phantom matches its binding")
        .expect("a credential is bound for this destination");

    let set: Vec<(&str, &str)> = attachment
        .set_headers()
        .map(|(name, value)| (name, value.as_str()))
        .collect();
    let (name, value) = set
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
        .expect("basic auth attaches to Authorization");
    assert_eq!(*name, "Authorization");
    assert!(
        value.starts_with("Basic "),
        "the emitted value is a Basic pair: {value}"
    );
    assert!(
        !value.contains(&phantom),
        "the phantom must not survive into the emitted pair: {value}"
    );

    clear_var("E2E_TWILIO_TOKEN");
}

/// Minimal RFC 4648 base64, so this file needs no dependency for the Basic fixture.
fn base64_encode(input: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in input.chunks(3) {
        let b = [
            chunk[0],
            chunk.get(1).copied().unwrap_or(0),
            chunk.get(2).copied().unwrap_or(0),
        ];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(ALPHABET[((n >> (18 - 6 * i)) & 0x3f) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// A fake `user:password` credential for the `basic_auth` response-scrub tests.
const FAKE_PAIR: &str = "fake-user:fake-pass-0123";

/// Echo `echo` from an `env://` route holding `secret`, and return what each response scrub leaves:
/// the streamed body split inside the echo, a streamed header, the whole body, and its header.
fn scrubbed_echo(var: &str, secret: &str, inject: InjectMode, echo: &str) -> [String; 4] {
    set_var(var, secret);
    let store = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::opaque(
            DestinationPattern::parse("api.echo.example").unwrap(),
            Locator::parse_uri(&format!("env://{var}")).unwrap(),
            inject,
        ),
    ))
    .expect("the route resolves")
    .into_vault();
    clear_var(var);
    let destination = dest("api.echo.example", 443, "/");
    let text = format!("echo {echo} end");

    let mut redactor = store
        .response_redactor(destination)
        .expect("a fixed secret has a streaming scrubber");
    let streamed_header = redactor
        .redact_header(&text)
        .unwrap_or_else(|| text.clone());
    let (first, second) = text.as_bytes().split_at("echo ".len() + echo.len() / 2);
    let mut streamed = redactor.push(first);
    streamed.extend(redactor.push(second));
    streamed.extend(redactor.finish());

    let headers = [("X-Echo".to_string(), text.clone())];
    let whole = store.redact_leaks(credentials::Inbound {
        destination,
        headers: &headers,
        body: text.as_bytes(),
    });
    let whole_body = whole
        .as_ref()
        .and_then(|redactions| redactions.body())
        .map_or_else(|| text.clone().into_bytes(), <[u8]>::to_vec);
    let whole_header = whole
        .as_ref()
        .and_then(|redactions| redactions.set_headers().next())
        .map_or_else(|| text.clone(), |(_, value)| value.to_string());

    [
        String::from_utf8(streamed).unwrap(),
        streamed_header,
        String::from_utf8(whole_body).unwrap(),
        whole_header,
    ]
}

/// A `basic_auth` route redacts an echoed `user:password` pair as one marker.
#[test]
fn a_basic_auth_env_route_redacts_an_echoed_pair() {
    let scrubbed = scrubbed_echo(
        "E2E_BASIC_ECHO_PAIR",
        FAKE_PAIR,
        InjectMode::basic_auth(),
        FAKE_PAIR,
    );
    assert_eq!(scrubbed, ["echo [REDACTED] end"; 4]);
}

/// A `basic_auth` route redacts the password an upstream echoes without its user name.
#[test]
fn a_basic_auth_env_route_redacts_an_echoed_password() {
    let scrubbed = scrubbed_echo(
        "E2E_BASIC_ECHO_PASSWORD",
        FAKE_PAIR,
        InjectMode::basic_auth(),
        "fake-pass-0123",
    );
    assert_eq!(scrubbed, ["echo [REDACTED] end"; 4]);
}

/// A `basic_auth` password starts after the first colon, so one holding a colon is redacted whole.
#[test]
fn a_basic_auth_env_route_redacts_an_echoed_password_that_holds_a_colon() {
    let scrubbed = scrubbed_echo(
        "E2E_BASIC_ECHO_COLON_PASSWORD",
        "fake-user:fake:pass-0123",
        InjectMode::basic_auth(),
        "fake:pass-0123",
    );
    assert_eq!(scrubbed, ["echo [REDACTED] end"; 4]);
}

/// A `basic_auth` password of one byte is scanned, so each occurrence of that byte is redacted.
#[test]
fn a_basic_auth_env_route_redacts_each_occurrence_of_a_one_byte_password() {
    // `~` is in neither the user name nor the base64 alphabet, so only the password form matches it.
    let scrubbed = scrubbed_echo(
        "E2E_BASIC_ECHO_ONE_BYTE_PASSWORD",
        "fake-user:~",
        InjectMode::basic_auth(),
        "a~b~~c",
    );
    assert_eq!(scrubbed, ["echo a[REDACTED]b[REDACTED][REDACTED]c end"; 4]);
}

/// A `basic_auth` route redacts the base64 value it sent in `Authorization: Basic`.
#[test]
fn a_basic_auth_env_route_redacts_an_echoed_base64_value() {
    let echo = format!("Basic {}", base64_encode(FAKE_PAIR.as_bytes()));
    let scrubbed = scrubbed_echo(
        "E2E_BASIC_ECHO_BASE64",
        FAKE_PAIR,
        InjectMode::basic_auth(),
        &echo,
    );
    assert_eq!(scrubbed, ["echo Basic [REDACTED] end"; 4]);
}

/// A `basic_auth` route redacts the user name alone only when the password is empty, and a secret
/// with no colon or no user name scans nothing but its literal and base64 forms.
#[test]
fn a_basic_auth_env_route_redacts_the_user_name_alone_only_when_the_password_is_empty() {
    // `part` is the user name of the first two secrets, and text the last two never scan for.
    for (var, secret, part, scrubbed_part) in [
        (
            "E2E_BASIC_EMPTY_PASSWORD",
            "fake-user:",
            "fake-user",
            "[REDACTED]",
        ),
        ("E2E_BASIC_USER_NAME", FAKE_PAIR, "fake-user", "fake-user"),
        ("E2E_BASIC_NO_COLON", "fake-no-colon", "fake", "fake"),
        ("E2E_BASIC_ONLY_COLON", ":", "fake-user", "fake-user"),
    ] {
        for (echo, expected) in [
            (secret.to_string(), "echo [REDACTED] end".to_string()),
            (
                base64_encode(secret.as_bytes()),
                "echo [REDACTED] end".to_string(),
            ),
            (part.to_string(), format!("echo {scrubbed_part} end")),
        ] {
            let scrubbed = scrubbed_echo(var, secret, InjectMode::basic_auth(), &echo);
            assert_eq!(scrubbed, [expected.as_str(); 4], "{secret}");
        }
    }
}

/// A `basic_auth` user name is scanned after the base64 form, so one inside it leaves it whole.
#[test]
fn a_basic_auth_env_route_scans_the_user_name_after_the_base64_value() {
    // `j:` encodes to `ajo=`, which holds the user name `j`; the marker and the wrapper do not.
    let scrubbed = scrubbed_echo(
        "E2E_BASIC_USER_NAME_IN_BASE64",
        "j:",
        InjectMode::basic_auth(),
        "ajo=",
    );
    assert_eq!(scrubbed, ["echo [REDACTED] end"; 4]);
}

/// Known limit of the body scrub, not a goal: each form is scanned over the previous pass's output,
/// so a password that overlaps an echoed pair keeps the bytes before the pair. A header value is
/// masked against its original text, so it loses the whole stretch.
#[test]
fn a_basic_auth_env_route_keeps_part_of_a_password_that_overlaps_an_echoed_pair() {
    // The pair pass takes `u:abcu`, which breaks the match of the password `abcu` before it.
    let [streamed, streamed_header, whole, whole_header] = scrubbed_echo(
        "E2E_BASIC_ECHO_OVERLAP",
        "u:abcu",
        InjectMode::basic_auth(),
        "abcu:abcu",
    );
    assert_eq!([streamed, whole], ["echo abc[REDACTED] end"; 2]);
    assert_eq!([streamed_header, whole_header], ["echo [REDACTED] end"; 2]);
}

/// Known limit of the body scrub, not a goal: each form is scanned over the previous pass's output,
/// so a password that matches text overlapping a marker an earlier pass wrote is replaced there. A
/// header value is masked against its original text, so its marker stays whole.
#[test]
fn a_basic_auth_env_route_rewrites_a_marker_that_holds_the_password() {
    // The pair pass writes `[REDACTED]`, and the password pass then replaces the `RED` inside it.
    let [streamed, streamed_header, whole, whole_header] = scrubbed_echo(
        "E2E_BASIC_ECHO_MARKER",
        "fake-user:RED",
        InjectMode::basic_auth(),
        "fake-user:RED",
    );
    assert_eq!([streamed, whole], ["echo [[REDACTED]ACTED] end"; 2]);
    assert_eq!([streamed_header, whole_header], ["echo [REDACTED] end"; 2]);

    // The password pass also matches the marker's `]` together with the `x1` after it.
    let [streamed, streamed_header, whole, whole_header] = scrubbed_echo(
        "E2E_BASIC_ECHO_MARKER_EDGE",
        "fake-user:]x1",
        InjectMode::basic_auth(),
        "fake-user:]x1x1",
    );
    assert_eq!([streamed, whole], ["echo [REDACTED[REDACTED] end"; 2]);
    assert_eq!(
        [streamed_header, whole_header],
        ["echo [REDACTED]x1 end"; 2]
    );
}

/// A box-owned `basic_auth` route redacts the password an upstream echoes without its user name.
#[test]
fn a_basic_auth_box_owned_route_redacts_an_echoed_password() {
    set_var("E2E_BASIC_BOX_OWNED_ECHO", FAKE_PAIR);
    let store = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::box_owned(
            DestinationPattern::parse("api.echo.example").unwrap(),
            Locator::parse_uri("env://E2E_BASIC_BOX_OWNED_ECHO").unwrap(),
            InjectMode::basic_auth(),
        ),
    ))
    .expect("the box-owned route resolves")
    .into_vault();
    clear_var("E2E_BASIC_BOX_OWNED_ECHO");

    let mut redactor = store
        .response_redactor(dest("api.echo.example", 443, "/"))
        .expect("a box-owned secret has a streaming scrubber");
    let mut streamed = redactor.push(b"echo fake-pass-0123 end");
    streamed.extend(redactor.finish());
    assert_eq!(streamed, b"echo [REDACTED] end");
}

/// A placement other than `basic_auth` scans only the literal secret, even one shaped like a pair.
#[test]
fn a_header_env_route_redacts_only_the_literal_secret() {
    let base64 = base64_encode(FAKE_PAIR.as_bytes());
    for (echo, expected) in [
        (FAKE_PAIR, "echo [REDACTED] end".to_string()),
        ("fake-pass-0123", "echo fake-pass-0123 end".to_string()),
        (base64.as_str(), format!("echo {base64} end")),
    ] {
        let scrubbed = scrubbed_echo("E2E_HEADER_ECHO", FAKE_PAIR, header("Bearer {}"), echo);
        assert_eq!(scrubbed, [expected.as_str(); 4]);
    }
}

/// Known limit of the response scrub, not a goal: it compares bytes and reads no format, so with
/// each `secret.placement` a credential in JSON or HTML notation is kept, in a header value and a
/// body.
#[test]
fn a_credential_in_json_or_html_notation_is_kept_with_every_placement() {
    for (var, secret, inject, as_stored, other_forms) in [
        (
            "E2E_NOTATION_HEADER",
            "fake-key/ab+c1",
            header("Bearer {}"),
            "fake-key/ab+c1",
            vec![
                r"fake-key\/ab+c1",
                r"fake-key/ab\u002Bc1",
                r"fake-key/ab\u002bc1",
                r"fake-key\u002Fab\u002Bc1",
                "fake-key&#x2F;ab+c1",
            ],
        ),
        (
            "E2E_NOTATION_QUOTE",
            r#"fake-"key\1"#,
            header("Bearer {}"),
            r#"fake-"key\1"#,
            vec![r#"fake-\"key\\1"#, r"fake-\u0022key\u005C1"],
        ),
        (
            "E2E_NOTATION_NON_ASCII",
            "fake-k\u{e9}y-42",
            header("Bearer {}"),
            "fake-k\u{e9}y-42",
            vec![r"fake-k\u00e9y-42", r"fake-k\u00E9y-42", "fake-k&#233;y-42"],
        ),
        (
            "E2E_NOTATION_QUERY",
            "fake-key/ab+c1",
            InjectMode::query_param("api_key").unwrap(),
            "fake-key%2Fab%2Bc1",
            vec![r"fake-key\/ab+c1", r"fake-key/ab\u002Bc1"],
        ),
        (
            "E2E_NOTATION_BASIC",
            "fake-user:fake/pass+0123",
            InjectMode::basic_auth(),
            "fake/pass+0123",
            vec![r"fake-user:fake\/pass+0123", r"fake\/pass\u002B0123"],
        ),
    ] {
        // The form the route does list is replaced, so the route is scanned.
        let listed = scrubbed_echo(var, secret, inject.clone(), as_stored);
        assert_eq!(listed, ["echo [REDACTED] end"; 4], "{as_stored}");
        for echo in other_forms {
            let kept = format!("echo {echo} end");
            let scrubbed = scrubbed_echo(var, secret, inject.clone(), echo);
            assert_eq!(scrubbed, [kept.as_str(); 4], "{echo}");
        }
    }
}

/// Answer a request on an `env://` route holding `secret` with `cookies` as `Set-Cookie` values,
/// and return what each response scrub leaves: the streamed header values, and the whole-response
/// edits.
fn scrubbed_set_cookies(
    var: &str,
    secret: &str,
    inject: InjectMode,
    cookies: &[&str],
) -> (Vec<String>, Vec<(String, String)>) {
    set_var(var, secret);
    let store = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::opaque(
            DestinationPattern::parse("api.cookie.example").unwrap(),
            Locator::parse_uri(&format!("env://{var}")).unwrap(),
            inject,
        ),
    ))
    .expect("the route resolves")
    .into_vault();
    clear_var(var);
    let destination = dest("api.cookie.example", 443, "/");

    let redactor = store
        .response_redactor(destination)
        .expect("a fixed secret has a streaming scrubber");
    let mut streamed = Vec::new();
    let mut headers = Vec::new();
    for &cookie in cookies {
        let scrubbed = redactor.redact_header(cookie);
        streamed.push(scrubbed.unwrap_or_else(|| cookie.to_string()));
        headers.push(("Set-Cookie".to_string(), cookie.to_string()));
    }

    let whole = store.redact_leaks(credentials::Inbound {
        destination,
        headers: &headers,
        body: b"",
    });
    let mut edits = Vec::new();
    if let Some(redactions) = &whole {
        for (name, value) in redactions.set_headers() {
            edits.push((name.to_string(), value.to_string()));
        }
    }

    (streamed, edits)
}

/// A `Cookie` header route leaves a `Set-Cookie` that carries a new session value as it is.
#[test]
fn a_cookie_header_route_passes_a_new_set_cookie_session_value_through() {
    let cookie = "session=session-new-4567; Path=/; HttpOnly";
    let (streamed, whole) = scrubbed_set_cookies(
        "E2E_SET_COOKIE_NEW",
        "session-old-0123",
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        &[cookie],
    );
    // The scrub knows only the injected secret, so a new session value passes it; the gateway removes `Set-Cookie` on a `Cookie` route.
    assert_eq!(streamed, [cookie]);
    assert!(whole.is_empty(), "{whole:?}");
}

/// A `Cookie` header route replaces the injected secret inside a `Set-Cookie` value and keeps the
/// header.
#[test]
fn a_cookie_header_route_redacts_the_injected_secret_in_a_set_cookie_value_and_keeps_the_header() {
    let (streamed, whole) = scrubbed_set_cookies(
        "E2E_SET_COOKIE_ECHO",
        "session-old-0123",
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        &["session=session-old-0123; Path=/; HttpOnly"],
    );
    let redacted = "session=[REDACTED]; Path=/; HttpOnly";
    assert_eq!(streamed, [redacted]);
    // The edit replaces the value under the header's name; it does not remove the header.
    assert_eq!(whole, [("Set-Cookie".to_string(), redacted.to_string())]);
}

/// Of two `Set-Cookie` values in one response, a `Cookie` header route redacts the one that holds
/// the injected secret and leaves the other as it is.
#[test]
fn a_cookie_header_route_redacts_one_set_cookie_and_passes_the_new_one_through() {
    let new = "session=session-new-4567; Path=/";
    let (streamed, whole) = scrubbed_set_cookies(
        "E2E_SET_COOKIE_TWO",
        "session-old-0123",
        InjectMode::header("session={}", Some("Cookie".to_string())).unwrap(),
        &["session=session-old-0123; Path=/", new],
    );
    // The new session value passes this scrub, which knows only the injected secret; the gateway removes `Set-Cookie` on a `Cookie` route.
    let redacted = "session=[REDACTED]; Path=/";
    assert_eq!(streamed, [redacted, new]);
    assert_eq!(whole, [("Set-Cookie".to_string(), redacted.to_string())]);
}

/// A `basic_auth` route and a `query_param` route leave a `Set-Cookie` that carries a new session
/// value as it is.
#[test]
fn basic_auth_and_query_param_routes_pass_a_new_set_cookie_session_value_through() {
    for (var, secret, inject) in [
        (
            "E2E_SET_COOKIE_BASIC_AUTH",
            FAKE_PAIR,
            InjectMode::basic_auth(),
        ),
        (
            "E2E_SET_COOKIE_QUERY_PARAM",
            "session-old-0123",
            InjectMode::query_param("key").unwrap(),
        ),
    ] {
        let cookie = "session=session-new-4567; Path=/";
        let (streamed, whole) = scrubbed_set_cookies(var, secret, inject, &[cookie]);
        // The scrub knows only the injected secret, so a new session value passes it.
        assert_eq!(streamed, [cookie], "{var}");
        assert!(whole.is_empty(), "{var}: {whole:?}");
    }
}

/// A destination with no secret has neither response scrub, so nothing edits its `Set-Cookie`.
#[test]
fn a_destination_with_no_secret_has_no_scrub_for_set_cookie() {
    let store = Vault::open(VaultConfig::new(Backend::local(), "tenant-a"))
        .expect("a vault with no route opens")
        .into_vault();
    let destination = dest("api.cookie.example", 443, "/");
    let cookie = "session=session-new-4567; Path=/".to_string();
    let headers = [("Set-Cookie".to_string(), cookie)];

    assert!(store.response_redactor(destination).is_none());
    let whole = store.redact_leaks(credentials::Inbound {
        destination,
        headers: &headers,
        body: b"",
    });
    assert!(whole.is_none());
}

/// A workload's own signing headers are stripped before the boundary signs.
///
/// **The one reachable security guard with no coverage.** `STRIP_SIGNING_HEADERS` is
/// operator-reachable through `aws = true` and workload-triggerable — the gateway hands `attach_for`
/// the workload's headers verbatim — and reducing it to a single entry kept the whole suite green.
/// The signer computes the canonical payload hash itself, so a surviving workload-supplied
/// `X-Amz-Content-Sha256` would be *vouched for by the box's own signature* while contradicting the
/// body the box forwards.
///
/// The plausible regression it guards is specific: someone removes `x-amz-content-sha256` from the
/// strip set because S3 requires that header, not noticing the signer supplies it.
#[test]
fn a_signed_route_strips_the_workloads_own_signing_headers() {
    // The ambient chain must be reachable for the signer to run at all, and no profile may be
    // declared — the shipped provider refuses one it cannot honour.
    set_var("AWS_ACCESS_KEY_ID", "AKIATESTONLYNOTREAL");
    set_var("AWS_SECRET_ACCESS_KEY", "test-only-not-real");
    set_var("AWS_REGION", "us-west-2");

    let fields = [("source", "aws")]
        .iter()
        .map(|(k, v)| (k.to_string(), v.to_string()))
        .collect();

    let store = Vault::open(VaultConfig::new(Backend::local(), "tenant-a").route(
        RouteSpec::signed_aws(
            DestinationPattern::parse("*.amazonaws.com").unwrap(),
            Locator::structured(fields).unwrap(),
        ),
    ))
    .expect("a signed route opens against the ambient chain")
    .into_vault();

    // Every artifact a workload could forge, with a value the box must not vouch for.
    let hostile = vec![
        (
            "Authorization".to_string(),
            "AWS4-HMAC-SHA256 Credential=forged".to_string(),
        ),
        ("X-Amz-Date".to_string(), "19700101T000000Z".to_string()),
        (
            "X-Amz-Security-Token".to_string(),
            "forged-token".to_string(),
        ),
        ("X-Amz-Content-Sha256".to_string(), "deadbeef".to_string()),
        (
            "X-Amz-Signature".to_string(),
            "forged-signature".to_string(),
        ),
    ];

    let attachment = store
        .attach_for(Outbound {
            destination: dest("s3.us-west-2.amazonaws.com", 443, "/bucket/key"),
            method: "PUT",
            url: "https://s3.us-west-2.amazonaws.com/bucket/key",
            query: "",
            headers: &hostile,
            body: b"the real body the signature must cover",
        })
        .expect("the signed route attaches")
        .expect("a credential is bound for this destination");

    // (a) All five are stripped, not just `authorization`.
    let stripped: Vec<String> = attachment
        .strip_headers()
        .map(|name| name.to_ascii_lowercase())
        .collect();
    for name in [
        "authorization",
        "x-amz-date",
        "x-amz-security-token",
        "x-amz-content-sha256",
        "x-amz-signature",
    ] {
        assert!(
            stripped.iter().any(|s| s == name),
            "{name} must be stripped before signing, got {stripped:?}"
        );
    }

    // (b) No workload-supplied value survives into what the box signs.
    let signed: Vec<(String, String)> = attachment
        .set_headers()
        .map(|(name, value)| (name.to_string(), value.to_string()))
        .collect();
    let rendered = format!("{signed:?}");
    for forged in [
        "deadbeef",
        "forged-signature",
        "forged-token",
        "Credential=forged",
        "19700101T000000Z",
    ] {
        assert!(
            !rendered.contains(forged),
            "a workload-supplied {forged:?} must not reach the signature: {rendered}"
        );
    }

    // (c) The boundary's own signature is what goes out.
    let authorization = signed
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
        .map(|(_, value)| value.as_str())
        .expect("a signed route sets Authorization");
    assert!(
        authorization.starts_with("AWS4-HMAC-SHA256 Credential=AKIATESTONLYNOTREAL/"),
        "the box signs with the identity it resolved: {authorization}"
    );

    clear_var("AWS_ACCESS_KEY_ID");
    clear_var("AWS_SECRET_ACCESS_KEY");
    clear_var("AWS_REGION");
}

/// The `Backend::resolve` door: one locator to plaintext, with no destination, tenant, or request.
///
/// This is the ingress front door's whole integration with the crate, and the one place a plaintext
/// legitimately crosses the façade — its consumer converts it to a SHA-256 digest immediately.
#[test]
fn the_backend_door_dereferences_one_locator() {
    set_var("E2E_INGRESS_KEY", "ingress_api_key");

    let secret = Backend::local()
        .resolve(&Locator::parse_uri("env://E2E_INGRESS_KEY").unwrap())
        .expect("a set variable resolves");
    assert_eq!(secret.as_str(), "ingress_api_key");

    // An absent secret is the crate's one soft failure, so a single-secret caller can treat it as fatal
    // while the vault's open path skips that route.
    clear_var("E2E_INGRESS_ABSENT");
    let err = Backend::local()
        .resolve(&Locator::parse_uri("env://E2E_INGRESS_ABSENT").unwrap())
        .expect_err("an unset variable does not resolve");
    assert!(err.is_soft());

    // A structured `aws://` reference is refused rather than downgraded to a string: it resolves to
    // session credentials for signing, not a bearer token.
    let err = Backend::local()
        .resolve(&Locator::parse_uri("aws://prod").unwrap())
        .expect_err("aws:// is structured, not opaque");
    assert!(!err.is_soft(), "a structured reference must fail closed");

    clear_var("E2E_INGRESS_KEY");
}

// ═══════════════════════════════════════════════════════════════════════════════
// An Unusable_Value cannot become a Secret
// (docs/design/decisions.md#an-unusable-secret-value-is-unrepresentable).
// ═══════════════════════════════════════════════════════════════════════════════

/// An empty secret must not open a vault.
///
/// This is the audit's C1, live through two audits. An empty value resolved `Ok`, bound as a
/// credential, reached the wire as `Authorization: Bearer ` with nothing after it, and — because
/// `Redactions::scan` returns `None` for an empty needle — silently disabled that route's
/// leak-back scan for the vault's lifetime. `require_every_route()`, the strictest posture the
/// crate offers, did not catch it: it branches on `is_soft()`, and an empty secret was `Ok`.
#[test]
fn an_empty_secret_is_refused_at_open() {
    set_var("E2E_EMPTY_SECRET", "");

    let err = Vault::open(
        VaultConfig::new(Backend::local(), "tenant-a")
            .route(RouteSpec::opaque(
                DestinationPattern::parse("api.github.com").unwrap(),
                Locator::parse_uri("env://E2E_EMPTY_SECRET").unwrap(),
                header("Bearer {}"),
            ))
            .require_every_route(),
    )
    .expect_err("an empty secret cannot become a credential");

    assert!(
        !err.is_soft(),
        "an unusable value fails closed, never skips"
    );
    let message = err.to_string();
    assert!(
        message.contains("[REDACTED]"),
        "the error names the redacted reference: {message}"
    );

    clear_var("E2E_EMPTY_SECRET");
}

/// Whitespace-only is unusable too, and it is the spelling that reached the wire.
///
/// `box/src/config.rs`'s presence gate was strictly-empty, so `"   "` passed it and produced
/// `Authorization: "Bearer    "`. A credential that is entirely whitespace cannot authenticate
/// anywhere, so accepting it only defers the failure to the upstream's 401 — which an operator
/// reads as the box denying the call.
#[test]
fn a_whitespace_only_secret_is_refused_at_open() {
    for spelling in [" ", "   ", "\n", "\t "] {
        set_var("E2E_WS_SECRET", spelling);

        let err = Vault::open(
            VaultConfig::new(Backend::local(), "tenant-a")
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("api.github.com").unwrap(),
                    Locator::parse_uri("env://E2E_WS_SECRET").unwrap(),
                    header("Bearer {}"),
                ))
                .require_every_route(),
        )
        .expect_err("a whitespace-only secret cannot become a credential");

        assert!(!err.is_soft(), "{spelling:?} must fail closed");
    }

    clear_var("E2E_WS_SECRET");
}

/// A control byte in a secret is refused where the value is owned.
///
/// The wire writer is a hand-rolled string concatenation with no `HeaderValue` type to refuse a
/// control character, so a CRLF that reaches an `Attachment` reaches the socket. No shipped
/// surface delivers one today — this closes the trap rather than an exposure — and the invariant
/// belongs here because only this crate knows the value is a secret it may not echo back.
#[test]
fn a_secret_carrying_a_control_byte_is_refused_at_open() {
    // A NUL is absent from this list because the OS refuses to set an environment variable
    // containing one, so `env://` cannot deliver it — `Secret`'s own unit test covers that byte
    // directly.
    for spelling in [
        "tok\r\nX-Evil: yes",
        "tok\nmore",
        "tok\u{7f}",
        "tok\u{1}more",
    ] {
        set_var("E2E_CTRL_SECRET", spelling);

        let err = Vault::open(
            VaultConfig::new(Backend::local(), "tenant-a")
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("api.github.com").unwrap(),
                    Locator::parse_uri("env://E2E_CTRL_SECRET").unwrap(),
                    header("Bearer {}"),
                ))
                .require_every_route(),
        )
        .expect_err("a control byte cannot ride in a header value");

        assert!(!err.is_soft(), "{spelling:?} must fail closed");
        assert!(
            !err.to_string().contains("X-Evil"),
            "the refusal must not echo the value"
        );
    }

    clear_var("E2E_CTRL_SECRET");
}

/// The same rule holds for a `file://` secret — an empty file and a bare newline.
///
/// `file.rs`'s own test asserts `strip_trailing_newline("\n") == ""`, so a one-byte newline file
/// became a bound credential. That contract is unchanged; what changes is that the stripped
/// result must still be a usable value.
#[test]
fn an_empty_file_secret_is_refused_at_open() {
    let dir = std::env::temp_dir().join(format!("credentials-e2e-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");

    for (index, contents) in ["", "\n", "  \n"].iter().enumerate() {
        let path = dir.join(format!("token-{index}"));
        let mut file = std::fs::File::create(&path).expect("create secret file");
        file.write_all(contents.as_bytes()).expect("write secret");
        let path = path.display().to_string();

        let err = Vault::open(
            VaultConfig::new(Backend::local(), "tenant-a")
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("api.github.com").unwrap(),
                    Locator::parse_uri(&format!("file://{path}")).unwrap(),
                    header("Bearer {}"),
                ))
                .require_every_route(),
        )
        .expect_err("an empty file cannot become a credential");

        assert!(!err.is_soft(), "{contents:?} must fail closed");
    }
}

/// The narrow door refuses an unusable value too, so the ingress front door — whose
/// whole integration is one `Backend::resolve` — gets the refusal without holding the type.
#[test]
fn the_backend_door_refuses_an_unusable_value() {
    set_var("E2E_DOOR_EMPTY", "");
    let err = Backend::local()
        .resolve(&Locator::parse_uri("env://E2E_DOOR_EMPTY").unwrap())
        .expect_err("an empty value is not a secret");
    assert!(!err.is_soft(), "an unusable value fails closed");

    set_var("E2E_DOOR_WS", "  ");
    let err = Backend::local()
        .resolve(&Locator::parse_uri("env://E2E_DOOR_WS").unwrap())
        .expect_err("a whitespace-only value is not a secret");
    assert!(!err.is_soft());

    clear_var("E2E_DOOR_EMPTY");
    clear_var("E2E_DOOR_WS");
}

// ═══════════════════════════════════════════════════════════════════════════════
// credsd — the whole path through the public API, against a mocked daemon.
//
// A fake credsd daemon speaks the line-delimited JSON-RPC 2.0 protocol over a Unix domain socket.
// The test opens a Vault with a `credsd://` signed route, drives `attach_for`, and asserts a real
// SigV4 signature was produced from the daemon-vended credentials — socket connect, `credential/get`
// request, response parse, AWS delivery adapter, and signer, end to end.
// ═══════════════════════════════════════════════════════════════════════════════

mod credsd_e2e {
    use std::io::{BufRead, BufReader, Write};
    use std::os::unix::net::UnixListener;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::mpsc::Receiver;
    use std::thread::JoinHandle;

    use credentials::{
        CredentialError, Destination, DestinationPattern, Locator, Outbound, RouteSpec, Vault,
        VaultConfig, credsd_preflight,
    };

    const BEDROCK_HOST: &str = "bedrock-runtime.us-west-2.amazonaws.com";

    /// A `session_credentials` response for `credential/get`.
    fn ok_response() -> Vec<u8> {
        br#"{"jsonrpc":"2.0","id":1,"result":{"credential":"login","material":{"type":"session_credentials","access_key_id":"ASIACREDSDE2E","secret_access_key":"e2eSecretKeyMaterialExample","session_token":"e2eSessionTokenExample"},"expires_at":"2027-01-01T00:00:00Z","provenance":"minted_for_request"}}"#.to_vec()
    }

    /// A per-test socket path under the temp dir, unique across concurrent tests.
    fn socket_path() -> PathBuf {
        static COUNTER: AtomicU32 = AtomicU32::new(0);
        let nonce = COUNTER.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!("credsd-e2e-{}-{nonce}.sock", std::process::id()))
    }

    /// A fake daemon that accepts one connection, records the request line, and replies `response`.
    fn fake_daemon(
        path: &std::path::Path,
        response: Vec<u8>,
    ) -> (Receiver<Vec<u8>>, JoinHandle<()>) {
        let _ = std::fs::remove_file(path);
        let listener = UnixListener::bind(path).expect("bind the fake credsd socket");
        let (tx, rx) = std::sync::mpsc::channel();
        let handle = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept one connection");
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut request = Vec::new();
            reader
                .read_until(b'\n', &mut request)
                .expect("read the request line");
            let _ = tx.send(request);
            stream.write_all(&response).expect("write the response");
            stream.flush().expect("flush the response");
        });
        (rx, handle)
    }

    fn bedrock_request<'a>(headers: &'a [(String, String)]) -> Outbound<'a> {
        Outbound {
            destination: Destination {
                host: BEDROCK_HOST,
                port: 443,
                path: "/model/invoke",
            },
            method: "POST",
            url: "https://bedrock-runtime.us-west-2.amazonaws.com/model/invoke",
            query: "",
            headers,
            body: b"{}",
        }
    }

    /// An opaque `credsd://` route reads its access token once at open. The workload presents the
    /// phantom, the gateway attaches the real token, and later requests reach no daemon: the fake
    /// answers one connection, so a second fetch would fail.
    #[test]
    fn a_credsd_token_route_attaches_the_token_it_read_once_at_open() {
        let path = socket_path();
        let response = br#"{"jsonrpc":"2.0","id":1,"result":{"credential":"gh","material":{"type":"access_token","token":"ghp_e2eTokenExample","token_type":"Bearer"},"expires_at":null}}
"#
        .to_vec();
        let (rx, handle) = fake_daemon(path.as_path(), response);

        let opened = Vault::open(
            VaultConfig::new(credentials::Backend::local(), "tenant-e2e")
                .credsd_socket(path.clone())
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("api.github.com").unwrap(),
                    Locator::parse_uri("credsd://github").unwrap(),
                    credentials::InjectMode::header("Bearer {}", None).unwrap(),
                ))
                .require_every_route(),
        )
        .expect("the token route reads its token at open");
        let phantom = opened.phantoms()[0].token().to_string();
        assert!(
            !phantom.contains("ghp_e2eTokenExample"),
            "the phantom is not the token"
        );
        let vault = opened.into_vault();

        let request = rx.recv().expect("the daemon recorded the request");
        let value: serde_json::Value =
            serde_json::from_slice(request.trim_ascii_end()).expect("one JSON line");
        assert_eq!(value["method"], "credential/get");
        assert_eq!(value["params"]["credential"], "github");
        handle.join().expect("the daemon thread joins");
        let _ = std::fs::remove_file(&path);

        let headers = [("Authorization".to_string(), format!("Bearer {phantom}"))];
        for _ in 0..2 {
            let attachment = vault
                .attach_for(Outbound {
                    destination: Destination {
                        host: "api.github.com",
                        port: 443,
                        path: "/user",
                    },
                    method: "GET",
                    url: "https://api.github.com/user",
                    query: "",
                    headers: &headers,
                    body: b"",
                })
                .expect("the token attaches with no daemon")
                .expect("api.github.com is bound");
            let authorization = attachment
                .set_headers()
                .find(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
                .map(|(_, value)| value.to_string());
            assert_eq!(authorization.as_deref(), Some("Bearer ghp_e2eTokenExample"));
        }

        // An upstream that echoes the token has it scrubbed before the workload reads it.
        let body = b"{\"token\":\"ghp_e2eTokenExample\"}";
        let redactions = vault
            .redact_leaks(credentials::Inbound {
                destination: Destination {
                    host: "api.github.com",
                    port: 443,
                    path: "/user",
                },
                headers: &[],
                body,
            })
            .expect("the echoed token is found");
        let scrubbed = redactions.body().expect("the body held the token");
        assert!(
            !String::from_utf8_lossy(scrubbed).contains("ghp_e2eTokenExample"),
            "the echoed token is redacted"
        );
    }

    fn credsd_vault(socket: PathBuf) -> Vault {
        Vault::open(
            VaultConfig::new(credentials::Backend::local(), "tenant-e2e")
                .credsd_socket(socket)
                .route(RouteSpec::signed_aws(
                    DestinationPattern::parse("*.amazonaws.com").unwrap(),
                    Locator::parse_uri("credsd://prod-inference").unwrap(),
                ))
                .require_every_route(),
        )
        .expect("a credsd signed route registers at open without touching the daemon")
        .into_vault()
    }

    /// The full credsd path: the daemon receives `credential/get` for the credential, and the box
    /// signs the request with SigV4 from the vended session credentials.
    #[test]
    fn a_credsd_route_signs_with_the_vended_credentials() {
        let path = socket_path();
        let mut response = ok_response();
        response.push(b'\n'); // credsd newline-terminates every response line (protocol v1).
        let (rx, handle) = fake_daemon(path.as_path(), response);

        let vault = credsd_vault(path.clone());
        let attachment = vault
            .attach_for(bedrock_request(&[]))
            .expect("the signed resolve succeeds against the fake daemon")
            .expect("the amazonaws.com destination is bound");

        let authorization = attachment
            .set_headers()
            .find(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
            .map(|(_, value)| value.to_string())
            .expect("a signed route sets Authorization");
        assert!(
            authorization.starts_with("AWS4-HMAC-SHA256 "),
            "the credsd route produced a SigV4 signature: {authorization}"
        );
        assert!(
            authorization.contains("/us-west-2/bedrock/aws4_request"),
            "the signing scope derives from the host, not the credential: {authorization}"
        );
        // The vended session token rides as X-Amz-Security-Token.
        assert!(
            attachment
                .set_headers()
                .any(|(name, _)| name.eq_ignore_ascii_case("X-Amz-Security-Token")),
            "a session credential signs a security-token header"
        );
        // The real credential never appears as a header value.
        assert!(
            attachment
                .set_headers()
                .all(|(_, value)| !value.contains("e2eSecretKeyMaterialExample")),
            "the secret access key must never reach a header value"
        );

        // The daemon received exactly `credential/get` for the credential, with no profile, scope,
        // or claim.
        let request = rx.recv().expect("the daemon recorded one request");
        let value: serde_json::Value =
            serde_json::from_slice(request.trim_ascii_end()).expect("one JSON line");
        assert_eq!(value["method"], "credential/get");
        assert_eq!(value["params"]["credential"], "prod-inference");
        assert!(value["params"].get("profile").is_none());
        assert!(value["params"].get("scope").is_none());
        assert!(value["params"].get("claim").is_none());

        handle.join().expect("the daemon thread joins");
        let _ = std::fs::remove_file(&path);
    }

    /// The session token, holding `/`, `+`, and `=` so its percent-encoding differs from its text.
    const SIGNED_TOKEN: &str = "e2eSession/Token+Example=";
    const SIGNED_KEY_ID: &str = "ASIASIGNEDE2E";
    const SIGNED_SECRET: &str = "e2eSignedSecretKeyExample";

    /// Sign one request over the fake daemon, which vends the `SIGNED_*` credentials, and return
    /// the response scrubber that the signed attachment carries.
    fn signed_redactor() -> credentials::ResponseRedactor {
        let path = socket_path();
        let mut response = format!(
            r#"{{"jsonrpc":"2.0","id":1,"result":{{"credential":"login","material":{{"type":"session_credentials","access_key_id":"{SIGNED_KEY_ID}","secret_access_key":"{SIGNED_SECRET}","session_token":"{SIGNED_TOKEN}"}},"expires_at":"2027-01-01T00:00:00Z","provenance":"minted_for_request"}}}}"#
        )
        .into_bytes();
        response.push(b'\n');
        let (_rx, handle) = fake_daemon(path.as_path(), response);

        let (_, redactor) = credsd_vault(path.clone())
            .attach_with_redactor(bedrock_request(&[]))
            .expect("the signed resolve succeeds against the fake daemon")
            .expect("the amazonaws.com destination is bound");

        handle.join().expect("the daemon thread joins");
        let _ = std::fs::remove_file(&path);
        redactor.expect("a signed attachment carries a scrubber for its credentials")
    }

    /// Scan `body` as a response with `status`, in two chunks split mid-body.
    fn scrub(redactor: credentials::ResponseRedactor, status: u16, body: &str) -> String {
        let Some(mut redactor) = redactor.for_status(status) else {
            return body.to_string();
        };
        let (first, second) = body.as_bytes().split_at(body.len() / 2);
        let mut out = redactor.push(first);
        out.extend(redactor.push(second));
        out.extend(redactor.finish());
        String::from_utf8(out).expect("the scrubbed body stays UTF-8")
    }

    /// The bytes of `value` as S3 writes them in `<CanonicalRequestBytes>`.
    fn s3_hex(value: &str) -> String {
        value
            .bytes()
            .map(|byte| format!("{byte:02x}"))
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// A signed route's `SignatureDoesNotMatch` echo reaches the workload with the session token,
    /// the key id, and the secret key redacted from the text, the hex bytes, and the query.
    #[test]
    fn a_signed_route_error_echo_is_redacted_in_every_form() {
        let canonical = format!("x-amz-security-token:{SIGNED_TOKEN}\n");
        let percent = SIGNED_TOKEN
            .replace('/', "%2F")
            .replace('+', "%2B")
            .replace('=', "%3D");
        let body = format!(
            "<Error><Code>SignatureDoesNotMatch</Code><AWSAccessKeyId>{SIGNED_KEY_ID}</AWSAccessKeyId>\
             <CanonicalRequest>{canonical}</CanonicalRequest>\
             <CanonicalRequestBytes>{}</CanonicalRequestBytes>\
             <Query>X-Amz-Security-Token={percent}</Query><Secret>{SIGNED_SECRET}</Secret></Error>",
            s3_hex(&canonical),
        );

        let scrubbed = scrub(signed_redactor(), 403, &body);

        for (form, leaked) in [
            ("token text", SIGNED_TOKEN.to_string()),
            ("token hex", s3_hex(SIGNED_TOKEN)),
            ("token percent-encoded", percent.clone()),
            ("key id", SIGNED_KEY_ID.to_string()),
            ("secret key", SIGNED_SECRET.to_string()),
        ] {
            assert!(!scrubbed.contains(&leaked), "the {form} leaked: {scrubbed}");
        }
        assert!(scrubbed.contains("<Code>SignatureDoesNotMatch</Code>"));
    }

    /// A success response is scanned for the credentials' text only, so a streamed reply holds back
    /// no more than the credentials' length.
    #[test]
    fn a_signed_route_success_response_is_scanned_for_the_text_only() {
        let hex = s3_hex(SIGNED_TOKEN);
        let body =
            format!("{{\"echo\":\"{SIGNED_TOKEN}\",\"hex\":\"{hex}\",\"id\":\"{SIGNED_KEY_ID}\"}}");

        let scrubbed = scrub(signed_redactor(), 200, &body);

        assert!(
            !scrubbed.contains(SIGNED_TOKEN),
            "the token leaked: {scrubbed}"
        );
        assert!(
            !scrubbed.contains(SIGNED_KEY_ID),
            "the key id leaked: {scrubbed}"
        );
        assert!(
            scrubbed.contains(&hex),
            "a success response is not scanned for the hex form: {scrubbed}"
        );
    }

    /// The signed credentials are redacted from a response header too.
    #[test]
    fn a_signed_route_response_header_is_redacted() {
        let redactor = signed_redactor()
            .for_status(200)
            .expect("the text forms are scanned in a success response");
        let echoed = redactor
            .redact_header(&format!("token={SIGNED_TOKEN}; key={SIGNED_KEY_ID}"))
            .expect("the header held the credentials");
        assert_eq!(echoed, "token=[REDACTED]; key=[REDACTED]");
    }

    /// A relative credsd socket is refused when the vault opens, naming the path.
    #[test]
    fn a_relative_credsd_socket_is_refused_at_open() {
        let error = Vault::open(
            VaultConfig::new(credentials::Backend::local(), "t")
                .credsd_socket("relative/credsd.sock")
                .route(RouteSpec::signed_aws(
                    DestinationPattern::parse("*.amazonaws.com").unwrap(),
                    Locator::parse_uri("credsd://dev").unwrap(),
                )),
        )
        .expect_err("a relative socket path is a configuration error at open");
        assert!(!error.is_soft(), "a config refusal is hard");
        assert!(
            error.to_string().contains("relative/credsd.sock"),
            "the refusal names the path: {error}"
        );
    }

    /// An unreachable socket fails the per-request resolve, and the open still succeeds — a
    /// signed route resolves nothing at open.
    #[test]
    fn an_unreachable_credsd_socket_fails_the_request_not_the_open() {
        let path = socket_path(); // never bound
        let vault = credsd_vault(path);
        let error = vault
            .attach_for(bedrock_request(&[]))
            .expect_err("the socket is unreachable, so the resolve fails");
        assert!(!error.is_soft(), "an unreachable credsd is a hard failure");
        assert!(
            error.to_string().contains("prod-inference"),
            "the failure names the credential: {error}"
        );
    }

    /// A vault with no `credsd://` route never resolves the socket — the credsd machinery is
    /// inert when unused, so even a relative configured socket is ignored and the open succeeds.
    #[test]
    fn a_vault_with_no_credsd_route_ignores_the_socket() {
        super::set_var("E2E_BACKCOMPAT_TOKEN", "ghp_real");
        let opened = Vault::open(
            VaultConfig::new(credentials::Backend::local(), "t")
                .credsd_socket("relative/would-refuse-if-resolved.sock")
                .route(RouteSpec::opaque(
                    DestinationPattern::parse("api.github.com").unwrap(),
                    Locator::parse_uri("env://E2E_BACKCOMPAT_TOKEN").unwrap(),
                    credentials::InjectMode::header("Bearer {}".to_string(), None).unwrap(),
                )),
        )
        .expect("a vault with no credsd route opens regardless of the credsd socket");
        assert!(opened.skipped().is_empty());
        super::clear_var("E2E_BACKCOMPAT_TOKEN");
    }

    fn assert_unknown_credential(error: &CredentialError, credential: &str) {
        assert!(
            matches!(error, CredentialError::Credential(message)
            if message == &format!(
                "credsd has no credential {credential:?}, or this box is not authorized for it"
            )),
            "expected the daemon's unknown-credential mapping, got: {error}"
        );
    }

    #[test]
    fn a_daemon_unknown_credential_response_has_the_specific_mapping() {
        let path = socket_path();
        let response = b"{\"jsonrpc\":\"2.0\",\"id\":1,\"error\":{\"code\":-32000,\"message\":\"x\",\"data\":{\"code\":\"CREDENTIAL_NOT_FOUND\"}}}\n".to_vec();
        let (rx, handle) = fake_daemon(&path, response);
        let error = credsd_vault(path.clone())
            .attach_for(bedrock_request(&[]))
            .expect_err("the daemon refused the credential");
        assert_unknown_credential(&error, "prod-inference");
        let request: serde_json::Value = serde_json::from_slice(&rx.recv().unwrap()).unwrap();
        assert_eq!(
            request,
            serde_json::json!({
                "jsonrpc": "2.0",
                "id": 1,
                "method": "credential/get",
                "params": { "credential": "prod-inference" },
            })
        );
        handle.join().unwrap();
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn unrelated_daemon_failures_cannot_satisfy_the_unknown_credential_assertion() {
        for (response, expected_message) in [
            ("not-json", "credsd returned a malformed response"),
            (
                r#"{"jsonrpc":"2.0","id":1,"error":{"code":-32000,"message":"fixture error","data":{"code":"INTERNAL"}}}"#,
                "credsd reported an internal error",
            ),
            (
                r#"{"jsonrpc":"2.0","id":1,"result":{}}"#,
                "credsd returned a malformed response",
            ),
        ] {
            let path = socket_path();
            let (rx, handle) = fake_daemon(&path, format!("{response}\n").into_bytes());
            let error = credsd_vault(path.clone())
                .attach_for(bedrock_request(&[]))
                .expect_err("the unrelated daemon failure must fail the request");
            assert!(!error.is_soft());
            let message = match &error {
                CredentialError::Credential(message) | CredentialError::KeystoreAccess(message) => {
                    message
                }
                other => panic!("the fixture reached an unexpected error: {other}"),
            };
            assert_eq!(
                message,
                &format!("{expected_message} for credential \"prod-inference\"")
            );
            rx.recv().expect("the daemon received the request");
            handle.join().unwrap();
            std::fs::remove_file(path).unwrap();
            assert!(
                std::panic::catch_unwind(|| assert_unknown_credential(&error, "prod-inference"))
                    .is_err(),
                "an unrelated daemon failure must fail the live response assertion"
            );
        }
    }

    #[test]
    fn a_stale_socket_cannot_satisfy_the_unknown_credential_assertion() {
        let path = socket_path();
        drop(UnixListener::bind(&path).expect("create an owned stale socket"));
        assert!(path.exists());
        let error = credsd_vault(path.clone())
            .attach_for(bedrock_request(&[]))
            .expect_err("no daemon listens on this socket");
        assert!(matches!(error, CredentialError::KeystoreAccess(_)));
        assert!(
            std::panic::catch_unwind(|| assert_unknown_credential(&error, "prod-inference"))
                .is_err(),
            "a transport failure must fail the live test's response assertion"
        );
        let _ = std::fs::remove_file(path);
    }

    /// **A live daemon serves a token route.** Set `CREDSD_SOCKET` and `CREDSD_TEST_TOKEN_CREDENTIAL`
    /// to an `access_token` credential the daemon serves, and `CREDSD_TEST_TOKEN` to its value. The
    /// preflight passes, the vault reads the token at open, the gateway attaches it in place of the
    /// phantom, and a credential the daemon does not serve fails the open. Skipped when unset.
    #[test]
    fn a_live_daemon_serves_a_token_route() {
        let var = |name: &str| std::env::var(name).ok().filter(|value| !value.is_empty());
        let (Some(socket), Some(credential), Some(token)) = (
            var("CREDSD_SOCKET"),
            var("CREDSD_TEST_TOKEN_CREDENTIAL"),
            var("CREDSD_TEST_TOKEN"),
        ) else {
            eprintln!(
                "skipping: CREDSD_SOCKET, CREDSD_TEST_TOKEN_CREDENTIAL, or CREDSD_TEST_TOKEN is absent"
            );
            return;
        };
        let socket = PathBuf::from(socket);
        credsd_preflight(Some(&socket), &[], &[&credential])
            .expect("the daemon serves the token credential as an access token");
        let route = |reference: &str| {
            RouteSpec::opaque(
                DestinationPattern::parse("api.github.com").unwrap(),
                Locator::parse_uri(reference).unwrap(),
                credentials::InjectMode::header("Bearer {}", None).unwrap(),
            )
        };
        let opened = Vault::open(
            VaultConfig::new(credentials::Backend::local(), "tenant-e2e")
                .credsd_socket(socket.clone())
                .route(route(&format!("credsd://{credential}")))
                .require_every_route(),
        )
        .expect("the token route reads the live token at open");
        let phantom = opened.phantoms()[0].token().to_string();
        let vault = opened.into_vault();
        let headers = [("Authorization".to_string(), format!("Bearer {phantom}"))];
        let (attachment, redactor) = vault
            .attach_with_redactor(Outbound {
                destination: Destination {
                    host: "api.github.com",
                    port: 443,
                    path: "/user",
                },
                method: "GET",
                url: "https://api.github.com/user",
                query: "",
                headers: &headers,
                body: b"",
            })
            .expect("the token attaches")
            .expect("api.github.com is bound");
        let authorization = attachment
            .set_headers()
            .find(|(name, _)| name.eq_ignore_ascii_case("Authorization"))
            .and_then(|(_, value)| value.strip_prefix("Bearer "));
        assert!(authorization == Some(token.as_str()), "unexpected token");
        assert!(redactor.unwrap().redact_header(&token).as_deref() == Some("[REDACTED]"));

        let missing = format!("strands-e2e-nonexistent-{}", std::process::id());
        let error = Vault::open(
            VaultConfig::new(credentials::Backend::local(), "tenant-e2e")
                .credsd_socket(socket)
                .route(route(&format!("credsd://{missing}"))),
        )
        .expect_err("a credential the daemon does not serve fails the open");
        assert_unknown_credential(&error, &missing);
    }

    /// A configured fixture proves caller access before the unknown-credential request.
    #[test]
    fn a_live_daemon_maps_an_unknown_credential_to_a_hard_failure() {
        let explicit_socket = std::env::var_os("CREDSD_SOCKET")
            .filter(|value| !value.is_empty())
            .map(PathBuf::from);
        let known_credential = std::env::var("CREDSD_TEST_CREDENTIAL")
            .ok()
            .filter(|value| !value.trim().is_empty());
        // `CREDSD_SOCKET` alone may be set for the token test, so only this test's own credential
        // makes it run, and from here a daemon that does not answer is a failure.
        let Some(known_credential) = known_credential else {
            eprintln!("skipping: CREDSD_TEST_CREDENTIAL is absent");
            return;
        };
        credsd_preflight(explicit_socket.as_deref(), &[&known_credential], &[])
            .expect("the fixture must answer health and authorize the caller's known credential");
        let credential = format!("strands-e2e-nonexistent-{}", std::process::id());
        assert_ne!(credential, known_credential);
        let mut config = VaultConfig::new(credentials::Backend::local(), "tenant-e2e")
            .route(RouteSpec::signed_aws(
                DestinationPattern::parse("*.amazonaws.com").unwrap(),
                Locator::parse_uri(&format!("credsd://{credential}")).unwrap(),
            ))
            .require_every_route();
        if let Some(socket) = explicit_socket {
            config = config.credsd_socket(socket);
        }
        let vault = Vault::open(config)
            .expect("a credsd signed route registers at open without touching the daemon")
            .into_vault();
        let error = vault
            .attach_for(bedrock_request(&[]))
            .expect_err("a credential the daemon does not hold must fail");
        assert_unknown_credential(&error, &credential);
    }
}
