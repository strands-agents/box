//! The two decisions an MCP server meets: may it run, and may this request be made.

use std::io;

use egress_gateway::McpTarget;
use policy::{
    Decision, GovernedBox, PendingToolResponse, PolicyEngine, Principal, Request, RequestId,
};
use serde_json::Value;

use crate::record::config::mcp::McpServer;
use crate::run::telemetry::{EffectiveDecision, McpToolCallRecord, capture_policy_action};

/// Resolve this launch to the server whose command, as Box starts it, the launch spells.
pub(crate) fn admit_server<'a>(
    declared: &'a [McpServer],
    program: &str,
    arguments: &[String],
    launched: impl Fn(&McpServer) -> Option<Vec<String>>,
) -> io::Result<Option<&'a McpServer>> {
    use crate::record::config::mcp::{for_command, on_program};

    if let Some(server) = for_command(declared, program, arguments, &launched) {
        return Ok(Some(server));
    }
    let mut matches = declared.iter().filter(|server| {
        server.has_argument_wildcards()
            && server.program() == program
            && launched(server)
                .is_some_and(|expanded| server.matches_arguments(arguments, &expanded))
    });
    if let Some(server) = matches.next() {
        if let Some(other) = matches.next() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                format!(
                    "MCP command matches multiple servers: {}, {}; no server starts",
                    server.name, other.name
                ),
            ));
        }
        return Ok(Some(server));
    }
    if on_program(declared, program).next().is_some()
        && on_program(declared, program).all(|server| launched(server).is_some())
    {
        return Ok(None);
    }
    let received = std::iter::once(program.to_string())
        .chain(arguments.iter().cloned())
        .collect::<Vec<_>>();
    let received = bounded(&received);
    let named = bounded(std::slice::from_ref(&program.to_string()));
    let servers = on_program(declared, program)
        .map(|server| match launched(server) {
            Some(_) => server.name.clone(),
            None => format!("{} (its `command` does not expand)", server.name),
        })
        .collect::<Vec<_>>();
    let reason = if servers.is_empty() {
        format!(
            "no MCP server declares \"{received}\"; no `[mcp.<name>]` table in box.toml declares \
             the program \"{named}\", so the box placed no alias for it"
        )
    } else {
        format!(
            "no MCP server declares \"{received}\"; servers on {named}: {}",
            servers.join(", ")
        )
    };
    Err(io::Error::new(io::ErrorKind::PermissionDenied, reason))
}

/// The most characters of a received command a refusal prints.
const RECEIVED_LIMIT: usize = 256;

/// `words` cut to [`RECEIVED_LIMIT`] characters, then spelled, then marked with `...` when cut.
fn bounded(words: &[String]) -> String {
    use crate::record::config::mcp::spelled;

    let mut budget = RECEIVED_LIMIT;
    let mut kept = Vec::new();
    let mut cut = false;
    for word in words {
        if budget == 0 {
            cut = true;
            break;
        }
        if word.chars().nth(budget).is_some() {
            kept.push(word.chars().take(budget).collect::<String>());
            cut = true;
            break;
        }
        budget -= word.chars().count();
        kept.push(word.clone());
    }
    let mut text = spelled(&kept);
    if cut {
        text.push_str("...");
    }
    text
}

/// Decide one frame, if it asks the server to do anything.
pub(super) fn admit_tool_call(
    policy: &PolicyEngine,
    governed: &GovernedBox,
    principal: &Principal,
    server: &str,
    frame: &str,
    recorder: &crate::run::telemetry::DecisionRecorder,
) -> io::Result<McpRequestAdmission> {
    let correlation = telemetry::Correlation::from_mcp(frame);
    correlation.during(|| {
        let target = McpTarget::of_stdio_request(frame.as_bytes()).inspect_err(|refusal| {
            recorder.record(EffectiveDecision::enforcement_deny(
                r#"Box::Action::"mcp:call""#,
                server,
                "mcp-frame",
                refusal.to_string(),
            ));
        })?;
        let Some(target) = target else {
            return Ok(McpRequestAdmission::Undecided);
        };
        // Every decided `tools/call` states its own arguments, whichever gate refuses it, so a
        // reader learns what was asked for and not only what was judged.
        let tool_call = target.tool().and_then(|tool| {
            recorder.mcp_tool_called(server, tool, &target.arguments, correlation.clone())
        });

        let (decision, request_id) = policy.decide(
            governed,
            principal,
            &Request::McpCall {
                server,
                method: target.method(),
                tool: target.tool(),
                prompt: target.prompt(),
                uri: target.uri(),
                // Gate one: the coarse `mcp:call`. The per-tool refinement is gate two, below.
                arguments: None,
            },
        );
        let reported = target.reported();
        let resource = format!("{server}/{reported}");
        let coarse =
            EffectiveDecision::from_policy(r#"Box::Action::"mcp:call""#, &resource, &decision);
        match &decision {
            Decision::Allow { .. } => {}
            Decision::Deny {
                reason: policy::DenyReason::PolicyPending,
                ..
            } => {
                return Ok(McpRequestAdmission::PolicyPending(
                    coarse,
                    io::Error::new(io::ErrorKind::PermissionDenied, decision.to_string()),
                    tool_call,
                ));
            }
            refused => {
                end_refused(tool_call);
                return Ok(McpRequestAdmission::Denied {
                    decision: coarse,
                    refusal: request_refusal(refused, target.method()),
                });
            }
        }

        let request_id = request_id.ok_or_else(|| {
            io::Error::other("permitted MCP request has no committed request token")
        })?;

        // Gate two: the server-namespaced per-tool refinement for a `tools/call`.
        // It rides the coarse allow unless a `forbid` on the tool or its arguments matches; an
        // undeclared tool is unaffected. The arguments are typed against the composed schema.
        if let Some(tool) = target.tool() {
            let arguments: Value = serde_json::from_str(&target.arguments).map_err(|error| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("MCP tool arguments are not valid JSON: {error}"),
                )
            })?;
            let mut tool_response = None;
            let (refined, refined_action) = capture_policy_action(|| {
                let (decision, pending) =
                    policy.refine_tool_call(governed, principal, server, tool, &arguments);
                tool_response = pending;
                decision
            });
            match &refined {
                Decision::Deny { .. } => {
                    end_refused(tool_call);
                    return Ok(McpRequestAdmission::Denied {
                        decision: EffectiveDecision::from_policy(
                            refined_action
                                .unwrap_or_else(|| r#"Box::Action::"mcp:call""#.to_string()),
                            &resource,
                            &refined,
                        ),
                        refusal: request_refusal(&refined, target.method()),
                    });
                }
                // In log-only mode the coarse gate's denial did not stop the per-tool gate, so the
                // first denial log-only mode let through decides the record.
                Decision::Allow { .. } if decision.would_deny().is_some() => {
                    return Ok(McpRequestAdmission::Allowed(
                        coarse.with_would_deny(crate::run::telemetry::would_deny_ids([
                            &decision, &refined,
                        ])),
                        request_id,
                        tool_response,
                        tool_call,
                    ));
                }
                Decision::Allow { rule, .. } if rule.as_str() != policy::RuleId::DEFAULT_DENY => {
                    return Ok(McpRequestAdmission::Allowed(
                        EffectiveDecision::from_policy(
                            refined_action
                                .unwrap_or_else(|| r#"Box::Action::"mcp:call""#.to_string()),
                            resource,
                            &refined,
                        ),
                        request_id,
                        tool_response,
                        tool_call,
                    ));
                }
                Decision::Allow { .. } => {
                    return Ok(McpRequestAdmission::Allowed(
                        coarse,
                        request_id,
                        tool_response,
                        tool_call,
                    ));
                }
            }
        }
        Ok(McpRequestAdmission::Allowed(
            coarse, request_id, None, tool_call,
        ))
    })
}

/// End the record of a call that never ran, which records no completion.
fn end_refused(tool_call: Option<McpToolCallRecord>) {
    if let Some(record) = tool_call {
        record.refused();
    }
}

pub(super) fn request_refusal(decision: &Decision, method: &str) -> io::Error {
    const CONTEXT_LIMIT: usize = 128;
    let truncated = if method.chars().nth(CONTEXT_LIMIT).is_some() {
        "..."
    } else {
        ""
    };
    let method = method
        .chars()
        .take(CONTEXT_LIMIT)
        .flat_map(char::escape_debug)
        .collect::<String>();
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        format!("{decision} ({method}{truncated})"),
    )
}

pub(super) enum McpRequestAdmission {
    Undecided,
    /// The coarse `mcp:call` request, the per-tool response an allowed `tools/call` owes, and
    /// the call's record, which its reply ends.
    Allowed(
        EffectiveDecision,
        RequestId,
        Option<PendingToolResponse>,
        Option<McpToolCallRecord>,
    ),
    /// A call refused while policy loads, unless the caller admits it as a bootstrap call; either
    /// way the caller ends its record.
    PolicyPending(EffectiveDecision, io::Error, Option<McpToolCallRecord>),
    Denied {
        decision: EffectiveDecision,
        refusal: io::Error,
    },
}

/// Make the JSON-RPC response for a policy-denied request, with optional structured data.
pub(crate) fn policy_denial_response_with_data(
    frame: &str,
    message: &str,
    data: Option<&serde_json::Value>,
) -> Option<String> {
    egress_gateway::mcp_denial_response_with_data(frame.as_bytes(), message, data)
        .map(|response| format!("{response}\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;
    use std::sync::Arc;

    use policy::Outcome;
    use serde_json::json;

    use crate::test_support::{open_policy, open_policy_with_mcp_schemas};

    /// The declared set, as `box.toml`'s `[[mcp]]` array reaches the broker.
    fn declared() -> Vec<McpServer> {
        let servers = vec![
            McpServer {
                argument_wildcards: false,
                name: "issues-mcp".to_string(),
                command: vec!["issues-mcp".to_string()],
            },
            McpServer {
                argument_wildcards: false,
                name: "aws-mcp".to_string(),
                command: vec!["uvx".to_string(), "mcp-proxy-for-aws@latest".to_string()],
            },
            McpServer {
                argument_wildcards: false,
                name: "fetch".to_string(),
                command: vec!["uvx".to_string(), "mcp-server-fetch".to_string()],
            },
        ];
        crate::record::config::mcp::validate_authored(&servers)
            .expect("the fixture is a valid authored array");
        servers
    }

    fn policy(text: &str) -> PolicyEngine {
        open_policy(vec![policy::Policy {
            origin: PathBuf::from("mcp.dw"),
            text: text.to_string(),
        }])
    }

    fn tool_policy(text: &str) -> PolicyEngine {
        let schema =
            policy::generate_mcp_schema("issues-mcp", TOOLS).expect("the MCP schema generates");
        open_policy_with_mcp_schemas(
            vec![policy::Policy {
                origin: PathBuf::from("mcp.dw"),
                text: text.to_string(),
            }],
            &[schema],
        )
        .observed_by(Arc::new(crate::run::telemetry::PolicyDecisionObserver))
    }

    /// Admit through an **alias**, named for the declared program, with the arguments it received.
    fn admit(program: &str, arguments: &[&str]) -> io::Result<Option<McpServer>> {
        let arguments = arguments
            .iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>();
        admit_server(&declared(), program, &arguments, |server| {
            Some(server.arguments().to_vec())
        })
        .map(|server| server.cloned())
    }

    #[test]
    fn wildcard_matching_skips_only_whole_star_arguments_after_opt_in() {
        let servers = vec![McpServer {
            argument_wildcards: true,
            name: "test".into(),
            command: words(&["server", "--token", "*", "prefix*", "*"]),
        }];
        let mut literal = servers.clone();
        literal[0].argument_wildcards = false;
        let launch = |server: &McpServer| Some(server.arguments().to_vec());
        for value in ["runtime", "", "${ANYTHING:-default}", "two words", "*"] {
            let args = words(&["--token", value, "prefix*", "second"]);
            assert!(
                admit_server(&servers, "server", &args, launch)
                    .is_ok_and(|server| server.is_some())
            );
            assert!(
                admit_server(&literal, "server", &args, launch)
                    .unwrap()
                    .is_none()
            );
        }
        for (program, args) in [
            ("server", words(&["--other", "x", "prefix*", "y"])),
            ("server", words(&["--token", "x", "prefix-expanded", "y"])),
            ("server", words(&["--token", "x", "prefix*"])),
            ("server", words(&["--token", "x", "prefix*", "y", "extra"])),
        ] {
            assert!(
                admit_server(&servers, program, &args, launch)
                    .unwrap()
                    .is_none()
            );
        }
        assert!(
            admit_server(&literal, "server", literal[0].arguments(), launch)
                .is_ok_and(|server| server.is_some())
        );
    }

    #[test]
    fn wildcard_matching_refuses_ambiguity_and_keeps_fixed_argument_expansion() {
        let one = McpServer {
            argument_wildcards: true,
            name: "one".into(),
            command: words(&["server", "${OTEL_EXPORTER_OTLP_PROTOCOL}", "*"]),
        };
        let other = McpServer {
            argument_wildcards: true,
            name: "other".into(),
            command: words(&["server", "*", "value"]),
        };
        let launch = |server: &McpServer| {
            Some(
                server
                    .arguments()
                    .iter()
                    .map(|argument| {
                        argument.replace("${OTEL_EXPORTER_OTLP_PROTOCOL}", "http/protobuf")
                    })
                    .collect(),
            )
        };
        for args in [
            words(&["${OTEL_EXPORTER_OTLP_PROTOCOL}", "value"]),
            words(&["http/protobuf", "value"]),
        ] {
            assert!(
                admit_server(std::slice::from_ref(&one), "server", &args, launch)
                    .is_ok_and(|server| server.is_some())
            );
        }
        assert!(
            admit_server(
                std::slice::from_ref(&one),
                "server",
                &words(&["wrong", "value"]),
                launch
            )
            .unwrap()
            .is_none()
        );
        assert!(
            admit_server(
                std::slice::from_ref(&one),
                "server",
                &words(&["http/protobuf", "value"]),
                |_| None
            )
            .is_err()
        );
        let error = admit_server(
            &[one, other],
            "server",
            &words(&["http/protobuf", "value"]),
            launch,
        )
        .unwrap_err();
        assert!(error.to_string().contains("multiple servers"));

        let patterns = [
            McpServer {
                argument_wildcards: true,
                name: "one".into(),
                command: words(&["server", "*", "value"]),
            },
            McpServer {
                argument_wildcards: true,
                name: "two".into(),
                command: words(&["server", "*", "*"]),
            },
        ];
        assert!(
            admit_server(&patterns, "server", &words(&["*", "value"]), launch)
                .unwrap_err()
                .to_string()
                .contains("multiple servers")
        );
    }

    #[test]
    fn exact_commands_win_over_wildcards_in_either_declaration_order() {
        let exact = McpServer {
            argument_wildcards: true,
            name: "exact".into(),
            command: words(&["server", "${OTEL_EXPORTER_OTLP_PROTOCOL}"]),
        };
        let wildcard = McpServer {
            argument_wildcards: true,
            name: "wildcard".into(),
            command: words(&["server", "*"]),
        };
        let launch = |server: &McpServer| {
            Some(
                server
                    .arguments()
                    .iter()
                    .map(|argument| {
                        argument.replace("${OTEL_EXPORTER_OTLP_PROTOCOL}", "http/protobuf")
                    })
                    .collect(),
            )
        };
        for servers in [
            [wildcard.clone(), exact.clone()],
            [exact.clone(), wildcard.clone()],
        ] {
            for value in ["${OTEL_EXPORTER_OTLP_PROTOCOL}", "http/protobuf"] {
                assert_eq!(
                    admit_server(&servers, "server", &words(&[value]), launch)
                        .unwrap()
                        .unwrap()
                        .name,
                    "exact",
                );
            }
            assert_eq!(
                admit_server(&servers, "server", &words(&["other"]), launch)
                    .unwrap()
                    .unwrap()
                    .name,
                "wildcard",
            );
        }
    }

    #[test]
    fn literal_star_entry_remains_exact_beside_an_enabled_pattern() {
        let pattern = McpServer {
            name: "pattern".into(),
            command: words(&["server", "--token", "*"]),
            argument_wildcards: true,
        };
        let literal = McpServer {
            name: "literal".into(),
            argument_wildcards: false,
            ..pattern.clone()
        };
        for servers in [[pattern.clone(), literal.clone()], [literal, pattern]] {
            let launch = |server: &McpServer| Some(server.arguments().to_vec());
            crate::record::config::mcp::refuse_a_shared_command(&servers, launch).unwrap();
            crate::record::config::mcp::refuse_overlapping_wildcard_commands(&servers, launch)
                .unwrap();
            for (value, selected) in [("*", "literal"), ("runtime", "pattern")] {
                assert_eq!(
                    admit_server(&servers, "server", &words(&["--token", value]), launch)
                        .unwrap()
                        .unwrap()
                        .name,
                    selected
                );
            }
            let only_literal = servers
                .iter()
                .find(|server| !server.argument_wildcards)
                .unwrap();
            assert!(
                admit_server(
                    std::slice::from_ref(only_literal),
                    "server",
                    &words(&["--token", "runtime"]),
                    launch
                )
                .unwrap()
                .is_none()
            );
        }
    }

    const TOOLS: &str = r#"
    {
        "result": {
            "tools": [
                {
                    "name": "SearchIssues",
                    "description": "Search issues",
                    "inputSchema": {
                        "type": "object",
                        "properties": {"query": {"type": "string"}},
                        "required": ["query"]
                    }
                },
                {
                    "name": "AddComment",
                    "description": "Add a comment",
                    "inputSchema": {
                        "type": "object",
                        "properties": {}
                    }
                }
            ]
        }
    }
    "#;

    /// A declared server resolves to the argv the file fixed.
    #[test]
    fn a_declared_server_resolves_to_the_files_own_argv() {
        // Through `uvx`, because that is the alias the harness executes for this server.
        let admitted = admit("uvx", &["mcp-proxy-for-aws@latest"])
            .expect("uvx is declared")
            .unwrap();
        assert_eq!(admitted.program(), "uvx");
        assert_eq!(
            admitted.name, "aws-mcp",
            "the reported identity is the server's name, which is what a rule reads"
        );
        assert_eq!(
            admitted.arguments(),
            ["mcp-proxy-for-aws@latest"],
            "the argv comes from box.toml, never from the agent"
        );
        assert_eq!(
            admit("uvx", &["mcp-server-fetch"])
                .expect("the second server on uvx is declared")
                .unwrap()
                .name,
            "fetch",
            "the arguments select the server among those on one program"
        );
    }

    /// **An undeclared program is refused, and that refusal is the whole floor.**
    ///
    /// The box places one alias per declared program, so an undeclared program names nothing the box
    #[test]
    fn an_undeclared_program_is_refused() {
        for undeclared in ["not-in-the-file", "aws-mcp"] {
            let refusal = admit(undeclared, &[])
                .expect_err("a program the file does not declare must be refused")
                .to_string();
            assert!(
                refusal.contains(&format!("no MCP server declares \"{undeclared}\"")),
                "{undeclared:?} must be refused as undeclared: {refusal}"
            );
            assert!(
                refusal.contains("no alias"),
                "the refusal must say the box placed no alias for it: {refusal}"
            );
        }
    }

    #[test]
    fn an_unmatched_call_on_a_declared_program_selects_ordinary_execution() {
        for arguments in [
            &["-y", "some-other-server"][..],
            &[],
            &["mcp-proxy-for-aws@latest", "--extra"],
        ] {
            assert!(admit("uvx", arguments).unwrap().is_none());
        }
    }

    /// A server whose command does not expand never matches, and the refusal names it.
    #[test]
    fn a_server_whose_command_does_not_expand_is_named_and_never_matches() {
        let refusal = admit_server(
            &declared(),
            "uvx",
            &words(&["mcp-server-fetch"]),
            |server| (server.name != "fetch").then(|| server.arguments().to_vec()),
        )
        .expect_err("a command that does not expand matches nothing")
        .to_string();
        assert!(
            refusal.ends_with("; servers on uvx: aws-mcp, fetch (its `command` does not expand)"),
            "{refusal}"
        );
    }

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(ToString::to_string).collect()
    }

    /// A refusal quotes and escapes each received word.
    #[test]
    fn a_refusal_spells_each_word_unambiguously() {
        let text = admit("bad", &["a b", "", "c\u{1b}[2J", "it's"])
            .expect_err("undeclared")
            .to_string();
        assert!(
            text.contains(r#""bad 'a b' '' c\u{1b}[2J it\'s""#),
            "{text}"
        );
    }

    /// A long received command is cut short.
    #[test]
    fn a_long_received_command_is_cut_short() {
        let long = "x".repeat(crate::run::broker::protocol::MAX_FRAME_BYTES);
        let text = admit("bad", &[long.as_str()])
            .expect_err("undeclared")
            .to_string();
        assert!(text.len() < 1024, "{} bytes", text.len());
        assert!(text.contains("..."), "{text}");
    }

    /// A long undeclared program is cut short.
    #[test]
    fn a_long_undeclared_program_is_cut_short() {
        let long = "p".repeat(crate::run::broker::protocol::MAX_FRAME_BYTES);
        let text = admit(&long, &[]).expect_err("undeclared").to_string();
        assert!(text.len() < 1024, "{} bytes", text.len());
        assert_eq!(text.matches("...").count(), 2, "{text}");
    }

    /// A cut command keeps each escape whole.
    #[test]
    fn a_cut_command_keeps_each_escape_whole() {
        let control = "\u{1b}".repeat(RECEIVED_LIMIT);
        let text = admit("bad", &[control.as_str()])
            .expect_err("undeclared")
            .to_string();
        let printed = format!("\"bad {}...\"", r"\u{1b}".repeat(RECEIVED_LIMIT - 3));
        assert!(text.contains(&printed), "{text}");
    }

    fn call(policy: &PolicyEngine, frame: &str) -> io::Result<Option<String>> {
        let reported = McpTarget::of_stdio_request(frame.as_bytes())?
            .map(|target| target.reported().to_string());
        match admit_tool_call(
            policy,
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "issues-mcp",
            frame,
            &crate::run::telemetry::DecisionRecorder::discarding(),
        )? {
            McpRequestAdmission::Undecided => Ok(None),
            McpRequestAdmission::Allowed(..) => Ok(reported),
            McpRequestAdmission::PolicyPending(_, refusal, _) => Err(refusal),
            McpRequestAdmission::Denied { refusal, .. } => Err(refusal),
        }
    }

    /// **No `uri` pattern names one origin and only that origin, while a port spelling is unfolded.**
    ///
    /// `docs/design/mcp.md` states this, and nothing pinned it. A pattern that keeps the path
    /// separator matches no port spelling, because the canonical form puts the port before the
    /// `/`. A pattern that ends at the host's last character matches every port spelling and
    /// every host that starts with those characters. Neither reaches an empty userinfo.
    #[test]
    fn a_uri_like_pattern_cannot_name_one_origin_and_only_that_origin() {
        let read = |uri: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
            )
        };
        let forbids = |pattern: &str| {
            policy(&format!(
                r#"permit (principal, action == Box::Action::"mcp:call", resource)
                   when {{ context.input.server == "issues-mcp" }};
                   @id("forbid_notes")
                   forbid (principal, action == Box::Action::"mcp:call", resource)
                   when {{ context.input has uri && context.input.uri like "{pattern}" }};"#
            ))
        };

        // The pattern the page used to recommend. It matches the plain spelling and nothing else.
        let with_separator = forbids("https://notes/*");
        assert!(call(&with_separator, &read("https://notes/page")).is_err());
        for reaches_the_same_origin in [
            "https://notes:0443/page",
            "https://notes:08080/page",
            "https://notes:/page",
        ] {
            assert!(
                call(&with_separator, &read(reaches_the_same_origin)).is_ok(),
                "a pattern holding the path separator matches no port spelling: \
                 {reaches_the_same_origin}"
            );
        }

        // The pattern that does reach them, and what else it reaches with them.
        let host_prefix = forbids("https://notes*");
        for port_spelling in [
            "https://notes/page",
            "https://notes:0443/page",
            "https://notes:08080/page",
            "https://notes:/page",
        ] {
            assert!(
                call(&host_prefix, &read(port_spelling)).is_err(),
                "a host-prefix pattern matches every port spelling: {port_spelling}"
            );
        }
        for another_host in [
            "https://notes.example.com/page",
            "https://notes-staging/page",
        ] {
            assert!(
                call(&host_prefix, &read(another_host)).is_err(),
                "and every host that starts with those characters: {another_host}"
            );
        }

        // A userinfo put the host out of BOTH patterns' reach, because the canonical form spells
        // it before the host. That is refused at the door under these schemes now (RFC 9110
        // §4.2.4), so no pattern has to reach it and the request never gets a decision.
        for carries_userinfo in [
            "https://@notes/page",
            "https://user@notes/page",
            "https://a@notes/page",
            "https://user:pass@notes/page",
            "https://user:@notes/page",
        ] {
            assert!(
                call(&with_separator, &read(carries_userinfo)).is_err(),
                "a userinfo is refused, so no pattern has to reach it: {carries_userinfo}"
            );
            assert!(
                call(&host_prefix, &read(carries_userinfo)).is_err(),
                "and the same under the host-prefix pattern: {carries_userinfo}"
            );
        }
    }

    /// **The `file:` pattern the design page recommends is a SUFFIX match, in a `forbid` only.**
    ///
    /// Under `file:` the authority is not load-bearing: Node and the Rust `url` crate refuse every
    /// host but an empty one and `localhost`, and Python's `url2pathname` ignores the host, so any
    /// host reaches the local path. The page therefore gives a `forbid` a pattern that allows any
    /// authority. `*` matches a `/` too, so the pattern also reaches a DEEPER path ending in the
    /// same characters — which refuses more than the rule names, and is why the page says not to
    /// use the shape in a `permit`.
    #[test]
    fn a_file_forbid_pattern_is_a_suffix_match_across_every_authority() {
        let guards_path = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               @id("forbid_env_any_authority")
               forbid (principal, action == Box::Action::"mcp:call", resource)
               when { context.input has uri && context.input.uri like "file://*/home/op/.env" };"#,
        );
        let read = |uri: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
            )
        };
        for spelling in [
            // The local spellings, which fold to an empty authority.
            "file:///home/op/.env",
            "file:/home/op/.env",
            "file://localhost/home/op/.env",
            "file://127.0.0.1/home/op/.env",
            "file://[::1]/home/op/.env",
            "file://[::0001]/home/op/.env",
            // A non-local authority, which the box keeps and `url2pathname` ignores.
            "file://notes/home/op/.env",
            "file://example.com/home/op/.env",
            "file://[::2]/home/op/.env",
            "file://127.1/home/op/.env",
            "file://10.0.0.5/home/op/.env",
        ] {
            assert!(
                call(&guards_path, &read(spelling)).is_err(),
                "the recommended pattern must reach every authority: {spelling}"
            );
        }
        // An encoded slash reached the guarded file past both the exact and the suffix forbid,
        // because two of three resolvers decode it into a separator. It is refused at the door now,
        // so the pattern no longer has to carry it.
        for encoded_slash in [
            "file:///home/op%2F.env",
            "file:///home%2Fop/.env",
            "file://notes/home/op%2f.env",
            "file:///srv/x/home/op%2F.env",
        ] {
            assert!(
                call(&guards_path, &read(encoded_slash)).is_err(),
                "an encoded slash must not reach the file: {encoded_slash}"
            );
        }
        // `*` crosses a `/`, so a deeper path ending in the same characters is refused too. That
        // is the over-reach the page warns about, and it is the safe direction in a `forbid`.
        for deeper in [
            "file:///srv/backup/home/op/.env",
            "file:///tmp/x/home/op/.env",
            "file://notes/srv/backup/home/op/.env",
        ] {
            assert!(
                call(&guards_path, &read(deeper)).is_err(),
                "the pattern is a suffix match, so a deeper path is refused too: {deeper}"
            );
        }
        // What it does NOT reach: a path that does not end in those characters.
        for reads in [
            "file:///home/op/.env.example",
            "file:///home/op/other/.env.bak",
            "file:///etc/passwd",
        ] {
            assert_eq!(
                call(&guards_path, &read(reads)).expect("permitted"),
                Some(reads.to_string()),
                "a path the pattern does not end on still reads: {reads}"
            );
        }
    }

    const SEARCH: &str = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call",
        "params":{"name":"SearchIssues","arguments":{"query":"x"}}}"#;
    const COMMENT: &str = r#"{"jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"AddComment","arguments":{}}}"#;

    /// A coarse permit admits a tool when the per-tool refinement has no matching rule.
    #[test]
    fn a_permitted_tool_call_is_admitted() {
        let policy = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };"#,
        );
        assert_eq!(
            call(&policy, SEARCH).expect("permitted"),
            Some("SearchIssues".to_string())
        );
    }

    /// A `count(mcp:call::response) >= 2` cap fires, because the reply records the response leg
    /// via `Outcome::Mcp`. Two recorded responses mean the 3rd call is denied. This drives the exact
    /// loop `forward_server_frame` runs, decide (`admit_tool_call`) plus `record(Outcome::Mcp)`, so
    /// removing the record leaves the count at 0 and this test fails.
    #[test]
    fn a_temporal_response_cap_on_mcp_call_fires() {
        let engine = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               forbid (principal, action == Box::Action::"mcp:call", resource)
               when temporal {
                   exists (n: Long). (
                       (count for (t: Timepoint). where (
                           formerly within 3600s (
                               Box::Action::"mcp:call"::response{ input.server: _ } && tp(t)
                           )
                       )) == n
                       && n >= 2
                   )
               };"#,
        );
        let governed = GovernedBox::assigned("test-box");
        let record_response = |request_id: &RequestId| {
            engine
                .record(
                    &governed,
                    &Principal::agent(),
                    request_id,
                    &Outcome::Mcp {
                        server: "issues-mcp",
                        method: "tools/call",
                        tool: Some("SearchIssues"),
                        prompt: None,
                        uri: None,
                    },
                )
                .expect("record the response leg");
        };

        // Two calls under the cap: each admitted, each records a `mcp:call::response`.
        for _ in 0..2 {
            let McpRequestAdmission::Allowed(_, request_id, ..) = admit_tool_call(
                &engine,
                &governed,
                &Principal::agent(),
                "issues-mcp",
                SEARCH,
                &crate::run::telemetry::DecisionRecorder::discarding(),
            )
            .expect("admit") else {
                panic!("a call under the cap must be admitted");
            };
            record_response(&request_id);
        }

        // The third: count(mcp:call::response) == 2, so the temporal forbid fires.
        assert!(
            matches!(
                admit_tool_call(
                    &engine,
                    &governed,
                    &Principal::agent(),
                    "issues-mcp",
                    SEARCH,
                    &crate::run::telemetry::DecisionRecorder::discarding(),
                )
                .expect("admit"),
                McpRequestAdmission::Denied { .. }
            ),
            "the 3rd mcp:call must be denied by count(::response) >= 2 — the response leg is counted"
        );
    }

    #[test]
    fn a_no_match_refinement_records_the_coarse_permit_as_the_final_decision() {
        use crate::run::telemetry::{EffectiveRule, EffectiveVerdict};

        let policy = policy(
            r#"@id("coarse") @description("coarse permit")
               permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };"#,
        );
        let admission = admit_tool_call(
            &policy,
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "issues-mcp",
            SEARCH,
            &crate::run::telemetry::DecisionRecorder::discarding(),
        )
        .expect("the tool call is valid");
        let McpRequestAdmission::Allowed(decision, ..) = admission else {
            panic!("the coarse permit must be the final permit");
        };
        let (action, resource, rule, verdict, reason) = decision.parts();
        assert_eq!(action, r#"Box::Action::"mcp:call""#);
        assert_eq!(resource, "issues-mcp/SearchIssues");
        assert!(matches!(rule, EffectiveRule::Policy(_)));
        assert_eq!(verdict, EffectiveVerdict::Permit);
        assert_eq!(reason, None);
        let [attribution] = decision.attribution() else {
            panic!("one determining policy");
        };
        assert_eq!(attribution.annotation_id.as_deref(), Some("coarse"));
        assert_eq!(attribution.description.as_deref(), Some("coarse permit"));
    }

    /// **A forbid on one tool refuses that tool and leaves the rest working.**
    #[test]
    fn one_tool_is_refused_while_the_rest_still_work() {
        let policy = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               forbid (principal, action == Box::Action::"mcp:call", resource)
               when { context.input has tool && context.input.tool == "AddComment" };"#,
        );

        assert!(call(&policy, SEARCH).is_ok(), "the other tools still work");
        let refusal = call(&policy, COMMENT)
            .expect_err("the forbidden tool must be refused")
            .to_string();
        assert!(
            refusal.contains("AddComment"),
            "the refusal must name the tool: {refusal}"
        );
    }

    /// A tool call with nothing permitting it is refused, not forwarded.
    #[test]
    fn an_unpermitted_tool_call_is_refused() {
        let policy = tool_policy("");
        let refusal = call(&policy, SEARCH).expect_err("the coarse gate has no permit");
        assert!(refusal.to_string().contains("[default-deny]"));
    }

    #[test]
    fn a_policy_denial_bounds_the_reported_tool_name() {
        let policy = policy("forbid (principal, action, resource);");
        let frame = json!({
            "jsonrpc": "2.0",
            "id": 19,
            "method": "tools/call",
            "params": {"name": "x".repeat(20_000), "arguments": {}},
        })
        .to_string();
        let refusal = call(&policy, &frame).expect_err("the coarse forbid denies");
        let message = refusal.to_string();
        assert!(message.len() < 2048, "{message}");
        assert_eq!(message.matches('x').count(), 1024 - "issues-mcp/".len());
        assert!(message.contains("xxx...' [policy: "), "{message}");
        assert!(message.ends_with(" (tools/call)"), "{message}");
        let response: Value = serde_json::from_str(
            &policy_denial_response_with_data(&frame, &refusal.to_string(), None)
                .expect("the request has an ID"),
        )
        .expect("the response is JSON");
        assert_eq!(response["id"], 19);
        assert_eq!(response["error"]["code"], -32001);
    }

    #[test]
    fn a_policy_denial_escapes_request_context_in_the_response() {
        let policy = policy("forbid (principal, action, resource);");
        let unsafe_text = "name\n\u{1b}[31m\u{202e}\\suffix";
        for (method, tool) in [("tools/call", unsafe_text), (unsafe_text, "tool")] {
            let frame = json!({
                "jsonrpc": "2.0",
                "id": 20,
                "method": method,
                "params": {"name": tool, "arguments": {}},
            })
            .to_string();
            let refusal = call(&policy, &frame).expect_err("the coarse forbid denies");
            let response: Value = serde_json::from_str(
                &policy_denial_response_with_data(&frame, &refusal.to_string(), None)
                    .expect("the request has an ID"),
            )
            .expect("the response is JSON");
            let message = response["error"]["message"]
                .as_str()
                .expect("the denial has a message");
            assert!(
                message.contains(r"name\n\u{1b}[31m\u{202e}\\suffix"),
                "{message:?}"
            );
            assert!(!message.chars().any(char::is_control));
            assert!(!message.contains('\u{202e}'));
            assert_eq!(response["id"], 20);
            assert_eq!(response["error"]["code"], -32001);
        }
    }

    /// **A per-tool ARGUMENT forbid refines the coarse `mcp:call` allow (hybrid B).** stdio raises
    /// the typed server-namespaced gate as a refinement, so a `forbid` on an argument value
    /// refuses one call while the coarse permit still covers the tool for other arguments.
    #[test]
    fn a_per_tool_argument_forbid_refines_the_coarse_allow() {
        let policy = tool_policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               forbid (principal, action == issues_mcp::Action::"SearchIssues", resource)
               when { context.input.query == "x" };"#,
        );

        // `query == "x"` hits the per-tool forbid at gate two, though gate one (`mcp:call`) allows.
        assert!(
            call(&policy, SEARCH).is_err(),
            "the arg-level forbid must refuse this call"
        );
        // A different `query` rides the coarse allow — the per-tool forbid does not match.
        let other = r#"{"jsonrpc":"2.0","id":9,"method":"tools/call",
            "params":{"name":"SearchIssues","arguments":{"query":"y"}}}"#;
        assert!(
            call(&policy, other).is_ok(),
            "a non-matching argument still rides the coarse allow"
        );
    }

    /// **In log-only mode the coarse gate's denial does not stop the per-tool gate, and it is what
    /// the record keeps.** A coarse `forbid` with a per-tool `permit` lets the call through, and the
    /// record names the coarse rule, unenforced, not the later per-tool permit.
    #[test]
    fn a_log_only_coarse_forbid_is_recorded_over_the_later_tool_permit() {
        let policy = tool_policy(
            r#"@id("coarse-forbid")
               forbid(principal, action == Box::Action::"mcp:call", resource);
               @id("tool")
               permit(principal, action == issues_mcp::Action::"SearchIssues", resource);"#,
        )
        .log_only();
        let McpRequestAdmission::Allowed(decision, ..) = admit_tool_call(
            &policy,
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "issues-mcp",
            SEARCH,
            &crate::run::telemetry::DecisionRecorder::discarding(),
        )
        .expect("valid tool call") else {
            panic!("log-only mode lets the call through");
        };
        assert_eq!(decision.parts().0, r#"Box::Action::"mcp:call""#);
        assert_eq!(
            decision.parts().3,
            crate::run::telemetry::EffectiveVerdict::Deny
        );
        assert_eq!(decision.cause().as_str(), "forbidden");
        assert!(!decision.enforced(), "the call went ahead");
        let [attribution] = decision.attribution() else {
            panic!("one determining policy");
        };
        assert_eq!(attribution.annotation_id.as_deref(), Some("coarse-forbid"));
    }

    /// **Both gates log-only mode let through are named on the record**, so one trial finds both.
    #[test]
    fn a_log_only_call_names_every_gate_that_would_have_denied_it() {
        let policy = tool_policy(
            r#"@id("coarse-forbid")
               forbid(principal, action == Box::Action::"mcp:call", resource);
               @id("tool-forbid")
               forbid(principal, action == issues_mcp::Action::"SearchIssues", resource);"#,
        )
        .log_only();
        let McpRequestAdmission::Allowed(decision, ..) = admit_tool_call(
            &policy,
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "issues-mcp",
            SEARCH,
            &crate::run::telemetry::DecisionRecorder::discarding(),
        )
        .expect("valid tool call") else {
            panic!("log-only mode lets the call through");
        };
        assert_eq!(decision.would_deny(), ["coarse-forbid", "tool-forbid"]);
    }

    #[test]
    fn a_per_tool_permit_keeps_its_attribution() {
        let policy = tool_policy(
            r#"@id("coarse")
               permit(principal, action == Box::Action::"mcp:call", resource);
               @id("tool") @description("tool permit")
               permit(principal, action == issues_mcp::Action::"SearchIssues", resource);"#,
        );
        let McpRequestAdmission::Allowed(decision, ..) = admit_tool_call(
            &policy,
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "issues-mcp",
            SEARCH,
            &crate::run::telemetry::DecisionRecorder::discarding(),
        )
        .expect("valid tool call") else {
            panic!("the tool permit admits the call");
        };
        assert_eq!(decision.parts().0, r#"issues_mcp::Action::"SearchIssues""#);
        let [attribution] = decision.attribution() else {
            panic!("one determining policy");
        };
        assert_eq!(attribution.annotation_id.as_deref(), Some("tool"));
        assert_eq!(attribution.description.as_deref(), Some("tool permit"));
    }

    #[test]
    fn a_per_tool_forbid_records_the_refined_denial_as_the_final_decision() {
        use crate::run::telemetry::{EffectiveRule, EffectiveVerdict};

        let policy = tool_policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               @id("refusal") @description("tool forbid")
               forbid (principal, action == issues_mcp::Action::"SearchIssues", resource)
               when { context.input.query == "x" };"#,
        );
        let admission = admit_tool_call(
            &policy,
            &GovernedBox::assigned("test-box"),
            &Principal::agent(),
            "issues-mcp",
            SEARCH,
            &crate::run::telemetry::DecisionRecorder::discarding(),
        )
        .expect("the tool call is valid");
        let McpRequestAdmission::Denied { decision, refusal } = admission else {
            panic!("the per-tool forbid must be the final denial");
        };
        let (action, resource, rule, verdict, reason) = decision.parts();
        assert_eq!(action, r#"issues_mcp::Action::"SearchIssues""#);
        assert_eq!(resource, "issues-mcp/SearchIssues");
        assert!(matches!(rule, EffectiveRule::Policy(_)));
        assert_eq!(verdict, EffectiveVerdict::Deny);
        assert!(reason.is_some_and(|reason| reason.contains("forbid")));
        let [attribution] = decision.attribution() else {
            panic!("one determining policy");
        };
        assert_eq!(attribution.annotation_id.as_deref(), Some("refusal"));
        let response: Value = serde_json::from_str(
            &policy_denial_response_with_data(SEARCH, &refusal.to_string(), None)
                .expect("the request has an ID"),
        )
        .expect("the refusal response is JSON");
        assert_eq!(response["id"], 1);
        assert_eq!(response["error"]["code"], -32001);
        assert_eq!(
            response["error"]["message"],
            "policy denied this operation on 'issues-mcp/SearchIssues' [policy: refusal]: tool forbid. (tools/call)"
        );
        assert_eq!(attribution.description.as_deref(), Some("tool forbid"));
    }

    /// A denied request receives a JSON-RPC error with its original request id.
    #[test]
    fn a_policy_denial_has_a_json_rpc_response() {
        let message =
            r#"policy denied this operation [policy: private-search]: Use "PublicSearch"."#;
        for (frame, id) in [
            (
                r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"SearchIssues","arguments":{"query":"x"}}}"#,
                json!(7),
            ),
            (
                r#"{"jsonrpc":"2.0","id":"request-8","method":"tools/call","params":{"name":"SearchIssues","arguments":{"query":"x"}}}"#,
                json!("request-8"),
            ),
        ] {
            let response: Value = serde_json::from_str(
                &policy_denial_response_with_data(frame, message, None)
                    .expect("an id-bearing request has a response"),
            )
            .expect("the response is JSON");
            assert_eq!(response["jsonrpc"], "2.0");
            assert_eq!(response["id"], id);
            assert_eq!(response["error"]["code"], -32001);
            assert_eq!(response["error"]["message"], message);
        }
    }

    /// Notifications and malformed frames have no request id the broker can answer.
    #[test]
    fn a_policy_denial_response_requires_an_id_bearing_json_rpc_request() {
        for frame in [
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":null,"method":"tools/call"}"#,
            r#"{"jsonrpc":"2.0","id":false,"method":"tools/call"}"#,
            r#"{"jsonrpc":"1.0","id":1,"method":"tools/call"}"#,
            "not json",
        ] {
            assert!(
                policy_denial_response_with_data(frame, "policy denied this operation.", None)
                    .is_none(),
                "{frame} has no valid JSON-RPC response target"
            );
        }
    }

    /// A tool input that does not match the generated type is refused.
    #[test]
    fn a_mistyped_tool_input_is_refused() {
        let policy = tool_policy(
            r#"permit (
                principal,
                action == issues_mcp::Action::"SearchIssues",
                resource
            );"#,
        );
        let wrong = r#"{"jsonrpc":"2.0","id":1,"method":"tools/call",
            "params":{"name":"SearchIssues","arguments":{"query":7}}}"#;

        assert!(
            call(&policy, wrong).is_err(),
            "a request that fails the generated Cedar input type must not be forwarded"
        );
        let data = json!({
            "kind": "mcp_argument_validation",
            "path": "query",
            "category": "type_mismatch",
            "expected": "string",
            "actual": "integer"
        });
        let response: Value = serde_json::from_str(
            &policy_denial_response_with_data(wrong, "refused", Some(&data))
                .expect("the request has an ID"),
        )
        .expect("the response is JSON");
        assert_eq!(response["error"]["data"], data);
        assert!(
            !response.to_string().contains("\"query\":7")
                && !response["error"]["data"].to_string().contains('7'),
            "the structured detail must not echo the argument value: {response}"
        );
    }

    /// The handshake frames ask the server for nothing, so they raise no decision.
    #[test]
    fn a_frame_that_calls_no_tool_raises_no_decision() {
        let deny_everything = open_policy(Vec::new());
        for frame in [
            r#"{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"server/discover"}"#,
            r#"{"jsonrpc":"2.0","id":4,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":5,"method":"subscriptions/listen"}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            "",
        ] {
            assert_eq!(
                call(&deny_everything, frame).expect("a frame asking nothing is not a decision"),
                None,
                "{frame} must raise no decision"
            );
        }
    }

    /// **The `*/list` discovery methods are decided, so a rule can gate discovery.** They were
    /// undecided; promoting them matches the remote door and lets a policy hide a server's catalog.
    #[test]
    fn the_list_methods_are_decided() {
        let deny_everything = open_policy(Vec::new());
        for method in ["tools/list", "prompts/list", "resources/list"] {
            let frame = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
            let refusal = call(&deny_everything, &frame)
                .expect_err("a list method is now decided, so absent policy denies it")
                .to_string();
            assert!(
                refusal.contains(method),
                "the refusal must name the list method it decided: {refusal}"
            );
        }
    }

    /// **A client-sent JSON-RPC response is refused, not forwarded undecided.**
    ///
    /// The client MUST NOT write responses under the 2026-07-28 stdio binding, so a frame carrying
    #[test]
    fn a_client_sent_response_is_refused() {
        let permit_everything = open_policy(vec![policy::Policy {
            origin: std::path::PathBuf::from("permissive.dw"),
            text: "permit (principal, action, resource);".to_string(),
        }]);

        for frame in [
            r#"{"jsonrpc":"2.0","id":2,"result":{"tools":[]}}"#,
            r#"{"jsonrpc":"2.0","id":9,"error":{"code":-1,"message":"no"}}"#,
        ] {
            let error = call(&permit_everything, frame)
                .expect_err("a client-sent response must be refused");
            assert!(
                error.to_string().contains("client-sent JSON-RPC response"),
                "the refusal must say what shape it refused: {error}"
            );
        }
    }

    /// **Each of these methods raises a decision, not only `tools/call`.**
    ///
    /// `resources/read` reads a file the server can reach, and `prompts/get` expands a template;
    #[test]
    fn a_method_other_than_tools_call_still_raises_a_decision() {
        let deny_everything = open_policy(Vec::new());
        // A method with no per-item identity (`*/list`, subscribe, a later method): decided by the
        // method alone, so the denial names it.
        for method in [
            "resources/subscribe",
            "resources/unsubscribe",
            "completion/complete",
            "logging/setLevel",
            "a/method/from/a/later/specification",
        ] {
            let frame = format!(r#"{{"jsonrpc":"2.0","id":1,"method":"{method}"}}"#);
            let refusal = call(&deny_everything, &frame)
                .expect_err("absent policy denies, so this must be refused")
                .to_string();
            assert!(
                refusal.contains(method),
                "the refusal must name the method it decided: {refusal}"
            );
        }
        // A method carrying a per-item identity: the denial names the method too.
        for frame in [
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///x"}}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"prompts/get","params":{"name":"review"}}"#,
        ] {
            let refusal = call(&deny_everything, frame)
                .expect_err("absent policy denies, so this must be refused")
                .to_string();
            assert!(
                refusal.contains("resources/read") || refusal.contains("prompts/get"),
                "the refusal must name the method it decided: {refusal}"
            );
        }
    }

    /// A decided method reports itself as the target, so a rule can permit exactly one.
    #[test]
    fn a_rule_may_permit_one_method_without_permitting_the_rest() {
        let reads_only = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.method == "resources/read" };"#,
        );
        let read =
            r#"{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{"uri":"file:///x"}}"#;
        let write = r#"{"jsonrpc":"2.0","id":2,"method":"resources/subscribe","params":{}}"#;

        // The reported item for a `resources/read` is its URI, the per-item identity it carries.
        assert_eq!(
            call(&reads_only, read).expect("permitted"),
            Some("file:///x".to_string())
        );
        assert!(
            call(&reads_only, write).is_err(),
            "a rule naming one method must not admit another"
        );
    }

    /// A re-spelled `resources/read` `uri` that RESOLVES to a
    /// forbidden path is denied, because the decision canonicalizes it to the form the server resolves
    /// (`McpTarget::of_stdio_request`). As reported, each re-spelling dodged a byte-exact `forbid`; here every class
    /// is denied. Guards the canonicalize-before-decide wiring — remove it and the re-spellings are
    /// admitted again (the exact regression). The permitted case also proves the reported target is
    /// canonical, so a denial/telemetry record names the resolved identity.
    #[test]
    fn a_respelled_resource_uri_cannot_dodge_a_uri_forbid() {
        let guards_etc = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               forbid (principal, action == Box::Action::"mcp:call", resource)
               when { context.input has uri && context.input.uri like "file:///etc/*" };"#,
        );
        let read = |uri: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
            )
        };
        // The literal spelling is denied (the control) ...
        assert!(
            call(&guards_etc, &read("file:///etc/passwd")).is_err(),
            "the literal forbidden uri must be denied"
        );
        // ... and so is every re-spelling the finding used, because each canonicalizes to it.
        for respelling in [
            "file:/etc/passwd",            // no authority
            "file:///%65tc/passwd",        // percent-encoding (%65 = 'e')
            "file:///tmp/../etc/passwd",   // dot-segments
            "file://localhost/etc/passwd", // RFC 8089 localhost authority
        ] {
            assert!(
                call(&guards_etc, &read(respelling)).is_err(),
                "a uri resolving to /etc must be denied however it is spelled: {respelling}"
            );
        }
        // A resource outside the forbid still reads, reported in canonical form.
        assert_eq!(
            call(&guards_etc, &read("file:///%74mp/ok")).expect("permitted"),
            Some("file:///tmp/ok".to_string()),
            "a permitted uri is admitted and reported canonically (%74 = 't')"
        );
    }

    /// An **exact** uri `forbid` holds when the workload appends one delimiter the server resolves
    /// away.
    #[test]
    fn an_appended_delimiter_cannot_dodge_an_exact_uri_forbid() {
        let guards_env = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               @id("forbid_env")
               forbid (principal, action == Box::Action::"mcp:call", resource)
               when { context.input has uri && context.input.uri == "file:///home/op/.env" };"#,
        );
        let read = |uri: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
            )
        };
        for spelling in [
            "file:///home/op/.env",
            "file:///home/op/.env#",
            "file:///home/op/.env?",
            "file:///home/op/.env#x",
            "file:///home/op/.env?#",
            // A query carries no part of a `file:` resource, so one more character after the `?`
            // is not a second resource either. These reach the forbid's resource by refusal.
            "file:///home/op/.env?x",
            "file:///home/op/.env?a=1",
            "file:///home/op/.env?a=1#",
            "file:///home/op/.env?a=#b",
            "file:/home/op/.env?x",
            // A space or a control character is removed by a URL parser before it reads the
            // scheme, so these name a custom scheme to the box and `file:` to the server.
            " file:///home/op/.env",
            "\\tfile:///home/op/.env",
            "\\u0001file:///home/op/.env",
            "fi\\tle:///home/op/.env",
            // The authored scheme already reads as `file` here, so a check that only compares the
            // scheme before and after preparation would miss it.
            "file:\\t///home/op/.env",
            // A URL parser reads a `\\` as a path separator, so these name the guarded file too.
            "file://localhost\\\\home\\\\op\\\\.env",
            "file:///home/op\\\\.env",
            // A parser supplies the slashes these omit, so each reads as the authority form and
            // reaches the same file: `file:home/op/.env` becomes `file:///home/op/.env`.
            "file:home/op/.env",
            "file:./home/op/.env",
        ] {
            assert!(
                call(&guards_env, &read(spelling)).is_err(),
                "an appended delimiter must not dodge the forbid: {spelling}"
            );
        }
        assert_eq!(
            call(&guards_env, &read("file:///home/op/.env.example")).expect("permitted"),
            Some("file:///home/op/.env.example".to_string()),
            "a sibling the forbid does not name still reads"
        );
        // Over-folding control: an `http` query IS part of the request, so it still names its own
        // resource and a rule that does not name it still admits it.
        assert_eq!(
            call(&guards_env, &read("https://notes/page?a=1")).expect("permitted"),
            Some("https://notes/page?a=1".to_string()),
            "an http query is part of the request and still rides through"
        );
    }

    /// **A host spelling the URI grammar does not allow cannot dodge an exact `uri` forbid.**
    ///
    /// Each spelling below carries an authority outside RFC 3986 §3.2, and both reference parsers
    /// resolve it to a host OTHER than the one the box emitted — an ignorable code point drops, a
    /// Unicode dot separates a label, a non-ASCII letter becomes a punycode label, or a second `@`
    /// is escaped. So the rule read one host and the server opened another. Each is refused now.
    #[test]
    fn a_host_spelling_outside_the_uri_grammar_cannot_dodge_an_exact_uri_forbid() {
        let guards_both = policy(
            r#"permit (principal, action == Box::Action::"mcp:call", resource)
               when { context.input.server == "issues-mcp" };
               @id("forbid_env")
               forbid (principal, action == Box::Action::"mcp:call", resource)
               when { context.input has uri && context.input.uri == "file:///home/op/.env" };
               @id("forbid_notes")
               forbid (principal, action == Box::Action::"mcp:call", resource)
               when { context.input has uri && context.input.uri == "https://notes/page" };"#,
        );
        let read = |uri: &str| {
            format!(
                r#"{{"jsonrpc":"2.0","id":1,"method":"resources/read","params":{{"uri":"{uri}"}}}}"#
            )
        };
        for spelling in [
            // A soft hyphen or a zero-width space in the host: both parsers drop it, so each of
            // these reaches the guarded file or the guarded page.
            "file://localhost\\u00ad/home/op/.env",
            "file://localhost\\u200b/home/op/.env",
            "file://LOCALHOST\\u200b/home/op/.env",
            "file://loc\\u00adalhost/home/op/.env",
            "https://no\\u00adtes/page",
            "https://no\\u200btes/page",
            "https://\\u00adnotes/page",
            "https://notes\\u200b/page",
            // A Unicode full stop or ideographic full stop: both parsers read it as the label
            // separator, so each reaches `https://notes./page` or `https://notes.example/page`.
            "https://notes\\u3002/page",
            "https://notes\\uff0e/page",
            "https://notes\\u3002example/page",
            "https://notes\\uff0eexample/page",
            // A non-ASCII letter: both parsers emit a punycode label, and the box lowercased the
            // ASCII alone, so the authored case reached a rule as two strings.
            "https://not\\u00e9s/page",
            "https://NOT\\u00c9S/page",
            "https://NOT\\u00c9S./page",
            // A second unescaped `@`: both parsers escape it into the userinfo.
            "https://a@b@notes/page",
            // The same bytes written as an escape. The URI grammar allows an escape in a host, so
            // the grammar check does not reach these — a parser decodes the host first, so each one
            // opens the guarded file or the guarded page just the same.
            "file://localhost%C2%AD/home/op/.env",
            "file://LOCALHOST%c2%ad/home/op/.env",
            "file://loc%C2%ADalhost/home/op/.env",
            "https://no%E2%80%8Btes/page",
            "https://no%C2%ADtes/page",
        ] {
            assert!(
                call(&guards_both, &read(spelling)).is_err(),
                "a host outside §3.2 must not dodge the forbid: {spelling}"
            );
        }
        // Over-rejection control: a conforming authority the rules do not name still reads, under
        // each production the grammar spells — a plain name, an empty userinfo, an empty port, a
        // percent-escape, an IPv4 literal, and an IPv6 literal.
        for (spelling, canonical) in [
            ("https://notes.example/page", "https://notes.example/page"),
            ("file://user@localhost/x", "file://user@localhost/x"),
            ("https://notes.example:/page", "https://notes.example:/page"),
            ("https://%6Eotes.example/page", "https://notes.example/page"),
            ("https://notes%2Eexample/page", "https://notes.example/page"),
            ("https://127.0.0.1/page", "https://127.0.0.1/page"),
            ("https://[::1]/page", "https://[::1]/page"),
            (
                "file:///home/op/.env.example",
                "file:///home/op/.env.example",
            ),
        ] {
            assert_eq!(
                call(&guards_both, &read(spelling)).expect("permitted"),
                Some(canonical.to_string()),
                "a conforming authority the rules do not name still reads: {spelling}"
            );
        }
    }

    /// **A `notifications/` frame carrying an `id` is decided, not waved through.**
    ///
    /// The prefix is admitted undecided because a notification gets no reply, so the client learns
    #[test]
    fn a_notification_carrying_an_id_is_decided() {
        let deny_everything = open_policy(Vec::new());

        // A real notification: no `id`, so no decision and no reply.
        assert_eq!(
            call(
                &deny_everything,
                r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#
            )
            .expect("a notification asks nothing"),
            None
        );

        // The same prefix with an `id` is a request wearing a notification's name.
        let refusal = call(
            &deny_everything,
            r#"{"jsonrpc":"2.0","id":7,"method":"notifications/tools/call",
                "params":{"name":"run_command","arguments":{}}}"#,
        )
        .expect_err("an id-bearing notification must be decided, and absent policy denies")
        .to_string();
        assert!(
            refusal.contains("notifications/tools/call"),
            "the refusal must name the method it decided: {refusal}"
        );
    }

    /// **A JSON-RPC batch is refused.** It carried every method past the check.
    #[test]
    fn a_batch_frame_cannot_smuggle_a_call_past_the_decision() {
        let permissive = policy(r#"permit (principal, action, resource);"#);
        let batch = format!("[{SEARCH}]");
        let refusal = call(&permissive, &batch)
            .expect_err("a batch must be refused even under a permissive policy")
            .to_string();
        assert!(
            refusal.contains("not a JSON object"),
            "the refusal must say why a batch is not decidable: {refusal}"
        );
    }

    /// **A frame the box cannot parse is refused rather than forwarded.**
    ///
    /// This is what lets the declaration stay coarse. Without it, one malformed frame would leave
    #[test]
    fn an_unparseable_frame_is_refused_rather_than_forwarded() {
        let permissive = policy(r#"permit (principal, action, resource);"#);
        for frame in [
            "not json at all",
            "{\"jsonrpc\":\"2.0\",",
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":""}}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":42}}"#,
        ] {
            assert!(
                call(&permissive, frame).is_err(),
                "{frame} must be refused even under a permissive policy"
            );
        }
    }
}
