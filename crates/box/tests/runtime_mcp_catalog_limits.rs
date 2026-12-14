//! Catalog page-boundary checks isolated from concurrent policy-staging workloads.

#![cfg(unix)]

use std::time::Duration;

use serde_json::{Value, json};

#[path = "support/fixture.rs"]
mod fixture;
#[path = "support/runtime_mcp.rs"]
mod runtime_mcp;

use runtime_mcp::{DiscoveryBehavior, RuntimeMcpBox, Server};

const BOX_STARTUP: Duration = Duration::from_secs(45);
const STARTUP: Duration = Duration::from_secs(8);
const SHUTDOWN: Duration = Duration::from_secs(8);
const CATALOG_TIMEOUT: Duration = Duration::from_secs(20);

const BLOCKING_WORKLOAD: &str = r#"
set -eu
: > "$HOME/workload.started"
while [ ! -e "$HOME/release" ]; do :; done
"#;

fn mcp_call_policy_for(server: &str) -> String {
    format!(
        r#"permit (principal, action == Box::Action::"mcp:call", resource)
        when {{ context.input.server == "{server}" }};"#
    )
}

fn assert_list_page(response: &Value, id: &Value, tool: &str, page: usize) {
    assert_eq!(
        response.get("id"),
        Some(id),
        "the client id must be restored"
    );
    assert_eq!(
        response.pointer("/result/tools/0/name"),
        Some(&Value::String(tool.to_string()))
    );
    assert_eq!(
        response.pointer("/result/tools/0/fixtureField"),
        Some(&Value::String(format!("tool-{page}"))),
        "the cached tool must preserve extension fields"
    );
    assert_eq!(
        response.pointer("/result/fixturePageField"),
        Some(&Value::String(format!("page-{page}"))),
        "the cached result must preserve extension fields"
    );
    assert_eq!(
        response.get("fixtureResponseField"),
        Some(&Value::String(format!("response-{page}"))),
        "the cached response must preserve extension fields"
    );
}

fn error_code(response: &Value) -> Option<i64> {
    response.pointer("/error/code").and_then(Value::as_i64)
}

#[test]
fn catalog_page_limit_accepts_256_pages_and_refuses_a_257th() {
    if !fixture::namespace_launcher_is_usable() {
        return;
    }
    for (pages, accepted) in [(256, true), (257, false)] {
        let name = format!("mcp-pages-{pages}");
        let box_ = RuntimeMcpBox::new(&name);
        let server = Server::new(
            "paged",
            "paged-mcp",
            "read",
            DiscoveryBehavior::Pages(pages),
        );
        box_.install_server(&server);
        box_.write_workspace(
            &mcp_call_policy_for(server.name),
            &[server],
            BLOCKING_WORKLOAD,
        );

        let mut run = box_.spawn();
        run.wait_for(box_.workload_path("workload.started"), BOX_STARTUP);
        let mut client = box_.open_client("paged-mcp");
        run.wait_for_through_alias(box_.server_started("paged-mcp"), STARTUP);
        client.initialize_and_activate(json!("initialize"), STARTUP);
        let exchange = client.list_all(1, json!({}), CATALOG_TIMEOUT);
        assert_eq!(exchange.pages.len(), pages, "the client pages to the end");
        assert_list_page(&exchange.pages[0], &json!(1), "read", 0);
        if accepted {
            assert!(
                exchange.last().get("result").is_some(),
                "{}",
                exchange.last()
            );
        } else {
            assert_eq!(
                error_code(exchange.last()),
                Some(-32002),
                "{}",
                exchange.last()
            );
        }
        assert_eq!(
            box_.list_count("paged-mcp"),
            pages,
            "the server answers every page the client requests"
        );
        let requests = box_.received_frames("paged-mcp", "list");
        assert_eq!(requests.len(), pages);
        assert!(
            requests
                .iter()
                .all(|request| request.get("id").is_some_and(Value::is_u64)),
            "every page request must carry the client's own id"
        );

        drop(client);
        box_.release_workload();
        let output = run.wait(SHUTDOWN);
        assert!(
            output.status.success(),
            "the page-boundary run must stay isolated: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
}
