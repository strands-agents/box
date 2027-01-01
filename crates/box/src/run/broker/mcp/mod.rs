//! The two decisions an MCP server meets: may it run, and may this request be made.
//!
//! | Module | Part |
//! |---|---|
//! | `admission` | the `shell:spawn` start and the `mcp:call` decision on each request |
//! | `discovery` | the stdio servers' share of the box's tool catalogs |
//! | `exchange` | one client connection, relayed frame by frame |
//! | `jsonrpc` | ids, cursors, and the frames the broker writes |
//! | `protocol_2026_07_28` | per-request metadata, results, and continuation identities |
//! | `server` | one server process and the offline `tools/list` client |

mod admission;
mod discovery;
mod exchange;
mod jsonrpc;
mod protocol_2026_07_28;
mod server;

pub(crate) use admission::admit_server;
#[cfg(test)]
pub(crate) use discovery::CompletionOutcome;
pub(crate) use discovery::report_omitted;
pub(crate) use discovery::{DiscoveryRegistry, DiscoveryRegistryHost, DiscoveryReleaseGuard};
pub(crate) use exchange::{McpProgram, is_server_stop};
pub(crate) use server::{RunningMcpServer, StartedMcpServer, list_tools};
