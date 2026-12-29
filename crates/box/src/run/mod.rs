//! One box's trusted half, alive for one run
//! (docs/design/decisions.md#one-trusted-process-per-box).
//!
//! | Module | Owns |
//! |---|---|
//! | [`hosted`] | this box's `PolicyEngine`, its gateway, its broker, and its resolved secrets |
//! | [`lock`] | which process owns a box, and the record naming it |
//! | [`hardening`] | refusing another process that `PolicyEngine`, the CA key, and the secrets |
//! | [`credential`] | dereferencing a stored locator into a phantom |
//! | [`secret_sources`] | the declared secret sources: each checked program and the one backend |
//! | [`broker`] | the one socket, its protocol, and both interpreters |
//! | [`configure`] | writing a validated authority to disk, for `run` |
//! | [`decisions`] | the channel that gives a library caller each policy decision as it is made |
//! | [`events`] | the channel that tells a library caller what happened to its run |
//! | [`contain`] | the ordered path from an argv to a contained process |
//! | [`enrichment`] | the helper programs asked about each DNS name before it connects |
//! | [`schema_box`] | the temporary box in which `policy generate-schema` lists the tools of a stdio server |
//! | `descriptor_limit` | the box's raised open-file limit, and the limit each child starts with |
//! | [`telemetry`] | this box's own collector and effective decision recorder |
//! | `netns_relay` | splicing the workload's namespace-bound listeners to their sinks (Linux) |
//! | `resource_limits` | the workload's cgroup, which `[limits]` `processes`, `memory`, `memory_soft`, and `cpu` cap (Linux) |

pub(crate) mod aws_helpers;
pub(crate) mod broker;
pub(crate) mod caller;
pub(crate) mod commands;
pub(crate) mod configure;
pub(crate) mod contain;
pub(crate) mod credential;
pub(crate) mod decisions;
pub(crate) mod descriptor_limit;
pub(crate) mod diagnostics;
pub(crate) mod enrichment;
pub(crate) mod events;
pub(crate) mod hardening;
pub(crate) mod hosted;
pub(crate) mod installation;
pub(crate) mod lock;
#[cfg(all(target_os = "macos", feature = "native-filesystem-policy"))]
pub(crate) mod macos_enforcement;
#[cfg(all(target_os = "macos", feature = "native-filesystem-policy"))]
pub(crate) use macos_enforcement as native_enforcement;
#[cfg(all(target_os = "linux", feature = "native-filesystem-policy"))]
#[path = "linux_enforcement/mod.rs"]
pub(crate) mod native_enforcement;
#[cfg(target_os = "linux")]
pub(crate) mod netns_relay;
#[cfg(target_os = "linux")]
pub(crate) mod resource_limits;
pub(crate) mod schema_box;
pub(crate) mod secret_sources;
pub(crate) mod telemetry;
#[cfg(target_os = "linux")]
pub(crate) mod user_scope;
