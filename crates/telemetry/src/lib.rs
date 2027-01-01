#![warn(missing_docs, unreachable_pub)]

//! `strands-box-telemetry` — where one box's decision records go.
//!
//! `README.md` serves a Rust consumer; `AGENTS.md` holds the boundaries.

/// The voice of this crate's stderr messages, which `diagnostics::diag!` reads.
const DIAGNOSTIC_SOURCE: diagnostics::Source = diagnostics::Source::Telemetry;

mod collector;
mod config;
mod correlation;
mod error;
mod export;
mod receive;
mod record;
#[cfg(test)]
#[path = "../../box/tests/support/refusing_port.rs"]
mod refusing_port;
mod tool;

pub use collector::Collector;
pub use config::{Payload, Target, TargetKind, TargetSecret, TelemetryConfig};
pub use correlation::Correlation;
pub use error::{Result, TelemetryError};
pub use record::{
    ArgumentValidationRecord, ControlOperation, ControlRecord, DecisionCause, DecisionRecord,
    DeterminingPolicy, McpToolCall, McpUnmatched, Signal, Subject,
};

/// Open the lane `config` describes.
///
/// Every refusal happens here. Call it inside a Tokio runtime, onto which it spawns.
pub fn open(config: TelemetryConfig) -> Result<Collector> {
    Collector::start(config)
}
