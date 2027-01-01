//! Outbound enforcement for the Strands box.

#![warn(missing_docs, unreachable_pub)]

/// The voice of this crate's stderr messages, which `diagnostics::diag!` reads.
// Only the TLS interception code prints.
#[cfg(feature = "tls-intercept")]
const DIAGNOSTIC_SOURCE: diagnostics::Source = diagnostics::Source::StrandsBox;

mod audit;
mod boundary;
mod capability;
#[cfg(any(test, feature = "tls-intercept"))]
mod charset;
#[cfg(feature = "tls-intercept")]
mod client;
mod effect;
mod error;
mod intercept;
mod mcp;
#[cfg(feature = "tls-intercept")]
mod proxy;
mod seams;
#[cfg(feature = "tls-intercept")]
mod transport;

pub use audit::{Decision as AuditDecision, EgressDecision, RequestId};
pub use boundary::{
    HeaderMap, InterceptedRequest, InterceptedResponse, Mutation, MutationTarget, Target,
};
pub use capability::{CapabilitySet, CredentialCapability, is_bindable_host, normalize_host};
pub use effect::{
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, HttpPathContext, McpFrame,
    McpListReply, McpSource, ReplyObserver,
};
pub(crate) use error::PROXY_FAILURE_VALUE;
pub use error::{FailureCategory, PROXY_ORIGIN_HEADER, PROXY_ORIGIN_VALUE, ProxyError, Result};
pub use mcp::{
    McpTarget, McpTargetIdentity, canonicalize_mcp_frame, canonicalize_resource_uri,
    mcp_denial_data, mcp_denial_response, mcp_denial_response_with_data, mcp_permission_denied,
    refuse_duplicate_mcp_keys,
};
pub use seams::{Emitter, StubEmitter};

#[cfg(feature = "tls-intercept")]
pub use intercept::{
    BackendDial, HostRoots, MitmConfig, MitmHandle, MitmInterceptor, ResponseLimits,
};
