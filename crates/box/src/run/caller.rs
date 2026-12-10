//! The token a process of a box presents to that box's egress gateway.

use std::io::Read as _;

use base64::Engine as _;

use crate::error::{BoxError, DaemonError};

/// The user name in the gateway's proxy URL, which carries no meaning beside the token.
const PROXY_USER: &str = "box";

/// One run's caller token, which each gateway-routed process of the box presents to the gateway.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct CallerToken(String);

impl CallerToken {
    /// Draw a token of 64 hex characters from the operating system's random source.
    pub(crate) fn draw() -> Result<Self, BoxError> {
        let mut bytes = [0_u8; 32];
        std::fs::File::open("/dev/urandom")
            .and_then(|mut source| source.read_exact(&mut bytes))
            .map_err(|source| DaemonError::CallerToken { source })?;
        Ok(Self(
            bytes.iter().map(|byte| format!("{byte:02x}")).collect(),
        ))
    }

    /// The gateway's proxy URL on `port`, with the token as its password.
    pub(crate) fn proxy_url(&self, port: u16) -> String {
        format!("http://{PROXY_USER}:{}@127.0.0.1:{port}", self.0)
    }

    /// The `Basic` credentials a client makes from [`proxy_url`](Self::proxy_url), which the
    /// gateway expects in `Proxy-Authorization`.
    pub(crate) fn proxy_credentials(&self) -> String {
        base64::engine::general_purpose::STANDARD.encode(format!("{PROXY_USER}:{}", self.0))
    }

    /// A token with a stated value.
    #[cfg(test)]
    pub(crate) fn fixed(token: &str) -> Self {
        Self(token.to_string())
    }
}

impl std::fmt::Debug for CallerToken {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("CallerToken([REDACTED])")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The token carries 256 random bits as lowercase hex, so two draws differ.
    #[test]
    fn a_drawn_token_is_64_hex_characters_and_two_draws_differ() {
        let (first, second) = (
            CallerToken::draw().expect("a token"),
            CallerToken::draw().expect("a token"),
        );
        for token in [&first, &second] {
            assert_eq!(token.0.len(), 64, "{token:?}");
            assert!(
                token
                    .0
                    .bytes()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f')),
                "lowercase hex only"
            );
        }
        assert_ne!(first, second, "two draws are two tokens");
    }

    /// The URL a process receives and the credentials the gateway expects state the same token: the
    /// credentials are the `Basic` encoding of the URL's `user:password`.
    #[test]
    fn the_proxy_url_and_the_gateway_credentials_state_one_token() {
        let token = CallerToken::fixed(&"0123456789abcdef".repeat(4));
        assert_eq!(
            (token.proxy_url(41080), token.proxy_credentials()),
            (
                "http://box:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef\
                 @127.0.0.1:41080"
                    .to_string(),
                "Ym94OjAxMjM0NTY3ODlhYmNkZWYwMTIzNDU2Nzg5YWJjZGVmMDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlh\
                 YmNkZWY="
                    .to_string(),
            )
        );
    }

    /// A debug rendering never prints the token.
    #[test]
    fn debug_does_not_print_the_token() {
        assert_eq!(
            format!("{:?}", CallerToken::fixed("tok")),
            "CallerToken([REDACTED])"
        );
    }
}
