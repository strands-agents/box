//! How a hand-written test client reaches the box's egress gateway from its proxy URL.

use base64::Engine as _;

/// The gateway's `host:port` in `proxy`, and the `Proxy-Authorization` line its credentials make.
pub fn gateway_of(proxy: &str) -> (String, String) {
    let location = proxy
        .trim_start_matches("http://")
        .trim_start_matches("https://")
        .trim_end_matches('/');
    match location.rsplit_once('@') {
        Some((credentials, authority)) => (
            authority.to_string(),
            format!(
                "Proxy-Authorization: Basic {}\r\n",
                base64::engine::general_purpose::STANDARD.encode(credentials)
            ),
        ),
        None => (location.to_string(), String::new()),
    }
}
