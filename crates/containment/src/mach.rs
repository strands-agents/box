//! A named macOS Mach service a process may register or look up, refused when it could reach Apple's.

use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::error::ContainmentError;

/// The namespace whose services can reach the clipboard, the keychain, or launch apps outside the box.
const APPLE_NAMESPACE: &str = "com.apple.";

/// One validated Mach service name, or a name prefix written with a trailing `*`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MachService {
    /// The exact name, or the prefix without its `*`.
    name: String,
    prefix: bool,
}

impl MachService {
    /// Parse `entry`, refusing a bare `*`, an interior `*`, a prefix of fewer than two segments,
    /// any character outside `[A-Za-z0-9._-]`, and anything that could name a `com.apple.` service.
    pub(crate) fn new(entry: &str) -> Result<Self, ContainmentError> {
        let refuse = |reason: &str| {
            Err(ContainmentError::ConfigValidation(format!(
                "Mach service {entry:?} is refused: {reason}"
            )))
        };
        let (name, prefix) = match entry.strip_suffix('*') {
            Some(name) => (name, true),
            None => (entry, false),
        };
        if name.is_empty() {
            return refuse("name a service, or a prefix of at least two segments before `*`");
        }
        if !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | '_'))
        {
            return refuse(
                "a name holds only ASCII letters, digits, `.`, `-`, and `_`, with `*` allowed only at the end",
            );
        }
        if prefix
            && name
                .split('.')
                .filter(|segment| !segment.is_empty())
                .count()
                < 2
        {
            return refuse("a prefix needs at least two segments before `*`");
        }
        let lowered = name.to_ascii_lowercase();
        let reaches_apple = lowered.starts_with(APPLE_NAMESPACE)
            || (prefix && APPLE_NAMESPACE.starts_with(&lowered));
        if reaches_apple {
            return refuse(
                "Apple's `com.apple.` services can reach the clipboard or the keychain, or open apps outside the box",
            );
        }
        Ok(Self {
            name: name.to_string(),
            prefix,
        })
    }

    /// The Seatbelt filter that matches this service.
    pub(crate) fn seatbelt_filter(&self) -> String {
        let kind = if self.prefix {
            "global-name-prefix"
        } else {
            "global-name"
        };
        format!("({kind} \"{}\")", self.name)
    }
}

impl std::fmt::Display for MachService {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.name)?;
        if self.prefix {
            f.write_str("*")?;
        }
        Ok(())
    }
}

impl Serialize for MachService {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for MachService {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let entry = String::deserialize(deserializer)?;
        Self::new(&entry).map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_exact_name_and_a_prefix_render_their_own_filters() {
        let exact = MachService::new("org.example.Service").unwrap();
        assert_eq!(
            exact.seatbelt_filter(),
            "(global-name \"org.example.Service\")"
        );
        assert_eq!(exact.to_string(), "org.example.Service");
        let prefix = MachService::new("org.chromium.Chromium.MachPortRendezvousServer.*").unwrap();
        assert_eq!(
            prefix.seatbelt_filter(),
            "(global-name-prefix \"org.chromium.Chromium.MachPortRendezvousServer.\")"
        );
        assert_eq!(
            prefix.to_string(),
            "org.chromium.Chromium.MachPortRendezvousServer.*"
        );
    }

    #[test]
    fn a_name_that_could_reach_apple_or_everything_is_refused() {
        for entry in [
            "",
            "*",
            "**",
            "org*",
            "org.*",
            ".org.*",
            "org.ex*ample",
            "org.example\"))(allow default",
            "org.example service",
            "com.apple.pasteboard.1",
            "com.apple.*",
            "COM.Apple.securityd",
            "com.apple*",
            "com.app*",
            "com.*",
        ] {
            assert!(
                MachService::new(entry).is_err(),
                "{entry:?} must be refused"
            );
        }
    }

    #[test]
    fn a_name_outside_apple_with_two_segments_is_accepted() {
        for entry in [
            "org.chromium.*",
            "com.google.chrome.for.testing.*",
            "com.applesauce.helper",
            "org.example",
            "single",
        ] {
            assert!(
                MachService::new(entry).is_ok(),
                "{entry:?} must be accepted"
            );
        }
    }
}
