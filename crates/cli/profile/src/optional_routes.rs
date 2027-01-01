//! The `optional` routes of a profile: which ones have a key, and which one gets a shared host.

use crate::compile::{authority, is_open_route, strings_in};
use crate::lang::unwrapped;
use crate::mcp::credentials;
use crate::reference::env_names;
use crate::saved_logins::SCHEME;

/// A route's key that leaves the route out of the box when nobody names its secret.
pub const OPTIONAL: &str = "optional";

/// The variables of which one names the credentials of `aws://`. A profile in the AWS files alone does
/// not count, as for an agent that offers a provider by its variables.
const AWS_VARIABLES: [&str; 5] = [
    "AWS_PROFILE",
    "AWS_ACCESS_KEY_ID",
    "AWS_WEB_IDENTITY_TOKEN_FILE",
    "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI",
    "AWS_CONTAINER_CREDENTIALS_FULL_URI",
];

/// What names the key of `route`, as a run prints it, such as `GROQ_API_KEY`, or `None` when nothing
/// does. The host names it for `env://` and `aws://`, when it sets the variable. Each other reference,
/// such as `aws://work`, names the key itself.
///
/// Such a route is as any other: a key that Box Core cannot read stops the box, so that the agent
/// does not go on with another provider.
pub(crate) fn named_by(
    route: &toml::Table,
    variable: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    // Box Core takes a value of only spaces as unset
    let is_set = |name: &&str| variable(name).is_some_and(|value| !value.trim().is_empty());
    let place = match secret(route).unwrap_or_default() {
        "aws://" => AWS_VARIABLES.into_iter().find(is_set),
        reference => match reference.strip_prefix("env://") {
            Some(variable) => Some(variable).filter(is_set),
            None => Some(place_of(reference)),
        },
    };
    place.map(str::to_string)
}

/// The `secret.ref` of a route's table, also when it is written as `{ value, when }`.
fn secret(route: &toml::Table) -> Option<&str> {
    unwrapped(unwrapped(route.get("secret")?).get("ref")?).as_str()
}

/// A route and what names its key, as a run prints them; a route can name no single place.
fn shown((name, place): &(String, String)) -> String {
    match place.is_empty() {
        true => name.clone(),
        false => format!("{name} ({place})"),
    }
}

/// The start of a line about what stays out of the box.
const OUT: &str = "not in the box:";

/// What a run prints for a key saved in the agent.
const SAVED: &str = "saved login";

/// What names the key that the secret `reference` leads to, as a run prints it.
pub(crate) fn place_of(reference: &str) -> &str {
    match reference.split_once("://") {
        Some((SCHEME, _)) => SAVED,
        Some(("env", variable)) => variable,
        _ => reference,
    }
}

/// The optional routes of one run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OptionalRoutes {
    /// Each one that the host or the profile names a key for, as its name and what names the key.
    named: Vec<(String, String)>,
    /// Each one in the box, as its name and what names its key, such as `GROQ_API_KEY`. A route with a key
    /// saved in the agent is here too when it is not optional.
    pub kept: Vec<(String, String)>,
    /// How many have no key here.
    pub left_out: usize,
    /// Each one whose key the host names and that another route or an MCP server keeps out, as its
    /// name and what names its key.
    pub gave_way: Vec<(String, String)>,
    /// Why each login saved in the agent stays out, one line each.
    pub logins_left_out: Vec<String>,
    /// Where each provider of the operator's own settings gets its key, or why it stays out, one line each.
    pub own_providers: Vec<String>,
}

impl OptionalRoutes {
    /// Add the optional route `name`, with what names its key, if anything does.
    pub(crate) fn add(&mut self, name: &str, named_by: Option<String>) {
        match named_by {
            Some(place) => self.named.push((name.to_string(), place)),
            None => self.left_out += 1,
        }
    }

    /// Keep each optional route of `routes` that no other entry has a destination of, because Box Core
    /// sends a destination one key and stops at a second one. A route that is not optional and an MCP
    /// server of `servers` take their whole host, and an optional route before it what it names. A
    /// variable holds one stand-in, so a route also stays out when another secret has its variable.
    pub(crate) fn keep_apart(&mut self, routes: &mut toml::Table, servers: &toml::Table) {
        let mut taken = Taken::default();
        for (_, server) in servers {
            taken.add(server, true);
        }
        for (name, route) in routes.iter() {
            if !self.named.iter().any(|(named, _)| named == name) {
                taken.add(route, true);
                // a run says so, because the saved key takes the place of the variable that the profile names
                let reference = route.as_table().and_then(secret).unwrap_or_default();
                if reference.starts_with(&format!("{SCHEME}://")) {
                    self.kept.push((name.clone(), SAVED.to_string()));
                }
            }
        }
        // a saved login comes before a variable, as in the agent
        let mut named = std::mem::take(&mut self.named);
        named.sort_by_key(|(_, place)| place != SAVED);
        for (name, place) in named {
            let route = &routes[&name];
            if !taken.shares(route) {
                taken.add(route, false);
                self.kept.push((name, place));
                continue;
            }
            if !taken.serves(route) {
                self.gave_way.push((name.clone(), place));
            }
            routes.remove(&name);
        }
        self.kept.sort();
    }

    /// What a run says of them: the ones in the box and how many have no key here, then the ones that
    /// gave way and the saved logins that stay out.
    pub fn lines(&self) -> Vec<String> {
        let own = self.own_providers.iter().cloned();
        let (own_out, own): (Vec<_>, Vec<_>) = own.partition(|line| line.starts_with(OUT));
        let kept: Vec<String> = self.kept.iter().map(shown).chain(own).collect();
        let mut lines = match (kept.join(", "), self.left_out) {
            (kept, 0) if kept.is_empty() => Vec::new(),
            (kept, out) if kept.is_empty() => {
                vec![format!("none in the box; {out} without a key here")]
            }
            (kept, 0) => vec![kept],
            (kept, out) => vec![format!("{kept}; {out} more without a key here")],
        };
        if !self.gave_way.is_empty() {
            lines.push(format!(
                "{OUT} {}, because another route or an MCP server has its host or its \
                 variable",
                list(&self.gave_way)
            ));
        }
        lines.extend(self.logins_left_out.iter().cloned());
        lines.extend(own_out);
        lines
    }

    /// What a run says at a terminal, where its report is not on the screen: each host that the operator's
    /// own settings open, and what stays out.
    pub fn lines_at_a_terminal(&self) -> Vec<String> {
        let own = self.own_providers.iter();
        let own: Vec<&str> = own
            .map(String::as_str)
            .filter(|line| !line.starts_with(OUT))
            .collect();
        let own = (!own.is_empty()).then(|| own.join(", "));
        let out = self
            .lines()
            .into_iter()
            .filter(|line| line.starts_with(OUT));
        own.into_iter().chain(out).collect()
    }

    /// What to do when a key failed, if a variable brought in a route that signs with AWS credentials:
    /// the reason of the AWS SDK names no variable.
    pub fn way_out(&self) -> Option<String> {
        let by_aws = |(_, place): &&(String, String)| AWS_VARIABLES.contains(&place.as_str());
        let (name, variable) = self.kept.iter().find(by_aws)?;
        Some(format!(
            "{name} is in the box because {variable} is set here. If its sign-in failed, sign in again, or \
             unset {variable} to start without {name}"
        ))
    }
}

/// Some routes, as a run prints them.
fn list(routes: &[(String, String)]) -> String {
    routes.iter().map(shown).collect::<Vec<_>>().join(", ")
}

/// What the routes and servers before one take.
#[derive(Default)]
pub(crate) struct Taken {
    destinations: Vec<Destination>,
    stand_ins: Vec<StandIn>,
}

/// A variable that holds the stand-in of a secret, the secret's reference, and the start of the
/// stand-in.
type StandIn = (String, Option<String>, Option<String>);

/// A destination of a route or an MCP server, with its host in lowercase.
struct Destination {
    text: String,
    host: String,
    /// The one port that the policy opens for it.
    port: String,
    /// Whether it takes each path and port of its host.
    whole_host: bool,
    /// The `secret.ref` of its key.
    key: Option<String>,
}

impl Taken {
    pub(crate) fn add(&mut self, entry: &toml::Value, whole_host: bool) {
        // a route with no credential becomes a policy rule, which takes no key
        if !is_open_route(entry) {
            self.destinations.extend(destinations(entry, whole_host));
            self.stand_ins.extend(stand_ins(entry));
        }
    }

    /// Whether one request can go to `route` and to another entry, or one variable would hold a stand-in
    /// of each.
    pub(crate) fn shares(&self, route: &toml::Value) -> bool {
        destinations(route, false).any(|one| self.destinations.iter().any(|held| held.shares(&one)))
            || self.clashes(route)
    }

    fn clashes(&self, route: &toml::Value) -> bool {
        let differ = |one: &StandIn, held: &StandIn| one.0 == held.0 && one != held;
        let own = stand_ins(route);
        own.iter()
            .any(|one| self.stand_ins.iter().any(|held| differ(one, held)))
    }

    /// Whether the key of `route` already goes to each of its destinations, so nothing is missing without it.
    fn serves(&self, route: &toml::Value) -> bool {
        let serves = |held: &Destination, one: &Destination| {
            held.key == one.key && (held.text == one.text || held.text == one.host)
        };
        destinations(route, false)
            .all(|one| self.destinations.iter().any(|held| serves(held, &one)))
    }
}

/// Each destination of `entry`. Box Core lets no other entry name the host of a route with `backends`, on
/// any port.
fn destinations(entry: &toml::Value, whole_host: bool) -> impl Iterator<Item = Destination> {
    let whole_host = whole_host || entry.get("backends").is_some();
    let key = entry.as_table().and_then(secret).map(str::to_string);
    let destinations = strings_in(entry.get("destinations")).into_iter();
    destinations.map(move |text| {
        let (host, port) = authority(text);
        let opened = port.unwrap_or("443").to_string();
        // no port means 443 and 80, and a path ends the same with a `/`
        let port = port.filter(|port| ["443", "80"].contains(port));
        let rest = &text[host.len() + port.map_or(0, |port| port.len() + 1)..];
        let rest = rest.trim_end_matches('/');
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        Destination {
            text: format!("{host}{rest}"),
            host,
            port: opened,
            whole_host: whole_host || rest.is_empty() || text.contains('*'),
            key: key.clone(),
        }
    })
}

impl Destination {
    fn shares(&self, other: &Self) -> bool {
        // `*.example.com` names each host under it
        let names = |wide: &str, host: &str| match wide.strip_prefix('*') {
            Some(end) => host.ends_with(end),
            None => host == wide,
        };
        let one_host = names(&self.host, &other.host) || names(&other.host, &self.host);
        let one_path = holds(&self.text, &other.text) || holds(&other.text, &self.text);
        one_path || (one_host && (self.whole_host || other.whole_host))
    }
}

/// The stand-ins of `entry`.
fn stand_ins(entry: &toml::Value) -> Vec<StandIn> {
    let mut found = Vec::new();
    for (_, secret) in credentials(entry) {
        let text = |key: &str| secret.get(key).and_then(toml::Value::as_str);
        let own = text("ref").and_then(|reference| reference.strip_prefix("env://"));
        for variable in env_names(secret).chain(own) {
            let start = text("phantom_prefix").map(str::to_string);
            found.push((variable.to_string(), text("ref").map(str::to_string), start));
        }
    }
    found
}

/// Whether another entry of `routes` or `servers` puts the stand-in of another secret in a variable of
/// the route `name`.
pub(crate) fn share_a_variable(name: &str, routes: &toml::Table, servers: &toml::Table) -> bool {
    let others = routes.iter().filter(|(other, _)| *other != name);
    let mut taken = Taken::default();
    for (_, entry) in others.chain(servers) {
        taken.add(entry, true);
    }
    routes.get(name).is_some_and(|route| taken.clashes(route))
}

/// Whether the destination `wide` names each request that `narrow` names: `a.example.com/v1` holds
/// `a.example.com/v1/chat` and not `a.example.com/v1beta`.
fn holds(wide: &str, narrow: &str) -> bool {
    let rest = narrow.strip_prefix(wide);
    rest.is_some_and(|rest| rest.is_empty() || rest.starts_with('/'))
}

/// The variable of the stand-in that one of `routes` gives for the secret `reference`, when it sends the
/// secret in `header` to all that `place` names. Without a place, any host and header counts.
pub(crate) fn served<'a>(
    mut routes: impl Iterator<Item = &'a toml::Value>,
    reference: &str,
    header: &str,
    place: Option<&str>,
) -> Option<String> {
    let route = routes.find(|route| {
        let own = route.as_table().and_then(secret);
        let held = |key: &str| route.get("secret")?.get(key);
        let sent = held("header").map_or(Some("Authorization"), toml::Value::as_str);
        let in_header = held("placement").is_none_or(|one| one.as_str() == Some("header"));
        let is_header = in_header && sent.is_some_and(|sent| sent.eq_ignore_ascii_case(header));
        let reaches = |place: &str| destinations(route, false).any(|one| holds(&one.text, place));
        own == Some(reference) && place.is_none_or(|place| is_header && reaches(place))
    });
    stand_ins(route?)
        .into_iter()
        .next()
        .map(|(variable, ..)| variable)
}

/// Whether `wide` sends the same keys as `narrow`, and to all that `narrow` names, on the same port.
pub(crate) fn covers(wide: &toml::Value, narrow: &toml::Value) -> bool {
    let has_same = |key: &str| wide.get(key) == narrow.get(key);
    let held = |one: &Destination| {
        destinations(wide, false).any(|wide| wide.port == one.port && holds(&wide.text, &one.text))
    };
    has_same("secret")
        && has_same("credential")
        && destinations(narrow, false).all(|one| held(&one))
}
