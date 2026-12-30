//! The `optional` routes of a profile: which ones have a key, and which one gets a shared host.

use std::collections::BTreeMap;

use crate::lang::unwrapped;
use crate::mcp::is_variable;
use crate::saved_logins::SCHEME;

/// A route's key that leaves the route out of the box when nobody names its secret.
pub const OPTIONAL: &str = "optional";

/// An optional route's key that names the variables of which the host sets one, for an agent that
/// offers a provider by a variable that is not the route's secret. They do not count for a secret
/// that names its key itself, such as `aws://work`.
pub(crate) const KEY_VARIABLES: &str = "key-variables";

/// Take `key-variables` out of the route `name`, or say why `box` refuses it.
pub fn take_key_variables(name: &str, route: &mut toml::Table) -> Result<Vec<String>, String> {
    let Some(names) = route.remove(KEY_VARIABLES) else {
        return Ok(Vec::new());
    };
    if !route.contains_key(OPTIONAL) {
        return Err(format!(
            "`[egress.{name}] {KEY_VARIABLES}` needs `{OPTIONAL}`, because it says when the route is \
             in the box"
        ));
    }
    names
        .as_array()
        .filter(|names| !names.is_empty())
        .and_then(|names| {
            let names = names.iter();
            names
                .map(|name| name.as_str().map(str::to_string))
                .collect()
        })
        .ok_or_else(|| {
            format!(
                "`[egress.{name}] {KEY_VARIABLES}` is a list of variable names, such as \
                 [\"AWS_PROFILE\"]"
            )
        })
}

/// What names the key of `route`, as a run prints it, such as `GROQ_API_KEY`, or `None` when nothing
/// does. The host names it when it sets the `env://` variable, and one of the `key_variables` when
/// there are any. Each reference but `aws://`, which takes the first credentials that it finds, names
/// the key itself.
///
/// Such a route is as any other: a key that Box Core cannot read stops the box, so that the agent
/// does not go on with another provider.
pub fn named_by(
    route: &toml::Table,
    key_variables: &[String],
    variable: impl Fn(&str) -> Option<String>,
) -> Option<String> {
    // Box Core takes a value of only spaces as unset
    let set = |name: &&str| variable(name).is_some_and(|value| !value.trim().is_empty());
    let key_variable = key_variables.iter().map(String::as_str).find(set);
    let by_host = key_variables.is_empty() || key_variable.is_some();
    let place = match secret(route).unwrap_or_default() {
        "" => by_host.then_some(""),
        "aws://" => by_host.then(|| key_variable.unwrap_or("aws://")),
        reference => match reference.strip_prefix("env://") {
            Some(variable) => Some(variable).filter(|name| by_host && set(name)),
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
    /// Each one in the box, as its name and what names its key, such as `GROQ_API_KEY`.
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

    /// Keep each optional route of `routes` that shares nothing with what comes before it, and
    /// record which ones stay: the routes that are not optional, then the MCP `servers`.
    pub(crate) fn keep_apart(&mut self, routes: &mut toml::Table, servers: &toml::Table) {
        let mut taken = Taken::default();
        for (_, server) in servers {
            taken.add(server);
        }
        for (name, route) in routes.iter() {
            if !self.named.iter().any(|(named, _)| named == name) {
                taken.add(route);
            }
        }
        // a saved login comes before a variable, as in the agent
        let mut named = std::mem::take(&mut self.named);
        named.sort_by_key(|(_, place)| place != SAVED);
        for (name, place) in named {
            let Some(route) = routes.get(&name) else {
                continue;
            };
            if !taken.shares(route) {
                taken.add(route);
                self.kept.push((name, place));
            } else {
                if !taken.serves(route) {
                    self.gave_way.push((name.clone(), place));
                }
                routes.remove(&name);
            }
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

    /// What to do about a key that Box Core could not read, when a variable brought one in.
    pub fn way_out(&self) -> Option<String> {
        let mut by_variable = self.kept.clone();
        by_variable.retain(|(_, place)| is_variable(place));
        (!by_variable.is_empty()).then(|| {
            format!(
                "in the box because the variable is set here: {}. Sign in again or correct the key, or \
                 unset the variable to start without it",
                list(&by_variable)
            )
        })
    }
}

/// Some routes, as a run prints them.
fn list(routes: &[(String, String)]) -> String {
    routes.iter().map(shown).collect::<Vec<_>>().join(", ")
}

/// What the routes and servers before one hold. Box Core sends a destination one credential, gives
/// a variable one stand-in, and stops at a second one.
#[derive(Default)]
pub(crate) struct Taken {
    /// Each destination, whether its entry takes the whole host, and its entry's `secret.ref`.
    destinations: Vec<(String, bool, Option<String>)>,
    /// Each variable that holds a stand-in, with what decides the stand-in.
    variables: BTreeMap<String, StandIn>,
}

/// The secret's reference and the start of its stand-in.
type StandIn = (Option<String>, Option<String>);

impl Taken {
    /// What `entries` hold.
    pub(crate) fn by<'a>(entries: impl Iterator<Item = &'a toml::Value>) -> Self {
        let mut taken = Self::default();
        entries.for_each(|entry| taken.add(entry));
        taken
    }

    pub(crate) fn add(&mut self, entry: &toml::Value) {
        // a route with no credential becomes a policy rule, so it takes nothing in Box Core
        if crate::compile::is_open_route(entry) {
            return;
        }
        let secret = entry.as_table().and_then(secret).map(str::to_string);
        self.destinations
            .extend(destinations(entry).map(|(one, whole)| (one, whole, secret.clone())));
        self.variables.extend(stand_ins(entry));
    }

    pub(crate) fn shares(&self, entry: &toml::Value) -> bool {
        destinations(entry).any(|(one, whole)| {
            self.destinations
                .iter()
                .any(|(other, held, _)| overlap(&one, other, whole || *held))
        }) || stand_ins(entry).any(|(variable, own)| {
            self.variables
                .get(&variable)
                .is_some_and(|held| *held != own)
        })
    }

    /// Whether the key of `entry` already goes to all that each of its destinations names.
    fn serves(&self, entry: &toml::Value) -> bool {
        let own = entry.as_table().and_then(secret);
        own.is_some()
            && destinations(entry).all(|(one, _)| {
                self.destinations
                    .iter()
                    .any(|(other, _, secret)| secret.as_deref() == own && holds(other, &one))
            })
    }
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
        let reaches = |place: &str| destinations(route).any(|(one, _)| holds(&one, place));
        own == Some(reference) && place.is_none_or(|place| is_header && reaches(place))
    });
    stand_ins(route?).next().map(|(variable, _)| variable)
}

/// Whether `wide` sends the same keys as `narrow`, and to all that `narrow` names.
pub(crate) fn covers(wide: &toml::Value, narrow: &toml::Value) -> bool {
    let has_same = |key: &str| wide.get(key) == narrow.get(key);
    let held = |one: &str| destinations(wide).any(|(wide, _)| holds(&wide, one));
    has_same("secret") && has_same("credential") && destinations(narrow).all(|(one, _)| held(&one))
}

/// Each destination of `entry`, and whether Box Core matches it by its host alone, as it does for
/// an MCP server and a re-route.
fn destinations(entry: &toml::Value) -> impl Iterator<Item = (String, bool)> {
    let is = |key: &str, value: &str| entry.get(key).and_then(toml::Value::as_str) == Some(value);
    let whole = is("type", "http") || is("protocol", "mcp") || entry.get("backends").is_some();
    strings(entry.get("destinations")).map(move |one| (one, whole))
}

/// Whether one request can go to both destinations, as Box Core compares their hosts, ports, and
/// paths; with `whole_host`, their hosts alone.
fn overlap(one: &str, other: &str, whole_host: bool) -> bool {
    let (host, port, path) = parts(one);
    let (other_host, other_port, other_path) = parts(other);
    let covers = |wide: &str, narrow: &str| {
        wide == "*"
            || wide
                .strip_prefix('*')
                .is_some_and(|end| narrow.ends_with(end))
    };
    let same_host = host == other_host || covers(&host, &other_host) || covers(&other_host, &host);
    let same_port = port == other_port
        || (port.is_none() && web(&other_port))
        || (other_port.is_none() && web(&port));
    let same_path = match (path.strip_prefix('*'), other_path.strip_prefix('*')) {
        (None, None) => takes(&path, &other_path) || takes(&other_path, &path),
        (Some(end), Some(other_end)) => end.ends_with(other_end) || other_end.ends_with(end),
        _ => true,
    };
    same_host && (whole_host || (same_port && same_path))
}

/// Whether the path `prefix` takes each path that starts with `path`: it ends where a part of
/// `path` ends, so `v1` takes `v1/chat` and not `v1beta`.
fn takes(prefix: &str, path: &str) -> bool {
    path.strip_prefix(prefix).is_some_and(|rest| {
        prefix.is_empty() || prefix.ends_with('/') || rest.is_empty() || rest.starts_with('/')
    })
}

/// Whether `port` is one that a destination with no port names.
fn web(port: &Option<String>) -> bool {
    matches!(port.as_deref(), None | Some("443" | "80"))
}

/// The host, the port, and the path of a destination.
fn parts(destination: &str) -> (String, Option<String>, String) {
    let (host, port) = crate::compile::authority(destination);
    let path = destination.split_once('/').map_or("", |(_, path)| path);
    let port = port.map(str::to_string);
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    (host, port, path.to_string())
}

/// Whether `wide` names each request that `narrow` names. A pattern in `wide` counts for nothing,
/// so a run says more than it must.
fn holds(wide: &str, narrow: &str) -> bool {
    let ((host, port, path), narrow) = (parts(wide), parts(narrow));
    let same_port = port == narrow.1 || (port.is_none() && web(&narrow.1));
    host == narrow.0 && same_port && takes(&path, &narrow.2)
}

/// Whether another entry of `routes` or `servers` puts the stand-in of another secret in a variable of
/// the route `name`.
pub(crate) fn share_a_variable(name: &str, routes: &toml::Table, servers: &toml::Table) -> bool {
    let own: BTreeMap<String, StandIn> = routes.get(name).into_iter().flat_map(stand_ins).collect();
    let others = routes.iter().filter(|(other, _)| *other != name);
    let mut others = others
        .chain(servers)
        .flat_map(|(_, entry)| stand_ins(entry));
    others.any(|(variable, held)| own.get(&variable).is_some_and(|own| *own != held))
}

/// Each variable that holds the stand-in of a secret of `entry`.
fn stand_ins(entry: &toml::Value) -> impl Iterator<Item = (String, StandIn)> {
    let several = entry.get("credential").and_then(toml::Value::as_table);
    let secrets = entry
        .get("secret")
        .into_iter()
        .chain(several.into_iter().flat_map(toml::Table::values));
    secrets.flat_map(|secret| {
        let text = |key: &str| {
            secret
                .get(key)
                .and_then(toml::Value::as_str)
                .map(str::to_string)
        };
        let reference = text("ref");
        let own = reference
            .as_deref()
            .and_then(|reference| reference.strip_prefix("env://"))
            .map(str::to_string);
        let stand_in = (reference, text("phantom_prefix"));
        strings(secret.get("env"))
            .chain(own)
            .map(move |variable| (variable, stand_in.clone()))
            .collect::<Vec<_>>()
    })
}

/// The strings of `value`, which is one string or a list of them.
fn strings(value: Option<&toml::Value>) -> impl Iterator<Item = String> {
    let one = value.and_then(toml::Value::as_str).into_iter();
    let list = value.and_then(toml::Value::as_array).into_iter().flatten();
    one.chain(list.filter_map(toml::Value::as_str))
        .map(str::to_string)
}
