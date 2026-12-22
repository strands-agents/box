//! The `optional` routes of a profile: which ones have a key, and which one gets a shared host.

use std::collections::{BTreeMap, BTreeSet};

/// A route's key that leaves the route out of the box when nobody names its secret.
pub const OPTIONAL: &str = "optional";

/// An optional route's key that names the variables of which the host sets one, for an agent that
/// offers a provider by a variable that is not the route's secret. They do not count for a secret
/// that names its key itself, such as `aws://work`.
pub(crate) const KEY_VARIABLES: &str = "key-variables";

/// An optional route's key that names its provider in the logins saved in the agent's program. It
/// counts only while the route's secret is `env://`: a profile that names another place for the key
/// chose that place.
pub(crate) const LOGIN: &str = "login";

/// What a run prints as the place of a saved key.
const SAVED: &str = "saved login";

/// The keys of an optional route that `box` reads and Box Core does not.
pub(crate) struct OwnKeys {
    variables: Vec<String>,
    pub(crate) login: Option<String>,
}

impl OwnKeys {
    /// Take the keys out of the route `name`, or say why `box` refuses them.
    pub(crate) fn take(name: &str, route: &mut toml::Table) -> Result<Self, String> {
        let optional = route.contains_key(OPTIONAL);
        let mut take = |key: &str| match route.remove(key) {
            Some(_) if !optional => Err(format!(
                "`[egress.{name}] {key}` needs `{OPTIONAL}`, because it says when the route is in \
                 the box"
            )),
            value => Ok(value),
        };
        let variables = match take(KEY_VARIABLES)? {
            None => Vec::new(),
            Some(value) => value
                .as_array()
                .filter(|names| !names.is_empty())
                .and_then(|names| {
                    names
                        .iter()
                        .map(|name| name.as_str().map(str::to_string))
                        .collect()
                })
                .ok_or_else(|| {
                    format!(
                        "`[egress.{name}] {KEY_VARIABLES}` is a list of variable names, such as \
                         [\"AWS_PROFILE\"]"
                    )
                })?,
        };
        let login = match take(LOGIN)? {
            None => None,
            Some(toml::Value::String(login)) if !login.is_empty() && !login.contains('#') => {
                Some(login)
            }
            Some(_) => {
                return Err(format!(
                    "`[egress.{name}] {LOGIN}` is the provider's name in the agent's saved logins, \
                     such as \"openrouter\""
                ));
            }
        };
        Ok(Self { variables, login })
    }

    /// Whether the host or the profile names the key of `route`. The host names it when it sets the
    /// `env://` variable, and one of the `key-variables` when there are any. Each reference but
    /// `aws://`, which takes the first credentials that it finds, names the key itself.
    ///
    /// Such a route is as any other: a key that Box Core cannot read stops the box, so that the
    /// agent does not go on with another provider.
    pub(crate) fn names_key(
        &self,
        route: &toml::Table,
        variable: impl Fn(&str) -> Option<String>,
    ) -> bool {
        // Box Core takes a value of only spaces as unset
        let set = |name: &str| variable(name).is_some_and(|value| !value.trim().is_empty());
        let by_host = self.variables.is_empty() || self.variables.iter().any(|name| set(name));
        match secret(route) {
            None | Some("aws://") => by_host,
            Some(reference) => reference
                .strip_prefix("env://")
                .is_none_or(|variable| by_host && set(variable)),
        }
    }
}

/// Whether the host or the profile names the key of the optional `route`, as a pack writes it.
pub fn names_key(
    name: &str,
    route: &toml::Value,
    variable: impl Fn(&str) -> Option<String>,
) -> bool {
    let Some(mut route) = route.as_table().cloned() else {
        return false;
    };
    OwnKeys::take(name, &mut route).is_ok_and(|own| own.names_key(&route, variable))
}

/// Whether the route's secret is a variable of the host.
pub(crate) fn reads_a_variable(route: &toml::Table) -> bool {
    secret(route).is_some_and(|secret| secret.starts_with("env://"))
}

/// The `secret.ref` of a route's table.
fn secret(route: &toml::Table) -> Option<&str> {
    route.get("secret")?.get("ref")?.as_str()
}

/// A route and the place of its key, as a run prints them; a route can name no single place.
fn shown((name, place): &(String, String)) -> String {
    match place.is_empty() {
        true => name.clone(),
        false => format!("{name} ({place})"),
    }
}

/// The place of a route's key as a run prints it, such as `GROQ_API_KEY`.
fn place(route: &toml::Value) -> String {
    let reference = route.as_table().and_then(secret).unwrap_or_default();
    match reference.strip_prefix("env://") {
        Some(variable) => variable,
        None if reference.starts_with(crate::saved_logins::SCHEME) => SAVED,
        None => reference,
    }
    .to_string()
}

/// The optional routes of one run.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct OptionalRoutes {
    /// Each one, in the box or not.
    names: Vec<String>,
    /// Each one with a key here, though it can give way to another route.
    held: BTreeSet<String>,
    /// Each one in the box, as its name and the place of its key, such as `GROQ_API_KEY`.
    pub kept: Vec<(String, String)>,
    /// How many have no key here.
    pub left_out: usize,
    /// Each one whose key the host names and that another route or an MCP server keeps out, as its
    /// name and the place of its key.
    pub gave_way: Vec<(String, String)>,
    /// Each one that a saved login can bring in, as its provider and the route.
    pub(crate) logins: BTreeMap<String, (String, toml::Value)>,
    /// The agent's program, when only a run asks it for the keys saved in it.
    pub not_asked: Option<String>,
}

impl OptionalRoutes {
    /// Take each route of `names` whose key the host lacks out of `routes`.
    ///
    /// Each of `logins` is a route's name, its provider, and whether the host holds its key.
    pub(crate) fn settle(
        routes: &mut toml::Table,
        names: Vec<String>,
        logins: Vec<(String, String, bool)>,
    ) -> Self {
        let mut settled = Self {
            names,
            ..Self::default()
        };
        for (name, login, held) in logins {
            if let Some(route) = routes.get(&name).cloned() {
                settled.logins.insert(name.clone(), (login, route));
            }
            if !held {
                routes.remove(&name);
            }
        }
        let held = settled
            .names
            .iter()
            .filter(|name| routes.contains_key(*name));
        settled.held = held.cloned().collect();
        settled
    }

    /// Keep each optional route of `routes` that shares nothing with what comes before it, and
    /// record which ones stay: the routes that are not optional, the MCP `servers`, then `first`.
    pub(crate) fn keep_apart(
        &mut self,
        routes: &mut toml::Table,
        servers: &toml::Table,
        first: &[String],
    ) {
        self.held.extend(first.iter().cloned());
        self.left_out = self.names.len() - self.held.len();
        // each of these comes with another key now
        self.gave_way.retain(|(name, _)| !first.contains(name));
        let mut taken = Taken::default();
        for (_, server) in servers {
            taken.add(server);
        }
        for (name, route) in routes.iter() {
            if !self.names.contains(name) {
                taken.add(route);
            }
        }
        let rest = self.names.iter().filter(|name| !first.contains(name));
        for name in first.iter().chain(rest) {
            let Some(route) = routes.get(name) else {
                continue;
            };
            if taken.shares(route) {
                if !taken.serves(route) {
                    self.gave_way.push((name.clone(), place(route)));
                }
                routes.remove(name);
            } else {
                taken.add(route);
            }
        }
        self.kept = self
            .names
            .iter()
            .filter_map(|name| Some((name.clone(), place(routes.get(name)?))))
            .collect();
    }

    /// Whether the profile has one, in the box or not.
    pub fn any(&self) -> bool {
        !self.names.is_empty()
    }

    /// What a run says of the ones that gave way, or `None` when each key has its route.
    pub fn gave_way_line(&self) -> Option<String> {
        if self.gave_way.is_empty() {
            return None;
        }
        let gave_way = self.gave_way.iter();
        let gave_way: Vec<String> = gave_way.map(shown).collect();
        Some(format!(
            "not in the box: {}, because another route or an MCP server has its host or its variable",
            gave_way.join(", ")
        ))
    }

    /// Whether a saved login can bring in one of them.
    pub fn take_logins(&self) -> bool {
        !self.logins.is_empty()
    }

    /// Whether one of them takes the saved key of `provider`.
    pub fn takes_login(&self, provider: &str) -> bool {
        self.logins.values().any(|(login, _)| login == provider)
    }

    /// What a run says of them, or `None` for a profile with no optional route.
    pub fn line(&self) -> Option<String> {
        let kept = self.kept.iter().map(shown).collect::<Vec<_>>().join(", ");
        let mut line = match (self.kept.is_empty(), self.left_out) {
            (true, 0) => return None,
            (true, out) => format!("none in the box; {out} without a key here"),
            (false, 0) => kept,
            (false, out) => format!("{kept}; {out} more without a key here"),
        };
        if let Some(program) = &self.not_asked {
            line.push_str(&format!("; a run also takes the keys saved in {program}"));
        }
        Some(line)
    }
}

/// What the routes and servers before one hold. Box Core sends a destination one credential, gives
/// a variable one stand-in, and stops at a second one.
#[derive(Default)]
struct Taken {
    /// Each destination, whether its entry takes the whole host, and its entry's `secret.ref`.
    destinations: Vec<(String, bool, Option<String>)>,
    /// Each variable that holds a stand-in, with what decides the stand-in.
    variables: BTreeMap<String, StandIn>,
}

/// The secret's reference and the start of its stand-in.
type StandIn = (Option<String>, Option<String>);

impl Taken {
    fn add(&mut self, entry: &toml::Value) {
        // a route with no credential becomes a policy rule, so it takes nothing in Box Core
        if crate::compile::is_open_route(entry) {
            return;
        }
        let secret = entry.as_table().and_then(secret).map(str::to_string);
        self.destinations
            .extend(destinations(entry).map(|(one, whole)| (one, whole, secret.clone())));
        self.variables.extend(stand_ins(entry));
    }

    fn shares(&self, entry: &toml::Value) -> bool {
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
