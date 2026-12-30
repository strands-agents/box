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
        reference => match reference.split_once("://") {
            Some(("env", variable)) => Some(variable).filter(is_set),
            Some((SCHEME, _)) => Some(SAVED),
            _ => Some(reference),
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

/// What a run prints for a key saved in the agent.
const SAVED: &str = "saved login";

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
        let is_named = |name: &str| self.named.iter().any(|(named, _)| named == name);
        let others = routes.iter().filter(|(name, _)| !is_named(name));
        // a route with no credential becomes a policy rule, which takes no key
        let others = others.filter(|(_, route)| !is_open_route(route));
        let others: Vec<&toml::Value> = others.chain(servers).map(|(_, entry)| entry).collect();
        let mut variables: Vec<StandIn> = others.iter().flat_map(|one| stand_ins(one)).collect();
        let mut taken: Vec<Taken> = others
            .into_iter()
            .flat_map(|entry| taken_by(entry, true))
            .collect();
        // a saved login comes before a variable, as in the agent
        let mut named = std::mem::take(&mut self.named);
        named.sort_by_key(|(_, place)| place != SAVED);
        for (name, place) in named {
            let own: Vec<Taken> = taken_by(&routes[&name], false).collect();
            let own_variables = stand_ins(&routes[&name]);
            let is_taken = |one: &Taken| taken.iter().any(|held| held.shares(one));
            // the same key goes to the same place by another route, so nothing is missing
            let is_served = |one: &Taken| taken.iter().any(|held| held.serves(one));
            if !own.iter().any(is_taken) && !clash(&own_variables, &variables) {
                taken.extend(own);
                variables.extend(own_variables);
                self.kept.push((name, place));
                continue;
            }
            if !own.iter().all(is_served) {
                self.gave_way.push((name.clone(), place));
            }
            routes.remove(&name);
        }
        self.kept.sort();
    }

    /// What a run says of them: the ones in the box and how many have no key here, then the ones that
    /// gave way and the saved logins that stay out.
    pub fn lines(&self) -> Vec<String> {
        let mut lines = match (list(&self.kept), self.left_out) {
            (kept, 0) if kept.is_empty() => Vec::new(),
            (kept, out) if kept.is_empty() => {
                vec![format!("none in the box; {out} without a key here")]
            }
            (kept, 0) => vec![kept],
            (kept, out) => vec![format!("{kept}; {out} more without a key here")],
        };
        if !self.gave_way.is_empty() {
            lines.push(format!(
                "not in the box: {}, because another route or an MCP server has its host or its \
                 variable",
                list(&self.gave_way)
            ));
        }
        lines.extend(self.logins_left_out.iter().cloned());
        lines
    }

    /// What to do when Box Core found no AWS credentials, though a variable brought in a route that
    /// signs with them: the reason of the AWS SDK names no variable.
    pub fn way_out(&self) -> Option<String> {
        let by_aws = |(_, place): &&(String, String)| AWS_VARIABLES.contains(&place.as_str());
        let (name, variable) = self.kept.iter().find(by_aws)?;
        Some(format!(
            "{name} is in the box because {variable} is set here. Sign in again, or unset {variable} \
             to start without it"
        ))
    }
}

/// Some routes, as a run prints them.
fn list(routes: &[(String, String)]) -> String {
    routes.iter().map(shown).collect::<Vec<_>>().join(", ")
}

/// A destination that a route or an MCP server takes.
struct Taken {
    destination: String,
    host: String,
    whole_host: bool,
    /// The `secret.ref` of its key.
    key: Option<String>,
}

/// Each destination of `entry`, which takes its whole host or not.
fn taken_by(entry: &toml::Value, whole_host: bool) -> impl Iterator<Item = Taken> {
    let key = entry.as_table().and_then(secret).map(str::to_string);
    let destinations = strings_in(entry.get("destinations")).into_iter();
    destinations.map(move |destination| {
        let (host, _) = authority(destination);
        let rest = &destination[host.len()..];
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        Taken {
            destination: format!("{host}{rest}"),
            host,
            whole_host: whole_host || rest.is_empty(),
            key: key.clone(),
        }
    })
}

impl Taken {
    /// Whether one request can go to both.
    fn shares(&self, other: &Self) -> bool {
        // `*.example.com` names each host under it
        let names = |wide: &Self, one: &Self| match wide.host.strip_prefix('*') {
            Some(end) => one.host.ends_with(end),
            None => one.host == wide.host,
        };
        self.destination == other.destination
            || ((self.whole_host || other.whole_host) && (names(self, other) || names(other, self)))
    }

    /// Whether the key of `other` goes to all that `other` names.
    fn serves(&self, other: &Self) -> bool {
        self.key == other.key && [&other.destination, &other.host].contains(&&self.destination)
    }
}

/// A variable that holds the stand-in of a secret, the secret's reference, and the start of the
/// stand-in.
type StandIn = (String, Option<String>, Option<String>);

/// The stand-ins of `entry`.
fn stand_ins(entry: &toml::Value) -> Vec<StandIn> {
    let mut found = Vec::new();
    for (_, secret) in credentials(entry) {
        let text = |key: &str| secret.get(key).and_then(toml::Value::as_str);
        let own = text("ref").and_then(|reference| reference.strip_prefix("env://"));
        for variable in env_names(secret).into_iter().chain(own) {
            let start = text("phantom_prefix").map(str::to_string);
            found.push((variable.to_string(), text("ref").map(str::to_string), start));
        }
    }
    found
}

/// Whether one variable would hold two stand-ins.
fn clash(ones: &[StandIn], others: &[StandIn]) -> bool {
    let differ = |one: &StandIn, other: &StandIn| one.0 == other.0 && one != other;
    ones.iter()
        .any(|one| others.iter().any(|other| differ(one, other)))
}

/// Whether another entry of `routes` or `servers` puts the stand-in of another secret in a variable of
/// the route `name`.
pub(crate) fn share_a_variable(name: &str, routes: &toml::Table, servers: &toml::Table) -> bool {
    let others = routes
        .iter()
        .filter(|(other, _)| *other != name)
        .chain(servers);
    let others: Vec<StandIn> = others.flat_map(|(_, entry)| stand_ins(entry)).collect();
    routes
        .get(name)
        .is_some_and(|route| clash(&stand_ins(route), &others))
}
