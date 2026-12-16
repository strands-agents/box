//! Asks the user's systemd, over the user bus, to move this process into a scope of its own below `user@<uid>.service`, as
//! `systemd-run --user --scope` does: a login session's cgroup shares only root-owned ancestors
//! with `user@<uid>.service`, so the box can't move there itself. Box asks only from a login
//! session; it refuses elsewhere before this module runs.

use std::time::Duration;

use futures_lite::StreamExt as _;
use zbus::zvariant::{OwnedObjectPath, Value};

const SYSTEMD: &str = "org.freedesktop.systemd1";
const MANAGER_PATH: &str = "/org/freedesktop/systemd1";
const MANAGER: &str = "org.freedesktop.systemd1.Manager";

/// How long the box waits for the user's systemd to finish starting the scope. `systemd-run`
/// waits as long as the job takes; a scope starts in milliseconds, so a manager that takes this
/// long is stuck, and the box refuses rather than start without its caps.
const WAIT: Duration = Duration::from_secs(10);

/// The user bus of `uid`. It comes from the process's own uid, never from `DBUS_SESSION_BUS_ADDRESS`
/// or `XDG_RUNTIME_DIR`, which whoever started the box chose.
pub(crate) fn user_bus(uid: u32) -> String {
    format!("/run/user/{uid}/bus")
}

/// Ask the user's systemd to start the transient scope `scope` holding this process, with its
/// subtree delegated, and wait until systemd says the start finished. The `Err` says why not, for
/// the refusal's text.
pub(crate) async fn start(uid: u32, scope: &str) -> Result<(), String> {
    match tokio::time::timeout(WAIT, connect_and_start(uid, scope)).await {
        Ok(started) => started,
        Err(_) => Err(format!(
            "the user's systemd did not finish starting `{scope}` within {} s",
            WAIT.as_secs()
        )),
    }
}

async fn connect_and_start(uid: u32, scope: &str) -> Result<(), String> {
    let bus = user_bus(uid);
    let connection = zbus::connection::Builder::address(format!("unix:path={bus}").as_str())
        .map_err(|error| format!("`{bus}` is not a bus address: {error}"))?
        .build()
        .await
        .map_err(|error| format!("connecting to the user bus at {bus} failed: {error}"))?;
    let started = start_scope(&connection, scope).await;
    // The connection is the box's only one to the bus, closed before anything contained starts.
    let _ = connection.close().await;
    started
}

async fn start_scope(connection: &zbus::Connection, scope: &str) -> Result<(), String> {
    let call =
        |error: zbus::Error| format!("the user's systemd refused to start `{scope}`: {error}");
    // systemd sends job signals only once a client has subscribed.
    connection
        .call_method(Some(SYSTEMD), MANAGER_PATH, Some(MANAGER), "Subscribe", &())
        .await
        .map_err(call)?;
    // Listening starts before the job does, so its end can't be missed.
    let rule = zbus::MatchRule::builder()
        .msg_type(zbus::message::Type::Signal)
        .path(MANAGER_PATH)
        .and_then(|rule| rule.interface(MANAGER))
        .and_then(|rule| rule.member("JobRemoved"))
        .map_err(call)?
        .build();
    let mut removed = zbus::MessageStream::for_match_rule(rule, connection, None)
        .await
        .map_err(call)?;
    let properties = scope_properties(std::process::id());
    let auxiliary: Vec<(&str, Vec<(&str, Value<'_>)>)> = Vec::new();
    let reply = connection
        .call_method(
            Some(SYSTEMD),
            MANAGER_PATH,
            Some(MANAGER),
            "StartTransientUnit",
            &(scope, "fail", properties, auxiliary),
        )
        .await
        .map_err(call)?;
    let job: OwnedObjectPath = reply.body().deserialize().map_err(call)?;
    // Only the job's end from the systemd that answered counts; another client of the same bus could
    // send a signal of that name too.
    let systemd = reply.header().sender().map(|name| name.to_string());
    while let Some(message) = removed.next().await {
        let message = message.map_err(call)?;
        let Ok((_, ended, _, result)) = message
            .body()
            .deserialize::<(u32, OwnedObjectPath, String, String)>()
        else {
            continue;
        };
        let sender = message.header().sender().map(|name| name.to_string());
        if ends_the_job(
            sender.as_deref(),
            systemd.as_deref(),
            ended.as_str(),
            job.as_str(),
        ) {
            return job_result(scope, &result);
        }
    }
    Err(format!(
        "the user bus closed before systemd finished starting `{scope}`"
    ))
}

/// The unit properties of the scope: this process alone, with its subtree delegated, as
/// `systemd-run --user --scope -p Delegate=yes` asks.
fn scope_properties(pid: u32) -> Vec<(&'static str, Value<'static>)> {
    vec![
        ("Description", Value::from("Strands Box trusted process")),
        ("PIDs", Value::from(vec![pid])),
        ("Delegate", Value::from(true)),
    ]
}

/// Whether a `JobRemoved` signal from `sender`, for the job `ended`, ends the box's `job`. Only the
/// systemd that answered the call counts; another client of the same bus can send a signal of
/// that name too.
fn ends_the_job(sender: Option<&str>, systemd: Option<&str>, ended: &str, job: &str) -> bool {
    sender.is_some() && sender == systemd && ended == job
}

/// What systemd's job result for the scope's start means for the box.
fn job_result(scope: &str, result: &str) -> Result<(), String> {
    if result == "done" {
        Ok(())
    } else {
        Err(format!(
            "the user's systemd ended its job to start `{scope}` with `{result}`"
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_scope_holds_this_process_alone_with_its_subtree_delegated() {
        let properties = scope_properties(4242);
        let value = |name: &str| {
            properties
                .iter()
                .find(|(key, _)| *key == name)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(value("PIDs"), Some(Value::from(vec![4242_u32])));
        assert_eq!(value("Delegate"), Some(Value::from(true)));
        assert_eq!(properties.len(), 3, "{properties:?}");
    }

    #[test]
    fn only_systemds_own_end_of_the_boxs_job_counts() {
        let job = "/org/freedesktop/systemd1/job/7";
        assert!(ends_the_job(Some(":1.2"), Some(":1.2"), job, job));
        // Another client's signal of that name, another job, or a sender the box can't tell.
        assert!(!ends_the_job(Some(":1.9"), Some(":1.2"), job, job));
        assert!(!ends_the_job(
            Some(":1.2"),
            Some(":1.2"),
            "/org/freedesktop/systemd1/job/8",
            job
        ));
        assert!(!ends_the_job(None, None, job, job));
        assert!(!ends_the_job(None, Some(":1.2"), job, job));
    }

    #[test]
    fn only_a_finished_job_places_the_box() {
        assert_eq!(job_result("s.scope", "done"), Ok(()));
        for result in ["failed", "canceled", "timeout", "dependency", "skipped"] {
            let refused = job_result("s.scope", result).unwrap_err();
            assert!(refused.contains(&format!("`{result}`")), "{refused}");
        }
    }
}
