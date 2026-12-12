//! A closed write's outcome is recorded before the next decision, and before the kernel reports
//! its closed writes recorded, even when recording is slow.

mod support;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use async_trait::async_trait;
use box_shell::{
    EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, EffectResult, FsOperation,
};

/// What the slow recorder saw, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Event {
    /// A content write was decided on this path.
    WriteDecided(String),
    /// A content write's outcome was recorded on this path.
    WriteRecorded(String, EffectResult),
}

/// Permits every effect, and records each write's outcome only after a delay, so a decision that
/// does not wait for it runs first.
struct SlowRecorder {
    events: Arc<Mutex<Vec<Event>>>,
}

#[async_trait]
impl EffectInterceptor for SlowRecorder {
    async fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        let path = match effect {
            EffectAttempt::Filesystem {
                path,
                operation: FsOperation::WriteContent { .. },
            } => Some((*path).to_string()),
            _ => None,
        };
        if let Some(path) = &path {
            self.events
                .lock()
                .unwrap()
                .push(Event::WriteDecided(path.clone()));
        }

        Ok(Box::new(SlowPermit {
            path,
            events: Arc::clone(&self.events),
        }))
    }
}

struct SlowPermit {
    path: Option<String>,
    events: Arc<Mutex<Vec<Event>>>,
}

#[async_trait]
impl EffectPermit for SlowPermit {
    fn record_opened(&mut self) -> io::Result<()> {
        Ok(())
    }

    async fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        if let (Some(path), EffectOutcome::Kernel(result)) = (self.path, outcome) {
            tokio::time::sleep(Duration::from_millis(50)).await;
            self.events
                .lock()
                .unwrap()
                .push(Event::WriteRecorded(path, result));
        }
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {}
}

fn slow_shell() -> (
    strands_shell::Shell,
    Arc<box_shell::ShellKernel>,
    Arc<Mutex<Vec<Event>>>,
) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let (shell, kernel) = support::builder()
        .effect_interceptor(Arc::new(SlowRecorder {
            events: Arc::clone(&events),
        }))
        .build_with_kernel()
        .expect("a shell");
    (shell, kernel, events)
}

/// The second write on a line is decided only after the first write's outcome is recorded.
#[test]
fn a_closed_write_is_recorded_before_the_next_decision() {
    let (mut shell, _kernel, events) = slow_shell();
    let out = support::run(async { shell.run("printf x > /tmp/a; printf y > /tmp/b").await });
    assert_eq!(out.status, 0, "{}", out.stderr);
    let events = events.lock().unwrap().clone();
    let recorded = events
        .iter()
        .position(|event| *event == Event::WriteRecorded("/tmp/a".into(), EffectResult::Completed))
        .unwrap_or_else(|| panic!("the first write records completed: {events:?}"));
    let decided = events
        .iter()
        .position(|event| *event == Event::WriteDecided("/tmp/b".into()))
        .unwrap_or_else(|| panic!("the second write is decided: {events:?}"));
    assert!(
        recorded < decided,
        "the first write's outcome lands before the second write is decided: {events:?}"
    );
}

/// After a run, waiting for closed writes returns only once their outcomes are recorded.
#[test]
fn waiting_for_closed_writes_returns_after_they_record() {
    let (mut shell, kernel, events) = slow_shell();
    support::run(async {
        let out = shell.run("printf x > /tmp/a").await;
        assert_eq!(out.status, 0, "{}", out.stderr);
        kernel.settle().await;
        let events = events.lock().unwrap().clone();
        assert!(
            events.contains(&Event::WriteRecorded(
                "/tmp/a".into(),
                EffectResult::Completed
            )),
            "the write is recorded when the wait returns: {events:?}"
        );
    });
}

/// A network request waits for a closed write's outcome, as each decision does.
#[test]
fn a_network_request_waits_for_a_closed_write() {
    use strands_shell::os::{HttpRequest, Kernel as _};

    let (mut shell, kernel, events) = slow_shell();
    support::run(async {
        let out = shell.run("printf x > /tmp/a").await;
        assert_eq!(out.status, 0, "{}", out.stderr);
        let _ = kernel
            .http_request(HttpRequest {
                method: "GET".into(),
                url: "https://example.com/".into(),
                headers: Vec::new(),
                body: None,
                insecure: false,
                max_response: 0,
            })
            .await;
        let events = events.lock().unwrap().clone();
        assert!(
            events.contains(&Event::WriteRecorded(
                "/tmp/a".into(),
                EffectResult::Completed
            )),
            "the write is recorded before the request returns: {events:?}"
        );
    });
}

/// A path change that is not an open waits for a closed write before it resolves, so one command
/// that writes a file and then makes a directory, a link, or a move has each decided after it.
#[test]
fn a_directory_link_or_move_waits_for_a_closed_write() {
    use strands_shell::os::Kernel as _;

    let (mut shell, kernel, events) = slow_shell();
    let proc = kernel.new_process();
    support::run(async {
        for (file, change) in [
            ("/tmp/d", "mkdir"),
            ("/tmp/l", "symlink"),
            ("/tmp/m", "rename"),
        ] {
            let out = shell.run(&format!("printf x > {file}")).await;
            assert_eq!(out.status, 0, "{}", out.stderr);
            let changed = match change {
                "mkdir" => kernel.create_dir(&proc, "/tmp/dir").await,
                "symlink" => kernel.symlink(&proc, "/tmp/d", "/tmp/link").await,
                _ => kernel.rename(&proc, "/tmp/m", "/tmp/moved").await,
            };
            changed.unwrap_or_else(|error| panic!("{change}: {error}"));
            let recorded = events
                .lock()
                .unwrap()
                .contains(&Event::WriteRecorded(file.into(), EffectResult::Completed));
            assert!(recorded, "{change} waits for the write to {file} to record");
        }
    });
}

/// A later kernel over the same filesystem waits for a write an earlier kernel closed.
#[test]
fn a_later_kernel_waits_for_a_write_an_earlier_kernel_closed() {
    let events = Arc::new(Mutex::new(Vec::new()));
    let interceptor: Arc<dyn EffectInterceptor> = Arc::new(SlowRecorder {
        events: Arc::clone(&events),
    });
    let vfs = strands_shell::vfs_config::build_vfs(&Default::default()).expect("vfs");
    let filesystem = Arc::new(box_shell::Filesystem::serving(vfs, &[]).expect("a filesystem"));
    let earlier = Arc::new(box_shell::ShellKernel::over(
        Arc::clone(&filesystem),
        Arc::clone(&interceptor),
    ));
    let later = Arc::new(box_shell::ShellKernel::over(filesystem, interceptor));
    let mut first =
        strands_shell::Shell::with_kernel(earlier as Arc<dyn strands_shell::os::Kernel>);
    let mut second = strands_shell::Shell::with_kernel(later as Arc<dyn strands_shell::os::Kernel>);
    support::run(async {
        let out = first.run("printf x > /tmp/a").await;
        assert_eq!(out.status, 0, "{}", out.stderr);
        let out = second.run("printf y > /tmp/b").await;
        assert_eq!(out.status, 0, "{}", out.stderr);
    });
    let events = events.lock().unwrap().clone();
    let recorded = events
        .iter()
        .position(|event| *event == Event::WriteRecorded("/tmp/a".into(), EffectResult::Completed))
        .unwrap_or_else(|| panic!("the earlier write records completed: {events:?}"));
    let decided = events
        .iter()
        .position(|event| *event == Event::WriteDecided("/tmp/b".into()))
        .unwrap_or_else(|| panic!("the later write is decided: {events:?}"));
    assert!(
        recorded < decided,
        "the earlier kernel's write lands before the later kernel decides: {events:?}"
    );
}

/// A decision never waits for a writer that is still open, so a command inside a group redirect
/// runs while the group's file is open.
#[test]
fn a_decision_inside_an_open_write_does_not_wait_for_it() {
    let (mut shell, _kernel, events) = slow_shell();
    support::run(async {
        let out = tokio::time::timeout(
            Duration::from_secs(10),
            shell.run("printf y > /tmp/b; { printf x; cat /tmp/b; } > /tmp/a"),
        )
        .await
        .expect("a command inside an open write is decided without waiting for it");
        assert_eq!(out.status, 0, "{}", out.stderr);
    });
    let events = events.lock().unwrap().clone();
    assert!(
        events.contains(&Event::WriteRecorded(
            "/tmp/a".into(),
            EffectResult::Completed
        )),
        "the group's write records when it closes: {events:?}"
    );
}
