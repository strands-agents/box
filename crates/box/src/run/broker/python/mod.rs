//! Python, as one interpreter behind the box's one broker socket. Monty is the implementation.
//!
//! No listener and no protocol of its own: the Shell's `python3` reaches `drive_monty` through the
//! script hook `run::broker::shell` installs. `run_python`, the route an `Interpreter::Python` Call
//! took, is unreachable since protocol 9 refuses that mode. The interpreter is stateless per Call,
//! which is why this is a function rather than a host.

mod clock;
mod effects;
mod fetch;
mod scan;

use std::sync::Arc;
use std::time::Duration;

use monty::{MontyRun, RunProgress};
use monty_types::{
    CompileOptions, ExcType, ExtFunctionResult, MAX_SLEEP_SECONDS, MontyException, MontyObject,
    NameLookupResult, OsFunctionCall, OsPolicy, PrintWriter, ResourceLimits, ResourceTracker,
    SleepMode,
};
use policy::{GovernedBox, PolicyEngine, Principal, ScriptPolicyInterceptor};

use crate::run::broker::protocol::MAX_CAPTURE_STREAM_BYTES as MAX_SCRIPT_CAPTURE_BYTES;
use crate::run::broker::reach::Reach;
use crate::run::broker::shell::EgressRouting;
use crate::run::telemetry::DecisionRecorder;
use effects::{MontyPep, admit_and_perform};
use fetch::{FETCH_NAME, fetch_through_gateway};

/// Bound on one script's execution time, enforced **inside** the interpreter.
const SCRIPT_TIMEOUT: Duration = Duration::from_secs(120);

/// Bound on one allocation of a script, enforced inside the interpreter.
const SCRIPT_MAX_ALLOCATION: usize = 128 * 1024 * 1024;

/// Outer bound on serving one request, around the tracker.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(305);

/// Bound on all the sleeps of one script.
const SLEEP_TOTAL_LIMIT: Duration = Duration::from_secs(180);

/// Bound on the suspensions one script may make.
const SUSPENSION_LIMIT: usize = 10_000;

const _: () = assert!(
    REQUEST_TIMEOUT.as_nanos() > SCRIPT_TIMEOUT.as_nanos(),
    "the outer bound must outlast the interpreter's, or a script stopped at its own deadline is \
     reported as a broker failure"
);

/// Compile and run one script, servicing every suspension through policy.
pub(super) async fn run_python(
    source: String,
    reach: &Reach,
    policy: &PolicyEngine,
    governed: &GovernedBox,
    egress: Option<&EgressRouting>,
    recorder: &Arc<DecisionRecorder>,
) -> PythonOutcome {
    // The origin is a diagnostic label in a traceback, never a path this opens.
    match tokio::time::timeout(
        REQUEST_TIMEOUT,
        drive_monty(
            source,
            PYTHON_ORIGIN.to_string(),
            reach,
            policy,
            governed,
            egress,
            recorder,
        ),
    )
    .await
    {
        Ok(outcome) => outcome,
        Err(_) => PythonOutcome {
            status: BROKER_FAILURE_STATUS,
            stdout: String::new(),
            stderr: "Python script exceeded its deadline\n".to_string(),
        },
    }
}

/// The status reported when the broker itself failed, rather than the script.
const BROKER_FAILURE_STATUS: i32 = 125;
/// The status reported when a script raised an uncaught exception.
const SCRIPT_RAISED_STATUS: i32 = 1;

/// One Python Call's result: a status and whatever it wrote.
pub(super) struct PythonOutcome {
    pub(super) status: i32,
    pub(super) stdout: String,
    pub(super) stderr: String,
}

/// The origin a traceback names for source that arrived over the wire.
pub(super) const PYTHON_ORIGIN: &str = "<box>";

/// Drive Monty through policy; synchronous VM execution can delay the enclosing Shell deadline.
pub(super) async fn drive_monty(
    source: String,
    origin: String,
    reach: &Reach,
    policy: &PolicyEngine,
    governed: &GovernedBox,
    egress: Option<&EgressRouting>,
    recorder: &Arc<DecisionRecorder>,
) -> PythonOutcome {
    // **The same reporting as the Shell, or one `context.input.path` means two things.** Without
    // this, a Python `fs:*` request carried the host path while the Shell reported `~/<relative>` —
    let policy_interceptor =
        ScriptPolicyInterceptor::new(policy, Principal::agent(), governed.clone());
    let policy_interceptor = match reach.reported_home() {
        Some(home) => policy_interceptor.reporting_under(home),
        None => policy_interceptor,
    };
    let interceptor = MontyPep {
        policy: policy_interceptor,
        recorder: Arc::clone(recorder),
        scan_budget: scan::MAX_SCAN_ENTRIES.into(),
    };
    // `CollectString` with a byte cap rather than a buffer this module grows: the workload
    // chooses how much a script prints, so the writer enforces the cap. Exceeding it raises
    let mut captured = String::new();

    let run = match MontyRun::new(source, &origin, Vec::new(), CompileOptions::default()) {
        Ok(mut run) => {
            run.set_cwd(reach.working_directory());
            run.with_os_policy(OsPolicy {
                sleep: SleepMode::System(Duration::from_secs_f64(MAX_SLEEP_SECONDS)),
                ..OsPolicy::default()
            })
        }
        Err(exception) => return raised(&exception, String::new()),
    };
    // The VM enforces the execution time, and the loop below enforces the suspension and sleep
    // bounds (docs/design/decisions.md#monty-is-per-request-and-buffers-its-output).
    let tracker = ResourceTracker::new(
        ResourceLimits::default()
            .max_feed_duration(SCRIPT_TIMEOUT)
            .max_memory(SCRIPT_MAX_ALLOCATION)
            .max_suspensions(SUSPENSION_LIMIT)
            .max_total_sleep(SLEEP_TOTAL_LIMIT),
    );
    let mut progress = match run.start(
        Vec::new(),
        tracker,
        PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES)),
    ) {
        Ok(progress) => progress,
        Err(exception) => return raised(&exception, String::new()),
    };
    let mut suspensions = 0_usize;
    let mut slept = Duration::ZERO;

    loop {
        if !matches!(progress, RunProgress::Complete(_)) {
            suspensions += 1;
        }
        progress = match progress {
            RunProgress::Complete(_) => {
                return PythonOutcome {
                    status: 0,
                    stdout: captured,
                    stderr: String::new(),
                };
            }
            RunProgress::OsCall(call) if suspensions > call.tracker().max_suspensions() => {
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                let exceeded = suspension_limit_exceeded(call.tracker());
                return raised(&abort_error(call.abort(exceeded, writer)), captured);
            }
            RunProgress::FunctionCall(call) if suspensions > call.tracker().max_suspensions() => {
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                let exceeded = suspension_limit_exceeded(call.tracker());
                return raised(&abort_error(call.abort(exceeded, writer)), captured);
            }
            RunProgress::NameLookup(lookup) if suspensions > lookup.tracker().max_suspensions() => {
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                let exceeded = suspension_limit_exceeded(lookup.tracker());
                return raised(&abort_error(lookup.abort(exceeded, writer)), captured);
            }
            // A sleep is answered without a policy decision, and the box performs the wait.
            RunProgress::OsCall(call) if sleep_delay(&call.function_call).is_some() => {
                let requested =
                    sleep_delay(&call.function_call).expect("the match guard proved a sleep");
                let limit = call
                    .tracker()
                    .max_total_sleep()
                    .unwrap_or(SLEEP_TOTAL_LIMIT);
                let delay = match charge_sleep(&mut slept, requested, limit) {
                    Ok(delay) => delay,
                    Err(exceeded) => {
                        let writer = PrintWriter::CollectString(
                            &mut captured,
                            Some(MAX_SCRIPT_CAPTURE_BYTES),
                        );
                        return raised(&abort_error(call.abort(exceeded, writer)), captured);
                    }
                };
                tokio::time::sleep(delay).await;
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                let stepped = if call.allow_eager_await {
                    call.resume_eager(Ok(MontyObject::none()), writer)
                } else {
                    call.resume(MontyObject::none(), writer)
                };
                match stepped {
                    Ok(next) => next,
                    Err(exception) => return raised(&exception, captured),
                }
            }
            RunProgress::OsCall(call) => {
                // `resume_with` rather than reading `function_call` and resuming separately:
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                let stepped = call.resume_with(writer, |call| {
                    // A denial converts to `ExtFunctionResult::Error`: an ordinary Python
                    // error the script may catch.
                    admit_and_perform(&interceptor, call, reach)
                        .unwrap_or_else(ExtFunctionResult::from)
                });
                match stepped {
                    Ok(next) => next,
                    Err(exception) => return raised(&exception, captured),
                }
            }
            // The one curated network capability. A `fetch(url, method, headers, body)` call
            // arrives here as a `FunctionCall` — a call in call context resolves
            // directly, with no `NameLookup` — carrying its positional `args` and keyword `kwargs`.
            // It is serviced only when the box carries egress. The gateway raises
            // `net:connect`/`http:request`, so this adds no host-side decision.
            RunProgress::FunctionCall(call)
                if egress.is_some() && call.function_name == FETCH_NAME =>
            {
                let routing = egress.expect("the match guard proved egress is present");
                let result = recorder
                    .request_context()
                    .scope(fetch_through_gateway(routing, &call.args))
                    .await;
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                match call.resume(result, writer) {
                    Ok(next) => next,
                    Err(exception) => return raised(&exception, captured),
                }
            }
            // A `fetch` with no egress keeps the network off by absence: fail closed at `125`
            // rather than report it as an undefined name.
            RunProgress::FunctionCall(call) if call.function_name == FETCH_NAME => {
                ::diagnostics::diag!(
                    B0502,
                    "monty fetch refused (no egress): principal=agent function={}",
                    call.function_name
                );
                return PythonOutcome {
                    status: BROKER_FAILURE_STATUS,
                    stdout: captured,
                    stderr: "this box's Python (Monty) has no network without egress\n".to_string(),
                };
            }
            // Any other unresolved callable is a language error, not a broker failure: resume with
            // `NotFound` so the VM raises a catchable `NameError` and the script exits `1`.
            RunProgress::FunctionCall(call) => {
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                let not_found = ExtFunctionResult::NotFound(call.function_name.clone());
                match call.resume(not_found, writer) {
                    Ok(next) => next,
                    Err(exception) => return raised(&exception, captured),
                }
            }
            // An undefined bare name: resume `Undefined` so the VM raises a catchable `NameError`.
            RunProgress::NameLookup(lookup) => {
                let writer =
                    PrintWriter::CollectString(&mut captured, Some(MAX_SCRIPT_CAPTURE_BYTES));
                match lookup.resume(NameLookupResult::Undefined, writer) {
                    Ok(next) => next,
                    Err(exception) => return raised(&exception, captured),
                }
            }
            // Async is unsupported: report it honestly at status `1`, not as a broker failure.
            RunProgress::ResolveFutures(_) => {
                let exception = MontyException::new(
                    ExcType::RuntimeError,
                    Some("async is not supported by this box's Python (Monty)".to_string()),
                );
                return raised(&exception, captured);
            }
        };
    }
}

/// The wait a sleep call names, or `None` for any other call.
fn sleep_delay(call: &OsFunctionCall) -> Option<Duration> {
    match call {
        OsFunctionCall::Sleep(delay)
        | OsFunctionCall::SystemSleep(delay)
        | OsFunctionCall::AsyncSleep(delay)
        | OsFunctionCall::AsyncSystemSleep(delay) => Some(*delay),
        _ => None,
    }
}

/// Charge one sleep against the script's total, and return the wait to perform.
fn charge_sleep(
    slept: &mut Duration,
    delay: Duration,
    limit: Duration,
) -> Result<Duration, MontyException> {
    if slept.saturating_add(delay) > limit {
        return Err(MontyException::new(
            ExcType::TimeoutError,
            Some(format!(
                "script exceeded its total sleep of {} seconds",
                limit.as_secs()
            )),
        ));
    }
    *slept += delay;
    Ok(delay)
}

fn suspension_limit_exceeded(tracker: &ResourceTracker) -> MontyException {
    MontyException::new(
        ExcType::RuntimeError,
        Some(format!(
            "script exceeded its limit of {} host calls",
            tracker.max_suspensions()
        )),
    )
}

/// The exception an `abort` ends the run with.
fn abort_error(aborted: Result<RunProgress, MontyException>) -> MontyException {
    match aborted {
        Err(exception) => exception,
        Ok(_) => MontyException::new(
            ExcType::RuntimeError,
            Some("an aborted script continued".to_string()),
        ),
    }
}

/// A script that raised, reported the way CPython reports one.
///
/// A failed import usually means the agent wanted a package Monty doesn't have, so its note says
/// how the operator turns real Python on.
fn raised(exception: &MontyException, captured: String) -> PythonOutcome {
    let note = match exception.exc_type() {
        ExcType::ModuleNotFoundError | ExcType::ImportError => format!(
            "this box's Python is Monty, Box's built-in Python subset. {}",
            box_shell::REAL_PYTHON_HINT
        ),
        _ => "this box's Python is Monty, a subset — see the box's docs".to_string(),
    };
    PythonOutcome {
        status: SCRIPT_RAISED_STATUS,
        stdout: captured,
        stderr: format!(
            "{}: {}\n({note})\n",
            exception.exc_type(),
            exception.message().unwrap_or_default()
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use std::path::{Path, PathBuf};

    use policy::Policy;

    use crate::test_support::open_policy;

    /// A box home, one bind, and the reachable set over them, all canonical.
    pub(super) fn fixture() -> (tempfile::TempDir, Reach) {
        let root = tempfile::tempdir().expect("a fixture root");
        let resolved = root.path().canonicalize().expect("the root resolves");
        std::fs::create_dir(resolved.join("home")).expect("the box home");
        std::fs::create_dir(resolved.join("my-service")).expect("the workspace");
        let reach =
            Reach::over(&resolved.join("home"), None, None).expect("the reachable set is usable");
        (root, reach)
    }

    /// A policy that allows every request, so the *floor* is what any refusal below proves.
    pub(super) fn permissive() -> PolicyEngine {
        open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: "permit(principal, action, resource);".to_string(),
        }])
    }

    /// An undefined name (a `NameLookup`) is a language error, not a broker failure: it raises a
    /// catchable `NameError` and the script exits `1`, the same as CPython.
    #[tokio::test]
    async fn an_undefined_name_raises_a_name_error() {
        let (_root, reach) = fixture();
        let policy = permissive();

        let outcome = drive_monty(
            "undefined_name".to_string(),
            PYTHON_ORIGIN.to_string(),
            &reach,
            &policy,
            &GovernedBox::assigned("codex"),
            None,
            &DecisionRecorder::discarding(),
        )
        .await;

        assert_eq!(
            outcome.status, SCRIPT_RAISED_STATUS,
            "an undefined name is a Python error, not a broker failure"
        );
        assert!(
            outcome.stderr.contains("NameError"),
            "the script sees a NameError: status={} stderr={}",
            outcome.status,
            outcome.stderr
        );
    }

    /// Binary handle writes reach the file, including an overwrite at a sought cursor.
    #[tokio::test]
    async fn binary_handle_writes_land_in_the_file() {
        let (root, reach) = fixture();
        let outcome = run_script_in(
            "with open('o.bin', 'wb') as f:\n    f.write(b'abcdef')\n    f.seek(2)\n    f.write(b'XY')\n\
             print(open('o.bin', 'rb').read())\n",
            &permissive(),
            &reach,
        )
        .await;

        assert_eq!(outcome.status, 0, "stderr={}", outcome.stderr);
        assert_eq!(outcome.stdout, "b'abXYef'\n");
        let written = root
            .path()
            .canonicalize()
            .expect("the root resolves")
            .join("home/o.bin");
        assert_eq!(std::fs::read(written).expect("the file exists"), b"abXYef");
    }

    /// Every module the user docs list imports, and one this box does not bundle raises a
    /// catchable `ModuleNotFoundError`.
    #[tokio::test]
    async fn the_bundled_modules_import_and_another_raises_module_not_found() {
        let outcome = run_script(
            "import annotationlib, asyncio, base64, binascii, bisect, collections, colorsys, copy\n\
             import csv, dataclasses, datetime, decimal, fnmatch, functools, hashlib, itertools\n\
             import json, keyword, math, os, os.path, pathlib, posixpath, random, re, stat\n\
             import statistics, sys, time, tomllib, typing, unicodedata\n\
             try:\n    import not_a_bundled_module\nexcept ModuleNotFoundError:\n    print('missing')\n",
            &permissive(),
        )
        .await;

        assert_eq!(outcome.status, 0, "stderr={}", outcome.stderr);
        assert_eq!(outcome.stdout, "missing\n");
    }

    /// Every subtree scan works, and a rule about a directory inside the tree still applies to it.
    #[tokio::test]
    async fn subtree_scans_walk_the_tree_one_decision_at_a_time() {
        let (_root, reach) = fixture();
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: r#"permit(principal, action, resource);
                     forbid(principal, action == Box::Action::"fs:read", resource)
                     when { context.input.path like "*/secret/*" };"#
                .to_string(),
        }]);
        let script = r"
import os
from pathlib import Path
os.mkdir('d')
os.mkdir('d/sub')
os.mkdir('d/secret')
open('d/a.txt', 'w').write('a')
open('d/sub/b.txt', 'w').write('b')
open('d/secret/key', 'w').write('k')
print(sorted(entry.name for entry in os.scandir('d')))
print(sorted((top, sorted(dirs), sorted(files)) for top, dirs, files in os.walk('d')))
print(sorted(str(path) for path in Path('d').glob('*.txt')))
print(sorted(str(path) for path in Path('d').rglob('*')))
print(sorted(str(top) for top, _, _ in Path('d').walk()))
";
        let outcome = run_script_in(script, &policy, &reach).await;

        assert_eq!(outcome.status, 0, "stderr={}", outcome.stderr);
        assert_eq!(
            outcome.stdout,
            "['a.txt', 'secret', 'sub']\n\
             [('d', ['secret', 'sub'], ['a.txt']), ('d/secret', [], []), ('d/sub', [], ['b.txt'])]\n\
             ['d/a.txt']\n\
             ['d/a.txt', 'd/secret', 'd/sub', 'd/sub/b.txt']\n\
             ['d', 'd/secret', 'd/sub']\n"
        );
    }

    /// A root the script may not list fails each scan as CPython fails an unreadable root:
    /// `os.scandir` raises, `os.walk` hands the error to `onerror`, and a glob yields nothing.
    #[tokio::test]
    async fn a_refused_root_fails_each_scan_as_cpython_fails_an_unreadable_one() {
        let (_root, reach) = fixture();
        let policy = open_policy(vec![Policy {
            origin: PathBuf::from("<test>"),
            text: r#"permit(principal, action, resource);
                     forbid(principal, action == Box::Action::"fs:read", resource)
                     when { context.input.operation == Box::FsReadOperation::"enumerate"
                            && context.input.path like "*/d" };"#
                .to_string(),
        }]);
        let script = r"
import os
from pathlib import Path
os.mkdir('d')
open('d/a.txt', 'w').write('a')
try:
    os.scandir('d')
except PermissionError:
    print('scandir raised')
errors = []
def collect(error):
    errors.append(type(error).__name__)
print(list(os.walk('d', onerror=collect)), errors)
print(list(Path('d').glob('*')))
";
        let outcome = run_script_in(script, &policy, &reach).await;

        assert_eq!(outcome.status, 0, "stderr={}", outcome.stderr);
        assert_eq!(
            outcome.stdout,
            "scandir raised\n[] ['PermissionError']\n[]\n"
        );
    }

    /// The raised `NameError` is a real Python exception the script can catch: a `try`/`except`
    /// around an undefined name resumes and the run completes at status `0`.
    #[tokio::test]
    async fn a_caught_name_error_lets_the_script_continue() {
        let (_root, reach) = fixture();
        let policy = permissive();

        let outcome = drive_monty(
            "try:\n    undefined_name\nexcept NameError:\n    print(\"caught\")\n".to_string(),
            PYTHON_ORIGIN.to_string(),
            &reach,
            &policy,
            &GovernedBox::assigned("codex"),
            None,
            &DecisionRecorder::discarding(),
        )
        .await;

        assert_eq!(
            outcome.status, 0,
            "a caught NameError is not fatal: status={} stderr={}",
            outcome.status, outcome.stderr
        );
        assert!(
            outcome.stdout.contains("caught"),
            "the except branch ran: stdout={}",
            outcome.stdout
        );
    }

    /// Run one script with no egress under `policy`.
    pub(super) async fn run_script(source: &str, policy: &PolicyEngine) -> PythonOutcome {
        let (_root, reach) = fixture();
        run_script_in(source, policy, &reach).await
    }

    async fn run_script_in(source: &str, policy: &PolicyEngine, reach: &Reach) -> PythonOutcome {
        drive_monty(
            source.to_string(),
            PYTHON_ORIGIN.to_string(),
            reach,
            policy,
            &GovernedBox::assigned("bounds"),
            None,
            &DecisionRecorder::discarding(),
        )
        .await
    }

    #[tokio::test]
    async fn a_script_stops_at_its_suspension_limit() {
        let outcome = run_script(
            &format!(
                "import os\ntry:\n    for _ in range({}):\n        os.urandom(1)\nexcept Exception:\n    print('caught')",
                SUSPENSION_LIMIT + 1
            ),
            &permissive(),
        )
        .await;
        assert_eq!(outcome.status, SCRIPT_RAISED_STATUS, "{}", outcome.stdout);
        assert!(
            outcome.stderr.contains("RuntimeError"),
            "{}",
            outcome.stderr
        );
        assert!(
            !outcome.stdout.contains("caught"),
            "the limit is not catchable"
        );

        let within = run_script(
            &format!(
                "import os\nfor _ in range({}):\n    os.urandom(1)",
                SUSPENSION_LIMIT
            ),
            &permissive(),
        )
        .await;
        assert_eq!(within.status, 0, "{}", within.stderr);
    }

    #[tokio::test]
    async fn both_sleeps_block_and_concurrent_sleeps_take_the_sum() {
        for source in [
            "import time\nstarted = time.monotonic()\ntime.sleep(0.2)\nprint(time.monotonic() - started >= 0.2)",
            "import asyncio, time\nasync def main():\n    started = time.monotonic()\n    await asyncio.sleep(0.2)\n    return time.monotonic() - started >= 0.2\nprint(asyncio.run(main()))",
            "import asyncio, time\nasync def main():\n    started = time.monotonic()\n    await asyncio.gather(asyncio.sleep(0.2), asyncio.sleep(0.2))\n    return time.monotonic() - started >= 0.4\nprint(asyncio.run(main()))",
        ] {
            let outcome = run_script(source, &open_policy(Vec::new())).await;
            assert_eq!(outcome.status, 0, "{source}: {}", outcome.stderr);
            assert_eq!(outcome.stdout.trim(), "True", "{source}");
        }
    }

    #[tokio::test]
    async fn a_bare_name_resolves_under_the_working_directory() {
        let (_root, reach) = fixture();
        std::fs::write(
            Path::new(reach.working_directory()).join("notes.txt"),
            "from the working directory",
        )
        .expect("the fixture file is written");
        let outcome = run_script_in(
            "import os\nfrom pathlib import Path\nprint(Path('notes.txt').read_text())\nprint(os.getcwd())",
            &permissive(),
            &reach,
        )
        .await;
        assert_eq!(outcome.status, 0, "{}", outcome.stderr);
        assert_eq!(
            outcome.stdout,
            format!(
                "from the working directory\n{}\n",
                reach.working_directory()
            )
        );
    }

    #[tokio::test]
    async fn an_oversized_allocation_stops_the_script_and_not_the_box() {
        let policy = permissive();
        let outcome = run_script(
            &format!(
                "try:\n    b'a' * {}\nexcept MemoryError:\n    print('caught')",
                SCRIPT_MAX_ALLOCATION + 1
            ),
            &policy,
        )
        .await;
        assert_eq!(outcome.status, SCRIPT_RAISED_STATUS, "{}", outcome.stdout);
        assert!(outcome.stderr.contains("MemoryError"), "{}", outcome.stderr);
        assert!(
            !outcome.stdout.contains("caught"),
            "the limit is not catchable"
        );

        let after = run_script("print('still serving')", &policy).await;
        assert_eq!(after.stdout.trim(), "still serving");
    }

    #[tokio::test]
    async fn a_file_larger_than_one_allocation_stops_its_read_and_not_the_box() {
        let policy = permissive();
        let (root, reach) = fixture();
        let home = root
            .path()
            .canonicalize()
            .expect("the root resolves")
            .join("home");
        std::fs::File::create(home.join("big.bin"))
            .and_then(|file| file.set_len(4 * SCRIPT_MAX_ALLOCATION as u64))
            .expect("a sparse file four times the limit");

        let outcome = run_script_in(
            "from pathlib import Path\ntry:\n    Path('big.bin').read_bytes()\nexcept MemoryError:\n    print('refused')",
            &policy,
            &reach,
        )
        .await;
        assert_eq!(outcome.status, 0, "{}", outcome.stderr);
        assert_eq!(outcome.stdout.trim(), "refused", "{}", outcome.stderr);

        let after = run_script_in("print('still serving')", &policy, &reach).await;
        assert_eq!(after.stdout.trim(), "still serving");
    }

    #[tokio::test]
    async fn a_sleep_longer_than_the_total_raises_at_once() {
        let started = std::time::Instant::now();
        let outcome = run_script(
            "import time\ntime.sleep(600)\nprint('woke')",
            &open_policy(Vec::new()),
        )
        .await;
        assert_eq!(outcome.status, SCRIPT_RAISED_STATUS, "{}", outcome.stdout);
        assert!(
            outcome.stderr.contains("TimeoutError"),
            "{}",
            outcome.stderr
        );
        assert!(!outcome.stdout.contains("woke"));
        assert!(started.elapsed() < Duration::from_secs(10));
    }

    #[test]
    fn a_sleep_is_never_shortened_and_the_total_is_bounded() {
        let mut slept = Duration::ZERO;
        assert_eq!(
            charge_sleep(&mut slept, SLEEP_TOTAL_LIMIT, SLEEP_TOTAL_LIMIT).ok(),
            Some(SLEEP_TOTAL_LIMIT),
            "one sleep may use the whole total"
        );
        slept = Duration::ZERO;
        let refused = charge_sleep(&mut slept, Duration::from_secs(600), SLEEP_TOTAL_LIMIT)
            .expect_err("a sleep longer than the total is refused, not shortened");
        assert_eq!(refused.exc_type(), ExcType::TimeoutError);
        assert_eq!(slept, Duration::ZERO, "a refused sleep is not charged");
        slept = SLEEP_TOTAL_LIMIT - Duration::from_secs(1);
        assert_eq!(
            charge_sleep(&mut slept, Duration::from_secs(1), SLEEP_TOTAL_LIMIT).ok(),
            Some(Duration::from_secs(1))
        );
        let refused = charge_sleep(&mut slept, Duration::from_millis(1), SLEEP_TOTAL_LIMIT)
            .expect_err("the total is spent");
        assert_eq!(refused.exc_type(), ExcType::TimeoutError);
        assert_eq!(slept, SLEEP_TOTAL_LIMIT);
    }
}
