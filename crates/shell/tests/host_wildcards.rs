//! A wildcard matches a host folder's files as in bash, and each folder is decided before it is read.

mod support;

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use box_shell::{EffectAttempt, EffectInterceptor, EffectPermit, FsOperation};
use support::{Folder, Hook, PermitAll, host_case};

fn echo(folder: &Folder, pattern: &str) -> String {
    let ran = folder.run(&format!("echo {pattern}"));
    assert_eq!(
        (ran.out.status, ran.out.stderr.as_str()),
        (0, ""),
        "{pattern}"
    );
    ran.out.stdout.trim_end().to_string()
}

#[test]
fn a_wildcard_expands_in_a_host_folder_as_in_bash() {
    let folder = Folder::standard();
    for (pattern, expanded) in [
        ("*.txt", "mode.txt real.txt secret.txt"),
        ("./*.txt", "./mode.txt ./real.txt ./secret.txt"),
        (
            "/workspace/*.txt",
            "/workspace/mode.txt /workspace/real.txt /workspace/secret.txt",
        ),
        ("*/*.txt", "dir/inner.txt dlink/inner.txt"),
        ("*/inner.txt", "dir/inner.txt dlink/inner.txt"),
        ("*//inner.txt", "dir/inner.txt dlink/inner.txt"),
        ("*/./inner.txt", "dir/./inner.txt dlink/./inner.txt"),
        ("d*/../mode.txt", "dir/../mode.txt dlink/../mode.txt"),
        ("d*/", "dir/ dlink/"),
        ("*/inner.txt/", "*/inner.txt/"),
        ("*/inner.txt/.", "*/inner.txt/."),
        ("*/missing/..", "*/missing/.."),
        ("[a-cr]eal*", "real.txt"),
        ("[ra-c]*", "real.txt"),
        ("*[r", "*[r"),
        ("[mr]*", "mode.txt real.txt"),
        ("[!e-s]*", "dir dlink"),
        ("[^e-s]*", "dir dlink"),
        ("????.txt", "mode.txt real.txt"),
        ("gon*", "gon*"),
        ("*.none", "*.none"),
        ("real.txt/*", "real.txt/*"),
        ("[m", "[m"),
        ("'*.txt'", "*.txt"),
        ("\"*\".txt", "*.txt"),
    ] {
        assert_eq!(echo(&folder, pattern), expanded, "{pattern}");
    }
}

#[test]
fn one_pattern_covers_host_folders_and_folders_in_memory() {
    let folder = Folder::standard();
    let source = folder.ws.to_str().expect("UTF-8").to_string();
    let out = support::run(async {
        let mut shell = support::builder()
            .bind_direct(source.clone(), "/home/lash/w/host")
            .bind_direct(source, "/home/lash/w/.hidden")
            .build()
            .expect("shell builds");
        shell
            .run(
                "cd /home/lash/w && mkdir mem zed && touch mem/a.txt mem/.dot zed/z.txt \
                 && echo */*.txt && echo /home/lash/w/*/r* && echo * && echo h*/ && echo mem/* && echo [hm]*",
            )
            .await
    });
    assert_eq!(
        out.stdout.lines().collect::<Vec<_>>(),
        [
            "host/mode.txt host/real.txt host/secret.txt mem/a.txt zed/z.txt",
            "/home/lash/w/host/real.txt",
            "host mem zed",
            "host/",
            "mem/.dot mem/a.txt",
            "[hm]*",
        ],
        "{}",
        out.stderr
    );
}

/// Refuses each effect `refused` names, and records every effect asked.
struct Refusing<F> {
    refused: F,
    asked: Mutex<Vec<String>>,
}

#[async_trait::async_trait]
impl<F: Fn(&str) -> bool + Send + Sync> EffectInterceptor for Refusing<F> {
    async fn intercept(&self, effect: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        if let EffectAttempt::Filesystem { path, operation } = effect {
            let verb = match operation {
                FsOperation::Enumerate => "enumerate",
                FsOperation::ReadMetadata { .. } => "metadata",
                FsOperation::Locate => "locate",
                _ => "other",
            };
            let asked = format!("{verb} {path}");
            // A `Locate` is no decision, so only its refusal is of interest.
            if *operation != FsOperation::Locate {
                self.asked.lock().expect("record").push(asked.clone());
            }
            if (self.refused)(&asked) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!("refused: {asked}"),
                ));
            }
        }
        PermitAll.intercept(effect).await
    }
}

fn refusing(
    folder: &Folder,
    script: &str,
    refused: impl Fn(&str) -> bool + Send + Sync + 'static,
) -> (strands_shell::Output, Vec<String>) {
    let interceptor = Arc::new(Refusing {
        refused,
        asked: Mutex::new(Vec::new()),
    });
    let out = folder.run_with(interceptor.clone(), script);
    let asked = interceptor.asked.lock().expect("record").clone();
    (out, asked)
}

#[test]
fn a_refused_host_folder_gives_no_names_to_a_wildcard() {
    let folder = Folder::standard();
    std::fs::write(folder.ws.join("sub/open.txt"), "").expect("a file");

    let (out, mut asked) = refusing(&folder, "echo */*.txt", |asked| {
        asked == "enumerate /workspace/dir"
    });
    assert_eq!(
        (out.stdout.trim(), out.stderr.as_str()),
        ("sub/open.txt", "")
    );
    assert_eq!(asked[0], "enumerate /workspace", "the top is asked first");
    asked.sort();
    asked.dedup();
    assert_eq!(
        asked,
        [
            "enumerate /workspace",
            "enumerate /workspace/dir",
            "enumerate /workspace/sub",
            "metadata /workspace/sub/open.txt",
        ],
        "a file or a link out is not asked as a folder, and nothing below a refused folder is asked"
    );

    let (out, asked) = refusing(&folder, "echo *.txt", |asked| {
        asked == "enumerate /workspace"
    });
    assert_eq!((out.stdout.trim(), out.stderr.as_str()), ("*.txt", ""));
    assert_eq!(asked, ["enumerate /workspace"]);
}

#[test]
fn a_refused_match_in_a_host_folder_is_left_out() {
    let folder = Folder::standard();
    let (out, asked) = refusing(&folder, "echo *.txt", |asked| {
        asked == "metadata /workspace/real.txt"
    });
    assert_eq!(
        (out.stdout.trim(), out.stderr.as_str()),
        ("mode.txt secret.txt", "")
    );
    assert_eq!(asked.len(), 4, "one folder and three matches: {asked:?}");
}

#[test]
fn a_wildcard_through_a_link_is_decided_on_what_the_link_names() {
    let folder = Folder::standard();
    for (pattern, refused, expanded) in [
        (
            "*[kt]",
            "metadata /workspace/secret.txt",
            "dlink mode.txt real.txt",
        ),
        ("d*/*", "locate /workspace/dir", "dir/inner.txt"),
        (
            "d*/inner.txt",
            "enumerate /workspace/dir",
            "dir/inner.txt dlink/inner.txt",
        ),
    ] {
        let (out, _) = refusing(&folder, &format!("echo {pattern}"), move |asked| {
            asked == refused
        });
        assert_eq!(out.stdout.trim(), expanded, "{pattern}: {}", out.stderr);
    }
}

#[test]
fn a_wildcard_above_a_host_folder_reaches_it_once() {
    let folder = Folder::standard();
    let source = folder.ws.to_str().expect("UTF-8").to_string();
    let inner = folder.ws.join("dir").to_str().expect("UTF-8").to_string();
    let out = support::run(async {
        let mut shell = support::builder()
            .bind_direct(source.clone(), "/workspace")
            .bind_direct(source, "/home/lash/w/deep/host")
            .bind_direct(inner, "/home/lash/w/deep/host/dir")
            .build()
            .expect("shell builds");
        shell
            .run("echo /work*/r*; cd /home/lash/w; echo *; echo */*/di*")
            .await
    });
    assert_eq!(
        out.stdout.lines().collect::<Vec<_>>(),
        ["/workspace/real.txt", "deep", "deep/host/dir"],
        "{}",
        out.stderr
    );
}

#[test]
fn a_wildcard_shows_nothing_through_a_link_out_of_the_host_folder() {
    let folder = Folder::standard();
    std::fs::create_dir(folder.outside.join("below")).expect("a directory");
    for (pattern, expanded) in [
        ("*/*", "dir/inner.txt dlink/inner.txt sub/flink"),
        ("*/", "dir/ dlink/ sub/"),
        ("e*", "e*"),
        ("e*/*", "e*/*"),
        ("e*/host.txt", "e*/host.txt"),
        ("escape/*", "escape/*"),
        ("*/below/", "*/below/"),
    ] {
        assert_eq!(echo(&folder, pattern), expanded, "{pattern}");
    }
}

#[test]
fn a_wildcard_leaves_hidden_host_files_out() {
    let folder = Folder::standard();
    std::fs::create_dir(folder.ws.join(".git")).expect("a directory");
    std::fs::write(folder.ws.join(".git/config"), "").expect("a file");
    std::fs::write(folder.ws.join("dir/.env"), "").expect("a file");
    for (pattern, expanded) in [
        ("*/*", "dir/inner.txt dlink/inner.txt sub/flink"),
        ("?git", "?git"),
        ("[.]git", "[.]git"),
        ("*/config", "*/config"),
        (".g*", ".git"),
        (".*/config", ".git/config"),
        ("dir/.*", "dir/.env"),
    ] {
        assert_eq!(echo(&folder, pattern), expanded, "{pattern}");
    }
}

host_case!(
    rm_rf_star_keeps_the_hidden_host_files,
    |folder| {
        std::fs::create_dir(folder.ws.join(".git")).expect("a directory");
        std::fs::write(folder.ws.join(".git/config"), "").expect("a file");
    },
    "rm -rf *",
    |folder, ran| {
        assert_eq!(ran.out.status, 0, "{}", ran.out.stderr);
        let mut left: Vec<_> = std::fs::read_dir(&folder.ws)
            .expect("the folder")
            .map(|entry| entry.expect("an entry").file_name())
            .collect();
        left.sort();
        assert_eq!(
            left,
            [".git", "escape", "gone"],
            "both links name nothing here"
        );
        assert!(folder.exists(".git/config"));
        assert!(folder.outside.join("host.txt").exists());
    }
);

/// The match runs on its own thread, because no Shell timeout stops a match that does not end.
#[test]
fn many_stars_and_a_large_host_folder_finish() {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let folder = Folder::standard();
        let long = "a".repeat(200);
        std::fs::write(folder.ws.join(&long), "").expect("a file");
        let many = folder.ws.join("many");
        std::fs::create_dir(&many).expect("a directory");
        for index in 0..5_000 {
            std::fs::write(many.join(format!("f{index}")), "").expect("a file");
        }
        let stars = "*a".repeat(100);
        assert_eq!(echo(&folder, &format!("{stars}*")), long);
        assert_eq!(echo(&folder, &format!("{stars}*b")), format!("{stars}*b"));
        assert_eq!(echo(&folder, "many/*").split(' ').count(), 5_000);
        done.send(()).expect("the test waits");
    });
    finished
        .recv_timeout(Duration::from_secs(60))
        .expect("the wildcards expand in time");
}

/// Run `script` in `/workspace` with a 200 ms timeout, sleeping `each` in every effect `slow` names,
/// and give the paths of those effects.
fn timed_out(
    folder: &Folder,
    script: &str,
    each: Duration,
    slow: fn(FsOperation) -> bool,
) -> (strands_shell::Output, Vec<String>) {
    let source = folder.ws.to_str().expect("UTF-8").to_string();
    let paths = Arc::new(Mutex::new(Vec::new()));
    let seen = Arc::clone(&paths);
    let out = support::run(async {
        let mut shell = support::builder()
            .bind_direct(source, "/workspace")
            .effect_interceptor(Arc::new(Hook(move |effect: &EffectAttempt<'_>| {
                if let EffectAttempt::Filesystem { path, operation } = effect
                    && slow(*operation)
                {
                    seen.lock().expect("record").push((*path).to_string());
                    std::thread::sleep(each);
                }
            })))
            .build()
            .expect("shell builds");
        shell.proc.cwd = std::path::PathBuf::from("/workspace");
        shell.proc.deadline = Some(tokio::time::Instant::now() + Duration::from_millis(200));
        shell.run(script).await
    });
    let paths = paths.lock().expect("record").clone();
    (out, paths)
}

/// The Shell checks its own timeout after an expansion, so a stopped one reaches no command.
#[test]
fn a_wildcard_past_the_shell_timeout_stops_and_runs_no_command() {
    let folder = Folder::standard();
    let (out, matched) = timed_out(
        &folder,
        "rm -rf *",
        Duration::from_millis(300),
        |operation| matches!(operation, FsOperation::ReadMetadata { .. }),
    );
    assert_eq!(out.status, 1);
    assert!(out.stderr.contains("timeout exceeded"), "{:?}", out.stderr);
    assert_eq!(matched.len(), 1, "it stops at the timeout: {matched:?}");
    assert_ne!(matched[0], "/workspace/*", "the pattern was expanded");
    assert!(folder.exists("real.txt"), "the command never ran");
}

#[test]
fn a_wildcard_reads_no_folder_past_the_shell_timeout() {
    let folder = Folder::standard();
    let (out, read) = timed_out(
        &folder,
        "echo */*",
        Duration::from_millis(300),
        |operation| operation == FsOperation::Enumerate,
    );
    assert!(out.stderr.contains("timeout exceeded"), "{:?}", out.stderr);
    assert_eq!(read, ["/workspace"]);
}

#[test]
fn a_wildcard_stops_at_the_shell_timeout_inside_one_folder() {
    let folder = Folder::standard();
    let many = folder.ws.join("many");
    std::fs::create_dir(&many).expect("a directory");
    for index in 0..100 {
        std::fs::write(many.join(format!("f{index}")), "").expect("a file");
    }
    let (out, located) = timed_out(
        &folder,
        "echo many/*/x",
        Duration::from_millis(20),
        |operation| operation == FsOperation::Locate,
    );
    assert!(out.stderr.contains("timeout exceeded"), "{:?}", out.stderr);
    assert!(
        (1..=11).contains(&located.len()),
        "it stops inside the folder: {}",
        located.len()
    );
}

/// Holding every path of a level at once would let a short pattern fill the memory.
#[test]
fn a_wildcard_finishes_one_path_before_the_next() {
    let folder = Folder::standard();
    for outer in ["p1", "p2"] {
        for inner in ["q1", "q2"] {
            std::fs::create_dir_all(folder.ws.join(outer).join(inner)).expect("a directory");
        }
    }
    let ran = folder.run("echo p*/q*");
    let matched: Vec<_> = ran
        .paths
        .iter()
        .filter(|path| path.contains("/q"))
        .collect();
    assert_eq!(matched.len(), 4, "{:?}", ran.paths);
    let second = ran
        .paths
        .iter()
        .rposition(|path| path == "/workspace/p1" || path == "/workspace/p2")
        .expect("both folders are read");
    let first_match = ran.paths.iter().position(|path| path.contains("/q"));
    assert!(first_match.is_some_and(|at| at < second), "{:?}", ran.paths);
}
