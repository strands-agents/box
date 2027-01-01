#![cfg(unix)]

mod support;

use support::{Home, check};

const CLAUDE_A: &str = "b-0123456789abcdef";
const CLAUDE_B: &str = "b-fedcba9876543210";
const CODEX_A: &str = "b-00112233445566aa";

#[test]
fn a_profile_clean_removes_only_the_boxes_that_profile_made() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    home.saved(CODEX_A, "codex");
    home.saved("b-aaaaaaaaaaaaaaaa", "codex");
    home.saved("b-short", "claude");
    home.saved("b-bbbbbbbbbbbbbbbb", None);
    home.saved("b-0123456789abcde0", "claudette");
    let profile = home.profile("claude").join("profile.toml");
    let storage = home.storage("claude").join("default/config/settings.json");

    home.check(
        &["clean", "claude", "--no-ask"],
        0,
        "box: removed 2 boxes of profile claude",
    );
    assert!(!home.exists(CLAUDE_A) && !home.exists(CLAUDE_B));
    for kept in [
        CODEX_A,
        "b-aaaaaaaaaaaaaaaa",
        "b-short",
        "b-bbbbbbbbbbbbbbbb",
        "b-0123456789abcde0",
    ] {
        assert!(home.exists(kept), "{kept} is not a box of claude");
    }
    assert!(
        profile.exists() && storage.exists(),
        "the profile and its storage stay"
    );
}

#[test]
fn a_profile_clean_takes_several_profiles() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CODEX_A, "codex");
    home.saved("b-0123456789abcde1", "kiro");

    home.check(&["clean", "claude", "codex", "--no-ask"], 0, "");
    assert!(!home.exists(CLAUDE_A) && !home.exists(CODEX_A));
    assert!(home.exists("b-0123456789abcde1"));
}

#[test]
fn a_profile_clean_of_all_removes_every_saved_box() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CODEX_A, "codex");
    home.saved("orphan-01", None);

    home.check(
        &["clean", "--all", "--no-ask"],
        0,
        "box: removed all 3 boxes",
    );
    assert!(std::fs::read_dir(home.runs()).unwrap().next().is_none());
}

#[test]
fn a_running_box_stops_the_clean_and_nothing_is_removed() {
    for whose in ["claude", "--all"] {
        let home = Home::new();
        home.saved(CLAUDE_A, "claude");
        home.saved(CLAUDE_B, "claude");
        let _held = home.running(CLAUDE_B);

        let message = format!("{CLAUDE_B} is still running, so nothing was removed");
        let said = home.check(&["clean", whose, "--no-ask"], 1, &message);
        assert!(!said.contains(CLAUDE_A), "{said}");
        assert!(home.exists(CLAUDE_A) && home.exists(CLAUDE_B), "{whose}");
    }
}

#[test]
fn a_profile_clean_with_no_boxes_says_so() {
    let home = Home::new();
    home.saved(CODEX_A, "codex");
    home.check(
        &["clean", "claude", "--no-ask"],
        0,
        "box: no boxes found for profile claude",
    );

    let empty = Home::new();
    empty.check(&["clean", "--all", "--no-ask"], 0, "box: no boxes found");
}

#[test]
fn a_profile_clean_needs_names_or_all_but_not_both() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    for (args, message) in [
        (&["clean", "--no-ask"][..], "<NAMES|--all>"),
        (
            &["clean", "claude", "--all", "--no-ask"],
            "cannot be used with '--all'",
        ),
    ] {
        home.check(args, 2, message);
        assert!(home.exists(CLAUDE_A), "{args:?}");
    }
}

#[test]
fn a_profile_clean_refuses_a_name_that_no_box_can_record() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    for name in ["base", "../claude", ".hidden"] {
        home.check(&["clean", name, "--no-ask"], 1, "invalid profile name");
    }
    assert!(home.exists(CLAUDE_A));
}

#[test]
fn a_profile_clean_without_a_terminal_asks_and_removes_nothing() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.check(&["clean", "claude"], 1, "pass --no-ask");
    assert!(home.exists(CLAUDE_A));
}

#[test]
fn a_profile_clean_goes_on_after_a_failure_and_reports_what_it_removed() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    let stuck = home.runs().join(CLAUDE_A).join("box");
    std::fs::write(stuck.join("state"), "").expect("a file");
    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o500)).expect("read-only");

    let message = "box: removed 1 of 2 boxes of profile claude";
    home.check(&["clean", "claude", "--no-ask"], 1, message);
    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o700)).expect("writable");
}

#[test]
fn a_profile_clean_leaves_a_linked_run_folder_alone() {
    let home = Home::new();
    let elsewhere = home.path.join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("box")).expect("a folder");
    std::fs::write(elsewhere.join("profile-name"), "claude\n").expect("a record");
    std::fs::create_dir_all(home.runs()).expect("the runs");
    std::os::unix::fs::symlink(&elsewhere, home.runs().join(CLAUDE_A)).expect("a link");

    home.check(
        &["clean", "claude", "--no-ask"],
        0,
        "box: no boxes found for profile claude",
    );
    assert!(home.runs().join(CLAUDE_A).symlink_metadata().is_ok());
    assert!(elsewhere.join("profile-name").exists());
}

#[test]
fn a_profile_clean_stops_when_a_profile_record_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    let record = home.runs().join(CLAUDE_B).join("profile-name");
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o000)).expect("unreadable");

    home.check(&["clean", "claude", "--no-ask"], 1, "");
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).expect("readable");
    assert!(
        home.exists(CLAUDE_A) && home.exists(CLAUDE_B),
        "nothing is removed"
    );
}

/// Check `box profile clean` of `whose` under an open-file limit of `soft` and `hard`.
#[track_caller]
fn check_with_file_limit(
    home: &Home,
    whose: &str,
    soft: u64,
    hard: u64,
    status: i32,
    message: &str,
) -> String {
    use std::os::unix::process::CommandExt as _;
    let mut command = home.command(&["profile", "clean", whose, "--no-ask"]);
    // SAFETY: setrlimit is async-signal-safe, and the closure allocates nothing.
    unsafe {
        command.pre_exec(move || {
            nix::sys::resource::setrlimit(nix::sys::resource::Resource::RLIMIT_NOFILE, soft, hard)
                .map_err(std::io::Error::from)
        });
    }
    check(&mut command, status, message)
}

fn many_boxes(home: &Home, count: usize) {
    for index in 0..count {
        home.saved(&format!("b-{index:016x}"), "claude");
    }
}

#[test]
fn a_profile_clean_raises_a_low_open_file_limit_to_hold_every_box() {
    let home = Home::new();
    many_boxes(&home, 150);
    let message = "box: removed 150 boxes of profile claude";
    check_with_file_limit(&home, "claude", 64, 4096, 0, message);
}

#[test]
fn a_profile_clean_refuses_more_boxes_than_the_open_file_limit_allows() {
    let home = Home::new();
    many_boxes(&home, 150);
    for whose in ["claude", "--all"] {
        let message = "cannot remove 150 boxes at once";
        let said = check_with_file_limit(&home, whose, 64, 64, 1, message);
        assert!(said.contains("ulimit -n"), "{said}");
        assert_eq!(
            std::fs::read_dir(home.runs()).unwrap().count(),
            150,
            "{whose}"
        );
    }
}

#[test]
fn a_profile_clean_names_every_running_box() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    let _a = home.running(CLAUDE_A);
    let _b = home.running(CLAUDE_B);

    let message = "these boxes are still running, so nothing was removed";
    let said = home.check(&["clean", "claude", "--no-ask"], 1, message);
    assert!(said.contains(CLAUDE_A) && said.contains(CLAUDE_B), "{said}");
}

#[test]
fn a_profile_clean_of_several_profiles_with_no_boxes_names_them() {
    let home = Home::new();
    home.check(
        &["clean", "claude", "codex", "--no-ask"],
        0,
        "box: no boxes found for profiles claude, codex",
    );
}

#[test]
fn a_profile_clean_of_all_removes_a_linked_run_folder_but_keeps_its_target_and_files() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    let elsewhere = home.path.join("elsewhere");
    std::fs::create_dir_all(elsewhere.join("box")).expect("a folder");
    std::fs::write(elsewhere.join("profile-name"), "claude\n").expect("a record");
    std::fs::create_dir_all(elsewhere.join("code/src")).expect("a folder named like a run's");
    std::os::unix::fs::symlink(&elsewhere, home.runs().join(CLAUDE_B)).expect("a link");
    std::fs::write(home.runs().join("notes.txt"), "kept\n").expect("a file");

    home.check(&["clean", "--all", "--no-ask"], 0, "");
    assert!(!home.exists(CLAUDE_A));
    assert!(
        home.runs().join(CLAUDE_B).symlink_metadata().is_err(),
        "the link is removed"
    );
    assert!(
        elsewhere.join("profile-name").exists() && elsewhere.join("code/src").exists(),
        "the link's target stays"
    );
    assert!(
        home.runs().join("notes.txt").exists(),
        "a file is not a run"
    );
}

#[test]
fn a_profile_clean_of_all_reports_what_it_removed_before_a_failure() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "codex");
    let stuck = home.runs().join(CLAUDE_B).join("box");
    std::fs::write(stuck.join("state"), "").expect("a file");
    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o500)).expect("read-only");

    home.check(
        &["clean", "--all", "--no-ask"],
        1,
        "box: removed 1 of 2 boxes",
    );
    std::fs::set_permissions(&stuck, std::fs::Permissions::from_mode(0o700)).expect("writable");
}

#[test]
fn a_profile_clean_names_only_the_profiles_that_own_boxes() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    let message = "box: no boxes found for profile nosuch box: removed 1 box of profile claude";
    home.check(&["clean", "claude", "nosuch", "--no-ask"], 0, message);
}

#[test]
fn a_profile_clean_with_a_box_id_removes_only_that_box() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    home.saved(CODEX_A, "codex");

    home.check(
        &["clean", "claude", "--box-id", CLAUDE_A, "--no-ask"],
        0,
        &format!("box: removed box {CLAUDE_A} of profile claude"),
    );
    assert!(!home.exists(CLAUDE_A));
    assert!(home.exists(CLAUDE_B) && home.exists(CODEX_A));
}

#[test]
fn a_profile_clean_with_a_box_id_works_while_another_box_of_the_profile_runs() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    let _running = home.running(CLAUDE_B);

    home.check(
        &["clean", "claude", "--box-id", CLAUDE_A, "--no-ask"],
        0,
        "",
    );
    assert!(!home.exists(CLAUDE_A));
    assert!(home.exists(CLAUDE_B), "the running box stays");
}

#[test]
fn a_profile_clean_with_a_box_id_refuses_a_box_it_cannot_remove() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    home.saved(CODEX_A, "codex");
    home.saved("b-2222222222222222", "claudette");
    home.saved("b-3333333333333333", None);
    let _running = home.running(CLAUDE_B);
    for (args, message) in [
        (
            vec!["clean", "claude", "--box-id", CODEX_A, "--no-ask"],
            "is not a box of profile claude",
        ),
        (
            vec![
                "clean",
                "claude",
                "--box-id",
                "b-2222222222222222",
                "--no-ask",
            ],
            "is not a box of profile claude",
        ),
        (
            vec![
                "clean",
                "claude",
                "--box-id",
                "b-3333333333333333",
                "--no-ask",
            ],
            "is not a box of profile claude",
        ),
        (
            vec!["clean", "claude", "--box-id", CLAUDE_B],
            "is still running, so nothing was removed",
        ),
        (
            vec![
                "clean",
                "claude",
                "--box-id",
                "b-1111111111111111",
                "--no-ask",
            ],
            "no run",
        ),
        (
            vec!["clean", "claude", "--box-id", "../x", "--no-ask"],
            "invalid box ID",
        ),
        (
            vec!["clean", "claude", "--box-id", CLAUDE_B, "--no-ask"],
            "is still running, so nothing was removed",
        ),
        (
            vec!["clean", "claude", "--box-id", CLAUDE_A],
            "pass --no-ask",
        ),
    ] {
        home.check(&args, 1, message);
    }
    for id in [
        CLAUDE_A,
        CLAUDE_B,
        CODEX_A,
        "b-2222222222222222",
        "b-3333333333333333",
    ] {
        assert!(home.exists(id), "{id}: nothing is removed");
    }
}

#[test]
fn a_profile_clean_box_id_needs_one_name_and_one_id_and_no_all() {
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CLAUDE_B, "claude");
    for (args, message) in [
        (
            vec!["clean", "--box-id", CLAUDE_A, "--no-ask"],
            "<NAMES|--all>",
        ),
        (
            vec!["clean", "--all", "--box-id", CLAUDE_A, "--no-ask"],
            "cannot be used with",
        ),
        (
            vec![
                "clean", "claude", "--box-id", CLAUDE_A, "--box-id", CLAUDE_B, "--no-ask",
            ],
            "cannot be used multiple times",
        ),
        (
            vec!["clean", "claude", "codex", "--box-id", CLAUDE_A, "--no-ask"],
            "name exactly one profile",
        ),
    ] {
        home.check(&args, 2, message);
    }
    assert!(home.exists(CLAUDE_A) && home.exists(CLAUDE_B));
}

#[test]
fn a_profile_clean_with_a_box_id_reads_only_the_named_box() {
    use std::os::unix::fs::PermissionsExt as _;
    let home = Home::new();
    home.saved(CLAUDE_A, "claude");
    home.saved(CODEX_A, "codex");
    let record = home.runs().join(CODEX_A).join("profile-name");
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o000)).expect("unreadable");

    home.check(
        &["clean", "claude", "--box-id", CLAUDE_A, "--no-ask"],
        0,
        "",
    );
    std::fs::set_permissions(&record, std::fs::Permissions::from_mode(0o600)).expect("readable");
    assert!(!home.exists(CLAUDE_A));
    assert!(home.exists(CODEX_A), "the other profile's box stays");
}
