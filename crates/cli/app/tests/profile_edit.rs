use std::fs::File;
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::time::{Duration, Instant};

use nix::libc;
use nix::sys::termios::{LocalFlags, tcgetattr};

struct Host {
    _root: tempfile::TempDir,
    home: PathBuf,
    project: PathBuf,
}

impl Host {
    fn new(starter: bool) -> Self {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().canonicalize().unwrap();
        let (home, project) = (path.join("home"), path.join("project"));
        let shared = home.join(".strands/box/packs/helper");
        std::fs::create_dir_all(&shared).unwrap();
        std::fs::create_dir(&project).unwrap();
        std::fs::write(
            shared.join("pack.toml"),
            "[pack]\nname = \"helper\"\nversion = 1\nkind = \"agent\"\n\
             [run]\ncommand = [\"/usr/bin/true\"]\n",
        )
        .unwrap();
        if starter {
            let folder = home.join(".strands/box/starters/helper");
            std::fs::create_dir_all(&folder).unwrap();
            std::fs::write(
                folder.join("starter.toml"),
                "[starter]\nname = \"helper\"\nlabel = \"Helper\"\npacks = [\"helper\"]\n\
                 policy = \"@box/scoped\"\n",
            )
            .unwrap();
            std::fs::write(
                home.join(".strands/box/config.toml"),
                "[starters]\nonly = [\"helper\"]\n",
            )
            .unwrap();
        }
        Self {
            _root: root,
            home,
            project,
        }
    }

    /// A host whose helper agent asks one of each kind of question, with the saved profiles
    /// `personal` and `work` for it.
    fn with_questions() -> Self {
        let host = Self::new(true);
        let root = host.home.join(".strands/box");
        let write = |file: &str, text: &str| {
            let path = root.join(file);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            std::fs::write(path, text).unwrap();
        };
        write(
            "packs/helper/pack.toml",
            r#"
            [pack]
            name = "helper"
            version = 1
            kind = "agent"
            [run]
            command = ["/usr/bin/true"]
            [inputs.helper.word]
            description = "A word"
            pattern = "[a-z]+"
            default = "abc"
            [inputs.helper.mode]
            description = "The mode"
            values = ["fast", "slow"]
            default = "fast"
            [inputs.helper.push]
            type = "bool"
            default = false
            description = "Let it push?"
            warning = "It can push."
            [inputs.helper.host]
            description = "The host"
            from = "env:HELPER_HOST"
            default = "none"
            "#,
        );
        write(
            "packs/web/pack.toml",
            "[pack]\nname = \"web\"\nversion = 1\nkind = \"support\"\n",
        );
        write(
            "starters/helper/starter.toml",
            r#"
            [starter]
            name = "helper"
            label = "Helper"
            packs = ["helper"]
            ask = ["helper.word"]
            [[source]]
            id = "mode"
            label = "Mode"
            input = "helper.mode"
            places = [{ env = "HELPER_MODE" }]
            [[question]]
            id = "tools"
            prompt = "Which tools?"
            [[question.choice]]
            id = "none"
            label = "None"
            packs = []
            [[question.choice]]
            id = "web"
            label = "Web"
            packs = ["web"]
            "#,
        );
        for (name, packs, policies, word) in [
            ("personal", r#""helper""#, "", "one"),
            ("work", r#""helper", "web""#, r#""mine.dw""#, "two"),
        ] {
            let text = format!(
                "packs = [{packs}]\npolicies = [{policies}]\n[options]\nhelper.word = {word:?}\nhelper.host = \"saved\"\n"
            );
            write(&format!("profiles/{name}/profile.toml"), &text);
        }
        write("profiles/work/mine.dw", "// mine\n");
        host
    }

    fn command(&self, args: &[&str]) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_box"));
        command
            .args(args)
            .env_clear()
            .env("HOME", &self.home)
            .env("PATH", "/usr/bin:/bin")
            .env("TERM", "xterm-256color")
            .env("NO_COLOR", "1")
            .current_dir(&self.project);
        command
    }

    fn profile(&self) -> PathBuf {
        self.profile_of("helper")
    }

    fn profile_of(&self, name: &str) -> PathBuf {
        let profiles = self.home.join(".strands/box/profiles");
        profiles.join(name).join("profile.toml")
    }

    fn create(&self) {
        let output = self
            .command(&[
                "profile", "create", "helper", "--with", "helper", "--policy", "scoped", "--tools",
                "git",
            ])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    }

    /// The stderr of `box profile edit helper` with no terminal, which exits with status 1.
    fn edit_refusal(&self) -> String {
        let output = self
            .command(&["profile", "edit", "helper"])
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        let stderr = String::from_utf8(output.stderr).unwrap();
        assert_eq!(output.status.code(), Some(1), "{stderr}");
        stderr
    }

    /// Run `args` in a pseudo-terminal, send each step's keys once the screen shows its text, and
    /// return the last screen. The command leaves the settings of the terminal as they were.
    fn drive(&self, args: &[&str], steps: &[(&str, &str)], exit: i32) -> String {
        self.drive_screen(args, steps, exit).0
    }

    /// Like [`Host::drive`], and whether the cursor is hidden when the command ends.
    fn drive_screen(&self, args: &[&str], steps: &[(&str, &str)], exit: i32) -> (String, bool) {
        let screen = self.drive_command(&mut self.command(args), steps, exit);
        (screen.contents(), screen.hide_cursor())
    }

    fn drive_command(
        &self,
        command: &mut Command,
        steps: &[(&str, &str)],
        exit: i32,
    ) -> vt100::Screen {
        let size = libc::winsize {
            ws_row: 40,
            ws_col: 120,
            ws_xpixel: 0,
            ws_ypixel: 0,
        };
        let pair = nix::pty::openpty(Some(&size), None).unwrap();
        let mut master = File::from(pair.master);
        let slave = File::from(pair.slave);
        // SAFETY: master owns this descriptor throughout the test.
        assert_eq!(
            unsafe { libc::fcntl(master.as_raw_fd(), libc::F_SETFL, libc::O_NONBLOCK) },
            0
        );
        let settings = || {
            let mut settings = tcgetattr(&slave).unwrap();
            // the kernel sets it when the input leaves raw mode
            settings.local_flags.remove(LocalFlags::PENDIN);
            (
                settings.input_flags,
                settings.output_flags,
                settings.local_flags,
                settings.control_chars,
            )
        };
        let before = settings();
        let mut child = command
            .stdin(slave.try_clone().unwrap())
            .stdout(slave.try_clone().unwrap())
            .stderr(slave.try_clone().unwrap())
            .spawn()
            .unwrap();
        let mut parser = vt100::Parser::new(40, 120, 0);
        let mut next = 0;
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let mut bytes = [0; 8192];
            if let Ok(count) = master.read(&mut bytes) {
                parser.process(&bytes[..count]);
                while let Some((expected, keys)) = steps.get(next)
                    && words(&parser.screen().contents()).contains(&words(expected))
                {
                    // longer than `box` waits for the rest of an escape sequence
                    std::thread::sleep(Duration::from_millis(150));
                    master.write_all(keys.as_bytes()).unwrap();
                    next += 1;
                    if !keys.is_empty() {
                        break;
                    }
                }
            }
            if let Some(status) = child.try_wait().unwrap() {
                while let Ok(count) = master.read(&mut bytes) {
                    if count == 0 {
                        break;
                    }
                    parser.process(&bytes[..count]);
                }
                let screen = parser.screen().contents();
                assert_eq!(next, steps.len(), "{screen}");
                assert_eq!(status.code(), Some(exit), "{screen}");
                assert_eq!(settings(), before, "the settings of the terminal are back");
                return parser.screen().clone();
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                let _ = child.wait();
                panic!("step {next}: {}", parser.screen().contents());
            }
            std::thread::sleep(Duration::from_millis(10));
        }
    }
}

fn read(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

fn words(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[test]
fn saved_profile_edit_errors_return_to_the_saved_profile() {
    let host = Host::new(false);
    host.drive(
        &[
            "profile", "create", "helper", "--with", "helper", "--policy", "scoped", "--tools",
            "git",
        ],
        &[
            ("Save this profile?", "\r"),
            ("Profile saved", "\x1b[B\r"),
            ("guided setup is not available", "\x1b"),
            ("Profile saved", "\x1b[B\r"),
            ("> Back Exit ↑↓ choose Enter confirm Esc back", "\x1b[B\r"),
        ],
        0,
    );
    assert!(host.profile().is_file());
}

#[test]
fn a_new_profile_shows_each_answer_before_it_is_saved_and_the_setup_can_be_asked_again() {
    let host = Host::with_questions();
    host.drive_command(
        host.command(&["profile", "create"])
            .env("HELPER_MODE", "slow"),
        &[
            (
                "Which agent do you want to use? > [1] Helper \
                 ↑↓ choose ←→ questions Tab sections Enter Esc exit",
                "\r",
            ),
            ("Choose a name for the profile [helper]", "b a d\r"),
            ("invalid profile name \"b a d\"", "new\r"),
            (
                "Which tools? > [1] None (default) [2] Web \
                 ↑↓ choose ←→ questions Tab sections Enter Esc back",
                "2\r",
            ),
            ("A word (helper.word) Default: abc", "xyz\r"),
            ("Let it push? ! It can push. [1] Yes > [2] No", "\r"),
            ("Which policy should the agent start with?", "\r"),
            ("POLICY Open The agent can run any command", ""),
            ("DETECTED OPTIONS Mode slow from", ""),
            ("SELECTED OPTIONS helper.mode slow", "\x1b[C"),
            ("Choose an action, then Enter.", "\x1b[B\r"),
            ("Which tools? [1] None (default) > [2] Web", "\r"),
            ("The mode (helper.mode) [1] fast > [2] slow", "\x1b[A\r"),
            ("A word (helper.word) Default: abc > xyz", "\r"),
            ("Let it push?", "\x1b[C"),
            ("Which policy should the agent start with?", "\r"),
            ("REVIEWED OPTIONS Mode fast your answer", "\r"),
            ("Profile saved PROFILE Name new Agent Helper", ""),
            ("POLICY Open The agent can run any command", "\x1b[A\r"),
        ],
        0,
    );
    let profile = read(&host.profile_of("new"));
    assert!(profile.contains("\"helper\", \"web\""), "{profile}");
    for option in ["word = \"xyz\"", "mode = \"fast\"", "push = \"false\""] {
        assert!(profile.contains(option), "{profile}");
    }
}

#[test]
fn each_saved_profile_opens_with_its_own_answers() {
    let host = Host::with_questions();
    let (personal, work) = (host.profile_of("personal"), host.profile_of("work"));
    let (before, before_work) = (read(&personal), read(&work));
    host.drive(
        &["profile", "create"],
        &[
            ("Which agent do you want to use?", "\r"),
            ("✓ personal packs helper ✓ work", "\x1b[B\r"),
            ("Edit profile / personal Agent", ""),
            ("Which tools? > [1] None (default) [2] Web", "2\r"),
            ("A word (helper.word) Default: one >", "\x1b[D"),
            ("Which tools? [1] None (default) > [2] Web", "\r"),
            ("A word (helper.word) Default: one >", "\x1b[Z"),
            ("Create a new profile [ Agent ]", "\r"),
            ("Choose a name for the profile [helper]", "\x1b[B\r"),
            ("Edit profile / work Agent", ""),
            ("Which tools? [1] None > [2] Web (default)", "\r"),
            ("A word (helper.word) Default: two >", "\x1b[Z"),
            ("Create a new profile [ Agent ]", "\r"),
            ("Choose a name for the profile [helper]", "new\r"),
            ("Create a new profile Agent │ [ Setup ]", ""),
            ("Which tools? > [1] None (default) [2] Web", "\x1b[Z"),
            ("Create a new profile [ Agent ]", "\r"),
            ("Choose a name for the profile [helper]", "\x1b[B\r"),
            ("Edit profile / personal Agent", ""),
            ("Which tools? > [1] None (default) [2] Web", "2\r"),
            ("A word (helper.word) Default: one >", "\x1b[Z"),
            ("Create a new profile [ Agent ]", "\r"),
            ("Choose a name for the profile [helper]", "other\r"),
            ("Create a new profile Agent │ [ Setup ]", ""),
            ("Which tools? > [1] None (default) [2] Web", "\r"),
            ("A word (helper.word) Default: abc >", "\x03"),
        ],
        130,
    );
    host.drive(
        &["profile", "edit", "work"],
        &[
            ("Edit profile / work [ Setup ] │ Policy │ Review", ""),
            ("Which tools?", "\r"),
            ("A word (helper.word)", "\r"),
            ("Let it push?", "\r"),
            ("Keep current policy (mine.dw)", "\r"),
            (
                "Rules from the selected packs. Keep current rules in mine.dw.",
                "",
            ),
            ("Save changes to this profile?", "3\r"),
        ],
        1,
    );
    assert_eq!((read(&personal), read(&work)), (before, before_work));
}

#[test]
fn a_run_without_a_profile_goes_back_to_its_menu_and_says_where_it_runs() {
    let host = Host::with_questions();
    let project = host.home.join("project");
    std::fs::create_dir(&project).unwrap();
    host.drive_command(
        host.command(&["run"]).current_dir(&project),
        &[
            ("Run or create a profile", "\x1b[A\r"),
            ("[ Agent ] │ Setup │ Policy │ Review", ""),
            ("Enter Esc back Ctrl+C exit", "\x1b"),
            ("Run or create a profile", "\x1b[A\r"),
            ("Create a profile to run", "\r"),
            ("Choose a name for the profile [helper]", "new\r"),
            (
                "Create profile / new Set up this profile, then run it in ~/project.",
                "\r",
            ),
            ("A word (helper.word)", "\r"),
            ("Let it push?", "\x1b[C"),
            ("Enter confirms this answer first.", "\r"),
            ("Which policy should the agent start with?", "\r"),
            (
                "Create profile / new Agent │ Setup │ Policy │ [ Review ]",
                "",
            ),
            ("Save this profile and run it?", "\x03"),
        ],
        130,
    );
    assert!(!host.profile_of("new").exists());
}

#[test]
fn a_question_has_colors_unless_no_color_is_set() {
    let host = Host::with_questions();
    for (value, colored) in [("", true), ("1", false)] {
        let screen = host.drive_command(
            host.command(&["profile", "delete", "work"])
                .env("NO_COLOR", value),
            &[("Delete profile work? > [1] Keep (default)", "\r")],
            1,
        );
        let cells = (0..40).flat_map(|row| (0..120).map(move |column| (row, column)));
        let colors = cells
            .filter_map(|(row, column)| screen.cell(row, column))
            .any(|cell| cell.fgcolor() != vt100::Color::Default);
        assert_eq!(colors, colored, "NO_COLOR={value:?}");
    }
}

#[test]
fn a_terminal_that_draws_no_menu_asks_the_same_with_lines() {
    for term in ["", "dumb"] {
        let host = Host::new(false);
        let args = [
            "profile", "create", "helper", "--with", "helper", "--policy", "scoped", "--tools",
            "git",
        ];
        let screen = host.drive_command(
            host.command(&args).env("TERM", term),
            &[
                ("box: Profile saved", ""),
                ("1. Run 2. Edit 3. Exit > [1]", "2\n"),
                ("box: error:", ""),
                ("1. Back 2. Exit Type back to return. > [1]", "back\n"),
                ("> [1] back box: Profile saved", "3\n"),
            ],
            0,
        );
        let screen = screen.contents();
        assert!(!screen.contains("↑↓"), "TERM={term:?}: {screen}");
    }
}

#[test]
fn a_label_is_one_line_of_text_wherever_box_prints_or_saves_it() {
    let host = Host::new(true);
    let root = host.home.join(".strands/box");
    let write = |file: &str, text: &str| {
        let path = root.join(file);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(path, text).unwrap();
    };
    let label = r#"label = "Two\u001b[2J\nlines""#;
    write(
        "starters/helper/starter.toml",
        &format!("[starter]\nname = \"helper\"\n{label}\npacks = [\"helper\"]\n"),
    );
    write(
        "starters/torn/starter.toml",
        "[starter]\nname = \"\u{1b}[2J",
    );
    write(
        "policies/mine/policy.toml",
        &format!("[policy]\nname = \"mine\"\n{label}\ndescription = \"Mine\"\n"),
    );
    write("policies/mine/policy.dw", "// mine\n");
    write("profiles/torn/profile.toml", "packs = [\"\u{1b}[2J");
    let odd = r#""odd\u001b[2J""#;
    write("profiles/odd/profile.toml", &format!("packs = [{odd}]\n"));
    write(
        "config.toml",
        &format!(
            "[starters]\nonly = [\"helper\", \"torn\", {odd}]\n[policy-starters]\nonly = [\"mine\"]\n"
        ),
    );
    let run = |args: &[&str], exit| {
        let output = host
            .command(args)
            .stdin(std::process::Stdio::null())
            .output()
            .unwrap();
        assert_eq!(output.status.code(), Some(exit), "{output:?}");
        let text = String::from_utf8([output.stdout, output.stderr].concat()).unwrap();
        assert!(
            !text.chars().any(|c| c.is_control() && c != '\n'),
            "{text:?}"
        );
        text
    };

    let created = run(&["profile", "create", "helper", "--policy", "mine"], 0);
    assert!(
        created.contains("  Two [2J lines (mine), copied to "),
        "{created}"
    );
    assert!(
        created.contains("Start Two [2J lines in the box"),
        "{created}"
    );
    let listed = run(&["profile", "list"], 0);
    assert!(listed.contains("  helper   Two [2J lines\n"), "{listed}");
    assert!(listed.contains("packs odd [2J\n"), "{listed}");
    assert_eq!(listed.matches("! invalid:").count(), 3, "{listed}");
    // the saved rules hold the label in a comment, and they load
    run(&["profile", "show", "helper"], 0);
    let broken = run(&["profile", "show", "torn"], 1);
    assert!(broken.contains("[2J"), "{broken}");

    write("config.toml", &format!("[starters]\n{odd} = true\n"));
    let listed = run(&["profile", "list"], 0);
    assert!(listed.contains("Starters: invalid: "), "{listed}");
    assert!(listed.contains("odd [2J"), "{listed}");
}

#[test]
fn bare_profile_prints_help_at_a_terminal() {
    let host = Host::new(true);
    let screen = host.drive(&["profile"], &[], 2);
    assert!(screen.contains("Usage: box profile <COMMAND>"), "{screen}");
    for command in ["create", "edit", "list", "show", "clean", "reset", "delete"] {
        assert!(
            screen
                .lines()
                .any(|line| line.split_whitespace().next() == Some(command)),
            "help must list {command}: {screen}"
        );
    }
    assert!(!screen.contains("Manage profiles"), "{screen}");
}

#[test]
fn edit_reopens_a_saved_profile_and_shows_its_summary() {
    let host = Host::new(true);
    host.create();
    let mut file = std::fs::OpenOptions::new()
        .append(true)
        .open(host.profile())
        .unwrap();
    writeln!(file, "# kept by edit").unwrap();
    let policy = host.profile().with_file_name("policy.dw");
    let before = read(&policy);
    host.drive(
        &["profile", "edit", "helper"],
        &[
            ("Keep current policy", "\x1b[B\r"),
            ("Save changes to this profile?", "\r"),
            ("Profile saved", ""),
            ("> Run", ""),
            ("  Edit", ""),
            ("  Exit", "\x1b[B\r"),
            ("Keep current policy", "\x1b"),
            ("Profile saved", "\x1b[B\x1b[B\r"),
        ],
        0,
    );
    assert_eq!(read(&policy), before);
    let profile = read(&host.profile());
    assert!(
        profile.contains("policies = [\"policy-1.dw\"]"),
        "{profile}"
    );
    assert!(profile.contains("# kept by edit"), "{profile}");
    let chosen = read(&host.profile().with_file_name("policy-1.dw"));
    assert!(chosen.contains("@box/open"), "{chosen}");
}

#[test]
fn a_cancelled_edit_leaves_the_profile_unchanged() {
    let host = Host::new(true);
    host.create();
    let before = read(&host.profile());
    let screen = host.drive(
        &["profile", "edit", "helper"],
        &[
            ("Keep current policy", "\r"),
            ("Save changes to this profile?", "\x1b[B\x1b[B\r"),
        ],
        1,
    );
    assert!(
        screen.contains("Cancelled. The profile is unchanged."),
        "{screen}"
    );
    assert_eq!(read(&host.profile()), before);
}

#[test]
fn edit_without_a_terminal_names_the_file_to_edit() {
    let host = Host::new(true);
    host.create();
    let before = read(&host.profile());
    let modified = std::fs::metadata(host.profile())
        .unwrap()
        .modified()
        .unwrap();
    let stderr = host.edit_refusal();
    assert!(
        stderr.contains("box profile edit needs a terminal"),
        "{stderr}"
    );
    let unwrapped: String = stderr.split_whitespace().collect();
    assert!(
        unwrapped.contains(host.profile().to_str().unwrap()),
        "{stderr}"
    );
    assert_eq!(read(&host.profile()), before);
    assert_eq!(
        std::fs::metadata(host.profile())
            .unwrap()
            .modified()
            .unwrap(),
        modified
    );
}

#[test]
fn edit_refuses_a_missing_profile() {
    let host = Host::new(true);
    let stderr = host.edit_refusal();
    assert!(stderr.contains("no profile named helper"), "{stderr}");
    assert!(!host.profile().exists());
}

#[test]
fn edit_refuses_a_profile_without_a_starter() {
    let host = Host::new(false);
    host.create();
    let stderr = host.edit_refusal();
    assert!(
        words(&stderr).contains("guided setup is not available"),
        "{stderr}"
    );
}

#[test]
fn the_cursor_is_shown_when_the_inline_wizard_is_cancelled() {
    // `box run` with a starter and no saved profile draws the wizard without a panel.
    let host = Host::new(true);
    let (screen, hidden) = host.drive_screen(&["run", "helper"], &[("Save and run", "\x1b")], 1);
    assert!(screen.contains("Cancelled"), "{screen}");
    assert!(
        !hidden,
        "the cursor is hidden after the wizard ends: {screen}"
    );
}

#[test]
fn the_cursor_is_shown_when_a_confirm_is_cancelled() {
    let host = Host::new(false);
    host.create();
    let (screen, hidden) = host.drive_screen(
        &["profile", "delete", "helper"],
        &[("Delete profile helper", "\x1b")],
        1,
    );
    assert!(screen.contains("Nothing was removed"), "{screen}");
    assert!(
        !hidden,
        "the cursor is hidden after the prompt ends: {screen}"
    );
}
