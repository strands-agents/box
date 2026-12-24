// One run of a box whose storage arrives as mounts, for the test files that include it.
//
// The including file defines two functions:
// - `box_command(root, agent) -> Command` writes the box's settings under `root` and returns the
//   command that starts it. `agent` is the settings text from the first key of `[agent]` on.
// - `agent_programs(grants, selection)` returns the folders the agent may run programs from: every
//   storage folder, or only the ones whose mounts it receives.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Process {
    Agent,
    Tool,
    Mcp,
}

impl Process {
    fn name(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Tool => "tool",
            Self::Mcp => "mcp",
        }
    }

    fn table(self) -> &'static str {
        match self {
            Self::Agent => "[agent]",
            Self::Tool => "[tool.receiver]",
            Self::Mcp => "[mcp.receiver]",
        }
    }
}

struct Publisher {
    root: PathBuf,
    selected: PathBuf,
    other: PathBuf,
    payload: PathBuf,
    other_payload: PathBuf,
    nested: PathBuf,
    config: String,
    control: PathBuf,
    stderr: PathBuf,
    process: Process,
    receiving: bool,
}

impl Publisher {
    fn new(
        root: &Path,
        process: Process,
        restricted: bool,
        receiving: bool,
        covering_parent: bool,
    ) -> Self {
        let source = root.join("source");
        let selected = source.join("selected");
        let other = source.join("other");
        let payload = root.join("payload");
        let other_payload = root.join("other-payload");
        let nested = root.join("nested");
        let bin = root.join("bin");
        let control = root.join("control");
        let home = root.join("home");
        let agent_home = home.join("agent");
        let workspace = root.join("workspace");
        for path in [
            &selected,
            &other,
            &payload,
            &other_payload,
            &nested,
            &bin,
            &control,
            &agent_home,
            &workspace,
        ] {
            std::fs::create_dir_all(path).unwrap();
        }
        if process == Process::Tool {
            for name in ["events", "release"] {
                let path = CString::new(control.join(name).as_os_str().as_bytes()).unwrap();
                // SAFETY: create a fixture-owned pipe with a live, terminated path.
                assert_eq!(unsafe { libc::mkfifo(path.as_ptr(), 0o600) }, 0);
            }
        }
        for path in [&selected, &other, &payload, &other_payload] {
            std::fs::create_dir(path.join("nested")).unwrap();
        }
        for path in [&selected, &other] {
            std::fs::write(path.join("initial"), "initial").unwrap();
        }
        for path in [&payload, &other_payload] {
            std::fs::write(path.join("value"), "arrived").unwrap();
            std::fs::copy("/bin/true", path.join("program")).unwrap();
        }
        std::fs::write(nested.join("value"), "nested").unwrap();
        mount(Some(&source), &source, libc::MS_BIND | libc::MS_REC);
        mount(None, &source, libc::MS_SHARED);
        for path in [&selected, &other] {
            mount(Some(path), path, libc::MS_BIND);
            mount(None, path, libc::MS_PRIVATE);
            mount(None, path, libc::MS_SHARED);
        }
        mount(Some(&payload), &payload, libc::MS_BIND);
        if restricted {
            mount(
                None,
                &payload,
                libc::MS_BIND | libc::MS_REMOUNT | libc::MS_RDONLY | libc::MS_NOEXEC,
            );
        }
        let python = Path::new("/usr/bin/python3").canonicalize().unwrap();
        let runtime = Command::new(&python)
            .args(["-I", "-c", "import json,sysconfig; print(json.dumps(sorted({sysconfig.get_path('stdlib'),sysconfig.get_path('platstdlib')})))"])
            .output().unwrap();
        assert!(runtime.status.success(), "inspect fixture Python libraries");
        let libraries: Vec<PathBuf> = serde_json::from_slice(&runtime.stdout).unwrap();
        let libraries: Vec<PathBuf> = libraries
            .into_iter()
            .map(|path| path.canonicalize().unwrap())
            .collect();
        let script = format!(
            "#!{}\n{}",
            python.display(),
            include_str!("incoming_mounts_probe.py")
        );
        for name in ["incoming-agent", "incoming-tool", "incoming-mcp"] {
            let path = bin.join(name);
            std::fs::write(&path, &script).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        }
        let env = format!(
            "{{ HOME = {agent_home:?}, FIXTURE_ROLE = {:?}, FIXTURE_MODE = 'agent', FIXTURE_CONTROL = {control:?}, FIXTURE_SELECTED = {selected:?}, FIXTURE_OTHER = {other:?}, PYTHONDONTWRITEBYTECODE = '1' }}",
            process.name()
        );
        let agent_selection = if receiving {
            vec![if process == Process::Agent {
                selected.clone()
            } else {
                other.clone()
            }]
        } else {
            vec![]
        };
        let grants = if covering_parent {
            vec![source.clone()]
        } else {
            vec![selected.clone(), other.clone()]
        };
        let agent_read = [
            vec![bin.clone(), agent_home.clone()],
            grants.clone(),
            libraries.clone(),
        ]
        .concat();
        let agent_write = [vec![agent_home.clone()], grants.clone()].concat();
        let programs = agent_programs(&grants, &agent_selection);
        let agent_exec = [programs, std::slice::from_ref(&python), &libraries].concat();
        let leaf_read = [
            vec![bin.clone(), control.clone()],
            grants.clone(),
            libraries,
        ]
        .concat();
        let leaf_write = [grants.clone(), vec![control.clone()]].concat();
        let mut config = format!(
            "command = [{:?}]\nenv = {env}\n\
             [agent.filesystem]\nread = {agent_read:?}\n\
             read_file = [{python:?}]\nwrite = {agent_write:?}\nexec = {agent_exec:?}\n",
            bin.join("incoming-agent")
        );
        if receiving {
            config.push_str(&format!("receive_mounts = {agent_selection:?}\n"));
        }
        if process != Process::Agent {
            let table = if process == Process::Tool {
                "tool.receiver"
            } else {
                "mcp.receiver"
            };
            let leaf_env = env.replace(
                "FIXTURE_MODE = 'agent'",
                &format!("FIXTURE_MODE = '{}'", process.name()),
            );
            let kind = if process == Process::Mcp {
                "type = 'stdio'\n"
            } else {
                ""
            };
            config.push_str(&format!(
                "[{table}]\n{kind}command = [{:?}]\nenv = {leaf_env}\n\
                 [{table}.filesystem]\nread = {leaf_read:?}\n\
                 read_file = [{python:?}]\nwrite = {leaf_write:?}\nreceive_mounts = [{selected:?}]\n",
                bin.join(if process == Process::Tool {
                    "incoming-tool"
                } else {
                    "incoming-mcp"
                })
            ));
        }
        let stderr = root.join("stderr");
        Self {
            root: root.to_path_buf(),
            selected,
            other,
            payload,
            other_payload,
            nested,
            config,
            control,
            stderr,
            process,
            receiving,
        }
    }

    fn root_arrives(&self) {
        mount(
            Some(&self.payload),
            &self.selected,
            libc::MS_BIND | libc::MS_REC,
        );
        // Ordinary grants still require their requested rights on an unselected source.
        mount(
            Some(&self.other_payload),
            &self.other,
            libc::MS_BIND | libc::MS_REC,
        );
    }

    fn child_arrives(&self) {
        for path in [&self.selected, &self.other] {
            mount(Some(&self.nested), &path.join("nested"), libc::MS_BIND);
        }
    }

    fn start(&self) -> Run {
        let mut command = box_command(&self.root, &self.config);
        command
            .env("HOME", self.root.join("home"))
            .env(
                "PATH",
                format!("{}:/usr/bin:/bin", self.root.join("bin").display()),
            )
            .env_remove("EXPERIMENTAL_LINUX_SUPPORT")
            .env_remove("EXPERIMENTAL_X86_SUPPORT")
            .env("TMPDIR", "/var/tmp")
            .current_dir(self.root.join("workspace"))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(File::create(&self.stderr).unwrap());
        // SAFETY: the hook invokes only capability/parent-death syscalls in the spawned child.
        unsafe { command.pre_exec(drop_publisher_capabilities) };
        // The hosted Shell captures stdout; dedicated pipes keep tool stages synchronous.
        let tool_channels = (self.process == Process::Tool).then(|| {
            let open = |name| {
                OpenOptions::new()
                    .read(true)
                    .write(true)
                    .open(self.control.join(name))
                    .unwrap()
            };
            (BufReader::new(open("events")), open("release"))
        });
        let mut child = command.spawn().unwrap();
        let input = child.stdin.take().unwrap();
        let output = BufReader::new(child.stdout.take().unwrap());
        Run {
            child,
            input,
            output,
            stderr: self.stderr.clone(),
            tool_channels,
        }
    }

    fn assert_disclosure(&self, process: Process, path: &Path) {
        let text = std::fs::read_to_string(&self.stderr).unwrap();
        let prefix = format!("{} incoming mounts:", process.table());
        assert!(
            text.lines()
                .any(|line| line.contains(&prefix) && line.contains(path.to_str().unwrap())),
            "{text}"
        );
    }
}

struct Run {
    child: Child,
    input: ChildStdin,
    output: BufReader<ChildStdout>,
    stderr: PathBuf,
    tool_channels: Option<(BufReader<File>, File)>,
}

impl Run {
    fn stage(&mut self, expected: &str) -> Value {
        let mut line = String::new();
        let count = if expected.starts_with("receiver-") {
            match self.tool_channels.as_mut() {
                Some((events, _)) => events.read_line(&mut line).unwrap(),
                None => self.output.read_line(&mut line).unwrap(),
            }
        } else {
            self.output.read_line(&mut line).unwrap()
        };
        assert_ne!(
            count,
            0,
            "no {expected}: {}",
            std::fs::read_to_string(&self.stderr).unwrap()
        );
        let frame: Value =
            serde_json::from_str(&line).expect("workload emits one JSON frame per stage");
        assert_eq!(frame["stage"], expected, "{frame}");
        frame["result"].clone()
    }

    fn release(&mut self) {
        self.input.write_all(b"continue\n").unwrap();
        self.input.flush().unwrap();
    }

    fn release_receiver(&mut self) {
        if let Some((_, release)) = &mut self.tool_channels {
            release.write_all(b"continue\n").unwrap();
            release.flush().unwrap();
        } else {
            self.release();
        }
    }

    fn finish(&mut self) {
        let status = self.child.wait().unwrap();
        assert!(
            status.success(),
            "{status}: {}",
            std::fs::read_to_string(&self.stderr).unwrap()
        );
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        if self.child.try_wait().unwrap().is_none() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

fn assert_snapshot(value: &Value, root: bool, nested: bool, other_root: bool, restricted: bool) {
    assert_eq!(
        value["root"],
        if root {
            Value::from("arrived")
        } else {
            Value::Null
        },
        "{value}"
    );
    assert_eq!(
        value["nested"],
        if nested {
            Value::from("nested")
        } else {
            Value::Null
        },
        "{value}"
    );
    assert_eq!(
        value["other_root"],
        if other_root {
            Value::from("arrived")
        } else {
            Value::Null
        },
        "{value}"
    );
    assert!(
        value["other_nested"].is_null(),
        "unselected directory received a mount: {value}"
    );
    assert_eq!(
        value["initial"],
        if root {
            Value::Null
        } else {
            Value::from("initial")
        },
        "{value}"
    );
    let (write, execute) = if !root {
        (libc::ENOENT, libc::ENOENT)
    } else if restricted {
        (libc::EROFS, libc::EPERM)
    } else {
        (0, 0)
    };
    assert_eq!(value["write_errno"], write, "{value}");
    assert_eq!(value["exec_errno"], execute, "{value}");
}

fn arrival_case(
    root: &Path,
    process: Process,
    before_receiver: bool,
    restricted: bool,
    receiving: bool,
) {
    println!(
        "incoming mounts: process={process:?}, before_receiver={before_receiver}, restricted={restricted}, receiving={receiving}"
    );
    let publisher = Publisher::new(root, process, restricted, receiving, !before_receiver);
    if before_receiver && process == Process::Agent {
        publisher.root_arrives();
    }
    let mut run = publisher.start();
    if process != Process::Agent {
        let before = run.stage("agent-ready");
        assert_snapshot(&before, false, false, false, restricted);
        if process == Process::Mcp {
            publisher.assert_disclosure(Process::Mcp, &publisher.selected);
        }
        if before_receiver {
            publisher.root_arrives();
        }
        run.release();
    }
    let before = run.stage("receiver-ready");
    assert_snapshot(&before, before_receiver, false, before_receiver, restricted);
    if !before_receiver {
        publisher.root_arrives();
    }
    publisher.child_arrives();
    run.release_receiver();
    let after = run.stage("receiver-done");
    assert_snapshot(
        &after,
        receiving || before_receiver,
        receiving,
        before_receiver,
        restricted,
    );
    if process != Process::Agent {
        let agent = run.stage("agent-done");
        assert_snapshot(&agent, true, true, false, false);
        publisher.assert_disclosure(Process::Agent, &publisher.other);
    }
    run.finish();
    if publisher.receiving {
        publisher.assert_disclosure(publisher.process, &publisher.selected);
    } else {
        assert!(
            !std::fs::read_to_string(&publisher.stderr)
                .unwrap()
                .contains("incoming mounts:")
        );
    }
    assert_eq!(
        std::fs::read_to_string(publisher.payload.join("value")).unwrap(),
        "arrived"
    );
}
