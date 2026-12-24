//! The mark that every sandbox of one macOS run carries, and the end of each process that carries it.
//!
//! | A process | The mark's name | The same name and `-not` | Carries the mark |
//! | --- | --- | --- | --- |
//! | in a sandbox of this run | allowed | refused | yes |
//! | in any other sandbox | refused | refused | no |
//! | in no sandbox, or in one that allows every name | allowed | allowed | no |

use serde::{Deserialize, Deserializer, Serialize};

use crate::error::ContainmentError;

/// What a mark starts with; no `.` follows it, so no `mach.lookup` prefix reaches a mark.
const MARK_PREFIX: &str = "strands-box-";

/// How many hex digits follow the prefix.
const MARK_DIGITS: usize = 32;

/// A Mach name that every sandbox of one run may look up and that no program serves.
///
/// A process inherits its sandbox, and no profile of Box lets it leave, so the name tells which run started a process
/// that left its process group. Linux ignores it: a box there ends with its process namespace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(transparent)]
pub struct RunMark(String);

impl RunMark {
    /// The mark `name`, or a refusal of any other shape.
    fn new(name: String) -> Result<Self, ContainmentError> {
        let drawn = name.strip_prefix(MARK_PREFIX).is_some_and(|digits| {
            digits.len() == MARK_DIGITS
                && digits
                    .chars()
                    .all(|digit| matches!(digit, '0'..='9' | 'a'..='f'))
        });
        if !drawn {
            return Err(ContainmentError::ConfigValidation(format!(
                "run mark {name:?} is refused: a mark is `{MARK_PREFIX}` and {MARK_DIGITS} hex digits"
            )));
        }
        Ok(Self(name))
    }

    /// The Seatbelt filter that matches the mark.
    pub(crate) fn seatbelt_filter(&self) -> String {
        format!("(global-name \"{}\")", self.0)
    }
}

impl<'de> Deserialize<'de> for RunMark {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        Self::new(String::deserialize(deserializer)?).map_err(serde::de::Error::custom)
    }
}

#[cfg(target_os = "macos")]
mod ending {
    use std::collections::{BTreeMap, HashMap, HashSet};
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::time::{Duration, Instant};

    use super::{MARK_DIGITS, MARK_PREFIX, RunMark};
    use crate::error::ContainmentError;

    /// `SANDBOX_FILTER_GLOBAL_NAME`: the argument after the filter type is a Mach service name.
    const GLOBAL_NAME: c_int = 2;

    /// `PROC_PIDUNIQIDENTIFIERINFO`: the flavor that answers a [`UniqueIdentifiers`].
    const UNIQUE_IDENTIFIERS: c_int = 17;

    /// How many passes in a row find nothing before the run's processes count as ended: a process
    /// that forks and exits in a loop moves to a new PID between a listing and its check.
    const QUIET_PASSES: u32 = 8;

    /// How long the processes that the box killed itself may take to go; only a run that leaves a program
    /// behind waits this long.
    const SETTLE: Duration = Duration::from_millis(200);

    /// The time between two looks at the processes that still go.
    const SETTLE_STEP: Duration = Duration::from_millis(5);

    /// How many processes an error lists.
    const LISTED: usize = 5;

    /// `sandbox_check` in libsystem_sandbox: 0 when the process's sandbox allows the operation, 1 when
    /// it refuses it.
    type SandboxCheck = unsafe extern "C" fn(libc::pid_t, *const c_char, c_int, ...) -> c_int;

    /// `struct proc_uniqidentifierinfo` of XNU's `sys/proc_info.h`.
    #[repr(C)]
    #[derive(Default)]
    struct UniqueIdentifiers {
        executable: [u8; 16],
        process: u64,
        parent: u64,
        version: i32,
        parent_version: i32,
        reserved: [u64; 2],
    }

    /// One process whose sandbox carries the mark.
    struct MarkedProcess {
        pid: libc::pid_t,
        unique: u64,
        program: String,
    }

    /// What the looks of one run's end know so far.
    #[derive(Default)]
    struct Seen {
        /// The processes that are not of the run.
        others: HashSet<libc::pid_t>,
        /// The first failure to get an answer about a process, which stops no look.
        unanswered: Option<ContainmentError>,
    }

    /// The call that asks another process's sandbox about one mark.
    struct Marked {
        check: SandboxCheck,
        filter: c_int,
        mark: CString,
        other: CString,
    }

    impl Marked {
        /// Look the call up by name: Apple documents neither symbol, so a macOS without them is refused
        /// here and not by the loader.
        fn by(mark: &RunMark) -> Result<Self, ContainmentError> {
            let find = |name: &std::ffi::CStr| {
                // SAFETY: `name` is NUL terminated, and `RTLD_DEFAULT` searches the loaded images.
                let found = unsafe { libc::dlsym(libc::RTLD_DEFAULT, name.as_ptr()) };
                if found.is_null() {
                    Err(ContainmentError::MechanismUnavailable {
                        requested: name.to_string_lossy().into_owned(),
                        platform: crate::platform::Platform::MacOS,
                    })
                } else {
                    Ok(found)
                }
            };
            let check = find(c"sandbox_check")?;
            let quiet = find(c"SANDBOX_CHECK_NO_REPORT")?.cast::<c_int>();
            let name = |name: String| {
                CString::new(name).map_err(|error| {
                    ContainmentError::ConfigValidation(format!("run mark: {error}"))
                })
            };
            Ok(Self {
                // SAFETY: libsystem_sandbox exports the function with this signature.
                check: unsafe { std::mem::transmute::<*mut c_void, SandboxCheck>(check) },
                // SAFETY: the symbol is a constant `int` of the same library.
                filter: GLOBAL_NAME | unsafe { *quiet },
                mark: name(mark.0.clone())?,
                other: name(format!("{}-not", mark.0))?,
            })
        }

        /// Whether the sandbox of process `pid` carries the mark.
        ///
        /// It asks for the other name first: with the mark first, a program that enters another sandbox
        /// between the two questions would answer both as one of the run. With this order, a program that
        /// leaves another sandbox there does, and only an exec lets it, so [`Self::each`] compares its
        /// [`Identity`].
        fn marks(&self, pid: libc::pid_t) -> Result<bool, ContainmentError> {
            Ok(self.refuses(pid, &self.other)? && !self.refuses(pid, &self.mark)?)
        }

        /// Whether the sandbox of process `pid` refuses a lookup of `name`.
        fn refuses(&self, pid: libc::pid_t, name: &CString) -> Result<bool, ContainmentError> {
            // SAFETY: both strings are NUL terminated and live through the call, and the filter type
            // takes one string.
            match unsafe { (self.check)(pid, c"mach-lookup".as_ptr(), self.filter, name.as_ptr()) }
            {
                0 => Ok(false),
                1 => Ok(true),
                answer => Err(failed(&format!(
                    "asking the sandbox of process {pid}, which answered {answer}"
                ))),
            }
        }

        /// Look at each process of this host that is not `seen` yet, call `found` with each that carries
        /// the mark, and answer them; the rest join `seen`, so that a later look takes microseconds and a
        /// process that forks in a loop cannot outrun it.
        fn each(
            &self,
            seen: &mut Seen,
            mut found: impl FnMut(&MarkedProcess),
        ) -> Result<Vec<MarkedProcess>, ContainmentError> {
            let mut all = Vec::new();
            'processes: for pid in processes()? {
                if seen.others.contains(&pid) {
                    continue;
                }
                let (unique, marks, program) = loop {
                    let Some(asked) = identity(pid) else {
                        continue 'processes;
                    };
                    let marks = self.marks(pid);
                    // No name is read of a process outside the run.
                    let program = matches!(marks, Ok(true)).then(|| program_name(pid));
                    // The answers are about this program only while its PID names the same one, so
                    // nothing comes between this and `found`.
                    if identity(pid) == Some(asked) {
                        break (asked.process, marks, program);
                    }
                };
                if let Err(error) = marks {
                    seen.unanswered.get_or_insert(error);
                }
                if let Some(program) = program {
                    let process = MarkedProcess {
                        pid,
                        unique,
                        program,
                    };
                    found(&process);
                    all.push(process);
                } else {
                    seen.others.insert(pid);
                }
            }
            Ok(all)
        }

        /// [`RunMark::end_processes`].
        fn end(&self, limit: Duration) -> Result<BTreeMap<String, usize>, ContainmentError> {
            // The caller is in no sandbox. A check that finds the mark here would find it on every
            // program of the operator's too, so it ends nothing.
            // SAFETY: getpid reads this process's identifier.
            if self.marks(unsafe { libc::getpid() })? {
                return Err(unusable(
                    "sandbox_check finds the run's mark on the box itself, so it cannot tell the \
                     run's processes from others, and the box ended none"
                        .to_string(),
                ));
            }
            let mut seen = Seen::default();
            // Only a process that stays outlived its run.
            let settled = Instant::now() + SETTLE;
            while !self.each(&mut seen, |_| {})?.is_empty() && Instant::now() < settled {
                std::thread::sleep(SETTLE_STEP);
            }
            let started = Instant::now();
            // By the unique number, because the next look can still see one on its way out.
            let mut ended = HashMap::new();
            let mut quiet = 0;
            while quiet < QUIET_PASSES {
                let found = self.each(&mut seen, |process| {
                    // SAFETY: kill takes no pointer.
                    if unsafe { libc::kill(process.pid, libc::SIGKILL) } == 0 {
                        ended
                            .entry(process.unique)
                            .or_insert_with(|| process.program.clone());
                    }
                })?;
                if found.is_empty() {
                    // A PID that another process gave up since its check may name one of this run's.
                    if quiet == 0 && !ended.is_empty() {
                        seen.others.clear();
                    }
                    quiet += 1;
                } else if started.elapsed() > limit {
                    return Err(ContainmentError::ProcessesRemain {
                        remaining: listed(&found),
                    });
                } else {
                    quiet = 0;
                }
            }
            if let Some(error) = seen.unanswered {
                return Err(error);
            }
            let mut names = BTreeMap::new();
            for name in ended.into_values() {
                *names.entry(name).or_default() += 1;
            }
            Ok(names)
        }
    }

    impl RunMark {
        /// Draw the mark of one run, or refuse on a macOS that cannot tell whose sandbox a process is in.
        pub fn draw() -> Result<Self, ContainmentError> {
            let mut bytes = [0_u8; MARK_DIGITS / 2];
            // SAFETY: `bytes` is writable for its whole length, below the call's limit of 256.
            if unsafe { libc::getentropy(bytes.as_mut_ptr().cast(), bytes.len()) } != 0 {
                return Err(failed("drawing the run's mark"));
            }
            let digits: String = bytes.iter().map(|byte| format!("{byte:02x}")).collect();
            let mark = Self(format!("{MARK_PREFIX}{digits}"));
            Marked::by(&mark)?;
            Ok(mark)
        }

        /// Refuse a sandbox of this process that does not carry the mark, whose descendants a run could
        /// then not find.
        pub(crate) fn require_on_this_process(&self) -> Result<(), ContainmentError> {
            // SAFETY: getpid reads this process's identifier.
            let this = unsafe { libc::getpid() };
            if Marked::by(self)?.marks(this)? {
                Ok(())
            } else {
                Err(not_found_on(this))
            }
        }

        /// Refuse a process `pid` of the run on which the caller, from outside, does not find the mark; a
        /// process that is gone passes.
        pub fn require_on(&self, pid: u32) -> Result<(), ContainmentError> {
            let pid = pid as libc::pid_t;
            // not the version: the helper becomes the agent by an exec meanwhile
            let process = || identity(pid).map(|asked| asked.process);
            let before = process();
            let marks = Marked::by(self)?.marks(pid);
            if before.is_none() || process() != before || marks? {
                Ok(())
            } else {
                Err(not_found_on(pid))
            }
        }

        /// End every process whose sandbox carries the mark, wherever it moved, and answer how many of
        /// each program name were ended; an error once `limit` passed and one still ran.
        pub fn end_processes(
            &self,
            limit: Duration,
        ) -> Result<BTreeMap<String, usize>, ContainmentError> {
            Marked::by(self)?.end(limit)
        }
    }

    /// The first of `processes`, each with its name, quoted because the workload chose it, and its PID.
    fn listed(processes: &[MarkedProcess]) -> String {
        let mut text: Vec<String> = processes
            .iter()
            .take(LISTED)
            .map(|process| format!("{:?} (PID {})", process.program, process.pid))
            .collect();
        if processes.len() > LISTED {
            text.push(format!("and {} more", processes.len() - LISTED));
        }
        text.join(", ")
    }

    /// The PID of every process of this host.
    fn processes() -> Result<Vec<libc::pid_t>, ContainmentError> {
        // SAFETY: a null buffer of no bytes asks for the count alone.
        let mut room = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        loop {
            if room <= 0 {
                return Err(failed("listing the processes of this host"));
            }
            // Room for the processes that start before the second call.
            let mut pids: Vec<libc::pid_t> = vec![0; room as usize + 256];
            // SAFETY: the buffer is writable for the length given in bytes.
            let listed = unsafe {
                libc::proc_listallpids(
                    pids.as_mut_ptr().cast(),
                    (pids.len() * size_of::<libc::pid_t>()) as c_int,
                )
            };
            if listed > 0 && (listed as usize) < pids.len() {
                pids.truncate(listed as usize);
                pids.retain(|pid| *pid > 0);
                return Ok(pids);
            }
            room = listed;
        }
    }

    /// One program in one process, which neither a reused PID nor an exec keeps.
    #[derive(Clone, Copy, PartialEq, Eq)]
    struct Identity {
        /// The number of the process for the life of the host.
        process: u64,
        /// Another number after each exec.
        version: i32,
    }

    /// The identity of process `pid`, or `None` when it is gone.
    fn identity(pid: libc::pid_t) -> Option<Identity> {
        let mut answer = UniqueIdentifiers::default();
        let size = size_of::<UniqueIdentifiers>() as c_int;
        // SAFETY: `answer` is writable for `size` bytes, the size this flavor writes.
        let written = unsafe {
            libc::proc_pidinfo(pid, UNIQUE_IDENTIFIERS, 0, (&raw mut answer).cast(), size)
        };
        (written == size).then_some(Identity {
            process: answer.process,
            version: answer.version,
        })
    }

    /// The name of the program that process `pid` runs, with no path.
    fn program_name(pid: libc::pid_t) -> String {
        let mut name = [0_u8; 64];
        // SAFETY: `name` is writable for its whole length.
        let length = unsafe { libc::proc_name(pid, name.as_mut_ptr().cast(), name.len() as u32) };
        match usize::try_from(length) {
            Ok(length) if length > 0 => String::from_utf8_lossy(&name[..length]).into_owned(),
            _ => "a program".to_string(),
        }
    }

    /// The failure of the last system call, while the box was `doing` something.
    fn failed(doing: &str) -> ContainmentError {
        unusable(format!("{doing}: {}", std::io::Error::last_os_error()))
    }

    /// The refusal of process `pid`, which should carry the mark.
    fn not_found_on(pid: libc::pid_t) -> ContainmentError {
        unusable(format!(
            "sandbox_check does not find the run's mark on process {pid}, so the run could not end a \
             program that leaves its process group"
        ))
    }

    fn unusable(reason: String) -> ContainmentError {
        ContainmentError::ApplyFailed {
            backend: crate::backend::macos::seatbelt::MECHANISM.to_string(),
            reason,
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        /// **A process outside every sandbox does not carry a mark**, because it may look up any name:
        /// the check refuses it as its own sandbox, and the end of the run leaves it alone.
        #[test]
        fn a_process_in_no_sandbox_carries_no_mark() {
            let mark = RunMark::draw().expect("this macOS answers sandbox_check");
            let mut outside = std::process::Command::new("/bin/sleep")
                .arg("20")
                .spawn()
                .expect("sleep starts");
            assert!(mark.require_on_this_process().is_err());
            assert!(mark.require_on(outside.id()).is_err());
            let ended = mark
                .end_processes(Duration::from_secs(2))
                .expect("the scan completes");
            assert!(
                ended.is_empty(),
                "a drawn mark that no sandbox carries: {ended:?}"
            );
            assert!(
                outside.try_wait().expect("sleep's status").is_none(),
                "a program outside the box still runs"
            );
            outside.kill().expect("sleep ends");
            outside.wait().expect("sleep is reaped");
            mark.require_on(outside.id())
                .expect("a program that is gone needs no mark");
        }

        /// **A program that enters another sandbox between the two questions carries no mark**, although
        /// its first answer came from outside every sandbox and its second from inside one.
        #[test]
        fn a_program_that_enters_another_sandbox_carries_no_mark() {
            let mark = RunMark::draw().expect("this macOS answers sandbox_check");
            let marked = Marked::by(&mark).expect("this macOS answers sandbox_check");
            for _ in 0..60 {
                let mut other = std::process::Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", "(version 1)(allow default)(deny mach-lookup)"])
                    .args(["/bin/sleep", "20"])
                    .spawn()
                    .expect("a program that enters a sandbox");
                let pid = other.id() as libc::pid_t;
                let mut taken = false;
                while !marked.refuses(pid, &marked.mark).expect("an answer") {
                    taken |= marked.marks(pid).expect("an answer");
                }
                other.kill().expect("the program ends");
                other.wait().expect("the program is reaped");
                assert!(!taken, "it was taken for a program of the run");
            }
        }

        /// **A program that leaves its own sandbox between the two questions carries no mark**, although
        /// its first answer came from inside that sandbox and its second from outside every one.
        #[test]
        fn a_program_that_leaves_its_sandbox_carries_no_mark() {
            use std::io::Write as _;
            use std::sync::Mutex;
            use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

            static LEAVING: AtomicI32 = AtomicI32::new(0);
            static ITS_INPUT: Mutex<Option<std::process::ChildStdin>> = Mutex::new(None);
            /// It answers for the program as its sandbox would: the first question from inside, each
            /// later one from outside, after the exec that leaves it.
            unsafe extern "C" fn check(pid: libc::pid_t, _: *const c_char, _: c_int) -> c_int {
                if pid != LEAVING.load(SeqCst) {
                    return 1;
                }
                let Some(mut input) = ITS_INPUT.lock().unwrap().take() else {
                    return 0;
                };
                input.write_all(b"go\n").expect("the shell reads");
                while program_name(pid) != "sleep" {
                    std::thread::sleep(Duration::from_millis(1));
                }
                1
            }

            let mut leaving = std::process::Command::new("/bin/sh")
                .args(["-c", "read go; exec /bin/sleep 20"])
                .stdin(std::process::Stdio::piped())
                .spawn()
                .expect("the shell starts");
            *ITS_INPUT.lock().unwrap() = leaving.stdin.take();
            LEAVING.store(leaving.id() as i32, SeqCst);
            let mut marked = Marked::by(&RunMark::draw().expect("a mark")).expect("an answer");
            // SAFETY: the caller's fourth argument is one that this function never reads.
            marked.check = unsafe {
                std::mem::transmute::<
                    unsafe extern "C" fn(libc::pid_t, *const c_char, c_int) -> c_int,
                    SandboxCheck,
                >(check)
            };
            let found = marked.each(&mut Seen::default(), |_| {});
            leaving.kill().expect("sleep ends");
            leaving.wait().expect("sleep is reaped");
            assert!(ITS_INPUT.lock().unwrap().is_none(), "nobody asked about it");
            let found: Vec<_> = found
                .expect("an answer")
                .iter()
                .map(|one| one.pid)
                .collect();
            assert!(!found.contains(&(leaving.id() as i32)), "{found:?}");
        }

        /// **A process that gives no answer fails the end of the run, and stops no look at the others**, so
        /// one odd process of the host keeps no program of the run alive.
        #[test]
        fn a_process_that_gives_no_answer_fails_the_run_after_every_look() {
            use std::sync::atomic::{AtomicI32, AtomicUsize, Ordering::SeqCst};

            static ODD: AtomicI32 = AtomicI32::new(0);
            static ASKED_AFTER_IT: AtomicUsize = AtomicUsize::new(0);
            /// It allows nothing, so no process carries the mark and the run ends none.
            unsafe extern "C" fn check(pid: libc::pid_t, _: *const c_char, _: c_int) -> c_int {
                if pid == ODD.load(SeqCst) {
                    ASKED_AFTER_IT.store(0, SeqCst);
                    -1
                } else {
                    ASKED_AFTER_IT.fetch_add(1, SeqCst);
                    1
                }
            }

            // The newest process, which macOS lists first.
            let mut odd = std::process::Command::new("/bin/sleep")
                .arg("20")
                .spawn()
                .expect("sleep starts");
            ODD.store(odd.id() as i32, SeqCst);
            let mark = RunMark::draw().expect("this macOS answers sandbox_check");
            let mut marked = Marked::by(&mark).expect("this macOS answers sandbox_check");
            // SAFETY: the caller's fourth argument is one that this function never reads.
            marked.check = unsafe {
                std::mem::transmute::<
                    unsafe extern "C" fn(libc::pid_t, *const c_char, c_int) -> c_int,
                    SandboxCheck,
                >(check)
            };
            let ended = marked.end(Duration::from_secs(2));
            odd.kill().expect("sleep ends");
            odd.wait().expect("sleep is reaped");
            let error = ended.expect_err("a process gave no answer").to_string();
            assert!(error.contains("answered -1"), "{error}");
            assert!(ASKED_AFTER_IT.load(SeqCst) > 0, "the look stopped there");
        }

        /// **Two runs draw two marks**, so the end of one run leaves the other's processes alone.
        #[test]
        fn each_draw_is_another_mark() {
            assert_ne!(RunMark::draw().unwrap(), RunMark::draw().unwrap());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_shape_of_a_drawn_mark_loads() {
        let digits = "0123456789abcdef0123456789abcdef";
        let drawn = format!("\"strands-box-{digits}\"");
        let mark: RunMark = serde_json::from_str(&drawn).expect("a drawn mark");
        assert_eq!(serde_json::to_string(&mark).unwrap(), drawn);
        assert_eq!(
            mark.seatbelt_filter(),
            format!("(global-name \"strands-box-{digits}\")")
        );
        for other in [
            String::new(),
            "com.apple.pasteboard.1".to_string(),
            "strands-box-".to_string(),
            format!("strands-box-{}", &digits[1..]),
            format!("strands-box-{}\")", &digits[2..]),
            format!("strands-box-{}", digits.to_uppercase()),
        ] {
            assert!(
                serde_json::from_value::<RunMark>(serde_json::Value::String(other.clone()))
                    .is_err(),
                "{other:?} must be refused"
            );
        }
    }
}
