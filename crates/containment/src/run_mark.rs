//! The mark that every sandbox of one macOS run carries, and the end of each process that carries it.
//!
//! | A process | The mark's name | The same name and `-not` | Carries the mark |
//! | --- | --- | --- | --- |
//! | in a sandbox of this run | allowed | refused | yes |
//! | in any other sandbox | refused | refused | no |
//! | in no sandbox, or in one that allows every name | allowed | allowed | no |

use serde::{Deserialize, Serialize};

/// The 128 bits in a Mach name that every sandbox of one run may look up and that no program serves.
///
/// A process inherits its sandbox, and no profile of Box lets it leave, so the name tells which run started a process
/// that left its process group. Linux ignores it: a box there ends with its process namespace.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RunMark([u64; 2]);

impl RunMark {
    /// The name; no `.` follows its prefix, so no `mach.lookup` prefix reaches it.
    pub(crate) fn name(self) -> String {
        let [first, second] = self.0;
        format!("strands-box-{first:016x}{second:016x}")
    }
}

#[cfg(target_os = "macos")]
mod ending {
    use std::collections::{BTreeMap, HashSet};
    use std::ffi::{CString, c_char, c_int, c_void};
    use std::time::{Duration, Instant};

    use super::RunMark;
    use crate::error::ContainmentError;

    /// `SANDBOX_FILTER_GLOBAL_NAME`: the argument after the filter type is a Mach service name.
    const GLOBAL_NAME: c_int = 2;

    /// `PROC_PIDUNIQIDENTIFIERINFO`: the flavor that answers an [`Identity`].
    const IDENTITY: c_int = 17;

    /// How many looks in a row find nothing before the run's processes count as ended: a process
    /// that forks and exits in a loop moves to a new PID between a listing and its check.
    const QUIET_LOOKS: u32 = 8;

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

    /// `proc_signal_with_audittoken` of `libproc.h`: 0, or the error number.
    type SignalByToken = unsafe extern "C" fn(*mut AuditToken, c_int) -> c_int;

    /// `audit_token_t` of `mach/message.h`, of which the signal reads the PID and the version.
    #[repr(C)]
    #[derive(Default)]
    struct AuditToken([u32; 8]);

    /// `struct proc_uniqidentifierinfo` of XNU's `sys/proc_info.h`: which program runs in which process.
    #[repr(C)]
    #[derive(Default, PartialEq)]
    struct Identity {
        executable: [u8; 16],
        /// The number of the process for the life of the host, larger than that of each one before it.
        process: u64,
        parent: u64,
        /// Another number after each exec.
        version: i32,
        parent_version: i32,
        reserved: [u64; 2],
    }

    /// The calls that ask another process's sandbox about one mark, and that end the process.
    struct Marked {
        check: SandboxCheck,
        signal: SignalByToken,
        filter: c_int,
        mark: CString,
        other: CString,
    }

    impl Marked {
        /// Look the calls up by name: Apple documents none of them, so a macOS without one is refused here
        /// and not by the loader.
        fn by(mark: RunMark) -> Result<Self, ContainmentError> {
            let find = |symbol: &std::ffi::CStr| {
                // SAFETY: `symbol` is NUL terminated, and `RTLD_DEFAULT` searches the loaded images.
                let found = unsafe { libc::dlsym(libc::RTLD_DEFAULT, symbol.as_ptr()) };
                (!found.is_null()).then_some(found).ok_or_else(|| {
                    refused(format!(
                        "box can't start on this macOS: it has no {symbol:?}, which box needs to \
                             find the programs of a run"
                    ))
                })
            };
            let check = find(c"sandbox_check")?;
            let signal = find(c"proc_signal_with_audittoken")?;
            let quiet = find(c"SANDBOX_CHECK_NO_REPORT")?.cast::<c_int>();
            let name = |ending| CString::new(mark.name() + ending).expect("a name with no NUL");
            Ok(Self {
                // SAFETY: libsystem_sandbox exports the function with this signature.
                check: unsafe { std::mem::transmute::<*mut c_void, SandboxCheck>(check) },
                // SAFETY: libproc exports the function with this signature.
                signal: unsafe { std::mem::transmute::<*mut c_void, SignalByToken>(signal) },
                // SAFETY: the symbol is a constant `int` of the same library.
                filter: GLOBAL_NAME | unsafe { *quiet },
                mark: name(""),
                other: name("-not"),
            })
        }

        /// Whether the sandbox of process `pid` carries the mark.
        ///
        /// It asks for the other name before the mark and after it, because a program can enter or leave
        /// another sandbox between two questions: a spawn changes the sandbox first and the version after.
        fn marks(&self, pid: libc::pid_t) -> Result<bool, ContainmentError> {
            Ok(self.refuses(pid, &self.other)?
                && !self.refuses(pid, &self.mark)?
                && self.refuses(pid, &self.other)?)
        }

        /// Send `SIGKILL` to the program of process `pid` with this `version`, and answer whether it got it:
        /// neither a reused PID nor a program that an exec started since its check does.
        fn kill(&self, pid: libc::pid_t, version: i32) -> bool {
            let mut token = AuditToken::default();
            token.0[5] = pid.cast_unsigned();
            token.0[7] = version.cast_unsigned();
            // SAFETY: the call reads one token, which lives through it.
            unsafe { (self.signal)(&raw mut token, libc::SIGKILL) == 0 }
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
                    "box could not ask macOS whether process {pid} belongs to this run, and got {answer}"
                ))),
            }
        }

        /// [`RunMark::end_processes`].
        fn end(&self, limit: Duration) -> Result<BTreeMap<String, usize>, ContainmentError> {
            // The caller is in no sandbox. A check that finds the mark here would find it on every
            // program of the operator's too, so it ends nothing.
            let this = std::process::id() as libc::pid_t;
            if self.marks(this)? {
                return Err(refused(
                    "box can't tell this run's programs from your other ones, so it stopped none. \
                     Some may still be running"
                        .to_string(),
                ));
            }
            // The box drew the mark, so nothing older is of the run; 0 asks about each process.
            let own = identity(this).map_or(0, |own| own.process);
            // The processes that are not of the run, so that a later look takes microseconds and a process
            // that forks in a loop cannot outrun it.
            let mut others = HashSet::new();
            // The first failure to get an answer about a process, which stops no look.
            let mut unanswered = None;
            // By the unique number, because the next look can still see one on its way out.
            let mut ended = HashSet::new();
            let mut names = BTreeMap::new();
            let started = Instant::now();
            let mut quiet = 0;
            while quiet < QUIET_LOOKS {
                // Only a process that stays outlived its run.
                let settled = started.elapsed() >= SETTLE;
                let mut left = Vec::new();
                for pid in processes()? {
                    if others.contains(&pid) {
                        continue;
                    }
                    let Some(asked) = identity(pid) else {
                        continue;
                    };
                    if asked.process < own {
                        others.insert(pid);
                        continue;
                    }
                    match self.marks(pid) {
                        Ok(true) => {
                            // No name is read of a process outside the run.
                            let program = program_name(pid);
                            if settled
                                && self.kill(pid, asked.version)
                                && ended.insert(asked.process)
                            {
                                *names.entry(program.clone()).or_default() += 1;
                            }
                            left.push((pid, program));
                        }
                        // a program that took the PID since gets its own look
                        answer if identity(pid) == Some(asked) => {
                            unanswered = unanswered.or(answer.err());
                            others.insert(pid);
                        }
                        _ => {}
                    }
                }
                if left.is_empty() {
                    // A PID that another process gave up since its check may name one of this run's.
                    if quiet == 0 {
                        others.clear();
                    }
                    quiet += 1;
                    continue;
                }
                quiet = 0;
                if !settled {
                    std::thread::sleep(SETTLE_STEP);
                } else if started.elapsed() > SETTLE + limit {
                    return Err(refused(format!(
                        "box could not stop every program that this run started. Still running: {}",
                        listed(&left)
                    )));
                }
            }
            unanswered.map_or(Ok(names), Err)
        }
    }

    impl RunMark {
        /// Draw the mark of one run, or refuse on a macOS that cannot tell whose sandbox a process is in.
        pub fn draw() -> Result<Self, ContainmentError> {
            let mut bits = [0; 2];
            // SAFETY: `bits` is writable for its whole size, below the call's limit of 256.
            if unsafe { libc::getentropy(bits.as_mut_ptr().cast(), size_of_val(&bits)) } != 0 {
                return Err(failed("box could not draw a random name for this run"));
            }
            let mark = Self(bits);
            Marked::by(mark)?;
            // Without it each look would pass over every process.
            if identity(std::process::id() as libc::pid_t).is_none() {
                return Err(refused(
                    "box can't start on this macOS: it does not say which program a process runs"
                        .to_string(),
                ));
            }
            Ok(mark)
        }

        /// Refuse a sandbox of this process that does not carry the mark, whose descendants a run could
        /// then not find.
        pub(crate) fn require_on_this_process(self) -> Result<(), ContainmentError> {
            let this = std::process::id() as libc::pid_t;
            if Marked::by(self)?.marks(this)? {
                Ok(())
            } else {
                Err(refused(
                    "this sandbox does not carry the run's mark, so box could not stop its programs \
                     when the run ends"
                        .to_string(),
                ))
            }
        }

        /// Refuse a process `pid` of the run on which the caller, from outside, does not find the mark; a
        /// process that is gone passes.
        pub fn require_on(self, pid: u32) -> Result<(), ContainmentError> {
            let pid = pid as libc::pid_t;
            // not the version: the helper becomes the agent by an exec meanwhile
            let process = || identity(pid).map(|asked| asked.process);
            let before = process();
            let marks = Marked::by(self)?.marks(pid);
            if before.is_none() || process() != before || marks? {
                Ok(())
            } else {
                Err(refused(
                    "box stopped this run right after its start: it can't tell which programs belong \
                     to the run, so it could not stop them at the end"
                        .to_string(),
                ))
            }
        }

        /// End every process whose sandbox carries the mark that this process drew, wherever it moved, and
        /// answer how many of each program name were ended; an error once `limit` passed and one still ran.
        pub fn end_processes(
            self,
            limit: Duration,
        ) -> Result<BTreeMap<String, usize>, ContainmentError> {
            Marked::by(self)?.end(limit)
        }
    }

    /// The first of `processes`, each with its name, quoted because the workload chose it, and its PID.
    fn listed(processes: &[(libc::pid_t, String)]) -> String {
        let mut text: Vec<String> = processes
            .iter()
            .take(LISTED)
            .map(|(pid, program)| format!("{program:?} (PID {pid})"))
            .collect();
        if processes.len() > LISTED {
            text.push(format!("and {} more", processes.len() - LISTED));
        }
        text.join(", ")
    }

    /// The PID of every process of this host.
    fn processes() -> Result<Vec<libc::pid_t>, ContainmentError> {
        let mut pids: Vec<libc::pid_t> = vec![0; 4096];
        loop {
            // SAFETY: the buffer is writable for the length given in bytes.
            let listed = unsafe {
                libc::proc_listallpids(
                    pids.as_mut_ptr().cast(),
                    size_of_val(pids.as_slice()) as c_int,
                )
            };
            if listed <= 0 {
                return Err(failed(
                    "box could not list this Mac's processes, so programs of this run may still be running",
                ));
            }
            // A full buffer may have left some out.
            if (listed as usize) < pids.len() {
                pids.truncate(listed as usize);
                pids.retain(|pid| *pid > 0);
                return Ok(pids);
            }
            pids.resize(pids.len() * 2, 0);
        }
    }

    /// The identity of process `pid`, or `None` when it is gone.
    fn identity(pid: libc::pid_t) -> Option<Identity> {
        let mut answer = Identity::default();
        let size = size_of::<Identity>() as c_int;
        // SAFETY: `answer` is writable for `size` bytes, the size this flavor writes.
        let written =
            unsafe { libc::proc_pidinfo(pid, IDENTITY, 0, (&raw mut answer).cast(), size) };
        (written == size).then_some(answer)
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

    /// The error `what`, with the reason of the last system call.
    fn failed(what: &str) -> ContainmentError {
        refused(format!("{what}: {}", std::io::Error::last_os_error()))
    }

    fn refused(reason: String) -> ContainmentError {
        ContainmentError::RunPrograms { reason }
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

        type FakeCheck = unsafe extern "C" fn(libc::pid_t, *const c_char, c_int) -> c_int;

        /// A drawn mark that asks `check` in place of macOS.
        fn answered_by(check: FakeCheck) -> Marked {
            let mark = RunMark::draw().expect("this macOS answers sandbox_check");
            let mut marked = Marked::by(mark).expect("this macOS answers sandbox_check");
            // SAFETY: the caller's fourth argument is one that `check` never reads.
            marked.check = unsafe { std::mem::transmute::<FakeCheck, SandboxCheck>(check) };
            marked
        }

        /// **A program that enters another sandbox between the two questions carries no mark**, although
        /// its first answer came from outside every sandbox and its second from inside one.
        #[test]
        fn a_program_that_enters_another_sandbox_carries_no_mark() {
            let mark = RunMark::draw().expect("this macOS answers sandbox_check");
            let marked = Marked::by(mark).expect("this macOS answers sandbox_check");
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

        /// **A program that leaves another sandbox between the questions carries no mark**, also while macOS
        /// still gives it the version from before.
        #[test]
        fn a_program_that_leaves_its_sandbox_carries_no_mark() {
            use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

            static ASKED: AtomicU32 = AtomicU32::new(0);
            /// The first answer comes from inside that sandbox, each later one from outside of every one.
            unsafe extern "C" fn check(_: libc::pid_t, _: *const c_char, _: c_int) -> c_int {
                (ASKED.fetch_add(1, SeqCst) == 0).into()
            }
            assert!(!answered_by(check).marks(1).expect("an answer"));
        }

        /// **A process that ends between the questions is no failure**, although macOS gives no answer about it.
        #[test]
        fn a_process_that_ends_between_the_questions_is_no_failure() {
            use std::sync::atomic::{AtomicI32, Ordering::SeqCst};

            static ENDING: AtomicI32 = AtomicI32::new(0);
            unsafe extern "C" fn check(pid: libc::pid_t, _: *const c_char, _: c_int) -> c_int {
                // once, because another program can have the PID after that
                if ENDING.compare_exchange(pid, 0, SeqCst, SeqCst).is_err() {
                    return 1;
                }
                // SAFETY: the process is a child of this test, and no status is asked for.
                unsafe {
                    libc::kill(pid, libc::SIGKILL);
                    libc::waitpid(pid, std::ptr::null_mut(), 0);
                }
                -1
            }
            let mut ending = std::process::Command::new("/bin/sleep")
                .arg("20")
                .spawn()
                .expect("sleep starts");
            ENDING.store(ending.id() as libc::pid_t, SeqCst);
            let ended = answered_by(check).end(Duration::ZERO);
            let _ = ending.wait(); // the check reaped it
            assert!(ended.expect("nothing is of the run").is_empty());
        }

        /// **A PID that passes to a program of the run after its first look is asked about again**, also
        /// when the box had nothing to end until then.
        #[test]
        fn a_pid_that_passes_to_the_run_after_its_first_look_is_asked_again() {
            use std::sync::atomic::{AtomicI32, AtomicU32, Ordering::SeqCst};

            static PASSED_ON: AtomicI32 = AtomicI32::new(0);
            static ASKED: AtomicU32 = AtomicU32::new(0);
            /// Outside every sandbox at the first question, and with the mark at each later three.
            unsafe extern "C" fn check(pid: libc::pid_t, _: *const c_char, _: c_int) -> c_int {
                if pid != PASSED_ON.load(SeqCst) {
                    return 1;
                }
                match ASKED.fetch_add(1, SeqCst) {
                    0 => 0,
                    asked => (asked % 3 != 2).into(),
                }
            }
            let mut program = std::process::Command::new("/bin/sleep")
                .arg("20")
                .spawn()
                .expect("sleep starts");
            PASSED_ON.store(program.id() as i32, SeqCst);
            let ended = answered_by(check).end(Duration::from_secs(2));
            let _ = program.kill();
            program.wait().expect("sleep is reaped");
            assert_eq!(
                ended.expect("the run ends"),
                BTreeMap::from([("sleep".to_string(), 1)])
            );
        }

        /// **A program that was there before the box is never ended**, whatever macOS answers about it.
        #[test]
        fn a_program_from_before_the_box_is_never_ended() {
            use std::sync::atomic::{AtomicU32, Ordering::SeqCst};

            static ASKED: AtomicU32 = AtomicU32::new(0);
            /// The parent of this test carries the mark, and no other process does.
            unsafe extern "C" fn check(pid: libc::pid_t, _: *const c_char, _: c_int) -> c_int {
                let parent = std::os::unix::process::parent_id() as libc::pid_t;
                (pid != parent || ASKED.fetch_add(1, SeqCst) % 3 != 1).into()
            }
            /// Reaches nothing, because the parent is a real program.
            unsafe extern "C" fn signal(_: *mut AuditToken, _: c_int) -> c_int {
                0
            }
            let mut marked = answered_by(check);
            marked.signal = signal;
            marked.end(Duration::ZERO).expect("nothing is of the run");
        }

        /// **The kill reaches the program that was asked about and no other**: with the version from before
        /// an exec, as with a reused PID, nothing gets it.
        #[test]
        fn a_kill_with_another_version_reaches_nothing() {
            let marked = Marked::by(RunMark::draw().unwrap()).unwrap();
            let mut program = std::process::Command::new("/bin/sleep")
                .arg("20")
                .spawn()
                .expect("sleep starts");
            let pid = program.id() as libc::pid_t;
            let version = identity(pid).expect("it runs").version;
            assert!(
                !marked.kill(pid, version - 1),
                "another version gets no signal"
            );
            assert!(program.try_wait().expect("its status").is_none());
            assert!(marked.kill(pid, version), "the program gets it");
            program.wait().expect("sleep is reaped");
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
            let ended = answered_by(check).end(Duration::from_secs(2));
            odd.kill().expect("sleep ends");
            odd.wait().expect("sleep is reaped");
            let error = ended.expect_err("a process gave no answer").to_string();
            assert!(error.contains("and got -1"), "{error}");
            assert!(ASKED_AFTER_IT.load(SeqCst) > 0, "the look stopped there");
        }

        /// **Two runs draw two marks**, so the end of one run leaves the other's processes alone.
        #[test]
        fn each_draw_is_another_mark() {
            assert_ne!(RunMark::draw().unwrap(), RunMark::draw().unwrap());
        }
    }
}
