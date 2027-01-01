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
    use std::ffi::{CStr, CString, c_char, c_int, c_void};
    use std::time::{Duration, Instant};

    use super::RunMark;
    use crate::error::ContainmentError;

    /// `SANDBOX_FILTER_GLOBAL_NAME`: the argument after the filter type is a Mach service name.
    const GLOBAL_NAME: c_int = 2;

    /// `PROC_PIDUNIQIDENTIFIERINFO`: the flavor that answers an [`Identity`].
    const IDENTITY: c_int = 17;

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

    /// What [`SandboxCheck`] answers about the lookup of a name by a process.
    type Ask = dyn Fn(libc::pid_t, &CStr) -> c_int;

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

    /// The calls about one mark, in whose place a test gives answers of its own.
    struct Marked {
        ask: Box<Ask>,
        /// Send `SIGKILL` to the program of a process with this [`Identity::version`], and answer whether it
        /// got it: neither a reused PID nor a program that an exec started since does.
        kill: Box<dyn Fn(libc::pid_t, i32) -> bool>,
        mark: CString,
        other: CString,
    }

    impl Marked {
        /// Look the calls up by name: Apple documents none of them, so a macOS without one is refused here
        /// and not by the loader.
        fn by(mark: RunMark) -> Result<Self, ContainmentError> {
            let find = |symbol: &CStr| {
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
            // SAFETY: libsystem_sandbox exports the function with this signature.
            let check = unsafe { std::mem::transmute::<*mut c_void, SandboxCheck>(check) };
            let quiet = find(c"SANDBOX_CHECK_NO_REPORT")?.cast::<c_int>();
            // SAFETY: the symbol is a constant `int` of the same library.
            let filter = GLOBAL_NAME | unsafe { *quiet };
            let signal = find(c"proc_signal_with_audittoken")?;
            // SAFETY: libproc exports the function with this signature.
            let signal = unsafe { std::mem::transmute::<*mut c_void, SignalByToken>(signal) };
            let name = |ending| CString::new(mark.name() + ending).expect("a name with no NUL");
            Ok(Self {
                ask: Box::new(move |pid, name| {
                    // SAFETY: both strings are NUL terminated and live through the call, and the filter
                    // type takes one string.
                    unsafe { check(pid, c"mach-lookup".as_ptr(), filter, name.as_ptr()) }
                }),
                kill: Box::new(move |pid, version| {
                    let mut token = AuditToken::default();
                    token.0[5] = pid.cast_unsigned();
                    token.0[7] = version.cast_unsigned();
                    // SAFETY: the call reads one token, which lives through it.
                    unsafe { signal(&raw mut token, libc::SIGKILL) == 0 }
                }),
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

        /// Whether the sandbox of process `pid` refuses a lookup of `name`.
        fn refuses(&self, pid: libc::pid_t, name: &CString) -> Result<bool, ContainmentError> {
            match (self.ask)(pid, name) {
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
            while quiet < QUIET_PASSES {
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
                                && (self.kill)(pid, asked.version)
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
        // One more than macOS has PIDs, so that none is left out.
        let mut pids: Vec<libc::pid_t> = vec![0; 100_000];
        let size = size_of_val(pids.as_slice()) as c_int;
        // SAFETY: the buffer is writable for `size` bytes.
        let listed = unsafe { libc::proc_listallpids(pids.as_mut_ptr().cast(), size) };
        if listed <= 0 {
            return Err(failed(
                "box could not list this Mac's processes, so programs of this run may still be running",
            ));
        }
        pids.truncate(listed as usize);
        pids.retain(|pid| *pid > 0);
        Ok(pids)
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
        use std::cell::Cell;
        use std::process::{Child, Command, Stdio};
        use std::rc::Rc;

        use super::*;

        /// The calls of this macOS, about a mark that no sandbox carries.
        fn unused_mark() -> Marked {
            Marked::by(RunMark::draw().expect("a mark")).expect("the calls of this macOS")
        }

        /// [`unused_mark`], with `ask` in place of `sandbox_check`.
        fn answered_by(ask: impl Fn(libc::pid_t, &CStr) -> c_int + 'static) -> Marked {
            Marked {
                ask: Box::new(ask),
                ..unused_mark()
            }
        }

        /// What `sandbox_check` answers about the lookup of `name` in a sandbox that carries the mark.
        fn inside(name: &CStr) -> c_int {
            name.to_bytes().ends_with(b"-not").into()
        }

        /// A program in no sandbox, and its PID.
        fn outside() -> (Child, libc::pid_t) {
            let program = Command::new("/bin/sleep").arg("20").spawn();
            let program = program.expect("sleep starts");
            let pid = program.id() as libc::pid_t;
            (program, pid)
        }

        fn end(mut program: Child) {
            let _ = program.kill();
            program.wait().expect("the program is reaped");
        }

        /// **A process outside every sandbox does not carry a mark**, because it may look up any name:
        /// the check refuses it as its own sandbox, and the end of the run leaves it alone.
        #[test]
        fn a_process_in_no_sandbox_carries_no_mark() {
            let mark = RunMark::draw().expect("this macOS answers sandbox_check");
            let (mut program, pid) = outside();
            assert!(mark.require_on_this_process().is_err());
            assert!(mark.require_on(pid as u32).is_err());
            let ended = mark.end_processes(Duration::from_secs(2));
            assert!(ended.expect("the look completes").is_empty());
            let status = program.try_wait().expect("sleep's status");
            assert!(status.is_none(), "a program outside the box still runs");
            end(program);
            mark.require_on(pid as u32)
                .expect("a program that is gone needs no mark");
        }

        /// **A program that enters another sandbox between the two questions carries no mark**, although
        /// its first answer came from outside every sandbox and its second from inside one.
        #[test]
        fn a_program_that_enters_another_sandbox_carries_no_mark() {
            let marked = unused_mark();
            for _ in 0..60 {
                let other = Command::new("/usr/bin/sandbox-exec")
                    .args(["-p", "(version 1)(allow default)(deny mach-lookup)"])
                    .args(["/bin/sleep", "20"])
                    .spawn()
                    .expect("a program that enters a sandbox");
                let pid = other.id() as libc::pid_t;
                let mut taken = false;
                while !marked.refuses(pid, &marked.mark).expect("an answer") {
                    taken |= marked.marks(pid).expect("an answer");
                }
                end(other);
                assert!(!taken, "it was taken for a program of the run");
            }
        }

        /// **A program that leaves another sandbox between the questions carries no mark**, also while macOS
        /// still gives it the version from before.
        #[test]
        fn a_program_that_leaves_its_sandbox_carries_no_mark() {
            let left = Cell::new(false);
            let marked = answered_by(move |_, _| (!left.replace(true)).into());
            assert!(!marked.marks(1).expect("an answer"));
        }

        /// **A process that ends between the questions is no failure**, although macOS gives no answer about
        /// it.
        #[test]
        fn a_process_that_ends_between_the_questions_is_no_failure() {
            let (program, ending) = outside();
            let program = Cell::new(Some(program));
            let marked = answered_by(move |pid, _| {
                if pid == ending
                    && let Some(program) = program.take()
                {
                    end(program);
                    return -1;
                }
                1
            });
            let ended = marked.end(Duration::ZERO);
            assert!(ended.expect("nothing is of the run").is_empty());
        }

        /// **A PID that passes to a program of the run is asked about again**, also when the box had nothing to
        /// end until then: after the box set it aside, and while the box still asks about the program before.
        #[test]
        fn a_pid_that_passes_to_the_run_is_asked_again() {
            let mut program = Command::new("/bin/bash")
                .args(["-c", "read line; exec /bin/sleep 20"])
                .stdin(Stdio::piped())
                .spawn()
                .expect("a shell");
            let (waits, passed_on) = (Cell::new(program.stdin.take()), program.id());
            let passed_on = passed_on as libc::pid_t;
            let asked = Cell::new(0);
            let ended = answered_by(move |pid, name| {
                if pid != passed_on {
                    return 1;
                }
                asked.set(asked.get() + 1);
                match asked.get() {
                    1 => 0,
                    2 => {
                        // An exec stands in for the next program with this PID.
                        let before = identity(pid);
                        drop(waits.take());
                        while identity(pid) == before {
                            std::thread::yield_now();
                        }
                        0
                    }
                    _ => inside(name),
                }
            })
            .end(Duration::from_secs(2));
            end(program);
            assert_eq!(
                ended.expect("the run ends"),
                BTreeMap::from([("sleep".to_string(), 1)])
            );
        }

        /// **A program that was there before the box is never ended**, whatever macOS answers about it.
        #[test]
        fn a_program_from_before_the_box_is_never_ended() {
            let parent = std::os::unix::process::parent_id() as libc::pid_t;
            let mut marked = answered_by(
                move |pid, name| {
                    if pid == parent { inside(name) } else { 1 }
                },
            );
            // Reaches nothing, because the parent is a real program.
            marked.kill = Box::new(|_, _| true);
            marked.end(Duration::ZERO).expect("nothing is of the run");
        }

        /// **A box that finds the mark on itself ends nothing**: a check that matches the box could match every
        /// program of the operator.
        #[test]
        fn a_box_that_finds_the_mark_on_itself_ends_nothing() {
            let mut marked = answered_by(|_, name| inside(name));
            marked.kill = Box::new(|pid, _| panic!("{pid} got the signal"));
            let error = marked.end(Duration::ZERO).expect_err("no answer is sure");
            assert!(error.to_string().contains("so it stopped none"), "{error}");
        }

        /// **The kill reaches the program that was asked about and no other**: with the version from before
        /// an exec, as with a reused PID, nothing gets it.
        #[test]
        fn a_kill_with_another_version_reaches_nothing() {
            let kill = unused_mark().kill;
            let (mut program, pid) = outside();
            let version = identity(pid).expect("it runs").version;
            assert!(!kill(pid, version - 1), "another version gets no signal");
            assert!(program.try_wait().expect("its status").is_none());
            assert!(kill(pid, version), "the program gets it");
            program.wait().expect("sleep is reaped");
        }

        /// **A process that gives no answer fails the end of the run, and stops no look at the others**, so
        /// one odd process of the host keeps no program of the run alive.
        #[test]
        fn a_process_that_gives_no_answer_fails_the_run_after_every_look() {
            // The newest process, which macOS lists first.
            let (program, odd) = outside();
            let asked_after_it = Rc::new(Cell::new(false));
            let asked = Rc::clone(&asked_after_it);
            let ended = answered_by(move |pid, _| {
                asked.set(pid != odd);
                if pid == odd { -1 } else { 1 }
            })
            .end(Duration::from_secs(2));
            end(program);
            let error = ended.expect_err("a process gave no answer").to_string();
            assert!(error.contains("and got -1"), "{error}");
            assert!(asked_after_it.get(), "the look stopped there");
        }

        /// **Two runs draw two marks**, so the end of one run leaves the other's processes alone.
        #[test]
        fn each_draw_is_another_mark() {
            assert_ne!(RunMark::draw().unwrap(), RunMark::draw().unwrap());
        }
    }
}
