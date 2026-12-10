//! PROTOTYPE: `exec-helper sandbox`, the agent's exec allowlist, applied by root right before the
//! agent starts.
//!
//! The libkrunfw guest kernel (6.12, libkrunfw 5.6.2) has no Landlock (`landlock_create_ruleset`
//! returns ENOSYS), so the allowlist is a private mount namespace instead:
//!
//! | Step | Effect |
//! |---|---|
//! | every mount remounted `noexec` | `execve` of any file there fails EACCES, and `mmap(PROT_EXEC)` of it fails EPERM, so `ld.so /usr/bin/git` fails too |
//! | each allowlisted file, its ELF interpreter and its libraries bind-mounted onto itself without `noexec` | only those files are exec-capable |
//! | `user.max_user_namespaces=0`, `vm.memfd_noexec=2` | no user namespace to mount an exec-capable tmpfs in; no executable memfd |
//! | `setgroups`/`setgid`/`setuid`, `no_new_privs` | the agent holds no capability, so it can't mount or remount |
//! | seccomp | `socket(AF_VSOCK)` fails EACCES and `io_uring_setup` EPERM (a ring could open a socket past the filter) |
//! | `--net-broker PATH` | the seccomp filter is the network broker's instead (see `netbroker.rs`), and its listener goes to the broker at PATH before PROGRAM runs |

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::Command;

const CLONE_NEWNS: i32 = 0x0002_0000;
const MS_RDONLY: u64 = 1;
const MS_NOSUID: u64 = 2;
const MS_NODEV: u64 = 4;
const MS_NOEXEC: u64 = 8;
const MS_REMOUNT: u64 = 32;
const MS_BIND: u64 = 4096;
const MS_REC: u64 = 16384;
const MS_PRIVATE: u64 = 1 << 18;
const PR_SET_NO_NEW_PRIVS: i32 = 38;
const PR_SET_SECCOMP: i32 = 22;
const SECCOMP_MODE_FILTER: u64 = 2;

unsafe extern "C" {
    fn unshare(flags: i32) -> i32;
    fn mount(
        source: *const std::ffi::c_char,
        target: *const std::ffi::c_char,
        kind: *const std::ffi::c_char,
        flags: u64,
        data: *const u8,
    ) -> i32;
    fn prctl(option: i32, arg2: u64, arg3: u64, arg4: u64, arg5: u64) -> i32;
    fn setgroups(size: usize, list: *const u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
}

fn fail(message: impl std::fmt::Display) -> ! {
    eprintln!("exec-helper sandbox: {message}");
    std::process::exit(126)
}

fn c(path: &Path) -> CString {
    CString::new(path.as_os_str().as_encoded_bytes()).expect("a path without NUL")
}

/// The mount points in `/proc/self/mountinfo` text, with their per-mount flags.
pub fn mount_points(mountinfo: &str) -> Vec<(PathBuf, u64)> {
    mountinfo
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split(' ').collect();
            let point = unescape(fields.get(4)?);
            let mut flags = 0;
            for option in fields.get(5)?.split(',') {
                flags |= match option {
                    "ro" => MS_RDONLY,
                    "nosuid" => MS_NOSUID,
                    "nodev" => MS_NODEV,
                    "noexec" => MS_NOEXEC,
                    _ => 0,
                };
            }
            Some((PathBuf::from(point), flags))
        })
        .collect()
}

/// A mountinfo field with its `\ooo` escapes decoded.
fn unescape(field: &str) -> String {
    let bytes = field.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'\\'
            && index + 3 < bytes.len()
            && let Ok(digits) = std::str::from_utf8(&bytes[index + 1..index + 4])
            && let Ok(value) = u8::from_str_radix(digits, 8)
        {
            out.push(value);
            index += 4;
            continue;
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The ELF interpreter and shared libraries `program` loads, resolved to canonical paths.
pub fn elf_closure(program: &Path) -> io::Result<Vec<PathBuf>> {
    let mut found: Vec<PathBuf> = Vec::new();
    let mut queue = vec![program.to_path_buf()];
    while let Some(next) = queue.pop() {
        let Some(elf) = read_elf(&next)? else {
            continue;
        };
        let origin = next.parent().map(Path::to_path_buf).unwrap_or_default();
        let mut wanted: Vec<PathBuf> = elf.interpreter.into_iter().map(PathBuf::from).collect();
        let mut dirs: Vec<PathBuf> = elf
            .search
            .iter()
            .flat_map(|list| list.split(':'))
            .filter(|dir| !dir.is_empty())
            .map(|dir| PathBuf::from(dir.replace("$ORIGIN", &origin.to_string_lossy())))
            .collect();
        dirs.extend(
            [
                "/lib64",
                "/usr/lib64",
                "/lib/aarch64-linux-gnu",
                "/usr/lib/aarch64-linux-gnu",
                "/lib",
                "/usr/lib",
            ]
            .map(PathBuf::from),
        );
        for needed in &elf.needed {
            match dirs
                .iter()
                .map(|dir| dir.join(needed))
                .find(|p| p.is_file())
            {
                Some(path) => wanted.push(path),
                None => eprintln!(
                    "exec-helper sandbox: {} needs {needed}, not found",
                    next.display()
                ),
            }
        }
        for path in wanted {
            let path = std::fs::canonicalize(&path)?;
            if !found.contains(&path) {
                found.push(path.clone());
                queue.push(path);
            }
        }
    }
    Ok(found)
}

struct Elf {
    interpreter: Option<String>,
    needed: Vec<String>,
    search: Vec<String>,
}

/// The dynamic-linking facts of a 64-bit little-endian ELF file, or `None` for another file. It
/// reads only the headers, the interpreter, the dynamic section and the string table.
fn read_elf(path: &Path) -> io::Result<Option<Elf>> {
    use std::os::unix::fs::FileExt as _;
    let file = File::open(path)?;
    let size = file.metadata()?.len() as usize;
    let read = |offset: usize, length: usize| -> io::Result<Vec<u8>> {
        if offset.checked_add(length).is_none_or(|end| end > size) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ELF range past the end",
            ));
        }
        let mut bytes = vec![0_u8; length];
        file.read_exact_at(&mut bytes, offset as u64)?;
        Ok(bytes)
    };
    if size < 64 {
        return Ok(None);
    }
    let header = read(0, 64)?;
    if &header[..4] != b"\x7fELF" || header[4] != 2 || header[5] != 1 {
        return Ok(None);
    }
    let u16_at =
        |b: &[u8], at: usize| u16::from_le_bytes(b[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |b: &[u8], at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let u64_at =
        |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap()) as usize;
    let (phoff, phentsize, phnum) = (
        u64_at(&header, 0x20),
        u16_at(&header, 0x36),
        u16_at(&header, 0x38),
    );
    if phentsize < 56 {
        return Ok(None);
    }
    let table = read(phoff, phentsize * phnum)?;
    let mut interpreter = None;
    let mut dynamic = None;
    let mut loads = Vec::new();
    for index in 0..phnum {
        let at = index * phentsize;
        let (kind, offset, vaddr, filesz) = (
            u32_at(&table, at),
            u64_at(&table, at + 8),
            u64_at(&table, at + 16),
            u64_at(&table, at + 32),
        );
        match kind {
            1 => loads.push((vaddr, offset, filesz)),
            2 => dynamic = Some((offset, filesz)),
            3 => {
                let raw = read(offset, filesz)?;
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                interpreter = Some(String::from_utf8_lossy(&raw[..end]).into_owned());
            }
            _ => {}
        }
    }
    let mut needed = Vec::new();
    let mut search = Vec::new();
    if let Some((offset, length)) = dynamic {
        let section = read(offset, length)?;
        let entries: Vec<(usize, usize)> = (0..length / 16)
            .map(|index| {
                (
                    u64_at(&section, index * 16),
                    u64_at(&section, index * 16 + 8),
                )
            })
            .take_while(|(tag, _)| *tag != 0)
            .collect();
        let strtab = entries.iter().find(|(tag, _)| *tag == 5).map(|(_, v)| *v);
        let strsz = entries.iter().find(|(tag, _)| *tag == 10).map(|(_, v)| *v);
        let strtab = strtab.and_then(|vaddr| {
            loads
                .iter()
                .find(|(start, _, size)| vaddr >= *start && vaddr < start + size)
                .map(|(start, offset, _)| vaddr - start + offset)
        });
        if let (Some(strtab), Some(strsz)) = (strtab, strsz) {
            let strings = read(strtab, strsz)?;
            let string = |at: usize| {
                let raw = strings.get(at..).unwrap_or_default();
                let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
                String::from_utf8_lossy(&raw[..end]).into_owned()
            };
            for (tag, value) in &entries {
                match tag {
                    1 => needed.push(string(*value)),
                    15 | 29 => search.push(string(*value)),
                    _ => {}
                }
            }
        }
    }
    Ok(Some(Elf {
        interpreter,
        needed,
        search,
    }))
}

fn mount_call(source: &Path, target: &Path, flags: u64) -> io::Result<()> {
    let (source, target) = (c(source), c(target));
    // SAFETY: NUL-terminated paths; no filesystem type or data for a bind or a remount.
    let status = unsafe {
        mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            flags,
            std::ptr::null(),
        )
    };
    if status == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[repr(C)]
struct SockFilter {
    code: u16,
    jt: u8,
    jf: u8,
    k: u32,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

/// The seccomp program: arm64 only; `socket(AF_VSOCK, ..)` fails EACCES; `io_uring_setup` EPERM.
fn seccomp_program() -> Vec<SockFilter> {
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const RET_K: u16 = 0x06;
    const ALLOW: u32 = 0x7fff_0000;
    const KILL_PROCESS: u32 = 0x8000_0000;
    const ERRNO: u32 = 0x0005_0000;
    const AUDIT_ARCH_AARCH64: u32 = 0xC000_00B7;
    const NR_SOCKET: u32 = 198;
    const NR_IO_URING_SETUP: u32 = 425;
    let op = |code, jt, jf, k| SockFilter { code, jt, jf, k };
    vec![
        op(LD_W_ABS, 0, 0, 4),
        op(JEQ_K, 1, 0, AUDIT_ARCH_AARCH64),
        op(RET_K, 0, 0, KILL_PROCESS),
        op(LD_W_ABS, 0, 0, 0),
        op(JEQ_K, 0, 4, NR_SOCKET),
        // The domain is an int: the low word of args[0] (little-endian) is what the kernel reads.
        op(LD_W_ABS, 0, 0, 16),
        op(JEQ_K, 0, 1, 40),
        op(RET_K, 0, 0, ERRNO | 13),
        op(RET_K, 0, 0, ALLOW),
        op(JEQ_K, 0, 1, NR_IO_URING_SETUP),
        op(RET_K, 0, 0, ERRNO | 1),
        op(RET_K, 0, 0, ALLOW),
    ]
}

/// `sandbox [--quiet] [--net-broker PATH] [--exec PATH]... -- UID GID PROGRAM ARGS...`: apply the
/// allowlist and exec PROGRAM.
pub fn run(argv: &[String]) -> ! {
    let mut allowed: Vec<PathBuf> = Vec::new();
    let mut quiet = false;
    let mut broker: Option<String> = None;
    let mut rest = argv.iter();
    loop {
        match rest.next().map(String::as_str) {
            Some("--exec") => {
                let path = rest.next().unwrap_or_else(|| fail("--exec needs a path"));
                match std::fs::canonicalize(path) {
                    Ok(path) if path.is_file() => allowed.push(path),
                    Ok(path) => fail(format!("{} is not a file", path.display())),
                    Err(error) => fail(format!("{path}: {error}")),
                }
            }
            Some("--quiet") => quiet = true,
            Some("--net-broker") => {
                broker = Some(
                    rest.next()
                        .unwrap_or_else(|| fail("--net-broker needs a path"))
                        .clone(),
                )
            }
            Some("--") => break,
            other => fail(format!(
                "unexpected {other:?}; usage: sandbox [--exec PATH]... -- UID GID PROGRAM ARGS..."
            )),
        }
    }
    let rest: Vec<&String> = rest.collect();
    let [uid, gid, program, args @ ..] = rest.as_slice() else {
        fail("give UID GID PROGRAM after --")
    };
    let uid: u32 = uid.parse().unwrap_or_else(|_| fail("a numeric UID"));
    let gid: u32 = gid.parse().unwrap_or_else(|_| fail("a numeric GID"));
    let canonical = std::fs::canonicalize(program.as_str())
        .unwrap_or_else(|error| fail(format!("{program}: {error}")));
    if !allowed.contains(&canonical) {
        fail(format!("{program} is not in the --exec list"));
    }
    // Everything exec-capable: the allowlist, plus each file's interpreter and libraries.
    let mut capable = allowed.clone();
    for path in &allowed {
        let closure =
            elf_closure(path).unwrap_or_else(|error| fail(format!("{}: {error}", path.display())));
        for library in closure {
            if !capable.contains(&library) {
                capable.push(library);
            }
        }
    }
    for (knob, value) in [
        ("/proc/sys/user/max_user_namespaces", "0"),
        ("/proc/sys/vm/memfd_noexec", "2"),
    ] {
        if let Err(error) = std::fs::write(knob, value) {
            fail(format!("{knob}: {error}"));
        }
    }
    // SAFETY: plain syscalls on this process; each failure stops the sandbox.
    unsafe {
        if unshare(CLONE_NEWNS) != 0 {
            fail(format!("unshare: {}", io::Error::last_os_error()));
        }
    }
    let none = Path::new("none");
    mount_call(none, Path::new("/"), MS_REC | MS_PRIVATE)
        .unwrap_or_else(|error| fail(format!("making / private: {error}")));
    let mountinfo = std::fs::read_to_string("/proc/self/mountinfo")
        .unwrap_or_else(|error| fail(format!("mountinfo: {error}")));
    let points = mount_points(&mountinfo);
    for (point, flags) in &points {
        let keep = flags & (MS_RDONLY | MS_NODEV);
        mount_call(
            none,
            point,
            MS_BIND | MS_REMOUNT | MS_NOEXEC | MS_NOSUID | keep,
        )
        .unwrap_or_else(|error| fail(format!("noexec {}: {error}", point.display())));
    }
    // Re-read: a file's bind mount takes the flags of the mount it sits on.
    let after = mount_points(&std::fs::read_to_string("/proc/self/mountinfo").unwrap_or_default());
    for path in &capable {
        mount_call(path, path, MS_BIND)
            .unwrap_or_else(|error| fail(format!("bind {}: {error}", path.display())));
        let read_only = after
            .iter()
            .filter(|(point, _)| path.starts_with(point))
            .max_by_key(|(point, _)| point.as_os_str().len())
            .map(|(_, flags)| flags & MS_RDONLY)
            .unwrap_or(MS_RDONLY);
        mount_call(
            none,
            path,
            MS_BIND | MS_REMOUNT | MS_NOSUID | MS_NODEV | read_only,
        )
        .unwrap_or_else(|error| fail(format!("exec {}: {error}", path.display())));
    }
    // Connected as root: the broker's socket is root-only, and it checks the peer is root.
    let channel = broker.as_ref().map(|path| {
        std::os::unix::net::UnixStream::connect(path)
            .unwrap_or_else(|error| fail(format!("the network broker at {path}: {error}")))
    });
    if !quiet {
        eprintln!(
            "exec-helper sandbox: {} mounts noexec; exec-capable: {}; seccomp: {}",
            points.len(),
            capable
                .iter()
                .map(|path| path.display().to_string())
                .collect::<Vec<_>>()
                .join(" "),
            if channel.is_some() {
                "network broker (INET through the gateway), AF_VSOCK, io_uring refused"
            } else {
                "AF_VSOCK, io_uring refused"
            }
        );
    }
    let filter = seccomp_program();
    let broker_filter = crate::netbroker::program();
    let fprog = SockFprog {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    // SAFETY: credential syscalls, then prctl with a filter that outlives the call.
    unsafe {
        if setgroups(0, std::ptr::null()) != 0 || setgid(gid) != 0 || setuid(uid) != 0 {
            fail(format!(
                "dropping to {uid}:{gid}: {}",
                io::Error::last_os_error()
            ));
        }
        if prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0 {
            fail(format!("no_new_privs: {}", io::Error::last_os_error()));
        }
        if let Some(channel) = &channel {
            use std::os::fd::AsRawFd as _;
            let errno =
                crate::netbroker::install_and_hand_over(&broker_filter, channel.as_raw_fd());
            if errno != 0 {
                fail(format!(
                    "the network broker's filter: {}",
                    io::Error::from_raw_os_error(errno)
                ));
            }
        } else if prctl(
            PR_SET_SECCOMP,
            SECCOMP_MODE_FILTER,
            &fprog as *const SockFprog as u64,
            0,
            0,
        ) != 0
        {
            fail(format!("seccomp: {}", io::Error::last_os_error()));
        }
    }
    drop(channel);
    let error = Command::new(program.as_str())
        .args(args.iter().map(|a| a.as_str()))
        .exec();
    fail(format!("{program}: {error}"))
}

/// Whether `file` starts with `#!`, read without moving its offset for later readers.
pub fn is_script(file: &mut File) -> bool {
    let mut head = [0_u8; 2];
    let here = file.stream_position().unwrap_or(0);
    let read = file
        .seek(SeekFrom::Start(0))
        .and_then(|_| file.read(&mut head));
    let _ = file.seek(SeekFrom::Start(here));
    matches!(read, Ok(2)) && &head == b"#!"
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mountinfo_fields_and_flags_parse() {
        let text = "22 1 0:20 / / ro,relatime - virtiofs /dev/root rw\n\
                    30 22 0:30 / /home/box/my\\040dir rw,nosuid,nodev,noexec - tmpfs tmpfs rw\n";
        assert_eq!(
            mount_points(text),
            vec![
                (PathBuf::from("/"), MS_RDONLY),
                (
                    PathBuf::from("/home/box/my dir"),
                    MS_NOSUID | MS_NODEV | MS_NOEXEC
                ),
            ]
        );
    }

    #[test]
    fn a_dynamic_program_needs_its_loader_and_libc() {
        let closure = elf_closure(Path::new("/bin/true")).unwrap();
        let names: Vec<String> = closure
            .iter()
            .filter_map(|path| path.file_name().map(|n| n.to_string_lossy().into_owned()))
            .collect();
        assert!(names.iter().any(|n| n.starts_with("libc.so")), "{names:?}");
        assert!(names.iter().any(|n| n.starts_with("ld-linux")), "{names:?}");
    }

    #[test]
    fn a_script_is_not_elf() {
        let dir = std::env::temp_dir().join(format!("sbx-elf-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let script = dir.join("s");
        std::fs::write(&script, "#!/bin/sh\necho hi\n").unwrap();
        assert!(elf_closure(&script).unwrap().is_empty());
        assert!(is_script(&mut File::open(&script).unwrap()));
        assert!(!is_script(&mut File::open("/bin/true").unwrap()));
        std::fs::remove_dir_all(dir).unwrap();
    }
}
