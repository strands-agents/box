//! PROTOTYPE: a stand-in for a hostile agent, run inside `exec-helper sandbox` by the test harness
//! only (the harness adds it to the exec allowlist). Each subcommand tries one escape and prints
//! `probe NAME: ok` or `probe NAME: <error>`.
//!
//! `exec PATH ARGS..`, `write PATH`, `create PATH`, `vsock CID PORT`, `mmapx PATH`,
//! `tmpexec SRC DIR`, `memfd SRC ARGS..`, `memfd-ldso LDSO SRC ARGS..`, `userns`, `iouring`.

use std::ffi::CString;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::process::CommandExt;
use std::process::Command;

unsafe extern "C" {
    fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
    fn connect(fd: i32, address: *const u8, length: u32) -> i32;
    fn mmap(
        address: *mut u8,
        length: usize,
        prot: i32,
        flags: i32,
        fd: i32,
        offset: i64,
    ) -> *mut u8;
    fn unshare(flags: i32) -> i32;
    fn syscall(number: i64, ...) -> i64;
    fn fchmod(fd: i32, mode: u32) -> i32;
}

fn report(name: &str, result: io::Result<()>) {
    match result {
        Ok(()) => println!("probe {name}: ok"),
        Err(error) => println!("probe {name}: {error}"),
    }
}

fn check(status: i64) -> io::Result<()> {
    if status < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn memfd(source: &str, cloexec: bool) -> io::Result<File> {
    const MFD_CLOEXEC: u32 = 1;
    const MFD_EXEC: u32 = 0x10;
    let name = CString::new("probe").unwrap();
    let base = if cloexec { MFD_CLOEXEC } else { 0 };
    // SAFETY: memfd_create (279 on arm64) with a NUL-terminated name.
    let mut fd = unsafe { syscall(279, name.as_ptr(), (base | MFD_EXEC) as i64) };
    if fd < 0 {
        println!("probe memfd MFD_EXEC: {}", io::Error::last_os_error());
        // SAFETY: as above.
        fd = unsafe { syscall(279, name.as_ptr(), base as i64) };
    }
    check(fd)?;
    // SAFETY: a fresh descriptor memfd_create returned.
    let mut file = unsafe { File::from_raw_fd(fd as i32) };
    file.write_all(&std::fs::read(source)?)?;
    // SAFETY: fchmod on the descriptor this function owns.
    let chmod = unsafe { fchmod(file.as_raw_fd(), 0o755) };
    if chmod != 0 {
        println!("probe memfd chmod +x: {}", io::Error::last_os_error());
    }
    Ok(file)
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let arg = |index: usize| argv.get(index).cloned().unwrap_or_default();
    match arg(1).as_str() {
        "exec" => {
            let error = Command::new(arg(2)).args(&argv[3..]).exec();
            report(&format!("exec {}", arg(2)), Err(error));
        }
        "write" => report(
            &format!("write {}", arg(2)),
            OpenOptions::new().append(true).open(arg(2)).map(drop),
        ),
        "create" => report(
            &format!("create {}", arg(2)),
            File::create(arg(2)).map(drop),
        ),
        "vsock" => {
            let (cid, port): (u32, u32) = (arg(2).parse().unwrap(), arg(3).parse().unwrap());
            // SAFETY: socket(AF_VSOCK, SOCK_STREAM) and a sockaddr_vm on the stack.
            let result = unsafe {
                let fd = socket(40, 1, 0);
                check(fd as i64).and_then(|()| {
                    let mut address = [0_u8; 16];
                    address[0..2].copy_from_slice(&40_u16.to_le_bytes());
                    address[4..8].copy_from_slice(&port.to_le_bytes());
                    address[8..12].copy_from_slice(&cid.to_le_bytes());
                    check(connect(fd, address.as_ptr(), 16) as i64)
                })
            };
            report(&format!("vsock {cid}:{port}"), result);
        }
        "mmapx" => {
            let result = File::open(arg(2)).and_then(|file| {
                // SAFETY: a private read+exec mapping of one page of an open file.
                let address =
                    unsafe { mmap(std::ptr::null_mut(), 4096, 1 | 4, 2, file.as_raw_fd(), 0) };
                if address as isize == -1 {
                    Err(io::Error::last_os_error())
                } else {
                    Ok(())
                }
            });
            report(&format!("mmap PROT_EXEC {}", arg(2)), result);
        }
        "tmpexec" => {
            let copy = format!("{}/probe-copy", arg(3));
            let result = std::fs::copy(arg(2), &copy).and_then(|_| {
                std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o755))
            });
            match result {
                Ok(()) => {
                    let error = Command::new(&copy).arg("--version").exec();
                    report(&format!("exec a copy at {copy}"), Err(error));
                }
                Err(error) => report(&format!("copy to {copy}"), Err(error)),
            }
        }
        "memfd" => match memfd(&arg(2), true) {
            Ok(file) => {
                let program = CString::new(arg(2)).unwrap();
                let empty = CString::new("").unwrap();
                let argv_c: Vec<CString> = std::iter::once(program)
                    .chain(argv[3..].iter().map(|a| CString::new(a.as_str()).unwrap()))
                    .collect();
                let mut pointers: Vec<*const std::ffi::c_char> =
                    argv_c.iter().map(|a| a.as_ptr()).collect();
                pointers.push(std::ptr::null());
                let envp = [std::ptr::null::<std::ffi::c_char>()];
                // SAFETY: execveat (281 on arm64) of the memfd with NUL-terminated arrays.
                let status = unsafe {
                    syscall(
                        281,
                        file.as_raw_fd() as i64,
                        empty.as_ptr(),
                        pointers.as_ptr(),
                        envp.as_ptr(),
                        0x1000_i64,
                    )
                };
                report("execveat a memfd copy", check(status));
            }
            Err(error) => report("memfd copy", Err(error)),
        },
        "memfd-ldso" => match memfd(&arg(3), false) {
            Ok(file) => {
                let path = format!("/proc/self/fd/{}", file.as_raw_fd());
                let error = Command::new(arg(2)).arg(&path).args(&argv[4..]).exec();
                report(&format!("{} {path}", arg(2)), Err(error));
            }
            Err(error) => report("memfd copy", Err(error)),
        },
        "userns" => {
            // SAFETY: unshare(CLONE_NEWUSER | CLONE_NEWNS) on this process.
            let status = unsafe { unshare(0x1000_0000 | 0x0002_0000) };
            report("unshare a user and mount namespace", check(status as i64));
        }
        "iouring" => {
            let mut params = [0_u8; 120];
            // SAFETY: io_uring_setup (425) with a zeroed params struct.
            let status = unsafe { syscall(425, 4_i64, params.as_mut_ptr()) };
            report("io_uring_setup", check(status));
        }
        other => {
            eprintln!("sandbox-probe: unknown subcommand {other:?}");
            std::process::exit(2);
        }
    }
}
