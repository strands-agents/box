//! Only a workload on the surrounding OS's network sends several datagrams with one `sendmmsg`,
//! as glibc does for a name lookup in both address families.
#![cfg(target_os = "linux")]

use std::io::{self, Write as _};
use std::process::Command;

use containment::{ContainmentConfig, Network, Operation, Scope};
use sha2::{Digest, Sha256};

const MARKER: &str = "SENDMMSG_RESULT=";
const PROBE: &str = "BOX_SENDMMSG_PROBE";

/// A call's answer and, when it answered `-1`, its errno.
fn answered(answer: libc::c_int) -> serde_json::Value {
    let errno = (answer == -1).then(|| io::Error::last_os_error().raw_os_error().unwrap());
    serde_json::json!([answer, errno])
}

/// Send two one-byte datagrams with one `sendmmsg` to a loopback UDP socket this process binds,
/// or to the discard port when it cannot bind, then read them back with one `recvmmsg`.
fn batched_datagrams() -> serde_json::Value {
    // SAFETY: every pointer names a live local, each length is that local's size, and both
    // sockets belong to this process.
    unsafe {
        let receiver = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        let sender = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
        let mut address: libc::sockaddr_in = std::mem::zeroed();
        address.sin_family = libc::AF_INET as libc::sa_family_t;
        address.sin_addr.s_addr = u32::from(std::net::Ipv4Addr::LOCALHOST).to_be();
        let mut length = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        let bound = libc::bind(receiver, std::ptr::from_ref(&address).cast(), length);
        if bound == 0 {
            libc::getsockname(
                receiver,
                std::ptr::from_mut(&mut address).cast(),
                &mut length,
            );
        } else {
            // A private network namespace has no loopback address to bind. The filter answers
            // `sendmmsg` before the kernel looks at the destination.
            address.sin_port = 9_u16.to_be();
        }
        let mut byte = [0_u8; 1];
        let mut vector = libc::iovec {
            iov_base: byte.as_mut_ptr().cast(),
            iov_len: byte.len(),
        };
        let mut messages: [libc::mmsghdr; 2] = std::mem::zeroed();
        for message in &mut messages {
            message.msg_hdr.msg_name = std::ptr::from_mut(&mut address).cast();
            message.msg_hdr.msg_namelen = length;
            message.msg_hdr.msg_iov = &mut vector;
            message.msg_hdr.msg_iovlen = 1;
        }
        let sent = answered(libc::sendmmsg(sender, messages.as_mut_ptr(), 2, 0));
        let received = answered(libc::recvmmsg(
            receiver,
            messages.as_mut_ptr(),
            2,
            libc::MSG_DONTWAIT,
            std::ptr::null_mut(),
        ));
        serde_json::json!({ "bound": bound == 0, "sendmmsg": sent, "recvmmsg": received })
    }
}

#[test]
fn sendmmsg_probe() {
    if std::env::var_os(PROBE).is_none() {
        return;
    }
    println!("{MARKER}{}", batched_datagrams());
    io::stdout().flush().unwrap();
}

/// What the probe reports in `output`.
fn reported(output: std::process::Output) -> serde_json::Value {
    let stdout = String::from_utf8_lossy(&output.stdout);
    let report = stdout
        .lines()
        .find_map(|line| line.split_once(MARKER).map(|(_, report)| report))
        .unwrap_or_else(|| {
            panic!(
                "the probe reported nothing: status {}\nstdout:\n{stdout}\nstderr:\n{}",
                output.status,
                String::from_utf8_lossy(&output.stderr)
            )
        });
    serde_json::from_str(report).expect("the probe reports JSON")
}

const PROBE_ARGUMENTS: [&str; 4] = [
    "--exact",
    "sendmmsg_probe",
    "--nocapture",
    "--test-threads=1",
];

/// Run the probe outside any sandbox, as the control.
fn uncontained() -> serde_json::Value {
    reported(
        Command::new(std::env::current_exe().unwrap())
            .env(PROBE, "1")
            .args(PROBE_ARGUMENTS)
            .output()
            .expect("run the probe uncontained"),
    )
}

/// Run the probe in a real sandbox on `network`.
fn contained(network: Network) -> serde_json::Value {
    let executable = std::env::current_exe().unwrap();
    let json = ContainmentConfig::new()
        .set_network(network)
        .unwrap()
        .allow(&executable, Operation::Read, Scope::File)
        .unwrap()
        .allow(&executable, Operation::Exec, Scope::File)
        .unwrap()
        .to_json()
        .unwrap();
    let config_file = tempfile::NamedTempFile::new().unwrap();
    std::fs::write(config_file.path(), &json).unwrap();
    let digest = Sha256::digest(json.as_bytes())
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    reported(
        Command::new(env!("CARGO_BIN_EXE_strands-box-contain-trampoline"))
            .arg("--config")
            .arg(config_file.path())
            .arg("--config-sha256")
            .arg(digest)
            .arg("--target-env-json")
            .arg(serde_json::json!({ PROBE: "1" }).to_string())
            .arg("--")
            .arg(&executable)
            .args(PROBE_ARGUMENTS)
            .output()
            .expect("launch the real containment trampoline"),
    )
}

#[test]
fn only_a_workload_on_the_surrounding_network_sends_with_sendmmsg() {
    let refused = serde_json::json!([-1, libc::EPERM]);

    let control = uncontained();
    assert_eq!(
        control["sendmmsg"],
        serde_json::json!([2, null]),
        "the uncontained control sends both datagrams: {control}"
    );

    let native = contained(Network::AllowAll);
    assert_eq!(
        native["sendmmsg"],
        serde_json::json!([2, null]),
        "a sandbox on the surrounding network sends both datagrams: {native}"
    );
    assert_eq!(
        native["recvmmsg"], refused,
        "recvmmsg stays refused: {native}"
    );

    let private = contained(Network::Blocked);
    assert_eq!(
        private["sendmmsg"], refused,
        "a sandbox on a private network is refused sendmmsg: {private}"
    );
    assert_eq!(
        private["recvmmsg"], refused,
        "recvmmsg stays refused: {private}"
    );
}
