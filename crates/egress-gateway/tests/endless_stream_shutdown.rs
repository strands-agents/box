//! Gateway shutdown while an upstream response never ends.

#![cfg(feature = "tls-intercept")]

mod harness;

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener, TcpStream};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use egress_gateway::{
    CapabilitySet, EffectAttempt, EffectInterceptor, EffectOutcome, EffectPermit, MitmConfig,
    MitmHandle, MitmInterceptor,
};
use harness::{TlsUpstream, WorkloadClient, read_http_head};

const HOST: &str = "events.test";
/// The bound on each step: far below the gateway's default 300-second upstream deadline.
const WAIT: Duration = Duration::from_secs(10);

/// The effect an outcome belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Effect {
    Request,
    Release,
    Other,
}

type Recorded = (Effect, EffectOutcome);

/// Permits every effect, and sends each outcome the gateway records.
struct Recorder(mpsc::Sender<Recorded>);

struct Recording(Effect, mpsc::Sender<Recorded>);

impl EffectInterceptor for Recorder {
    fn intercept(&self, attempt: &EffectAttempt<'_>) -> io::Result<Box<dyn EffectPermit>> {
        let effect = match attempt {
            EffectAttempt::HttpRequest { .. } => Effect::Request,
            EffectAttempt::ResponseRelease { .. } => Effect::Release,
            _ => Effect::Other,
        };
        Ok(Box::new(Recording(effect, self.0.clone())))
    }
}

impl EffectPermit for Recording {
    fn record_outcome(self: Box<Self>, outcome: EffectOutcome) -> io::Result<()> {
        let _ = self.1.send((self.0, outcome));
        Ok(())
    }

    fn mark_indeterminate(self: Box<Self>) {
        let indeterminate = EffectOutcome::Indeterminate { accepted_bytes: 0 };
        let _ = self.1.send((self.0, indeterminate));
    }
}

/// A gateway with the default upstream deadline that resolves [`HOST`] to loopback, and the
/// outcomes it records.
fn start_gateway(upstream_ca_pems: Vec<String>) -> (MitmHandle, mpsc::Receiver<Recorded>) {
    let (recorded, records) = mpsc::channel();
    let handle = MitmInterceptor::start(
        MitmConfig {
            upstream_ca_pems,
            dns_overrides: vec![(HOST.to_string(), "127.0.0.1".parse().unwrap())],
            ..MitmConfig::default()
        },
        CapabilitySet::default(),
        Arc::new(Recorder(recorded)),
    )
    .unwrap();
    (handle, records)
}

/// Whether dropping `handle`, which shuts the gateway down, finishes within [`WAIT`].
fn shuts_down_within_wait(handle: MitmHandle) -> bool {
    let (stopped, stopping) = mpsc::channel();
    // Its own thread, so a shutdown that waits for the deadline fails the test, not hangs it.
    thread::spawn(move || {
        drop(handle);
        let _ = stopped.send(());
    });
    stopping.recv_timeout(WAIT).is_ok()
}

/// The outcomes recorded for `wanted`.
fn outcomes_of(records: &[Recorded], wanted: Effect) -> Vec<EffectOutcome> {
    records
        .iter()
        .filter(|(effect, _)| *effect == wanted)
        .map(|(_, outcome)| *outcome)
        .collect()
}

/// Answer with an event stream that never ends: an event now, then one every 20 ms, until a write
/// fails because the gateway closed the connection.
fn stream_events(upstream: &mut impl Write) {
    let data = b"data: tick\n\n";
    let event = [format!("{:x}\r\n", data.len()).as_bytes(), data, b"\r\n"].concat();
    let head =
        b"HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nTransfer-Encoding: chunked\r\n\r\n";
    let mut next = [&head[..], &event].concat();
    while upstream.write_all(&next).is_ok() && upstream.flush().is_ok() {
        next.clone_from(&event);
        thread::sleep(Duration::from_millis(20));
    }
}

/// A plain HTTP upstream that answers one request with [`stream_events`].
fn plain_upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    thread::spawn(move || {
        let (mut upstream, _) = listener.accept().unwrap();
        read_http_head(&mut upstream);
        stream_events(&mut upstream);
    });
    port
}

/// Read the response head, then the body up to its first event.
fn read_first_event(client: &mut impl Read) {
    let head = read_http_head(client);
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    let mut body = Vec::new();
    let mut buffer = [0; 256];
    while !body.windows(4).any(|window| window == b"tick") {
        let read = client.read(&mut buffer).unwrap();
        assert_ne!(read, 0, "the stream ended before its first event");
        body.extend_from_slice(&buffer[..read]);
    }
}

/// A stream that never ends, left by the agent after its first event, ends at gateway shutdown in
/// seconds, not at the upstream deadline, with its outcomes recorded.
#[test]
fn shutdown_ends_an_endless_response_the_workload_left_on_http_and_https() {
    for https in [false, true] {
        let tls_upstream =
            https.then(|| TlsUpstream::start_custom(HOST, |upstream, _| stream_events(upstream)));
        let port = tls_upstream
            .as_ref()
            .map_or_else(plain_upstream, TlsUpstream::port);
        let (handle, records) =
            start_gateway(tls_upstream.iter().map(TlsUpstream::ca_pem).collect());
        let gateway = handle.port().unwrap();
        if https {
            let mut client = WorkloadClient::connect(gateway, HOST, port);
            client.set_read_timeout(WAIT);
            client.send_request("GET", "/events", &[], b"");
            read_first_event(&mut client);
            client.abort();
        } else {
            let mut client = TcpStream::connect(("127.0.0.1", gateway)).unwrap();
            client.set_read_timeout(Some(WAIT)).unwrap();
            write!(
                client,
                "GET http://{HOST}:{port}/events HTTP/1.1\r\nHost: {HOST}:{port}\r\n\r\n"
            )
            .unwrap();
            read_first_event(&mut client);
            client.shutdown(Shutdown::Both).unwrap();
        }
        // Later events meet the closed workload socket, so the gateway drains the stream.
        thread::sleep(Duration::from_millis(200));
        let mut outcomes: Vec<_> = records.try_iter().collect();
        assert!(
            outcomes.iter().all(|(effect, _)| *effect == Effect::Other),
            "https={https}: the open stream recorded an outcome early: {outcomes:?}"
        );

        let started = Instant::now();
        assert!(
            shuts_down_within_wait(handle),
            "https={https}: shutdown still waited on the open stream after {WAIT:?}"
        );
        let stopped_in = started.elapsed();
        outcomes.extend(records.try_iter());
        assert!(
            matches!(
                outcomes_of(&outcomes, Effect::Request)[..],
                [EffectOutcome::Replied { status: 200, accepted_bytes }] if accepted_bytes > 0
            ),
            "https={https}: the request needs one terminal record, made at shutdown in \
             {stopped_in:?}: {outcomes:?}"
        );
        assert!(
            matches!(
                outcomes_of(&outcomes, Effect::Release)[..],
                [EffectOutcome::Partial { accepted_bytes, .. }
                    | EffectOutcome::Indeterminate { accepted_bytes }] if accepted_bytes > 0
            ),
            "https={https}: the cut-off release needs one terminal record: {outcomes:?}"
        );
    }
}

/// A request still awaiting its reply head when shutdown begins keeps its upstream until the head
/// arrives, so its record keeps the status; shutdown then ends the endless body at once.
#[test]
fn shutdown_keeps_an_unanswered_request_until_its_status_then_ends_the_body() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let (accepted, accepting) = mpsc::channel();
    thread::spawn(move || {
        let _ = accepted.send(listener.accept());
    });
    let (handle, records) = start_gateway(Vec::new());
    let mut client = TcpStream::connect(("127.0.0.1", handle.port().unwrap())).unwrap();
    write!(
        client,
        "POST http://{HOST}:{port}/orders HTTP/1.1\r\nHost: {HOST}:{port}\r\n\
         Content-Length: 5\r\n\r\norder"
    )
    .unwrap();
    let (mut upstream, _) = accepting.recv_timeout(WAIT).unwrap().unwrap();
    upstream.set_read_timeout(Some(WAIT)).unwrap();
    let request = read_http_head(&mut upstream);
    assert!(request.starts_with("POST /orders HTTP/1.1"), "{request}");
    let mut body = [0u8; 5];
    upstream.read_exact(&mut body).unwrap();

    handle.shutdown();
    // A cut at shutdown would reach the upstream within this pause.
    thread::sleep(Duration::from_millis(200));
    let mut byte = [0u8];
    upstream.set_nonblocking(true).unwrap();
    let held = upstream.peek(&mut byte);
    upstream.set_nonblocking(false).unwrap();
    assert!(
        matches!(&held, Err(error) if error.kind() == io::ErrorKind::WouldBlock),
        "shutdown cut the exchange before its reply head arrived: {held:?}"
    );

    upstream
        .write_all(b"HTTP/1.1 201 Created\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nmade\r\n")
        .unwrap();
    assert!(
        shuts_down_within_wait(handle),
        "gateway shutdown still waited on a body that began after shutdown, after {WAIT:?}"
    );
    let outcomes: Vec<_> = records.try_iter().collect();
    let requests = outcomes_of(&outcomes, Effect::Request);
    assert!(
        matches!(
            requests[..],
            [EffectOutcome::Replied { status: 201, accepted_bytes }] if accepted_bytes > 0
        ),
        "the request needs one record that keeps the status sent during shutdown: {outcomes:?}"
    );
}

/// A WebSocket relay whose workload closed its side, and whose server stays silent and never reads
/// after its `101`, ends at gateway shutdown, not at the relay's idle limit.
#[test]
fn shutdown_ends_a_websocket_relay_whose_server_stays_silent() {
    let upstream = TlsUpstream::start_custom(HOST, |upstream, _| {
        // The `Sec-WebSocket-Accept` for the key below, from RFC 6455.
        let head = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\
                    Connection: Upgrade\r\n\
                    Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n";
        upstream.write_all(head.as_bytes()).unwrap();
        upstream.flush().unwrap();
        // Deaf to the gateway's close, so only the gateway can end the connection.
        thread::sleep(2 * WAIT);
    });
    let (handle, _records) = start_gateway(vec![upstream.ca_pem()]);
    let port = upstream.port();
    let mut client = WorkloadClient::connect(handle.port().unwrap(), HOST, port);
    client.set_read_timeout(WAIT);
    client.send_raw(
        format!(
            "GET /socket HTTP/1.1\r\nHost: {HOST}:{port}\r\nUpgrade: websocket\r\n\
             Connection: Upgrade\r\nSec-WebSocket-Version: 13\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
        )
        .as_bytes(),
    );
    let head = client.read_head();
    assert!(head.starts_with("HTTP/1.1 101"), "{head}");
    // An open workload side would end the relay by itself, with its error at shutdown.
    client.half_close();
    thread::sleep(Duration::from_millis(200));
    assert!(
        shuts_down_within_wait(handle),
        "shutdown still waited on the silent WebSocket relay after {WAIT:?}"
    );
}
