//! A stand-in enrichment helper that speaks `box.enrichment.v1` and answers from a blocklist file.
//!
//! `box-enrichment-blocklist <blocklist> [--calls <file>] [--ttl <seconds>] [--confidence <level>]
//! [--stall <host>] [--error <host>] [--exit-after <count>] [--not-ready]`
//!
//! Each blocklist line is a host, then the label it carries (`malware` when absent). The helper
//! appends each host it is asked about to `--calls`, so a test can count its questions, and gives
//! no answer about a `--stall` host, an error about an `--error` host, and exits after
//! `--exit-after` questions.

// The helper's stderr is what a test reads to see that Box copies it.
#![allow(clippy::print_stderr)]

use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, Write};

struct Options {
    blocklist: BTreeMap<String, String>,
    calls: Option<std::path::PathBuf>,
    ttl: u64,
    confidence: String,
    stall: BTreeSet<String>,
    error: BTreeSet<String>,
    exit_after: Option<usize>,
    ready: bool,
}

fn options() -> Options {
    let mut arguments = std::env::args().skip(1);
    let path = arguments.next().expect("the blocklist path");
    let blocklist = std::fs::read_to_string(&path)
        .expect("the blocklist reads")
        .lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            let host = words.next()?;
            Some((
                host.to_ascii_lowercase(),
                words.next().unwrap_or("malware").to_string(),
            ))
        })
        .collect();
    let mut options = Options {
        blocklist,
        calls: None,
        ttl: 300,
        confidence: "HIGH".to_string(),
        stall: BTreeSet::new(),
        error: BTreeSet::new(),
        exit_after: None,
        ready: true,
    };
    while let Some(flag) = arguments.next() {
        let mut value = || arguments.next().expect("a flag value");
        match flag.as_str() {
            "--calls" => options.calls = Some(value().into()),
            "--ttl" => options.ttl = value().parse().expect("a ttl"),
            "--confidence" => options.confidence = value(),
            "--stall" => {
                options.stall.insert(value());
            }
            "--error" => {
                options.error.insert(value());
            }
            "--exit-after" => options.exit_after = Some(value().parse().expect("a count")),
            "--not-ready" => options.ready = false,
            other => panic!("unknown flag {other}"),
        }
    }
    options
}

fn main() {
    let options = options();
    let stdin = std::io::stdin();
    let mut lines = stdin.lock().lines();
    let mut stdout = std::io::stdout().lock();
    let handshake: serde_json::Value = lines
        .next()
        .and_then(Result::ok)
        .and_then(|line| serde_json::from_str(&line).ok())
        .expect("a handshake line");
    if handshake["protocol"] != "box.enrichment.v1" {
        eprintln!("unknown protocol {}", handshake["protocol"]);
        std::process::exit(2);
    }
    eprintln!(
        "blocklist helper ready for {}",
        handshake["entry"].as_str().unwrap_or("?")
    );
    if !options.ready {
        std::thread::sleep(std::time::Duration::from_secs(60));
        return;
    }
    writeln!(stdout, r#"{{"protocol":"box.enrichment.v1","ready":true}}"#).expect("ready");
    stdout.flush().expect("flush");
    let mut answered = 0;
    for line in lines {
        let Ok(line) = line else { return };
        let question: serde_json::Value = serde_json::from_str(&line).expect("a question line");
        let host = question["host"].as_str().unwrap_or_default().to_string();
        if let Some(calls) = &options.calls {
            let mut file = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(calls)
                .expect("the calls file opens");
            writeln!(file, "{host}").expect("the call records");
        }
        if options.stall.contains(&host) {
            continue;
        }
        let answer = if options.error.contains(&host) {
            serde_json::json!({ "id": question["id"], "error": "the blocklist refuses this name" })
        } else {
            let labels: Vec<_> = options
                .blocklist
                .get(&host)
                .map(
                    |label| serde_json::json!({ "label": label, "confidence": options.confidence }),
                )
                .into_iter()
                .collect();
            serde_json::json!({ "id": question["id"], "labels": labels, "ttl_seconds": options.ttl })
        };
        writeln!(stdout, "{answer}").expect("the answer writes");
        stdout.flush().expect("flush");
        answered += 1;
        if options.exit_after == Some(answered) {
            return;
        }
    }
}
