//! The processes below one process, read from Linux's `/proc`.

use std::collections::BTreeSet;

/// The state letter and start time of process `pid`, from `/proc/<pid>/stat` while it exists.
pub(super) fn process(pid: u32) -> Option<(char, String)> {
    let text = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    let fields: Vec<_> = text.rsplit_once(") ")?.1.split_whitespace().collect();
    Some((fields.first()?.chars().next()?, fields.get(19)?.to_string()))
}

/// Every live process below `root`, with its start time, from the kernel's list of each task's
/// children.
pub(super) fn descendants(root: u32) -> Vec<(u32, String)> {
    let mut pending = vec![root];
    let mut seen = BTreeSet::from([root]);
    let mut found = Vec::new();
    while let Some(parent) = pending.pop() {
        let Ok(tasks) = std::fs::read_dir(format!("/proc/{parent}/task")) else {
            continue;
        };
        for task in tasks.flatten() {
            let children =
                std::fs::read_to_string(task.path().join("children")).unwrap_or_default();
            for pid in children
                .split_whitespace()
                .filter_map(|pid| pid.parse().ok())
            {
                if seen.insert(pid) {
                    pending.push(pid);
                    if let Some((_, started)) = process(pid) {
                        found.push((pid, started));
                    }
                }
            }
        }
    }
    found
}
