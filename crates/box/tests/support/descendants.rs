/// Every process below `root`, from the kernel's list of each task's children.
pub(crate) fn descendants(root: u32) -> Vec<u32> {
    let mut pending = vec![root];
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
                if !found.contains(&pid) {
                    found.push(pid);
                    pending.push(pid);
                }
            }
        }
    }
    found
}
