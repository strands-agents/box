//! PROTOTYPE: the guest's inodes, each resolved to a descriptor whose identity matches its lookup.
//!
//! | Inode | Held | Resolved by |
//! |---|---|---|
//! | [`ROOT`] and the directories above each served root | nothing; synthetic | [`InodeTable::synthetic_child`], [`InodeTable::synthetic_entries`] |
//! | A served root | an `O_PATH` descriptor, pinned | that descriptor |
//! | A directory below a root | an `O_PATH` descriptor while among the `dir_limit` most recently used | that descriptor, or a walk |
//! | Any other inode | its parent, name, and identity | a walk from its nearest held ancestor |
//!
//! A walk opens one name at a time without following links and answers `ESTALE` unless each
//! inode it opens has the identity recorded for it. Each inode stays while the guest holds a
//! lookup on it or a known inode's place runs through it.

use std::collections::{BTreeMap, HashMap};
use std::ffi::{CStr, CString};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::sync::{Arc, Mutex};

use fuse_backend_rs::abi::fuse_abi::stat64;

use super::{ROOT, component, cstring, cvt, errno, fstat, key, openat, served};
use crate::run::broker::boxfs::exports::Root;

/// What a name in a synthetic directory is.
pub(super) enum SyntheticChild {
    /// Another synthetic directory.
    Dir(u64),
    /// A served root and its pinned descriptor.
    Root(u64, Arc<OwnedFd>),
}

/// One inode the guest holds a lookup count on, or that a known inode's place runs through.
struct Node {
    /// The directory inode its name is under; a served root's is synthetic.
    parent: u64,
    name: CString,
    dir: bool,
    key: (u64, u64),
    lookups: u64,
    /// Known inodes whose parent this is; a node stays while any remain.
    children: u64,
}

struct Table {
    nodes: HashMap<u64, Node>,
    by_key: HashMap<(u64, u64), u64>,
    next_node: u64,
    /// Each served root's descriptor, never evicted.
    pinned: HashMap<u64, Arc<OwnedFd>>,
    /// Synthetic directories and the names under each: a synthetic directory or a served root.
    synthetic: HashMap<u64, Vec<(CString, u64)>>,
    /// Open directory descriptors and when each was last used.
    dir_fds: HashMap<u64, (Arc<OwnedFd>, u64)>,
    /// Least recently used first.
    lru: BTreeMap<u64, u64>,
    tick: u64,
    dir_limit: usize,
}

impl Table {
    /// The open descriptor for `inode`, marked as just used, when the table holds one.
    fn held(&mut self, inode: u64) -> Option<Arc<OwnedFd>> {
        if let Some(fd) = self.pinned.get(&inode) {
            return Some(Arc::clone(fd));
        }
        let (fd, used) = self.dir_fds.get_mut(&inode)?;
        self.lru.remove(used);
        self.tick += 1;
        *used = self.tick;
        self.lru.insert(self.tick, inode);
        Some(Arc::clone(fd))
    }

    /// Keep `fd` open for directory `inode`, closing the least recently used one past the limit.
    fn cache(&mut self, inode: u64, fd: Arc<OwnedFd>) {
        if self.pinned.contains_key(&inode)
            || !self.nodes.contains_key(&inode)
            || self.held(inode).is_some()
        {
            return;
        }
        self.tick += 1;
        self.dir_fds.insert(inode, (fd, self.tick));
        self.lru.insert(self.tick, inode);
        while self.dir_fds.len() > self.dir_limit {
            let Some((_, evicted)) = self.lru.pop_first() else {
                break;
            };
            self.dir_fds.remove(&evicted);
        }
    }

    /// Record that `inode` is now `name` under `parent`.
    fn relocate(&mut self, inode: u64, parent: u64, name: &CStr) {
        if self.pinned.contains_key(&inode) {
            return;
        }
        let Some(node) = self.nodes.get_mut(&inode) else {
            return;
        };
        let old = std::mem::replace(&mut node.parent, parent);
        node.name = name.to_owned();
        if old != parent {
            if let Some(node) = self.nodes.get_mut(&parent) {
                node.children += 1;
            }
            if let Some(node) = self.nodes.get_mut(&old) {
                node.children = node.children.saturating_sub(1);
            }
            self.release(old);
        }
    }

    /// Drop `inode`, and then each parent, once nothing holds it.
    fn release(&mut self, mut inode: u64) {
        while !self.pinned.contains_key(&inode) {
            let Some(node) = self.nodes.get(&inode) else {
                return;
            };
            if node.lookups != 0 || node.children != 0 {
                return;
            }
            let (key, parent) = (node.key, node.parent);
            self.nodes.remove(&inode);
            if self.by_key.get(&key) == Some(&inode) {
                self.by_key.remove(&key);
            }
            if let Some((_, used)) = self.dir_fds.remove(&inode) {
                self.lru.remove(&used);
            }
            match self.nodes.get_mut(&parent) {
                Some(node) => node.children = node.children.saturating_sub(1),
                None => return,
            }
            inode = parent;
        }
    }

    fn forget(&mut self, inode: u64, count: u64) {
        if self.pinned.contains_key(&inode) {
            return;
        }
        let Some(node) = self.nodes.get_mut(&inode) else {
            return;
        };
        node.lookups = node.lookups.saturating_sub(count);
        self.release(inode);
    }

    /// A new inode number, never reused within a session.
    fn allocate(&mut self) -> u64 {
        let inode = self.next_node;
        self.next_node += 1;
        inode
    }
}

/// The guest's inodes; every method takes the table's lock itself, so workers share it freely.
pub(super) struct InodeTable {
    table: Mutex<Table>,
}

impl InodeTable {
    /// Pin each served root under the synthetic directories its mount path names, keeping at
    /// most `dir_limit` other directory descriptors open.
    pub(super) fn new(roots: &[Root], dir_limit: usize) -> io::Result<Self> {
        let mut table = Table {
            nodes: HashMap::new(),
            by_key: HashMap::new(),
            next_node: ROOT + 1,
            pinned: HashMap::new(),
            synthetic: HashMap::from([(ROOT, Vec::new())]),
            dir_fds: HashMap::new(),
            lru: BTreeMap::new(),
            tick: 0,
            dir_limit: dir_limit.max(1),
        };
        for root in roots {
            let c = cstring(root.real.as_bytes())?;
            let directory = if root.dir { libc::O_DIRECTORY } else { 0 };
            // SAFETY: opening a path for its identity only.
            let fd = cvt(unsafe {
                libc::open(
                    c.as_ptr(),
                    libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | directory,
                )
            })?;
            // SAFETY: `open` returned a fresh descriptor.
            let fd = unsafe { OwnedFd::from_raw_fd(fd) };
            let st = served(fstat(fd.as_raw_fd())?)?;
            // The synthetic directories down to the root's parent, then the root itself.
            let names: Vec<&str> = root
                .mount
                .split('/')
                .filter(|part| !part.is_empty())
                .collect();
            let Some((last, above)) = names.split_last() else {
                return Err(errno(libc::EINVAL));
            };
            let mut parent = ROOT;
            for name in above {
                let name = cstring(name.as_bytes())?;
                let existing = table.synthetic[&parent]
                    .iter()
                    .find(|(child, _)| *child == name)
                    .map(|&(_, inode)| inode);
                parent = match existing {
                    Some(inode) if table.synthetic.contains_key(&inode) => inode,
                    Some(_) => return Err(errno(libc::EEXIST)),
                    None => {
                        let inode = table.allocate();
                        table.synthetic.insert(inode, Vec::new());
                        table
                            .synthetic
                            .get_mut(&parent)
                            .expect("present")
                            .push((name, inode));
                        inode
                    }
                };
            }
            let name = cstring(last.as_bytes())?;
            if table.synthetic[&parent]
                .iter()
                .any(|(child, _)| *child == name)
            {
                return Err(errno(libc::EEXIST));
            }
            let inode = table.allocate();
            table
                .synthetic
                .get_mut(&parent)
                .expect("present")
                .push((name.clone(), inode));
            table.by_key.insert(key(&st), inode);
            table.nodes.insert(
                inode,
                Node {
                    parent,
                    name,
                    dir: root.dir,
                    key: key(&st),
                    lookups: 1,
                    children: 0,
                },
            );
            table.pinned.insert(inode, Arc::new(fd));
        }
        Ok(Self {
            table: Mutex::new(table),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Table> {
        self.table
            .lock()
            .expect("the inode table is never poisoned")
    }

    pub(super) fn is_synthetic(&self, inode: u64) -> bool {
        self.lock().synthetic.contains_key(&inode)
    }

    /// What `name` is in synthetic directory `parent`, or `None` when `parent` is not synthetic.
    pub(super) fn synthetic_child(
        &self,
        parent: u64,
        name: &CStr,
    ) -> Option<io::Result<SyntheticChild>> {
        let table = self.lock();
        let children = table.synthetic.get(&parent)?;
        Some((|| {
            component(name)?;
            let child = children
                .iter()
                .find(|(child, _)| child.as_c_str() == name)
                .map(|&(_, inode)| inode)
                .ok_or_else(|| errno(libc::ENOENT))?;
            Ok(match table.pinned.get(&child) {
                Some(fd) => SyntheticChild::Root(child, Arc::clone(fd)),
                None => SyntheticChild::Dir(child),
            })
        })())
    }

    /// The listing of a synthetic directory: only the names that lead to a served root.
    pub(super) fn synthetic_entries(&self, inode: u64) -> Option<Vec<(Vec<u8>, u64, u32)>> {
        let table = self.lock();
        let children = table.synthetic.get(&inode)?;
        let mut entries = vec![
            (b".".to_vec(), inode, libc::DT_DIR as u32),
            (b"..".to_vec(), ROOT, libc::DT_DIR as u32),
        ];
        for (name, child) in children {
            let dir = table.synthetic.contains_key(child)
                || table.nodes.get(child).is_some_and(|node| node.dir);
            let kind = if dir { libc::DT_DIR } else { libc::DT_REG };
            entries.push((name.to_bytes().to_vec(), *child, kind as u32));
        }
        Some(entries)
    }

    /// A descriptor for `inode`: a held one, or opened again by name from its nearest held
    /// ancestor, each step checked against the identity the table recorded.
    ///
    /// `EACCES` for a synthetic directory, which nothing acts on; `ESTALE` once the inode is
    /// forgotten or its name now holds another inode.
    pub(super) fn resolve(&self, inode: u64) -> io::Result<Arc<OwnedFd>> {
        // Other workers may change the table between these locks. Each name opened below is
        // checked against the identity recorded here, and `cache` keeps nothing for a node that
        // is gone, so a concurrent rename, forget or eviction yields ESTALE, not another inode.
        let mut chain = Vec::new();
        let mut base = {
            let mut table = self.lock();
            if table.synthetic.contains_key(&inode) {
                return Err(errno(libc::EACCES));
            }
            let mut current = inode;
            loop {
                if let Some(fd) = table.held(current) {
                    break fd;
                }
                // A stale parent record can loop after renames the guest never saw; it looks up again.
                if chain.len() > table.nodes.len() {
                    return Err(errno(libc::ESTALE));
                }
                let node = table
                    .nodes
                    .get(&current)
                    .ok_or_else(|| errno(libc::ESTALE))?;
                chain.push((current, node.name.clone(), node.key, node.dir));
                current = node.parent;
            }
        };
        while let Some((current, name, identity, dir)) = chain.pop() {
            let directory = if dir { libc::O_DIRECTORY } else { 0 };
            let fd = openat(
                base.as_raw_fd(),
                &name,
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC | directory,
                0,
            )
            .map_err(|error| match error.raw_os_error() {
                Some(libc::ENOENT | libc::ENOTDIR) => errno(libc::ESTALE),
                _ => error,
            })?;
            // Another inode now has the name: the guest's inode is gone, so its kernel looks up again.
            if key(&fstat(fd.as_raw_fd())?) != identity {
                return Err(errno(libc::ESTALE));
            }
            let fd = Arc::new(fd);
            if dir {
                self.lock().cache(current, Arc::clone(&fd));
            }
            base = fd;
        }
        Ok(base)
    }

    /// Enter the inode `fd` names as `name` under `parent`, or count one more lookup of it.
    pub(super) fn enter(&self, fd: OwnedFd, st: &stat64, parent: u64, name: &CStr) -> u64 {
        let dir = st.st_mode & libc::S_IFMT == libc::S_IFDIR;
        let mut table = self.lock();
        if let Some(&inode) = table.by_key.get(&key(st))
            && table.pinned.contains_key(&inode)
        {
            return inode;
        }
        if let Some(&inode) = table.by_key.get(&key(st))
            && let Some(node) = table.nodes.get_mut(&inode)
        {
            node.lookups += 1;
            // An inode served here has one name; the latest lookup found it there.
            table.relocate(inode, parent, name);
            if dir {
                table.cache(inode, Arc::new(fd));
            }
            return inode;
        }
        let inode = table.allocate();
        table.by_key.insert(key(st), inode);
        table.nodes.insert(
            inode,
            Node {
                parent,
                name: name.to_owned(),
                dir,
                key: key(st),
                lookups: 1,
                children: 0,
            },
        );
        if let Some(node) = table.nodes.get_mut(&parent) {
            node.children += 1;
        }
        if dir {
            table.cache(inode, Arc::new(fd));
        }
        inode
    }

    /// Record that the inode with identity `moved`, if known, is now `name` under `parent`.
    pub(super) fn moved(&self, moved: (u64, u64), parent: u64, name: &CStr) {
        let mut table = self.lock();
        if let Some(&inode) = table.by_key.get(&moved) {
            table.relocate(inode, parent, name);
        }
    }

    /// Drop each `(inode, count)` lookup the guest forgot, and every inode nothing holds after.
    pub(super) fn forget(&self, requests: &[(u64, u64)]) {
        let mut table = self.lock();
        for &(inode, count) in requests {
            table.forget(inode, count);
        }
    }

    /// Forget every inode but the served roots and the synthetic directories.
    pub(super) fn reset(&self) {
        let mut table = self.lock();
        let pinned: Vec<u64> = table.pinned.keys().copied().collect();
        table.nodes.retain(|inode, _| pinned.contains(inode));
        for node in table.nodes.values_mut() {
            node.children = 0;
        }
        let keys: Vec<((u64, u64), u64)> = table
            .nodes
            .iter()
            .map(|(&inode, node)| (node.key, inode))
            .collect();
        table.by_key = keys.into_iter().collect();
        table.dir_fds.clear();
        table.lru.clear();
    }

    /// The descriptor of some served root, when there is one.
    pub(super) fn any_root(&self) -> Option<Arc<OwnedFd>> {
        self.lock().pinned.values().next().cloned()
    }

    /// Check the table's internal invariants, and return how many inodes it holds besides the
    /// served roots and how many directory descriptors it keeps open.
    #[cfg(test)]
    pub(super) fn audit(&self) -> (usize, usize) {
        let table = self.lock();
        for (key, inode) in &table.by_key {
            let node = table.nodes.get(inode).expect("by_key names a held node");
            assert_eq!(node.key, *key, "by_key agrees with the node's identity");
        }
        for (&inode, node) in &table.nodes {
            assert_eq!(
                table.by_key.get(&node.key),
                Some(&inode),
                "every node is keyed"
            );
            let children = table
                .nodes
                .iter()
                .filter(|&(&other, child)| other != inode && child.parent == inode)
                .count() as u64;
            assert_eq!(node.children, children, "inode {inode}'s child count");
            if !table.pinned.contains_key(&inode) {
                assert!(
                    node.lookups != 0 || node.children != 0,
                    "inode {inode} is held by nothing"
                );
            }
        }
        assert!(
            table
                .dir_fds
                .keys()
                .all(|inode| table.nodes.contains_key(inode))
        );
        assert_eq!(table.lru.len(), table.dir_fds.len());
        assert!(table.dir_fds.len() <= table.dir_limit);
        (table.nodes.len() - table.pinned.len(), table.dir_fds.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn name(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    fn root(mount: &str, real: &std::path::Path) -> Root {
        Root {
            mount: mount.to_string(),
            real: real.display().to_string(),
            dir: real.is_dir(),
        }
    }

    /// A served directory, the table over it mounted at the same path, and the root's inode.
    fn served(dir_limit: usize) -> (tempfile::TempDir, String, InodeTable, u64) {
        let dir = tempfile::tempdir().unwrap();
        let real = std::fs::canonicalize(dir.path()).unwrap();
        let mount = real.display().to_string();
        let table = InodeTable::new(&[root(&mount, &real)], dir_limit).unwrap();
        let inode = root_inode(&table, &mount);
        (dir, mount, table, inode)
    }

    /// The served root at `mount`, reached through the synthetic directories above it.
    fn root_inode(table: &InodeTable, mount: &str) -> u64 {
        let mut inode = ROOT;
        for part in mount.split('/').filter(|part| !part.is_empty()) {
            inode = match table.synthetic_child(inode, &name(part)).unwrap().unwrap() {
                SyntheticChild::Dir(inode) | SyntheticChild::Root(inode, _) => inode,
            };
        }
        inode
    }

    /// Look `child` up under `parent` as a LOOKUP does, without the policy decision.
    fn look(table: &InodeTable, parent: u64, child: &str) -> io::Result<u64> {
        let fd = table.resolve(parent)?;
        let opened = openat(
            fd.as_raw_fd(),
            &name(child),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )?;
        let st = super::served(fstat(opened.as_raw_fd())?)?;
        Ok(table.enter(opened, &st, parent, &name(child)))
    }

    fn identity(fd: &OwnedFd) -> (u64, u64) {
        key(&fstat(fd.as_raw_fd()).unwrap())
    }

    fn stale(result: io::Result<Arc<OwnedFd>>) -> bool {
        result.err().and_then(|error| error.raw_os_error()) == Some(libc::ESTALE)
    }

    #[test]
    fn served_roots_hang_under_synthetic_directories_their_mounts_name() {
        let tree = tempfile::tempdir().unwrap();
        let tree_path = std::fs::canonicalize(tree.path()).unwrap();
        let file = tree_path.join("f");
        std::fs::write(&file, "x").unwrap();
        let table =
            InodeTable::new(&[root("/m/tree", &tree_path), root("/m/file", &file)], 8).unwrap();

        let names = |inode| -> Vec<(String, u32)> {
            table
                .synthetic_entries(inode)
                .unwrap()
                .into_iter()
                .map(|(n, _, kind)| (String::from_utf8(n).unwrap(), kind))
                .collect()
        };
        let dt = |kind: u8| u32::from(kind);
        assert_eq!(
            names(ROOT),
            [
                (".".into(), dt(libc::DT_DIR)),
                ("..".into(), dt(libc::DT_DIR)),
                ("m".into(), dt(libc::DT_DIR))
            ]
        );
        let Some(Ok(SyntheticChild::Dir(m))) = table.synthetic_child(ROOT, &name("m")) else {
            panic!("m is synthetic");
        };
        assert!(table.is_synthetic(m));
        assert_eq!(
            names(m)[2..],
            [
                ("tree".into(), dt(libc::DT_DIR)),
                ("file".into(), dt(libc::DT_REG))
            ]
        );
        let Some(Ok(SyntheticChild::Root(tree_inode, fd))) =
            table.synthetic_child(m, &name("tree"))
        else {
            panic!("tree is a served root");
        };
        assert_eq!(
            identity(&fd),
            identity(&open_path(&tree_path.display().to_string()))
        );
        assert_eq!(identity(&table.resolve(tree_inode).unwrap()), identity(&fd));
        assert!(!table.is_synthetic(tree_inode));
        assert!(
            table.synthetic_child(tree_inode, &name("x")).is_none(),
            "a root is real"
        );
        // Nothing acts on a synthetic directory, and its names are only the roots below it.
        let errno_of = |result: io::Result<SyntheticChild>| result.err().unwrap().raw_os_error();
        assert_eq!(
            table.resolve(m).unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
        assert_eq!(
            errno_of(table.synthetic_child(m, &name("nope")).unwrap()),
            Some(libc::ENOENT)
        );
        assert_eq!(
            errno_of(table.synthetic_child(m, &name("..")).unwrap()),
            Some(libc::EINVAL)
        );
        assert_eq!(table.audit(), (0, 0));
    }

    /// An identity-only descriptor for `path`, for comparing against what the table resolves.
    fn open_path(path: &str) -> OwnedFd {
        let c = name(path);
        // SAFETY: opening a path for its identity only.
        let fd = cvt(unsafe {
            libc::open(
                c.as_ptr(),
                libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            )
        })
        .unwrap();
        // SAFETY: a fresh descriptor.
        unsafe { OwnedFd::from_raw_fd(fd) }
    }

    #[test]
    fn a_mount_through_another_served_root_is_refused() {
        let tree = tempfile::tempdir().unwrap();
        let path = std::fs::canonicalize(tree.path()).unwrap();
        let refused = InodeTable::new(&[root("/m/a", &path), root("/m/a/b", &path)], 8);
        assert_eq!(refused.err().unwrap().raw_os_error(), Some(libc::EEXIST));
        let refused = InodeTable::new(&[root("/m/a", &path), root("/m/a", &path)], 8);
        assert_eq!(refused.err().unwrap().raw_os_error(), Some(libc::EEXIST));
    }

    #[test]
    fn an_inode_looked_up_twice_is_one_inode_until_both_lookups_are_forgotten() {
        let (_dir, real, table, root) = served(8);
        std::fs::write(format!("{real}/f"), "x").unwrap();
        let first = look(&table, root, "f").unwrap();
        assert_eq!(look(&table, root, "f").unwrap(), first);
        assert_eq!(
            look(&table, ROOT, "f").unwrap_err().raw_os_error(),
            Some(libc::EACCES)
        );
        table.forget(&[(first, 1)]);
        assert!(table.resolve(first).is_ok(), "one lookup is left");
        table.forget(&[(first, 1)]);
        assert!(stale(table.resolve(first)));
        assert_eq!(table.audit(), (0, 0));
        // Forgetting a root or an unknown inode changes nothing.
        table.forget(&[(root, 5), (first, 1), (9999, 1)]);
        assert!(table.resolve(root).is_ok());
    }

    #[test]
    fn an_inode_whose_name_now_holds_another_inode_is_stale() {
        let (_dir, real, table, root) = served(8);
        std::fs::write(format!("{real}/f"), "x").unwrap();
        let f = look(&table, root, "f").unwrap();
        let before = identity(&table.resolve(f).unwrap());
        // The name is replaced by another file, behind the guest's back.
        std::fs::write(format!("{real}/g"), "y").unwrap();
        std::fs::rename(format!("{real}/g"), format!("{real}/f")).unwrap();
        assert!(stale(table.resolve(f)));
        let again = look(&table, root, "f").unwrap();
        assert_ne!(again, f, "a fresh lookup is a new inode");
        assert_ne!(identity(&table.resolve(again).unwrap()), before);
        // A name that now holds a symlink to the old inode's place is stale too.
        std::fs::remove_file(format!("{real}/f")).unwrap();
        std::os::unix::fs::symlink(&real, format!("{real}/f")).unwrap();
        assert!(stale(table.resolve(again)));
        std::fs::remove_file(format!("{real}/f")).unwrap();
        assert!(stale(table.resolve(again)), "a removed name is stale");
    }

    #[test]
    fn an_evicted_directory_is_reopened_by_name_and_checked() {
        let (_dir, real, table, root) = served(1);
        for sub in ["d1", "d2"] {
            std::fs::create_dir(format!("{real}/{sub}")).unwrap();
        }
        std::fs::write(format!("{real}/d1/f"), "x").unwrap();
        let d1 = look(&table, root, "d1").unwrap();
        let d1_identity = identity(&table.resolve(d1).unwrap());
        let f = look(&table, d1, "f").unwrap();
        let d2 = look(&table, root, "d2").unwrap();
        assert_eq!(table.audit(), (3, 1), "d2 evicted d1's descriptor");
        // d1 and the file under it are reached again through their names.
        assert_eq!(identity(&table.resolve(d1).unwrap()), d1_identity);
        assert!(table.resolve(f).is_ok());
        assert!(table.resolve(d2).is_ok());
        // Once another directory holds d1's name, d1 and everything under it are stale.
        let _ = table.resolve(d2);
        assert_eq!(table.audit(), (3, 1));
        std::fs::rename(format!("{real}/d1"), format!("{real}/old")).unwrap();
        std::fs::create_dir(format!("{real}/d1")).unwrap();
        std::fs::write(format!("{real}/d1/f"), "x").unwrap();
        assert!(stale(table.resolve(d1)));
        assert!(stale(table.resolve(f)));
    }

    #[test]
    fn a_parent_stays_while_a_known_child_is_under_it_and_goes_once_the_child_moves() {
        let (_dir, real, table, root) = served(8);
        for sub in ["d1", "d2"] {
            std::fs::create_dir(format!("{real}/{sub}")).unwrap();
        }
        std::fs::write(format!("{real}/d1/f"), "x").unwrap();
        let d1 = look(&table, root, "d1").unwrap();
        let d2 = look(&table, root, "d2").unwrap();
        let f = look(&table, d1, "f").unwrap();
        table.forget(&[(d1, 1)]);
        assert_eq!(table.audit().0, 3, "f's place still runs through d1");
        assert!(table.resolve(f).is_ok());
        // The file moves; its place now runs through d2, and nothing holds d1.
        std::fs::rename(format!("{real}/d1/f"), format!("{real}/d2/f")).unwrap();
        assert!(
            stale(table.resolve(f)),
            "until the move is recorded, f's name is gone"
        );
        table.moved(
            identity(&open_path(&format!("{real}/d2/f"))),
            d2,
            &name("f"),
        );
        assert!(stale(table.resolve(d1)));
        assert!(table.resolve(f).is_ok(), "f resolves through d2");
        assert_eq!(table.audit().0, 2);
        // An identity the table never saw moves nothing.
        table.moved((0, 0), root, &name("x"));
        table.forget(&[(f, 1), (d2, 1)]);
        assert_eq!(table.audit(), (0, 0));
    }

    #[test]
    fn reset_forgets_every_inode_but_the_served_roots() {
        let (_dir, real, table, root) = served(8);
        std::fs::create_dir(format!("{real}/d")).unwrap();
        std::fs::write(format!("{real}/d/f"), "x").unwrap();
        let d = look(&table, root, "d").unwrap();
        let f = look(&table, d, "f").unwrap();
        table.reset();
        assert_eq!(table.audit(), (0, 0));
        assert!(stale(table.resolve(d)));
        assert!(stale(table.resolve(f)));
        assert!(table.resolve(root).is_ok());
        assert_eq!(
            root_inode(&table, &real),
            root,
            "the synthetic tree is unchanged"
        );
        let d_again = look(&table, root, "d").unwrap();
        assert_ne!(d_again, d, "inode numbers are not reused");
        assert!(look(&table, d_again, "f").is_ok());
    }

    #[test]
    fn a_request_keeps_its_descriptor_when_its_inode_is_forgotten() {
        let (_dir, real, table, root) = served(8);
        std::fs::create_dir(format!("{real}/d")).unwrap();
        std::fs::write(format!("{real}/d/f"), "x").unwrap();
        let d = look(&table, root, "d").unwrap();
        // A request on `d` took its descriptor; then the guest forgets `d`.
        let held = table.resolve(d).unwrap();
        table.forget(&[(d, 1)]);
        assert_eq!(table.audit().0, 0, "the forgotten node is gone");
        assert!(
            fstat(held.as_raw_fd()).is_ok(),
            "the in-flight request's descriptor still works"
        );
        // That request now enters a child under the forgotten parent.
        let child = openat(
            held.as_raw_fd(),
            &name("f"),
            libc::O_PATH | libc::O_NOFOLLOW | libc::O_CLOEXEC,
            0,
        )
        .unwrap();
        let st = fstat(child.as_raw_fd()).unwrap();
        let f = table.enter(child, &st, d, &name("f"));
        // Neither inode can be reached again: no walk runs through a forgotten parent.
        assert!(stale(table.resolve(d)));
        assert!(stale(table.resolve(f)));
        table.forget(&[(f, 1)]);
        assert_eq!(table.audit(), (0, 0));
        // A forgotten directory is never cached again by a walk that started before the forget.
        table.lock().cache(d, held);
        assert_eq!(table.audit(), (0, 0));
    }

    #[test]
    fn concurrent_lookups_renames_and_forgets_leave_the_table_consistent() {
        let (_dir, real, table, root) = served(2);
        for sub in ["a", "b", "c"] {
            std::fs::create_dir(format!("{real}/{sub}")).unwrap();
            for i in 0..4 {
                std::fs::write(format!("{real}/{sub}/{sub}{i}"), "x").unwrap();
            }
        }
        let table = Arc::new(table);
        let threads: Vec<_> = (0..8)
            .map(|t| {
                let (table, real) = (Arc::clone(&table), real.clone());
                std::thread::spawn(move || {
                    let subs = ["a", "b", "c"];
                    for i in 0..60 {
                        let (from, to) = (subs[(t + i) % 3], subs[(t + i + 1) % 3]);
                        let (Ok(dir), Ok(other)) =
                            (look(&table, root, from), look(&table, root, to))
                        else {
                            continue;
                        };
                        let file = format!("{}{}", subs[(t * 5 + i) % 3], i % 4);
                        if let Ok(f) = look(&table, dir, &file) {
                            match table.resolve(f) {
                                Ok(fd) => assert!(fstat(fd.as_raw_fd()).is_ok()),
                                Err(error) => assert_eq!(error.raw_os_error(), Some(libc::ESTALE)),
                            }
                            if i % 3 == 0
                                && std::fs::rename(
                                    format!("{real}/{from}/{file}"),
                                    format!("{real}/{to}/{file}"),
                                )
                                .is_ok()
                                && let Ok(moved) =
                                    std::fs::symlink_metadata(format!("{real}/{to}/{file}"))
                            {
                                use std::os::unix::fs::MetadataExt;
                                table.moved((moved.dev(), moved.ino()), other, &name(&file));
                            }
                            table.forget(&[(f, 1)]);
                        }
                        table.forget(&[(dir, 1), (other, 1)]);
                    }
                })
            })
            .collect();
        for thread in threads {
            thread.join().unwrap();
        }
        assert_eq!(table.audit().0, 0, "no inode outlives its lookups");
    }
}
