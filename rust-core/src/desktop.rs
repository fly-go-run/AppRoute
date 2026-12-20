// Desktop state is enabled only by the native host, never by imported JSON.
use crate::{engine::State, policy::Policy};
pub(crate) mod readiness;
use std::{
    fs,
    io::{self, Write},
    path::Path,
};

pub(crate) fn write(path: &Path, bytes: &[u8]) -> io::Result<()> {
    static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let tmp = path.with_extension(format!(
        "{}.{}.tmp",
        std::process::id(),
        SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let mut opts = fs::OpenOptions::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let mut file = opts.write(true).create_new(true).open(&tmp)?;
    let result = file
        .write_all(bytes)
        .and_then(|_| file.sync_data())
        .and_then(|_| fs::rename(&tmp, path));
    if result.is_err() {
        let _ = fs::remove_file(tmp);
        return result;
    }
    // The rename is only durable once the directory is: until then a power
    // cut can bring back the old file (or none), even after a later delete
    // elsewhere landed. A host deletes its older copy on the strength of
    // this answer.
    sync_dir(parent(path))
}

/// The directory holding `path`; "." for a bare file name.
fn parent(path: &Path) -> &Path {
    match path.parent() {
        Some(dir) if !dir.as_os_str().is_empty() => dir,
        _ => Path::new("."),
    }
}

/// Makes the entries of `dir` (a file renamed, made or removed in it)
/// survive a power cut.
pub(crate) fn sync_dir(dir: &Path) -> io::Result<()> {
    fs::File::open(dir)?.sync_all()
}

/// `dir` and every missing parent, private to this user (0700); each one
/// made is synced into its parent, so files written in it later are not
/// lost with it.
pub(crate) fn create_dir(dir: &Path) -> io::Result<()> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    let parent = parent(dir);
    create_dir(parent)?;
    let mut builder = fs::DirBuilder::new();
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    match builder.create(dir) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists && dir.is_dir() => return Ok(()),
        result => result?,
    }
    sync_dir(parent)
}

/// Deletes a host's older copy of what `dir` now holds: only once `dir`
/// is synced, so the newer file it was merged into (written by this or an
/// earlier start) cannot be lost by a power cut that keeps the delete.
pub(crate) fn remove_legacy(dir: &Path, file: &str) -> io::Result<()> {
    sync_dir(dir)?;
    fs::remove_file(dir.join(file))
}
pub(crate) fn read(path: &Path, limit: u64) -> io::Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.len() > limit {
        return Err(io::ErrorKind::InvalidData.into());
    }
    fs::read(path)
}
pub(crate) struct Desktop {
    pub readiness: readiness::Monitor,
    pub line: Option<LineProbe>,
}
impl Desktop {
    /// The Mac extension's state. Its Fake-IP journal, manual selections
    /// and today's traffic are in the home every host gives (ffi.rs `start`).
    pub fn new(line: Option<LineProbe>) -> Self {
        Self {
            readiness: readiness::Monitor::default(),
            line,
        }
    }
}
impl State {
    pub fn desktop_summary(&self) -> serde_json::Value {
        let p = self.policy.read().unwrap();
        let mut nodes = serde_json::Map::new();
        for n in p.nodes.values() {
            if let Some((name, id)) = p.subscriptions.original(&n.name) {
                let list = nodes.entry(id).or_insert_with(|| serde_json::json!([]));
                list.as_array_mut()
                    .unwrap()
                    .push(serde_json::json!({"name":name,"type":n.kind}));
            }
        }
        serde_json::json!({"nodes":nodes,"renames":p.subscriptions.report(),"persistError":p.dns.pool.as_ref().is_some_and(|v|v.failed()),"skipped":p.skipped_nodes})
    }
}

pub type LineProbe = extern "C" fn(u32, u16, u8, *mut u8, i32) -> i32;
pub(crate) async fn line(
    probe: LineProbe,
    policy: &Policy,
    name: &str,
    refresh: bool,
) -> Result<serde_json::Value, u16> {
    use crate::policy::Protocol;
    use std::net::IpAddr;
    let node = policy.nodes.get(name).ok_or(400u16)?;
    let entry = node.entry_node().map_err(|_| 400u16)?;
    let node = entry.as_ref().unwrap_or(node);
    let server = node.server.clone();
    let port = node.port;
    let addresses = tokio::time::timeout(
        std::time::Duration::from_secs(4),
        policy.dns.real(&server, port),
    )
    .await
    .map_err(|_| 504u16)?
    .map_err(|_| 503u16)?;
    let ip = addresses
        .iter()
        .find_map(|a| match a.ip().to_canonical() {
            IpAddr::V4(v) => Some(v),
            _ => None,
        })
        .ok_or(400u16)?;
    let domestic = policy
        .country
        .as_ref()
        .is_some_and(|set| set.contains_v4(ip));
    let tcp = !matches!(node.kind, Protocol::Hysteria2 | Protocol::Tuic);
    let flags = u8::from(domestic) | (u8::from(tcp) << 1) | (u8::from(refresh) << 2);
    tokio::task::spawn_blocking(move || {
        let mut b = vec![0; 16384];
        let n = probe(u32::from(ip), port, flags, b.as_mut_ptr(), b.len() as i32);
        if n <= 0 || n as usize > b.len() {
            return Err(503u16);
        }
        let mut v: serde_json::Value =
            serde_json::from_slice(&b[..n as usize]).map_err(|_| 503u16)?;
        for s in v["stations"].as_array_mut().ok_or(503u16)? {
            if s["server"] == true {
                s["name"] = serde_json::json!(server);
            }
        }
        Ok(v)
    })
    .await
    .map_err(|_| 503u16)?
}

#[cfg(test)]
mod tests {
    use super::*;

    // The store's directories are made private, each synced into its parent;
    // a write lands whole and the older copy goes after a sync.
    #[test]
    fn private_directories_and_durable_writes() {
        let root = std::env::temp_dir().join(format!("approute-desktop-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let dir = root.join("a").join("b");
        create_dir(&dir).unwrap();
        create_dir(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for d in [root.join("a"), dir.clone()] {
                assert_eq!(fs::metadata(d).unwrap().permissions().mode() & 0o777, 0o700);
            }
        }
        write(&dir.join("new"), b"new").unwrap();
        write(&dir.join("new"), b"newer").unwrap();
        assert_eq!(fs::read(dir.join("new")).unwrap(), b"newer");
        assert_eq!(
            fs::read_dir(&dir).unwrap().count(),
            1,
            "no temporary file left"
        );
        fs::write(dir.join("old"), b"old").unwrap();
        remove_legacy(&dir, "old").unwrap();
        assert!(!dir.join("old").exists());
        // A file where a directory should be: nothing is made.
        fs::write(root.join("file"), b"").unwrap();
        assert!(create_dir(&root.join("file").join("x")).is_err());
        // A directory in the file's place: the write fails and leaves no temporary file.
        fs::create_dir(dir.join("taken")).unwrap();
        fs::write(dir.join("taken").join("x"), b"").unwrap();
        assert!(write(&dir.join("taken"), b"x").is_err());
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 2);
        fs::remove_dir_all(&root).unwrap();
    }
}
