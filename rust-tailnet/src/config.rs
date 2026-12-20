use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs,
    io::Write,
    net::{IpAddr, SocketAddr},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::Path,
};
use tailscale::keys::{Export, NodeKeyPair, NodePublicKey, PersistState};

#[derive(Deserialize, Clone, PartialEq, Eq)]
pub struct Forward {
    pub port: u16,
    pub target: SocketAddr,
    #[serde(default)]
    pub allow: Vec<String>,
}
impl Forward {
    pub fn allows(&self, ip: IpAddr, tags: &[String]) -> bool {
        self.allow.is_empty()
            || self.allow.iter().any(|rule| {
                rule.parse::<IpNet>().is_ok_and(|net| net.contains(&ip))
                    || rule
                        .parse::<IpAddr>()
                        .is_ok_and(|addr| addr.to_canonical() == ip)
                    || (rule.starts_with("tag:") && tags.contains(rule))
            })
    }
}

#[derive(Deserialize, Clone)]
pub struct Settings {
    #[serde(default)]
    pub hostname: String,
    #[serde(default)]
    pub forwards: Vec<Forward>,
}
impl Settings {
    pub fn parse(raw: &str) -> Option<Self> {
        let mut s: Self = serde_json::from_str(raw).ok()?;
        if s.hostname.is_empty() {
            s.hostname = "approute".into();
        }
        if s.hostname.len() > 63
            || s.hostname.starts_with('-')
            || s.hostname.ends_with('-')
            || !s
                .hostname
                .bytes()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == b'-')
            || s.forwards.len() > 16
        {
            return None;
        }
        let mut ports = HashSet::new();
        for f in &mut s.forwards {
            if f.port == 0
                || !ports.insert(f.port)
                || f.target.port() == 0
                || !f.target.ip().is_loopback()
            {
                return None;
            }
            for allow in &mut f.allow {
                *allow = allow.trim().to_owned();
                let tag = allow
                    .strip_prefix("tag:")
                    .is_some_and(|v| !v.is_empty() && !v.contains([',', ' ', '\t', '\r', '\n']));
                if !tag && allow.parse::<IpAddr>().is_err() && allow.parse::<IpNet>().is_err() {
                    return None;
                }
            }
        }
        Some(s)
    }
}

// Keep the original flat identity format. During renewal the current key
// remains recoverable until a map confirms the pending public key.
#[derive(Serialize, Deserialize)]
struct Identity {
    #[serde(flatten)]
    active: PersistState,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pending: Option<Export<NodeKeyPair>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signing_seed: Option<[u8; 32]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    lock: Option<crate::lock::PinState>,
}
impl Identity {
    fn read(home: &Path, create: bool) -> Option<Self> {
        let dir = home.join("tailscale-rust");
        if create {
            fs::create_dir_all(&dir).ok()?;
        }
        if !dir.symlink_metadata().ok()?.is_dir() {
            return None;
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700)).ok()?;
        let file = dir.join("identity.json");
        match file.symlink_metadata() {
            Ok(m) if m.is_file() && m.len() <= 2 * 1024 * 1024 => {
                fs::set_permissions(&file, fs::Permissions::from_mode(0o600)).ok()?;
                serde_json::from_slice(&fs::read(file).ok()?).ok()
            }
            Err(e) if create && e.kind() == std::io::ErrorKind::NotFound => {
                let value = Self {
                    active: Default::default(),
                    pending: None,
                    signing_seed: None,
                    lock: None,
                };
                value.write(home)?;
                Some(value)
            }
            _ => None,
        }
    }
    fn write(&self, home: &Path) -> Option<()> {
        let dir = home.join("tailscale-rust");
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .ok()?
            .as_nanos();
        let tmp = dir.join(format!("identity.{}.{stamp}.tmp", std::process::id()));
        let mut f = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .ok()?;
        let finish = || -> std::io::Result<()> {
            serde_json::to_writer(&mut f, self)?;
            if f.metadata()?.len() > 2 * 1024 * 1024 {
                return Err(std::io::Error::other("identity too large"));
            }
            f.flush()?;
            f.sync_all()?;
            fs::rename(&tmp, dir.join("identity.json"))
        };
        let mut finish = finish;
        if finish().is_err() {
            let _ = fs::remove_file(tmp);
            return None;
        }
        Some(())
    }
}
pub fn renew(home: &Path) -> Option<()> {
    let mut store = Identity::read(home, false)?;
    if store.pending.is_none() {
        store.pending = Some(PersistState::default().node_key);
        store.write(home)?;
    }
    Some(())
}
pub fn confirm(home: &Path, public: NodePublicKey) -> Option<()> {
    let mut store = Identity::read(home, false)?;
    let candidate = store.pending.take()?;
    if candidate.import().public != public {
        return None;
    }
    store.active.node_key = candidate;
    store.write(home)
}
pub fn save_lock(home: &Path, pin: &crate::lock::PinState) -> Option<()> {
    let mut store = Identity::read(home, false)?;
    store.lock = Some(pin.clone());
    store.write(home)
}
pub fn identity(home: &Path, hostname: &str) -> Option<tailscale::Config> {
    let mut store = Identity::read(home, true)?;
    // NLKey is Ed25519. Keep a dedicated signing seed, independent of the
    // SDK's X25519 network_lock_key and all WireGuard and machine keys.
    if store.signing_seed.is_none() {
        store.signing_seed =
            Some(ed25519_dalek::SigningKey::generate(&mut rand_core::OsRng).to_bytes());
        store.write(home)?;
    }
    let signing = ed25519_dalek::SigningKey::from_bytes(&store.signing_seed?);
    let mut cfg = tailscale::Config::from(store.active);
    if let Some(key) = store.pending {
        cfg.previous_node = Some(cfg.key_state.node_key.import().public);
        cfg.key_state.node_key = key;
    }
    cfg.requested_hostname = Some(hostname.to_owned());
    cfg.client_name = Some("AppRoute".into());
    #[cfg(feature = "lab")]
    {
        // A lab artifact can never join a real tailnet.
        let url = std::env::var("APPROUTE_LAB_CONTROL").ok()?.parse().ok()?;
        cfg.control_server_url = url;
        if cfg.control_server_url.scheme() != "http"
            || cfg.control_server_url.host_str() != Some("127.0.0.1")
        {
            return None;
        }
        cfg.ephemeral = true;
    }
    crate::lock::attach(&mut cfg, home, signing, store.lock)?;
    Some(cfg)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(not(feature = "lab"))]
    #[test]
    fn isolated_identity() {
        use std::os::unix::fs::MetadataExt;
        let root = std::env::temp_dir().join(format!(
            "approute-ts-test-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::create_dir(&root).unwrap();
        let go = root.join("tailscale");
        fs::create_dir(&go).unwrap();
        fs::write(go.join("tailscaled.state"), b"sentinel").unwrap();
        let file = root.join("tailscale-rust/identity.json");
        let a = identity(&root, "test").unwrap();
        let b = identity(&root, "test").unwrap();
        assert!(!a.ephemeral && a.control_server_url.scheme() == "https");
        assert_eq!(fs::metadata(&file).unwrap().mode() & 0o777, 0o600);
        assert_eq!(
            fs::metadata(file.parent().unwrap()).unwrap().mode() & 0o777,
            0o700
        );
        assert!(
            serde_json::to_vec(&a.key_state).unwrap() == serde_json::to_vec(&b.key_state).unwrap()
        );
        let first = a.key_state.node_key.import().public;
        renew(&root).unwrap();
        let candidate = identity(&root, "test").unwrap();
        let second = candidate.key_state.node_key.import().public;
        assert!(candidate.previous_node == Some(first) && second != first);
        assert!(
            candidate.key_state.machine_key.import().public
                == a.key_state.machine_key.import().public
        );
        assert!(confirm(&root, first).is_none());
        renew(&root).unwrap();
        assert!(
            identity(&root, "test")
                .unwrap()
                .key_state
                .node_key
                .import()
                .public
                == second
        );
        confirm(&root, second).unwrap();
        let after = identity(&root, "test").unwrap();
        assert!(
            after.previous_node.is_none() && after.key_state.node_key.import().public == second
        );
        fs::write(&file, b"corrupt").unwrap();
        assert!(identity(&root, "test").is_none());
        assert_eq!(fs::read(&file).unwrap(), b"corrupt");
        assert_eq!(fs::read(go.join("tailscaled.state")).unwrap(), b"sentinel");
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn forward_validation() {
        for bad in [
            r#"{"hostname":"bad name"}"#,
            r#"{"forwards":[{"port":80,"target":"192.0.2.1:80"}]}"#,
            r#"{"forwards":[{"port":0,"target":"[::1]:80"}]}"#,
            r#"{"forwards":[{"port":80,"target":"127.0.0.1:80","allow":["tag:"]}]}"#,
            r#"{"forwards":[{"port":80,"target":"127.0.0.1:80"},{"port":80,"target":"[::1]:80"}]}"#,
        ] {
            assert!(Settings::parse(bad).is_none());
        }
        let f = Settings::parse(r#"{"hostname":"test","forwards":[{"port":80,"target":"[::1]:80","allow":["tag:dev","100.64.2.0/24"]}]}"#).unwrap().forwards.remove(0);
        assert!(f.allows("100.64.2.12".parse().unwrap(), &[]));
        assert!(!f.allows("100.65.1.12".parse().unwrap(), &[]));
        assert!(f.allows("100.65.1.12".parse().unwrap(), &["tag:dev".into()]));
    }
}
