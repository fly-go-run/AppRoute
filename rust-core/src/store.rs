//! Small private files in a host's directory (PL2 存储). Every file starts
//! with the sha256 of the rest. With a key (Android, PL2 D1) the body is
//! sealed with ChaCha20-Poly1305 bound to its file name; without one it is
//! stored as is, the router's format since RR1. Writes are atomic and
//! durable (`desktop::write`). Subscription sources (src/sources/) keep their cache
//! here, and the manual selections (src/selections.rs); traffic will too.
use crate::desktop;
use chacha20poly1305::{
    aead::{Aead, KeyInit, Payload},
    ChaCha20Poly1305, Key, Nonce,
};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::{Digest, Sha256};
use std::{
    fs, io,
    path::{Path, PathBuf},
    time::SystemTime,
};
use zeroize::Zeroizing;

// A body of up to 8 MiB, its hash, and when sealed a nonce and a tag.
pub(crate) const LIMIT: u64 = (8 << 20) + 32 + 12 + 16;

#[derive(Clone)]
pub struct Store {
    dir: PathBuf,
    key: Option<Zeroizing<[u8; 32]>>,
    scratch: Option<std::sync::Arc<Scratch>>,
}

// A key that the host could not persist must never replace durable choices
// or bodies. Keep the scratch directory alive through outstanding disk jobs.
struct Scratch(PathBuf);
impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// The body after a matching sha256 header.
pub(crate) fn checked(bytes: &[u8]) -> Option<&[u8]> {
    let (hash, body) = bytes.split_at_checked(32)?;
    (Sha256::digest(body)[..] == *hash).then_some(body)
}
/// A plain (never sealed) file with a sha256 header.
pub(crate) fn read_checked(path: &Path) -> Option<Vec<u8>> {
    let bytes = desktop::read(path, (8 << 20) + 32).ok()?;
    checked(&bytes).map(<[u8]>::to_vec)
}

/// Keeps a copy of unreadable bytes beside `path` before the next write
/// replaces them. False when no copy could be made: the file stays as is.
pub(crate) fn keep_unreadable(path: &Path, bytes: &[u8]) -> bool {
    let backup = path.with_extension(format!("corrupt-{}", blake3::hash(bytes).to_hex()));
    fs::hard_link(path, &backup).is_ok() || desktop::read(&backup, LIMIT).is_ok_and(|v| v == *bytes)
}

impl Store {
    /// `key`: none, or 32 bytes that seal subscription bodies. It stays in
    /// memory only and is wiped when the store goes.
    pub fn open(dir: impl Into<PathBuf>, key: Option<&[u8]>) -> Result<Self, String> {
        let key = key
            .map(|k| {
                <[u8; 32]>::try_from(k)
                    .map(Zeroizing::new)
                    .map_err(|_| "source key must be 32 bytes")
            })
            .transpose()?;
        Ok(Self {
            dir: dir.into(),
            key,
            scratch: None,
        })
    }
    pub fn dir(&self) -> &Path {
        &self.dir
    }
    pub fn sealed(&self) -> bool {
        self.key.is_some()
    }
    pub(crate) fn temporary(mut self) -> io::Result<Self> {
        use std::os::unix::fs::DirBuilderExt;
        let mut random = [0; 16];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| io::Error::other("random unavailable"))?;
        let path = self
            .dir
            .join(format!("temporary-{:032x}", u128::from_be_bytes(random)));
        fs::DirBuilder::new().mode(0o700).create(&path)?;
        self.scratch = Some(std::sync::Arc::new(Scratch(path)));
        Ok(self)
    }
    pub(crate) fn data_dir(&self) -> &Path {
        self.scratch.as_ref().map_or(&self.dir, |s| &s.0)
    }
    pub fn path(&self, file: &str) -> PathBuf {
        self.data_dir().join(file)
    }
    pub fn modified(&self, file: &str) -> Option<SystemTime> {
        self.path(file).metadata().ok()?.modified().ok()
    }
    fn cipher(&self) -> Option<ChaCha20Poly1305> {
        self.key
            .as_ref()
            .map(|k| ChaCha20Poly1305::new(Key::from_slice(&k[..])))
    }
    /// A body whose header matches and, with a key, that opens with it.
    pub fn read(&self, file: &str) -> Option<Vec<u8>> {
        let bytes = desktop::read(&self.path(file), LIMIT).ok()?;
        self.open_bytes(file, &bytes)
    }
    /// The body of `bytes` read from `file`, as `read` checks it.
    pub(crate) fn open_bytes(&self, file: &str, bytes: &[u8]) -> Option<Vec<u8>> {
        let stored = checked(bytes)?;
        let Some(cipher) = self.cipher() else {
            return Some(stored.to_vec());
        };
        let (nonce, sealed) = stored.split_at_checked(12)?;
        cipher
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: sealed,
                    aad: file.as_bytes(),
                },
            )
            .ok()
    }
    pub(crate) fn ensure_dir(&self) -> io::Result<()> {
        desktop::create_dir(&self.dir)
    }
    /// The directory made (0700) if missing, and its entry in its parent
    /// synced, whoever made it: a host's older copies elsewhere are deleted
    /// only once what replaced them here survives a power cut.
    pub fn settle(&self) -> io::Result<()> {
        self.ensure_dir()?;
        desktop::sync_dir(self.dir.parent().unwrap_or(Path::new("/")))
    }
    pub fn write(&self, file: &str, body: &[u8]) -> io::Result<()> {
        if body.len() > 8 << 20 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        self.ensure_dir()?;
        let stored = match self.cipher() {
            None => body.to_vec(),
            Some(cipher) => {
                let mut nonce = [0; 12];
                SystemRandom::new()
                    .fill(&mut nonce)
                    .map_err(|_| io::Error::other("no random source"))?;
                let sealed = cipher
                    .encrypt(
                        Nonce::from_slice(&nonce),
                        Payload {
                            msg: body,
                            aad: file.as_bytes(),
                        },
                    )
                    .map_err(|_| io::Error::other("cannot seal"))?;
                [&nonce[..], &sealed].concat()
            }
        };
        let mut bytes = Sha256::digest(&stored).to_vec();
        bytes.extend_from_slice(&stored);
        desktop::write(&self.path(file), &bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sealed_bodies_open_only_with_their_key_and_name() {
        let dir = std::env::temp_dir().join(format!("approute-sealed-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        let key = [7u8; 32];
        let store = Store::open(&dir, Some(&key)).unwrap();
        let file = "subscription-a".to_owned();
        store
            .write(&file, b"socks5://198.51.100.4:1080#a\n")
            .unwrap();
        let raw = fs::read(store.path(&file)).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"socks5"));
        assert_eq!(
            store.read(&file).unwrap(),
            b"socks5://198.51.100.4:1080#a\n"
        );
        // Another key, or the same bytes under another name: unreadable.
        assert!(Store::open(&dir, Some(&[8u8; 32]))
            .unwrap()
            .read(&file)
            .is_none());
        let other = "subscription-b".to_owned();
        fs::write(store.path(&other), &raw).unwrap();
        assert!(store.read(&other).is_none());
        assert!(Store::open(&dir, Some(&[1u8; 31])).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
