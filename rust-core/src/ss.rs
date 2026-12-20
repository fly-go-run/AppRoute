// SIP004 AEAD. TCP authenticates the length and payload separately. UDP
// uses a fresh subkey per datagram. The legacy MD5 KDF is protocol-defined.
use crate::relay;
use chacha20poly1305::{aead::AeadInPlace, KeyInit, XChaCha20Poly1305};
use md5::{Digest, Md5};
use ring::{
    aead, hkdf,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::{HashSet, VecDeque},
    io::{self, ErrorKind},
    sync::{
        atomic::{AtomicBool, Ordering},
        Mutex,
    },
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

const MAX: usize = 0x3fff;
const TAG: usize = 16;
const HEADER: usize = 2 + TAG;
const RECENT: usize = 8192;

fn corrupt() -> io::Error {
    ErrorKind::InvalidData.into()
}

#[derive(Default)]
struct Salts {
    seen: HashSet<[u8; 16]>,
    order: VecDeque<[u8; 16]>,
}

pub struct Keys {
    xchacha: bool,
    algo: &'static aead::Algorithm,
    key: [u8; 32],
    recent: Mutex<Salts>,
}

impl Keys {
    pub fn new(cipher: &str, password: &str) -> Result<Self, String> {
        let algo = match cipher {
            "aes-128-gcm" => &aead::AES_128_GCM,
            "aes-256-gcm" => &aead::AES_256_GCM,
            "chacha20-ietf-poly1305" | "xchacha20-ietf-poly1305" => &aead::CHACHA20_POLY1305,
            _ => return Err("unsupported ss cipher".into()),
        };
        let mut key = [0; 32];
        key[..16].copy_from_slice(&Md5::digest(password.as_bytes()));
        if algo.key_len() == 32 {
            let next = Md5::new()
                .chain_update(&key[..16])
                .chain_update(password.as_bytes())
                .finalize();
            key[16..].copy_from_slice(&next);
        }
        Ok(Self {
            xchacha: cipher == "xchacha20-ietf-poly1305",
            algo,
            key,
            recent: Mutex::default(),
        })
    }

    // Record outbound salts and authenticated inbound salts only. Use the
    // first 128 random bits to bound the per-node replay window.
    fn remember(&self, salt: &[u8]) -> io::Result<()> {
        let mut recent = self.recent.lock().map_err(|_| corrupt())?;
        let id: [u8; 16] = salt[..16].try_into().map_err(|_| corrupt())?;
        if !recent.seen.insert(id) {
            return Err(corrupt());
        }
        recent.order.push_back(id);
        if recent.order.len() > RECENT {
            if let Some(old) = recent.order.pop_front() {
                recent.seen.remove(&old);
            }
        }
        Ok(())
    }

    fn session(&self, salt: &[u8]) -> io::Result<Session> {
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA1_FOR_LEGACY_USE_ONLY, salt)
            .extract(&self.key[..self.algo.key_len()]);
        let okm = prk
            .expand(&[b"ss-subkey"], self.algo)
            .map_err(|_| corrupt())?;
        let cipher = if self.xchacha {
            let mut key = zeroize::Zeroizing::new([0; 32]);
            okm.fill(key.as_mut()).map_err(|_| corrupt())?;
            Cipher::XChaCha(XChaCha20Poly1305::new((&*key).into()))
        } else {
            Cipher::Standard(aead::LessSafeKey::new(okm.into()))
        };
        Ok(Session { cipher, counter: 0 })
    }

    fn initiate(&self, out: &mut Vec<u8>) -> io::Result<Session> {
        out.resize(self.algo.key_len(), 0);
        SystemRandom::new().fill(out).map_err(|_| corrupt())?;
        self.remember(out)?;
        self.session(out)
    }

    pub fn packet(&self, out: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
        let mut session = self.initiate(out)?;
        session.seal(out, payload)
    }

    pub fn unpack<'a>(&self, data: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let (salt, packet) = data
            .split_at_mut_checked(self.algo.key_len())
            .ok_or_else(corrupt)?;
        let plain = self.session(salt)?.open(packet)?;
        self.remember(salt)?;
        Ok(plain)
    }
}

// The overwhelmingly common case uses ring. Keep the key inline to avoid
// an extra heap allocation for every UDP datagram.
#[allow(clippy::large_enum_variant)]
enum Cipher {
    Standard(aead::LessSafeKey),
    XChaCha(XChaCha20Poly1305),
}

struct Session {
    cipher: Cipher,
    counter: u64,
}

impl Session {
    fn nonce(&mut self) -> io::Result<[u8; 24]> {
        let mut bytes = [0; 24];
        bytes[..8].copy_from_slice(&self.counter.to_le_bytes());
        self.counter = self.counter.checked_add(1).ok_or_else(corrupt)?;
        Ok(bytes)
    }

    fn seal(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        let pos = out.len();
        out.extend_from_slice(data);
        let nonce = self.nonce()?;
        match &self.cipher {
            Cipher::Standard(aead) => {
                let nonce =
                    aead::Nonce::try_assume_unique_for_key(&nonce[..12]).map_err(|_| corrupt())?;
                let tag = aead
                    .seal_in_place_separate_tag(nonce, aead::Aad::empty(), &mut out[pos..])
                    .map_err(|_| corrupt())?;
                out.extend_from_slice(tag.as_ref());
            }
            Cipher::XChaCha(aead) => {
                let tag = aead
                    .encrypt_in_place_detached((&nonce).into(), &[], &mut out[pos..])
                    .map_err(|_| corrupt())?;
                out.extend_from_slice(&tag);
            }
        }
        Ok(())
    }

    fn open<'a>(&mut self, b: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        let nonce = self.nonce()?;
        match &self.cipher {
            Cipher::Standard(aead) => {
                let nonce =
                    aead::Nonce::try_assume_unique_for_key(&nonce[..12]).map_err(|_| corrupt())?;
                aead.open_in_place(nonce, aead::Aad::empty(), b)
                    .map_err(|_| corrupt())
            }
            Cipher::XChaCha(aead) => {
                let (body, tag) = b.split_at_mut(b.len().checked_sub(TAG).ok_or_else(corrupt)?);
                aead.decrypt_in_place_detached((&nonce).into(), &[], body, (&*tag).into())
                    .map_err(|_| corrupt())?;
                Ok(body)
            }
        }
    }

    fn frame(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        for part in data.chunks(MAX) {
            self.seal(out, &(part.len() as u16).to_be_bytes())?;
            self.seal(out, part)?;
        }
        Ok(())
    }
}

thread_local! {
    static CIPHERTEXT: std::cell::RefCell<Vec<u8>> = const { std::cell::RefCell::new(Vec::new()) };
}

// Coalesce the address with client-first data. Server-first protocols
// must still get the address if the application waits for a greeting.
pub async fn send(
    mut src: impl AsyncRead + Unpin,
    mut dst: impl AsyncWrite + Unpin,
    keys: &Keys,
    mut address: Vec<u8>,
    early: Vec<u8>,
    active: &AtomicBool,
) -> io::Result<()> {
    let mut out = Vec::with_capacity(512);
    let mut session = keys.initiate(&mut out)?;
    if early.is_empty() {
        address.reserve(2048);
        if let Ok(result) = tokio::time::timeout(
            std::time::Duration::from_millis(1),
            src.read_buf(&mut address),
        )
        .await
        {
            result?;
        }
    } else {
        address.extend_from_slice(&early);
    }
    session.frame(&mut out, &address)?;
    drop((early, address));
    dst.write_all(&out).await?;
    drop(out);
    loop {
        let (b, n) = relay::chunk(&mut src).await?;
        if n == 0 {
            relay::recycle(b);
            return dst.shutdown().await;
        }
        let mut out = CIPHERTEXT.take();
        out.clear();
        out.reserve(n + n.div_ceil(MAX) * (HEADER + TAG));
        session.frame(&mut out, &b[..n])?;
        relay::recycle(b);
        dst.write_all(&out).await?;
        CIPHERTEXT.set(out);
        active.store(true, Ordering::Relaxed);
    }
}

// Authenticate a batch and compact only complete payloads before writing.
// An incomplete record remains at the end until the next read.
pub async fn receive(
    mut src: impl AsyncRead + Unpin,
    mut dst: impl AsyncWrite + Unpin,
    keys: &Keys,
    active: &AtomicBool,
) -> io::Result<()> {
    let mut salt = [0; 32];
    let salt = &mut salt[..keys.algo.key_len()];
    if src.read(&mut salt[..1]).await? == 0 {
        return dst.shutdown().await;
    }
    src.read_exact(&mut salt[1..]).await?;
    let mut session = keys.session(salt)?;
    let mut first = true;
    let mut required = None;
    let mut tail = Vec::new();
    loop {
        let (mut b, n) = relay::read_after(&mut src, &tail).await?;
        if n == 0 {
            if first || !tail.is_empty() || required.is_some() {
                return Err(corrupt());
            }
            relay::recycle(b);
            return dst.shutdown().await;
        }
        let end = n + tail.len();
        tail.clear();
        let (mut pos, mut plain) = (0, 0);
        loop {
            if required.is_none() {
                if end - pos < HEADER {
                    break;
                }
                let len = session.open(&mut b[pos..pos + HEADER])?;
                let len = u16::from_be_bytes([len[0], len[1]]) as usize;
                if len > MAX {
                    return Err(corrupt());
                }
                pos += HEADER;
                required = Some(len);
            }
            let len = required.unwrap();
            if end - pos < len + TAG {
                break;
            }
            session.open(&mut b[pos..pos + len + TAG])?;
            if first {
                keys.remember(salt)?;
                first = false
            }
            b.copy_within(pos..pos + len, plain);
            plain += len;
            pos += len + TAG;
            required = None;
        }
        tail.extend_from_slice(&b[pos..end]);
        if plain != 0 {
            dst.write_all(&b[..plain]).await?;
            active.store(true, Ordering::Relaxed);
        }
        relay::recycle(b);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn udp_authentication_and_replay() {
        for cipher in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            let a = Keys::new(cipher, "fixture").unwrap();
            let b = Keys::new(cipher, "fixture").unwrap();
            let mut packet = Vec::new();
            a.packet(&mut packet, b"payload").unwrap();
            assert!(a.unpack(&mut packet.clone()).is_err());
            let mut bad = packet.clone();
            *bad.last_mut().unwrap() ^= 1;
            assert!(b.unpack(&mut bad).is_err());
            assert_eq!(b.unpack(&mut packet.clone()).unwrap(), b"payload");
            assert!(b.unpack(&mut packet).is_err());
            assert!(b.unpack(&mut [0u8; 7]).is_err());
        }
    }

    #[tokio::test]
    async fn server_first_and_pipelined_data() {
        let addr = crate::wire::encode("example.invalid", 80);
        let active = AtomicBool::new(false);
        for cipher in [
            "aes-128-gcm",
            "aes-256-gcm",
            "chacha20-ietf-poly1305",
            "xchacha20-ietf-poly1305",
        ] {
            let a = Keys::new(cipher, "client").unwrap();
            let b = Keys::new(cipher, "client").unwrap();
            // Simulate a server which needs the address to send a greeting.
            // The application writes nothing until we have decoded the address.
            let (mut app, src) = tokio::io::duplex(1024);
            let (tx, rx) = tokio::io::duplex(17);
            let (sink, mut clear) = tokio::io::duplex(1024);
            let server = async {
                let mut data = vec![0; addr.len()];
                clear.read_exact(&mut data).await.unwrap();
                assert_eq!(data, addr);
                app.write_all(b"next").await.unwrap();
                app.shutdown().await.unwrap();
                let mut tail = vec![];
                clear.read_to_end(&mut tail).await.unwrap();
                assert_eq!(tail, b"next");
            };
            tokio::time::timeout(std::time::Duration::from_secs(2), async {
                tokio::try_join!(
                    send(src, tx, &a, addr.clone(), vec![], &active),
                    receive(rx, sink, &b, &active),
                    async {
                        server.await;
                        Ok(())
                    },
                )
                .unwrap();
            })
            .await
            .unwrap();

            for early in [vec![], vec![42; 512]] {
                let mut sealed = vec![];
                let mut decoded = vec![];
                let payload = vec![19; 140000];
                send(
                    &payload[..],
                    &mut sealed,
                    &a,
                    addr.clone(),
                    early.clone(),
                    &active,
                )
                .await
                .unwrap();
                receive(&sealed[..], &mut decoded, &b, &active)
                    .await
                    .unwrap();
                assert_eq!(decoded, [addr.clone(), early, payload].concat());
                let mut replay = vec![];
                assert!(receive(&sealed[..], &mut replay, &b, &active)
                    .await
                    .is_err());
                assert!(replay.is_empty());
            }
        }
    }

    #[tokio::test]
    async fn split_records_and_corruption() {
        let a = Keys::new("aes-128-gcm", "fixture").unwrap();
        let b = Keys::new("aes-128-gcm", "fixture").unwrap();
        let mut sealed = vec![];
        let mut sender = a.initiate(&mut sealed).unwrap();
        let payload = (0..140000).map(|i| (i % 251) as u8).collect::<Vec<_>>();
        sender.frame(&mut sealed, &payload).unwrap();
        let active = AtomicBool::new(false);
        let mut data = vec![];
        let (mut tx, rx) = tokio::io::duplex(719);
        let (r, w) = tokio::join!(receive(rx, &mut data, &b, &active), async {
            tx.write_all(&sealed).await?;
            tx.shutdown().await
        });
        r.unwrap();
        w.unwrap();
        assert_eq!(data, payload);
        let b = Keys::new("aes-128-gcm", "fixture").unwrap();
        sealed[36] ^= 1;
        let mut dst = Vec::new();
        assert!(receive(sealed.as_slice(), &mut dst, &b, &active)
            .await
            .is_err());
        assert!(dst.is_empty());
    }
}
