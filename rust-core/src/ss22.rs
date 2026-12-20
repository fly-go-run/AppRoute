// SIP022 and SIP023 client. Independent keys per stream direction and per
// packet session. Never share a replay window across associations.
use crate::{secure::Stream, transport, wire};
use aes::cipher::{BlockDecrypt, BlockEncrypt, KeyInit};
use base64::{
    engine::general_purpose::{STANDARD, STANDARD_NO_PAD},
    Engine,
};
use chacha20poly1305::{aead::AeadInPlace, XChaCha20Poly1305};
use ring::{
    aead,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    io::{self, ErrorKind},
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Instant, SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use zeroize::Zeroizing;
fn bad() -> io::Error {
    ErrorKind::InvalidData.into()
}
fn random(b: &mut [u8]) -> io::Result<()> {
    SystemRandom::new().fill(b).map_err(|_| bad())
}
fn now() -> io::Result<u64> {
    Ok(SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| bad())?
        .as_secs())
}
fn stamp(b: &[u8]) -> io::Result<()> {
    if b.len() < 9
        || b[0] != 1
        || now()?.abs_diff(u64::from_be_bytes(b[1..9].try_into().unwrap())) > 30
    {
        return Err(bad());
    }
    Ok(())
}
fn block(key: &[u8], b: &mut [u8], decrypt: bool) -> io::Result<()> {
    let b: &mut [u8; 16] = b.try_into().map_err(|_| bad())?;
    macro_rules! apply {
        ($ty:ty) => {{
            let cipher = <$ty>::new_from_slice(key).map_err(|_| bad())?;
            if decrypt {
                cipher.decrypt_block(b.into())
            } else {
                cipher.encrypt_block(b.into())
            }
        }};
    }
    match key.len() {
        16 => apply!(aes::Aes128),
        32 => apply!(aes::Aes256),
        _ => return Err(bad()),
    }
    Ok(())
}
fn derive(label: &str, psk: &[u8], salt: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut input = Zeroizing::new(psk.to_vec());
    input.extend(salt);
    Zeroizing::new(blake3::derive_key(label, &input))
}
pub struct Keys {
    keys: Vec<Zeroizing<Vec<u8>>>,
    algo: &'static aead::Algorithm,
    chacha: bool,
}
impl Keys {
    pub fn new(method: &str, password: &str) -> Result<Self, String> {
        let algo = match method {
            "2022-blake3-aes-128-gcm" => &aead::AES_128_GCM,
            "2022-blake3-aes-256-gcm" => &aead::AES_256_GCM,
            "2022-blake3-chacha20-poly1305" => &aead::CHACHA20_POLY1305,
            _ => return Err("unsupported SS2022 cipher".into()),
        };
        let chacha = algo == &aead::CHACHA20_POLY1305;
        let mut keys = Vec::new();
        for part in password.split(':') {
            if keys.len() >= 8 || chacha && !keys.is_empty() || part.len() > 44 {
                return Err("invalid SS2022 key chain".into());
            }
            let k = STANDARD
                .decode(part)
                .or_else(|_| STANDARD_NO_PAD.decode(part))
                .map_err(|_| "invalid SS2022 key")?;
            if k.len() != algo.key_len() {
                return Err("invalid SS2022 key length".into());
            }
            keys.push(Zeroizing::new(k))
        }
        Ok(Self { keys, algo, chacha })
    }
    fn user(&self) -> &[u8] {
        self.keys.last().unwrap()
    }
    fn session(&self, salt: &[u8]) -> io::Result<aead::LessSafeKey> {
        let k = derive("shadowsocks 2022 session subkey", self.user(), salt);
        Ok(aead::LessSafeKey::new(
            aead::UnboundKey::new(self.algo, &k[..self.algo.key_len()]).map_err(|_| bad())?,
        ))
    }
    fn identities(&self, out: &mut Vec<u8>, salt: &[u8], udp: bool) -> io::Result<()> {
        for pair in self.keys.windows(2) {
            let mut b = [0; 16];
            b.copy_from_slice(&blake3::hash(&pair[1]).as_bytes()[..16]);
            if udp {
                for (v, x) in b.iter_mut().zip(salt) {
                    *v ^= *x;
                }
                block(&pair[0], &mut b, false)?;
            } else {
                let k = derive("shadowsocks 2022 identity subkey", &pair[0], salt);
                block(&k[..self.algo.key_len()], &mut b, false)?;
            }
            out.extend(b);
        }
        Ok(())
    }
    pub async fn stream(
        self: &Arc<Self>,
        mut io: Stream,
        host: &str,
        port: u16,
    ) -> io::Result<Stream> {
        let mut salt = vec![0; self.algo.key_len()];
        random(&mut salt)?;
        let mut tx = Codec(self.session(&salt)?, 0);
        let mut out = salt.clone();
        self.identities(&mut out, &salt, false)?;
        let mut variable = wire::encode(host, port);
        let mut n = [0; 1];
        random(&mut n)?;
        let len = usize::from(n[0]) + 1;
        variable.extend((len as u16).to_be_bytes());
        let start = variable.len();
        variable.resize(start + len, 0);
        random(&mut variable[start..])?;
        let mut fixed = vec![0];
        fixed.extend(now()?.to_be_bytes());
        fixed.extend((variable.len() as u16).to_be_bytes());
        tx.write(&mut out, &fixed)?;
        tx.write(&mut out, &variable)?;
        io.write_all(&out).await?;
        io.flush().await?;
        let keys = self.clone();
        Ok(transport::adapt(move |local| async move {
            let (mut src, mut dst) = tokio::io::split(local);
            let (mut r, mut w) = tokio::io::split(io);
            let send = async {
                let mut buf = vec![0; 16384];
                loop {
                    let n = src.read(&mut buf).await?;
                    if n == 0 {
                        return w.shutdown().await;
                    }
                    out.clear();
                    tx.write(&mut out, &(n as u16).to_be_bytes())?;
                    tx.write(&mut out, &buf[..n])?;
                    w.write_all(&out).await?;
                    w.flush().await?;
                }
            };
            let receive = async {
                let mut response = vec![0; salt.len()];
                r.read_exact(&mut response).await?;
                if response == salt {
                    return Err(bad());
                }
                let mut rx = Codec(keys.session(&response)?, 0);
                let mut buf = Vec::new();
                rx.read(&mut r, &mut buf, 11 + salt.len()).await?;
                stamp(&buf)?;
                if buf[9..9 + salt.len()] != salt {
                    return Err(bad());
                }
                loop {
                    let n =
                        usize::from(u16::from_be_bytes(buf[buf.len() - 2..].try_into().unwrap()));
                    if n == 0 {
                        return Err(bad());
                    }
                    rx.read(&mut r, &mut buf, n).await?;
                    dst.write_all(&buf).await?;
                    buf.resize(18, 0);
                    if r.read(&mut buf[..1]).await? == 0 {
                        return dst.shutdown().await;
                    }
                    r.read_exact(&mut buf[1..]).await?;
                    rx.open(&mut buf)?;
                }
            };
            tokio::pin!(receive);
            tokio::select! {r=send=>{r?;receive.await},r=&mut receive=>r}
        }))
    }
}
struct Codec(aead::LessSafeKey, u64);
impl Codec {
    fn next(&mut self) -> io::Result<aead::Nonce> {
        let mut n = [0; 12];
        n[..8].copy_from_slice(&self.1.to_le_bytes());
        self.1 = self.1.checked_add(1).ok_or_else(bad)?;
        Ok(aead::Nonce::assume_unique_for_key(n))
    }
    fn write(&mut self, out: &mut Vec<u8>, data: &[u8]) -> io::Result<()> {
        let n = self.next()?;
        let pos = out.len();
        out.extend(data);
        let tag = self
            .0
            .seal_in_place_separate_tag(n, aead::Aad::empty(), &mut out[pos..])
            .map_err(|_| bad())?;
        out.extend(tag.as_ref());
        Ok(())
    }
    fn open(&mut self, b: &mut Vec<u8>) -> io::Result<()> {
        let n = self.next()?;
        let len = self
            .0
            .open_in_place(n, aead::Aad::empty(), b)
            .map_err(|_| bad())?
            .len();
        b.truncate(len);
        Ok(())
    }
    async fn read(
        &mut self,
        r: &mut (impl AsyncRead + Unpin),
        buf: &mut Vec<u8>,
        n: usize,
    ) -> io::Result<()> {
        buf.resize(n + 16, 0);
        r.read_exact(buf).await?;
        self.open(buf)
    }
}

struct Window {
    session: u64,
    top: u64,
    seen: [u64; 16],
    last: Instant,
}
impl Window {
    fn accept(&mut self, packet: u64) -> bool {
        if packet.saturating_add(1024) <= self.top {
            return false;
        }
        if packet > self.top {
            for delta in 1..=(packet - self.top).min(1024) {
                let bit = (self.top + delta) as usize % 1024;
                self.seen[bit / 64] &= !(1 << (bit % 64));
            }
            self.top = packet;
        }
        let bit = packet as usize % 1024;
        let mask = 1 << (bit % 64);
        if self.seen[bit / 64] & mask != 0 {
            return false;
        }
        self.seen[bit / 64] |= mask;
        self.last = Instant::now();
        true
    }
}
pub struct Packets {
    keys: Arc<Keys>,
    sid: [u8; 8],
    seq: AtomicU64,
    windows: Mutex<Vec<Window>>,
}
impl Packets {
    pub fn new(keys: Arc<Keys>) -> io::Result<Self> {
        let mut sid = [0; 8];
        random(&mut sid)?;
        Ok(Self {
            keys,
            sid,
            seq: 0.into(),
            windows: Mutex::default(),
        })
    }
    pub fn seal(&self, out: &mut Vec<u8>, payload: &[u8]) -> io::Result<()> {
        let id = self
            .seq
            .fetch_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1))
            .map_err(|_| bad())?;
        let mut header = [0; 16];
        header[..8].copy_from_slice(&self.sid);
        header[8..].copy_from_slice(&id.to_be_bytes());
        out.clear();
        let mut body = Vec::with_capacity(payload.len() + 48);
        if self.keys.chacha {
            body.extend(header);
        }
        body.push(0);
        body.extend(now()?.to_be_bytes());
        body.extend([0, 0]);
        body.extend(payload);
        if self.keys.chacha {
            let mut n = [0; 24];
            random(&mut n)?;
            let key = XChaCha20Poly1305::new_from_slice(self.keys.user()).map_err(|_| bad())?;
            key.encrypt_in_place((&n).into(), &[], &mut body)
                .map_err(|_| bad())?;
            out.extend(n);
        } else {
            out.extend(header);
            block(&self.keys.keys[0], out, false)?;
            self.keys.identities(out, &header, true)?;
            let nonce = aead::Nonce::try_assume_unique_for_key(&header[4..]).map_err(|_| bad())?;
            self.keys
                .session(&self.sid)?
                .seal_in_place_append_tag(nonce, aead::Aad::empty(), &mut body)
                .map_err(|_| bad())?;
        }
        out.extend(body);
        Ok(())
    }
    pub fn open<'a>(&self, b: &'a mut [u8]) -> io::Result<&'a mut [u8]> {
        if b.len() < 16 + 19 + 16 {
            return Err(bad());
        }
        let plain = if self.keys.chacha {
            if b.len() < 24 + 16 + 19 + 16 {
                return Err(bad());
            }
            let (nonce, rest) = b.split_at_mut(24);
            let (body, tag) = rest.split_at_mut(rest.len() - 16);
            XChaCha20Poly1305::new_from_slice(self.keys.user())
                .map_err(|_| bad())?
                .decrypt_in_place_detached((&*nonce).into(), &[], body, (&*tag).into())
                .map_err(|_| bad())?;
            body
        } else {
            let (h, body) = b.split_at_mut(16);
            block(self.keys.user(), h, true)?;
            let nonce = aead::Nonce::try_assume_unique_for_key(&h[4..]).map_err(|_| bad())?;
            let n = self
                .keys
                .session(&h[..8])?
                .open_in_place(nonce, aead::Aad::empty(), body)
                .map_err(|_| bad())?
                .len();
            &mut b[..n + 16]
        };
        stamp(&plain[16..])?;
        if plain[25..33] != self.sid {
            return Err(bad());
        }
        let session = u64::from_be_bytes(plain[..8].try_into().unwrap());
        let packet = u64::from_be_bytes(plain[8..16].try_into().unwrap());
        let off = 35 + usize::from(u16::from_be_bytes([plain[33], plain[34]]));
        if session.to_be_bytes() == self.sid || off >= plain.len() {
            return Err(bad());
        }
        let mut windows = self.windows.lock().map_err(|_| bad())?;
        windows.retain(|w| w.last.elapsed().as_secs() <= 60);
        let window = if let Some(i) = windows.iter().position(|w| w.session == session) {
            &mut windows[i]
        } else {
            if windows.len() >= 4 {
                return Err(bad());
            }
            windows.push(Window {
                session,
                top: 0,
                seen: [0; 16],
                last: Instant::now(),
            });
            windows.last_mut().unwrap()
        };
        if !window.accept(packet) {
            return Err(bad());
        }
        Ok(&mut plain[off..])
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn replay_and_order() {
        let mut w = Window {
            session: 1,
            top: 0,
            seen: [0; 16],
            last: Instant::now(),
        };
        assert!(w.accept(0) && w.accept(1024) && w.accept(2));
        assert!(!w.accept(2) && !w.accept(0));
        assert!(w.accept(u64::MAX) && !w.accept(u64::MAX));
    }
}
