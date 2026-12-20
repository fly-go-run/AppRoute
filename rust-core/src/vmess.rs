// VMess AEAD only. The encrypted authentication ID and request header use
// separate domain-separated keys. Payload nonces never wrap on a live stream.
use crate::{secure::Stream, transport, wire};
use aes::{
    cipher::{BlockEncrypt, KeyInit},
    Aes128,
};
use md5::{Digest, Md5};
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    rand::{SecureRandom, SystemRandom},
};
use sha2::Sha256;
use sha3::{
    digest::{ExtendableOutput, XofReader},
    Shake128, Shake128Reader,
};
use std::{
    io::{self, ErrorKind},
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}

// At each level VMess defines HMAC using the previous level as its hash
// function. The path is fixed by the protocol, never read from the wire.
fn kdf(data: &[u8], path: &[&[u8]]) -> [u8; 32] {
    let Some((key, rest)) = path.split_last() else {
        return Sha256::digest(data).into();
    };
    let mut pad = [0u8; 64];
    pad[..key.len()].copy_from_slice(key);
    for b in &mut pad {
        *b ^= 0x36;
    }
    let inner = kdf(&[&pad[..], data].concat(), rest);
    for b in &mut pad {
        *b ^= 0x36 ^ 0x5c;
    }
    kdf(&[&pad[..], &inner].concat(), rest)
}
fn derive(key: &[u8], label: &[u8], auth: Option<(&[u8], &[u8])>) -> [u8; 32] {
    match auth {
        Some((id, nonce)) => kdf(key, &[b"VMess AEAD KDF", label, id, nonce]),
        None => kdf(key, &[b"VMess AEAD KDF", label]),
    }
}
fn aes_key(key: &[u8]) -> io::Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&aead::AES_128_GCM, &key[..16]).map_err(|_| invalid())?,
    ))
}
fn seal(key: &[u8], auth: &[u8], nonce: &[u8], length: bool, data: &mut Vec<u8>) -> io::Result<()> {
    let (key_label, iv_label): (&[u8], &[u8]) = if length {
        (
            b"VMess Header AEAD Key_Length",
            b"VMess Header AEAD Nonce_Length",
        )
    } else {
        (b"VMess Header AEAD Key", b"VMess Header AEAD Nonce")
    };
    let secret = derive(key, key_label, Some((auth, nonce)));
    let iv = derive(key, iv_label, Some((auth, nonce)));
    aes_key(&secret)?
        .seal_in_place_append_tag(
            Nonce::try_assume_unique_for_key(&iv[..12]).map_err(|_| invalid())?,
            Aad::from(auth),
            data,
        )
        .map_err(|_| invalid())
}
pub struct Client {
    global_padding: bool,
    key: [u8; 16],
    auth: Aes128,
    cipher: u8,
}
impl Client {
    pub fn new(uuid: &str, cipher: &str, global_padding: bool) -> Result<Self, String> {
        let id = uuid::Uuid::parse_str(uuid).map_err(|_| "invalid VMess UUID")?;
        if id.is_nil() {
            return Err("empty VMess UUID".into());
        }
        let cipher = match cipher {
            "" | "auto" | "aes-128-gcm" => 3,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => 4,
            _ => return Err("unsupported VMess cipher".into()),
        };
        let key: [u8; 16] = Md5::new()
            .chain_update(id.as_bytes())
            .chain_update(b"c48619fe-8f02-49e0-b9e9-edf763e17e21")
            .finalize()
            .into();
        let auth = Aes128::new_from_slice(&derive(&key, b"AES Auth ID Encryption", None)[..16])
            .map_err(|_| "invalid VMess key")?;
        Ok(Self {
            key,
            auth,
            cipher,
            global_padding,
        })
    }
    pub fn request(
        &self,
        host: &str,
        port: u16,
        udp: bool,
        xudp: bool,
    ) -> io::Result<(Vec<u8>, Session)> {
        let mut rnd = [0u8; 61];
        SystemRandom::new().fill(&mut rnd).map_err(|_| invalid())?;
        let mut auth = [0; 16];
        auth[..8].copy_from_slice(
            &SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .map_err(|_| invalid())?
                .as_secs()
                .to_be_bytes(),
        );
        auth[8..12].copy_from_slice(&rnd[..4]);
        let crc = crc32fast::hash(&auth[..12]);
        auth[12..].copy_from_slice(&crc.to_be_bytes());
        self.auth.encrypt_block((&mut auth).into());
        let nonce = &rnd[4..12];
        let iv = &rnd[12..28];
        let key = &rnd[28..44];
        let challenge = rnd[44];
        let padding = rnd[45] & 15;
        let mut header = vec![1];
        header.extend(iv);
        header.extend(key);
        header.extend([
            challenge,
            if self.global_padding { 5 | 8 } else { 5 },
            padding << 4 | self.cipher,
            0,
            if udp && xudp {
                3
            } else if udp {
                2
            } else {
                1
            },
        ]);
        if !(udp && xudp) {
            header.extend(port.to_be_bytes());
            let mut target = wire::encode(host, port);
            target[0] = match target[0] {
                1 => 1,
                4 => 3,
                _ => 2,
            };
            header.extend(&target[..target.len() - 2]);
        }
        header.extend(&rnd[46..46 + usize::from(padding)]);
        let checksum = header.iter().fold(2166136261u32, |acc, &b| {
            (acc ^ u32::from(b)).wrapping_mul(16777619)
        });
        header.extend(checksum.to_be_bytes());
        let mut size = (header.len() as u16).to_be_bytes().to_vec();
        seal(&self.key, &auth, nonce, true, &mut size)?;
        seal(&self.key, &auth, nonce, false, &mut header)?;
        let mut bytes = auth.to_vec();
        bytes.extend(size);
        bytes.extend(nonce);
        bytes.extend(header);
        let mut response_key = [0; 16];
        let mut response_iv = [0; 16];
        response_key.copy_from_slice(&Sha256::digest(key)[..16]);
        response_iv.copy_from_slice(&Sha256::digest(iv)[..16]);
        let upload = Codec::new(key, iv, self.cipher, self.global_padding)?;
        let download = Codec::new(
            &response_key,
            &response_iv,
            self.cipher,
            self.global_padding,
        )?;
        Ok((
            bytes,
            Session {
                upload,
                download,
                response: Response {
                    response_key,
                    response_iv,
                    challenge,
                },
                udp: udp && !xudp,
            },
        ))
    }
}

struct Codec {
    global_padding: bool,
    key: LessSafeKey,
    nonce: [u8; 12],
    seq: u32,
    mask: Shake128Reader,
}
impl Codec {
    fn new(key: &[u8], iv: &[u8], cipher: u8, global_padding: bool) -> io::Result<Self> {
        let key = if cipher == 3 {
            aes_key(key)?
        } else {
            let first = Md5::digest(key);
            let second = Md5::digest(first);
            let expanded = [&first[..], &second[..]].concat();
            LessSafeKey::new(
                UnboundKey::new(&aead::CHACHA20_POLY1305, &expanded).map_err(|_| invalid())?,
            )
        };
        let mut mask = Shake128::default();
        sha3::digest::Update::update(&mut mask, iv);
        let mut nonce = [0; 12];
        nonce.copy_from_slice(&iv[..12]);
        Ok(Self {
            key,
            nonce,
            seq: 0,
            global_padding,
            mask: mask.finalize_xof(),
        })
    }
    fn next(&mut self) -> io::Result<(Nonce, u16, usize)> {
        let seq = u16::try_from(self.seq).map_err(|_| invalid())?;
        self.seq += 1;
        self.nonce[..2].copy_from_slice(&seq.to_be_bytes());
        let mut mask = [0; 2];
        // Global padding consumes an additional SHAKE word before the length mask.
        let padding = if self.global_padding {
            self.mask.read(&mut mask);
            usize::from(u16::from_be_bytes(mask) % 64)
        } else {
            0
        };
        self.mask.read(&mut mask);
        Ok((
            Nonce::assume_unique_for_key(self.nonce),
            u16::from_be_bytes(mask),
            padding,
        ))
    }
    fn encrypt(&mut self, buf: &mut Vec<u8>) -> io::Result<u16> {
        let (nonce, mask, padding) = self.next()?;
        self.key
            .seal_in_place_append_tag(nonce, Aad::empty(), buf)
            .map_err(|_| invalid())?;
        if padding > 0 {
            let off = buf.len();
            buf.resize(off + padding, 0);
            SystemRandom::new()
                .fill(&mut buf[off..])
                .map_err(|_| invalid())?;
        }
        Ok(u16::try_from(buf.len()).map_err(|_| invalid())? ^ mask)
    }
    async fn read(
        &mut self,
        input: &mut (impl AsyncRead + Unpin),
        buf: &mut Vec<u8>,
    ) -> io::Result<()> {
        let (nonce, mask, padding) = self.next()?;
        let len = usize::from(input.read_u16().await? ^ mask);
        if len < 16 + padding {
            return Err(invalid());
        }
        buf.resize(len, 0);
        input.read_exact(buf).await?;
        buf.truncate(len - padding);
        let size = self
            .key
            .open_in_place(nonce, Aad::empty(), buf)
            .map_err(|_| invalid())?
            .len();
        buf.truncate(size);
        Ok(())
    }
}

pub struct Session {
    upload: Codec,
    download: Codec,
    response: Response,
    udp: bool,
}
struct Response {
    response_key: [u8; 16],
    response_iv: [u8; 16],
    challenge: u8,
}
impl Response {
    fn decrypt_header(&self, buf: &mut [u8], length: bool) -> io::Result<usize> {
        let (key_label, iv_label): (&[u8], &[u8]) = if length {
            (b"AEAD Resp Header Len Key", b"AEAD Resp Header Len IV")
        } else {
            (b"AEAD Resp Header Key", b"AEAD Resp Header IV")
        };
        let key = derive(&self.response_key, key_label, None);
        let iv = derive(&self.response_iv, iv_label, None);
        let nonce = Nonce::try_assume_unique_for_key(&iv[..12]).map_err(|_| invalid())?;
        Ok(aes_key(&key)?
            .open_in_place(nonce, Aad::empty(), buf)
            .map_err(|_| invalid())?
            .len())
    }
    async fn response(&self, input: &mut (impl AsyncRead + Unpin)) -> io::Result<()> {
        let mut size = [0; 18];
        input.read_exact(&mut size).await?;
        self.decrypt_header(&mut size, true)?;
        let len = usize::from(u16::from_be_bytes([size[0], size[1]]));
        if !(4..=259).contains(&len) {
            return Err(invalid());
        }
        let mut header = vec![0; len + 16];
        input.read_exact(&mut header).await?;
        self.decrypt_header(&mut header, false)?;
        if header[0] != self.challenge || len != 4 + usize::from(header[3]) {
            return Err(invalid());
        }
        Ok(())
    }
}
impl Session {
    pub fn wrap(self, stream: Stream) -> Stream {
        transport::adapt(move |local| async move {
            let (mut input, mut output) = tokio::io::split(local);
            let (mut reader, mut writer) = tokio::io::split(stream);
            let mut upload = self.upload;
            let udp = self.udp;
            let send = async {
                let mut buf = Vec::with_capacity(8192);
                loop {
                    if udp {
                        let len = usize::from(input.read_u16().await?);
                        if len == 0 || len > 65519 {
                            return Err(invalid());
                        }
                        buf.resize(len, 0);
                        input.read_exact(&mut buf).await?;
                    } else {
                        buf.resize(if upload.global_padding { 8111 } else { 8160 }, 0);
                        let n = input.read(&mut buf).await?;
                        buf.truncate(n);
                    }
                    let end = buf.is_empty();
                    let length = upload.encrypt(&mut buf)?;
                    writer.write_u16(length).await?;
                    writer.write_all(&buf).await?;
                    writer.flush().await?;
                    if end {
                        return Ok::<_, io::Error>(());
                    }
                }
            };
            let receive = async move {
                self.response.response(&mut reader).await?;
                let mut codec = self.download;
                let mut buf = Vec::new();
                loop {
                    codec.read(&mut reader, &mut buf).await?;
                    if buf.is_empty() {
                        return Ok(());
                    }
                    if udp {
                        output.write_u16(buf.len() as u16).await?;
                    }
                    output.write_all(&buf).await?;
                }
            };
            tokio::pin!(receive);
            tokio::select! {r=send=>{r?;receive.await},r=&mut receive=>r}
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn authentication_and_nonce_exhaustion() {
        for (cipher, pad) in [(3, false), (4, false), (3, true), (4, true)] {
            let codec = || Codec::new(&[1; 16], &[2; 16], cipher, pad).unwrap();
            let mut writer = codec();
            let mut data = b"payload".to_vec();
            let n = writer.encrypt(&mut data).unwrap();
            let mut frame = n.to_be_bytes().to_vec();
            frame.extend(data);
            let mut output = Vec::new();
            codec()
                .read(&mut frame.as_slice(), &mut output)
                .await
                .unwrap();
            assert_eq!(output, b"payload");
            frame[2] ^= 1;
            assert!(codec()
                .read(&mut frame.as_slice(), &mut output)
                .await
                .is_err());
            writer.seq = u32::from(u16::MAX);
            assert!(writer.next().is_ok());
            assert!(writer.next().is_err());
        }
    }
}
