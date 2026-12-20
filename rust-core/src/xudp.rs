// One XUDP stream per routed destination. The address in a reply must
// agree with the original port and, for numeric targets, the original IP.
use crate::wire;
use std::io::{self, ErrorKind};
use tokio::io::{AsyncRead, AsyncReadExt};

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}
pub fn address(host: &str, port: u16) -> Vec<u8> {
    let mut a = wire::encode(host, port);
    a[0] = match a[0] {
        1 => 1,
        4 => 3,
        _ => 2,
    };
    a.rotate_right(2);
    a
}
pub fn header(out: &mut Vec<u8>, target: &[u8], first: bool, len: usize) -> io::Result<()> {
    if !(1..=7526).contains(&len) {
        return Err(invalid());
    }
    let size = 5 + target.len() + if first { 8 } else { 0 };
    out.extend((size as u16).to_be_bytes());
    out.extend([0, 0, if first { 1 } else { 2 }, 1, 2]);
    out.extend(target);
    if first {
        // Match Go's random per-association ID. Never leak the source address
        // or ask the server to attach an unrelated client to a previous flow.
        use ring::rand::{SecureRandom, SystemRandom};
        let mut id = [0u8; 8];
        SystemRandom::new().fill(&mut id).map_err(|_| invalid())?;
        out.extend(id);
    }
    Ok(())
}

pub async fn receive(reader: &mut (impl AsyncRead + Unpin), target: &[u8]) -> io::Result<()> {
    let mut meta = [0u8; 512];
    for _ in 0..64 {
        let n = usize::from(reader.read_u16().await?);
        if !(4..=meta.len()).contains(&n) {
            return Err(invalid());
        }
        reader.read_exact(&mut meta[..n]).await?;
        if meta[..2] != [0, 0] || meta[3] & 2 != 0 || meta[2] == 3 {
            return Err(ErrorKind::BrokenPipe.into());
        }
        if !matches!(meta[2], 2 | 4) || meta[3] > 1 {
            return Err(invalid());
        }
        if meta[3] == 0 {
            continue;
        }
        if n != 4 {
            if n < 9 || meta[4] != 2 {
                return Err(invalid());
            }
            let src = &meta[5..n];
            let size = match src[2] {
                1 => 7,
                3 => 19,
                2 if src[3] != 0 => 4 + usize::from(src[3]),
                _ => return Err(invalid()),
            };
            if src.len() != size {
                return Err(invalid());
            }
            let same_host = match (target[2], src[2]) {
                (2, 2) => target[3..].eq_ignore_ascii_case(&src[3..]),
                (2, _) => true, // The server may resolve a domain to a numeric address.
                _ => target[2..] == src[2..],
            };
            if src[..2] != target[..2] || !same_host {
                // A foreign datagram still owns a length-prefixed body.
                // Discard it in place and keep the next frame aligned.
                let mut left = usize::from(reader.read_u16().await?);
                while left != 0 {
                    let chunk = left.min(meta.len());
                    reader.read_exact(&mut meta[..chunk]).await?;
                    left -= chunk;
                }
                continue;
            }
        }
        return Ok(());
    }
    Err(invalid())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn unrelated_datagrams_do_not_terminate_the_association() {
        let target = address("192.0.2.1", 443);
        let mut opening = Vec::new();
        header(&mut opening, &target, true, 1).unwrap();
        let mut second = Vec::new();
        header(&mut second, &target, true, 1).unwrap();
        assert_eq!(opening[..opening.len() - 8], second[..second.len() - 8]);
        assert_ne!(opening, second);
        let mut frames = Vec::new();
        for source in [address("192.0.2.1", 123), address("192.0.2.2", 443)] {
            header(&mut frames, &source, false, 1200).unwrap();
            frames.extend(1200u16.to_be_bytes());
            frames.extend([42; 1200]);
        }
        header(&mut frames, &target, false, 2).unwrap();
        frames.extend(b"\x00\x02ok");
        let mut input = frames.as_slice();
        receive(&mut input, &target).await.unwrap();
        assert_eq!(input, b"\x00\x02ok");
    }

    #[tokio::test]
    async fn reply_must_match_session_address_and_port() {
        let dest = address("::1", 443);
        let mut good = Vec::new();
        header(&mut good, &dest, false, 1).unwrap();
        receive(&mut good.as_slice(), &dest).await.unwrap();
        for byte in [3, 4, 5, 6, 8, 9, 10] {
            let mut bad = good.clone();
            bad[byte] ^= 1;
            assert!(receive(&mut bad.as_slice(), &dest).await.is_err());
        }
        for n in 0..good.len() {
            assert!(receive(&mut &good[..n], &dest).await.is_err());
        }
        let mut overlong = &[2, 1][..];
        assert!(receive(&mut overlong, &dest).await.is_err());
        assert!(header(&mut good, &dest, true, 7527).is_err());
    }
}
