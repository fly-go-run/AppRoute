// A server can update the policy for *subsequent* sessions of this node.
// Limit both the number of writes and the total padding budget before use.
use super::{invalid, WASTE};
use ring::rand::{SecureRandom, SystemRandom};
use sha2::Digest;
use std::{
    collections::HashMap,
    io,
    sync::{Arc, OnceLock, RwLock},
};
use tokio::io::{AsyncWrite, AsyncWriteExt};

const INITIAL: &str = concat!(
    "stop=8\n0=30-30\n1=100-400\n",
    "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n",
    "3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000"
);
const MAX_BYTES: usize = 65536;
const MAX_WRITES: usize = 64;

enum Step {
    Check,
    Size(usize, usize),
}

impl Step {
    fn draw(&self) -> io::Result<usize> {
        let Self::Size(min, max) = *self else {
            return Err(invalid());
        };
        if min == max {
            return Ok(min);
        }
        let mut random = [0; 4];
        SystemRandom::new()
            .fill(&mut random)
            .map_err(|_| invalid())?;
        Ok(min + u32::from_le_bytes(random) as usize % (max - min + 1))
    }
}

pub struct Scheme {
    pub digest: String,
    writes: HashMap<usize, Vec<Step>>,
}

impl Scheme {
    fn parse(data: &[u8]) -> Option<Self> {
        if data.len() > 8192 {
            return None;
        }
        let mut stop = None;
        let mut writes = HashMap::new();
        let mut budget = MAX_BYTES;
        let mut count = MAX_WRITES;
        for line in std::str::from_utf8(data)
            .ok()?
            .lines()
            .filter(|s| !s.is_empty())
        {
            let (key, value) = line.split_once('=')?;
            if key == "stop" {
                if stop.replace(value.parse::<usize>().ok()?).is_some() {
                    return None;
                }
                continue;
            }
            let i = key.parse::<usize>().ok()?;
            let mut steps = Vec::new();
            for part in value.split(',') {
                if part == "c" && i > 0 {
                    steps.push(Step::Check);
                    continue;
                }
                count = count.checked_sub(1)?;
                let (min, max) = part.split_once('-')?;
                let min = min.parse::<usize>().ok()?;
                let max = max.parse::<usize>().ok()?;
                if min > max || max > 16384 || min == 0 && i != 0 {
                    return None;
                }
                budget = budget.checked_sub(max)?;
                steps.push(Step::Size(min, max));
            }
            if (i == 0 && steps.len() != 1) || writes.insert(i, steps).is_some() {
                return None;
            }
        }
        let stop = stop?;
        if stop > MAX_WRITES || writes.keys().any(|i| *i >= stop) {
            return None;
        }
        Some(Self {
            digest: format!("{:x}", md5::Md5::digest(data)),
            writes,
        })
    }

    pub fn auth_len(&self) -> io::Result<usize> {
        self.writes.get(&0).map_or(Ok(0), |steps| steps[0].draw())
    }

    pub async fn send(
        &self,
        out: &mut (impl AsyncWrite + Unpin),
        index: usize,
        mut bytes: &[u8],
    ) -> io::Result<()> {
        if let Some(steps) = self.writes.get(&index) {
            for step in steps {
                if matches!(step, Step::Check) {
                    if bytes.is_empty() {
                        break;
                    }
                    continue;
                }
                let size = step.draw()?;
                let n = bytes.len().min(size);
                let (part, rest) = bytes.split_at(n);
                bytes = rest;
                if size - n >= 7 {
                    let mut record = Vec::with_capacity(size);
                    record.extend(part);
                    record.push(WASTE);
                    record.extend(0u32.to_be_bytes());
                    record.extend(((size - n - 7) as u16).to_be_bytes());
                    record.resize(size, 0);
                    out.write_all(&record).await?;
                } else {
                    out.write_all(part).await?;
                }
                out.flush().await?;
            }
        }
        if !bytes.is_empty() {
            out.write_all(bytes).await?;
            out.flush().await?;
        }
        Ok(())
    }
}

#[derive(Clone)]
pub struct Policies(Arc<RwLock<Arc<Scheme>>>);
impl Policies {
    pub fn new() -> Self {
        static FIRST: OnceLock<Arc<Scheme>> = OnceLock::new();
        let scheme = FIRST.get_or_init(|| {
            Arc::new(Scheme::parse(INITIAL.as_bytes()).expect("built-in AnyTLS scheme"))
        });
        Self(Arc::new(RwLock::new(scheme.clone())))
    }
    pub fn current(&self) -> io::Result<Arc<Scheme>> {
        self.0.read().map(|s| s.clone()).map_err(|_| invalid())
    }
    pub fn update(&self, raw: &[u8]) -> io::Result<()> {
        let scheme = Scheme::parse(raw).ok_or_else(invalid)?;
        *self.0.write().map_err(|_| invalid())? = Arc::new(scheme);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn update_applies_only_to_new_sessions_on_same_node() {
        let client = Policies::new();
        let snapshot = client.current().unwrap();
        client
            .update(b"stop=2\n0=10-10\n1=2-2,12-12,c,40-40")
            .unwrap();
        assert_eq!(client.current().unwrap().auth_len().unwrap(), 10);
        assert_eq!(snapshot.auth_len().unwrap(), 30);
        assert_eq!(Policies::new().current().unwrap().digest, snapshot.digest);
        let mut buf = Vec::new();
        client
            .current()
            .unwrap()
            .send(&mut buf, 1, b"abcdef")
            .await
            .unwrap();
        assert_eq!(&buf, b"abcdef\x00\x00\x00\x00\x00\x00\x01\x00");
        for bad in [
            "stop=999",
            "stop=2\n0=99999-99999",
            "stop=2\n0=c",
            "stop=2\n1=10-1",
            "stop=1\n1=1-1",
        ] {
            assert!(client.update(bad.as_bytes()).is_err());
        }
        assert_eq!(client.current().unwrap().auth_len().unwrap(), 10);
    }
}
