// Preserve the address layout and wrap order of existing AFIP journals.
use ipnet::Ipv4Net;
use std::{
    collections::HashMap,
    net::Ipv4Addr,
    sync::{
        atomic::{AtomicU8, AtomicUsize, Ordering},
        Arc, Mutex, OnceLock,
    },
};

pub struct Pool {
    pub range: Ipv4Net,
    entries: Mutex<Entries>,
    // AFIP fills a contiguous prefix. Check ownership without waiting on disk.
    assigned: AtomicUsize,
    desktop: OnceLock<Box<Desktop>>,
}

struct Desktop {
    spare: Pool,
    // Bit 0: 198.18/16, bit 1: 198.19/16. Both set suspends issuance.
    occupied: AtomicU8,
}

pub(crate) fn benchmark_bit(ip: Ipv4Addr) -> u8 {
    match ip.octets() {
        [198, 18, _, _] => 1,
        [198, 19, _, _] => 2,
        _ => 0,
    }
}

#[derive(Default)]
struct Entries {
    names: Vec<Arc<str>>,
    addresses: HashMap<Arc<str>, usize>,
    cursor: usize,
    path: Option<std::path::PathBuf>,
    writes: usize,
    failed: bool,
}

impl Pool {
    pub fn new(input: &str) -> Result<Self, String> {
        let range = input
            .parse::<Ipv4Net>()
            .map_err(|_| "invalid fakeIpRange")?
            .trunc();
        if !(16..=29).contains(&range.prefix_len())
            || range.network().is_loopback()
            || range.network().is_multicast()
            || range.network().is_unspecified()
        {
            return Err("fakeIpRange requires a unicast IPv4 /16 to /29".into());
        }
        Ok(Self {
            range,
            entries: Mutex::default(),
            assigned: AtomicUsize::new(0),
            desktop: OnceLock::new(),
        })
    }

    // Only the Mac host, and only its standard pool. Both journals open
    // before any flow arrives. No migration of the original AFIP file.
    pub fn enable_desktop(&self, home: &std::path::Path) {
        if self.range.prefix_len() != 16 || benchmark_bit(self.range.network()) != 1 {
            return;
        }
        self.desktop.get_or_init(|| {
            let spare = Pool::new("198.19.0.0/16").unwrap();
            spare.attach(home.join("fakeip-198.19.v2"));
            Box::new(Desktop {
                spare,
                occupied: AtomicU8::new(0),
            })
        });
    }

    pub fn avoid(&self, occupied: u8) {
        if let Some(d) = self.desktop.get() {
            d.occupied.store(occupied, Ordering::Release);
        }
    }

    pub fn suspended(&self) -> bool {
        self.desktop
            .get()
            .is_some_and(|d| d.occupied.load(Ordering::Acquire) == 3)
    }

    fn assigned(&self, ip: Ipv4Addr) -> bool {
        u32::from(ip)
            .checked_sub(u32::from(self.range.network()) + 4)
            .is_some_and(|i| (i as usize) < self.assigned.load(Ordering::Acquire))
    }

    // Keep issued addresses in retired pools. Never claim unused addresses
    // of a competing client merely because they share the same prefix.
    pub fn claims(&self, ip: Ipv4Addr) -> bool {
        if let Some(d) = self.desktop.get() {
            if d.spare.range.contains(&ip) {
                return d.spare.assigned(ip);
            }
            if d.occupied.load(Ordering::Acquire) & 1 != 0 {
                return self.assigned(ip);
            }
        }
        self.range.contains(&ip)
    }

    pub fn issue(&self, name: &str) -> Option<Ipv4Addr> {
        let Some(d) = self.desktop.get() else {
            return self.allocate(name);
        };
        let occupied = d.occupied.load(Ordering::Acquire);
        let ip = match occupied {
            3 => return None,
            1 => d.spare.allocate(name),
            0 if d.spare.assigned.load(Ordering::Acquire) != 0 => {
                // Reuse safe bindings when the competing tunnel leaves.
                self.known(name)
                    .or_else(|| d.spare.known(name))
                    .or_else(|| self.allocate(name))
            }
            _ => self.allocate(name),
        }?;
        // A route notification may race a slow disk write.
        (d.occupied.load(Ordering::Acquire) & benchmark_bit(ip) == 0).then_some(ip)
    }

    fn known(&self, name: &str) -> Option<Ipv4Addr> {
        let index = *self.entries.lock().ok()?.addresses.get(name)?;
        Some((u32::from(self.range.network()) + 4 + index as u32).into())
    }

    fn allocate(&self, name: &str) -> Option<Ipv4Addr> {
        let mut data = self.entries.lock().ok()?;
        let first = u32::from(self.range.network()) + 4;
        let capacity = (u32::from(self.range.broadcast()) - first) as usize;
        let index = if let Some(&index) = data.addresses.get(name) {
            index
        } else {
            let index = data.cursor;
            let name = Arc::<str>::from(name);
            if index == data.names.len() {
                data.names.push(name.clone());
            } else {
                let old = std::mem::replace(&mut data.names[index], name.clone());
                data.addresses.remove(&old);
            }
            data.addresses.insert(name, index);
            self.assigned.store(data.names.len(), Ordering::Release);
            data.cursor = (index + 1) % capacity;
            if let Some(path) = data.path.clone() {
                use std::io::Write;
                let mut record = Vec::new();
                if index == 0 && data.names.len() == capacity {
                    record.extend(checked(vec![2]));
                }
                record.extend(assignment(first + index as u32, &data.names[index]));
                data.writes += 1;
                data.failed = if data.failed || data.writes >= capacity.max(1024) {
                    data.writes = 0;
                    self.snapshot(&path, &data).is_err()
                } else {
                    std::fs::OpenOptions::new()
                        .append(true)
                        .open(path)
                        .and_then(|mut f| f.write_all(&record))
                        .is_err()
                };
            }
            index
        };
        Some((first + index as u32).into())
    }

    pub fn restore(&self, addr: Ipv4Addr) -> Option<String> {
        if let Some(d) = self.desktop.get() {
            if d.spare.range.contains(&addr) {
                return d.spare.restore(addr);
            }
        }
        let index = u32::from(addr).checked_sub(u32::from(self.range.network()) + 4)?;
        Some(
            self.entries
                .lock()
                .ok()?
                .names
                .get(index as usize)?
                .to_string(),
        )
    }
}

// Read and append the Go/V2 AFIP journal. The last checked record is the
// recovery boundary if the extension died halfway through a write.
fn checked(mut data: Vec<u8>) -> Vec<u8> {
    data.extend(crc32fast::hash(&data).to_be_bytes());
    data
}
fn assignment(ip: u32, host: &str) -> Vec<u8> {
    let mut v = vec![1];
    v.extend(ip.to_be_bytes());
    v.extend((host.len() as u16).to_be_bytes());
    v.extend(host.as_bytes());
    checked(v)
}
impl Pool {
    pub fn failed(&self) -> bool {
        self.entries.lock().map_or(true, |d| d.failed)
            || self.desktop.get().is_some_and(|d| d.spare.failed())
    }
    fn header(&self) -> Vec<u8> {
        let mut v = b"AFIP\0\x01".to_vec();
        v.push(self.range.prefix_len());
        v.extend(self.range.network().octets());
        checked(v)
    }
    fn snapshot(&self, path: &std::path::Path, d: &Entries) -> std::io::Result<()> {
        let mut v = self.header();
        let base = u32::from(self.range.network()) + 4;
        for (i, host) in d.names.iter().enumerate() {
            v.extend(assignment(base + i as u32, host))
        }
        if !d.names.is_empty() {
            if d.names.len() == (u32::from(self.range.broadcast()) - base) as usize {
                v.extend(checked(vec![2]));
            }
            let mut cursor = vec![3];
            cursor.extend(
                (base + ((d.cursor + d.names.len() - 1) % d.names.len()) as u32).to_be_bytes(),
            );
            v.extend(checked(cursor));
        }
        crate::desktop::write(path, &v)
    }
    pub fn attach(&self, path: std::path::PathBuf) {
        let mut d = self.entries.lock().unwrap();
        if d.path.is_some() || !d.names.is_empty() {
            return;
        }
        let base = u32::from(self.range.network()) + 4;
        let capacity = (u32::from(self.range.broadcast()) - base) as usize;
        // Only compact journals we can read completely. An older app may
        // still need another version or pool. Preserve the entire original,
        // even for a torn write, and reuse a stable sidecar on later starts.
        let mut path = path;
        for attempt in 0..=1 {
            let bytes = match crate::desktop::read(&path, 64 << 20) {
                Ok(bytes) => bytes,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) => {
                    d.failed = true;
                    return;
                }
            };
            let reason = if bytes.starts_with(&self.header()) {
                let mut recovered = Entries::default();
                let complete = Self::recover(&bytes, &mut recovered, base, capacity);
                *d = recovered;
                self.assigned.store(d.names.len(), Ordering::Release);
                if complete {
                    break;
                }
                "torn"
            } else if bytes.starts_with(b"AFIP") && bytes.len() >= 6 && bytes[4..6] != [0, 1] {
                "version"
            } else if bytes.starts_with(b"AFIP\0\x01")
                && bytes.len() >= 15
                && crc32fast::hash(&bytes[..11]).to_be_bytes() == bytes[11..15]
            {
                "other-pool"
            } else {
                "damaged"
            };
            // Bound the number of fallbacks. A second damaged file or an
            // unreadable path is a real error, never permission to overwrite.
            if attempt > 0 {
                d.failed = true;
                return;
            }
            let mut sidecar = path.into_os_string();
            sidecar.push(format!(
                ".{reason}.{}-{}.afip",
                self.range.network(),
                self.range.prefix_len()
            ));
            path = sidecar.into();
        }
        d.failed = self.snapshot(&path, &d).is_err();
        d.path = Some(path)
    }

    fn recover(bytes: &[u8], d: &mut Entries, base: u32, capacity: usize) -> bool {
        let mut data = &bytes[15..];
        let mut names = vec![None; capacity];
        let mut cursor = 0;
        while data.len() >= 5 {
            let size = match data[0] {
                1 if data.len() >= 7 => 7 + u16::from_be_bytes([data[5], data[6]]) as usize,
                2 => 1,
                3 => 5,
                _ => break,
            };
            if data.len() < size + 4
                || crc32fast::hash(&data[..size]).to_be_bytes() != data[size..size + 4]
            {
                break;
            }
            if data[0] != 2 {
                let ip = u32::from_be_bytes(data[1..5].try_into().unwrap());
                if ip < base || ip >= base + capacity as u32 {
                    break;
                }
                let i = (ip - base) as usize;
                if data[0] == 1 {
                    let Ok(host) = std::str::from_utf8(&data[7..size]) else {
                        break;
                    };
                    if crate::wire::validate(host, 1).is_err() {
                        break;
                    }
                    names[i] = Some(Arc::<str>::from(host));
                }
                cursor = (i + 1) % capacity;
            }
            data = &data[size + 4..];
        }
        for name in names.into_iter().map_while(|v| v) {
            let i = d.names.len();
            d.addresses.insert(name.clone(), i);
            d.names.push(name);
        }
        d.cursor = if d.names.len() == capacity {
            cursor
        } else {
            d.names.len()
        };
        data.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn bounded_cycle() {
        let p = Pool::new("198.18.0.1/29").unwrap();
        assert_eq!(p.issue("a"), Some(Ipv4Addr::new(198, 18, 0, 4)));
        let b = p.issue("b").unwrap();
        assert_eq!(p.issue("b"), Some(b));
        p.issue("c");
        let d = p.issue("d").unwrap();
        assert_eq!(d.octets(), [198, 18, 0, 4]);
        assert_eq!(p.restore(d).as_deref(), Some("d"));
        assert_eq!(p.restore(b).as_deref(), Some("b"));
        assert_eq!(p.issue("a"), Some(b));
        assert_eq!(p.restore(b).as_deref(), Some("a"));
        assert_eq!(p.restore(Ipv4Addr::new(198, 18, 0, 1)), None);
    }

    #[test]
    fn desktop_restart_keeps_rotated_cursor_and_recovers_torn_tail() {
        let path = std::env::temp_dir().join(format!("approute-mac-{}.bin", std::process::id()));
        let pool = Pool::new("198.18.0.1/29").unwrap();
        let mut journal = pool.header();
        journal.extend(assignment(0xc6120004, "a.test"));
        journal.extend(assignment(0xc6120005, "b.test"));
        journal.extend(assignment(0xc6120006, "c.test"));
        journal.extend(checked(vec![2]));
        journal.extend(assignment(0xc6120004, "d.test"));
        journal.extend([1, 2, 3]);
        std::fs::write(&path, &journal).unwrap();
        pool.attach(path.clone());
        assert_eq!(pool.issue("e.test").unwrap().octets(), [198, 18, 0, 5]);
        let again = Pool::new("198.18.0.1/29").unwrap();
        again.attach(path.clone());
        assert_eq!(
            again.restore(Ipv4Addr::new(198, 18, 0, 4)).as_deref(),
            Some("d.test")
        );
        assert_eq!(again.issue("f.test").unwrap().octets(), [198, 18, 0, 6]);
        assert!(!again.failed());
        assert_eq!(std::fs::read(&path).unwrap(), journal);
        let sidecar = again.entries.lock().unwrap().path.clone().unwrap();
        assert_ne!(sidecar, path);
        std::fs::remove_file(sidecar).unwrap();
        std::fs::remove_file(path).unwrap();
    }

    #[test]
    fn unrecognized_headers_use_distinct_journals_and_keep_the_original() {
        let root = std::env::temp_dir().join(format!("approute-sidecar-{}", std::process::id()));
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join("fakeip.v2");
        for (reason, header) in [
            ("damaged", b"bad".to_vec()),
            ("version", b"AFIP\0\x02future".to_vec()),
            ("other-pool", Pool::new("198.19.0.1/16").unwrap().header()),
        ] {
            std::fs::write(&path, &header).unwrap();
            let first = Pool::new("198.18.0.1/29").unwrap();
            first.attach(path.clone());
            let ip = first.issue("example.test").unwrap();
            let sidecar = first.entries.lock().unwrap().path.clone().unwrap();
            assert!(sidecar
                .file_name()
                .unwrap()
                .to_string_lossy()
                .contains(reason));
            assert!(!first.failed());
            let second = Pool::new("198.18.0.1/29").unwrap();
            second.attach(path.clone());
            assert_eq!(second.restore(ip).as_deref(), Some("example.test"));
            assert_eq!(std::fs::read(&path).unwrap(), header);
            std::fs::write(&sidecar, b"unreadable").unwrap();
            let third = Pool::new("198.18.0.1/29").unwrap();
            third.attach(path.clone());
            assert!(third.failed());
            assert_eq!(std::fs::read(&sidecar).unwrap(), b"unreadable");
            std::fs::remove_file(sidecar).unwrap();
        }
        std::fs::remove_file(path).unwrap();
        std::fs::remove_dir(root).unwrap();
    }
}
