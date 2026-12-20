//! Source ports for the userspace stack, independent of the host TCP stack.
//! Pick a random start and walk all 16K ports without replacement. One pool
//! per session also avoids sharing a source port with an inbound listener.
use crate::config::Forward;
use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const FIRST: u16 = 49152;
const HOLD: Duration = Duration::from_secs(60);
pub struct Pool {
    next: u16,
    // None = active; Some = earliest time at which the port may be reused.
    used: HashMap<u16, Option<Instant>>,
}
impl Default for Pool {
    fn default() -> Self {
        let seed = RandomState::new().hash_one("source-port") as u16;
        Self {
            next: FIRST | seed,
            used: HashMap::new(),
        }
    }
}
pub struct Lease {
    pub port: u16,
    pool: Arc<Mutex<Pool>>,
    udp: bool,
}
impl Lease {
    pub fn acquire(pool: &Arc<Mutex<Pool>>, udp: bool, exclude: &[Forward]) -> Option<Self> {
        let mut p = pool.lock().ok()?;
        let now = Instant::now();
        for _ in FIRST..=u16::MAX {
            let port = p.next;
            p.next = p.next.wrapping_add(1).max(FIRST);
            if p.used
                .get(&port)
                .is_some_and(|until| until.is_none_or(|t| t > now))
                || exclude.iter().any(|f| f.port == port)
            {
                continue;
            }
            p.used.insert(port, None);
            return Some(Self {
                port,
                pool: pool.clone(),
                udp,
            });
        }
        None
    }
}
impl Drop for Lease {
    fn drop(&mut self) {
        if let Ok(mut p) = self.pool.lock() {
            if self.udp {
                p.used.remove(&self.port);
            } else {
                p.used.insert(self.port, Some(Instant::now() + HOLD));
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn active_ports_and_recent_tcp_cannot_collide() {
        let pool = Arc::new(Mutex::new(Pool::default()));
        let first = Lease::acquire(&pool, false, &[]).unwrap();
        let port = first.port;
        pool.lock().unwrap().next = port;
        assert_ne!(Lease::acquire(&pool, false, &[]).unwrap().port, port);
        drop(first);
        pool.lock().unwrap().next = port;
        assert_ne!(Lease::acquire(&pool, false, &[]).unwrap().port, port);
        let mut p = pool.lock().unwrap();
        p.next = port;
        p.used.insert(port, Some(Instant::now()));
        drop(p);
        assert_eq!(Lease::acquire(&pool, false, &[]).unwrap().port, port);
    }
}
