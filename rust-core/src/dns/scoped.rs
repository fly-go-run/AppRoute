// The system resolver role where the host selects SystemDns::ScopedInterface
// (iOS): mDNSResponder scoped to the physical interface, as the Go core's
// darwinScopedDNSExchange. libresolv inside the tunnel often lists no server
// after a Wi-Fi join, and a public fallback loses the network's own answers:
// captive portals, LAN and intranet names. Where the system has no
// mDNSResponder (`platform::sys::dnssd`) every query falls back to the
// upstream servers.
use super::*;
use crate::platform::sys::dnssd::{
    DNSServiceProcessResult, DNSServiceQueryRecord, DNSServiceRefDeallocate, DNSServiceRefSockFD,
    ServiceRef,
};
use std::{
    ffi::{c_char, c_void, CString},
    num::NonZeroU32,
    os::fd::{AsRawFd, RawFd},
};
use tokio::{io::unix::AsyncFd, sync::Semaphore};

const MORE_COMING: u32 = 0x1;
const ADD: u32 = 0x2;
const RETURN_INTERMEDIATES: u32 = 0x1000;
const TIMEOUT: u32 = 0x10000;
const NO_SUCH_NAME: i32 = -65538;
const BAD_PARAM: i32 = -65540;
const NO_SUCH_RECORD: i32 = -65554;
const NO_AUTH: i32 = -65555;
const SERVICE_NOT_RUNNING: i32 = -65563;
const TIMED_OUT: i32 = -65568;
const DEFUNCT: i32 = -65569;
const MAX_RECORDS: usize = 64;

// The same bound as Go's dnssdSem: each query holds one daemon connection.
static SLOTS: Semaphore = Semaphore::const_new(32);

#[derive(Default)]
struct Answer {
    asked: u16,
    records: Vec<(IpAddr, u32)>,
    // 1: the name has no record of this type; 2: the name does not exist.
    negative: u8,
    error: i32,
    done: bool,
}

unsafe extern "C" fn reply(
    _: ServiceRef,
    flags: u32,
    _: u32,
    error: i32,
    _: *const c_char,
    rrtype: u16,
    rrclass: u16,
    rdlen: u16,
    rdata: *const c_void,
    ttl: u32,
    context: *mut c_void,
) {
    let Some(answer) = (unsafe { (context as *mut Answer).as_mut() }) else {
        return;
    };
    let data = if rdata.is_null() {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(rdata as *const u8, rdlen as usize) }
    };
    answer.add(flags, error, rrtype, rrclass, data, ttl);
}

impl Answer {
    // Intermediate CNAMEs arrive on their own; only the asked type, a
    // negative answer or an error ends the query.
    fn add(&mut self, flags: u32, error: i32, rrtype: u16, rrclass: u16, data: &[u8], ttl: u32) {
        match error {
            0 => {}
            NO_SUCH_NAME => {
                self.negative = 2;
                self.done = true;
                return;
            }
            NO_SUCH_RECORD => {
                self.negative = self.negative.max(1);
                self.done = true;
                return;
            }
            _ => {
                self.error = error;
                self.done = true;
                return;
            }
        }
        if rrtype == self.asked && rrclass == CLASS::IN as u16 && data.is_empty() {
            // mDNSResponder may signal NODATA by a successful empty RR.
            self.negative = self.negative.max(1);
        }
        if flags & ADD != 0 && rrtype == self.asked && rrclass == CLASS::IN as u16 {
            let ip = match (rrtype, data.len()) {
                (1, 4) => Some(IpAddr::from(<[u8; 4]>::try_from(data).unwrap())),
                (28, 16) => Some(IpAddr::from(<[u8; 16]>::try_from(data).unwrap())),
                _ => None,
            };
            if let Some(ip) = ip.filter(|_| self.records.len() < MAX_RECORDS) {
                self.records.push((ip, ttl));
            }
        }
        if flags & MORE_COMING == 0 && (!self.records.is_empty() || self.negative != 0) {
            self.done = true;
        }
    }
}

struct Query {
    sd: ServiceRef,
    // The callback writes here from inside DNSServiceProcessResult. Every
    // access goes through this pointer, so no reference aliases it.
    answer: *mut Answer,
}

// The reference is only used by the task that owns it, one call at a time.
unsafe impl Send for Query {}

impl Query {
    fn start(interface: NonZeroU32, fqdn: &CString, rrtype: u16) -> Result<Self, i32> {
        let mut query = Query {
            sd: std::ptr::null_mut(),
            answer: Box::into_raw(Box::new(Answer {
                asked: rrtype,
                ..Default::default()
            })),
        };
        let err = unsafe {
            DNSServiceQueryRecord(
                &mut query.sd,
                TIMEOUT | RETURN_INTERMEDIATES,
                interface.get(),
                fqdn.as_ptr(),
                rrtype,
                CLASS::IN as u16,
                reply,
                query.answer as *mut c_void,
            )
        };
        if err != 0 || query.sd.is_null() {
            return Err(if err == 0 { BAD_PARAM } else { err });
        }
        Ok(query)
    }

    fn done(&self) -> bool {
        unsafe { (*self.answer).done }
    }

    fn take(&self) -> Answer {
        unsafe { std::mem::take(&mut *self.answer) }
    }
}

impl Drop for Query {
    fn drop(&mut self) {
        // Deallocating first guarantees no callback can follow.
        if !self.sd.is_null() {
            unsafe { DNSServiceRefDeallocate(self.sd) }
        }
        drop(unsafe { Box::from_raw(self.answer) });
    }
}

struct Socket(RawFd);
impl AsRawFd for Socket {
    fn as_raw_fd(&self) -> RawFd {
        self.0
    }
}

fn pending(fd: RawFd) -> bool {
    let mut p = libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    };
    unsafe { libc::poll(&mut p, 1, 0) > 0 }
}

/// Answers an A or AAAA question through mDNSResponder on `interface`.
/// None means the caller should use its UDP server list instead: another
/// question type, or a daemon this process cannot use.
pub(super) async fn exchange(interface: NonZeroU32, request: &[u8]) -> io::Result<Option<Vec<u8>>> {
    let q = parse(request)?;
    let [question] = &q.questions[..] else {
        return Ok(None);
    };
    let rrtype = u16::from(question.qtype);
    if question.qclass != CLASS::IN.into() || !matches!(rrtype, 1 | 28) {
        return Ok(None);
    }
    let fqdn = question.qname.to_string();
    let fqdn = CString::new(format!("{}.", fqdn.trim_end_matches('.'))).map_err(|_| invalid())?;
    let _slot = SLOTS.acquire().await.map_err(|_| invalid())?;
    let query = match Query::start(interface, &fqdn, rrtype) {
        Ok(query) => query,
        Err(err) => return fallback(err),
    };
    let fd = unsafe { DNSServiceRefSockFD(query.sd) };
    if fd < 0 {
        return Ok(None);
    }
    let socket = AsyncFd::with_interest(Socket(fd), tokio::io::Interest::READABLE)?;
    while !query.done() {
        let mut ready = socket.readable().await?;
        let err = unsafe { DNSServiceProcessResult(query.sd) };
        if err != 0 {
            return fallback(err);
        }
        if !pending(fd) {
            ready.clear_ready();
        }
    }
    drop(socket);
    let answer = query.take();
    if answer.records.is_empty() && answer.negative == 0 {
        return fallback(answer.error);
    }
    reply_bytes(&q, question.qtype, &answer).map(Some)
}

fn fallback(err: i32) -> io::Result<Option<Vec<u8>>> {
    match err {
        BAD_PARAM | NO_AUTH | SERVICE_NOT_RUNNING | DEFUNCT => Ok(None),
        TIMED_OUT => Err(ErrorKind::TimedOut.into()),
        _ => Err(io::Error::other(format!("mDNSResponder error {err}"))),
    }
}

fn reply_bytes(q: &Packet<'_>, qtype: simple_dns::QTYPE, answer: &Answer) -> io::Result<Vec<u8>> {
    let code = if answer.records.is_empty() && answer.negative == 2 {
        RCODE::NameError
    } else {
        RCODE::NoError
    };
    let mut out = response(q, code);
    let owner = q.questions[0].qname.clone();
    for &(ip, ttl) in &answer.records {
        let data = match ip {
            IpAddr::V4(v4) if qtype == TYPE::A.into() => RData::A(v4.into()),
            IpAddr::V6(v6) if qtype == TYPE::AAAA.into() => RData::AAAA(v6.into()),
            _ => continue,
        };
        out.answers
            .push(ResourceRecord::new(owner.clone(), CLASS::IN, ttl, data));
    }
    encode(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn query(host: &str, kind: TYPE) -> Vec<u8> {
        let mut q = Packet::new_query(7);
        q.set_flags(Flags::RECURSION_DESIRED);
        q.questions.push(Question::new(
            Name::new(host).unwrap(),
            kind.into(),
            CLASS::IN.into(),
            false,
        ));
        q.build_bytes_vec_compressed().unwrap()
    }

    #[test]
    fn answer_skips_intermediate_cnames_and_ends_on_the_asked_type() {
        let mut a = Answer {
            asked: 1,
            ..Default::default()
        };
        a.add(ADD, 0, 28, 1, &[0; 16], 60);
        assert!(!a.done && a.records.is_empty());
        a.add(ADD, 0, 5, 1, b"\x03www\x00", 60);
        assert!(!a.done && a.records.is_empty());
        a.add(ADD | MORE_COMING, 0, 1, 1, &[10, 1, 2, 3], 30);
        assert!(!a.done);
        a.add(ADD, 0, 1, 1, &[10, 1, 2, 4], 30);
        assert!(a.done);
        assert_eq!(a.records.len(), 2);
        let mut b = Answer::default();
        b.add(ADD, NO_SUCH_NAME, 1, 1, &[], 0);
        assert!(b.done && b.negative == 2);
    }

    #[test]
    fn empty_record_finishes_only_the_requested_type_and_waits_for_batch_end() {
        let mut a = Answer {
            asked: 28,
            ..Default::default()
        };
        a.add(ADD, 0, 5, 1, &[], 0);
        a.add(ADD, 0, 1, 1, &[], 0);
        assert!(!a.done && a.negative == 0);
        a.add(ADD | MORE_COMING, 0, 28, 1, &[], 0);
        assert!(!a.done);
        a.add(ADD, 0, 28, 1, &[], 0);
        assert!(a.done && a.negative == 1);
        let raw = query("empty.test", TYPE::AAAA);
        let bytes = reply_bytes(&parse(&raw).unwrap(), TYPE::AAAA.into(), &a).unwrap();
        let answer = parse(&bytes).unwrap();
        assert_eq!(answer.rcode(), RCODE::NoError);
        assert!(answer.answers.is_empty());
    }

    #[test]
    fn reply_keeps_the_question_owner_and_rcode() {
        let raw = query("portal.example.test", TYPE::A);
        let q = parse(&raw).unwrap();
        let mut a = Answer {
            asked: 1,
            ..Default::default()
        };
        a.add(ADD, 0, 1, 1, &[192, 168, 9, 1], 20);
        a.add(ADD, 0, 28, 1, &[0; 16], 20);
        let bytes = reply_bytes(&q, TYPE::A.into(), &a).unwrap();
        let p = parse(&bytes).unwrap();
        assert_eq!(p.id(), 7);
        assert_eq!(p.rcode(), RCODE::NoError);
        assert_eq!(p.answers.len(), 1);
        assert_eq!(p.answers[0].name.to_string(), "portal.example.test");
        assert!(
            matches!(p.answers[0].rdata, RData::A(ref r) if r.address == u32::from_be_bytes([192, 168, 9, 1]))
        );
        let none = Answer {
            negative: 2,
            done: true,
            ..Default::default()
        };
        let bytes = reply_bytes(&q, TYPE::A.into(), &none).unwrap();
        let p = parse(&bytes).unwrap();
        assert_eq!(p.rcode(), RCODE::NameError);
    }

    // Live check on this Mac: cargo test scoped_live -- --ignored
    #[tokio::test]
    #[ignore]
    async fn scoped_live_query_on_the_default_interface() {
        let name = CString::new("en0").unwrap();
        let index = NonZeroU32::new(unsafe { libc::if_nametoindex(name.as_ptr()) }).unwrap();
        let raw = query("captive.apple.com", TYPE::A);
        let bytes = exchange(index, &raw).await.unwrap().expect("scoped answer");
        let p = parse(&bytes).unwrap();
        assert!(!p.answers.is_empty(), "{p:?}");
        // mDNSResponder may report a missing name as NoSuchRecord.
        let raw = query("approute-missing-name.apple.com", TYPE::A);
        let bytes = exchange(index, &raw)
            .await
            .unwrap()
            .expect("negative answer");
        let p = parse(&bytes).unwrap();
        assert!(p.answers.is_empty(), "{p:?}");
        assert!(matches!(p.rcode(), RCODE::NameError | RCODE::NoError));
        assert_eq!(
            exchange(index, &query("apple.com", TYPE::MX))
                .await
                .unwrap(),
            None
        );
    }
}
