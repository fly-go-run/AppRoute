// REALITY client authentication for TLS 1.3 / X25519. The draft ClientHello
// never reaches the socket. Both hellos are produced by the same rustls
// state machine. No changes to rustls buffers or transcript after creation.
use base64::{
    engine::general_purpose::{URL_SAFE, URL_SAFE_NO_PAD},
    Engine,
};
use ml_kem::{ml_kem_768::DecapsulationKey, Decapsulate, KeyExport};
use ring::{
    aead, hkdf, hmac,
    rand::{SecureRandom as _, SystemRandom},
};
use serde::Deserialize;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use std::{
    cell::RefCell,
    fmt,
    io::{self, ErrorKind},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio_rustls::{
    client::TlsStream,
    rustls::{
        self,
        client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
        crypto::{
            self, ActiveKeyExchange, GetRandomFailed, SecureRandom, SharedSecret, SupportedKxGroup,
        },
        pki_types::{CertificateDer, ServerName, UnixTime},
        DigitallySignedStruct, Error, NamedGroup, SignatureScheme,
    },
    TlsConnector,
};
use x25519_dalek::{x25519, X25519_BASEPOINT_BYTES};
use zeroize::Zeroizing;

fn invalid() -> io::Error {
    ErrorKind::InvalidData.into()
}
fn rejected() -> Error {
    Error::General("REALITY authentication failed".into())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Options {
    #[serde(rename = "public-key", alias = "publicKey")]
    key: String,
    #[serde(default, rename = "short-id", alias = "shortId")]
    id: String,
    #[serde(default, rename = "support-x25519mlkem768")]
    hybrid: Option<bool>,
}
pub struct Client {
    public: [u8; 32],
    short: [u8; 8],
    hybrid: Option<bool>,
    form: Mutex<Form>,
}

// A well-formed certificate without the REALITY proof can trigger a fresh
// handshake with the other key share. Neither attempt accepts ordinary TLS.
// A transport error, alert or handshake signature failure never changes form.
#[derive(Debug)]
struct Retry;
impl fmt::Display for Retry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("retry REALITY form")
    }
}
impl std::error::Error for Retry {}
pub(crate) fn retry(err: &io::Error) -> bool {
    err.get_ref().is_some_and(|e| e.is::<Retry>())
}

#[derive(Default)]
struct Form {
    hybrid: bool,
    probing: bool,
    probe: Option<Instant>,
    switched: Option<Instant>,
}
impl Form {
    fn current(&self) -> bool {
        self.hybrid
            ^ (self.probing
                && self
                    .probe
                    .is_some_and(|t| t.elapsed() < Duration::from_secs(10)))
    }

    fn failed(&mut self, used: bool) -> bool {
        if self.probe.is_some() && used != self.hybrid {
            // The alternate form failed too. Keep the retry cooldown, but
            // reset the next dial to the last known form immediately.
            self.probing = false;
            return false;
        }
        if self.current() != used {
            return true;
        }
        if self
            .switched
            .is_some_and(|t| t.elapsed() < Duration::from_secs(600))
            || self
                .probe
                .is_some_and(|t| t.elapsed() < Duration::from_secs(30))
        {
            return false;
        }
        self.probe = Some(Instant::now());
        self.probing = true;
        true
    }
    fn success(&mut self, used: bool) {
        if used != self.hybrid && self.probe.is_some() {
            self.hybrid = used;
            self.switched = Some(Instant::now());
            self.probe = None;
            self.probing = false;
        }
    }
}

struct Seed {
    private: Zeroizing<[u8; 32]>,
    kem: Option<Arc<DecapsulationKey>>,
    random: [u8; 32],
    order: [u8; 2],
    sid: [u8; 32],
    step: u8,
    used: bool,
}
impl Seed {
    fn new(hybrid: bool) -> io::Result<Self> {
        let mut seed = Self {
            private: Zeroizing::new([0; 32]),
            kem: None,
            random: [0; 32],
            order: [0; 2],
            sid: [0; 32],
            step: 0,
            used: false,
        };
        let rng = SystemRandom::new();
        if hybrid {
            let mut bytes = Zeroizing::new([0u8; 64]);
            rng.fill(bytes.as_mut()).map_err(|_| invalid())?;
            seed.kem = Some(Arc::new(DecapsulationKey::from_seed((*bytes).into())));
        }
        rng.fill(seed.private.as_mut()).map_err(|_| invalid())?;
        rng.fill(&mut seed.random).map_err(|_| invalid())?;
        rng.fill(&mut seed.order).map_err(|_| invalid())?;
        Ok(seed)
    }
}

// rustls requires 'static algorithm objects. Scope key material to just the
// synchronous constructor call. In particular, never keep a seed over await.
thread_local! {static HELLO:RefCell<Option<Seed>>=const{RefCell::new(None)};}
struct Reset;
impl Drop for Reset {
    fn drop(&mut self) {
        HELLO.set(None);
    }
}
fn with_seed<T>(mut seed: Seed, f: impl FnOnce() -> T) -> io::Result<(T, Seed)> {
    seed.step = 0;
    seed.used = false;
    if HELLO.with_borrow(Option::is_some) {
        return Err(invalid());
    }
    HELLO.set(Some(seed));
    let _guard = Reset;
    let value = f();
    let seed = HELLO.take().ok_or_else(invalid)?;
    if seed.step != 3 || !seed.used {
        return Err(invalid());
    }
    Ok((value, seed))
}
#[derive(Debug)]
struct Hello;
impl SecureRandom for Hello {
    fn fill(&self, data: &mut [u8]) -> Result<(), GetRandomFailed> {
        HELLO.with_borrow_mut(|slot| {
            let Some(seed) = slot.as_mut() else {
                return SystemRandom::new().fill(data).map_err(|_| GetRandomFailed);
            };
            // Refuse construction if a rustls upgrade changes its call order.
            match (seed.step, data.len()) {
                (0, 32) => data.copy_from_slice(&seed.sid),
                (1, 2) => data.copy_from_slice(&seed.order),
                (2, 32) => data.copy_from_slice(&seed.random),
                _ => return Err(GetRandomFailed),
            }
            seed.step += 1;
            Ok(())
        })
    }
}
impl SupportedKxGroup for Hello {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        HELLO.with_borrow_mut(|slot| {
            let seed = slot.as_mut().ok_or_else(rejected)?;
            if seed.used {
                return Err(rejected());
            }
            seed.used = true;
            Ok(Box::new(Exchange {
                private: seed.private.clone(),
                public: x25519(*seed.private, X25519_BASEPOINT_BYTES),
            }) as Box<dyn ActiveKeyExchange>)
        })
    }
}

struct Exchange {
    private: Zeroizing<[u8; 32]>,
    public: [u8; 32],
}

#[derive(Debug)]
struct Hybrid;
impl SupportedKxGroup for Hybrid {
    fn name(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
    fn start(&self) -> Result<Box<dyn ActiveKeyExchange>, Error> {
        let x = Hello.start()?;
        let kem = HELLO
            .with_borrow(|s| s.as_ref()?.kem.clone())
            .ok_or_else(rejected)?;
        let mut public = kem.encapsulation_key().to_bytes().to_vec();
        public.extend_from_slice(x.pub_key());
        Ok(Box::new(HybridExchange { x, kem, public }))
    }
}
struct HybridExchange {
    x: Box<dyn ActiveKeyExchange>,
    kem: Arc<DecapsulationKey>,
    public: Vec<u8>,
}
impl ActiveKeyExchange for HybridExchange {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519MLKEM768
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn hybrid_component(&self) -> Option<(NamedGroup, &[u8])> {
        Some((NamedGroup::X25519, self.x.pub_key()))
    }
    fn complete_hybrid_component(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        self.x.complete(peer)
    }
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let (ct, x) = peer.split_at_checked(1088).ok_or_else(rejected)?;
        let x = self.x.complete(x)?;
        let mut secret = Zeroizing::new([0u8; 64]);
        let pq = self.kem.decapsulate(ct.try_into().map_err(|_| rejected())?);
        secret[..32].copy_from_slice(&pq);
        secret[32..].copy_from_slice(x.secret_bytes());
        Ok(SharedSecret::from(secret.as_slice()))
    }
}
impl ActiveKeyExchange for Exchange {
    fn group(&self) -> NamedGroup {
        NamedGroup::X25519
    }
    fn pub_key(&self) -> &[u8] {
        &self.public
    }
    fn complete(self: Box<Self>, peer: &[u8]) -> Result<SharedSecret, Error> {
        let secret = Zeroizing::new(x25519(
            *self.private,
            peer.try_into().map_err(|_| rejected())?,
        ));
        if *secret == [0; 32] {
            return Err(rejected());
        }
        Ok(SharedSecret::from(secret.as_slice()))
    }
}

struct Verifier(hmac::Key);
impl fmt::Debug for Verifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("RealityVerifier")
    }
}
impl ServerCertVerifier for Verifier {
    fn verify_server_cert(
        &self,
        der: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let cert = webpki::EndEntityCert::try_from(der).map_err(|_| rejected())?;
        let rejected =
            || Error::InvalidCertificate(rustls::CertificateError::ApplicationVerificationFailure);
        let spki = cert.subject_public_key_info();
        let key = spki
            .as_ref()
            .strip_prefix(&[0x30, 42, 0x30, 5, 6, 3, 43, 101, 112, 3, 33, 0])
            .filter(|p| p.len() == 32)
            .ok_or_else(rejected)?;
        // The final DER BIT STRING must contain the 64-byte REALITY proof.
        let signature = der
            .get(der.len().saturating_sub(67)..)
            .and_then(|v| v.strip_prefix(&[3, 65, 0]))
            .ok_or_else(rejected)?;
        hmac::verify(&self.0, key, signature).map_err(|_| rejected())?;
        Ok(ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        Err(rejected())
    }
    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        if sig.scheme != SignatureScheme::ED25519 {
            return Err(rejected());
        }
        crypto::verify_tls13_signature(
            msg,
            cert,
            sig,
            &crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

impl Client {
    pub fn compile(opts: &Options, sni: &str) -> Result<Self, String> {
        if !matches!(ServerName::try_from(sni), Ok(ServerName::DnsName(_)))
            || opts.key.len() > 44
            || !opts.id.bytes().all(|b| b.is_ascii_hexdigit())
            || opts.id.len() > 16
            || !opts.id.len().is_multiple_of(2)
        {
            return Err("invalid REALITY options".into());
        }
        let public: [u8; 32] = URL_SAFE_NO_PAD
            .decode(&opts.key)
            .or_else(|_| URL_SAFE.decode(&opts.key))
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or("invalid REALITY public key")?;
        if x25519([42; 32], public) == [0; 32] {
            return Err("invalid REALITY public key".into());
        }
        let mut short = [0u8; 8];
        for (i, byte) in short.iter_mut().enumerate().take(opts.id.len() / 2) {
            *byte = u8::from_str_radix(&opts.id[i * 2..i * 2 + 2], 16)
                .map_err(|_| "invalid REALITY short ID")?;
        }
        Ok(Self {
            public,
            short,
            hybrid: opts.hybrid,
            form: Mutex::new(Form::default()),
        })
    }

    pub async fn connect<S: AsyncRead + AsyncWrite + Unpin>(
        &self,
        socket: S,
        name: ServerName<'static>,
        alpn: &[Vec<u8>],
    ) -> io::Result<TlsStream<S>> {
        let hybrid = self
            .hybrid
            .unwrap_or_else(|| self.form.lock().unwrap().current());
        let seed = Seed::new(hybrid)?;
        let shared = Zeroizing::new(x25519(*seed.private, self.public));
        if *shared == [0; 32] {
            return Err(invalid());
        }
        let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, &seed.random[..20]).extract(shared.as_slice());
        let mut secret = Zeroizing::new([0u8; 32]);
        prk.expand(&[b"REALITY"], hkdf::HKDF_SHA256)
            .map_err(|_| invalid())?
            .fill(secret.as_mut())
            .map_err(|_| invalid())?;
        let verifier = Verifier(hmac::Key::new(hmac::HMAC_SHA512, secret.as_slice()));
        let mut provider = crypto::ring::default_provider();
        provider.secure_random = &Hello;
        provider.kx_groups = if hybrid {
            vec![&Hybrid, &Hello]
        } else {
            vec![&Hello]
        };
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|_| invalid())?
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(verifier))
            .with_no_client_auth();
        cfg.resumption = rustls::client::Resumption::disabled();
        cfg.alpn_protocols = alpn.to_vec();
        let config = Arc::new(cfg);
        let (draft, mut seed) = with_seed(seed, || {
            rustls::ClientConnection::new(config.clone(), name.clone())
        })?;
        let mut draft = draft.map_err(|_| invalid())?;
        let mut record = Vec::new();
        draft.write_tls(&mut record)?;
        let hello = record.get(5..).ok_or_else(invalid)?;
        if record[0] != 22
            || hello.len() < 71
            || hello[0] != 1
            || hello[6..38] != seed.random
            || hello[38] != 32
            || hello[39..71] != [0; 32]
            || usize::from(u16::from_be_bytes([record[3], record[4]])) != hello.len()
        {
            return Err(invalid());
        }
        let mut plain = [0u8; 16];
        plain[..3].copy_from_slice(&[1, 8, 0]);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| invalid())?
            .as_secs();
        plain[4..8].copy_from_slice(&u32::try_from(now).map_err(|_| invalid())?.to_be_bytes());
        plain[8..].copy_from_slice(&self.short);
        let key = aead::LessSafeKey::new(
            aead::UnboundKey::new(&aead::AES_256_GCM, secret.as_slice()).map_err(|_| invalid())?,
        );
        let nonce =
            aead::Nonce::try_assume_unique_for_key(&seed.random[20..]).map_err(|_| invalid())?;
        let tag = key
            .seal_in_place_separate_tag(nonce, aead::Aad::from(hello), &mut plain)
            .map_err(|_| invalid())?;
        seed.sid[..16].copy_from_slice(&plain);
        seed.sid[16..].copy_from_slice(tag.as_ref());
        let (connection, _) = with_seed(seed, || TlsConnector::from(config).connect(name, socket))?;
        let result = connection.await;
        if self.hybrid.is_none() {
            let mut state = self.form.lock().unwrap();
            match &result {
                Ok(_) => state.success(hybrid),
                Err(e)
                    if matches!(
                        e.get_ref().and_then(|e| e.downcast_ref::<Error>()),
                        Some(Error::InvalidCertificate(
                            rustls::CertificateError::ApplicationVerificationFailure
                        ))
                    ) && state.failed(hybrid) =>
                {
                    return Err(io::Error::new(ErrorKind::PermissionDenied, Retry))
                }
                Err(_) if hybrid != state.hybrid => state.probing = false,
                _ => {}
            }
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn ordinary_tls_certificate_triggers_one_retry_but_is_never_accepted() {
        crate::init_tls();
        let generated = rcgen::generate_simple_self_signed(vec!["example.test".into()]).unwrap();
        let key =
            rustls::pki_types::PrivatePkcs8KeyDer::from(generated.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder()
            .with_no_client_auth()
            .with_single_cert(vec![generated.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let client = Client {
            public: X25519_BASEPOINT_BYTES,
            short: [0; 8],
            hybrid: None,
            form: Mutex::default(),
        };
        for first in [true, false] {
            let (sock, peer) = tokio::io::duplex(65536);
            let (connect, server) = tokio::join!(
                client.connect(sock, ServerName::try_from("example.test").unwrap(), &[]),
                acceptor.accept(peer)
            );
            let err = connect.unwrap_err();
            assert_eq!(retry(&err), first, "{err:?}");
            assert!(server.is_err());
        }
    }
    #[test]
    fn hybrid_exchange_and_classical_share() {
        let mut seed = Seed::new(true).unwrap();
        let kem = seed.kem.clone().unwrap();
        let cl = x25519(*seed.private, X25519_BASEPOINT_BYTES);
        seed.step = 3;
        HELLO.set(Some(seed));
        let _reset = Reset;
        let exchange = Hybrid.start().unwrap();
        assert_eq!(exchange.pub_key().len(), 1216);
        assert_eq!(&exchange.pub_key()[1184..], cl);
        assert_eq!(
            exchange.hybrid_component(),
            Some((NamedGroup::X25519, cl.as_slice()))
        );
        let (ciphertext, secret) = kem
            .encapsulation_key()
            .encapsulate_deterministic(&[3u8; 32].into());
        let mut reply = ciphertext.to_vec();
        reply.extend(x25519([9; 32], X25519_BASEPOINT_BYTES));
        let combined = exchange.complete(&reply).unwrap();
        assert_eq!(&combined.secret_bytes()[..32], secret.as_slice());
        assert_eq!(&combined.secret_bytes()[32..], x25519([9; 32], cl));
    }
    #[test]
    fn retry_limited_and_success_cached() {
        let mut state = Form::default();
        assert!(!state.current());
        assert!(state.failed(false));
        assert!(state.current());
        assert!(!state.failed(true));
        assert!(!state.current());
        assert!(!state.failed(false));
        state.success(true);
        assert!(state.current());
        assert!(!state.failed(true));
        assert!(!retry(&io::Error::from(ErrorKind::PermissionDenied)));
    }
    #[tokio::test]
    async fn hybrid_hello_is_emitted_and_failed_handshake_does_not_leak() {
        use tokio::io::AsyncReadExt;
        let client = Client {
            public: X25519_BASEPOINT_BYTES,
            short: [0; 8],
            hybrid: Some(true),
            form: Mutex::new(Form::default()),
        };
        let (sock, mut peer) = tokio::io::duplex(8192);
        let (connect, ()) = tokio::join!(
            client.connect(sock, ServerName::try_from("example.test").unwrap(), &[]),
            async move {
                let mut header = [0u8; 5];
                peer.read_exact(&mut header).await.unwrap();
                assert_eq!(header[0], 22);
                let mut data = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
                peer.read_exact(&mut data).await.unwrap();
                assert!(data.windows(4).any(|s| s == [0x11, 0xec, 0x04, 0xc0]));
                assert!(data.windows(4).any(|s| s == [0, 0x1d, 0, 0x20]));
            }
        );
        assert!(connect.is_err());
        assert!(HELLO.with_borrow(|s| s.is_none()));
    }
}
