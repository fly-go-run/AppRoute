// The Android Go backend accepts the SHA-256 of the leaf or a certificate
// issuer. For issuer pins verify the chain and name against just that issuer.
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tokio_rustls::{
    rustls::{
        client::{
            danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier},
            WebPkiServerVerifier,
        },
        crypto,
        pki_types::{CertificateDer, ServerName, UnixTime},
        CertificateError, ClientConfig, DigitallySignedStruct, Error, RootCertStore,
        SignatureScheme,
    },
    TlsConnector,
};

#[derive(Debug)]
enum Trust {
    System,
    Pinned([u8; 32]),
    LocalException,
}

pub(crate) fn system_connector() -> TlsConnector {
    let config = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Trust::System))
        .with_no_client_auth();
    Arc::new(config).into()
}

// The system trust store (platform::sys), where the target has one.
fn system_verify(
    leaf: &CertificateDer<'_>,
    chain: &[CertificateDer<'_>],
    name: &ServerName<'_>,
    ocsp: &[u8],
) -> Result<ServerCertVerified, Error> {
    let chain: Vec<&[u8]> = chain.iter().map(|der| der.as_ref()).collect();
    crate::platform::sys::system_trust(leaf.as_ref(), &chain, &name.to_str(), ocsp)
        .map_err(|_| Error::InvalidCertificate(CertificateError::UnknownIssuer))?;
    Ok(ServerCertVerified::assertion())
}

pub(crate) fn local_exception(config: &mut ClientConfig) {
    config
        .dangerous()
        .set_certificate_verifier(Arc::new(Trust::LocalException));
    config.resumption = tokio_rustls::rustls::client::Resumption::disabled();
}

pub(crate) fn connector(input: &str) -> Result<TlsConnector, String> {
    let hex = input.trim().replace(':', "");
    if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("expected SHA-256 certificate fingerprint".into());
    }
    let mut pin = [0; 32];
    for (i, byte) in pin.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| "invalid pin")?;
    }
    let mut cfg = ClientConfig::builder()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Trust::Pinned(pin)))
        .with_no_client_auth();
    cfg.resumption = tokio_rustls::rustls::client::Resumption::disabled();
    Ok(Arc::new(cfg).into())
}

impl ServerCertVerifier for Trust {
    fn verify_server_cert(
        &self,
        leaf: &CertificateDer<'_>,
        chain: &[CertificateDer<'_>],
        name: &ServerName<'_>,
        ocsp: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, Error> {
        let pin = match self {
            Self::System => return system_verify(leaf, chain, name, ocsp),
            Self::Pinned(pin) => pin,
            // The pre-existing local node explicitly disables identity checks.
            // TLS still verifies the handshake signature with the leaf key.
            Self::LocalException => return Ok(ServerCertVerified::assertion()),
        };
        let matches = |cert: &CertificateDer<'_>| Sha256::digest(cert.as_ref())[..] == *pin;
        // Proof of possession of this exact certificate's private key is
        // checked by the TLS signature methods below.
        if matches(leaf) {
            return Ok(ServerCertVerified::assertion());
        }
        let denied = || Error::InvalidCertificate(CertificateError::UnknownIssuer);
        let index = chain.iter().position(matches).ok_or_else(denied)?;
        let mut roots = RootCertStore::empty();
        roots
            .add(chain[index].clone().into_owned())
            .map_err(|_| denied())?;
        WebPkiServerVerifier::builder(Arc::new(roots))
            .build()
            .map_err(|_| denied())?
            .verify_server_cert(leaf, &chain[..index], name, ocsp, now)
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
        crypto::verify_tls12_signature(
            msg,
            cert,
            sig,
            &crypto::ring::default_provider().signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &CertificateDer<'_>,
        sig: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, Error> {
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
