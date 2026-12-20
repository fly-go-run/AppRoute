//! Run exactly the adapter that is injected into ts_tunnel, using
//! RustCrypto's independent implementation as a wire-format oracle.
use chacha20poly1305::{ChaCha20Poly1305 as Reference, KeyInit, aead::Aead};
use ts_packet::PacketMut;
type SessionKey = chacha20poly1305::Key;
#[derive(Clone, Copy)]
struct Nonce([u8; 12]);
impl Nonce {
    fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}
include!("../sdk/packet_cipher.rs");

#[test]
fn wire_compatibility_and_authentication() {
    let key: SessionKey = [0x5a; 32].into();
    let reference = Reference::new(&key);
    let native = ChaCha20Poly1305::new(&key);
    for (counter, len) in [
        0, 1, 15, 16, 17, 63, 64, 65, 1200, 1248, 1280, 1500, 16384, 65535,
    ]
    .into_iter()
    .enumerate()
    {
        let mut nonce = Nonce([0; 12]);
        nonce.0[4..].copy_from_slice(&(counter as u64).to_le_bytes());
        let plain = (0..len).map(|v| v as u8).collect::<Vec<_>>();
        let expected = reference
            .encrypt((&nonce.0).into(), plain.as_slice())
            .unwrap();
        let mut packet = PacketMut::from(plain.as_slice());
        native.seal(&nonce, &mut packet).unwrap();
        assert_eq!(&packet[..], expected.as_slice());
        native.open(nonce, &mut packet).unwrap();
        assert_eq!(&packet[..], plain.as_slice());
        for idx in [0, expected.len() - 1] {
            let mut damaged = expected.clone();
            damaged[idx] ^= 1;
            assert!(native.open(nonce, &mut PacketMut::from(damaged)).is_err());
        }
        assert!(
            native
                .open(nonce, &mut PacketMut::from(&expected[..expected.len() - 1]))
                .is_err()
        );
    }
}
