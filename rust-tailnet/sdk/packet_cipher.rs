use ring::aead::{Aad, LessSafeKey, UnboundKey, CHACHA20_POLY1305};

struct ChaCha20Poly1305(LessSafeKey);

impl ChaCha20Poly1305 {
    fn new(key: &SessionKey) -> Self {
        let key = UnboundKey::new(&CHACHA20_POLY1305, key.as_ref()).expect("32-byte session key");
        Self(LessSafeKey::new(key))
    }

    fn seal(&self, nonce: &Nonce, pkt: &mut PacketMut) -> Result<(), ring::error::Unspecified> {
        let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce.as_bytes())?;
        let tag = self.0.seal_in_place_separate_tag(nonce, Aad::empty(), pkt.as_mut())?;
        pkt.extend_from_slice(tag.as_ref());
        Ok(())
    }

    fn open(&self, nonce: Nonce, pkt: &mut PacketMut) -> Result<(), ring::error::Unspecified> {
        let nonce = ring::aead::Nonce::try_assume_unique_for_key(nonce.as_bytes())?;
        let len = self.0.open_in_place(nonce, Aad::empty(), pkt.as_mut())?.len();
        pkt.truncate(len);
        Ok(())
    }
}
