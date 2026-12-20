//! Verify Tailnet Lock before the SDK publishes a map to any consumer.
//! The first signed checkpoint is trusted on first use, like the upstream
//! bootstrap RPC. Existing pins can only advance along signed descendants.
use base64::{Engine, engine::general_purpose::STANDARD as B64};
use ed25519_dalek::SigningKey;
use http_body_util::{BodyExt, Limited};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, HashMap, HashSet},
    path::{Path, PathBuf},
    sync::Arc,
    time::Duration,
};
use tailscale::keys::{NetworkLockPublicKey, NodePublicKey};
use tokio::sync::Mutex;
use ts_control::{MapGuard, Node, PeerUpdate, StateUpdate, client::HttpConn};
use ts_http_util::Client;
use ts_tka::{Aum, AumHash, Authority, SigKind, VerifiedAumChain};

#[derive(Serialize, Deserialize, Clone, Default, PartialEq)]
pub struct PinState {
    chain: Vec<String>,
    signature: String,
}

fn decode(s: &str) -> Option<Aum> {
    let bytes = B64.decode(s).ok()?;
    let aum = Aum::from_cbor(&bytes).ok()?;
    (aum.serialize() == bytes).then_some(aum)
}
fn replay(pin: &PinState) -> Option<Authority> {
    if pin.chain.len() > 1024 {
        return None;
    }
    let updates = pin
        .chain
        .iter()
        .map(|s| decode(s))
        .collect::<Option<Vec<_>>>()?;
    Some(Authority::from_verified_chain(
        VerifiedAumChain::verify(&updates).ok()?,
    ))
}
fn raw(key: NodePublicKey) -> [u8; 32] {
    key.to_x25519_dalek().to_bytes()
}

struct State {
    pin: Option<PinState>,
    authority: Option<Authority>,
    me: Option<Node>,
    peers: BTreeMap<i64, Node>,
    initial: bool,
}
struct Guard {
    state: Mutex<State>,
    home: PathBuf,
    url: String,
    key: NodePublicKey,
}
pub fn attach(
    cfg: &mut tailscale::Config,
    home: &Path,
    signing: SigningKey,
    pin: Option<PinState>,
) -> Option<()> {
    let key = cfg.key_state.node_key.import().public;
    cfg.lock_key = Some(NetworkLockPublicKey::from_bytes(
        signing.verifying_key().to_bytes(),
    ));
    let authority = match &pin {
        Some(state) if !state.chain.is_empty() => Some(replay(state)?),
        _ => None,
    };
    if let (Some(old), Some(pin), Some(auth)) = (cfg.previous_node, &pin, &authority) {
        let sig = B64.decode(&pin.signature).ok()?;
        // A crash after saving the new signature but before confirming
        // the pending identity must not require another key rotation.
        let renewed = if auth.node_key_authorized(&raw(key), &sig).is_ok() {
            sig
        } else {
            auth.node_key_authorized(&raw(old), &sig).ok()?;
            ts_tka::resign_nks(&signing, &raw(key), &sig).ok()?
        };
        if auth.node_key_authorized(&raw(key), &renewed).is_ok() {
            cfg.node_signature = Some(B64.encode(renewed));
        }
    }
    cfg.map_guard = Some(Arc::new(Guard {
        state: Mutex::new(State {
            pin,
            authority,
            me: None,
            peers: Default::default(),
            initial: true,
        }),
        home: home.to_owned(),
        url: cfg
            .control_server_url
            .join("machine/tka/")
            .ok()?
            .to_string(),
        key,
    }));
    Some(())
}

impl MapGuard for Guard {
    fn check<'a>(
        &'a self,
        conn: &'a HttpConn,
        update: &'a mut StateUpdate,
    ) -> std::pin::Pin<Box<dyn Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            matches!(
                tokio::time::timeout(Duration::from_secs(8), self.filter(conn, update)).await,
                Ok(Some(()))
            )
        })
    }
}
impl Guard {
    async fn rpc(&self, conn: &HttpConn, action: &str, head: &str) -> Option<Value> {
        // testcontrol checks its exact Go protocol version. Real requests
        // must advertise only the SDK's implemented capability version.
        let version = if cfg!(feature = "lab") { 148 } else { 130 };
        let body = json!({"Version":version,"NodeKey":self.key,"Head":head,"Ancestors":[]});
        let req = http::Request::get(format!("{}{action}", self.url))
            .header("content-type", "application/json")
            .body(bytes::Bytes::from(serde_json::to_vec(&body).ok()?).into())
            .ok()?;
        let resp = conn.send(req).await.ok()?;
        if !resp.status().is_success() {
            return None;
        }
        let bytes = Limited::new(resp.into_body(), 1024 * 1024)
            .collect()
            .await
            .ok()?
            .to_bytes();
        serde_json::from_slice(&bytes).ok()
    }

    async fn sync(&self, conn: &HttpConn, state: &mut State, head: &str) -> Option<()> {
        let target = AumHash::from_base32(head)?;
        if state.authority.as_ref().is_some_and(|a| a.head() == target) {
            return Some(());
        }
        let mut pin = state.pin.clone().unwrap_or_default();
        if pin.chain.is_empty() {
            let genesis = self.rpc(conn, "bootstrap", "").await?;
            pin.chain.push(genesis["GenesisAUM"].as_str()?.to_owned());
        }
        let mut auth = replay(&pin)?;
        if auth.head() != target {
            let offer = self
                .rpc(conn, "sync/offer", &auth.head().to_base32())
                .await?;
            if offer["Head"].as_str()? != head {
                return None;
            }
            let missing = offer["MissingAUMs"].as_array()?;
            if missing.len() + pin.chain.len() > 1024 {
                return None;
            }
            for part in missing {
                pin.chain.push(part.as_str()?.to_owned());
            }
            auth = replay(&pin)?;
            if auth.head() != target {
                return None;
            }
        }
        // Persist before admitting peers, including while awaiting a self signature.
        crate::config::save_lock(&self.home, &pin)?;
        state.pin = Some(pin);
        state.authority = Some(auth);
        Some(())
    }
    async fn filter(&self, conn: &HttpConn, m: &mut StateUpdate) -> Option<()> {
        let mut state = self.state.lock().await;
        let initial = std::mem::take(&mut state.initial);
        if m.node.as_ref().is_some_and(|n| n.node_key != self.key) {
            return None;
        }
        if state.pin.is_none() && m.locked != Some(true) {
            if m.node
                .as_ref()
                .is_some_and(|n| n.tailnet_lock_key_signature.is_some())
                || signed(&m.peer_update)
            {
                return None;
            }
            return Some(());
        }
        // Never trust a remote disable flag or missing lock on reconnect.
        if m.locked == Some(false) || (initial && m.locked != Some(true)) {
            return None;
        }
        if m.locked == Some(true) {
            if state.pin.is_none() {
                let pin = PinState::default();
                crate::config::save_lock(&self.home, &pin)?;
                state.pin = Some(pin);
            }
            self.sync(conn, &mut state, m.lock_head.as_deref()?).await?;
        }
        if let Some(me) = m.node.as_ref() {
            state.me = Some(me.clone());
        }
        if m.node.is_none() && m.peer_update.is_none() && m.locked.is_none() {
            return Some(());
        }
        let me = state.me.as_ref()?;
        let sig = me.tailnet_lock_key_signature.as_ref()?;
        let bytes = B64.decode(sig).ok()?;
        let auth = state.authority.as_ref()?;
        auth.node_key_authorized(&raw(self.key), &bytes).ok()?;
        let signature = B64.encode(bytes);
        if state.pin.as_ref()?.signature != signature {
            let pin = state.pin.as_mut()?;
            pin.signature = signature;
            crate::config::save_lock(&self.home, pin)?;
        }
        if let Some(node) = m.node.as_mut() {
            node.tailnet_lock_key_signature = None;
        }
        match m.peer_update.take() {
            Some(PeerUpdate::Full(peers)) => {
                state.peers = peers.into_iter().map(|n| (n.id, n)).collect();
            }
            Some(PeerUpdate::Delta {
                remove,
                upsert,
                patch,
            }) => {
                for id in remove {
                    state.peers.remove(&id);
                }
                for peer in upsert {
                    state.peers.insert(peer.id, peer);
                }
                for part in patch {
                    if let Some(peer) = state.peers.get_mut(&part.id) {
                        peer.apply_update(&part);
                    }
                }
            }
            None => {}
        }
        let verified = verified_peers(
            state.authority.as_ref()?,
            state.me.as_ref()?,
            state.peers.values(),
        )?;
        m.peer_update = Some(PeerUpdate::Full(verified));
        Some(())
    }
}

fn signed(peers: &Option<PeerUpdate>) -> bool {
    let has = |p: &Node| p.tailnet_lock_key_signature.is_some();
    match peers {
        Some(PeerUpdate::Full(peers)) => peers.iter().any(has),
        Some(PeerUpdate::Delta { upsert, patch, .. }) => {
            upsert.iter().any(has) || patch.iter().any(|p| p.tailnet_lock_key_signature.is_some())
        }
        None => false,
    }
}

fn verified_peers<'a>(
    auth: &Authority,
    me: &'a Node,
    peers: impl Iterator<Item = &'a Node>,
) -> Option<Vec<Node>> {
    let mut obsolete = HashSet::new();
    let mut rotations = HashMap::<Vec<u8>, Vec<[u8; 32]>>::new();
    let mut valid = Vec::new();
    for n in std::iter::once(me).chain(peers) {
        let Some(sig) = n
            .tailnet_lock_key_signature
            .as_ref()
            .and_then(|s| B64.decode(s).ok())
        else {
            continue;
        };
        let key = raw(n.node_key);
        let Ok(details) = auth.node_key_authorized_with_details(&key, &sig) else {
            continue;
        };
        if let Some(d) = details {
            for prev in d.prev_node_keys {
                let k: &[u8] = if prev.len() == 34 {
                    prev.strip_prefix(b"np")?
                } else {
                    &prev
                };
                obsolete.insert(<[u8; 32]>::try_from(k).ok()?);
            }
            if d.initial_sig_kind == SigKind::Direct && !d.initial_wrapping_pubkey.is_empty() {
                rotations
                    .entry(d.initial_wrapping_pubkey)
                    .or_default()
                    .push(key);
            }
        }
        if n.id != me.id && n.node_key != me.node_key {
            let mut peer = n.clone();
            peer.tailnet_lock_key_signature = None;
            valid.push(peer);
        }
    }
    for keys in rotations.values() {
        if keys.iter().filter(|k| !obsolete.contains(*k)).count() > 1 {
            obsolete.extend(keys.iter().copied());
        }
    }
    if obsolete.contains(&raw(me.node_key)) {
        return None;
    }
    valid.retain(|n| !obsolete.contains(&raw(n.node_key)));
    Some(valid)
}

#[cfg(test)]
mod tests {
    use super::*;
    use ts_tka::{AumKey, KeyKind, NodeKeySignature};

    #[test]
    fn signed_rotation_persists_across_restart_and_rejects_untrusted_chain() {
        let admin = SigningKey::generate(&mut rand_core::OsRng);
        let signing = SigningKey::generate(&mut rand_core::OsRng);
        let mut genesis = Aum::new_genesis_checkpoint(
            vec![AumKey {
                kind: KeyKind::Ed25519,
                votes: 1,
                public: admin.verifying_key().to_bytes().to_vec(),
                meta: vec![],
            }],
            vec![vec![7; 32]],
        )
        .unwrap();
        let mut cfg = tailscale::Config::default();
        let new = cfg.key_state.node_key.import().public;
        let old = NodePublicKey::random();
        cfg.previous_node = Some(old);
        let sig = NodeKeySignature::sign_rotation(&raw(old), &admin, &signing);
        let mut pin = PinState {
            chain: vec![B64.encode(genesis.serialize())],
            signature: B64.encode(sig.serialize()),
        };
        assert!(replay(&pin).is_none());
        genesis.sign(&admin);
        pin.chain[0] = B64.encode(genesis.serialize());
        let auth = replay(&pin).unwrap();
        let home = std::env::temp_dir();
        attach(&mut cfg, &home, signing.clone(), Some(pin.clone())).unwrap();
        let renewed = cfg.node_signature.take().unwrap();
        let raw_sig = B64.decode(&renewed).unwrap();
        let chain = auth
            .node_key_authorized_with_details(&raw(new), &raw_sig)
            .unwrap()
            .unwrap();
        assert!(chain.prev_node_keys.iter().any(|k| k.ends_with(&raw(old))));
        assert!(auth.node_key_authorized(&raw(old), &raw_sig).is_err());
        pin.signature = renewed.clone();
        attach(&mut cfg, &home, signing.clone(), Some(pin.clone())).unwrap();
        assert_eq!(cfg.node_signature, Some(renewed));
        let mut other = genesis.clone();
        other.signatures.clear();
        other.sign(&signing);
        pin.chain.push(B64.encode(other.serialize()));
        assert!(replay(&pin).is_none());
    }
}
