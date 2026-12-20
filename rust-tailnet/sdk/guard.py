"""Validate control updates before publishing them to any network actor."""


def apply(change, sdk, runtime, control):
    change(control, "src/lib.rs", "extern crate alloc;", """extern crate alloc;

/// Runs before any data-plane actor can observe a map. False suspends the session.
pub trait MapGuard: Send + Sync {
    /// Authenticate and filter an update over the existing Noise channel.
    fn check<'a>(&'a self, conn: &'a client::HttpConn, update: &'a mut StateUpdate)
        -> core::pin::Pin<Box<dyn core::future::Future<Output=bool> + Send + 'a>>;
}
""")
    for base, prefix in [(sdk, "ts_control::"), (control, "crate::")]:
        skip = '    #[serde(skip)]\n' if base == control else ''
        fields = [('map_guard', f'std::sync::Arc<dyn {prefix}MapGuard>'),
                  ('lock_key', 'ts_keys::NetworkLockPublicKey'),
                  ('node_signature', 'String')]
        for field, ty in fields:
            change(base, "src/config.rs", "    pub ephemeral: bool,",
                   f"    pub ephemeral: bool,\n    /// AppRoute Tailnet Lock integration.\n{skip}    pub {field}: Option<{ty}>,")
            change(base, "src/config.rs", "            ephemeral: false,",
                   f"            ephemeral: false,\n            {field}: None,")
            if base == sdk:
                change(base, "src/config.rs", "            ephemeral: value.ephemeral,",
                       f"            ephemeral: value.ephemeral,\n            {field}: value.{field}.clone(),")
    change(control, "src/client/register.rs", "        nl_key: Some(network_lock_public_key),",
           """        nl_key: Some(config.lock_key.unwrap_or(network_lock_public_key)),
        node_key_signature: config.node_signature.as_deref(),""")
    file = "src/client/map_stream.rs"
    change(control, file, "    pub locked: Option<bool>,", """    pub locked: Option<bool>,
    /// The claimed authority head must match the verified chain.
    pub lock_head: Option<String>,
    /// Suffix routes, including explicitly local zones.
    pub routes: Option<Vec<(String,Vec<std::net::SocketAddr>,bool)>>,""")
    change(control, file, "                locked: map_response.tka_info.map(|t| !t.disabled),",
           """                lock_head: map_response.tka_info.as_ref().map(|t| t.head.to_owned()),
                locked: map_response.tka_info.map(|t| !t.disabled),
                routes: map_response.dns_config.as_ref().map(|d| d.routes.iter().map(|(name, list)| {
                    let servers = list.as_deref().unwrap_or_default();
                    (name.to_string(), servers.iter().flatten().filter_map(|r| {
                        if let ts_control_serde::DnsResolverAddr::Plaintext(addr)=r.addr {Some(addr)} else {None}
                    }).collect(),servers.is_empty())
                }).collect()),""")
    file = "src/control_runner.rs"
    change(runtime, file, "    pub locked: bool,", """    pub locked: bool,
    /// Never route after guard failure.
    pub denied: bool,
    /// Current DNS routes.
    pub routes: Vec<(String,Vec<std::net::SocketAddr>,bool)>,""")
    change(runtime, file, "        if let RegState::Registered(conn) = &self.state {\n            let _ = handle_ping",
           """        if self.network.denied { return; }
        let mut msg = msg;
        if let Some(guard) = self.params.config.map_guard.clone() {
            let RegState::Registered(conn) = &self.state else { return };
            let Some(update) = Arc::get_mut(&mut msg) else { self.network.denied=true; return };
            if !guard.check(conn, update).await {
                self.network.denied=true;
                update.peer_update=Some(ts_control::PeerUpdate::Full(Vec::new()));
                update.node=None;
                let _=self.params.env.publish(msg).await;
                return;
            }
        }
        if let Some(routes)=&msg.routes { self.network.routes.clone_from(routes); }
        if let RegState::Registered(conn) = &self.state {
            let _ = handle_ping""")
