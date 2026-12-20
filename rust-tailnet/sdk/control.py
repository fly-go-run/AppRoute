"""Control-plane metadata and explicit node key renewal on the pinned SDK."""


def apply(change, sdk, runtime, control):
    change(control, "src/node.rs", "    pub hostname: String,", """    pub hostname: String,
    /// Operating system reported by the peer.
    pub os: String,
    /// Expired according to control, even if our clock is behind.
    pub expired: bool,""")
    change(control, "src/node.rs", "            hostname: hostname.to_owned(),", """            hostname: hostname.to_owned(),
            os: value.host_info.os.to_owned(),
            expired: value.expired,""")
    map_file = "src/client/map_stream.rs"
    change(control, map_file, "pub struct StateUpdate {", """pub struct StateUpdate {
    /// Empty strings and absent fields in a delta mean unchanged.
    pub domain: String,
    /// Whether lock is advertised by the control plane.
    pub locked: Option<bool>,
    /// Explicit DNS updates replace the entire previous set.
    pub dns: Option<(bool, Vec<(String, std::net::IpAddr)>)>,""")
    change(control, map_file, "                peer_update,", """                peer_update,
                domain: map_response.domain.to_owned(),
                locked: map_response.tka_info.map(|t| !t.disabled),
                dns: map_response.dns_config.map(|d| (d.magic_dns,
                    d.extra_records.into_iter().filter_map(|record| {
                        use ts_control_serde::DnsRecord;
                        match record {
                            DnsRecord::A{name,value} => Some((name.to_owned(),value.into())),
                            DnsRecord::AAAA{name,value} => Some((name.to_owned(),value.into())),
                            _ => None,
                        }
                    }).collect())),""")
    runner = "src/control_runner.rs"
    change(runtime, runner, "    params: Params,", """    params: Params,
    network: NetworkInfo,""")
    change(runtime, runner, "            self_node: None,", """            self_node: None,
            network: NetworkInfo::default(),""")
    change(runtime, runner, "#[kameo::messages]\nimpl ControlRunner {", """/// Non-secret metadata for the embedding host.
#[derive(Clone,Default,kameo::Reply)]
pub struct NetworkInfo {
    /// Network display name from control.
    pub domain: String,
    /// Never accept a locked network without a verifier.
    pub locked: bool,
    /// Local records only.
    pub dns: Option<(bool,Vec<(String,std::net::IpAddr)>)>,
}

#[kameo::messages]
impl ControlRunner {
    /// Latest control-plane metadata, merged across incremental updates.
    #[message]
    pub fn network_info(&self) -> NetworkInfo { self.network.clone() }
""")
    change(runtime, runner, "        if let Some(node) = msg.node.as_ref() {", """        if !msg.domain.is_empty() {self.network.domain.clone_from(&msg.domain);}
        if let Some(dns)=&msg.dns { self.network.dns=Some(dns.clone()); }
        if msg.locked==Some(true) { self.network.locked=true; }
        if let Some(node) = msg.node.as_ref() {""")
    change(runtime, "src/lib.rs", "    control_runner::SelfNode,", """    control_runner::SelfNode,
    control_runner::NetworkInfoMsg,""")
    # Kameo names messages after methods. Keep the data type distinct.
    change(runtime, runner, "    pub fn network_info(&self) -> NetworkInfo", "    pub fn network_info_msg(&self) -> NetworkInfo")
    change(sdk, "src/lib.rs", "impl Device {", """impl Device {
    /// Metadata retained from authenticated map responses.
    pub async fn network_info(&self) -> Result<ts_runtime::control_runner::NetworkInfo, Error> {
        self.runtime.ask(ts_runtime::NetworkInfoMsg).await
            .map_err(ts_runtime::Error::from).map_err(Into::into)
    }
""")
    for base in (sdk, control):
        change(base, "src/config.rs", "    pub ephemeral: bool,", """    pub ephemeral: bool,
    /// Only used while renewing an expired key.
    pub previous_node: Option<ts_keys::NodePublicKey>,""")
        change(base, "src/config.rs", "            ephemeral: false,", """            ephemeral: false,
            previous_node: None,""")
    change(sdk, "src/config.rs","            ephemeral: value.ephemeral,","""            ephemeral: value.ephemeral,
            previous_node: value.previous_node,""")
    reg="src/client/register.rs"
    change(control,reg,"        node_key: node_public_key,", """        node_key: node_public_key,
        old_node_key: config.previous_node,""")
    change(control,reg, "    MachineNotAuthorized(Option<Url>),", """    MachineNotAuthorized(Option<Url>),
    /// Registration requires renewing the node key.
    #[error("node key expired")]
    KeyExpired,""")
    change(control,reg, """    if register_resp.node_key_expired && register_resp.auth_url.is_empty() {
        return Err(RegistrationError::Internal(InternalErrorKind::Http));""", """    if register_resp.node_key_expired {
        return Err(RegistrationError::KeyExpired);""")
    change(runtime,runner,"    KeyRejected,", """    KeyRejected,
    /// The previously registered key expired.
    KeyExpired,""")
    change(runtime,runner,"    AuthKeyRejected,","    AuthKeyRejected,\n    KeyExpired,")
    change(runtime,runner,"            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),","""            RegState::AuthKeyRejected => ctx.reply(AuthResponse::KeyRejected),
            RegState::KeyExpired => ctx.reply(AuthResponse::KeyExpired),""")
    change(runtime,runner,"            Err(RegistrationError::MachineNotAuthorized(None)) => {","""            Err(RegistrationError::KeyExpired) => {
                self.state.update(RegState::KeyExpired,AuthResponse::KeyExpired);
                return;
            }
            Err(RegistrationError::MachineNotAuthorized(None)) => {""")
    change(sdk,"src/error.rs","    AuthKeyRejected,", """    AuthKeyRejected,
    /// The host must renew the expired node key.
    #[error("node key expired")]
    KeyExpired,""")
    change(sdk,"src/lib.rs","            AuthResponse::KeyRejected => Err(Error::AuthKeyRejected),","""            AuthResponse::KeyRejected => Err(Error::AuthKeyRejected),
            AuthResponse::KeyExpired => Err(Error::KeyExpired),""")
    change(control,reg, "RegistrationError::MachineNotAuthorized(None) => crate::Error::Internal(",
           "RegistrationError::KeyExpired | RegistrationError::MachineNotAuthorized(None) => crate::Error::Internal(")


def wire(change, codec, control, runtime):
    from pathlib import Path
    change(codec, "src/node.rs", "/// A Tailscale device in a Tailnet.",
           Path(__file__).with_name("host_info.rs").read_text()+"\n/// A Tailscale device in a Tailnet.")
    # Go emits "Hostinfo" and "OS". PascalCase conversion alone reads
    # "HostInfo" and "Os" and silently replaces both with empty defaults.
    change(codec,"src/node.rs","    pub host_info: HostInfo<'a>,",
           """    #[serde(alias="Hostinfo",deserialize_with="host_summary")]
    pub host_info: HostInfo<'a>,""")
    change(codec,"src/netmap.rs","    pub host_info: Option<HostInfo<'a>>,",
           """    #[serde(rename="Hostinfo",alias="HostInfo")]
    pub host_info: Option<HostInfo<'a>>,""")
    change(codec,"src/host_info.rs","    pub os: &'a str,", """    #[serde(rename="OS",alias="Os")]
    pub os: &'a str,""")
    change(control,"src/lib.rs","pub mod client;", """/// Match platform names used by Go's host status.
pub const HOST_OS: &str = if cfg!(target_os="macos") {"macOS"}
    else if cfg!(target_os="ios") {"iOS"} else {std::env::consts::OS};

pub mod client;""")
    change(control,"src/client/register.rs","            ipn_version: crate::PKG_VERSION,",
           "            ipn_version: crate::PKG_VERSION,\n            os: crate::HOST_OS,")
    change(runtime,"src/control_runner.rs","        host_info.ipn_version = ts_control::PKG_VERSION;",
           "        host_info.ipn_version = ts_control::PKG_VERSION;\n        host_info.os = ts_control::HOST_OS;")
