//! RR2 (docs/specs/RR2-router-seams.md): what a gateway host (the router
//! daemon, `src/router/`) plugs into the shared core. The core defines and
//! calls these seams; it never names a router type.
use crate::{
    engine::State,
    policy::{Flow, Policy},
};
use futures_util::future::BoxFuture;
use serde_json::Value;
use std::{
    any::Any,
    net::{IpAddr, SocketAddr},
    sync::Arc,
};

/// A controller reply: a status and its JSON body, or an error status.
pub(crate) type Response = Result<(u16, Value), u16>;

/// How a gateway's LAN clients enter a compiled policy (`Policy::inbound`):
/// device identity and what goes direct before the rules. Set by the
/// gateway on each policy it compiles, which finds its own type again
/// through `Any`.
pub(crate) trait Inbound: Any + Send + Sync {
    /// The flow as its device: a name for rules and records, and strict.
    /// Called only for gateway flows, with their source (`Policy::identify`).
    fn identity<'a>(&'a self, f: Flow<'a>, source: SocketAddr) -> Flow<'a>;
    /// Why a non-strict gateway flow goes direct before the rules, if it
    /// does (`Policy::gateway_direct`); `address` is the destination's
    /// looked-up address, when the flow names a host.
    fn direct(&self, p: &Policy, f: &Flow<'_>, address: Option<IpAddr>) -> Option<&'static str>;
    /// A route preview (`POST /preview`) as the gateway's Web UI shows it.
    fn present_preview(&self, f: &Flow<'_>, result: Value) -> Value;
}

/// The gateway instance behind the controller (`State::gateway`): its Web
/// UI and the routes it adds or answers itself. The gateway finds its own
/// type again through `Any`.
pub(crate) trait Controller: Any + Send + Sync {
    /// The path prefix the controller strips before routing ("" for none).
    fn base(&self) -> &str;
    /// The Web UI page.
    fn page(&self) -> &'static str;
    /// Whether `method` `path` is the Web UI, served without the secret.
    fn public(&self, method: &str, path: &str) -> bool;
    /// A route the gateway answers, or `None` for the core's own.
    fn route<'a>(
        &'a self,
        state: &'a Arc<State>,
        p: &'a Policy,
        method: &'a str,
        parts: &'a [&'a str],
        body: &'a [u8],
    ) -> Option<BoxFuture<'a, Response>>;
}
