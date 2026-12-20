// The Go Hostinfo payload contains optional service, environment and
// per-platform fields. A peer's new OS-specific field must not prevent
// decoding a complete netmap. Only consume the fields used by Node.
fn host_summary<'de, D: serde::Deserializer<'de>>(deserializer:D) -> Result<HostInfo<'de>, D::Error> {
    #[derive(Default,serde::Deserialize)]
    #[serde(default)]
    struct Net {
        #[serde(rename="PreferredDERP",alias="PreferredDerp",deserialize_with="crate::util::derp_region_id")]
        preferred:Option<RegionId>,
    }
    #[derive(Default,serde::Deserialize)]
    #[serde(default)]
    struct Summary<'a> {
        #[serde(borrow,rename="OS",alias="Os")]
        os:&'a str,
        #[serde(rename="NetInfo")]
        net:Option<Net>,
    }
    let h=Option::<Summary>::deserialize(deserializer)?.unwrap_or_default();
    Ok(HostInfo{
        os:h.os,
        net_info:h.net.map(|n|crate::NetInfo{preferred_derp:n.preferred,..Default::default()}),
        ..Default::default()
    })
}
