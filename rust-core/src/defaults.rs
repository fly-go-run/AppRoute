//! Compiled factory data shared by the document store, runtime and gateway.
//! Only new documents use presets. Existing profiles keep their own providers.
include!("generated_defaults.rs");

pub(crate) struct Preset {
    pub rules: &'static str,
    providers: &'static [(&'static str, &'static str, &'static str)],
}

impl Preset {
    pub fn sets(&self) -> Vec<serde_json::Value> {
        self.providers.iter().map(|(name, url, behavior)| serde_json::json!({
            "name":name, "url":url, "behavior":behavior, "format":"text", "interval":RULE_INTERVAL
        })).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn presets_use_bundled_providers_and_a_resolving_tail() {
        let manifest = include_str!("../../TransparentProxy/RuleSets/manifest.txt");
        for preset in [COMPACT, GATEWAY] {
            assert!(preset
                .rules
                .ends_with(&format!("RULE-SET,{COUNTRY_SET},DIRECT\n{MATCH_GLOBAL}")));
            let sets = preset.sets();
            let mut refs = preset
                .rules
                .lines()
                .filter_map(|s| s.strip_prefix("RULE-SET,"));
            for set in sets {
                let name = set["name"].as_str().unwrap();
                assert_eq!(refs.next().unwrap().split(',').next(), Some(name));
                let row = format!("{name}.txt {}", set["url"].as_str().unwrap());
                assert!(manifest.lines().any(|line| line == row));
            }
            assert_eq!(refs.next(), None);
        }
        assert!(FAKE_IP_RANGE.parse::<ipnet::Ipv4Net>().is_ok());
        for addr in GATEWAY_DNS.iter().chain(&DOMESTIC) {
            assert_ne!(addr.port(), 0);
            assert!(!addr.ip().is_loopback() && !addr.ip().is_unspecified());
        }
    }
}
