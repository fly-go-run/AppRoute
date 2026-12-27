// A foreign CDN answer from the system, and an independent domestic resolver.
// Only the latter gets a real UDP socket (loopback); seed the system cache.
use super::*;
use crate::platform::{Platform, Target};
use serde_json::json;

const HOST: &str = "unlisted.test";
const CN: &str = "203.0.113.7";
const OTHER: &str = "198.51.100.7";

async fn fixture(target: Target, fake: bool) -> (crate::Core, Arc<Policy>, UdpSocket) {
    let ios = target == Target::Ios;
    let mut dns = json!({"mobileDNS":ios,"desktopDNS":target==Target::Macos,"upstream":"192.0.2.53:53","splitZones":["office.test"]});
    if fake {
        dns["fakeIpRange"] = json!("198.18.0.1/16");
    }
    let config = json!({
        "version":1,"dns":dns,"builtinRules":{"platform":"apple","intranetDomains":["company.test"]},
        "strictDestinations":{"domains":["protected.test"],"cidrs":["203.0.113.17/32"]},
        "nodes":[{"type":"http","name":"proxy","server":"127.0.0.1","port":1234}],
        "ruleSets":{"geoip-cn":{"behavior":"ipcidr","payload":["203.0.113.0/24"]}},
        "rules":"DOMAIN,explicit.test,proxy\nDOMAIN,blocked.test,REJECT\nIP-CIDR,203.0.113.8/32,REJECT\nIP-CIDR,198.51.100.8/32,proxy\nRULE-SET,geoip-cn,DIRECT\nMATCH,proxy"
    });
    let core = crate::Core::start_for(&config.to_string(), Platform::for_target(target)).unwrap();
    let p = core.state.policy.read().unwrap().clone();
    let socket = tests::loopback_dns().await;
    p.dns
        .domestic_fixture
        .set(socket.local_addr().unwrap())
        .unwrap();
    let data = Resolver::a_request(HOST).unwrap();
    let bytes = answer(&data, &[OTHER]);
    p.dns.network.lock().unwrap().cache.insert(
        (String::new(), data),
        Cached {
            inserted: Instant::now(),
            ttl: 60,
            data: bytes,
        },
    );
    (core, p, socket)
}

fn answer(query: &[u8], ips: &[&str]) -> Vec<u8> {
    let q = parse(query).unwrap();
    let mut a = response(&q, RCODE::NoError);
    for ip in ips {
        a.answers.push(ResourceRecord::new(
            q.questions[0].qname.clone(),
            CLASS::IN,
            60,
            RData::A(ip.parse::<Ipv4Addr>().unwrap().into()),
        ));
    }
    encode(a).unwrap()
}

async fn serve(socket: &UdpSocket, ips: &[&str], change: Option<&Resolver>) {
    let mut buf = [0; 512];
    let (n, addr) = timeout(Duration::from_secs(2), socket.recv_from(&mut buf))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(
        parse(&buf[..n]).unwrap().questions[0].qname.to_string(),
        HOST
    );
    if let Some(dns) = change {
        dns.update_zones(vec!["test".into()]).unwrap();
    }
    socket.send_to(&answer(&buf[..n], ips), addr).await.unwrap();
}

fn first(raw: &[u8]) -> String {
    let packet = parse(raw).unwrap();
    let RData::A(a) = &packet.answers[0].rdata else {
        panic!("expected A")
    };
    Ipv4Addr::from(a.address).to_string()
}

#[tokio::test]
async fn apple_country_fallback_checks_real_dial_and_preserves_mapping() {
    for (target, fake) in [
        (Target::Macos, false),
        (Target::Macos, true),
        (Target::Ios, true),
    ] {
        let (core, p, socket) = fixture(target, fake).await;
        let original = if fake {
            first(
                &core
                    .local_dns(&Resolver::a_request(HOST).unwrap())
                    .unwrap()
                    .unwrap(),
            )
        } else {
            HOST.into()
        };
        let flow = Flow {
            in_name: if target == Target::Ios {
                "tun"
            } else {
                "native"
            },
            ..dns_flow(&original, false)
        };
        for attempt in 0..2 {
            let plan = core.state.plan(flow).unwrap();
            assert!(matches!(plan.exit, Exit::Lookup));
            let plan = if attempt == 0 {
                let (plan, ()) = tokio::join!(plan.resolve(443), serve(&socket, &[CN], None));
                plan.unwrap()
            } else {
                plan.resolve(443).await.unwrap()
            };
            assert!(matches!(plan.exit, Exit::Direct));
            assert_eq!(plan.host, CN);
            assert_eq!(
                plan.direct_addresses,
                [SocketAddr::new(CN.parse().unwrap(), 443)]
            );
            if fake {
                assert_eq!(p.dns.restore(&original).unwrap().as_deref(), Some(HOST));
            }
        }
        assert_eq!(
            socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
            ErrorKind::WouldBlock
        );
    }
}

#[cfg(unix)]
#[tokio::test]
async fn apple_real_ip_dns_checks_country_before_proxy() {
    for target in [Target::Macos, Target::Ios] {
        let (_core, p, socket) = fixture(target, false).await;
        let request = Resolver::a_request(HOST).unwrap();
        let lookup = async {
            if target == Target::Macos {
                let flow = Flow {
                    in_name: "native",
                    port: 53,
                    ..dns_flow("192.0.2.53", false)
                };
                native::Query::new(&flow, true)
                    .unwrap()
                    .answer(&p, &request)
                    .await
            } else {
                p.dns
                    .answer_with_limit(&request, false, false, 1200, Some(&p))
                    .await
            }
        };
        let (result, ()) = tokio::join!(lookup, serve(&socket, &[CN], None));
        assert_eq!(first(&result.unwrap()), CN);
    }
}

#[tokio::test]
async fn unsafe_or_stale_answers_keep_the_proxy() {
    for (addresses, change) in [
        (&[CN, OTHER][..], false),
        (&["198.18.0.11"], false),
        (&["10.0.0.1"], false),
        (&["203.0.113.8"], false),
        (&["203.0.113.17"], false),
        (&[], false),
        (&[CN], true),
    ] {
        let (core, p, socket) = fixture(Target::Macos, false).await;
        let plan = core.state.plan(dns_flow(HOST, false)).unwrap();
        let (result, ()) = tokio::join!(
            plan.resolve(443),
            serve(&socket, addresses, change.then_some(&p.dns))
        );
        let plan = result.unwrap();
        assert!(matches!(plan.exit, Exit::Proxy(_)));
        assert_eq!(plan.host, HOST);
    }
}

#[tokio::test]
async fn strict_explicit_private_and_virtual_dns_never_probe() {
    let (_core, p, socket) = fixture(Target::Macos, false).await;
    let foreign = OTHER.parse().unwrap();
    for (host, strict) in [
        ("explicit.test", false),
        ("blocked.test", false),
        ("protected.test", false),
        ("git.office.test", false),
        ("git.company.test", false),
        ("printer.local", false),
        ("device.ts.net", false),
        (HOST, true),
    ] {
        let flow = dns_flow(host, strict);
        let list = p.dns.route_addresses(&p, &flow, Some(foreign)).await;
        assert_eq!(list[0].ip(), foreign);
    }
    for ip in ["198.51.100.8", "10.0.0.2", "198.18.0.9", CN] {
        let ip = ip.parse().unwrap();
        assert_eq!(
            p.dns
                .route_addresses(&p, &dns_flow(HOST, false), Some(ip))
                .await[0]
                .ip(),
            ip
        );
    }
    p.dns
        .set_system_resolvers(vec!["198.18.0.2".parse().unwrap()], 1);
    p.dns
        .route_addresses(&p, &dns_flow(HOST, false), Some(foreign))
        .await;
    assert_eq!(
        socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
        ErrorKind::WouldBlock
    );
}

#[tokio::test]
async fn timeout_keeps_the_original_proxy_destination() {
    let (core, _p, _socket) = fixture(Target::Macos, false).await;
    let plan = core.state.plan(dns_flow(HOST, false)).unwrap();
    let plan = timeout(Duration::from_secs(2), plan.resolve(443))
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(plan.exit, Exit::Proxy(_)));
    assert_eq!(plan.host, HOST);
}

#[tokio::test]
async fn mac_udp_foreign_hint_can_fall_back_without_rewriting_the_peer() {
    let (core, _policy, socket) = fixture(Target::Macos, false).await;
    let flow = Flow {
        in_name: "native",
        port: 8443,
        udp: true,
        ..dns_flow(HOST, false)
    };
    let mut plan = core.state.plan(flow).unwrap();
    plan.use_hint(OTHER.parse().unwrap());
    // UDP keeps the application's address in the response header.
    plan.fake = true;
    let (result, ()) = tokio::join!(plan.resolve(flow.port), serve(&socket, &[CN], None));
    let plan = result.unwrap();
    assert!(matches!(plan.exit, Exit::Direct));
    assert_eq!(plan.host, CN);
    assert!(plan.app_addr.is_none());
    assert!(plan.fake);
}

#[test]
fn fallback_requires_the_resolving_direct_rule_and_client_target() {
    for (target, set, rule) in [
        (Target::Macos, "", "RULE-SET,geoip-cn,DIRECT"),
        (
            Target::Ios,
            "geoip-cn",
            "RULE-SET,geoip-cn,DIRECT,no-resolve",
        ),
        (Target::Ios, "geoip-cn", "RULE-SET,geoip-cn,proxy"),
        (
            Target::Android,
            "geoip-cn",
            "RULE-SET,geoip-cn,DIRECT,no-resolve",
        ),
        (Target::Router, "geoip-cn", "RULE-SET,geoip-cn,DIRECT"),
    ] {
        let config = json!({
            "version":1,"dns":{"countrySet":set},
            "nodes":[{"type":"http","name":"proxy","server":"127.0.0.1","port":1234}],
            "ruleSets":{"geoip-cn":{"behavior":"ipcidr","payload":["203.0.113.0/24"]}},
            "rules":format!("{rule}\nMATCH,proxy")
        });
        let p = Policy::compile_for(&config.to_string(), Platform::for_target(target)).unwrap();
        assert!(!p.country_match(&dns_flow(HOST, false), Some(OTHER.parse().unwrap())));
    }
}

#[tokio::test]
async fn android_stock_and_legacy_fake_ip_follow_live_private_dns() {
    use crate::builtin::{ANDROID_DEFAULT_RULES, ANDROID_OLD_RULES};
    for rules in [ANDROID_DEFAULT_RULES, ANDROID_OLD_RULES] {
        let config = json!({
            "version":1,"builtinRules":{"platform":"android"},
            "dns":{"tunServers":["10.0.0.2"],"fakeIpRange":"198.18.0.1/16","filterAAAA":true},
            "nodes":[{"type":"http","name":"节点选择","server":"127.0.0.1","port":1234}],
            "ruleSets":{"geosite-cn":{"behavior":"domain","payload":["other.cn"]},
                "geoip-cn":{"behavior":"ipcidr","payload":["203.0.113.0/24"]}},
            "rules":rules
        });
        let core =
            crate::Core::start_for(&config.to_string(), Platform::for_target(Target::Android))
                .unwrap();
        let p = core.state.policy.read().unwrap().clone();
        let socket = tests::loopback_dns().await;
        p.dns
            .domestic_fixture
            .set(socket.local_addr().unwrap())
            .unwrap();
        let request = Resolver::a_request(HOST).unwrap();
        let original = first(&core.local_dns(&request).unwrap().unwrap());
        let flow = dns_flow(&original, false);
        for active in [false, true, false] {
            let upstream = if active {
                vec!["192.0.2.53:53".to_string()]
            } else {
                vec![]
            };
            p.dns.update_upstreams(upstream).unwrap();
            let plan = core.state.plan(flow).unwrap();
            if active {
                let bytes = answer(&request, &[OTHER]);
                p.dns.network.lock().unwrap().cache.insert(
                    (String::new(), request.clone()),
                    Cached {
                        inserted: Instant::now(),
                        ttl: 60,
                        data: bytes,
                    },
                );
                let (plan, ()) = tokio::join!(plan.resolve(443), serve(&socket, &[CN], None));
                let plan = plan.unwrap();
                assert!(matches!(plan.exit, Exit::Direct));
                assert_eq!(plan.host, CN);
            } else {
                let plan = plan.resolve(443).await.unwrap();
                assert!(matches!(plan.exit, Exit::Proxy(_)));
                assert_eq!(plan.host, HOST);
                assert_eq!(
                    socket.try_recv_from(&mut [0; 512]).unwrap_err().kind(),
                    ErrorKind::WouldBlock
                );
            }
            assert_eq!(p.dns.restore(&original).unwrap().as_deref(), Some(HOST));
        }
    }
}
