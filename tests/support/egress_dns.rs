//! Only the selected egress can resolve these names to their loopback origins.

use super::*;
use serde_json::{Value, json};

const FIRST: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 3);
const SECOND: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 4);
const ROUTE_ONLY: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 5);

#[test]
fn direct_uses_line_dns() {
    check_egress("direct", false);
}

#[test]
fn nxr_uses_landing_dns() {
    check_egress("nxr", false);
}

#[test]
fn handoff_uses_landing_dns() {
    check_egress("handoff", false);
}

#[test]
fn handoff_routes_by_line_ip_but_dials_the_landing_answer() {
    check_egress("handoff", true);
}

fn start_node(root: &Path, ip: Ipv4Addr, config: Value) -> KillOnDrop {
    let role = config["role"].as_str().unwrap();
    let port = u16::try_from(config["listeners"][0]["port"].as_u64().unwrap()).unwrap();
    let path = root.join(format!("{role}.json"));
    write(&path, &config.to_string());
    let mut cmd = Command::new(bin());
    cmd.args(["run", "-c"]).arg(path);
    let child = spawn_logged(role, cmd, &root.join(format!("{role}.log")));
    wait_tcp(ip, port, Duration::from_secs(20));
    child
}

fn check_egress(protocol: &str, route_by_ip: bool) {
    let root = std::env::temp_dir().join(format!("rr-{protocol}-dns-{}", free_port()));
    let _guard = DirGuard(root.clone());
    let (cover_port, _cover) = start_openssl_cover(&root);
    let (private, public) = generate_x25519();
    let user = generate("uuid");
    let short = generate("short-id");
    let entry_port = free_port();
    let socks_port = free_port();

    let egress_dns = spawn_dns_stub(&[
        ("tcp.test", LINE_IP),
        ("first.test", FIRST),
        ("second.test", SECOND),
    ]);
    let routing_dns = spawn_dns_stub(if route_by_ip {
        &[
            ("tcp.test", ROUTE_ONLY),
            ("first.test", ROUTE_ONLY),
            ("second.test", ROUTE_ONLY),
            ("missing.test", ROUTE_ONLY),
        ]
    } else {
        &[]
    });
    let dns = |stub: &DnsStub| json!({"servers": [format!("{LINE_IP}:{}", stub.port)]});
    let mut entry = json!({
        "role": "entry",
        "listeners": [{"ipv4": LINE_IP, "port": entry_port}],
        "reality": {
            "cover": format!("{LINE_IP}:{cover_port}"), "privateKey": private,
            "serverNames": ["localhost"], "coverOptimization": {"enabled": false}
        },
        "users": [{"id": user, "shortIds": [short]}],
        "dns": dns(&egress_dns),
        "routing": {"default": "direct"}
    });
    let _landing = if protocol == "direct" {
        None
    } else {
        let port = free_port();
        let psk = generate("psk");
        let mut landing = json!({
            "role": "landing",
            "listeners": [{"ip": "ipv4Only", "ipv4": LANDING_IP, "port": port}],
            "landing": {"protocol": protocol, "psk": psk},
            "dns": dns(&egress_dns)
        });
        entry["dns"] = dns(&routing_dns);
        entry["outbounds"] = json!({"remote": {
            "type": protocol, "address": LANDING_IP, "port": port, "psk": psk, "warmTcp": false
        }});
        if protocol == "handoff" {
            let (secret, key) = generate_x25519();
            landing["landing"]["privateKey"] = json!(secret);
            entry["outbounds"]["remote"]["landingPublicKey"] = json!(key);
        }
        entry["routing"] = if route_by_ip {
            json!({"strategy": "resolveOnDemand", "default": "block", "rules": [
                {"name": "select-remote", "ip": [ROUTE_ONLY], "outbound": "remote"}
            ]})
        } else {
            json!({"default": "remote"})
        };
        Some(start_node(&root, LANDING_IP, landing))
    };
    let _entry = start_node(&root, LINE_IP, entry);
    let _client = start_node(
        &root,
        LINE_IP,
        json!({
            "role": "client",
            "listeners": [{"ipv4": LINE_IP, "port": socks_port}],
            "lines": [{
                "address": LINE_IP, "port": entry_port, "id": user, "shortId": short,
                "publicKey": public, "serverName": "localhost"
            }]
        }),
    );

    socks_tcp::assert_echo_at(socks_port, Some("tcp.test"));
    check_udp(
        socks_port,
        if protocol == "direct" {
            LINE_IP
        } else {
            LANDING_IP
        },
    );

    let routed = routing_dns.queries.lock().unwrap();
    let resolved = egress_dns.queries.lock().unwrap();
    for host in ["tcp.test", "first.test", "second.test", "missing.test"] {
        assert!(
            resolved.iter().any(|q| q == host),
            "egress never queried {host}: {resolved:?}"
        );
        assert_eq!(
            routed.iter().any(|q| q == host),
            route_by_ip,
            "unexpected routing DNS for {host}: {routed:?}"
        );
    }
}

fn check_udp(socks_port: u16, egress: Ipv4Addr) {
    // Keep the port unchanged so a rewrite must follow the new name alone.
    let port = free_port();
    let first = spawn_udp_echo_on((FIRST, port).into());
    let second = spawn_udp_echo_on((SECOND, port).into());
    let decoy = spawn_udp_echo_on((ROUTE_ONLY, port).into());
    let assoc = SocksUdp::associate(socks_port);
    // A repeated name emits Keep without a destination. Use a payload that
    // also crosses the Handoff channel's fragmentation threshold.
    for (host, address, payload) in [
        ("first.test", FIRST, b"new".as_slice()),
        ("first.test", FIRST, &[0xab; 4096]),
        ("second.test", SECOND, b"rewrite"),
    ] {
        assert_eq!(
            assoc.exchange_any_family(&Target::Domain(host, port), payload, Duration::from_secs(5)),
            Some((IpAddr::V4(address), payload.to_vec())),
            "UDP response for {host}"
        );
    }
    // Neither the NXDOMAIN rewrite nor the following Keep may reach the
    // previous destination or the address learned for routing.
    for payload in [b"failed rewrite".as_slice(), b"keep"] {
        assert!(
            assoc
                .exchange(
                    &Target::Domain("missing.test", port),
                    payload,
                    Duration::from_millis(600)
                )
                .is_none()
        );
    }
    for (echo, count) in [(&first, 2), (&second, 1), (&decoy, 0)] {
        let peers = echo.peers.lock().unwrap();
        assert_eq!(peers.len(), count);
        assert!(peers.iter().all(|peer| peer.ip() == egress));
    }
}
