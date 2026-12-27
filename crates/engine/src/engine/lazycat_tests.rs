use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;

use concord_common::{Address, CoreEvent, CoreOptions, EventSink, Initiator};
use concord_platform::NativePlatform;
use concord_tunnel::LAZYCAT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};

use super::*;
use crate::lazycat::LazycatPatch;

struct NoEvents;

impl EventSink for NoEvents {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: CoreEvent) {}
}

#[expect(clippy::disallowed_methods, reason = "loopback test UDP server")]
async fn spawn_mock_dns(answer: Ipv4Addr) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let addr = sock.local_addr().unwrap();
    let handle = tokio::spawn(async move {
        let mut buf = [0u8; 512];
        while let Ok((n, peer)) = sock.recv_from(&mut buf).await {
            if n < 12 {
                continue;
            }
            let mut pos = 12;
            while pos < n && buf[pos] != 0 {
                pos += 1 + usize::from(buf[pos]);
            }
            if pos + 5 > n {
                continue;
            }
            let qend = pos + 5;
            let mut resp = Vec::with_capacity(qend + 16);
            resp.extend_from_slice(&buf[0..2]);
            resp.extend_from_slice(&[0x85, 0x80, 0x00, 0x01, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00]);
            resp.extend_from_slice(&buf[12..qend]);
            resp.extend_from_slice(&[0xc0, 0x0c, 0x00, 0x01, 0x00, 0x01]);
            resp.extend_from_slice(&60u32.to_be_bytes());
            resp.extend_from_slice(&[0x00, 0x04]);
            resp.extend_from_slice(&answer.octets());
            let _ = sock.send_to(&resp, peer).await;
        }
    });
    (addr, handle)
}

fn encode_a_query(host: &str) -> Vec<u8> {
    let mut out = vec![
        0x12, 0x34, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    for label in host.trim_end_matches('.').split('.') {
        out.push(u8::try_from(label.len()).unwrap());
        out.extend_from_slice(label.as_bytes());
    }
    out.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    out
}

fn decode_first_a(packet: &[u8]) -> Option<IpAddr> {
    if packet.len() < 12 || u16::from_be_bytes([packet[6], packet[7]]) == 0 {
        return None;
    }
    let mut pos = 12;
    while pos < packet.len() && packet[pos] != 0 {
        pos += 1 + usize::from(packet[pos]);
    }
    pos += 5;
    if pos >= packet.len() {
        return None;
    }
    if packet[pos] & 0xc0 == 0xc0 {
        pos += 2;
    } else {
        while pos < packet.len() && packet[pos] != 0 {
            pos += 1 + usize::from(packet[pos]);
        }
        pos += 1;
    }
    if pos + 14 > packet.len() {
        return None;
    }
    let rtype = u16::from_be_bytes([packet[pos], packet[pos + 1]]);
    let rdlen = usize::from(u16::from_be_bytes([packet[pos + 8], packet[pos + 9]]));
    if rtype != 1 || rdlen != 4 {
        return None;
    }
    let r = &packet[pos + 10..pos + 14];
    Some(IpAddr::V4(Ipv4Addr::new(r[0], r[1], r[2], r[3])))
}

async fn ask_a(resolver: &concord_dns::Resolver, host: &str) -> IpAddr {
    let reply = resolver
        .handle_query_udp(&encode_a_query(host), Initiator::App)
        .await
        .unwrap();
    decode_first_a(&reply).unwrap()
}

async fn setup_engine(home: &std::path::Path, yaml: &str) -> Arc<Engine> {
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NoEvents),
        host: crate::HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    engine.init_async(home.to_str().unwrap(), 0).await.unwrap();
    let config_path = home.join("config.yaml");
    std::fs::write(&config_path, yaml).unwrap();
    engine
        .setup(SetupRequest {
            source: ProfileSource::Whole {
                path: config_path.to_string_lossy().into(),
            },
            selected: BTreeMap::new(),
            options: CoreOptions::default(),
        })
        .await
        .unwrap();
    engine
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_and_hot_patch_update_lazycat_without_reloading_runtime() {
    let home = tempfile::tempdir().unwrap();
    let engine = setup_engine(
        home.path(),
        concat!(
            "mixed-port: 0\n",
            "lazycat:\n",
            "  enable: true\n",
            "  proxy-addr: 127.0.0.1:12345\n",
            "  username: u1\n",
            "  password: p1\n",
            "  domains:\n",
            "    - heiyu.space\n",
            "  bypass-executable: /opt/lzc\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ),
    )
    .await;

    let rt_before = engine.shared.tunnel.runtime().unwrap();
    assert!(
        rt_before
            .outbounds
            .views()
            .proxies
            .iter()
            .all(|(name, _)| name.as_ref() != LAZYCAT)
    );
    {
        let lc = rt_before.lazycat();
        assert!(lc.enabled);
        assert_eq!(lc.proxy_addr, Some("127.0.0.1:12345".parse().unwrap()));
        assert_eq!(lc.match_domain("heiyu.space"), Some("heiyu.space".into()));
        assert_eq!(lc.match_domain("a.heiyu.space"), None);
        assert!(lc.outbound.is_some());
        assert!(lc.direct.is_some());
    }

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            let mut b = [0u8; 1];
            sock.read_exact(&mut b).await.unwrap();
            head.push(b[0]);
        }
        sock.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
            .await
            .unwrap();
        sock.write_all(b"ok").await.unwrap();
        String::from_utf8(head).unwrap()
    });

    engine
        .update(
            GeneralPatch {
                lazycat: Some(Box::new(LazycatPatch {
                    proxy_addr: Some(format!("127.0.0.1:{proxy_port}")),
                    domains: Some(vec!["*.heiyu.space".into()]),
                    cidrs: Some(vec!["10.10.0.0/16".into(), "192.168.1.5".into()]),
                    ..LazycatPatch::default()
                })),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
        .unwrap();

    let rt_after = engine.shared.tunnel.runtime().unwrap();
    assert!(
        Arc::ptr_eq(&rt_before, &rt_after),
        "lazycat patch must update runtime in place without reloading profile"
    );
    {
        let lc = rt_after.lazycat();
        assert!(lc.enabled);
        assert_eq!(lc.match_domain("heiyu.space"), None);
        assert_eq!(
            lc.match_domain("box.heiyu.space"),
            Some("*.heiyu.space".into())
        );
        assert_eq!(
            lc.match_ip("10.10.2.3".parse().unwrap()),
            Some("10.10.0.0/16".into())
        );
        assert_eq!(
            lc.match_ip("192.168.1.5".parse().unwrap()),
            Some("192.168.1.5/32".into())
        );
        assert_eq!(lc.match_ip("fc03:1136:3800::1".parse().unwrap()), None);
        assert_eq!(lc.bypass_executable.as_deref(), Some("/opt/lzc"));
    }

    let mut stream = engine
        .shared
        .tunnel
        .dial_inner(&Address::new("box.heiyu.space", 443), None)
        .await
        .unwrap();
    let mut reply = [0u8; 2];
    stream.read_exact(&mut reply).await.unwrap();
    assert_eq!(&reply, b"ok");
    let req = server.await.unwrap();
    assert!(req.starts_with("CONNECT box.heiyu.space:443 HTTP/1.1\r\n"));
    assert!(req.contains("Proxy-Authorization: Basic dTE6cDE=\r\n"));

    engine
        .update(
            GeneralPatch {
                lazycat: Some(Box::new(LazycatPatch {
                    enable: Some(false),
                    ..LazycatPatch::default()
                })),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
        .unwrap();
    assert!(!engine.shared.tunnel.runtime().unwrap().lazycat().enabled);

    let saved = std::fs::read_to_string(home.path().join("accepted.json")).unwrap();
    assert!(saved.contains("\"lazycat\""));
    engine.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazycat_forces_fake_ip_over_blacklist_filter() {
    let real = Ipv4Addr::new(10, 9, 1, 1);
    let (dns_addr, dns_server) = spawn_mock_dns(real).await;
    let home_off = tempfile::tempdir().unwrap();
    let yaml_off = format!(
        "mixed-port: 0\n\
         dns:\n\
         \x20 enable: true\n\
         \x20 enhanced-mode: fake-ip\n\
         \x20 fake-ip-range: 198.18.0.1/16\n\
         \x20 fake-ip-filter:\n\
         \x20   - '+.heiyu.space'\n\
         \x20   - '+.lan'\n\
         \x20 nameserver:\n\
         \x20   - {dns_addr}\n\
         lazycat:\n\
         \x20 enable: false\n\
         \x20 domains:\n\
         \x20   - '*.heiyu.space'\n\
         rules:\n\
         \x20 - MATCH,DIRECT\n"
    );
    let engine_off = setup_engine(home_off.path(), &yaml_off).await;
    let rt_off = engine_off.shared.tunnel.runtime().unwrap();
    assert_eq!(
        ask_a(&rt_off.dns, "app.wl2.heiyu.space").await,
        IpAddr::V4(real)
    );
    assert_eq!(ask_a(&rt_off.dns, "nas.lan").await, IpAddr::V4(real));
    engine_off.shutdown().await;

    let home_on = tempfile::tempdir().unwrap();
    let yaml_on = yaml_off.replace("enable: false", "enable: true");
    let engine_on = setup_engine(home_on.path(), &yaml_on).await;
    let rt_on = engine_on.shared.tunnel.runtime().unwrap();
    let faked = ask_a(&rt_on.dns, "app.wl2.heiyu.space").await;
    assert!(rt_on.dns.is_fake_ip(faked));
    assert_eq!(ask_a(&rt_on.dns, "heiyu.space").await, IpAddr::V4(real));
    assert_eq!(ask_a(&rt_on.dns, "nas.lan").await, IpAddr::V4(real));
    engine_on.shutdown().await;
    dns_server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazycat_forces_fake_ip_over_whitelist_filter() {
    let real = Ipv4Addr::new(10, 9, 1, 2);
    let (dns_addr, dns_server) = spawn_mock_dns(real).await;
    let home = tempfile::tempdir().unwrap();
    let yaml = format!(
        "mixed-port: 0\n\
         dns:\n\
         \x20 enable: true\n\
         \x20 enhanced-mode: fake-ip\n\
         \x20 fake-ip-range: 198.18.0.1/16\n\
         \x20 fake-ip-filter-mode: whitelist\n\
         \x20 fake-ip-filter:\n\
         \x20   - '+.example.com'\n\
         \x20 nameserver:\n\
         \x20   - {dns_addr}\n\
         lazycat:\n\
         \x20 enable: true\n\
         \x20 domains:\n\
         \x20   - '*.heiyu.space'\n\
         rules:\n\
         \x20 - MATCH,DIRECT\n"
    );
    let engine = setup_engine(home.path(), &yaml).await;
    let rt = engine.shared.tunnel.runtime().unwrap();
    assert!(
        rt.dns
            .is_fake_ip(ask_a(&rt.dns, "app.wl2.heiyu.space").await)
    );
    assert!(rt.dns.is_fake_ip(ask_a(&rt.dns, "a.example.com").await));
    assert_eq!(ask_a(&rt.dns, "other.test").await, IpAddr::V4(real));
    engine.shutdown().await;
    dns_server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazycat_patch_updates_forced_fake_ip_in_place() {
    let real = Ipv4Addr::new(10, 9, 1, 3);
    let (dns_addr, dns_server) = spawn_mock_dns(real).await;
    let home = tempfile::tempdir().unwrap();
    let yaml = format!(
        "mixed-port: 0\n\
         dns:\n\
         \x20 enable: true\n\
         \x20 enhanced-mode: fake-ip\n\
         \x20 fake-ip-range: 198.18.0.1/16\n\
         \x20 fake-ip-filter:\n\
         \x20   - '+.heiyu.space'\n\
         \x20   - '+.custom.test'\n\
         \x20 nameserver:\n\
         \x20   - {dns_addr}\n\
         lazycat:\n\
         \x20 enable: false\n\
         \x20 domains:\n\
         \x20   - '*.heiyu.space'\n\
         rules:\n\
         \x20 - MATCH,DIRECT\n"
    );
    let engine = setup_engine(home.path(), &yaml).await;
    let rt_before = engine.shared.tunnel.runtime().unwrap();
    assert_eq!(
        ask_a(&rt_before.dns, "app.wl2.heiyu.space").await,
        IpAddr::V4(real)
    );

    engine
        .update(
            GeneralPatch {
                lazycat: Some(Box::new(LazycatPatch {
                    enable: Some(true),
                    ..LazycatPatch::default()
                })),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
        .unwrap();
    let rt_enabled = engine.shared.tunnel.runtime().unwrap();
    assert!(Arc::ptr_eq(&rt_before, &rt_enabled));
    assert!(
        rt_enabled
            .dns
            .is_fake_ip(ask_a(&rt_enabled.dns, "app.wl2.heiyu.space").await)
    );
    assert_eq!(
        ask_a(&rt_enabled.dns, "box.custom.test").await,
        IpAddr::V4(real)
    );

    engine
        .update(
            GeneralPatch {
                lazycat: Some(Box::new(LazycatPatch {
                    domains: Some(vec!["box.custom.test".into()]),
                    ..LazycatPatch::default()
                })),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
        .unwrap();
    let rt_domains = engine.shared.tunnel.runtime().unwrap();
    assert!(Arc::ptr_eq(&rt_before, &rt_domains));
    assert_eq!(
        ask_a(&rt_domains.dns, "app.wl2.heiyu.space").await,
        IpAddr::V4(real)
    );
    assert!(
        rt_domains
            .dns
            .is_fake_ip(ask_a(&rt_domains.dns, "box.custom.test").await)
    );

    engine
        .update(
            GeneralPatch {
                lazycat: Some(Box::new(LazycatPatch {
                    enable: Some(false),
                    ..LazycatPatch::default()
                })),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
        .unwrap();
    let rt_disabled = engine.shared.tunnel.runtime().unwrap();
    assert!(Arc::ptr_eq(&rt_before, &rt_disabled));
    assert_eq!(
        ask_a(&rt_disabled.dns, "box.custom.test").await,
        IpAddr::V4(real)
    );

    engine.shutdown().await;
    dns_server.abort();
}

#[test]
fn lazycat_desired_tun_tracks_enable_bypass_cidrs_and_ipv6_need() {
    use concord_config::lazycat::LazycatConfig;
    use concord_config::tun::TunConfig;

    let desired_for = |lc: &LazycatConfig, general_ipv6: bool| {
        let forced = crate::lazycat::forced_routes(lc);
        let ipv6 = general_ipv6 || crate::lazycat::needs_ipv6(&forced);
        super::tun::DesiredTun::of(
            &TunConfig::default(),
            None,
            ipv6,
            Ok(None),
            crate::lazycat::bypass_executables(lc),
            forced,
        )
    };
    let off = LazycatConfig {
        enable: false,
        bypass_executable: "/opt/lzc".into(),
        ..LazycatConfig::default()
    };
    let on_default_v6 = LazycatConfig {
        enable: true,
        proxy_addr: "127.0.0.1:12345".into(),
        domains: vec!["heiyu.space".into()],
        ..LazycatConfig::default()
    };
    let on_v4_only = LazycatConfig {
        enable: true,
        cidrs: vec!["10.10.0.0/16".into(), "192.168.1.5".into()],
        ..LazycatConfig::default()
    };
    let on_other_domains = LazycatConfig {
        enable: true,
        coexist: false,
        proxy_addr: "127.0.0.1:54321".into(),
        username: "u".into(),
        password: "p".into(),
        domains: vec!["*.heiyu.space".into()],
        cidrs: vec!["10.10.0.0/16".into(), "192.168.1.5".into()],
        bypass_executable: "/opt/lzc".into(),
    };
    let on_same_tun_fields = LazycatConfig {
        enable: true,
        proxy_addr: "127.0.0.1:11111".into(),
        domains: vec!["a.heiyu.space".into()],
        cidrs: vec!["10.10.0.0/16".into(), "192.168.1.5".into()],
        bypass_executable: "/opt/lzc".into(),
        ..LazycatConfig::default()
    };
    let on_changed_cidrs = LazycatConfig {
        cidrs: vec!["10.20.0.0/16".into()],
        ..on_same_tun_fields.clone()
    };
    let on_coexist = LazycatConfig {
        enable: true,
        coexist: true,
        cidrs: vec!["fc03:1136:3800::/40".into(), "10.10.0.0/16".into()],
        ..LazycatConfig::default()
    };
    let on_coexist_default = LazycatConfig {
        enable: true,
        coexist: true,
        ..LazycatConfig::default()
    };

    assert!(crate::lazycat::needs_ipv6(&crate::lazycat::forced_routes(
        &on_default_v6
    )));
    assert!(!crate::lazycat::needs_ipv6(&crate::lazycat::forced_routes(
        &on_v4_only
    )));
    assert!(crate::lazycat::forced_routes(&on_coexist_default).is_empty());
    assert!(!crate::lazycat::needs_ipv6(&crate::lazycat::forced_routes(
        &on_coexist
    )));
    assert_eq!(crate::lazycat::forced_routes(&on_coexist).len(), 1);
    assert_ne!(desired_for(&off, false), desired_for(&on_default_v6, false));
    assert_ne!(
        desired_for(&on_default_v6, false),
        desired_for(&on_coexist_default, false)
    );
    assert_ne!(
        desired_for(&on_default_v6, false),
        desired_for(&on_v4_only, false)
    );
    assert_ne!(
        desired_for(&on_v4_only, true),
        desired_for(&on_other_domains, true)
    );
    assert_eq!(
        desired_for(&on_other_domains, true),
        desired_for(&on_same_tun_fields, true)
    );
    assert_ne!(
        desired_for(&on_same_tun_fields, true),
        desired_for(&on_changed_cidrs, true)
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn proxy_outbound_dials_lazycat_targets_through_lazycat_http_proxy() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    let seen = Arc::new(tokio::sync::Mutex::new(Vec::<String>::new()));
    let seen_server = Arc::clone(&seen);

    let server = tokio::spawn(async move {
        while let Ok((mut conn, _)) = listener.accept().await {
            let seen = Arc::clone(&seen_server);
            tokio::spawn(async move {
                let mut head = Vec::new();
                while !head.ends_with(b"\r\n\r\n") {
                    let mut byte = [0u8; 1];
                    if conn.read_exact(&mut byte).await.is_err() {
                        return;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).into_owned();
                let first = text.lines().next().unwrap_or_default().to_string();
                seen.lock().await.push(first);
                if conn
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await
                    .is_err()
                {
                    return;
                }
                let mut greeting = [0u8; 3];
                if conn.read_exact(&mut greeting).await.is_err() {
                    return;
                }
                if conn.write_all(&[5, 0]).await.is_err() {
                    return;
                }
                let mut req_head = [0u8; 4];
                if conn.read_exact(&mut req_head).await.is_err() {
                    return;
                }
                let rest = match req_head[3] {
                    1 => 6,
                    3 => {
                        let mut len = [0u8; 1];
                        if conn.read_exact(&mut len).await.is_err() {
                            return;
                        }
                        usize::from(len[0]) + 2
                    }
                    4 => 18,
                    _ => return,
                };
                let mut tail = vec![0u8; rest];
                if conn.read_exact(&mut tail).await.is_err() {
                    return;
                }
                let _ = conn.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).await;
                let _ = conn.write_all(b"ok-via-lazycat").await;
            });
        }
    });

    let home = tempfile::tempdir().unwrap();
    let yaml = format!(
        "mixed-port: 0\n\
         lazycat:\n\
         \x20 enable: true\n\
         \x20 coexist: true\n\
         \x20 proxy-addr: {proxy_addr}\n\
         \x20 username: u\n\
         \x20 password: p\n\
         \x20 domains:\n\
         \x20   - '*.d.heiyu.space'\n\
         \x20 cidrs:\n\
         \x20   - 'fc03:1136:3800::/40'\n\
         proxies:\n\
         \x20 - {{name: peer-domain, type: socks5, server: 11-a094-faee-5ede-df66-0.d.heiyu.space, port: 17890, ip-version: ipv6}}\n\
         \x20 - {{name: peer-ip, type: socks5, server: 'fc03:1136:3811:a094:faee:5ede:df66:0', port: 17890, ip-version: ipv6}}\n\
         rules:\n\
         \x20 - MATCH,DIRECT\n"
    );
    let engine = setup_engine(home.path(), &yaml).await;
    let rt = engine.shared.tunnel.runtime().unwrap();
    let env = rt.outbounds.env();
    let cx = concord_common::DialCx::new(&env, Initiator::Direct, None);

    for (node, expected_line) in [
        (
            "peer-domain",
            "CONNECT 11-a094-faee-5ede-df66-0.d.heiyu.space:17890 HTTP/1.1",
        ),
        (
            "peer-ip",
            "CONNECT [fc03:1136:3811:a094:faee:5ede:df66:0]:17890 HTTP/1.1",
        ),
    ] {
        let mut stream = env
            .nodes
            .dial_via(node, &cx, &Address::new("example.com", 80))
            .await
            .unwrap();
        let mut reply = [0u8; 14];
        stream.read_exact(&mut reply).await.unwrap();
        assert_eq!(&reply, b"ok-via-lazycat");
        assert!(
            seen.lock().await.iter().any(|line| line == expected_line),
            "expected {expected_line}, got {:?}",
            *seen.lock().await
        );
    }

    engine.shutdown().await;
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazycat_coexist_patch_toggles_forced_fake_ip_in_place() {
    let real = Ipv4Addr::new(10, 9, 1, 9);
    let (dns_addr, dns_server) = spawn_mock_dns(real).await;
    let home = tempfile::tempdir().unwrap();
    let yaml = format!(
        "mixed-port: 0\n\
         dns:\n\
         \x20 enable: true\n\
         \x20 enhanced-mode: fake-ip\n\
         \x20 fake-ip-range: 198.18.0.1/16\n\
         \x20 fake-ip-filter:\n\
         \x20   - '+.heiyu.space'\n\
         \x20 nameserver:\n\
         \x20   - {dns_addr}\n\
         lazycat:\n\
         \x20 enable: true\n\
         \x20 coexist: true\n\
         \x20 domains:\n\
         \x20   - '*.heiyu.space'\n\
         rules:\n\
         \x20 - MATCH,DIRECT\n"
    );
    let engine = setup_engine(home.path(), &yaml).await;
    let rt = engine.shared.tunnel.runtime().unwrap();
    assert_eq!(
        ask_a(&rt.dns, "app.wl2.heiyu.space").await,
        IpAddr::V4(real)
    );

    engine
        .update(
            GeneralPatch {
                lazycat: Some(Box::new(LazycatPatch {
                    coexist: Some(false),
                    ..LazycatPatch::default()
                })),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
        .unwrap();
    assert!(
        rt.dns
            .is_fake_ip(ask_a(&rt.dns, "app.wl2.heiyu.space").await)
    );

    engine
        .update(
            GeneralPatch {
                lazycat: Some(Box::new(LazycatPatch {
                    coexist: Some(true),
                    ..LazycatPatch::default()
                })),
                ..GeneralPatch::default()
            }
            .into(),
        )
        .await
        .unwrap();
    assert_eq!(
        ask_a(&rt.dns, "app.wl2.heiyu.space").await,
        IpAddr::V4(real)
    );

    engine.shutdown().await;
    dns_server.abort();
}
