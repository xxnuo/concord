use std::net::SocketAddr;
use std::sync::Arc;

use async_trait::async_trait;
use concord_common::{
    Address, DialCx, FlowKey, FlowMeta, InboundInfo, InboundKind, Network, Outbound, OutboundInfo,
    OutboundKind, PacketSession, ProcessInfo, RawSocket,
};
use concord_platform::{InterfaceInfo, Platform, Protection};

use super::*;
use crate::lazycat::{LAZYCAT, LazycatRuntime};
use crate::runtime::Parts;
use crate::sniff::{Dispatcher, DispatcherConfig};
use crate::target::stream_target;
use crate::udp::tests::inner;
use crate::udp::tests::lifecycle::{GateOutbound, profile_of, test_runtime_with_profile};

struct FixedOwnerPlatform {
    owner: Option<ProcessInfo>,
}

#[async_trait]
impl Platform for FixedOwnerPlatform {
    fn protect(&self, _socket: RawSocket) -> Protection {
        Protection::Protected
    }

    async fn find_owner(&self, _flow: &FlowKey) -> Option<ProcessInfo> {
        self.owner.clone()
    }

    fn default_interface(&self) -> Option<InterfaceInfo> {
        None
    }

    fn system_dns(&self) -> Option<Vec<SocketAddr>> {
        None
    }
}

struct StubOutbound {
    info: OutboundInfo,
}

impl StubOutbound {
    fn arc(name: &str, kind: OutboundKind, addr: &str) -> Arc<dyn Outbound> {
        Arc::new(StubOutbound {
            info: OutboundInfo {
                name: Arc::from(name),
                kind,
                addr: Arc::from(addr),
                udp: false,
                provider: None,
                ip_version: IpVersion::Dual,
            },
        })
    }
}

#[async_trait]
impl Outbound for StubOutbound {
    fn info(&self) -> &OutboundInfo {
        &self.info
    }

    async fn connect(
        &self,
        _cx: &DialCx<'_>,
        _dst: &Address,
    ) -> io::Result<concord_common::BoxStream> {
        Err(io::Error::other("stub"))
    }

    async fn associate(
        &self,
        _cx: &DialCx<'_>,
        _hint: &Address,
    ) -> io::Result<Arc<dyn PacketSession>> {
        Err(io::Error::other("stub"))
    }
}

fn runtime_with_owner(
    owner: Option<ProcessInfo>,
    live: LiveOptions,
    lazycat: LazycatRuntime,
    yaml: &str,
) -> Arc<Runtime> {
    let (tunnel, inner) = inner();
    let base = test_runtime_with_profile(
        &tunnel,
        &inner,
        GateOutbound::node("DIRECT", true),
        Dispatcher::new(DispatcherConfig::default()),
        profile_of(yaml),
    );
    let runtime = Runtime::new(Parts {
        program: concord_rules::RouteProgram::compile(
            &[],
            &Default::default(),
            &concord_rules::CompileEnv::new(base.geo.clone(), Arc::default()),
        )
        .unwrap(),
        outbounds: base.outbounds.clone(),
        dns: base.dns.clone(),
        sniffer: base.sniffer.clone(),
        geo: base.geo.clone(),
        platform: Arc::new(FixedOwnerPlatform { owner }),
        scripts: base.scripts.clone(),
        upstreams: tunnel.dns_upstreams(),
        live,
        lazycat,
        refuse_all: false,
    });
    tunnel.install(runtime.clone());
    runtime
}

fn tcp_flow(dst: Address) -> FlowState {
    FlowState::new(FlowMeta {
        dscp: 0,
        network: Network::Tcp,
        inbound: InboundInfo::new(InboundKind::Tun),
        src: "10.0.0.1:40000".parse().unwrap(),
        dst,
    })
}

#[tokio::test]
async fn bypass_executable_works_with_find_process_off_and_global_mode() {
    let internal_direct = StubOutbound::arc("DIRECT", OutboundKind::Direct, "internal");
    let lazycat_out = StubOutbound::arc(LAZYCAT, OutboundKind::Http, "127.0.0.1:12345");
    let live = LiveOptions {
        mode: TunnelMode::Global,
        find_process_mode: FindProcessMode::Off,
    };
    let runtime = runtime_with_owner(
        Some(ProcessInfo {
            uid: Some(1000),
            name: "lzc".into(),
            path: "/opt/lazycat/lzc-client".into(),
        }),
        live,
        LazycatRuntime {
            enabled: true,
            coexist: false,
            proxy_addr: Some("127.0.0.1:12345".parse().unwrap()),
            domains: LazycatRuntime::compile_domains(&["*.heiyu.space".into()]),
            cidrs: LazycatRuntime::compile_cidrs(&[]),
            bypass_executable: Some("/opt/lazycat/lzc-client".into()),
            outbound: Some(lazycat_out.clone()),
            direct: Some(internal_direct),
        },
        "{}",
    );

    let mut flow = tcp_flow(Address::new("box.heiyu.space", 443));
    let decision = route(&mut flow, &runtime, &live, Touch::No).await.unwrap();
    assert_eq!(decision.target, "DIRECT");
    assert_eq!(decision.leaf.info().addr.as_ref(), "internal");
    assert!(decision.direct);
}

#[tokio::test]
async fn non_bypass_process_does_not_leak_process_info_when_find_process_off() {
    let live = LiveOptions {
        mode: TunnelMode::Global,
        find_process_mode: FindProcessMode::Off,
    };
    let runtime = runtime_with_owner(
        Some(ProcessInfo {
            uid: Some(1000),
            name: "curl".into(),
            path: "/usr/bin/curl".into(),
        }),
        live,
        LazycatRuntime {
            enabled: true,
            coexist: false,
            proxy_addr: Some("127.0.0.1:12345".parse().unwrap()),
            domains: LazycatRuntime::compile_domains(&["*.heiyu.space".into()]),
            cidrs: LazycatRuntime::compile_cidrs(&[]),
            bypass_executable: Some("/opt/lazycat/lzc-client".into()),
            outbound: Some(StubOutbound::arc(
                LAZYCAT,
                OutboundKind::Http,
                "127.0.0.1:12345",
            )),
            direct: Some(StubOutbound::arc(
                "DIRECT",
                OutboundKind::Direct,
                "internal",
            )),
        },
        "{}",
    );

    let mut flow = tcp_flow(Address::new("example.com", 443));
    let decision = route(&mut flow, &runtime, &live, Touch::No).await.unwrap();
    assert_eq!(decision.target, "GLOBAL");
    assert!(flow.process.is_none());
}

#[tokio::test]
async fn proxy_addr_and_control_domains_bypass_global_mode() {
    let internal_direct = StubOutbound::arc("DIRECT", OutboundKind::Direct, "internal");
    let lazycat_out = StubOutbound::arc(LAZYCAT, OutboundKind::Http, "127.0.0.1:12345");
    let live = LiveOptions {
        mode: TunnelMode::Global,
        find_process_mode: FindProcessMode::Off,
    };
    let runtime = runtime_with_owner(
        None,
        live,
        LazycatRuntime {
            enabled: true,
            coexist: false,
            proxy_addr: Some("127.0.0.1:12345".parse().unwrap()),
            domains: LazycatRuntime::compile_domains(&[
                "heiyu.space".into(),
                "*.heiyu.space".into(),
            ]),
            cidrs: LazycatRuntime::compile_cidrs(&[]),
            bypass_executable: None,
            outbound: Some(lazycat_out),
            direct: Some(internal_direct),
        },
        "{}",
    );

    let mut proxy_flow = tcp_flow(Address::Socket("127.0.0.1:12345".parse().unwrap()));
    let d = route(&mut proxy_flow, &runtime, &live, Touch::No)
        .await
        .unwrap();
    assert_eq!(d.target, "DIRECT");
    assert_eq!(d.leaf.info().addr.as_ref(), "internal");

    for host in [
        "lazycat.cloud",
        "api.lazycat.cloud",
        "LAZYCAT.AI.",
        "relay.lazycatmicroserver.com",
    ] {
        let mut flow = tcp_flow(Address::new(host, 443));
        let d = route(&mut flow, &runtime, &live, Touch::No).await.unwrap();
        assert_eq!(d.target, "DIRECT", "{host}");
        assert_eq!(d.leaf.info().addr.as_ref(), "internal", "{host}");
    }
}

#[tokio::test]
async fn microserver_domains_use_hidden_outbound_and_preserve_domain_target() {
    let internal_direct = StubOutbound::arc("DIRECT", OutboundKind::Direct, "internal");
    let lazycat_out = StubOutbound::arc(LAZYCAT, OutboundKind::Http, "127.0.0.1:12345");
    let live = LiveOptions {
        mode: TunnelMode::Global,
        find_process_mode: FindProcessMode::Off,
    };
    let runtime = runtime_with_owner(
        None,
        live,
        LazycatRuntime {
            enabled: true,
            coexist: false,
            proxy_addr: Some("127.0.0.1:12345".parse().unwrap()),
            domains: LazycatRuntime::compile_domains(&[
                "heiyu.space".into(),
                "*.heiyu.space".into(),
            ]),
            cidrs: LazycatRuntime::compile_cidrs(&[]),
            bypass_executable: None,
            outbound: Some(lazycat_out),
            direct: Some(internal_direct),
        },
        "hosts: {box.heiyu.space: 198.18.0.50}",
    );

    assert!(
        runtime
            .outbounds
            .views()
            .proxies
            .iter()
            .all(|(name, _)| name.as_ref() != LAZYCAT)
    );

    for host in ["heiyu.space", "box.heiyu.space", "a.b.heiyu.space"] {
        let mut flow = tcp_flow(Address::new(host, 443));
        let d = route(&mut flow, &runtime, &live, Touch::No).await.unwrap();
        assert_eq!(d.target, LAZYCAT, "{host}");
        assert_eq!(d.chain.as_ref(), [Arc::from(LAZYCAT)], "{host}");
        assert!(!d.direct, "{host}");
        let dst = stream_target(&runtime, &mut flow, &d);
        assert_eq!(dst, Address::new(host, 443), "{host}");
    }

    let mut udp_flow = FlowState::new(FlowMeta {
        dscp: 0,
        network: Network::Udp,
        inbound: InboundInfo::new(InboundKind::Tun),
        src: "10.0.0.1:40000".parse().unwrap(),
        dst: Address::new("box.heiyu.space", 443),
    });
    let d = route(&mut udp_flow, &runtime, &live, Touch::No)
        .await
        .unwrap();
    assert_eq!(d.target, "GLOBAL");
}

#[tokio::test]
async fn direct_virtual_ipv6_uses_hidden_lazycat_outbound_for_tcp_only() {
    let internal_direct = StubOutbound::arc("DIRECT", OutboundKind::Direct, "internal");
    let lazycat_out = StubOutbound::arc(LAZYCAT, OutboundKind::Http, "127.0.0.1:12345");
    let live = LiveOptions {
        mode: TunnelMode::Global,
        find_process_mode: FindProcessMode::Off,
    };
    let runtime = runtime_with_owner(
        None,
        live,
        LazycatRuntime {
            enabled: true,
            coexist: false,
            proxy_addr: Some("127.0.0.1:12345".parse().unwrap()),
            domains: Vec::new(),
            cidrs: LazycatRuntime::compile_cidrs(&[]),
            bypass_executable: None,
            outbound: Some(lazycat_out),
            direct: Some(internal_direct),
        },
        "",
    );

    let target_ip: IpAddr = "fc03:1136:38ca:62f9:5b27:512c:9963:0".parse().unwrap();
    let mut tcp = tcp_flow(Address::Socket(SocketAddr::new(target_ip, 8080)));
    let d = route(&mut tcp, &runtime, &live, Touch::No).await.unwrap();
    assert_eq!(d.target, LAZYCAT);
    assert_eq!(
        d.rule.as_ref().map(|r| r.payload.as_ref()),
        Some(crate::lazycat::VIRTUAL_IPV6_CIDR)
    );
    assert_eq!(
        stream_target(&runtime, &mut tcp, &d),
        Address::Socket(SocketAddr::new(target_ip, 8080))
    );

    let mut non_lzc_ip = tcp_flow(Address::Socket(SocketAddr::new(
        "fc00::1".parse().unwrap(),
        8080,
    )));
    let d = route(&mut non_lzc_ip, &runtime, &live, Touch::No)
        .await
        .unwrap();
    assert_eq!(d.target, "GLOBAL");

    let mut udp = FlowState::new(FlowMeta {
        dscp: 0,
        network: Network::Udp,
        inbound: InboundInfo::new(InboundKind::Tun),
        src: "[::1]:40000".parse().unwrap(),
        dst: Address::Socket(SocketAddr::new(target_ip, 53)),
    });
    let d = route(&mut udp, &runtime, &live, Touch::No).await.unwrap();
    assert_eq!(d.target, "GLOBAL");
}

#[tokio::test]
async fn configured_ipv4_and_ipv6_cidrs_route_tcp_to_lazycat() {
    let internal_direct = StubOutbound::arc("DIRECT", OutboundKind::Direct, "internal");
    let lazycat_out = StubOutbound::arc(LAZYCAT, OutboundKind::Http, "127.0.0.1:12345");
    let live = LiveOptions {
        mode: TunnelMode::Global,
        find_process_mode: FindProcessMode::Off,
    };
    let runtime = runtime_with_owner(
        None,
        live,
        LazycatRuntime {
            enabled: true,
            coexist: false,
            proxy_addr: Some("127.0.0.1:12345".parse().unwrap()),
            domains: Vec::new(),
            cidrs: LazycatRuntime::compile_cidrs(&[
                "10.10.0.0/16".into(),
                "192.168.1.5".into(),
                "fd12:3456::/32".into(),
            ]),
            bypass_executable: None,
            outbound: Some(lazycat_out),
            direct: Some(internal_direct),
        },
        "",
    );

    for (ip, expected) in [
        ("10.10.42.7", "10.10.0.0/16"),
        ("::ffff:10.10.42.8", "10.10.0.0/16"),
        ("192.168.1.5", "192.168.1.5/32"),
        ("fd12:3456::1", "fd12:3456::/32"),
    ] {
        let addr = SocketAddr::new(ip.parse().unwrap(), 8080);
        let mut flow = tcp_flow(Address::Socket(addr));
        let d = route(&mut flow, &runtime, &live, Touch::No).await.unwrap();
        assert_eq!(d.target, LAZYCAT, "{ip}");
        assert_eq!(
            d.rule.as_ref().map(|r| r.payload.as_ref()),
            Some(expected),
            "{ip}"
        );
    }

    for ip in ["10.11.0.1", "192.168.1.6", "fc03:1136:3800::1"] {
        let mut flow = tcp_flow(Address::Socket(SocketAddr::new(ip.parse().unwrap(), 8080)));
        let d = route(&mut flow, &runtime, &live, Touch::No).await.unwrap();
        assert_eq!(d.target, "GLOBAL", "{ip}");
    }

    let mut udp = FlowState::new(FlowMeta {
        dscp: 0,
        network: Network::Udp,
        inbound: InboundInfo::new(InboundKind::Tun),
        src: "10.0.0.1:40000".parse().unwrap(),
        dst: Address::Socket("10.10.42.7:53".parse().unwrap()),
    });
    let d = route(&mut udp, &runtime, &live, Touch::No).await.unwrap();
    assert_eq!(d.target, "GLOBAL");
}
