use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, OnceLock};
use std::time::Instant;

use concord_common::addr::unmap;
use concord_common::cidr::IpCidr;
use concord_common::{
    Address, BoxStream, DialCx, FindProcessMode, Host, InboundKind, Network, Outbound, ProcessInfo,
};
use concord_group::Touch;

use crate::flow::FlowState;
use crate::route::{Decision, MatchedRule, lookup_process, resolve_named};
use crate::runtime::{LiveOptions, Runtime};

pub const LAZYCAT: &str = "LAZYCAT";
pub const VIRTUAL_IPV6_CIDR: &str = "fc03:1136:3800::/40";

const CONTROL_DOMAINS: [&str; 3] = ["lazycat.cloud", "lazycat.ai", "lazycatmicroserver.com"];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LazycatDomain {
    pattern: String,
    wildcard: bool,
}

impl LazycatDomain {
    pub fn parse(raw: &str) -> Option<Self> {
        let normalized = normalize_host(raw);
        if normalized.is_empty() {
            return None;
        }
        if let Some(rest) = normalized.strip_prefix("*.") {
            let suffix = rest.trim_start_matches('.');
            if suffix.is_empty() {
                return None;
            }
            Some(LazycatDomain {
                pattern: suffix.to_string(),
                wildcard: true,
            })
        } else {
            Some(LazycatDomain {
                pattern: normalized,
                wildcard: false,
            })
        }
    }

    pub fn matches(&self, normalized_host: &str) -> bool {
        if self.wildcard {
            normalized_host
                .strip_suffix(self.pattern.as_str())
                .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
        } else {
            normalized_host == self.pattern
        }
    }

    pub fn label(&self) -> String {
        if self.wildcard {
            format!("*.{}", self.pattern)
        } else {
            self.pattern.clone()
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LazycatCidr {
    cidr: IpCidr,
}

impl LazycatCidr {
    pub fn parse(raw: &str) -> Option<Self> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let cidr = if let Some((addr, bits)) = trimmed.split_once('/') {
            let addr = strip_brackets(addr.trim());
            let bits = bits.trim();
            IpCidr::parse(&format!("{addr}/{bits}"))?
        } else {
            let ip = unmap(strip_brackets(trimmed).parse::<IpAddr>().ok()?);
            let prefix = if ip.is_ipv4() { 32 } else { 128 };
            IpCidr { addr: ip, prefix }
        };
        Some(LazycatCidr { cidr })
    }

    pub fn addr(&self) -> IpAddr {
        self.cidr.addr
    }

    pub fn prefix(&self) -> u8 {
        self.cidr.prefix
    }

    pub fn matches(&self, ip: IpAddr) -> bool {
        self.cidr.contains(unmap(ip))
    }

    pub fn label(&self) -> String {
        self.cidr.to_string()
    }
}

#[derive(Default)]
pub struct LazycatRuntime {
    pub enabled: bool,
    pub coexist: bool,
    pub proxy_addr: Option<SocketAddr>,
    pub domains: Vec<LazycatDomain>,
    pub cidrs: Vec<LazycatCidr>,
    pub bypass_executable: Option<String>,
    pub outbound: Option<Arc<dyn Outbound>>,
    pub direct: Option<Arc<dyn Outbound>>,
}

impl LazycatRuntime {
    pub fn compile_domains(domains: &[String]) -> Vec<LazycatDomain> {
        domains
            .iter()
            .filter_map(|raw| LazycatDomain::parse(raw))
            .collect()
    }

    pub fn compile_cidrs(cidrs: &[String]) -> Vec<LazycatCidr> {
        if cidrs.is_empty() {
            return LazycatCidr::parse(VIRTUAL_IPV6_CIDR).into_iter().collect();
        }
        cidrs
            .iter()
            .filter_map(|raw| LazycatCidr::parse(raw))
            .collect()
    }

    pub fn matches_bypass_executable(&self, process_path: &str) -> bool {
        self.bypass_executable
            .as_deref()
            .is_some_and(|bypass| executable_matches(process_path, bypass, cfg!(windows)))
    }

    pub fn matches_proxy_addr(
        &self,
        dst_ip: Option<IpAddr>,
        host: Option<&str>,
        port: u16,
    ) -> bool {
        let Some(proxy) = self.proxy_addr else {
            return false;
        };
        if let Some(ip) = dst_ip {
            return SocketAddr::new(unmap(ip), port) == proxy;
        }
        port == proxy.port()
            && proxy.ip().is_loopback()
            && host.is_some_and(|h| normalize_host(h) == "localhost")
    }

    pub fn is_control_domain(host: &str) -> bool {
        let normalized = normalize_host(host);
        if normalized.is_empty() {
            return false;
        }
        CONTROL_DOMAINS.iter().any(|domain| {
            normalized == *domain
                || normalized
                    .strip_suffix(domain)
                    .is_some_and(|prefix| prefix.ends_with('.') && prefix.len() > 1)
        })
    }

    pub fn match_domain(&self, host: &str) -> Option<String> {
        match_domains(&self.domains, host).map(LazycatDomain::label)
    }

    pub fn match_ip(&self, ip: IpAddr) -> Option<String> {
        let ip = unmap(ip);
        self.cidrs
            .iter()
            .find(|cidr| cidr.matches(ip))
            .map(LazycatCidr::label)
    }

    pub fn match_ip_host(&self, host: &str) -> Option<String> {
        strip_brackets(host.trim())
            .parse::<IpAddr>()
            .ok()
            .and_then(|ip| self.match_ip(ip))
    }

    pub fn force_fake_ip_matcher(&self) -> Option<Arc<dyn concord_dns::DomainMatch>> {
        (self.enabled && !self.coexist && !self.domains.is_empty()).then(|| {
            Arc::new(LazycatDomainMatcher {
                domains: self.domains.clone(),
            }) as Arc<dyn concord_dns::DomainMatch>
        })
    }

    pub fn matches_outbound(&self, dst: &Address) -> bool {
        if !self.enabled || self.outbound.is_none() {
            return false;
        }
        match dst {
            Address::Domain(host, port) => {
                if self.matches_proxy_addr(None, Some(host), *port) || Self::is_control_domain(host)
                {
                    return false;
                }
                self.match_domain(host).is_some() || self.match_ip_host(host).is_some()
            }
            Address::Socket(sock) => {
                if self.matches_proxy_addr(Some(sock.ip()), None, sock.port()) {
                    return false;
                }
                self.match_ip(sock.ip()).is_some()
            }
        }
    }

    pub async fn dial_outbound(
        &self,
        cx: &DialCx<'_>,
        dst: &Address,
    ) -> Option<io::Result<BoxStream>> {
        if !self.matches_outbound(dst) {
            return None;
        }
        let outbound = self.outbound.clone()?;
        Some(outbound.connect(cx, dst).await)
    }

    pub fn is_virtual_ip(ip: IpAddr) -> bool {
        match unmap(ip) {
            IpAddr::V6(v6) => {
                let octets = v6.octets();
                octets[0] == 0xfc
                    && octets[1] == 0x03
                    && octets[2] == 0x11
                    && octets[3] == 0x36
                    && octets[4] == 0x38
            }
            IpAddr::V4(_) => false,
        }
    }

    pub fn is_virtual_ip_host(host: &str) -> bool {
        strip_brackets(host.trim())
            .parse::<IpAddr>()
            .ok()
            .is_some_and(Self::is_virtual_ip)
    }
}

async fn lookup_owner(flow: &FlowState, runtime: &Runtime) -> Option<Arc<ProcessInfo>> {
    let key = flow.owner_key();
    if let Some(known) = runtime.owner_cache.get(&key, Instant::now()) {
        return known;
    }
    let owner = runtime.platform.find_owner(&key).await.map(Arc::new);
    runtime.owner_cache.put(key, owner.clone(), Instant::now());
    owner
}

pub(crate) async fn decide(
    flow: &mut FlowState,
    runtime: &Runtime,
    live: &LiveOptions,
    host_key: Option<&str>,
    touch: Touch,
) -> io::Result<Option<Decision>> {
    let lazycat = runtime.lazycat();
    if !lazycat.enabled {
        return Ok(None);
    }
    if lazycat.bypass_executable.is_some() && flow.meta.inbound.kind != InboundKind::Inner {
        let matched = if live.find_process_mode == FindProcessMode::Off {
            let owner = if flow.process_looked_up {
                flow.process.clone()
            } else {
                lookup_owner(flow, runtime).await
            };
            let hit = owner
                .as_deref()
                .is_some_and(|p| lazycat.matches_bypass_executable(&p.path));
            if hit {
                flow.process = owner;
                flow.process_looked_up = true;
            }
            hit
        } else {
            lookup_process(flow, runtime).await;
            flow.process
                .as_deref()
                .is_some_and(|p| lazycat.matches_bypass_executable(&p.path))
        };
        if matched {
            return lazycat_direct(
                &lazycat,
                runtime,
                flow,
                host_key,
                touch,
                "bypass-executable",
            )
            .map(Some);
        }
    }
    if lazycat.matches_proxy_addr(flow.dst_ip, flow.host.as_deref(), flow.port) {
        return lazycat_direct(&lazycat, runtime, flow, host_key, touch, "proxy-addr").map(Some);
    }
    if let Some(host) = flow.rule_host()
        && LazycatRuntime::is_control_domain(host)
    {
        return lazycat_direct(&lazycat, runtime, flow, host_key, touch, "control-domain")
            .map(Some);
    }
    if flow.meta.network == Network::Tcp
        && let Some(outbound) = lazycat.outbound.clone()
    {
        if let Some(host) = flow.rule_host().cloned()
            && let Some(pattern) = lazycat.match_domain(&host)
        {
            return Ok(Some(lazycat_decision(outbound, pattern, Some(host))));
        }
        let cidr_hit = flow
            .dst_ip
            .and_then(|ip| lazycat.match_ip(ip))
            .or_else(|| flow.rule_host().and_then(|h| lazycat.match_ip_host(h)));
        if let Some(payload) = cidr_hit {
            return Ok(Some(lazycat_decision(outbound, payload, None)));
        }
    }
    Ok(None)
}

fn lazycat_decision(
    outbound: Arc<dyn Outbound>,
    payload: String,
    lazycat_host: Option<Host>,
) -> Decision {
    let name = outbound.info().name.clone();
    Decision {
        target: name.to_string(),
        leaf: outbound,
        direct: false,
        carried: OnceLock::new(),
        chain: Box::new([name]),
        provider_chain: Box::new([Arc::from("")]),
        exit_group: None,
        rule: Some(MatchedRule {
            type_name: Arc::from("Lazycat"),
            payload: Arc::from(payload),
            index: None,
        }),
        http_pending: false,
        smart: false,
        rematched: false,
        claim: None,
        lazycat_host,
    }
}

fn lazycat_direct(
    lazycat: &LazycatRuntime,
    runtime: &Runtime,
    flow: &FlowState,
    host_key: Option<&str>,
    touch: Touch,
    payload: &str,
) -> io::Result<Decision> {
    let rule = Some(MatchedRule {
        type_name: Arc::from("Lazycat"),
        payload: Arc::from(payload),
        index: None,
    });
    if let Some(leaf) = lazycat.direct.clone() {
        return Ok(Decision {
            target: "DIRECT".to_string(),
            leaf,
            direct: true,
            carried: OnceLock::new(),
            chain: Box::new([Arc::from("DIRECT")]),
            provider_chain: Box::new([Arc::from("")]),
            exit_group: None,
            rule,
            http_pending: false,
            smart: false,
            rematched: false,
            claim: None,
            lazycat_host: None,
        });
    }
    let mut decision = resolve_named(runtime, flow, host_key, touch, "DIRECT")?;
    decision.rule = rule;
    Ok(decision)
}

fn strip_brackets(text: &str) -> &str {
    text.strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(text)
}

struct LazycatDomainMatcher {
    domains: Vec<LazycatDomain>,
}

impl concord_dns::DomainMatch for LazycatDomainMatcher {
    fn matches(&self, domain: &str) -> bool {
        match_domains(&self.domains, domain).is_some()
    }
}

fn match_domains<'a>(domains: &'a [LazycatDomain], host: &str) -> Option<&'a LazycatDomain> {
    let normalized = normalize_host(host);
    if normalized.is_empty() {
        return None;
    }
    domains.iter().find(|rule| rule.matches(&normalized))
}

pub(crate) fn normalize_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

pub(crate) fn executable_matches(process_path: &str, bypass_path: &str, windows: bool) -> bool {
    let process = normalize_path(process_path, windows);
    let bypass = normalize_path(bypass_path, windows);
    !process.is_empty() && !bypass.is_empty() && process == bypass
}

fn normalize_path(path: &str, windows: bool) -> String {
    let trimmed = path.trim();
    if windows {
        let slash_norm = trimmed.replace('/', "\\");
        let stripped = slash_norm.strip_prefix(r"\\?\").unwrap_or(&slash_norm);
        stripped.to_ascii_lowercase()
    } else {
        trimmed.to_string()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn domain_matching_handles_exact_wildcard_case_trailing_dot_and_empty() {
        let rules = LazycatRuntime::compile_domains(&[
            "".into(),
            "   ".into(),
            "*.".into(),
            "Heiyu.Space.".into(),
            "*.heiyu.space".into(),
            "box.example.test.".into(),
        ]);
        let rt = LazycatRuntime {
            enabled: true,
            domains: rules,
            ..LazycatRuntime::default()
        };
        assert_eq!(rt.match_domain("heiyu.space"), Some("heiyu.space".into()));
        assert_eq!(rt.match_domain("HEIYU.SPACE."), Some("heiyu.space".into()));
        assert_eq!(
            rt.match_domain("a.heiyu.space"),
            Some("*.heiyu.space".into())
        );
        assert_eq!(
            rt.match_domain("a.b.c.HEIYU.SPACE."),
            Some("*.heiyu.space".into())
        );
        assert_eq!(rt.match_domain("notheiyu.space"), None);
        assert_eq!(rt.match_domain(".heiyu.space"), None);
        assert_eq!(
            rt.match_domain("BOX.EXAMPLE.TEST"),
            Some("box.example.test".into())
        );
        assert_eq!(rt.match_domain("sub.box.example.test"), None);
    }

    #[test]
    fn wildcard_only_does_not_match_apex_domain() {
        let rt = LazycatRuntime {
            enabled: true,
            domains: LazycatRuntime::compile_domains(&["*.heiyu.space".into()]),
            ..LazycatRuntime::default()
        };
        assert_eq!(rt.match_domain("heiyu.space"), None);
        assert_eq!(
            rt.match_domain("app.heiyu.space"),
            Some("*.heiyu.space".into())
        );
    }

    #[test]
    fn control_domains_match_exact_and_subdomains_only() {
        for matched in [
            "lazycat.cloud",
            "API.LAZYCAT.CLOUD.",
            "a.b.lazycat.ai",
            "lazycatmicroserver.com",
            "push.lazycatmicroserver.com",
        ] {
            assert!(LazycatRuntime::is_control_domain(matched), "{matched}");
        }
        for missed in [
            "",
            "notlazycat.cloud",
            "lazycat.cloud.evil.test",
            ".lazycat.ai",
            "heiyu.space",
        ] {
            assert!(!LazycatRuntime::is_control_domain(missed), "{missed}");
        }
    }

    #[test]
    fn executable_matching_handles_windows_case_and_separators() {
        assert!(executable_matches(
            r"C:\Program Files\LazyCat\Client.EXE",
            "c:/program files/lazycat/client.exe",
            true
        ));
        assert!(executable_matches(
            r"\\?\C:\App\lzc.exe",
            r"c:\app\lzc.exe",
            true
        ));
        assert!(!executable_matches("/usr/bin/Lzc", "/usr/bin/lzc", false));
        assert!(executable_matches("/usr/bin/lzc", "/usr/bin/lzc", false));
        assert!(!executable_matches("", "/usr/bin/lzc", false));
    }

    #[test]
    fn virtual_ipv6_matches_only_fc03_1136_3800_slash_40() {
        for matched in [
            "fc03:1136:3800::1",
            "fc03:1136:38ca:62f9:5b27:512c:9963:0",
            "fc03:1136:38ff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let ip: IpAddr = matched.parse().unwrap();
            assert!(LazycatRuntime::is_virtual_ip(ip), "{matched}");
            assert!(LazycatRuntime::is_virtual_ip_host(matched), "{matched}");
            assert!(
                LazycatRuntime::is_virtual_ip_host(&format!("[{matched}]")),
                "{matched}"
            );
        }
        for missed in [
            "fc03:1136:37ff:ffff:ffff:ffff:ffff:ffff",
            "fc03:1136:3900::1",
            "fc00::1",
            "fd00::1",
            "192.168.1.1",
            "::ffff:192.168.1.1",
        ] {
            let ip: IpAddr = missed.parse().unwrap();
            assert!(!LazycatRuntime::is_virtual_ip(ip), "{missed}");
            assert!(!LazycatRuntime::is_virtual_ip_host(missed), "{missed}");
        }
    }

    #[test]
    fn force_fake_ip_matcher_tracks_enabled_and_domain_semantics() {
        let disabled = LazycatRuntime {
            enabled: false,
            domains: LazycatRuntime::compile_domains(&["*.heiyu.space".into()]),
            ..LazycatRuntime::default()
        };
        assert!(disabled.force_fake_ip_matcher().is_none());

        let empty = LazycatRuntime {
            enabled: true,
            domains: Vec::new(),
            ..LazycatRuntime::default()
        };
        assert!(empty.force_fake_ip_matcher().is_none());

        let active = LazycatRuntime {
            enabled: true,
            domains: LazycatRuntime::compile_domains(&[
                "*.heiyu.space".into(),
                "Box.Example.Test.".into(),
            ]),
            ..LazycatRuntime::default()
        };
        let matcher = active.force_fake_ip_matcher().unwrap();
        assert!(matcher.matches("app.wl2.heiyu.space"));
        assert!(matcher.matches("APP.WL2.HEIYU.SPACE."));
        assert!(!matcher.matches("heiyu.space"));
        assert!(matcher.matches("box.example.test"));
        assert!(!matcher.matches("sub.box.example.test"));

        let coexisting = LazycatRuntime {
            coexist: true,
            ..active
        };
        assert!(coexisting.force_fake_ip_matcher().is_none());
    }

    #[test]
    fn cidr_compilation_falls_back_when_empty_and_matches_v4_v6_and_hosts() {
        let fallback = LazycatRuntime {
            enabled: true,
            cidrs: LazycatRuntime::compile_cidrs(&[]),
            ..LazycatRuntime::default()
        };
        assert_eq!(
            fallback.match_ip("fc03:1136:38ca::1".parse().unwrap()),
            Some(VIRTUAL_IPV6_CIDR.into())
        );
        assert_eq!(fallback.match_ip("10.10.0.1".parse().unwrap()), None);

        let custom = LazycatRuntime {
            enabled: true,
            cidrs: LazycatRuntime::compile_cidrs(&[
                "".into(),
                "not-a-cidr".into(),
                "10.10.0.0/16".into(),
                " 192.168.1.5 ".into(),
                "[fc03:1136:3800::1]".into(),
                "fd12:3456::/32".into(),
            ]),
            ..LazycatRuntime::default()
        };
        assert_eq!(
            custom.match_ip("10.10.255.1".parse().unwrap()),
            Some("10.10.0.0/16".into())
        );
        assert_eq!(
            custom.match_ip("::ffff:10.10.0.9".parse().unwrap()),
            Some("10.10.0.0/16".into())
        );
        assert_eq!(
            custom.match_ip("192.168.1.5".parse().unwrap()),
            Some("192.168.1.5/32".into())
        );
        assert_eq!(custom.match_ip("192.168.1.6".parse().unwrap()), None);
        assert_eq!(
            custom.match_ip_host("[fc03:1136:3800::1]"),
            Some("fc03:1136:3800::1/128".into())
        );
        assert_eq!(
            custom.match_ip_host("fd12:3456::abcd"),
            Some("fd12:3456::/32".into())
        );
        assert_eq!(custom.match_ip_host("fc03:1136:3800::2"), None);
        assert_eq!(custom.match_ip_host("heiyu.space"), None);
    }
}
