use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;

use concord_common::Outbound;
use concord_common::addr::unmap;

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

#[derive(Default)]
pub struct LazycatRuntime {
    pub enabled: bool,
    pub proxy_addr: Option<SocketAddr>,
    pub domains: Vec<LazycatDomain>,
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

    pub fn force_fake_ip_matcher(&self) -> Option<Arc<dyn concord_dns::DomainMatch>> {
        (self.enabled && !self.domains.is_empty()).then(|| {
            Arc::new(LazycatDomainMatcher {
                domains: self.domains.clone(),
            }) as Arc<dyn concord_dns::DomainMatch>
        })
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
        let trimmed = host.trim().trim_start_matches('[').trim_end_matches(']');
        trimmed
            .parse::<IpAddr>()
            .ok()
            .is_some_and(Self::is_virtual_ip)
    }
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
    }
}
