use std::net::IpAddr;
use std::path::PathBuf;

use super::{Cond, Os, StrictRoute, Verdict, auto_route_ranges};
use crate::options::{Prefix, TunOptions};

fn p(text: &str) -> Prefix {
    Prefix::parse(text).unwrap()
}

fn contains_any(prefixes: &[Prefix], ip: &str) -> bool {
    let ip: IpAddr = ip.parse().unwrap();
    prefixes.iter().any(|prefix| prefix.contains(ip))
}

#[test]
fn force_include_routes_carve_ipv4_and_ipv6_out_of_private_excludes() {
    let options = TunOptions {
        auto_route: true,
        inet4_address: vec![p("198.18.0.1/30")],
        inet6_address: vec![p("fdfe:dcba:9876::1/126")],
        route_exclude_address: vec![p("10.0.0.0/8"), p("192.168.0.0/16"), p("fc00::/7")],
        force_include_routes: vec![
            p("10.10.0.0/16"),
            p("192.168.1.5/32"),
            p("fc03:1136:3800::/40"),
        ],
        ..TunOptions::default()
    };
    for os in [Os::Linux, Os::MacOs, Os::Windows] {
        let ranges = auto_route_ranges(&options, os);
        assert!(contains_any(&ranges, "10.10.1.2"), "{os:?}");
        assert!(!contains_any(&ranges, "10.11.1.2"), "{os:?}");
        assert!(contains_any(&ranges, "192.168.1.5"), "{os:?}");
        assert!(!contains_any(&ranges, "192.168.1.6"), "{os:?}");
        assert!(
            contains_any(&ranges, "fc03:1136:38ca:62f9:5b27:512c:9963:0"),
            "{os:?}"
        );
        assert!(!contains_any(&ranges, "fc00::1"), "{os:?}");
        assert!(!contains_any(&ranges, "fc03:1136:3900::1"), "{os:?}");
    }
}

#[test]
fn bypass_executables_get_self_weight_permits_for_both_families() {
    let strict = StrictRoute {
        if_index: 1,
        inet4: true,
        inet6: false,
        block_dns: true,
        bypass_executables: vec![PathBuf::from("sidecar.exe")],
    };
    let filters = strict.filters();
    let self_weight = filters
        .iter()
        .find(|spec| spec.conds == [Cond::SelfProcess])
        .unwrap()
        .weight;
    let bypass: Vec<_> = filters
        .into_iter()
        .filter(|spec| spec.conds == [Cond::BypassProcess(0)])
        .collect();
    assert_eq!(bypass.len(), 2);
    assert!(bypass.iter().all(|spec| {
        spec.weight == self_weight && spec.verdict == Verdict::Permit && spec.clear_action_right
    }));
}
