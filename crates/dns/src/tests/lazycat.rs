use super::*;

struct SuffixMatch(&'static str);

impl crate::DomainMatch for SuffixMatch {
    fn matches(&self, domain: &str) -> bool {
        domain
            .trim_end_matches('.')
            .to_ascii_lowercase()
            .ends_with(self.0)
    }
}

#[tokio::test]
async fn force_fake_ip_overrides_filter_and_updates_in_place() {
    let server = serve_udp(answer_with(Ipv4Addr::new(10, 9, 1, 1)), Duration::ZERO).await;
    let real = Some(ip("10.9.1.1"));

    let mut blacklist = fake_ip_config(server.udp_url());
    blacklist.fake_ip_filter = vec!["+.heiyu.space".into(), "+.lan".into()];
    let (resolver, _) = build(&blacklist);
    assert_eq!(
        first_a(&ask_a(&resolver, "app.wl2.heiyu.space").await),
        real
    );

    resolver.set_force_fake_ip(Some(Arc::new(SuffixMatch(".heiyu.space"))));
    let faked = first_a(&ask_a(&resolver, "app.wl2.heiyu.space").await).unwrap();
    assert!(resolver.is_fake_ip(faked));
    assert_eq!(first_a(&ask_a(&resolver, "nas.lan").await), real);

    resolver.set_force_fake_ip(None);
    assert_eq!(
        first_a(&ask_a(&resolver, "app.wl2.heiyu.space").await),
        real
    );

    let mut whitelist = fake_ip_config(server.udp_url());
    whitelist.fake_ip_filter = vec!["+.example.com".into()];
    whitelist.fake_ip_filter_mode = FakeIpFilterMode::Whitelist;
    let (resolver, _) = build(&whitelist);
    assert_eq!(
        first_a(&ask_a(&resolver, "app.wl2.heiyu.space").await),
        real
    );
    resolver.set_force_fake_ip(Some(Arc::new(SuffixMatch(".heiyu.space"))));
    assert!(resolver.is_fake_ip(first_a(&ask_a(&resolver, "app.wl2.heiyu.space").await).unwrap()));
    assert!(resolver.is_fake_ip(first_a(&ask_a(&resolver, "a.example.com").await).unwrap()));
    assert_eq!(first_a(&ask_a(&resolver, "other.test").await), real);

    let mut rules = fake_ip_config(server.udp_url());
    rules.fake_ip_filter_mode = FakeIpFilterMode::Rule;
    rules.fake_ip_filter_rules = ["DOMAIN-SUFFIX,heiyu.space,real-ip", "MATCH,fake-ip"]
        .iter()
        .map(|line| concord_config::parse_rule(line).unwrap())
        .collect();
    let (resolver, _) = build(&rules);
    assert_eq!(
        first_a(&ask_a(&resolver, "app.wl2.heiyu.space").await),
        real
    );
    resolver.set_force_fake_ip(Some(Arc::new(SuffixMatch(".heiyu.space"))));
    assert!(resolver.is_fake_ip(first_a(&ask_a(&resolver, "app.wl2.heiyu.space").await).unwrap()));
}
