use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lazycat_config_apply_and_hot_patch_updates_runtime_in_place() {
    let home = tempfile::tempdir().unwrap();
    let control = embedded();
    init(&control, home.path()).await;
    std::fs::write(
        home.path().join("config.yaml"),
        concat!(
            "mixed-port: 0\n",
            "lazycat:\n",
            "  enable: true\n",
            "  proxy-addr: 127.0.0.1:12345\n",
            "  username: u1\n",
            "  password: p1\n",
            "  domains:\n",
            "    - heiyu.space\n",
            "    - '*.heiyu.space'\n",
            "  cidrs:\n",
            "    - 10.10.0.0/16\n",
            "    - fc03:1136:3800::/40\n",
            "  bypass-executable: /opt/lzc\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ),
    )
    .unwrap();
    control
        .config_apply_as(Origin::Host, whole(home.path()))
        .await
        .unwrap();

    let (groups, states) = control.profile_proxies();
    assert!(
        groups
            .groups
            .iter()
            .all(|g| g.name != "LAZYCAT" && !g.all.iter().flatten().any(|n| n == "LAZYCAT"))
    );
    assert!(states.iter().all(|s| s.name != "LAZYCAT"));

    let patch: ConfigPatchParams = serde_json::from_value(serde_json::json!({
        "lazycat": {
            "enable": true,
            "proxy-addr": "127.0.0.1:23456",
            "username": "u2",
            "password": "p2",
            "domains": ["*.heiyu.space"],
            "cidrs": ["192.168.1.5", "fd12:3456::/32"],
            "bypass-executable": "/opt/lzc2"
        }
    }))
    .unwrap();
    control.config_patch(patch).await.unwrap();

    let (groups, states) = control.profile_proxies();
    assert!(
        groups
            .groups
            .iter()
            .all(|g| g.name != "LAZYCAT" && !g.all.iter().flatten().any(|n| n == "LAZYCAT"))
    );
    assert!(states.iter().all(|s| s.name != "LAZYCAT"));
    control.shutdown().await;
}
