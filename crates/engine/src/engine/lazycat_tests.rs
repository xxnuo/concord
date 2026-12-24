use std::collections::BTreeMap;
use std::sync::Arc;

use concord_common::{Address, CoreEvent, CoreOptions, EventSink};
use concord_platform::NativePlatform;
use concord_tunnel::LAZYCAT;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

use super::*;
use crate::accepted::LazycatPatch;

struct NoEvents;

impl EventSink for NoEvents {
    fn enabled(&self) -> bool {
        false
    }

    fn publish(&self, _event: CoreEvent) {}
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn apply_and_hot_patch_update_lazycat_without_reloading_runtime() {
    let home = tempfile::tempdir().unwrap();
    let engine = Engine::new(EngineConfig {
        sink: Arc::new(NoEvents),
        host: crate::HostProfile::native(),
        platform: Arc::new(NativePlatform::new()),
    });
    engine
        .init_async(home.path().to_str().unwrap(), 0)
        .await
        .unwrap();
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
            "  bypass-executable: /opt/lzc\n",
            "rules:\n",
            "  - MATCH,DIRECT\n",
        ),
    )
    .unwrap();
    engine
        .setup(SetupRequest {
            source: ProfileSource::Whole {
                path: home.path().join("config.yaml").to_string_lossy().into(),
            },
            selected: BTreeMap::new(),
            options: CoreOptions::default(),
        })
        .await
        .unwrap();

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
