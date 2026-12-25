use std::sync::Arc;

use concord_common::{Outbound, OutboundKind, Tasks};
use concord_config::proxy::CommonOpts;

use crate::ctx::BuildError;
use crate::http::HttpProxy;
use crate::node::{Egress, Link};

pub fn build_plain_http(
    name: &str,
    proxy_addr: &str,
    username: &str,
    password: &str,
    tasks: &Tasks,
) -> Result<Arc<dyn Outbound>, BuildError> {
    let (host, port) = concord_common::addr::split_host_port(proxy_addr.trim())
        .filter(|(host, port)| !host.is_empty() && *port != 0)
        .ok_or_else(|| {
            BuildError::invalid(format!("invalid http proxy address: {proxy_addr:?}"))
        })?;
    let link = Link::plain_egress(Egress::new(name, &CommonOpts::default()), host, port, tasks);
    let auth = (!username.is_empty() || !password.is_empty())
        .then(|| (username.to_string(), password.to_string()));
    Ok(Arc::new(HttpProxy {
        info: link.egress.info(OutboundKind::Http, host, port, false),
        link,
        auth,
        headers: Vec::new(),
    }))
}

#[cfg(test)]
mod tests {
    use concord_common::{Address, DialCx, OutboundKind};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    use super::*;

    #[tokio::test]
    #[allow(clippy::disallowed_methods, reason = "a loopback proxy")]
    async fn plain_http_supports_one_sided_auth_and_ipv6_addr() {
        let tasks = crate::testing::test_tasks();
        assert!(build_plain_http("LAZYCAT", "", "", "", &tasks).is_err());
        assert!(build_plain_http("LAZYCAT", "127.0.0.1:0", "", "", &tasks).is_err());
        let v6 = build_plain_http("LAZYCAT", "[::1]:12345", "user", "", &tasks).unwrap();
        assert_eq!(v6.info().name.as_ref(), "LAZYCAT");
        assert_eq!(v6.info().addr.as_ref(), "[::1]:12345");
        assert_eq!(v6.info().kind, OutboundKind::Http);

        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = tokio::spawn(async move {
            let (mut far, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut byte = [0u8; 1];
                far.read_exact(&mut byte).await.unwrap();
                head.push(byte[0]);
            }
            far.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
            String::from_utf8(head).unwrap()
        });
        let outbound = build_plain_http(
            "LAZYCAT",
            &format!("127.0.0.1:{port}"),
            "",
            "secret",
            &tasks,
        )
        .unwrap();
        let env = crate::testing::test_env();
        let cx = DialCx::new(&env, concord_common::Initiator::Direct, None);
        let _stream = outbound
            .connect(&cx, &Address::new("box.heiyu.space", 443))
            .await
            .unwrap();
        let req = server.await.unwrap();
        assert!(req.starts_with("CONNECT box.heiyu.space:443 HTTP/1.1\r\n"));
        assert!(req.contains("Proxy-Authorization: Basic OnNlY3JldA==\r\n"));
    }
}
