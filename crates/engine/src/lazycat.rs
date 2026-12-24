use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use concord_common::Tasks;
use concord_common::addr::unmap_socket;
use concord_config::lazycat::LazycatConfig;
use concord_net::LoopbackGuard;
use concord_tunnel::{LAZYCAT, LazycatRuntime};

use crate::accepted::LazycatPatch;

pub(crate) fn assign(config: &mut LazycatConfig, patch: Option<&LazycatPatch>) {
    let Some(patch) = patch else {
        return;
    };
    if let Some(enable) = patch.enable {
        config.enable = enable;
    }
    if let Some(proxy_addr) = &patch.proxy_addr {
        config.proxy_addr = proxy_addr.trim().to_string();
    }
    if let Some(username) = &patch.username {
        config.username.clone_from(username);
    }
    if let Some(password) = &patch.password {
        config.password.clone_from(password);
    }
    if let Some(domains) = &patch.domains {
        config.domains.clone_from(domains);
    }
    if let Some(bypass) = &patch.bypass_executable {
        config.bypass_executable = bypass.trim().to_string();
    }
}

pub(crate) fn bypass_executables(config: &LazycatConfig) -> Vec<PathBuf> {
    if config.enable && !config.bypass_executable.is_empty() {
        vec![PathBuf::from(&config.bypass_executable)]
    } else {
        Vec::new()
    }
}

pub(crate) fn build_runtime(
    config: &LazycatConfig,
    loopback: Option<Arc<LoopbackGuard>>,
    tasks: &Tasks,
) -> LazycatRuntime {
    if !config.enable {
        return LazycatRuntime::default();
    }
    let addr_text = config.proxy_addr.trim();
    let proxy_addr = addr_text.parse::<SocketAddr>().ok().map(unmap_socket);
    let outbound = if addr_text.is_empty() {
        None
    } else {
        match concord_proxy::build_plain_http(
            LAZYCAT,
            addr_text,
            &config.username,
            &config.password,
            tasks,
        ) {
            Ok(outbound) => Some(outbound),
            Err(err) => {
                tracing::warn!("[Lazycat] invalid proxy-addr {addr_text:?}: {err}");
                None
            }
        }
    };
    let bypass_executable =
        (!config.bypass_executable.is_empty()).then(|| config.bypass_executable.clone());
    let direct = Some(concord_proxy::builtin::direct_with(
        "DIRECT",
        loopback,
        tasks.clone(),
    ));
    LazycatRuntime {
        enabled: true,
        proxy_addr,
        domains: LazycatRuntime::compile_domains(&config.domains),
        bypass_executable,
        outbound,
        direct,
    }
}
