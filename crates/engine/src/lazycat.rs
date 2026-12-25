use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use concord_common::Tasks;
use concord_common::addr::unmap_socket;
use concord_config::lazycat::LazycatConfig;
use concord_net::LoopbackGuard;
use concord_tun::Prefix;
use concord_tunnel::{LAZYCAT, LazycatRuntime};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct LazycatPatch {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enable: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub proxy_addr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub username: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub password: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub domains: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cidrs: Option<Vec<String>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bypass_executable: Option<String>,
}

pub(crate) fn merge_patch(into: &mut Option<Box<LazycatPatch>>, later: Option<&LazycatPatch>) {
    let Some(later) = later else {
        return;
    };
    fn take<T: Clone>(into: &mut Option<T>, from: &Option<T>) {
        if from.is_some() {
            into.clone_from(from);
        }
    }
    let current = into.get_or_insert_with(|| Box::new(LazycatPatch::default()));
    take(&mut current.enable, &later.enable);
    take(&mut current.proxy_addr, &later.proxy_addr);
    take(&mut current.username, &later.username);
    take(&mut current.password, &later.password);
    take(&mut current.domains, &later.domains);
    take(&mut current.cidrs, &later.cidrs);
    take(&mut current.bypass_executable, &later.bypass_executable);
}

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
    if let Some(cidrs) = &patch.cidrs {
        config.cidrs.clone_from(cidrs);
    }
    if let Some(bypass) = &patch.bypass_executable {
        config.bypass_executable = bypass.trim().to_string();
    }
}

pub(crate) fn reconcile(
    shared: &crate::apply::Shared,
    config: &mut LazycatConfig,
    patch: Option<&LazycatPatch>,
) -> bool {
    let mut next = config.clone();
    assign(&mut next, patch);
    if next == *config {
        return false;
    }
    *config = next;
    let runtime = build_runtime(config, shared.loopback.clone(), &shared.proxy_tasks.tasks());
    shared.tunnel.set_lazycat(runtime);
    true
}

pub(crate) fn bypass_executables(config: &LazycatConfig) -> Vec<PathBuf> {
    if config.enable && !config.bypass_executable.is_empty() {
        vec![PathBuf::from(&config.bypass_executable)]
    } else {
        Vec::new()
    }
}

pub(crate) fn forced_routes(config: &LazycatConfig) -> Vec<Prefix> {
    if !config.enable {
        return Vec::new();
    }
    LazycatRuntime::compile_cidrs(&config.cidrs)
        .into_iter()
        .filter_map(|cidr| Prefix::new(cidr.addr(), cidr.prefix()).map(|p| p.masked()))
        .collect()
}

pub(crate) fn needs_ipv6(forced: &[Prefix]) -> bool {
    forced.iter().any(|prefix| !prefix.is_ipv4())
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
        cidrs: LazycatRuntime::compile_cidrs(&config.cidrs),
        bypass_executable,
        outbound,
        direct,
    }
}
