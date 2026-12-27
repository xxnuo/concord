use crate::Map;
use crate::error::Result;
use crate::lenient::Fields;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LazycatConfig {
    pub enable: bool,
    pub coexist: bool,
    pub proxy_addr: String,
    pub username: String,
    pub password: String,
    pub domains: Vec<String>,
    pub cidrs: Vec<String>,
    pub bypass_executable: String,
}

impl LazycatConfig {
    pub fn read(map: &Map) -> Result<LazycatConfig> {
        let mut f = Fields::new(map, "lazycat", false);
        Ok(LazycatConfig {
            enable: f.boolean("enable")?,
            coexist: f.boolean("coexist")?,
            proxy_addr: f.string("proxy-addr")?.trim().to_string(),
            username: f.string("username")?,
            password: f.string("password")?,
            domains: f.strings("domains")?,
            cidrs: f.strings("cidrs")?,
            bypass_executable: f.string("bypass-executable")?.trim().to_string(),
        })
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn read(value: serde_json::Value) -> Result<LazycatConfig> {
        LazycatConfig::read(value.as_object().unwrap())
    }

    #[test]
    fn defaults_to_disabled_and_empty() {
        assert_eq!(read(json!({})).unwrap(), LazycatConfig::default());
    }

    #[test]
    fn reads_all_fields() {
        let cfg = read(json!({
            "enable": true,
            "coexist": true,
            "proxy-addr": " 127.0.0.1:12345 ",
            "username": "u",
            "password": "p",
            "domains": ["heiyu.space", "*.heiyu.space"],
            "cidrs": ["10.10.0.0/16", "192.168.1.5", "fc03:1136:3800::/40"],
            "bypass-executable": " /usr/bin/lzc-client ",
        }))
        .unwrap();
        assert!(cfg.enable);
        assert!(cfg.coexist);
        assert_eq!(cfg.proxy_addr, "127.0.0.1:12345");
        assert_eq!(cfg.username, "u");
        assert_eq!(cfg.password, "p");
        assert_eq!(cfg.domains, ["heiyu.space", "*.heiyu.space"]);
        assert_eq!(
            cfg.cidrs,
            ["10.10.0.0/16", "192.168.1.5", "fc03:1136:3800::/40"]
        );
        assert_eq!(cfg.bypass_executable, "/usr/bin/lzc-client");
    }

    #[test]
    fn rejects_invalid_field_types() {
        for bad in [
            json!({"enable": "maybe"}),
            json!({"proxy-addr": {"a": 1}}),
            json!({"domains": [{"a": 1}]}),
            json!({"cidrs": [{"a": 1}]}),
            json!({"bypass-executable": []}),
        ] {
            assert!(read(bad.clone()).is_err(), "{bad}");
        }
    }
}
