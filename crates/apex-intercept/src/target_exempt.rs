use crate::db::target_key;
use crate::intercept::Interceptor;
use crate::target::{normalize_target, TARGET_CIDR};
use ipnet::IpNet;
use std::collections::HashSet;
use std::net::IpAddr;
use std::sync::Arc;

#[derive(Debug, Clone, Default)]
pub struct Exemptions {
    pub derived: HashSet<String>,
    pub adb: HashSet<String>,
    pub stored: HashSet<String>,
    pub digest: String,
}

/// Parses `APEX_ADB_ENDPOINTS` (`host:port` CSV) for worker-only ADB exemptions.
/// Rejects empty entries, CIDRs, invalid/zero ports, bare hosts without port,
/// and non-public IP literals (metadata/link-local/multicast/unspecified) EXCEPT
/// standard private/loopback ADB bridge addresses (`127.0.0.1` / LAN IPs remain
/// rejected if link-local/metadata/multicast/unspecified).
pub fn parse_adb_endpoints(raw: &str) -> HashSet<String> {
    let mut out = HashSet::new();
    for part in raw.split(',') {
        let trimmed = part.trim();
        if trimmed.is_empty() || trimmed.contains('/') {
            continue;
        }
        let Some(t) = normalize_target(trimmed) else {
            continue;
        };
        if t.kind == TARGET_CIDR || t.port <= 0 || t.port > 65535 {
            continue;
        }
        if let Ok(ip) = t.host.parse::<IpAddr>() {
            let unmapped = match ip {
                IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
                v4 => v4,
            };
            let bad = match unmapped {
                IpAddr::V4(v4) => {
                    v4.is_link_local()
                        || v4.is_multicast()
                        || v4.is_unspecified()
                        || v4.is_broadcast()
                }
                IpAddr::V6(v6) => {
                    v6.is_multicast()
                        || v6.is_unspecified()
                        || (v6.segments()[0] & 0xffc0) == 0xfe80
                }
            };
            if bad {
                continue;
            }
        }
        out.insert(target_key(&t.host, t.port));
    }
    out
}

pub fn validate_exemption_host(host: &str) -> Result<(), String> {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return Err("exemption host cannot be empty".to_string());
    }
    if let Ok(ip) = trimmed.parse::<IpAddr>() {
        if voids_exemption_ip(ip) {
            return Err(format!("address {} cannot be exempt", ip));
        }
        return Ok(());
    }
    if let Ok(net) = trimmed.parse::<IpNet>() {
        if voids_exemption_ip(net.addr()) {
            return Err(format!("CIDR {} cannot be exempt", net));
        }
        return Ok(());
    }
    Ok(())
}

pub fn voids_exemption(ip_str: &str) -> bool {
    match ip_str.trim().parse::<IpAddr>() {
        Ok(ip) => voids_exemption_ip(ip),
        Err(_) => true,
    }
}

pub fn voids_exemption_ip(ip: IpAddr) -> bool {
    let ip = match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map(IpAddr::V4).unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    };
    match ip {
        IpAddr::V4(v4) => {
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_broadcast()
                || (v4.octets()[0] == 100 && (v4.octets()[1] & 0xc0) == 64) // CGNAT 100.64.0.0/10
        }
        IpAddr::V6(v6) => {
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (v6.segments()[0] & 0xfe00) == 0xfc00 // ULA fc00::/7
                || (v6.segments()[0] & 0xffc0) == 0xfe80 // link-local fe80::/10
        }
    }
}

impl Interceptor {
    pub fn set_derived_exemptions(&self, f: Option<Arc<dyn Fn() -> Vec<String> + Send + Sync>>) {
        let mut g = self.inner.write().unwrap();
        g.derived_exempt = f;
    }

    pub(crate) async fn load_exemptions(&self) -> Result<Exemptions, String> {
        let (list, digest) = self.targets.exemptions().await?;
        let mut stored = HashSet::with_capacity(list.len());
        for e in list {
            stored.insert(target_key(&e.host, e.port));
        }
        let mut derived = HashSet::new();
        let derived_fn = {
            let g = self.inner.read().unwrap();
            g.derived_exempt.clone()
        };
        if let Some(f) = derived_fn {
            for raw in f() {
                if let Some(t) = normalize_target(&raw) {
                    derived.insert(target_key(&t.host, t.port));
                    if t.port != 0 {
                        derived.insert(target_key(&t.host, 0));
                    }
                }
            }
        }
        let adb = std::env::var("APEX_ADB_ENDPOINTS")
            .ok()
            .map(|v| parse_adb_endpoints(&v))
            .unwrap_or_default();
        Ok(Exemptions {
            derived,
            adb,
            stored,
            digest,
        })
    }
}

#[cfg(test)]
mod adb_tests {
    use super::parse_adb_endpoints;

    #[test]
    fn adb_endpoints_require_port_and_reject_metadata_and_link_local() {
        let s = parse_adb_endpoints(
            "127.0.0.1:5037, adb.internal:5555, 169.254.169.254:5555, 224.0.0.1:5555, bare.host, 10.0.0.0/24",
        );
        assert!(s.contains("127.0.0.1:5037"));
        assert!(s.contains("adb.internal:5555"));
        assert!(!s.contains("169.254.169.254:5555"));
        assert!(!s.contains("224.0.0.1:5555"));
        assert!(!s.iter().any(|k| k.contains("bare.host")));
        assert_eq!(s.len(), 2);
    }
}
