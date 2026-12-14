//! The signed directory policy document, validated at load exactly like the
//! Python `Policy` class, plus the `allows` decision with explicit-deny
//! precedence.

use pd_certs::peer_id;
use sha2::Digest;
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// `STEP`-adjacent constants mirrored from `directory.py`.
pub const MAX_POLICY_SECONDS: i64 = 86400;

/// `identifier` / SID / DN validators from the Python codebase.
pub fn sid(value: &str) -> bool {
    let parts: Vec<&str> = value.split('-').collect();
    parts.len() == 8
        && parts[0] == "S"
        && parts[1] == "1"
        && parts[2] == "5"
        && parts[3] == "21"
        && parts[4..].iter().all(|part| !part.is_empty() && part.chars().all(|c| c.is_ascii_digit()))
}

pub fn valid_dn(value: &str) -> bool {
    !value.is_empty() && value.len() <= 2048 && value.contains('=') && !value.contains('\0') && !value.contains('\r') && !value.contains('\n')
}

fn dns_name(value: &str) -> bool {
    let labels: Vec<&str> = value.split('.').collect();
    if labels.len() < 2 {
        return false;
    }
    labels.iter().all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && label.chars().next().map(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).unwrap_or(false)
            && label.chars().last().map(|c| c.is_ascii_lowercase() || c.is_ascii_digit()).unwrap_or(false)
            && label.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    })
}

fn hex_sha256(value: &str) -> bool {
    value.len() == 64 && value.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase())
}

/// One enrolled peer's signed record.
#[derive(Debug, Clone, Deserialize)]
pub struct PeerRecord {
    pub ip: String,
    pub port: u16,
    pub certificate: String,
}

/// One user account inside the policy.
#[derive(Debug, Clone, Deserialize)]
pub struct UserRecord {
    pub verifier: String,
    pub devices: Vec<String>,
    pub groups: Vec<String>,
    #[serde(default)]
    pub ad_sid: Option<String>,
    #[serde(default)]
    pub ad_dn: Option<String>,
}

/// One resource with its allow and deny rule maps.
#[derive(Debug, Clone, Deserialize)]
pub struct Resource {
    pub owner: String,
    pub allow: BTreeMap<String, Vec<String>>,
    pub deny: BTreeMap<String, Vec<String>>,
    #[serde(default)]
    pub sha256: Option<String>,
}

/// The optional live-AD configuration block.
#[derive(Debug, Clone, Deserialize)]
pub struct AdConfig {
    pub host: String,
    pub bind_dn: String,
    pub people_dn: String,
    pub ca_sha256: String,
    pub group_sids: BTreeMap<String, String>,
}

/// The full policy document.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PolicyDocument {
    pub revision: i64,
    pub expires: i64,
    pub peers: BTreeMap<String, PeerRecord>,
    pub users: BTreeMap<String, UserRecord>,
    pub resources: BTreeMap<String, Resource>,
    #[serde(default)]
    pub ad: Option<AdConfig>,
}

/// A loaded policy: the parsed document plus its SHA-256 stamp.
#[derive(Debug, Clone)]
pub struct Policy {
    pub document: PolicyDocument,
    pub stamp: String,
}

impl Policy {
    /// Parse and validate a raw JSON policy body, as `Policy(raw, now)` does.
    pub fn from_raw(raw: &[u8], now: i64) -> Result<Self, String> {
        let document: PolicyDocument =
            serde_json::from_slice(raw).map_err(|_| "Invalid policy fields.".to_string())?;
        let policy = Self { document, stamp: hex::encode(sha2::Sha256::digest(raw)) };
        policy.validate(now)?;
        Ok(policy)
    }

    fn validate(&self, now: i64) -> Result<(), String> {
        let document = &self.document;
        const AD_MESSAGE: &str = "Live AD requires a DC DNS name, scoped LDAP DNs and a signed CA bundle hash.";
        if let Some(ad) = &document.ad {
            if ad.host.len() > 253 || !dns_name(&ad.host)
                || !valid_dn(&ad.bind_dn)
                || !valid_dn(&ad.people_dn)
                || !hex_sha256(&ad.ca_sha256)
            {
                return Err(AD_MESSAGE.into());
            }
            if ad.group_sids.is_empty()
                || ad.group_sids.len() > 64
                || !ad.group_sids.iter().all(|(name, sid)| pd_common::identifier(name) && sid_ok(sid))
            {
                return Err("Live AD requires a signed alias-to-group SID map.".into());
            }
        }
        if !(1..(1 << 62)).contains(&document.revision) {
            return Err("Invalid policy revision.".into());
        }
        if !(now < document.expires && document.expires <= now + MAX_POLICY_SECONDS) {
            return Err("Policy expired or exceeds its permitted lifetime.".into());
        }
        if document.peers.is_empty() || document.peers.len() > 64 || document.users.len() > 256 || document.resources.len() > 256 {
            return Err("Invalid policy collection size.".into());
        }
        let mut endpoints = BTreeSet::new();
        for (peer, record) in &document.peers {
            let endpoint = private_endpoint(&record.ip, record.port).ok_or("Use a private IP literal and a port from 1024 to 65535.")?;
            if !endpoints.insert(endpoint) {
                return Err("Each peer requires a unique private endpoint.".into());
            }
            if record.certificate.len() >= 16000 {
                return Err("Each peer requires one leaf certificate.".into());
            }
            let parsed = pd_certs::from_pem(record.certificate.trim())
                .map_err(|_| "Each peer requires one leaf certificate.".to_string())?;
            let _ = pd_certs::parse_leaf(&parsed).map_err(|_| "Each peer requires a valid ML-DSA-65 leaf.".to_string())?;
            let actual = peer_id(&record.certificate).map_err(|_| "Each peer requires one leaf certificate.".to_string())?;
            if &actual != peer {
                return Err("Peer ID does not match the certificate fingerprint.".into());
            }
        }
        for (user, record) in &document.users {
            if !pd_common::identifier(user) {
                return Err("Invalid user record.".into());
            }
            if !document.peers.contains_key(&record.verifier) {
                return Err("Unknown identity verifier.".into());
            }
            if record.devices.is_empty() || record.devices.len() > 8 || !record.devices.iter().all(|d| document.peers.contains_key(d)) {
                return Err("Unknown or missing enrolled device.".into());
            }
            if record.groups.len() > 32 || !record.groups.iter().all(|g| pd_common::identifier(g)) {
                return Err("Invalid group list.".into());
            }
            if let Some(sid) = &record.ad_sid {
                if !sid_ok(sid) {
                    return Err("Invalid AD user SID.".into());
                }
            }
            if let Some(ad) = &document.ad {
                if record.ad_sid.is_none()
                    || record.ad_dn.as_deref().map(|dn| !valid_dn(dn) || !dn.to_lowercase().ends_with(&format!(",{}", ad.people_dn.to_lowercase()))).unwrap_or(true)
                {
                    return Err("Live AD users must have an immutable SID and a DN under the signed People OU.".into());
                }
            }
        }
        for (name, resource) in &document.resources {
            if !pd_common::identifier(name) || !document.peers.contains_key(&resource.owner) {
                return Err("Invalid resource fields.".into());
            }
            for rules in [&resource.allow, &resource.deny] {
                if rules.len() > 32 {
                    return Err("Invalid ACL rules.".into());
                }
                for (action, subjects) in rules {
                    if !pd_common::identifier(action) || subjects.len() > 64 {
                        return Err("Invalid ACL action or subject list.".into());
                    }
                    for subject in subjects {
                        let Some((kind, value)) = subject.split_once(':') else {
                            return Err("Invalid ACL principal.".into());
                        };
                        let groups_ok = document.ad.as_ref().map(|ad| ad.group_sids.contains_key(value)).unwrap_or(true);
                        let user_ok = document.ad.is_none()
                            && !document.users.get(value).map(|u| u.ad_sid.is_some()).unwrap_or(false);
                        let sid_ok_principal = kind == "sid" && sid_ok(value);
                        let id_ok = pd_common::identifier(value)
                            && ((kind == "group" && groups_ok) || (kind == "user" && user_ok));
                        if !(sid_ok_principal || id_ok) {
                            return Err("Use a valid ACL principal and map AD groups by SID.".into());
                        }
                    }
                }
            }
            if let Some(digest) = &resource.sha256 {
                if !hex_sha256(digest) {
                    return Err("Invalid resource digest.".into());
                }
            }
        }
        Ok(())
    }

    /// The Python `Policy.allows` decision: deny wins over allow, and the
    /// account's device must be enrolled.
    pub fn allows(&self, user: &str, device: &str, resource: &str, action: &str, groups: Option<&[String]>) -> bool {
        let Some(account) = self.document.users.get(user) else { return false };
        let Some(rules) = self.document.resources.get(resource) else { return false };
        if !account.devices.iter().any(|d| d == device) {
            return false;
        }
        let effective: Vec<String> = match groups {
            Some(groups) => groups.to_vec(),
            None => account.groups.clone(),
        };
        let mut principals = BTreeSet::new();
        principals.insert(match &account.ad_sid {
            Some(sid) => format!("sid:{sid}"),
            None => format!("user:{user}"),
        });
        for group in &effective {
            principals.insert(format!("group:{group}"));
        }
        let deny = rules.deny.get(action).cloned().unwrap_or_default();
        if principals.iter().any(|p| deny.contains(p)) {
            return false;
        }
        let allow = rules.allow.get(action).cloned().unwrap_or_default();
        principals.iter().any(|p| allow.contains(p))
    }

    /// Canonical JSON encoding with sorted keys, like `directory.encode`.
    pub fn encode(value: &Value) -> Vec<u8> {
        serde_json::to_vec(value).expect("serializable")
    }
}

/// `private_endpoint(host, port)` from `transport.py`.
pub fn private_endpoint(host: &str, port: u16) -> Option<String> {
    if host.contains('%') || !(1024..=65535).contains(&port) {
        return None;
    }
    let ip: std::net::IpAddr = host.parse().ok()?;
    let canonical = ip.to_string();
    if canonical != host {
        return None;
    }
    let private_v4 = matches!(ip, std::net::IpAddr::V4(v4) if v4.is_private() || v4.is_loopback());
    let private_v6 = matches!(ip, std::net::IpAddr::V6(v6) if v6.is_loopback() || is_ula(v6));
    if private_v4 || private_v6 {
        Some(format!("{host}:{port}"))
    } else {
        None
    }
}

fn is_ula(address: std::net::Ipv6Addr) -> bool {
    let segments = address.segments();
    (segments[0] & 0xfe00) == 0xfc00
}

fn sid_ok(value: &str) -> bool {
    sid(value) && !value.is_empty()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy_json(document: &str) -> Vec<u8> {
        document.as_bytes().to_vec()
    }

    fn sample_document() -> String {
        r#"{
            "revision": 1,
            "expires": 4102444800,
            "peers": {
                "p-aa": {"ip": "10.0.0.1", "port": 9443, "certificate": "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"}
            },
            "users": {
                "alice": {"verifier": "p-aa", "devices": ["p-aa"], "groups": ["staff"]}
            },
            "resources": {
                "handbook": {"owner": "p-aa", "allow": {"read": ["group:staff"]}, "deny": {"write": ["user:alice"]}}
            }
        }"#
        .to_string()
    }

    #[test]
    fn sid_and_dn_validators() {
        assert!(sid("S-1-5-21-1234-5678-9012-3456"));
        assert!(!sid("S-1-5-22-1234-5678-9012-3456"));
        assert!(!sid("S-1-5-21-1234-5678-9012"));
        assert!(valid_dn("CN=alice,OU=People"));
        assert!(!valid_dn("no-equals"));
        assert!(dns_name("dc1.example.com"));
        assert!(!dns_name("DC1.example.com"));
    }

    #[test]
    fn rejects_a_policy_whose_certificate_is_not_parseable() {
        let raw = policy_json(&sample_document());
        let error = Policy::from_raw(&raw, 4_102_444_800 - 3600).unwrap_err();
        assert!(error.contains("certificate") || error.contains("leaf"));
    }

    #[test]
    fn endpoint_must_be_private() {
        assert_eq!(private_endpoint("10.77.48.11", 9443), Some("10.77.48.11:9443".into()));
        assert_eq!(private_endpoint("127.0.0.1", 9443), Some("127.0.0.1:9443".into()));
        assert_eq!(private_endpoint("fc00::1", 9443), Some("fc00::1:9443".into()));
        assert_eq!(private_endpoint("8.8.8.8", 9443), None);
        assert_eq!(private_endpoint("10.0.0.1", 80), None);
        assert_eq!(private_endpoint("10.0.0.1%eth0", 9443), None);
    }
}