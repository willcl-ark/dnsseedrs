use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    str::FromStr,
};

use base32ct::{Base32Unpadded, Encoding};
use curve25519_dalek::{edwards::CompressedEdwardsY, traits::IsIdentity};
use log::debug;
use network::{Network, TestnetVersion};
use p2p::{NetworkExt, ServiceFlags};
use sha3::{Digest, Sha3_256};

#[allow(clippy::upper_case_acronyms)]
#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub enum Host {
    Ipv4(Ipv4Addr),
    Ipv6(Ipv6Addr),
    CJDNS(Ipv6Addr),
    OnionV3(String),
    I2P(String),
}

#[derive(Clone, Debug, Eq, Hash, PartialEq)]
pub struct NodeAddress {
    pub host: Host,
    pub port: u16,
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum NodeTransport {
    Direct,
    Onion,
    I2P,
}

impl NodeTransport {
    pub fn from_host(host: &Host) -> Self {
        match host {
            Host::OnionV3(..) => Self::Onion,
            Host::I2P(..) => Self::I2P,
            Host::Ipv4(..) | Host::Ipv6(..) | Host::CJDNS(..) => Self::Direct,
        }
    }

    pub fn from_address(addr: &str) -> Result<Self, &'static str> {
        Ok(Self::from_host(&parse_address(addr)?.host))
    }

    pub fn as_sql(self) -> i64 {
        match self {
            Self::Direct => 0,
            Self::Onion => 1,
            Self::I2P => 2,
        }
    }
}

impl std::fmt::Display for NodeAddress {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.host {
            Host::Ipv4(ip) => write!(f, "{}:{}", ip, self.port),
            Host::Ipv6(ip) | Host::CJDNS(ip) => write!(f, "[{}]:{}", ip, self.port),
            Host::OnionV3(s) | Host::I2P(s) => write!(f, "{}:{}", s, self.port),
        }
    }
}

#[derive(Debug, Clone)]
pub struct NodeInfo {
    pub addr: NodeAddress,
    pub last_tried: u64,
    pub last_seen: u64,
    pub user_agent: String,
    pub services: u64,
    pub starting_height: i32,
    pub protocol_version: u32,
    pub try_count: i64,
    pub reliability_2h: f64,
    pub reliability_8h: f64,
    pub reliability_1d: f64,
    pub reliability_1w: f64,
    pub reliability_1m: f64,
}

impl NodeInfo {
    pub fn new(addr: String) -> Result<NodeInfo, String> {
        Self::construct(
            addr,
            0,
            0,
            "".to_string(),
            0,
            0,
            0,
            0,
            0.0,
            0.0,
            0.0,
            0.0,
            0.0,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn construct(
        addr_str: String,
        last_tried: u64,
        last_seen: u64,
        user_agent: String,
        services: u64,
        starting_height: i32,
        protocol_version: u32,
        try_count: i64,
        reliability_2h: f64,
        reliability_8h: f64,
        reliability_1d: f64,
        reliability_1w: f64,
        reliability_1m: f64,
    ) -> Result<NodeInfo, String> {
        match parse_address(&addr_str) {
            Ok(a) => Ok(NodeInfo {
                addr: a,
                last_tried,
                last_seen,
                user_agent,
                services,
                starting_height,
                protocol_version,
                try_count,
                reliability_2h,
                reliability_8h,
                reliability_1d,
                reliability_1w,
                reliability_1m,
            }),
            Err(e) => Err(e.to_string()),
        }
    }
}

pub fn parse_address(addr: &str) -> Result<NodeAddress, &'static str> {
    let addr_parse_res = SocketAddr::from_str(addr);
    if let Ok(parsed_addr) = addr_parse_res {
        let ip = parsed_addr.ip().to_canonical();
        if let IpAddr::V4(ip4) = ip {
            // Similar to is_global(), but not unstable only feature
            if ip4.octets()[0] == 0
                || ip4.is_private()
                || ip4.is_loopback()
                || ip4.is_link_local()
                || (ip4.octets()[0] == 192 && ip4.octets()[1] == 0 && ip4.octets()[2] == 0)
                || ip4.is_documentation()
                || ip4.octets()[0] >= 240
            {
                debug!("{} is not globally accessible", ip4);
                return Err("IPv4 addresses must be globally accessible");
            }
            return Ok(NodeAddress {
                host: Host::Ipv4(ip4),
                port: parsed_addr.port(),
            });
        }
        assert!(ip.is_ipv6());
        if let IpAddr::V6(ip6) = ip {
            // Similar to is_global(), but not unstable only feature
            if ip6.is_unspecified()
                || matches!(ip6.segments(), [0, 0, 0, 0, 0, 0xffff, _, _])
                || matches!(ip6.segments(), [0x64, 0xff9b, 1, _, _, _, _, _])
                || matches!(ip6.segments(), [0x100, 0, 0, 0, _, _, _, _])
                || (matches!(ip6.segments(), [0x2001, b, _, _, _, _, _, _] if b < 0x200)
                    && !(u128::from_be_bytes(ip6.octets())
                        == 0x2001_0001_0000_0000_0000_0000_0000_0001
                        || u128::from_be_bytes(ip6.octets())
                            == 0x2001_0001_0000_0000_0000_0000_0000_0002
                        || matches!(ip6.segments(), [0x2001, 3, _, _, _, _, _, _])
                        || matches!(ip6.segments(), [0x2001, 4, 0x112, _, _, _, _, _])
                        || matches!(ip6.segments(), [0x2001, b, _, _, _, _, _, _] if (0x20..=0x3f).contains(&b))))
                || matches!(ip6.segments(), [0x2002, _, _, _, _, _, _, _])
                || matches!(
                    ip6.segments(),
                    [0x2001, 0xdb8, ..] | [0x3fff, 0..=0x0fff, ..]
                )
                || matches!(ip6.segments(), [0x5f00, ..])
                || ip6.is_unique_local()
                || ip6.is_unicast_link_local()
            {
                // Check for CJDNS in fc00::/8
                if matches!(
                    ip6.octets(),
                    [0xfc, _, _, _, _, _, _, _, _, _, _, _, _, _, _, _]
                ) {
                    return Ok(NodeAddress {
                        host: Host::CJDNS(ip6),
                        port: parsed_addr.port(),
                    });
                }
                debug!("{} is not globally accessible or CJDNS", ip6);
                return Err("IPv6 addresses must be globally accessible or CJDNS");
            }
            return Ok(NodeAddress {
                host: Host::Ipv6(ip6),
                port: parsed_addr.port(),
            });
        }
    }
    let sp: Vec<&str> = addr.split(':').collect();
    if sp.len() != 2 {
        return Err("Invalid address, not IPv6 and multiple colons or colon not found");
    }
    let host = &sp[0];
    let port = sp[1].parse::<u16>().unwrap();
    if host.len() == 62 && host.ends_with(".onion") {
        let decoded = Base32Unpadded::decode_vec(&host[..56].to_ascii_lowercase())
            .map_err(|_| "Invalid onion encoding")?;
        if decoded[34] != 3 {
            return Err("Invalid onion version");
        }
        let checksum = Sha3_256::new()
            .chain_update(b".onion checksum")
            .chain_update(&decoded[..32])
            .chain_update([3])
            .finalize();
        if decoded[32..34] != checksum[..2] {
            return Err("Invalid onion checksum");
        }
        let key = CompressedEdwardsY(decoded[..32].try_into().unwrap());
        let point = key.decompress().ok_or("Invalid onion public key")?;
        // Tor requires a nonidentity point in the prime-order subgroup.
        if point.compress() != key || point.is_identity() || !point.is_torsion_free() {
            return Err("Invalid onion public key");
        }
        return Ok(NodeAddress {
            host: Host::OnionV3(host.to_string()),
            port,
        });
    }
    if host.len() == 60 && host.ends_with(".b32.i2p") {
        if port != 0 {
            return Err("I2P addresses must use port 0");
        }
        return Ok(NodeAddress {
            host: Host::I2P(host.to_string()),
            port,
        });
    }
    Err("Invalid address")
}

fn min_blocks(chain: &Network) -> i32 {
    match chain {
        Network::Bitcoin => 880000,
        Network::Testnet(TestnetVersion::V3) => 3600000,
        Network::Testnet(TestnetVersion::V4) => 65000,
        Network::Testnet(TestnetVersion::V5) => 8000,
        Network::Signet => 230000,
        _ => 1,
    }
}

pub const MAX_GOOD_LAST_SEEN_AGE_SECS: u64 = 3 * 24 * 60 * 60;

pub fn is_good(node: &NodeInfo, chain: &Network, now: u64) -> bool {
    match node.addr.host {
        Host::I2P(..) => {
            if node.addr.port != 0 {
                return false;
            }
        }
        _ => {
            if node.addr.port != chain.default_p2p_port() {
                return false;
            }
        }
    }
    if node.last_seen == 0 || now.saturating_sub(node.last_seen) > MAX_GOOD_LAST_SEEN_AGE_SECS {
        return false;
    }
    if !ServiceFlags::from(node.services).has(ServiceFlags::NETWORK) {
        return false;
    }
    if node.protocol_version < 70001 {
        return false;
    }
    if node.starting_height < min_blocks(chain) {
        return false;
    }

    if node.reliability_2h > 0.85 && node.try_count > 2 {
        return true;
    }
    if node.reliability_8h > 0.70 && node.try_count > 4 {
        return true;
    }
    if node.reliability_1d > 0.55 && node.try_count > 8 {
        return true;
    }
    if node.reliability_1w > 0.45 && node.try_count > 16 {
        return true;
    }
    if node.reliability_1m > 0.35 && node.try_count > 32 {
        return true;
    }

    false
}

#[derive(Clone)]
pub struct NetStatus {
    pub chain: Network,
    pub ipv4: bool,
    pub ipv6: bool,
    pub cjdns: bool,
    pub onion_proxy: Option<String>,
    pub i2p_proxy: Option<String>,
}

#[derive(Clone, Eq, Hash, PartialEq)]
pub enum BindProtocol {
    Udp,
    Tcp,
}

#[cfg(test)]
mod tests {
    use super::{is_good, parse_address, NodeInfo, MAX_GOOD_LAST_SEEN_AGE_SECS};
    use base32ct::{Base32Unpadded, Encoding};
    use curve25519_dalek::constants::{ED25519_BASEPOINT_POINT, EIGHT_TORSION};
    use network::Network;
    use p2p::ServiceFlags;
    use sha3::{Digest, Sha3_256};

    fn onion_address(key: [u8; 32], version: u8) -> String {
        let checksum = Sha3_256::new()
            .chain_update(b".onion checksum")
            .chain_update(key)
            .chain_update([version])
            .finalize();
        let mut address = key.to_vec();
        address.extend_from_slice(&checksum[..2]);
        address.push(version);
        format!("{}.onion:8333", Base32Unpadded::encode_string(&address))
    }

    #[test]
    fn validate_onion_envelope() {
        let valid = "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion:8333";
        assert!(parse_address(valid).is_ok());
        let uppercase = format!("{}.onion:8333", valid[..56].to_ascii_uppercase());
        assert!(parse_address(&uppercase).is_ok());
        assert!(parse_address(&valid.replacen('d', "!", 1)).is_err());
        assert!(parse_address(&valid.replacen('d', "e", 1)).is_err());
        let decoded = Base32Unpadded::decode_vec(&valid[..56]).unwrap();
        let key = decoded[..32].try_into().unwrap();
        assert!(parse_address(&onion_address(key, 3)).is_ok());
        assert!(parse_address(&onion_address(key, 2)).is_err());
    }

    #[test]
    fn reject_invalid_onion_keys_with_valid_checksums() {
        let mut identity = [0; 32];
        identity[0] = 1;
        let mixed_order = (ED25519_BASEPOINT_POINT + EIGHT_TORSION[1])
            .compress()
            .to_bytes();
        // y = p + 1 is a noncanonical encoding of the identity.
        let mut noncanonical = [0xff; 32];
        noncanonical[0] = 0xee;
        noncanonical[31] = 0x7f;
        for key in [[0; 32], identity, [2; 32], noncanonical, mixed_order] {
            let address = onion_address(key, 3);
            assert!(parse_address(&address).is_err(), "{address}");
        }
    }

    #[test]
    fn reject_reserved_ipv4() {
        for ip in [
            "240.0.0.0",
            "240.0.0.1",
            "250.1.2.3",
            "255.255.255.254",
            "255.255.255.255",
        ] {
            assert!(parse_address(&format!("{ip}:8333")).is_err(), "{ip}");
            assert!(
                parse_address(&format!("[::ffff:{ip}]:8333")).is_err(),
                "{ip}"
            );
        }
        assert!(parse_address("8.8.8.8:8333").is_ok());
        assert!(parse_address("[::ffff:8.8.8.8]:8333").is_ok());
    }

    #[test]
    fn require_i2p_port_zero() {
        let host = "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p";
        assert!(parse_address(&format!("{host}:0")).is_ok());
        assert!(parse_address(&format!("{host}:8333")).is_err());
        assert!(parse_address(&format!("{host}:1")).is_err());
    }

    #[test]
    fn is_good_requires_recent_last_seen() {
        let now = 1_790_000_000;
        let mut node = NodeInfo::new("8.8.8.8:8333".to_string()).unwrap();
        node.services = ServiceFlags::NETWORK.to_u64();
        node.protocol_version = 70016;
        node.starting_height = 900_000;
        node.try_count = 100;
        node.reliability_1m = 0.95;

        assert!(!is_good(&node, &Network::Bitcoin, now));

        node.last_seen = now - MAX_GOOD_LAST_SEEN_AGE_SECS;
        assert!(is_good(&node, &Network::Bitcoin, now));

        node.last_seen = now - MAX_GOOD_LAST_SEEN_AGE_SECS - 1;
        assert!(!is_good(&node, &Network::Bitcoin, now));
    }
}
