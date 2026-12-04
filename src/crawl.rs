use crate::{
    common::{Host, NetStatus, NodeInfo, NodeTransport},
    db::{node_info_from_row, NODE_SELECT_COLUMNS},
};

use std::{
    collections::VecDeque,
    error::Error,
    net::{IpAddr, SocketAddr},
    str::FromStr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time,
};

use base32ct::{Base32Unpadded, Encoding};
use bip324::futures::Protocol as V2Protocol;
use bip324::io::Payload;
use log::{debug, info, warn};
use p2p::{
    address::{AddrV2, Address},
    message::{NetworkMessage, Pong, V1NetworkMessage, V2NetworkMessage, MAX_MSG_SIZE},
    message_network::{UserAgent, VersionMessage},
    Magic, NetworkExt, ProtocolVersion, ServiceFlags,
};
use rusqlite::{params, Connection, OptionalExtension};
use sha3::{Digest, Sha3_256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, BufReader as AsyncBufReader},
    net::TcpStream,
    sync::Semaphore,
    time::{interval, sleep, timeout},
};

const CRAWL_RETRY_WINDOW: time::Duration = time::Duration::from_secs(60 * 10);
const NEVER_SEEN_RETRY_CAP: time::Duration = time::Duration::from_secs(60 * 60 * 24 * 7);
const MAX_IDLE_WAIT: time::Duration = time::Duration::from_secs(5);
const MAX_ONION_CONCURRENCY: usize = 16;
const MAX_I2P_CONCURRENCY: usize = 8;
const LEASED_QUEUE_MULTIPLIER: usize = 8;
const LEASED_QUEUE_LOW_WATERMARK_DIVISOR: usize = 4;
const SOCKS5_TIMEOUT: time::Duration = time::Duration::from_secs(60);

#[derive(Clone, Copy)]
enum CrawlBucket {
    Fresh = 0,
    Seen = 1,
    NeverSeen = 2,
}

impl CrawlBucket {
    fn as_sql(self) -> i64 {
        self as i64
    }
}

struct CrawlRateLimiter {
    next_start: time::Instant,
    spacing: time::Duration,
}

impl CrawlRateLimiter {
    fn new(rate: u64) -> Self {
        let interval_nanos = (1_000_000_000_u64 / rate.max(1)).max(1);
        Self {
            next_start: time::Instant::now(),
            spacing: time::Duration::from_nanos(interval_nanos),
        }
    }

    async fn wait(&mut self) {
        let now = time::Instant::now();
        let delay = reserve_rate_slot(&mut self.next_start, now, self.spacing);
        if !delay.is_zero() {
            sleep(delay).await;
        }
    }
}

fn reserve_rate_slot(
    next_start: &mut time::Instant,
    now: time::Instant,
    spacing: time::Duration,
) -> time::Duration {
    let scheduled = (*next_start).max(now);
    let delay = scheduled.duration_since(now);
    *next_start = scheduled + spacing;
    delay
}

#[derive(Default)]
struct CrawlMinuteStats {
    attempts: AtomicU64,
    successes: AtomicU64,
    failures: AtomicU64,
    new_addrs: AtomicU64,
}

impl CrawlMinuteStats {
    fn record_attempt(&self) {
        self.attempts.fetch_add(1, Ordering::Relaxed);
    }

    fn record_result(&self, addrs: &[CrawledNode]) {
        let mut success = false;
        let mut failed = false;
        let mut new_addrs = 0_u64;

        for crawled in addrs {
            match crawled {
                CrawledNode::Failed(..) => failed = true,
                CrawledNode::UpdatedInfo(..) => success = true,
                CrawledNode::NewNode(..) => new_addrs += 1,
            }
        }

        if success {
            self.successes.fetch_add(1, Ordering::Relaxed);
        }
        if failed {
            self.failures.fetch_add(1, Ordering::Relaxed);
        }
        if new_addrs > 0 {
            self.new_addrs.fetch_add(new_addrs, Ordering::Relaxed);
        }
    }
}

#[derive(Clone, Copy)]
struct CrawlSlots {
    global: usize,
    onion: usize,
    i2p: usize,
}

#[derive(Default)]
struct LeasedNodeQueues {
    direct: VecDeque<NodeInfo>,
    onion: VecDeque<NodeInfo>,
    i2p: VecDeque<NodeInfo>,
}

struct CrawlInfo {
    node_info: NodeInfo,
    age: u64,
}

enum CrawledNode {
    Failed(CrawlInfo),
    UpdatedInfo(CrawlInfo),
    NewNode(CrawlInfo, u64),
}

#[derive(Debug)]
struct V2ConnectError {}
impl std::fmt::Display for V2ConnectError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Faled to connect to peer with P2Pv2")
    }
}
impl Error for V2ConnectError {}

#[derive(Debug)]
struct NetNotAvailableError {}
impl std::fmt::Display for NetNotAvailableError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Network not available")
    }
}
impl Error for NetNotAvailableError {}

async fn socks5_connect(
    sock: &mut TcpStream,
    destination: &str,
    port: u16,
) -> Result<(), std::io::Error> {
    // Send first socks message
    // Version (0x05) | Num Auth Methods (0x01) | Auth Method NoAuth (0x00)
    sock.write_all(&[0x05, 0x01, 0x00]).await?;
    sock.flush().await?;

    // Get Server's chosen auth method
    let mut server_auth_method: [u8; 2] = [0; 2];
    sock.read_exact(&mut server_auth_method).await?;
    if server_auth_method[0] != 0x05 {
        return Err(std::io::Error::other(
            "Server responded with unexpected Socks version",
        ));
    }
    if server_auth_method[1] != 0x00 {
        return Err(std::io::Error::other(
            "Server responded with unsupported auth method",
        ));
    }

    // Send request
    // Version (0x05) | Connect Command (0x01) | Reserved (0x00) | Domain name address type (0x03)
    sock.write_all(&[0x05, 0x01, 0x00, 0x03]).await?;
    // The destination we want the server to connect to
    sock.write_all(&[u8::try_from(destination.len()).unwrap()])
        .await?;
    sock.write_all(destination.as_bytes()).await?;
    sock.write_all(&port.to_be_bytes()).await?;
    sock.flush().await?;

    // Get reply
    let mut server_reply: [u8; 4] = [0; 4];
    sock.read_exact(&mut server_reply).await?;
    if server_reply[0] != 0x05 {
        return Err(std::io::Error::other(
            "Server responded with unsupported auth method",
        ));
    }
    if server_reply[1] != 0x00 {
        return Err(std::io::Error::other(
            "Server could not connect to destination",
        ));
    }
    if server_reply[2] != 0x00 {
        return Err(std::io::Error::other(
            "Server responded with unexpected reserved value",
        ));
    }
    if server_reply[3] == 0x01 {
        let mut server_bound_addr: [u8; 4] = [0; 4];
        sock.read_exact(&mut server_bound_addr).await?;
    } else if server_reply[3] == 0x03 {
        let mut server_bound_addr_len: [u8; 1] = [0; 1];
        sock.read_exact(&mut server_bound_addr_len).await?;
        let mut server_bound_addr = vec![0u8; usize::from(server_bound_addr_len[0])];
        sock.read_exact(&mut server_bound_addr).await?;
    } else if server_reply[3] == 0x04 {
        let mut server_bound_addr: [u8; 16] = [0; 16];
        sock.read_exact(&mut server_bound_addr).await?;
    }
    let mut server_bound_port: [u8; 2] = [0; 2];
    sock.read_exact(&mut server_bound_port).await?;

    Ok(())
}

async fn socks5_connect_with_timeout(
    sock: &mut TcpStream,
    destination: &str,
    port: u16,
) -> Result<(), std::io::Error> {
    match timeout(SOCKS5_TIMEOUT, socks5_connect(sock, destination, port)).await {
        Ok(Ok(())) => Ok(()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "SOCKS5 handshake timed out",
        )),
    }
}

async fn get_node_addrs_v1(
    sock: &mut TcpStream,
    node: &NodeInfo,
    net_status: &NetStatus,
    tried_timestamp: u64,
    age: u64,
) -> Result<Vec<CrawledNode>, std::io::Error> {
    let mut ret_addrs = Vec::<CrawledNode>::new();
    let mut write_buf = Vec::<u8>::new();
    let (mut read_sock, mut write_sock) = sock.split();

    let net_magic = net_status.chain.default_network_magic();

    // Prep Version message
    let addr_them = match &node.addr.host {
        Host::Ipv4(ip) => Address {
            services: ServiceFlags::NONE,
            address: ip.to_ipv6_mapped().segments(),
            port: node.addr.port,
        },
        Host::Ipv6(ip) => Address {
            services: ServiceFlags::NONE,
            address: ip.segments(),
            port: node.addr.port,
        },
        Host::OnionV3(..) | Host::I2P(..) | Host::CJDNS(..) => Address {
            services: ServiceFlags::NONE,
            address: [0, 0, 0, 0, 0, 0, 0, 0],
            port: node.addr.port,
        },
    };
    let addr_me = Address {
        services: ServiceFlags::NONE,
        address: [0, 0, 0, 0, 0, 0, 0, 0],
        port: 0,
    };
    let ver_msg = VersionMessage {
        version: ProtocolVersion::WTXID_RELAY_VERSION,
        services: ServiceFlags::NONE,
        timestamp: i64::try_from(
            time::SystemTime::now()
                .duration_since(time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap(),
        receiver: addr_them,
        sender: addr_me,
        nonce: 0,
        user_agent: UserAgent::from_nonstandard(&"/crawlrs:0.2.0/"),
        start_height: -1,
        relay: false,
    };

    // Send version message
    encoding::encode_to_writer(
        &V1NetworkMessage::new(net_magic, NetworkMessage::Version(ver_msg)),
        &mut write_buf,
    )?;

    // Send sendaddrv2 message
    encoding::encode_to_writer(
        &V1NetworkMessage::new(net_magic, NetworkMessage::SendAddrV2 {}),
        &mut write_buf,
    )?;
    write_sock.write_all(&write_buf).await?;
    write_sock.flush().await?;
    write_buf.clear();

    // Receive loop
    let mut reader = AsyncBufReader::new(&mut read_sock);
    loop {
        // Because I can't figure out how to use an async socket with rust-bitcoin's
        // consensus_decode, we're going to read each message with a little bit of decoding
        // from the socket ourselves, then pass it own to consensus_decode

        // Find the magic, always 4 bytes
        let mut msg = vec![0_u8; 4];
        reader.read_exact(msg.as_mut_slice()).await?;
        while msg.as_slice() != <Magic as AsRef<[u8]>>::as_ref(&net_magic) {
            // Remove first byte
            msg.drain(0..1);
            let mut next_byte = [0_u8; 1];
            reader.read_exact(&mut next_byte).await?;
            msg.extend(next_byte);
        }

        // Read command, always 12 bytes
        let mut cmd = [0_u8; 12];
        reader.read_exact(&mut cmd).await?;
        msg.extend(cmd);

        // Read data length
        let mut len_bytes = [0_u8; 4];
        reader.read_exact(&mut len_bytes).await?;
        let data_len = u32::from_le_bytes(len_bytes);
        msg.extend(len_bytes);
        if data_len as usize > MAX_MSG_SIZE {
            return Err(std::io::Error::other("Message exceeds max length"));
        }

        // Read the data
        let mut data: Vec<u8> = vec![0; data_len as usize];
        reader.read_exact(data.as_mut_slice()).await?;
        msg.extend(data);

        // Read the checksum, always 4 bytes
        let mut checksum = [0_u8; 4];
        reader.read_exact(&mut checksum).await?;
        msg.extend(checksum);

        // Now let rust-bitcoin do its decoding
        let msg = match encoding::decode_from_slice::<V1NetworkMessage>(&msg) {
            Ok(m) => m,
            Err(e) => {
                return Err(std::io::Error::other(e.to_string()));
            }
        };
        match msg.payload() {
            NetworkMessage::Version(ver) => {
                // Send verack
                encoding::encode_to_writer(
                    &V1NetworkMessage::new(net_magic, NetworkMessage::Verack {}),
                    &mut write_buf,
                )?;

                // Send getaddr
                encoding::encode_to_writer(
                    &V1NetworkMessage::new(net_magic, NetworkMessage::GetAddr {}),
                    &mut write_buf,
                )?;

                let mut new_info = node.clone();
                new_info.last_tried = tried_timestamp;
                new_info.last_seen = time::SystemTime::now()
                    .duration_since(time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                new_info.user_agent = ver.user_agent.to_string();
                new_info.services = ver.services.to_u64();
                new_info.starting_height = ver.start_height;
                new_info.protocol_version = u32::from(ver.version);
                ret_addrs.push(CrawledNode::UpdatedInfo(CrawlInfo {
                    node_info: new_info,
                    age: success_reliability_age(node, age),
                }));
            }
            NetworkMessage::Addr(addrs) => {
                debug!("Received addrv1 from {}", node.addr);
                for a in &addrs.0 {
                    if let Ok(s) = a.address.socket_addr() {
                        if let Ok(mut new_info) = NodeInfo::new(s.to_string()) {
                            new_info.services = a.address.services.to_u64();
                            ret_addrs.push(CrawledNode::NewNode(
                                CrawlInfo {
                                    node_info: new_info,
                                    age: 0,
                                },
                                tried_timestamp,
                            ));
                        }
                    };
                }
                break;
            }
            NetworkMessage::AddrV2(addrs) => {
                debug!("Received addrv2 from {}", node.addr);
                for a in &addrs.0 {
                    let addrstr = match a.addr {
                        AddrV2::Ipv4(..) | AddrV2::Ipv6(..) => match a.socket_addr() {
                            Ok(s) => Ok(s.to_string()),
                            Err(..) => Err("IP type address couldn't be turned into SocketAddr"),
                        },
                        AddrV2::Cjdns(ip) => Ok(format!("[{}]:{}", ip, a.port)),
                        AddrV2::TorV3(host) => {
                            let mut to_hash: Vec<u8> = vec![];
                            to_hash.extend_from_slice(b".onion checksum");
                            to_hash.extend_from_slice(&host);
                            to_hash.push(0x03);
                            let checksum = Sha3_256::new().chain_update(to_hash).finalize();

                            let mut to_enc: Vec<u8> = vec![];
                            to_enc.extend_from_slice(&host);
                            to_enc.extend_from_slice(&checksum[0..2]);
                            to_enc.push(0x03);

                            Ok(format!(
                                "{}.onion:{}",
                                Base32Unpadded::encode_string(&to_enc).trim_matches(char::from(0)),
                                a.port
                            )
                            .to_string())
                        }
                        AddrV2::I2p(host) => Ok(format!(
                            "{}.b32.i2p:0",
                            Base32Unpadded::encode_string(&host)
                        )),
                        _ => Err("unknown"),
                    };
                    match addrstr {
                        Ok(s) => {
                            if let Ok(mut new_info) = NodeInfo::new(s.to_string()) {
                                new_info.services = a.services.to_u64();
                                ret_addrs.push(CrawledNode::NewNode(
                                    CrawlInfo {
                                        node_info: new_info,
                                        age: 0,
                                    },
                                    tried_timestamp,
                                ));
                            }
                        }
                        Err(e) => debug!("Error: {e}"),
                    }
                }
                break;
            }
            NetworkMessage::Ping(ping) => {
                encoding::encode_to_writer(
                    &V1NetworkMessage::new(net_magic, NetworkMessage::Pong(Pong::from_ping(ping))),
                    &mut write_buf,
                )?;
            }
            _ => (),
        };
        write_sock.write_all(&write_buf).await?;
        write_sock.flush().await?;
        write_buf.clear();
    }
    Ok(ret_addrs)
}

fn v2_payload(msg: NetworkMessage) -> Payload {
    Payload::genuine(encoding::encode_to_vec(&V2NetworkMessage::new(msg)))
}

async fn get_node_addrs_v2(
    sock: &mut TcpStream,
    node: &NodeInfo,
    net_status: &NetStatus,
    tried_timestamp: u64,
    age: u64,
) -> Result<Vec<CrawledNode>, Box<dyn Error + Send>> {
    let mut ret_addrs = Vec::<CrawledNode>::new();
    let mut write_buf = Vec::<u8>::new();

    // Prep Version message
    let addr_them = match &node.addr.host {
        Host::Ipv4(ip) => Address {
            services: ServiceFlags::NONE,
            address: ip.to_ipv6_mapped().segments(),
            port: node.addr.port,
        },
        Host::Ipv6(ip) => Address {
            services: ServiceFlags::NONE,
            address: ip.segments(),
            port: node.addr.port,
        },
        Host::OnionV3(..) | Host::I2P(..) | Host::CJDNS(..) => Address {
            services: ServiceFlags::NONE,
            address: [0, 0, 0, 0, 0, 0, 0, 0],
            port: node.addr.port,
        },
    };
    let addr_me = Address {
        services: ServiceFlags::NONE,
        address: [0, 0, 0, 0, 0, 0, 0, 0],
        port: 0,
    };
    let ver_msg = VersionMessage {
        version: ProtocolVersion::WTXID_RELAY_VERSION,
        services: ServiceFlags::NONE,
        timestamp: i64::try_from(
            time::SystemTime::now()
                .duration_since(time::UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap(),
        receiver: addr_them,
        sender: addr_me,
        nonce: 0,
        user_agent: UserAgent::from_nonstandard(&"/crawlrs:0.2.0/"),
        start_height: -1,
        relay: false,
    };

    let (read_sock, write_sock) = sock.split();
    let reader = AsyncBufReader::new(read_sock);
    let mut protocol = match V2Protocol::new(
        net_status.chain.default_network_magic(),
        bip324::Role::Initiator,
        None,
        None, // no garbage or decoys
        reader,
        write_sock,
    )
    .await
    {
        Ok(p) => p,
        Err(e) => {
            debug!("V2 Connection failed {}", e);
            return Err(Box::new(V2ConnectError {}));
        }
    };

    // Send version and sendaddrv2 messages
    if let Err(e) = protocol
        .write(&v2_payload(NetworkMessage::Version(ver_msg)))
        .await
    {
        return Err(Box::new(std::io::Error::other(e.to_string())));
    }
    if let Err(e) = protocol
        .write(&v2_payload(NetworkMessage::SendAddrV2))
        .await
    {
        return Err(Box::new(std::io::Error::other(e.to_string())));
    }
    write_buf.clear();

    // Receive loop
    loop {
        let response = match protocol.read().await {
            Ok(r) => r,
            Err(e) => {
                return Err(Box::new(std::io::Error::other(e.to_string())));
            }
        };
        let msg = match encoding::decode_from_slice::<V2NetworkMessage>(response.contents()) {
            Ok(m) => m.into_payload(),
            Err(e) => {
                return Err(Box::new(std::io::Error::other(e.to_string())));
            }
        };
        match msg {
            NetworkMessage::Version(ver) => {
                // Send verack and getaddr
                if let Err(e) = protocol.write(&v2_payload(NetworkMessage::Verack)).await {
                    return Err(Box::new(std::io::Error::other(e.to_string())));
                }
                if let Err(e) = protocol.write(&v2_payload(NetworkMessage::GetAddr)).await {
                    return Err(Box::new(std::io::Error::other(e.to_string())));
                }

                let mut new_info = node.clone();
                new_info.last_tried = tried_timestamp;
                new_info.last_seen = time::SystemTime::now()
                    .duration_since(time::UNIX_EPOCH)
                    .unwrap()
                    .as_secs();
                new_info.user_agent = ver.user_agent.to_string();
                new_info.services = ver.services.to_u64();
                new_info.starting_height = ver.start_height;
                new_info.protocol_version = u32::from(ver.version);
                ret_addrs.push(CrawledNode::UpdatedInfo(CrawlInfo {
                    node_info: new_info,
                    age: success_reliability_age(node, age),
                }));
            }
            NetworkMessage::Addr(addrs) => {
                debug!("Received addrv1 from {}", node.addr);
                for a in &addrs.0 {
                    if let Ok(s) = a.address.socket_addr() {
                        if let Ok(mut new_info) = NodeInfo::new(s.to_string()) {
                            new_info.services = a.address.services.to_u64();
                            ret_addrs.push(CrawledNode::NewNode(
                                CrawlInfo {
                                    node_info: new_info,
                                    age: 0,
                                },
                                tried_timestamp,
                            ));
                        }
                    };
                }
                break;
            }
            NetworkMessage::AddrV2(addrs) => {
                debug!("Received addrv2 from {}", node.addr);
                for a in &addrs.0 {
                    let addrstr = match a.addr {
                        AddrV2::Ipv4(..) | AddrV2::Ipv6(..) => match a.socket_addr() {
                            Ok(s) => Ok(s.to_string()),
                            Err(..) => Err("IP type address couldn't be turned into SocketAddr"),
                        },
                        AddrV2::Cjdns(ip) => Ok(format!("[{}]:{}", ip, a.port)),
                        AddrV2::TorV3(host) => {
                            let mut to_hash: Vec<u8> = vec![];
                            to_hash.extend_from_slice(b".onion checksum");
                            to_hash.extend_from_slice(&host);
                            to_hash.push(0x03);
                            let checksum = Sha3_256::new().chain_update(to_hash).finalize();

                            let mut to_enc: Vec<u8> = vec![];
                            to_enc.extend_from_slice(&host);
                            to_enc.extend_from_slice(&checksum[0..2]);
                            to_enc.push(0x03);

                            Ok(format!(
                                "{}.onion:{}",
                                Base32Unpadded::encode_string(&to_enc).trim_matches(char::from(0)),
                                a.port
                            )
                            .to_string())
                        }
                        AddrV2::I2p(host) => Ok(format!(
                            "{}.b32.i2p:0",
                            Base32Unpadded::encode_string(&host)
                        )),
                        _ => Err("unknown"),
                    };
                    match addrstr {
                        Ok(s) => {
                            if let Ok(mut new_info) = NodeInfo::new(s.to_string()) {
                                new_info.services = a.services.to_u64();
                                ret_addrs.push(CrawledNode::NewNode(
                                    CrawlInfo {
                                        node_info: new_info,
                                        age: 0,
                                    },
                                    tried_timestamp,
                                ));
                            }
                        }
                        Err(e) => debug!("Error: {e}"),
                    }
                }
                break;
            }
            NetworkMessage::Ping(ping) => {
                if let Err(e) = protocol
                    .write(&v2_payload(NetworkMessage::Pong(Pong::from_ping(&ping))))
                    .await
                {
                    return Err(Box::new(std::io::Error::other(e.to_string())));
                }
            }
            _ => (),
        };
        write_buf.clear();
    }
    Ok(ret_addrs)
}

async fn connect_node(
    node: &NodeInfo,
    net_status: &NetStatus,
) -> Result<TcpStream, Box<dyn Error + Send + Sync>> {
    match node.addr.host {
        Host::Ipv4(ip) if net_status.ipv4 => Ok(timeout(
            time::Duration::from_secs(10),
            TcpStream::connect(&SocketAddr::new(IpAddr::V4(ip), node.addr.port)),
        )
        .await??),
        Host::Ipv6(ip) if net_status.ipv6 => Ok(timeout(
            time::Duration::from_secs(10),
            TcpStream::connect(&SocketAddr::new(IpAddr::V6(ip), node.addr.port)),
        )
        .await??),
        Host::CJDNS(ip) if net_status.cjdns => Ok(timeout(
            time::Duration::from_secs(10),
            TcpStream::connect(&SocketAddr::new(IpAddr::V6(ip), node.addr.port)),
        )
        .await??),
        Host::OnionV3(ref host) if net_status.onion_proxy.is_some() => {
            let proxy_addr = net_status.onion_proxy.as_ref().unwrap();
            let mut stream = timeout(
                time::Duration::from_secs(10),
                TcpStream::connect(&SocketAddr::from_str(proxy_addr).unwrap()),
            )
            .await?;
            if let Ok(mut_stream) = &mut stream {
                let cr = socks5_connect_with_timeout(mut_stream, host, node.addr.port).await;
                match cr {
                    Ok(_) => Ok(stream?),
                    Err(e) => Err(Box::new(e)),
                }
            } else {
                Ok(stream?)
            }
        }
        Host::I2P(ref host) if net_status.i2p_proxy.is_some() => {
            let proxy_addr = net_status.i2p_proxy.as_ref().unwrap();
            let mut stream = timeout(
                time::Duration::from_secs(10),
                TcpStream::connect(&SocketAddr::from_str(proxy_addr).unwrap()),
            )
            .await?;
            if let Ok(mut_stream) = &mut stream {
                let cr = socks5_connect_with_timeout(mut_stream, host, node.addr.port).await;
                match cr {
                    Ok(_) => Ok(stream?),
                    Err(e) => Err(Box::new(e)),
                }
            } else {
                Ok(stream?)
            }
        }
        _ => Err(Box::new(NetNotAvailableError {})),
    }
}

async fn crawl_node(node: &NodeInfo, net_status: NetStatus) -> Vec<CrawledNode> {
    let tried_timestamp = time::SystemTime::now()
        .duration_since(time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let age = crawl_age(node.last_tried, tried_timestamp);
    let mut ret_addrs = Vec::<CrawledNode>::new();

    debug!("Trying {}, current try = {}", node.addr, node.try_count + 1);

    let v2_conn_res = connect_node(node, &net_status).await;
    if let Err(v2_conn_err) = v2_conn_res {
        if v2_conn_err.is::<NetNotAvailableError>() {
            debug!("Network not available for {}", node.addr);
        } else {
            let mut node_info = node.clone();
            node_info.last_tried = tried_timestamp;
            ret_addrs.push(CrawledNode::Failed(CrawlInfo { node_info, age }));
            debug!("Failed connect: {}", node.addr);
        }
        return ret_addrs;
    }
    let mut v2_sock = v2_conn_res.unwrap();

    debug!("Connected to {} for v2 crawl", node.addr);

    match timeout(
        time::Duration::from_secs(30),
        get_node_addrs_v2(&mut v2_sock, node, &net_status, tried_timestamp, age),
    )
    .await
    {
        Ok(v1_ret) => match v1_ret {
            Ok(r) => ret_addrs.extend(r),
            Err(v2_err) => {
                if !v2_err.is::<V2ConnectError>() {
                    let mut node_info = node.clone();
                    node_info.last_tried = tried_timestamp;
                    ret_addrs.push(CrawledNode::Failed(CrawlInfo { node_info, age }));
                    debug!("Failed crawl: {}, {}", node.addr, v2_err);
                    let _ = v2_sock.shutdown().await;
                    return ret_addrs;
                }
            }
        },
        Err(_) => {
            debug!("{} v2 connection timed out", node.addr);
        }
    };
    let _ = v2_sock.shutdown().await;

    if ret_addrs.is_empty() {
        // Only timeout or V2ConnectError failures, so try v1
        let v1_conn_res = connect_node(node, &net_status).await;
        if v1_conn_res.is_err() {
            let mut node_info = node.clone();
            node_info.last_tried = tried_timestamp;
            ret_addrs.push(CrawledNode::Failed(CrawlInfo { node_info, age }));
            debug!("Failed connect: {}", node.addr);
            return ret_addrs;
        }
        let mut v1_sock = v1_conn_res.unwrap();

        debug!("Connected to {} for v1 crawl", node.addr);

        match timeout(
            time::Duration::from_secs(30),
            get_node_addrs_v1(&mut v1_sock, node, &net_status, tried_timestamp, age),
        )
        .await
        {
            Ok(v1_ret) => match v1_ret {
                Ok(r) => ret_addrs.extend(r),
                Err(v1_err) => {
                    let mut node_info = node.clone();
                    node_info.last_tried = tried_timestamp;
                    ret_addrs.push(CrawledNode::Failed(CrawlInfo { node_info, age }));
                    debug!("Failed crawl: {}, {}", node.addr, v1_err);
                    let _ = v1_sock.shutdown().await;
                    return ret_addrs;
                }
            },
            Err(_) => {
                debug!("{} v1 connection timed out", node.addr);
                let mut node_info = node.clone();
                node_info.last_tried = tried_timestamp;
                ret_addrs.push(CrawledNode::Failed(CrawlInfo { node_info, age }));
                let _ = v1_sock.shutdown().await;
                return ret_addrs;
            }
        };
        let _ = v1_sock.shutdown().await;
    }

    debug!("Done {}", node.addr);
    ret_addrs
}

fn crawl_age(last_tried: u64, tried_timestamp: u64) -> u64 {
    if last_tried == 0 {
        0
    } else {
        tried_timestamp.saturating_sub(last_tried)
    }
}

fn success_reliability_age(node: &NodeInfo, age: u64) -> u64 {
    if node.last_seen == 0 {
        0
    } else {
        age
    }
}

fn calculate_reliability(good: bool, old_reliability: f64, age: u64, window: u64) -> f64 {
    let alpha = 1.0 - (-(age as f64) / window as f64).exp(); // 1 - e^(-delta T / tau)
    let x = if good { 1.0 } else { 0.0 };
    (alpha * x) + ((1.0 - alpha) * old_reliability) // alpha * x + (1 - alpha) * s_{t-1}
}

fn never_seen_retry_delay(try_count: i64) -> time::Duration {
    let exponent = try_count.saturating_sub(1).clamp(0, 10) as u32;
    let seconds = CRAWL_RETRY_WINDOW
        .as_secs()
        .saturating_mul(1_u64 << exponent)
        .min(NEVER_SEEN_RETRY_CAP.as_secs());
    time::Duration::from_secs(seconds)
}

fn persist_announced_node(conn: &Connection, node: &NodeInfo, announced_at: u64) {
    conn.execute(
        "INSERT INTO nodes (
            address, last_tried, last_seen, user_agent, services,
            starting_height, protocol_version, try_count,
            reliability_2h, reliability_8h, reliability_1d,
            reliability_1w, reliability_1m, transport, last_announced,
            next_crawl, crawl_bucket
        ) VALUES(?, 0, 0, '', ?, 0, 0, 0, 0.0, 0.0, 0.0, 0.0, 0.0, ?, ?, 0, ?)
        ON CONFLICT(address) DO UPDATE SET
            last_announced = MAX(nodes.last_announced, excluded.last_announced),
            next_crawl = CASE
                WHEN nodes.last_seen = 0 AND excluded.last_announced > nodes.last_announced THEN
                    MIN(
                        nodes.next_crawl,
                        MAX(excluded.last_announced, nodes.last_tried + ?)
                    )
                ELSE nodes.next_crawl
            END,
            crawl_bucket = CASE
                WHEN nodes.last_seen = 0 AND excluded.last_announced > nodes.last_announced THEN ?
                ELSE nodes.crawl_bucket
            END",
        params![
            node.addr.to_string(),
            node.services.to_be_bytes(),
            NodeTransport::from_host(&node.addr.host).as_sql(),
            announced_at,
            CrawlBucket::Fresh.as_sql(),
            CRAWL_RETRY_WINDOW.as_secs(),
            CrawlBucket::Fresh.as_sql(),
        ],
    )
    .unwrap();
}

fn persist_failed_node(conn: &Connection, info: &CrawlInfo) {
    let try_count = info.node_info.try_count + 1;
    let (bucket, retry_delay) = if info.node_info.last_seen > 0 {
        (CrawlBucket::Seen, CRAWL_RETRY_WINDOW)
    } else {
        (CrawlBucket::NeverSeen, never_seen_retry_delay(try_count))
    };
    let next_crawl = info
        .node_info
        .last_tried
        .saturating_add(retry_delay.as_secs());

    conn.execute(
        "UPDATE nodes SET
            last_tried = ?,
            try_count = ?,
            reliability_2h = ?,
            reliability_8h = ?,
            reliability_1d = ?,
            reliability_1w = ?,
            reliability_1m = ?,
            crawl_bucket = CASE WHEN last_seen = 0 AND last_announced > ? THEN ? ELSE ? END,
            next_crawl = CASE WHEN last_seen = 0 AND last_announced > ? THEN next_crawl ELSE ? END
         WHERE address = ?",
        params![
            info.node_info.last_tried,
            try_count,
            calculate_reliability(false, info.node_info.reliability_2h, info.age, 3600 * 2),
            calculate_reliability(false, info.node_info.reliability_8h, info.age, 3600 * 8),
            calculate_reliability(false, info.node_info.reliability_1d, info.age, 3600 * 24),
            calculate_reliability(
                false,
                info.node_info.reliability_1w,
                info.age,
                3600 * 24 * 7
            ),
            calculate_reliability(
                false,
                info.node_info.reliability_1m,
                info.age,
                3600 * 24 * 30
            ),
            info.node_info.last_tried,
            CrawlBucket::Fresh.as_sql(),
            bucket.as_sql(),
            info.node_info.last_tried,
            next_crawl,
            info.node_info.addr.to_string(),
        ],
    )
    .unwrap();
}

fn persist_updated_node(conn: &Connection, info: &CrawlInfo) {
    conn.execute(
        "UPDATE nodes SET
            last_tried = ?,
            last_seen = ?,
            user_agent = ?,
            services = ?,
            starting_height = ?,
            protocol_version = ?,
            try_count = ?,
            reliability_2h = ?,
            reliability_8h = ?,
            reliability_1d = ?,
            reliability_1w = ?,
            reliability_1m = ?,
            next_crawl = ?,
            crawl_bucket = ?
         WHERE address = ?",
        params![
            info.node_info.last_tried,
            info.node_info.last_seen,
            info.node_info.user_agent,
            info.node_info.services.to_be_bytes(),
            info.node_info.starting_height,
            info.node_info.protocol_version,
            info.node_info.try_count + 1,
            calculate_reliability(true, info.node_info.reliability_2h, info.age, 3600 * 2),
            calculate_reliability(true, info.node_info.reliability_8h, info.age, 3600 * 8),
            calculate_reliability(true, info.node_info.reliability_1d, info.age, 3600 * 24),
            calculate_reliability(true, info.node_info.reliability_1w, info.age, 3600 * 24 * 7),
            calculate_reliability(
                true,
                info.node_info.reliability_1m,
                info.age,
                3600 * 24 * 30
            ),
            info.node_info
                .last_tried
                .saturating_add(CRAWL_RETRY_WINDOW.as_secs()),
            CrawlBucket::Seen.as_sql(),
            info.node_info.addr.to_string(),
        ],
    )
    .unwrap();
}

fn proxy_concurrency_caps(crawl_threads: usize) -> (usize, usize) {
    (
        crawl_threads.min(MAX_ONION_CONCURRENCY),
        crawl_threads.min(MAX_I2P_CONCURRENCY),
    )
}

fn queue_watermarks(concurrency: usize) -> (usize, usize) {
    if concurrency == 0 {
        return (0, 0);
    }
    let high = concurrency.saturating_mul(LEASED_QUEUE_MULTIPLIER);
    let low = (high / LEASED_QUEUE_LOW_WATERMARK_DIVISOR).max(1);
    (low, high)
}

fn refill_queue_bucket(
    tx: &rusqlite::Transaction<'_>,
    transport: NodeTransport,
    bucket: CrawlBucket,
    queue: &mut VecDeque<NodeInfo>,
    due_at: u64,
    reservation_time: u64,
    limit: usize,
) -> rusqlite::Result<usize> {
    if limit == 0 {
        return Ok(0);
    }

    let mut select_nodes = tx.prepare(&format!(
        "SELECT {NODE_SELECT_COLUMNS} FROM nodes
         WHERE transport = ?
           AND crawl_bucket = ?
           AND next_crawl <= ?
         ORDER BY next_crawl, address
         LIMIT ?"
    ))?;
    let node_iter = select_nodes.query_map(
        params![
            transport.as_sql(),
            bucket.as_sql(),
            due_at,
            i64::try_from(limit).unwrap()
        ],
        node_info_from_row,
    )?;
    let nodes = node_iter
        .filter_map(|node| node.unwrap_or_default())
        .collect::<Vec<_>>();
    drop(select_nodes);

    let mut reserve_stmt = tx.prepare(
        "UPDATE nodes SET
            last_tried = ?,
            next_crawl = ?,
            crawl_bucket = CASE WHEN last_seen > 0 THEN ? ELSE ? END
         WHERE address = ?",
    )?;
    for node in &nodes {
        reserve_stmt.execute(params![
            reservation_time,
            reservation_time.saturating_add(CRAWL_RETRY_WINDOW.as_secs()),
            CrawlBucket::Seen.as_sql(),
            CrawlBucket::NeverSeen.as_sql(),
            node.addr.to_string(),
        ])?;
    }
    drop(reserve_stmt);

    let added = nodes.len();
    queue.extend(nodes);
    Ok(added)
}

fn refill_queue_for_transport(
    tx: &rusqlite::Transaction<'_>,
    transport: NodeTransport,
    queue: &mut VecDeque<NodeInfo>,
    due_at: u64,
    reservation_time: u64,
    high_watermark: usize,
) -> rusqlite::Result<usize> {
    let target = high_watermark.saturating_sub(queue.len());
    if target == 0 {
        return Ok(0);
    }

    let fresh_target = target / 4;
    let never_seen_target = target / 8;
    let seen_target = target - fresh_target - never_seen_target;
    let targets = [
        (CrawlBucket::Fresh, fresh_target),
        (CrawlBucket::Seen, seen_target),
        (CrawlBucket::NeverSeen, never_seen_target),
    ];

    let mut added = 0;
    for (bucket, bucket_target) in targets {
        added += refill_queue_bucket(
            tx,
            transport,
            bucket,
            queue,
            due_at,
            reservation_time,
            bucket_target,
        )?;
    }

    for bucket in [
        CrawlBucket::Fresh,
        CrawlBucket::Seen,
        CrawlBucket::NeverSeen,
    ] {
        let remaining = target.saturating_sub(added);
        if remaining == 0 {
            break;
        }
        added += refill_queue_bucket(
            tx,
            transport,
            bucket,
            queue,
            due_at,
            reservation_time,
            remaining,
        )?;
    }

    Ok(added)
}

fn refill_leased_queues(
    conn: &mut Connection,
    due_at: u64,
    reservation_time: u64,
    queues: &mut LeasedNodeQueues,
    direct_bounds: (usize, usize),
    onion_bounds: (usize, usize),
    i2p_bounds: (usize, usize),
) -> rusqlite::Result<()> {
    let refill_onion = queues.onion.len() < onion_bounds.0;
    let refill_i2p = queues.i2p.len() < i2p_bounds.0;
    let refill_direct = queues.direct.len() < direct_bounds.0;
    if !refill_onion && !refill_i2p && !refill_direct {
        return Ok(());
    }

    let refill_start = time::Instant::now();
    info!(
        "Starting crawl memory pool refill from db: direct={}/{}, onion={}/{}, i2p={}/{}",
        queues.direct.len(),
        direct_bounds.1,
        queues.onion.len(),
        onion_bounds.1,
        queues.i2p.len(),
        i2p_bounds.1
    );
    let tx = conn.transaction()?;
    let onion_added = if refill_onion {
        refill_queue_for_transport(
            &tx,
            NodeTransport::Onion,
            &mut queues.onion,
            due_at,
            reservation_time,
            onion_bounds.1,
        )?
    } else {
        0
    };
    let i2p_added = if refill_i2p {
        refill_queue_for_transport(
            &tx,
            NodeTransport::I2P,
            &mut queues.i2p,
            due_at,
            reservation_time,
            i2p_bounds.1,
        )?
    } else {
        0
    };
    let direct_added = if refill_direct {
        refill_queue_for_transport(
            &tx,
            NodeTransport::Direct,
            &mut queues.direct,
            due_at,
            reservation_time,
            direct_bounds.1,
        )?
    } else {
        0
    };
    tx.commit()?;
    info!(
        "Finished crawl memory pool refill from db in {:?}: added direct={}, onion={}, i2p={}; queued direct={}, onion={}, i2p={}",
        refill_start.elapsed(),
        direct_added,
        onion_added,
        i2p_added,
        queues.direct.len(),
        queues.onion.len(),
        queues.i2p.len()
    );
    Ok(())
}

fn pop_queued_nodes(queues: &mut LeasedNodeQueues, slots: CrawlSlots) -> Vec<NodeInfo> {
    let mut nodes = Vec::with_capacity(slots.global);
    let onion_to_take = slots.onion.min(slots.global).min(queues.onion.len());
    for _ in 0..onion_to_take {
        nodes.push(queues.onion.pop_front().unwrap());
    }

    let remaining_after_onion = slots.global - nodes.len();
    let i2p_to_take = slots.i2p.min(remaining_after_onion).min(queues.i2p.len());
    for _ in 0..i2p_to_take {
        nodes.push(queues.i2p.pop_front().unwrap());
    }

    let remaining_after_i2p = slots.global - nodes.len();
    let direct_to_take = remaining_after_i2p.min(queues.direct.len());
    for _ in 0..direct_to_take {
        nodes.push(queues.direct.pop_front().unwrap());
    }

    nodes
}

async fn wait_for_queued_transport_slot(
    queues: &LeasedNodeQueues,
    onion_sem: &Arc<Semaphore>,
    i2p_sem: &Arc<Semaphore>,
) {
    match (
        !queues.onion.is_empty() && onion_sem.available_permits() == 0,
        !queues.i2p.is_empty() && i2p_sem.available_permits() == 0,
    ) {
        (true, true) => {
            tokio::select! {
                permit = onion_sem.clone().acquire_owned() => drop(permit.unwrap()),
                permit = i2p_sem.clone().acquire_owned() => drop(permit.unwrap()),
            };
        }
        (true, false) => {
            let permit = onion_sem.clone().acquire_owned().await.unwrap();
            drop(permit);
        }
        (false, true) => {
            let permit = i2p_sem.clone().acquire_owned().await.unwrap();
            drop(permit);
        }
        (false, false) => (),
    }
}

fn queue_has_blocked_proxy_work(
    queues: &LeasedNodeQueues,
    onion_sem: &Arc<Semaphore>,
    i2p_sem: &Arc<Semaphore>,
) -> bool {
    (!queues.onion.is_empty() && onion_sem.available_permits() == 0)
        || (!queues.i2p.is_empty() && i2p_sem.available_permits() == 0)
}

fn next_crawl_delay(
    conn: &Connection,
    now: u64,
    max_idle_wait: time::Duration,
) -> rusqlite::Result<time::Duration> {
    let next_crawl = conn
        .query_row(
            "SELECT next_crawl FROM nodes ORDER BY next_crawl LIMIT 1",
            [],
            |row| row.get::<usize, u64>(0),
        )
        .optional()?;

    let Some(next_crawl) = next_crawl else {
        return Ok(max_idle_wait);
    };

    if next_crawl <= now {
        return Ok(time::Duration::ZERO);
    }

    Ok(time::Duration::from_secs(next_crawl - now).min(max_idle_wait))
}

async fn log_crawl_stats(stats: Arc<CrawlMinuteStats>) {
    let mut stats_interval = interval(time::Duration::from_secs(60));
    stats_interval.tick().await;
    loop {
        stats_interval.tick().await;
        let attempts = stats.attempts.swap(0, Ordering::Relaxed);
        let successes = stats.successes.swap(0, Ordering::Relaxed);
        let failures = stats.failures.swap(0, Ordering::Relaxed);
        let new_addrs = stats.new_addrs.swap(0, Ordering::Relaxed);

        info!(
            "attempted={}, succeeded={}, failed={}, new_addrs={}",
            attempts, successes, failures, new_addrs
        );
    }
}

pub async fn crawler_thread(
    db_conn: Arc<Mutex<rusqlite::Connection>>,
    threads: usize,
    crawl_rate: u64,
    mut net_status: NetStatus,
) {
    // Check proxies
    info!("Checking onion proxy");
    {
        let mut onion_proxy_check = timeout(
            time::Duration::from_secs(10),
            TcpStream::connect(
                &SocketAddr::from_str(net_status.onion_proxy.as_ref().unwrap()).unwrap(),
            ),
        )
        .await
        .unwrap();
        if let Ok(onion_proxy_sock) = &mut onion_proxy_check {
            if socks5_connect_with_timeout(
                onion_proxy_sock,
                "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion",
                80,
            )
            .await
            .is_err()
            {
                net_status.onion_proxy = None;
            }
            onion_proxy_check.unwrap().shutdown().await.unwrap();
        } else {
            net_status.onion_proxy = None;
        }
    }
    match net_status.onion_proxy {
        Some(..) => info!("Onion proxy good"),
        None => warn!("Onion proxy bad"),
    }

    info!("Checking I2P proxy");
    {
        let mut i2p_proxy_check = timeout(
            time::Duration::from_secs(10),
            TcpStream::connect(
                &SocketAddr::from_str(net_status.i2p_proxy.as_ref().unwrap()).unwrap(),
            ),
        )
        .await
        .unwrap();
        if let Ok(i2p_proxy_sock) = &mut i2p_proxy_check {
            if socks5_connect_with_timeout(
                i2p_proxy_sock,
                "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p",
                80,
            )
            .await
            .is_err()
            {
                net_status.i2p_proxy = None;
                warn!("I2P proxy couldn't connect to test server");
            }
            i2p_proxy_check.unwrap().shutdown().await.unwrap();
        } else {
            warn!("I2P proxy didn't connect");
            net_status.i2p_proxy = None;
        }
    }
    match net_status.i2p_proxy {
        Some(..) => info!("I2P proxy good"),
        None => warn!("I2P proxy bad"),
    }

    // Semaphore to limit how many tasks are spawned
    let sem = Arc::new(Semaphore::new(threads));
    let (mut onion_cap, mut i2p_cap) = proxy_concurrency_caps(threads);
    if net_status.onion_proxy.is_none() {
        onion_cap = 0;
    }
    if net_status.i2p_proxy.is_none() {
        i2p_cap = 0;
    }
    let onion_sem = Arc::new(Semaphore::new(onion_cap));
    let i2p_sem = Arc::new(Semaphore::new(i2p_cap));
    let direct_queue_bounds = queue_watermarks(threads);
    let onion_queue_bounds = queue_watermarks(onion_cap);
    let i2p_queue_bounds = queue_watermarks(i2p_cap);
    info!(
        "Crawl concurrency caps: crawl={}, onion={}, i2p={}",
        threads, onion_cap, i2p_cap
    );
    info!(
        "Crawl queue watermarks: direct={}/{}, onion={}/{}, i2p={}/{}",
        direct_queue_bounds.0,
        direct_queue_bounds.1,
        onion_queue_bounds.0,
        onion_queue_bounds.1,
        i2p_queue_bounds.0,
        i2p_queue_bounds.1
    );
    let stats = Arc::new(CrawlMinuteStats::default());
    tokio::spawn(log_crawl_stats(stats.clone()));
    let mut leased_queues = LeasedNodeQueues::default();
    let mut rate_limiter = CrawlRateLimiter::new(crawl_rate);
    info!("Crawl start rate cap: {crawl_rate}/s");

    // Crawler loop
    loop {
        let available_permits = sem.available_permits();
        if available_permits == 0 {
            let permit = sem.clone().acquire_owned().await.unwrap();
            drop(permit);
            continue;
        }

        let now = time::SystemTime::now()
            .duration_since(time::SystemTime::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        {
            let mut locked_db_conn = db_conn.lock().unwrap();
            refill_leased_queues(
                &mut locked_db_conn,
                now,
                now,
                &mut leased_queues,
                direct_queue_bounds,
                onion_queue_bounds,
                i2p_queue_bounds,
            )
            .unwrap()
        }

        let slots = CrawlSlots {
            global: available_permits,
            onion: onion_sem.available_permits(),
            i2p: i2p_sem.available_permits(),
        };
        let nodes = pop_queued_nodes(&mut leased_queues, slots);

        if nodes.is_empty() {
            if queue_has_blocked_proxy_work(&leased_queues, &onion_sem, &i2p_sem) {
                wait_for_queued_transport_slot(&leased_queues, &onion_sem, &i2p_sem).await;
                continue;
            }
            let delay = {
                let locked_db_conn = db_conn.lock().unwrap();
                next_crawl_delay(&locked_db_conn, now, MAX_IDLE_WAIT).unwrap()
            };
            sleep(if delay.is_zero() {
                MAX_IDLE_WAIT
            } else {
                delay
            })
            .await;
            continue;
        }

        for node in nodes {
            let net_status_c: NetStatus = net_status.clone();
            let f_db_conn = db_conn.clone();
            let sem_clone = Arc::clone(&sem);
            let onion_sem_clone = onion_sem.clone();
            let i2p_sem_clone = i2p_sem.clone();
            let stats_c = stats.clone();
            rate_limiter.wait().await;
            let permit = sem_clone.acquire_owned().await.unwrap();
            let proxy_permit = match NodeTransport::from_host(&node.addr.host) {
                NodeTransport::Direct => None,
                NodeTransport::Onion => Some(onion_sem_clone.acquire_owned().await.unwrap()),
                NodeTransport::I2P => Some(i2p_sem_clone.acquire_owned().await.unwrap()),
            };

            // Crawler task
            tokio::spawn(async move {
                let _permit = permit;
                let _proxy_permit = proxy_permit;
                stats_c.record_attempt();
                let addrs = crawl_node(&node, net_status_c).await;
                stats_c.record_result(&addrs);

                /*
                debug!(
                    "Crawler thread - {}: Waiting for database",
                    &node.addr.to_string()
                );
                */
                let locked_db_conn = f_db_conn.lock().unwrap();
                //println!("Crawler thread - {}: Have database", &node.addr.to_string());
                locked_db_conn.execute("BEGIN TRANSACTION", []).unwrap();
                for crawled in addrs {
                    match crawled {
                        CrawledNode::Failed(info) => persist_failed_node(&locked_db_conn, &info),
                        CrawledNode::UpdatedInfo(info) => {
                            persist_updated_node(&locked_db_conn, &info)
                        }
                        CrawledNode::NewNode(info, announced_at) => {
                            persist_announced_node(&locked_db_conn, &info.node_info, announced_at);
                        }
                    }
                }
                locked_db_conn.execute("COMMIT TRANSACTION", []).unwrap();
                /*
                debug!(
                    "Crawler thread - {}: Done with database",
                    &node.addr.to_string()
                );
                */
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{
        calculate_reliability, crawl_age, never_seen_retry_delay, next_crawl_delay,
        persist_announced_node, persist_failed_node, pop_queued_nodes, proxy_concurrency_caps,
        queue_watermarks, refill_leased_queues, reserve_rate_slot, success_reliability_age,
        CrawlBucket, CrawlInfo, CrawlSlots, LeasedNodeQueues,
    };
    use crate::common::{NodeInfo, NodeTransport};
    use rusqlite::{params, Connection};
    use std::time::{Duration, Instant};

    fn setup_conn() -> Connection {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute(
            "CREATE TABLE nodes (
                address TEXT PRIMARY KEY,
                last_tried INTEGER NOT NULL,
                last_seen INTEGER NOT NULL,
                user_agent TEXT NOT NULL,
                services BLOB NOT NULL,
                starting_height INTEGER NOT NULL,
                protocol_version INTEGER NOT NULL,
                try_count INTEGER NOT NULL,
                reliability_2h REAL NOT NULL,
                reliability_8h REAL NOT NULL,
                reliability_1d REAL NOT NULL,
                reliability_1w REAL NOT NULL,
                reliability_1m REAL NOT NULL,
                transport INTEGER NOT NULL,
                last_announced INTEGER NOT NULL DEFAULT 0,
                next_crawl INTEGER NOT NULL DEFAULT 0,
                crawl_bucket INTEGER NOT NULL DEFAULT 0
            )",
            [],
        )
        .unwrap();
        conn.execute(
            "CREATE INDEX idx_nodes_transport_bucket_next_crawl_address
             ON nodes(transport, crawl_bucket, next_crawl, address)",
            [],
        )
        .unwrap();
        conn.execute("CREATE INDEX idx_nodes_next_crawl ON nodes(next_crawl)", [])
            .unwrap();
        conn
    }

    fn insert_node(conn: &Connection, address: &str, last_tried: u64) {
        insert_scheduled_node(
            conn,
            address,
            last_tried,
            0,
            0,
            last_tried,
            CrawlBucket::Fresh,
        );
    }

    fn insert_scheduled_node(
        conn: &Connection,
        address: &str,
        last_tried: u64,
        last_seen: u64,
        try_count: i64,
        next_crawl: u64,
        bucket: CrawlBucket,
    ) {
        conn.execute(
            "INSERT INTO nodes (
                address, last_tried, last_seen, user_agent, services, starting_height,
                protocol_version, try_count, reliability_2h, reliability_8h,
                reliability_1d, reliability_1w, reliability_1m, transport,
                last_announced, next_crawl, crawl_bucket
            ) VALUES(?, ?, ?, '', ?, 0, 0, ?, 0.0, 0.0, 0.0, 0.0, 0.0, ?, 0, ?, ?)",
            params![
                address,
                last_tried,
                last_seen,
                0_u64.to_be_bytes(),
                try_count,
                NodeTransport::from_address(address).unwrap().as_sql(),
                next_crawl,
                bucket.as_sql(),
            ],
        )
        .unwrap();
    }

    #[test]
    fn refill_leased_queues_respects_order_and_limit() {
        let mut conn = setup_conn();
        insert_node(&conn, "1.1.1.1:8333", 10);
        insert_node(&conn, "8.8.8.8:8333", 20);
        insert_node(&conn, "9.9.9.9:8333", 30);
        let mut queues = LeasedNodeQueues::default();

        refill_leased_queues(&mut conn, 25, 100, &mut queues, (1, 2), (0, 0), (0, 0)).unwrap();
        let leased = pop_queued_nodes(
            &mut queues,
            CrawlSlots {
                global: 2,
                onion: 0,
                i2p: 0,
            },
        );
        let leased_addrs: Vec<_> = leased.iter().map(|node| node.addr.to_string()).collect();

        assert_eq!(
            leased_addrs,
            vec!["1.1.1.1:8333".to_string(), "8.8.8.8:8333".to_string()]
        );

        let first_last_tried: u64 = conn
            .query_row(
                "SELECT last_tried FROM nodes WHERE address = ?",
                ["1.1.1.1:8333"],
                |row| row.get(0),
            )
            .unwrap();
        let second_last_tried: u64 = conn
            .query_row(
                "SELECT last_tried FROM nodes WHERE address = ?",
                ["8.8.8.8:8333"],
                |row| row.get(0),
            )
            .unwrap();
        let untouched_last_tried: u64 = conn
            .query_row(
                "SELECT last_tried FROM nodes WHERE address = ?",
                ["9.9.9.9:8333"],
                |row| row.get(0),
            )
            .unwrap();

        assert_eq!(first_last_tried, 100);
        assert_eq!(second_last_tried, 100);
        assert_eq!(untouched_last_tried, 30);
    }

    #[test]
    fn refill_reserves_bounded_shares_for_each_priority() {
        let mut conn = setup_conn();
        for address in ["1.1.1.1:8333", "1.1.1.2:8333"] {
            insert_scheduled_node(&conn, address, 0, 0, 0, 0, CrawlBucket::Fresh);
        }
        for address in [
            "8.8.8.1:8333",
            "8.8.8.2:8333",
            "8.8.8.3:8333",
            "8.8.8.4:8333",
            "8.8.8.5:8333",
        ] {
            insert_scheduled_node(&conn, address, 0, 1, 1, 0, CrawlBucket::Seen);
        }
        for address in ["9.9.9.1:8333", "9.9.9.2:8333"] {
            insert_scheduled_node(&conn, address, 0, 0, 1, 0, CrawlBucket::NeverSeen);
        }
        let mut queues = LeasedNodeQueues::default();

        refill_leased_queues(&mut conn, 100, 200, &mut queues, (1, 8), (0, 0), (0, 0)).unwrap();
        let leased = pop_queued_nodes(
            &mut queues,
            CrawlSlots {
                global: 8,
                onion: 0,
                i2p: 0,
            },
        );
        let leased_addrs = leased
            .iter()
            .map(|node| node.addr.to_string())
            .collect::<Vec<_>>();

        assert_eq!(
            leased_addrs,
            [
                "1.1.1.1:8333",
                "1.1.1.2:8333",
                "8.8.8.1:8333",
                "8.8.8.2:8333",
                "8.8.8.3:8333",
                "8.8.8.4:8333",
                "8.8.8.5:8333",
                "9.9.9.1:8333",
            ]
        );
    }

    #[test]
    fn repeated_announcement_refreshes_existing_node() {
        let conn = setup_conn();
        insert_scheduled_node(
            &conn,
            "1.1.1.1:8333",
            100,
            0,
            3,
            10_000,
            CrawlBucket::NeverSeen,
        );
        let mut node = NodeInfo::new("1.1.1.1:8333".to_string()).unwrap();
        node.services = 1;

        persist_announced_node(&conn, &node, 200);
        persist_announced_node(&conn, &node, 150);

        let (count, last_announced, next_crawl, crawl_bucket): (u64, u64, u64, i64) = conn
            .query_row(
                "SELECT COUNT(*), MAX(last_announced), next_crawl, crawl_bucket
                 FROM nodes WHERE address = ?",
                ["1.1.1.1:8333"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?)),
            )
            .unwrap();
        assert_eq!(count, 1);
        assert_eq!(last_announced, 200);
        assert_eq!(next_crawl, 700);
        assert_eq!(crawl_bucket, CrawlBucket::Fresh.as_sql());
    }

    #[test]
    fn repeated_announcement_keeps_seen_node_in_seen_bucket() {
        let conn = setup_conn();
        insert_scheduled_node(
            &conn,
            "8.8.8.8:8333",
            100,
            100,
            5,
            700,
            CrawlBucket::Seen,
        );
        let mut node = NodeInfo::new("8.8.8.8:8333".to_string()).unwrap();
        node.services = 1;

        persist_announced_node(&conn, &node, 200);

        let (last_announced, next_crawl, crawl_bucket): (u64, u64, i64) = conn
            .query_row(
                "SELECT last_announced, next_crawl, crawl_bucket
                 FROM nodes WHERE address = ?",
                ["8.8.8.8:8333"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(last_announced, 200);
        assert_eq!(next_crawl, 700);
        assert_eq!(crawl_bucket, CrawlBucket::Seen.as_sql());

        node.last_tried = 150;
        node.last_seen = 100;
        node.try_count = 5;
        persist_failed_node(
            &conn,
            &CrawlInfo {
                node_info: node,
                age: 50,
            },
        );

        let (next_crawl, crawl_bucket): (u64, i64) = conn
            .query_row(
                "SELECT next_crawl, crawl_bucket FROM nodes WHERE address = ?",
                ["8.8.8.8:8333"],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .unwrap();
        assert_eq!(next_crawl, 750);
        assert_eq!(crawl_bucket, CrawlBucket::Seen.as_sql());
    }

    #[test]
    fn repeated_failures_are_retained_with_capped_backoff() {
        let conn = setup_conn();
        insert_scheduled_node(&conn, "1.1.1.1:8333", 0, 0, 11, 0, CrawlBucket::NeverSeen);
        let mut node = NodeInfo::new("1.1.1.1:8333".to_string()).unwrap();
        node.last_tried = 100;
        node.try_count = 11;

        persist_failed_node(
            &conn,
            &CrawlInfo {
                node_info: node,
                age: 100,
            },
        );

        let (try_count, next_crawl, crawl_bucket): (i64, u64, i64) = conn
            .query_row(
                "SELECT try_count, next_crawl, crawl_bucket FROM nodes WHERE address = ?",
                ["1.1.1.1:8333"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(try_count, 12);
        assert_eq!(next_crawl, 604_900);
        assert_eq!(crawl_bucket, CrawlBucket::NeverSeen.as_sql());
    }

    #[test]
    fn previously_seen_failure_is_retained_for_normal_retry() {
        let conn = setup_conn();
        insert_scheduled_node(&conn, "1.1.1.1:8333", 0, 1, 100, 0, CrawlBucket::Seen);
        let mut node = NodeInfo::new("1.1.1.1:8333".to_string()).unwrap();
        node.last_tried = 100;
        node.last_seen = 1;
        node.try_count = 100;

        persist_failed_node(
            &conn,
            &CrawlInfo {
                node_info: node,
                age: 100,
            },
        );

        let (try_count, next_crawl, crawl_bucket): (i64, u64, i64) = conn
            .query_row(
                "SELECT try_count, next_crawl, crawl_bucket FROM nodes WHERE address = ?",
                ["1.1.1.1:8333"],
                |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)),
            )
            .unwrap();
        assert_eq!(try_count, 101);
        assert_eq!(next_crawl, 700);
        assert_eq!(crawl_bucket, CrawlBucket::Seen.as_sql());
    }

    #[test]
    fn never_seen_backoff_doubles_and_caps() {
        assert_eq!(never_seen_retry_delay(1), Duration::from_secs(600));
        assert_eq!(never_seen_retry_delay(2), Duration::from_secs(1_200));
        assert_eq!(never_seen_retry_delay(11), Duration::from_secs(604_800));
        assert_eq!(never_seen_retry_delay(100), Duration::from_secs(604_800));
    }

    #[test]
    fn rate_limiter_reserves_serial_start_slots() {
        let now = Instant::now();
        let spacing = Duration::from_millis(100);
        let mut next_start = now;

        assert_eq!(
            reserve_rate_slot(&mut next_start, now, spacing),
            Duration::ZERO
        );
        assert_eq!(
            reserve_rate_slot(&mut next_start, now, spacing),
            Duration::from_millis(100)
        );
        assert_eq!(
            reserve_rate_slot(&mut next_start, now + Duration::from_millis(250), spacing),
            Duration::ZERO
        );
    }

    #[test]
    fn pop_queued_nodes_respects_proxy_caps() {
        let mut conn = setup_conn();
        insert_node(
            &conn,
            "duckduckgogg42xjoc72x3sjasowoarfbgcmvfimaftt6twagswzczad.onion:8333",
            10,
        );
        insert_node(
            &conn,
            "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p:0",
            20,
        );
        insert_node(&conn, "1.1.1.1:8333", 30);
        let mut queues = LeasedNodeQueues::default();

        refill_leased_queues(&mut conn, 40, 100, &mut queues, (1, 1), (1, 1), (1, 1)).unwrap();
        let leased = pop_queued_nodes(
            &mut queues,
            CrawlSlots {
                global: 3,
                onion: 0,
                i2p: 1,
            },
        );
        let leased_addrs: Vec<_> = leased.iter().map(|node| node.addr.to_string()).collect();

        assert_eq!(
            leased_addrs,
            vec![
                "udhdrtrcetjm5sxzskjyr5ztpeszydbh4dpl3pl4utgqqw2v4jna.b32.i2p:0".to_string(),
                "1.1.1.1:8333".to_string(),
            ]
        );
        assert_eq!(queues.onion.len(), 1);
    }

    #[test]
    fn refill_query_uses_transport_index() {
        let conn = setup_conn();
        let plan_rows = conn
            .prepare(
                "EXPLAIN QUERY PLAN
                 SELECT address, last_tried FROM nodes
                 WHERE transport = ?
                   AND crawl_bucket = ?
                   AND next_crawl <= ?
                 ORDER BY next_crawl, address
                 LIMIT ?",
            )
            .unwrap()
            .query_map(
                params![
                    NodeTransport::Direct.as_sql(),
                    CrawlBucket::Fresh.as_sql(),
                    100_u64,
                    1_i64
                ],
                |row| row.get::<usize, String>(3),
            )
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap();

        assert!(plan_rows
            .iter()
            .any(|detail| detail.contains("idx_nodes_transport_bucket_next_crawl_address")));
        assert!(plan_rows
            .iter()
            .any(|detail| detail.contains("transport=? AND crawl_bucket=? AND next_crawl<?")));
    }

    #[test]
    fn queue_watermarks_scale_with_concurrency() {
        assert_eq!(queue_watermarks(0), (0, 0));
        assert_eq!(queue_watermarks(1), (2, 8));
        assert_eq!(queue_watermarks(16), (32, 128));
    }

    #[test]
    fn next_crawl_delay_caps_idle_wait() {
        let conn = setup_conn();
        insert_node(&conn, "1.1.1.1:8333", 300);

        let delay = next_crawl_delay(&conn, 200, Duration::from_secs(5)).unwrap();
        assert_eq!(delay, Duration::from_secs(5));
    }

    #[test]
    fn proxy_concurrency_caps_clamp_to_proxy_limits() {
        assert_eq!(proxy_concurrency_caps(4), (4, 4));
        assert_eq!(proxy_concurrency_caps(600), (16, 8));
    }

    #[test]
    fn first_crawl_does_not_initialize_reliability_to_full() {
        let now = 1_790_000_000;
        let fresh = NodeInfo::new("1.1.1.1:8333".to_string()).unwrap();
        let age = crawl_age(fresh.last_tried, now);
        assert_eq!(age, 0);
        assert_eq!(
            calculate_reliability(true, 0.0, success_reliability_age(&fresh, age), 3600 * 24 * 30),
            0.0
        );

        let mut previously_failed = NodeInfo::new("1.1.1.1:8333".to_string()).unwrap();
        previously_failed.last_tried = now - 7 * 86_400;
        let retry_age = crawl_age(previously_failed.last_tried, now);
        assert_eq!(retry_age, 7 * 86_400);
        assert_eq!(success_reliability_age(&previously_failed, retry_age), 0);

        let mut seen = NodeInfo::new("1.1.1.1:8333".to_string()).unwrap();
        seen.last_tried = now - 86_400;
        seen.last_seen = now - 86_400;
        let seen_age = crawl_age(seen.last_tried, now);
        let one_day_reliability = calculate_reliability(
            true,
            0.0,
            success_reliability_age(&seen, seen_age),
            3600 * 24 * 30,
        );
        assert!(one_day_reliability > 0.03 && one_day_reliability < 0.04);
    }
}
