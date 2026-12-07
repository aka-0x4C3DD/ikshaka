use std::net::Ipv4Addr;
use std::path::Path;

use crate::error::IngestError;

const PCAP_MAGIC_LE_USEC: u32 = 0xa1b2_c3d4;
const PCAP_MAGIC_BE_USEC: u32 = 0xd4c3_b2a1;
const PCAP_MAGIC_LE_NSEC: u32 = 0xa1b2_3c4d;
const PCAP_MAGIC_BE_NSEC: u32 = 0x4d3c_b2a1;
const PCAP_VERSION_MAJOR: u16 = 2;
const PCAP_VERSION_MINOR: u16 = 4;
const PCAP_LINKTYPE_ETHERNET: u32 = 1;
const PCAP_GLOBAL_HEADER_LEN: usize = 24;
const PCAP_PACKET_HEADER_LEN: usize = 16;

const ETH_HEADER_LEN: usize = 14;
const ETHERTYPE_IPV4: u16 = 0x0800;
const IPV4_MIN_HEADER_LEN: usize = 20;
const IP_PROTO_TCP: u8 = 6;
const IP_PROTO_UDP: u8 = 17;

/// Single captured link-layer packet in classic libpcap format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcapPacket {
    pub ts_sec: u32,
    pub ts_usec: u32,
    pub data: Vec<u8>,
}

/// TCP header flag constants for pure-Rust packet construction.
pub struct TcpFlags;

impl TcpFlags {
    pub const FIN: u8 = 0x01;
    pub const SYN: u8 = 0x02;
    pub const RST: u8 = 0x04;
    pub const PSH: u8 = 0x08;
    pub const ACK: u8 = 0x10;
}

/// Computes RFC 1071 one's-complement checksum over a byte slice.
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let (chunks, remainder) = data.as_chunks::<2>();
    for chunk in chunks {
        sum += u32::from(u16::from_be_bytes(*chunk));
    }
    if let Some(&rem) = remainder.first() {
        sum += u32::from(u16::from_be_bytes([rem, 0]));
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

/// Computes IPv4 pseudo-header + L4 (UDP/TCP) checksum.
pub fn l4_ipv4_checksum(src: Ipv4Addr, dst: Ipv4Addr, proto: u8, l4_segment: &[u8]) -> u16 {
    let mut pseudo = Vec::with_capacity(12 + l4_segment.len());
    pseudo.extend_from_slice(&src.octets());
    pseudo.extend_from_slice(&dst.octets());
    pseudo.push(0);
    pseudo.push(proto);
    pseudo.extend_from_slice(&(l4_segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(l4_segment);
    internet_checksum(&pseudo)
}

struct EthIpv4Header {
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    proto: u8,
    l4_len: u16,
    ip_id: u16,
}

fn push_ethernet_ipv4_header(buf: &mut Vec<u8>, hdr: EthIpv4Header) -> Result<(), IngestError> {
    let total_len = u16::try_from(IPV4_MIN_HEADER_LEN)
        .ok()
        .and_then(|ip_hdr| ip_hdr.checked_add(hdr.l4_len))
        .ok_or_else(|| IngestError::Pcap("IPv4 packet exceeds 65535 bytes".to_owned()))?;

    buf.extend_from_slice(&hdr.dst_mac);
    buf.extend_from_slice(&hdr.src_mac);
    buf.extend_from_slice(&ETHERTYPE_IPV4.to_be_bytes());

    let ip_start = buf.len();
    buf.extend_from_slice(&[
        0x45, // version 4, IHL 5 (20 bytes)
        0x00, // DSCP/ECN
        (total_len >> 8) as u8,
        (total_len & 0xff) as u8,
        (hdr.ip_id >> 8) as u8,
        (hdr.ip_id & 0xff) as u8,
        0x40, // Don't Fragment
        0x00,
        64, // TTL
        hdr.proto,
        0x00, // checksum placeholder
        0x00,
    ]);
    buf.extend_from_slice(&hdr.src_ip.octets());
    buf.extend_from_slice(&hdr.dst_ip.octets());

    let csum = internet_checksum(&buf[ip_start..ip_start + IPV4_MIN_HEADER_LEN]);
    buf[ip_start + 10] = (csum >> 8) as u8;
    buf[ip_start + 11] = (csum & 0xff) as u8;
    Ok(())
}

fn encode_dns_qname(domain: &str) -> Result<Vec<u8>, IngestError> {
    let trimmed = domain.trim().trim_end_matches('.');
    if trimmed.is_empty() || trimmed.len() > 253 {
        return Err(IngestError::Pcap(format!("invalid DNS domain `{domain}`")));
    }
    let mut out = Vec::with_capacity(trimmed.len() + 2);
    for label in trimmed.split('.') {
        let len = label.len();
        if len == 0 || len > 63 {
            return Err(IngestError::Pcap(format!(
                "invalid DNS label `{label}` in `{domain}`"
            )));
        }
        out.push(len as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    Ok(out)
}

/// Builds an Ethernet/IPv4/UDP packet containing a valid DNS A query with RFC 1071 checksums.
#[allow(clippy::too_many_arguments)]
pub fn build_ethernet_ipv4_udp_dns_query(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tx_id: u16,
    qname: &str,
) -> Result<Vec<u8>, IngestError> {
    let qname_wire = encode_dns_qname(qname)?;
    let mut dns = Vec::with_capacity(12 + qname_wire.len() + 4);
    dns.extend_from_slice(&tx_id.to_be_bytes());
    dns.extend_from_slice(&0x0100_u16.to_be_bytes()); // standard query, RD=1
    dns.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    dns.extend_from_slice(&0_u16.to_be_bytes()); // ANCOUNT=0
    dns.extend_from_slice(&0_u16.to_be_bytes()); // NSCOUNT=0
    dns.extend_from_slice(&0_u16.to_be_bytes()); // ARCOUNT=0
    dns.extend_from_slice(&qname_wire);
    dns.extend_from_slice(&1_u16.to_be_bytes()); // QTYPE=A
    dns.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS=IN

    build_ethernet_ipv4_udp_packet(
        src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, tx_id, &dns,
    )
}

/// Builds an Ethernet/IPv4/UDP packet containing a valid DNS A response with RFC 1071 checksums.
#[allow(clippy::too_many_arguments)]
pub fn build_ethernet_ipv4_udp_dns_response(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    tx_id: u16,
    qname: &str,
    answer_ip: Ipv4Addr,
) -> Result<Vec<u8>, IngestError> {
    let qname_wire = encode_dns_qname(qname)?;
    let mut dns = Vec::with_capacity(12 + qname_wire.len() + 4 + 16);
    dns.extend_from_slice(&tx_id.to_be_bytes());
    dns.extend_from_slice(&0x8180_u16.to_be_bytes()); // standard response, RD=1, RA=1
    dns.extend_from_slice(&1_u16.to_be_bytes()); // QDCOUNT=1
    dns.extend_from_slice(&1_u16.to_be_bytes()); // ANCOUNT=1
    dns.extend_from_slice(&0_u16.to_be_bytes());
    dns.extend_from_slice(&0_u16.to_be_bytes());
    dns.extend_from_slice(&qname_wire);
    dns.extend_from_slice(&1_u16.to_be_bytes()); // QTYPE=A
    dns.extend_from_slice(&1_u16.to_be_bytes()); // QCLASS=IN
    // Answer RR pointing via compression pointer 0xc00c to offset 12
    dns.extend_from_slice(&0xc00c_u16.to_be_bytes());
    dns.extend_from_slice(&1_u16.to_be_bytes()); // TYPE=A
    dns.extend_from_slice(&1_u16.to_be_bytes()); // CLASS=IN
    dns.extend_from_slice(&60_u32.to_be_bytes()); // TTL=60s
    dns.extend_from_slice(&4_u16.to_be_bytes()); // RDLENGTH=4
    dns.extend_from_slice(&answer_ip.octets());

    build_ethernet_ipv4_udp_packet(
        src_mac, dst_mac, src_ip, dst_ip, src_port, dst_port, tx_id, &dns,
    )
}

#[allow(clippy::too_many_arguments)]
fn build_ethernet_ipv4_udp_packet(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    ip_id: u16,
    payload: &[u8],
) -> Result<Vec<u8>, IngestError> {
    let udp_len = u16::try_from(8 + payload.len())
        .map_err(|_| IngestError::Pcap("UDP payload too large".to_owned()))?;

    let mut udp = Vec::with_capacity(usize::from(udp_len));
    udp.extend_from_slice(&src_port.to_be_bytes());
    udp.extend_from_slice(&dst_port.to_be_bytes());
    udp.extend_from_slice(&udp_len.to_be_bytes());
    udp.extend_from_slice(&0_u16.to_be_bytes());
    udp.extend_from_slice(payload);

    let mut csum = l4_ipv4_checksum(src_ip, dst_ip, IP_PROTO_UDP, &udp);
    if csum == 0 {
        csum = 0xffff;
    }
    udp[6] = (csum >> 8) as u8;
    udp[7] = (csum & 0xff) as u8;

    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + udp.len());
    push_ethernet_ipv4_header(
        &mut frame,
        EthIpv4Header {
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            proto: IP_PROTO_UDP,
            l4_len: udp_len,
            ip_id,
        },
    )?;
    frame.extend_from_slice(&udp);
    Ok(frame)
}

/// Builds an Ethernet/IPv4/TCP segment (e.g. HTTP request/response) with valid IPv4 & TCP checksums.
#[allow(clippy::too_many_arguments)]
pub fn build_ethernet_ipv4_tcp_segment(
    src_mac: [u8; 6],
    dst_mac: [u8; 6],
    src_ip: Ipv4Addr,
    dst_ip: Ipv4Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    flags: u8,
    payload: &[u8],
) -> Result<Vec<u8>, IngestError> {
    let tcp_len = u16::try_from(20 + payload.len())
        .map_err(|_| IngestError::Pcap("TCP segment too large".to_owned()))?;

    let mut tcp = Vec::with_capacity(usize::from(tcp_len));
    tcp.extend_from_slice(&src_port.to_be_bytes());
    tcp.extend_from_slice(&dst_port.to_be_bytes());
    tcp.extend_from_slice(&seq.to_be_bytes());
    tcp.extend_from_slice(&ack.to_be_bytes());
    tcp.push(0x50); // data offset = 5 (20 bytes)
    tcp.push(flags);
    tcp.extend_from_slice(&64_240_u16.to_be_bytes()); // window
    tcp.extend_from_slice(&0_u16.to_be_bytes()); // checksum placeholder
    tcp.extend_from_slice(&0_u16.to_be_bytes()); // urgent pointer
    tcp.extend_from_slice(payload);

    let csum = l4_ipv4_checksum(src_ip, dst_ip, IP_PROTO_TCP, &tcp);
    tcp[16] = (csum >> 8) as u8;
    tcp[17] = (csum & 0xff) as u8;

    let mut frame = Vec::with_capacity(ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN + tcp.len());
    push_ethernet_ipv4_header(
        &mut frame,
        EthIpv4Header {
            src_mac,
            dst_mac,
            src_ip,
            dst_ip,
            proto: IP_PROTO_TCP,
            l4_len: tcp_len,
            ip_id: (seq & 0xffff) as u16,
        },
    )?;
    frame.extend_from_slice(&tcp);
    Ok(frame)
}

/// Validates Ethernet, IPv4 header checksum, and UDP/TCP L4 pseudo-header checksum on a frame.
pub fn verify_packet_checksums(frame: &[u8]) -> Result<(), IngestError> {
    if frame.len() < ETH_HEADER_LEN + IPV4_MIN_HEADER_LEN {
        return Err(IngestError::Pcap(
            "frame shorter than Ethernet+IPv4 header".to_owned(),
        ));
    }
    let ethertype = u16::from_be_bytes([frame[12], frame[13]]);
    if ethertype != ETHERTYPE_IPV4 {
        return Err(IngestError::Pcap(format!(
            "unsupported ethertype 0x{ethertype:04x}"
        )));
    }

    let ip = &frame[ETH_HEADER_LEN..];
    let version = ip[0] >> 4;
    let ihl = usize::from(ip[0] & 0x0f) * 4;
    if version != 4 || ihl < IPV4_MIN_HEADER_LEN || ip.len() < ihl {
        return Err(IngestError::Pcap("invalid IPv4 header".to_owned()));
    }
    if internet_checksum(&ip[..ihl]) != 0 {
        return Err(IngestError::Pcap(
            "IPv4 header checksum mismatch".to_owned(),
        ));
    }

    let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
    if total_len < ihl || ip.len() < total_len {
        return Err(IngestError::Pcap("IPv4 total_len exceeds frame".to_owned()));
    }
    let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]);
    let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]);
    let proto = ip[9];
    let l4 = &ip[ihl..total_len];

    match proto {
        IP_PROTO_UDP => {
            if l4.len() < 8 {
                return Err(IngestError::Pcap("truncated UDP header".to_owned()));
            }
            if l4[6] == 0 && l4[7] == 0 {
                return Err(IngestError::Pcap("UDP checksum is zero".to_owned()));
            }
            if l4_ipv4_checksum(src_ip, dst_ip, IP_PROTO_UDP, l4) != 0 {
                return Err(IngestError::Pcap("UDP checksum mismatch".to_owned()));
            }
        }
        IP_PROTO_TCP => {
            if l4.len() < 20 {
                return Err(IngestError::Pcap("truncated TCP header".to_owned()));
            }
            if l4_ipv4_checksum(src_ip, dst_ip, IP_PROTO_TCP, l4) != 0 {
                return Err(IngestError::Pcap("TCP checksum mismatch".to_owned()));
            }
        }
        other => {
            return Err(IngestError::Pcap(format!("unsupported IP proto {other}")));
        }
    }

    Ok(())
}

/// Serializes packets into a classic little-endian libpcap (`0xa1b2c3d4`) byte buffer.
pub fn write_pcap_bytes(packets: &[PcapPacket]) -> Result<Vec<u8>, IngestError> {
    let mut out = Vec::with_capacity(
        PCAP_GLOBAL_HEADER_LEN
            + packets
                .iter()
                .map(|p| PCAP_PACKET_HEADER_LEN + p.data.len())
                .sum::<usize>(),
    );

    out.extend_from_slice(&PCAP_MAGIC_LE_USEC.to_le_bytes());
    out.extend_from_slice(&PCAP_VERSION_MAJOR.to_le_bytes());
    out.extend_from_slice(&PCAP_VERSION_MINOR.to_le_bytes());
    out.extend_from_slice(&0_i32.to_le_bytes());
    out.extend_from_slice(&0_u32.to_le_bytes());
    out.extend_from_slice(&65_535_u32.to_le_bytes());
    out.extend_from_slice(&PCAP_LINKTYPE_ETHERNET.to_le_bytes());

    for pkt in packets {
        let len = u32::try_from(pkt.data.len())
            .map_err(|_| IngestError::Pcap("packet exceeds u32 length".to_owned()))?;
        out.extend_from_slice(&pkt.ts_sec.to_le_bytes());
        out.extend_from_slice(&pkt.ts_usec.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&pkt.data);
    }
    Ok(out)
}

/// Writes a classic libpcap file to `path`.
pub fn write_pcap_file(path: &Path, packets: &[PcapPacket]) -> Result<(), IngestError> {
    let bytes = write_pcap_bytes(packets)?;
    if let Some(parent) = path.parent()
        && !parent.as_os_str().is_empty()
    {
        std::fs::create_dir_all(parent)?;
    }
    std::fs::write(path, bytes)?;
    Ok(())
}

/// Parses classic libpcap bytes (LE/BE, usec/nsec magic) into `PcapPacket` records.
pub fn parse_pcap_bytes(raw: &[u8]) -> Result<Vec<PcapPacket>, IngestError> {
    if raw.len() < PCAP_GLOBAL_HEADER_LEN {
        return Err(IngestError::Pcap("truncated PCAP global header".to_owned()));
    }

    let magic = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
    let (little_endian, is_nsec) = match magic {
        PCAP_MAGIC_LE_USEC => (true, false),
        PCAP_MAGIC_BE_USEC => (false, false),
        PCAP_MAGIC_LE_NSEC => (true, true),
        PCAP_MAGIC_BE_NSEC => (false, true),
        other => {
            return Err(IngestError::Pcap(format!(
                "unsupported PCAP magic 0x{other:08x}"
            )));
        }
    };

    let read_u16 = |b: &[u8]| -> u16 {
        let arr = [b[0], b[1]];
        if little_endian {
            u16::from_le_bytes(arr)
        } else {
            u16::from_be_bytes(arr)
        }
    };
    let read_u32 = |b: &[u8]| -> u32 {
        let arr = [b[0], b[1], b[2], b[3]];
        if little_endian {
            u32::from_le_bytes(arr)
        } else {
            u32::from_be_bytes(arr)
        }
    };

    let ver_major = read_u16(&raw[4..6]);
    let ver_minor = read_u16(&raw[6..8]);
    if (ver_major, ver_minor) != (PCAP_VERSION_MAJOR, PCAP_VERSION_MINOR) {
        return Err(IngestError::Pcap(format!(
            "unsupported PCAP version {ver_major}.{ver_minor}"
        )));
    }

    let linktype = read_u32(&raw[20..24]);
    if linktype != PCAP_LINKTYPE_ETHERNET {
        return Err(IngestError::Pcap(format!(
            "unsupported PCAP linktype {linktype}"
        )));
    }

    let mut offset = PCAP_GLOBAL_HEADER_LEN;
    let mut packets = Vec::new();
    while offset < raw.len() {
        if raw.len() - offset < PCAP_PACKET_HEADER_LEN {
            return Err(IngestError::Pcap("truncated PCAP packet header".to_owned()));
        }
        let ts_sec = read_u32(&raw[offset..offset + 4]);
        let raw_subsec = read_u32(&raw[offset + 4..offset + 8]);
        let ts_usec = if is_nsec {
            raw_subsec / 1_000
        } else {
            raw_subsec
        };
        let incl_len = usize::try_from(read_u32(&raw[offset + 8..offset + 12]))
            .map_err(|_| IngestError::Pcap("incl_len overflow".to_owned()))?;
        offset += PCAP_PACKET_HEADER_LEN;

        if raw.len() - offset < incl_len {
            return Err(IngestError::Pcap(
                "truncated PCAP packet payload".to_owned(),
            ));
        }
        packets.push(PcapPacket {
            ts_sec,
            ts_usec,
            data: raw[offset..offset + incl_len].to_vec(),
        });
        offset += incl_len;
    }

    Ok(packets)
}

/// Reads and parses a classic libpcap file from `path`.
pub fn read_pcap_file(path: &Path) -> Result<Vec<PcapPacket>, IngestError> {
    let raw = std::fs::read(path)?;
    parse_pcap_bytes(&raw)
}
