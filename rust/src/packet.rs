//! Reads the layers of a packet that the analyzer needs: IP addresses, ports, TCP data and DNS answers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Link types of capture files, as numbered by tcpdump.org
pub const LINK_NULL: u32 = 0;
pub const LINK_ETHERNET: u32 = 1;
const LINK_RAW_BSD: u32 = 12;
const LINK_RAW_OPENBSD: u32 = 14;
pub const LINK_RAW: u32 = 101;
const LINK_LOOP: u32 = 108;
const LINK_LINUX_SLL: u32 = 113;
const LINK_IPV4: u32 = 228;
const LINK_IPV6: u32 = 229;
const LINK_LINUX_SLL2: u32 = 276;

const MAX_LAYERS: usize = 16; // tunnels inside tunnels are followed this deep
const MAX_DNS_JUMPS: usize = 20;

pub struct Tcp<'a> {
    /// The addresses of the IP layer that the TCP layer belongs to, which in a tunnel is the inner one
    pub source: IpAddr,
    pub destination: IpAddr,
    pub source_port: u16,
    pub destination_port: u16,
    pub sequence: u32,
    pub syn: bool,
    pub data: &'a [u8],
}

#[derive(Debug, PartialEq)]
pub struct Dns {
    pub response: bool,
    /// The name that was asked for, as the bytes of its labels with a dot after each
    pub question: Option<Vec<u8>>,
    /// The addresses in the A and AAAA answers
    pub addresses: Vec<IpAddr>,
}

#[derive(Default)]
pub struct Packet<'a> {
    /// Source and destination of the first IPv4 layer
    pub ipv4: Option<(Ipv4Addr, Ipv4Addr)>,
    /// Source and destination of the first IPv6 layer
    pub ipv6: Option<(Ipv6Addr, Ipv6Addr)>,
    pub tcp: Option<Tcp<'a>>,
    /// Source and destination port
    pub udp: Option<(u16, u16)>,
    pub dns: Option<Dns>,
}

enum Next {
    Ethernet,
    EtherType(u16),
    Ipv4,
    Ipv6,
    IpByVersion,
    Protocol(u8),
    Gre,
    Tcp,
    Udp,
}

fn number(data: &[u8], position: usize) -> Option<u16> {
    Some(u16::from_be_bytes(data.get(position..position + 2)?.try_into().ok()?))
}

/// Returns what a packet of the given link type contains. Damaged or unknown parts are left out.
pub fn parse(link_type: u32, data: &[u8]) -> Packet<'_> {
    let mut packet = Packet::default();
    let mut rest = data;
    let mut next = match link_type {
        LINK_ETHERNET => Next::Ethernet,
        LINK_LINUX_SLL if data.len() >= 16 => {
            rest = &data[16..];
            Next::EtherType(u16::from_be_bytes([data[14], data[15]]))
        }
        LINK_LINUX_SLL2 if data.len() >= 20 => {
            rest = &data[20..];
            Next::EtherType(u16::from_be_bytes([data[0], data[1]]))
        }
        LINK_NULL | LINK_LOOP if data.len() >= 4 => {
            let bytes = [data[0], data[1], data[2], data[3]];
            // Written in the byte order of the capturing computer for one kind, and always high byte first for
            // the other. The numbers are small, so the wrong order shows as a number that is too large.
            let family = match u32::from_be_bytes(bytes) {
                family if link_type == LINK_NULL && family > 0xffff => family.swap_bytes(),
                family => family,
            };
            rest = &data[4..];
            match family {
                0 | 2 => Next::Ipv4,
                10 | 23 | 24 | 28 | 30 => Next::Ipv6, // the number differs between operating systems
                _ => return packet,
            }
        }
        LINK_RAW | LINK_RAW_BSD | LINK_RAW_OPENBSD => Next::IpByVersion,
        LINK_IPV4 => Next::Ipv4,
        LINK_IPV6 => Next::Ipv6,
        _ => return packet,
    };
    let mut addresses: Option<(IpAddr, IpAddr)> = None; // of the innermost IP layer so far
    for _ in 0..MAX_LAYERS {
        next = match next {
            Next::Ethernet => {
                let Some(kind) = number(rest, 12) else { break };
                rest = &rest[14..];
                Next::EtherType(kind)
            }
            Next::EtherType(kind) => match kind {
                0x0800 => Next::Ipv4,
                0x86dd => Next::Ipv6,
                0x8100 | 0x88a8 => {
                    // VLAN tag
                    let Some(inner) = number(rest, 2) else { break };
                    rest = &rest[4..];
                    Next::EtherType(inner)
                }
                0x6558 | 0x0001 => Next::Ethernet,
                0..=1500 => {
                    // A length instead of a type: LLC, which can hold SNAP with the type
                    if rest.len() < 8 || rest[..3] != [0xaa, 0xaa, 0x03] {
                        break;
                    }
                    let inner = u16::from_be_bytes([rest[6], rest[7]]);
                    rest = &rest[8..];
                    Next::EtherType(inner)
                }
                _ => break,
            },
            Next::IpByVersion => match rest.first().map(|byte| byte >> 4) {
                Some(4) => Next::Ipv4,
                Some(6) => Next::Ipv6,
                _ => break,
            },
            Next::Ipv4 => {
                if rest.len() < 20 {
                    break;
                }
                let source = Ipv4Addr::new(rest[12], rest[13], rest[14], rest[15]);
                let destination = Ipv4Addr::new(rest[16], rest[17], rest[18], rest[19]);
                packet.ipv4.get_or_insert((source, destination));
                addresses = Some((source.into(), destination.into()));
                let header = usize::from(rest[0] & 0x0f) * 4;
                let total = usize::from(u16::from_be_bytes([rest[2], rest[3]]));
                let fragment_offset = u16::from_be_bytes([rest[6], rest[7]]) & 0x1fff;
                let protocol = rest[9];
                if header < 20 || header > rest.len() || fragment_offset != 0 {
                    break; // only the first fragment has the next header
                }
                // Without the padding that short packets get on Ethernet. A length of 0 means the
                // network card had not filled it in yet when the packet was captured.
                let end = if total >= header { total.min(rest.len()) } else { rest.len() };
                rest = &rest[header..end];
                Next::Protocol(protocol)
            }
            Next::Ipv6 => {
                if rest.len() < 40 {
                    break;
                }
                let source = Ipv6Addr::from(<[u8; 16]>::try_from(&rest[8..24]).unwrap());
                let destination = Ipv6Addr::from(<[u8; 16]>::try_from(&rest[24..40]).unwrap());
                packet.ipv6.get_or_insert((source, destination));
                addresses = Some((source.into(), destination.into()));
                let length = usize::from(u16::from_be_bytes([rest[4], rest[5]]));
                let mut protocol = rest[6];
                rest = &rest[40..];
                if length != 0 {
                    rest = &rest[..length.min(rest.len())];
                }
                // Extension headers: hop-by-hop, routing, destination options and fragment
                let mut first_fragment = true;
                while matches!(protocol, 0 | 43 | 44 | 60) && rest.len() >= 8 {
                    let size = if protocol == 44 { 8 } else { (usize::from(rest[1]) + 1) * 8 };
                    if protocol == 44 && u16::from_be_bytes([rest[2], rest[3]]) >> 3 != 0 {
                        first_fragment = false;
                    }
                    if size > rest.len() {
                        break;
                    }
                    protocol = rest[0];
                    rest = &rest[size..];
                }
                if !first_fragment {
                    break;
                }
                Next::Protocol(protocol)
            }
            Next::Protocol(protocol) => match protocol {
                4 => Next::Ipv4,
                6 => Next::Tcp,
                17 => Next::Udp,
                41 => Next::Ipv6,
                47 => Next::Gre,
                _ => break,
            },
            Next::Gre => {
                let (Some(flags), Some(kind)) = (number(rest, 0), number(rest, 2)) else {
                    break;
                };
                if flags & 0x4000 != 0 {
                    break; // source routing, which is no longer in use
                }
                // The checksum, key and sequence number are each optional
                let size = 4 + [0x8000, 0x2000, 0x1000].iter().filter(|&&flag| flags & flag != 0).count() * 4;
                if size > rest.len() {
                    break;
                }
                rest = &rest[size..];
                Next::EtherType(kind)
            }
            Next::Tcp => {
                let (Some((source, destination)), true) = (addresses, rest.len() >= 20) else {
                    break;
                };
                let header = (usize::from(rest[12] >> 4) * 4).max(20);
                let tcp = Tcp {
                    source,
                    destination,
                    source_port: u16::from_be_bytes([rest[0], rest[1]]),
                    destination_port: u16::from_be_bytes([rest[2], rest[3]]),
                    sequence: u32::from_be_bytes([rest[4], rest[5], rest[6], rest[7]]),
                    syn: rest[13] & 0x02 != 0,
                    data: rest.get(header..).unwrap_or_default(),
                };
                // DNS over TCP starts with the length of the message
                if tcp.source_port == 53 || tcp.destination_port == 53 {
                    if let Some(length) = number(tcp.data, 0) {
                        if length >= 14 && tcp.data.len() >= usize::from(length) {
                            packet.dns = parse_dns(&tcp.data[2..]);
                        }
                    }
                }
                packet.tcp = Some(tcp);
                break;
            }
            Next::Udp => {
                if rest.len() < 8 {
                    break;
                }
                let source_port = u16::from_be_bytes([rest[0], rest[1]]);
                let destination_port = u16::from_be_bytes([rest[2], rest[3]]);
                let length = usize::from(u16::from_be_bytes([rest[4], rest[5]]));
                packet.udp = Some((source_port, destination_port));
                let end = if length >= 8 { length.min(rest.len()) } else { rest.len() };
                // DNS and multicast DNS
                if [source_port, destination_port].iter().any(|port| matches!(port, 53 | 5353)) {
                    packet.dns = parse_dns(&rest[8..end]);
                }
                break;
            }
        };
    }
    packet
}

/// Returns a name from a DNS message and the position after it. Names can continue elsewhere in the message.
fn dns_name(message: &[u8], start: usize) -> Option<(Vec<u8>, usize)> {
    let mut name = Vec::new();
    let mut position = start;
    let mut after = None; // the position after the name, once it continued elsewhere
    let mut jumps = Vec::new();
    loop {
        let size = usize::from(*message.get(position)?);
        position += 1;
        if size & 0xc0 != 0 {
            let low = usize::from(*message.get(position)?);
            after.get_or_insert(position + 1);
            position = ((size & 0x3f) << 8) | low;
            if jumps.contains(&position) || jumps.len() >= MAX_DNS_JUMPS {
                return None; // made to keep the reader busy
            }
            jumps.push(position);
        } else if size > 0 {
            name.extend_from_slice(message.get(position..position + size)?);
            name.push(b'.');
            position += size;
        } else {
            return Some((name, after.unwrap_or(position)));
        }
    }
}

/// Returns the question and the address answers of a DNS message, or None if it is not one
fn parse_dns(message: &[u8]) -> Option<Dns> {
    if message.len() < 12 {
        return None;
    }
    let count = |position| usize::from(u16::from_be_bytes([message[position], message[position + 1]]));
    let mut dns = Dns { response: message[2] & 0x80 != 0, question: None, addresses: Vec::new() };
    let mut position = 12;
    for index in 0..count(4) {
        let Some((name, end)) = dns_name(message, position) else {
            return Some(dns);
        };
        if end + 4 > message.len() {
            return Some(dns);
        }
        position = end + 4; // type and class
        if index == 0 {
            dns.question = Some(name);
        }
    }
    for _ in 0..count(6) {
        // An answer that is cut short ends the list. The ones before it still count.
        let Some((_, end)) = dns_name(message, position) else {
            break;
        };
        let Some(header) = message.get(end..end + 10) else {
            break;
        };
        let kind = u16::from_be_bytes([header[0], header[1]]);
        let size = usize::from(u16::from_be_bytes([header[8], header[9]]));
        let Some(data) = message.get(end + 10..end + 10 + size) else {
            break;
        };
        match (kind, size) {
            (1, 4) => dns.addresses.push(Ipv4Addr::new(data[0], data[1], data[2], data[3]).into()),
            (28, 16) => dns.addresses.push(Ipv6Addr::from(<[u8; 16]>::try_from(data).unwrap()).into()),
            _ => {}
        }
        position = end + 10 + size;
    }
    Some(dns)
}

/// Builders of packets for the tests of this and other modules
#[cfg(test)]
pub mod build {
    use std::net::IpAddr;

    pub fn ethernet(kind: u16, payload: &[u8]) -> Vec<u8> {
        let mut packet = vec![0; 12];
        packet.extend(kind.to_be_bytes());
        packet.extend(payload);
        packet
    }

    /// An IPv4 or IPv6 packet inside an Ethernet frame
    pub fn ip(source: &str, destination: &str, protocol: u8, payload: &[u8]) -> Vec<u8> {
        ethernet(if source.contains(':') { 0x86dd } else { 0x0800 }, &ip_layer(source, destination, protocol, payload))
    }

    pub fn ip_layer(source: &str, destination: &str, protocol: u8, payload: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();
        match (source.parse().unwrap(), destination.parse().unwrap()) {
            (IpAddr::V4(source), IpAddr::V4(destination)) => {
                packet.extend([0x45, 0]);
                packet.extend((20 + payload.len() as u16).to_be_bytes());
                packet.extend([0, 0, 0, 0, 64, protocol, 0, 0]);
                packet.extend(source.octets());
                packet.extend(destination.octets());
            }
            (IpAddr::V6(source), IpAddr::V6(destination)) => {
                packet.extend([0x60, 0, 0, 0]);
                packet.extend((payload.len() as u16).to_be_bytes());
                packet.extend([protocol, 64]);
                packet.extend(source.octets());
                packet.extend(destination.octets());
            }
            _ => panic!("the addresses must have the same version"),
        }
        packet.extend(payload);
        packet
    }

    pub fn tcp(source_port: u16, destination_port: u16, sequence: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend(source_port.to_be_bytes());
        packet.extend(destination_port.to_be_bytes());
        packet.extend(sequence.to_be_bytes());
        packet.extend([0, 0, 0, 0, 0x50, flags, 0x20, 0, 0, 0, 0, 0]);
        packet.extend(data);
        packet
    }

    pub fn udp(source_port: u16, destination_port: u16, data: &[u8]) -> Vec<u8> {
        let mut packet = Vec::new();
        packet.extend(source_port.to_be_bytes());
        packet.extend(destination_port.to_be_bytes());
        packet.extend((8 + data.len() as u16).to_be_bytes());
        packet.extend([0, 0]);
        packet.extend(data);
        packet
    }

    pub fn dns_name(name: &str) -> Vec<u8> {
        let mut bytes = Vec::new();
        for label in name.split('.').filter(|label| !label.is_empty()) {
            bytes.push(label.len() as u8);
            bytes.extend(label.bytes());
        }
        bytes.push(0);
        bytes
    }

    /// A DNS response to a question for the name, with an A or AAAA answer for each address
    pub fn dns_answer(name: &str, addresses: &[&str]) -> Vec<u8> {
        let mut message = vec![0, 1, 0x81, 0x80, 0, 1];
        message.extend((addresses.len() as u16).to_be_bytes());
        message.extend([0, 0, 0, 0]);
        message.extend(dns_name(name));
        message.extend([0, 1, 0, 1]);
        for address in addresses {
            message.extend([0xc0, 12]); // the name of the question
            match address.parse().unwrap() {
                IpAddr::V4(address) => {
                    message.extend([0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
                    message.extend(address.octets());
                }
                IpAddr::V6(address) => {
                    message.extend([0, 28, 0, 1, 0, 0, 0, 60, 0, 16]);
                    message.extend(address.octets());
                }
            }
        }
        message
    }
}

#[cfg(test)]
mod tests {
    use super::build::*;
    use super::*;

    fn ip4(text: &str) -> Ipv4Addr {
        text.parse().unwrap()
    }

    #[test]
    fn reads_addresses_and_ports() {
        let data = ip("10.0.0.5", "8.8.8.8", 6, &tcp(50000, 443, 7, 0x18, b"hello"));
        let packet = parse(LINK_ETHERNET, &data);
        assert_eq!(packet.ipv4, Some((ip4("10.0.0.5"), ip4("8.8.8.8"))));
        let tcp = packet.tcp.unwrap();
        assert_eq!((tcp.source_port, tcp.destination_port, tcp.sequence, tcp.syn), (50000, 443, 7, false));
        assert_eq!(tcp.data, b"hello");

        let data = ip("fd00::5", "2620:fe::fe", 17, &udp(50000, 123, b"time"));
        let packet = parse(LINK_ETHERNET, &data);
        assert_eq!(packet.ipv6, Some(("fd00::5".parse().unwrap(), "2620:fe::fe".parse().unwrap())));
        assert_eq!(packet.udp, Some((50000, 123)));
        assert!(packet.tcp.is_none() && packet.ipv4.is_none() && packet.dns.is_none());
    }

    #[test]
    fn ethernet_padding_is_not_data() {
        let mut data = ip("10.0.0.5", "8.8.8.8", 6, &tcp(50000, 443, 7, 0x10, b""));
        data.extend([0; 6]);
        assert_eq!(parse(LINK_ETHERNET, &data).tcp.unwrap().data, b"");
    }

    #[test]
    fn reads_other_link_types_and_vlans() {
        let inner = ip_layer("10.0.0.5", "8.8.8.8", 17, &udp(1, 2, b""));
        let mut tagged = vec![0, 5, 0x08, 0x00];
        tagged.extend(&inner);
        let mut cooked = vec![0; 14];
        cooked.extend([0x08, 0x00]);
        cooked.extend(&inner);
        let mut loopback = vec![2, 0, 0, 0];
        loopback.extend(&inner);
        for (link_type, data) in [
            (LINK_ETHERNET, ethernet(0x8100, &tagged)),
            (LINK_LINUX_SLL, cooked),
            (LINK_NULL, loopback),
            (LINK_NULL, [&[0, 0, 0, 2], &inner[..]].concat()), // from a computer with the other byte order
            (LINK_LOOP, [&[0, 0, 0, 2], &inner[..]].concat()),
            (LINK_RAW, inner.clone()),
            (LINK_IPV4, inner.clone()),
        ] {
            assert_eq!(parse(link_type, &data).udp, Some((1, 2)), "link type {link_type}");
        }
        assert!(parse(LINK_LOOP, &[&[2, 0, 0, 0], &inner[..]].concat()).ipv4.is_none());
        assert!(parse(9999, &inner).ipv4.is_none());
    }

    #[test]
    fn tcp_in_a_tunnel_belongs_to_the_inner_ip() {
        let inner = ip_layer("10.0.0.5", "9.9.9.9", 6, &tcp(50000, 443, 0, 0x18, b"x"));
        let data = ip("192.0.43.8", "192.0.43.9", 4, &inner);
        let packet = parse(LINK_ETHERNET, &data);
        assert_eq!(packet.ipv4, Some((ip4("192.0.43.8"), ip4("192.0.43.9"))));
        assert_eq!(packet.tcp.unwrap().destination, IpAddr::from(ip4("9.9.9.9")));
    }

    #[test]
    fn later_fragments_have_no_ports() {
        let mut data = ip("10.0.0.5", "8.8.8.8", 17, &udp(53, 53, b""));
        data[14 + 7] = 5; // fragment offset
        let packet = parse(LINK_ETHERNET, &data);
        assert!(packet.ipv4.is_some() && packet.udp.is_none());
    }

    #[test]
    fn reads_dns_answers() {
        let message = dns_answer("Example.com", &["93.184.216.34", "2606:2800:220:1::1"]);
        let data = ip("8.8.8.8", "10.0.0.5", 17, &udp(53, 50000, &message));
        let dns = parse(LINK_ETHERNET, &data).dns.unwrap();
        assert!(dns.response);
        assert_eq!(dns.question.as_deref(), Some(&b"Example.com."[..]));
        assert_eq!(dns.addresses, ["93.184.216.34".parse::<IpAddr>().unwrap(), "2606:2800:220:1::1".parse().unwrap()]);

        // Over TCP, the message follows its length
        let mut framed = (message.len() as u16).to_be_bytes().to_vec();
        framed.extend(&message);
        let data = ip("8.8.8.8", "10.0.0.5", 6, &tcp(53, 50000, 0, 0x18, &framed));
        assert_eq!(parse(LINK_ETHERNET, &data).dns.unwrap().addresses.len(), 2);
    }

    #[test]
    fn damaged_dns_messages_are_harmless() {
        let message = dns_answer("example.com", &["93.184.216.34", "93.184.216.35"]);
        for size in 0..message.len() {
            let data = ip("8.8.8.8", "10.0.0.5", 17, &udp(53, 50000, &message[..size]));
            let dns = parse(LINK_ETHERNET, &data).dns;
            assert!(dns.map_or(0, |dns| dns.addresses.len()) < 2, "cut off after {size} bytes");
        }
        // A name that points to itself
        let mut message = vec![0, 1, 0x81, 0x80, 0, 1, 0, 0, 0, 0, 0, 0, 0xc0, 12, 0, 1, 0, 1];
        assert_eq!(parse_dns(&message).unwrap().question, None);
        message[13] = 14; // to the end of the name
        assert_eq!(parse_dns(&message).unwrap().question, Some(Vec::new()));
    }

    #[test]
    fn every_cut_off_packet_can_be_read() {
        let inner = ip_layer("fd00::5", "2620:fe::fe", 6, &tcp(50000, 53, 0, 0x18, &[0, 20, 1, 2, 3]));
        let data = ip("192.0.43.8", "192.0.43.9", 41, &inner);
        for size in 0..=data.len() {
            parse(LINK_ETHERNET, &data[..size]);
            parse(LINK_RAW, &data[..size]);
            parse(LINK_LINUX_SLL, &data[..size]);
            parse(LINK_LINUX_SLL2, &data[..size]);
            parse(LINK_NULL, &data[..size]);
        }
    }
}
