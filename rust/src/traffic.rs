//! Counts the packets of each public IP, and collects the host names that resolved to it.

use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::OnceLock;

use regex::bytes::Regex;

use crate::netclass::is_public;
use crate::packet::{self, Dns, Tcp};

pub const MAX_HOSTNAMES: usize = 5; // host names kept for each IP
const MAX_HELLOS: usize = 100; // TLS connections whose first message is waiting for its next packet
const MAX_HELLO_SIZE: usize = 1 << 14; // bytes of such a message that are kept
const MAX_HELLO_PACKETS: u32 = 100; // packets of such a message that are read. Usually there are one to three.
pub const MAX_PORTS: usize = 50; // ports kept for each IP

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Protocol {
    Tcp,
    Udp,
}

pub type Port = (u16, Protocol);

/// The start of an unencrypted HTTP request to the server itself, up to the line with the name of the host.
/// Requests to a proxy start with a full address or CONNECT instead, and name another server.
fn http_request() -> &'static Regex {
    static PATTERN: OnceLock<Regex> = OnceLock::new();
    PATTERN.get_or_init(|| {
        Regex::new(concat!(
            r"(?-u)^[A-Za-z0-9!#$%&'*+.^_`|~-]+ [/*][^\r\n]* HTTP/1\.[01]\r\n",
            r"(?:[^\r\n]+\r\n)*?(?i:host):[ \t]*([a-zA-Z0-9._-]+)(?::[0-9]*)?[ \t]*\r\n",
        ))
        .unwrap()
    })
}

/// Returns a host name from a packet as lower-case text without unusual characters
pub fn clean_hostname(name: &[u8]) -> String {
    let end = name.iter().rposition(|&byte| byte != b'.').map_or(0, |last| last + 1);
    name[..end]
        .iter()
        .take(253)
        .map(|&byte| if byte.is_ascii_graphic() { char::from(byte.to_ascii_lowercase()) } else { '?' })
        .collect()
}

/// Returns the first message of a TLS connection, which can be spread over several records, and whether
/// the rest of it is still to come
fn first_message(data: &[u8]) -> (Vec<u8>, bool) {
    let mut message = Vec::new();
    let mut position = 0;
    // A record with setup messages
    while data[position..].iter().zip([0x16, 0x03]).all(|(&byte, wanted)| byte == wanted) {
        if position + 5 > data.len() {
            return (message, true);
        }
        let end = position + 5 + usize::from(u16::from_be_bytes([data[position + 3], data[position + 4]]));
        message.extend_from_slice(&data[position + 5..end.min(data.len())]);
        let size = message.iter().skip(1).take(3).fold(0, |size, &byte| size << 8 | usize::from(byte));
        if size > 0 && message.len() >= 4 + size {
            return (message, false);
        }
        if end >= data.len() {
            return (message, true);
        }
        position = end;
    }
    (message, false)
}

/// Returns the name of the server a TLS connection is for, from its first message, or an empty name if it is
/// not there. The message may be incomplete. Returns None if it ends early or is damaged.
fn server_name(hello: &[u8]) -> Option<&[u8]> {
    let number = |position: usize, size: usize| {
        let bytes = hello.get(position..position + size)?;
        Some(bytes.iter().fold(0, |number, &byte| number << 8 | usize::from(byte)))
    };
    let mut position = 38; // after the message type, length, version and random bytes
    position += 1 + number(position, 1)?; // session ID
    position += 2 + number(position, 2)?; // cipher suites
    position += 1 + number(position, 1)?; // compression methods
    let end = position + 2 + number(position, 2)?; // extensions
    position += 2;
    while position < end {
        let (kind, size) = (number(position, 2)?, number(position + 2, 2)?);
        if kind == 0 {
            // Server name: list length, name type, name length, name
            let length = number(position + 7, 2)?;
            let name = hello.get(position + 9..position + 9 + length)?; // the whole name must be there
            return Some(if number(position + 6, 1)? == 0 { name } else { b"" });
        }
        position += 4 + size;
    }
    Some(b"")
}

/// Counts a port, keeping only the MAX_PORTS busiest so that a port scan cannot use up the memory
fn count_port(ports: &mut Vec<(Port, u64)>, port: Port) {
    if let Some(entry) = ports.iter_mut().find(|entry| entry.0 == port) {
        entry.1 += 1;
    } else if ports.len() < MAX_PORTS {
        ports.push((port, 1));
    } else {
        // The "space-saving" method: the new port takes over the place and count of the least used
        // one. A port that gets busy later then still rises to the top.
        let mut least_used = 0;
        for (index, entry) in ports.iter().enumerate() {
            if entry.1 < ports[least_used].1 {
                least_used = index;
            }
        }
        let count = ports.remove(least_used).1;
        ports.push((port, count + 1));
    }
}

/// Returns ports as text such as 443/tcp, with the most used first
fn busiest_ports(ports: &[(Port, u64)]) -> Vec<String> {
    let mut ordered = ports.to_vec();
    ordered.sort_by_key(|&(port, count)| (std::cmp::Reverse(count), port));
    let text = |&((number, protocol), _): &(Port, u64)| {
        format!("{number}/{}", if protocol == Protocol::Tcp { "tcp" } else { "udp" })
    };
    ordered.iter().map(text).collect()
}

#[derive(Default)]
struct Counters {
    packets_from: u64,
    packets_to: u64,
    bytes_from: u64,
    bytes_to: u64,
    first_seen: u64,
    last_seen: u64,
    ports: Vec<(Port, u64)>,
}

/// What is known about a public IP
#[derive(Clone, Debug, PartialEq)]
pub struct Row {
    pub ip: IpAddr,
    pub hostnames: Vec<String>,
    pub ports: Vec<String>,
    pub packets_from: u64,
    pub packets_to: u64,
    pub bytes_from: u64,
    pub bytes_to: u64,
    /// Nanoseconds since 1970
    pub first_seen: u64,
    pub last_seen: u64,
    /// Network range, network name, country, malware score, malware type and malware alias
    pub lookup: [String; 6],
}

type Connection = (IpAddr, u16, IpAddr, u16);

/// The first message of a TLS connection, as far as it has arrived
struct Hello {
    /// The sequence number where the message starts
    first: u32,
    /// The pieces by their position in the message
    pieces: BTreeMap<usize, Vec<u8>>,
    /// The packets read so far
    packets: u32,
    /// Counts up with every change, so that the oldest can be found
    age: u64,
}

#[derive(Default)]
pub struct Traffic {
    ips: HashMap<IpAddr, Counters>,
    hostnames: HashMap<IpAddr, Vec<String>>,
    hellos: HashMap<Connection, Hello>,
    age: u64,
}

impl Traffic {
    /// Counts a packet of the given link type, captured at the given time in nanoseconds
    pub fn add(&mut self, link_type: u32, data: &[u8], wire_size: u64, time: u64) {
        let packet = packet::parse(link_type, data);
        // The lower port is usually the service, and the higher one the client's temporary port
        let port = match (&packet.tcp, packet.udp) {
            (Some(tcp), _) => Some((tcp.source_port.min(tcp.destination_port), Protocol::Tcp)),
            (None, Some((source, destination))) => Some((source.min(destination), Protocol::Udp)),
            (None, None) => None,
        };
        if let Some((source, destination)) = packet.ipv4 {
            self.count(source.into(), true, port, wire_size, time);
            self.count(destination.into(), false, port, wire_size, time);
        }
        if let Some((source, destination)) = packet.ipv6 {
            self.count(source.into(), true, port, wire_size, time);
            self.count(destination.into(), false, port, wire_size, time);
        }
        if let Some(tcp) = &packet.tcp {
            self.learn_server_name(tcp);
        }
        if let Some(dns) = &packet.dns {
            self.learn_hostnames(dns);
        }
    }

    fn count(&mut self, ip: IpAddr, from: bool, port: Option<Port>, size: u64, time: u64) {
        if !is_public(ip) {
            return;
        }
        let counters =
            self.ips.entry(ip).or_insert_with(|| Counters { first_seen: time, last_seen: time, ..Counters::default() });
        if from {
            counters.packets_from += 1;
            counters.bytes_from += size;
        } else {
            counters.packets_to += 1;
            counters.bytes_to += size;
        }
        // Packets are not always saved in order
        counters.first_seen = counters.first_seen.min(time);
        counters.last_seen = counters.last_seen.max(time);
        if let Some(port) = port {
            count_port(&mut counters.ports, port);
        }
    }

    fn learn_hostnames(&mut self, dns: &Dns) {
        let (true, Some(question)) = (dns.response, &dns.question) else {
            return;
        };
        // The name that was asked for, since the answers may be for an alias of it
        let name = clean_hostname(question);
        for &address in &dns.addresses {
            self.add_hostname(address, &name);
        }
    }

    fn add_hostname(&mut self, ip: IpAddr, name: &str) {
        if is_public(ip) && !name.is_empty() {
            let names = self.hostnames.entry(ip).or_default();
            if names.len() < MAX_HOSTNAMES && !names.iter().any(|known| known == name) {
                names.push(name.to_string());
            }
        }
    }

    /// Learns the name of the server from an unencrypted HTTP request, if its first packet has the name, or
    /// from the first message of a TLS connection, which is not encrypted either.
    /// That message is often larger than one packet. Its packets may be repeated or out of order, but the
    /// first one must come first, since only it shows that a TLS connection starts.
    fn learn_server_name(&mut self, tcp: &Tcp) {
        let data = tcp.data;
        let connection = (tcp.source, tcp.source_port, tcp.destination, tcp.destination_port);
        let mut sequence = tcp.sequence;
        if tcp.syn {
            // SYN, which starts a connection and takes one number, before any data
            sequence = sequence.wrapping_add(1);
            if self.hellos.get(&connection).is_some_and(|hello| hello.first != sequence) {
                self.hellos.remove(&connection); // from an earlier connection with the same ports
            }
        }
        if data.is_empty() {
            return;
        }
        if let Some(request) = http_request().captures(data) {
            let name = clean_hostname(&request[1]);
            if name.parse::<IpAddr>().is_err() {
                self.add_hostname(tcp.destination, &name);
            }
            return;
        }
        let known = self.hellos.get(&connection).map(|hello| sequence.wrapping_sub(hello.first) as usize);
        let (mut hello, position) = match known {
            Some(position) if position <= MAX_HELLO_SIZE => (self.hellos.remove(&connection).unwrap(), position),
            _ => {
                // The packet may end anywhere, even after the first byte
                if !data.iter().zip([0x16, 0x03]).all(|(&byte, wanted)| byte == wanted) || !is_public(tcp.destination) {
                    return; // not the start of a TLS connection to a public IP
                }
                self.hellos.remove(&connection);
                (Hello { first: sequence, pieces: BTreeMap::new(), packets: 0, age: 0 }, 0)
            }
        };
        // Of a repeated packet, the longer version counts
        if hello.pieces.get(&position).is_none_or(|piece| piece.len() <= data.len()) {
            hello.pieces.insert(position, data.to_vec());
        }

        let mut start = Vec::new();
        while let Some(entry) = hello.pieces.first_entry() {
            if *entry.key() > start.len() {
                break; // a packet is missing
            }
            let (position, piece) = entry.remove_entry();
            start.extend_from_slice(piece.get(start.len() - position..).unwrap_or_default());
        }
        if !matches!(start.get(5), None | Some(&1)) {
            return; // another kind of message
        }
        let (message, unfinished) = first_message(&start);
        match server_name(&message) {
            Some(name) => self.add_hostname(tcp.destination, &clean_hostname(name)),
            None => {
                let size = start.len() + hello.pieces.values().map(Vec::len).sum::<usize>();
                if unfinished && size <= MAX_HELLO_SIZE && hello.packets < MAX_HELLO_PACKETS {
                    if self.hellos.len() >= MAX_HELLOS {
                        // Forget the oldest, whose rest probably never came
                        let oldest = self.hellos.iter().min_by_key(|(_, hello)| hello.age).map(|(&key, _)| key);
                        self.hellos.remove(&oldest.unwrap());
                    }
                    hello.pieces.insert(0, start);
                    hello.packets += 1;
                    self.age += 1;
                    hello.age = self.age;
                    self.hellos.insert(connection, hello);
                }
            }
        }
    }

    /// Returns what is known about each public IP, with the busiest first
    pub fn rows(&self, limit: Option<usize>) -> Vec<Row> {
        let mut rows: Vec<Row> = self
            .ips
            .iter()
            .map(|(&ip, counters)| Row {
                ip,
                hostnames: self.hostnames.get(&ip).cloned().unwrap_or_default(),
                ports: busiest_ports(&counters.ports),
                packets_from: counters.packets_from,
                packets_to: counters.packets_to,
                bytes_from: counters.bytes_from,
                bytes_to: counters.bytes_to,
                first_seen: counters.first_seen,
                last_seen: counters.last_seen,
                lookup: Default::default(),
            })
            .collect();
        // IPv4 before IPv6 where the counts are the same
        rows.sort_by_key(|row| (std::cmp::Reverse(row.packets_from + row.packets_to), row.ip));
        rows.truncate(limit.unwrap_or(usize::MAX));
        rows
    }

    pub fn is_empty(&self) -> bool {
        self.ips.is_empty()
    }

    #[cfg(test)]
    pub fn waiting_hellos(&self) -> usize {
        self.hellos.len()
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::packet::build::*;
    use crate::packet::LINK_ETHERNET;

    /// The first message of a TLS connection to the named server, in one record
    pub fn client_hello(name: &str) -> Vec<u8> {
        let mut extension = vec![0, 0];
        extension.extend((name.len() as u16 + 5).to_be_bytes());
        extension.extend((name.len() as u16 + 3).to_be_bytes());
        extension.push(0);
        extension.extend((name.len() as u16).to_be_bytes());
        extension.extend(name.bytes());
        let mut body = vec![3, 3];
        body.extend([0; 32]); // random bytes
        body.extend([0, 0, 2, 0x13, 0x01, 1, 0]); // no session ID, one cipher suite, no compression
        body.extend((extension.len() as u16).to_be_bytes());
        body.extend(extension);
        let mut message = vec![1, 0];
        message.extend((body.len() as u16).to_be_bytes());
        message.extend(body);
        let mut record = vec![0x16, 3, 1];
        record.extend((message.len() as u16).to_be_bytes());
        record.extend(message);
        record
    }

    /// TCP packets with the data in pieces of the given sizes, and the rest in a last one
    fn tls_packets(data: &[u8], ip: &str, sizes: &[usize], port: u16) -> Vec<Vec<u8>> {
        let mut sequence = u32::MAX - 9; // so that the numbers start again from 0 on the way
        let mut packets = Vec::new();
        let mut rest = data;
        for &size in sizes.iter().chain([&usize::MAX]) {
            let (piece, after) = rest.split_at(size.min(rest.len()));
            packets.push(ip_packet(ip, port, sequence, 0x18, piece));
            sequence = sequence.wrapping_add(piece.len() as u32);
            rest = after;
        }
        packets
    }

    fn ip_packet(ip: &str, port: u16, sequence: u32, flags: u8, data: &[u8]) -> Vec<u8> {
        self::ip("10.0.0.5", ip, 6, &tcp(port, 443, sequence, flags, data))
    }

    pub fn traffic_of(packets: &[Vec<u8>]) -> Traffic {
        let mut traffic = Traffic::default();
        for (index, packet) in packets.iter().enumerate() {
            traffic.add(LINK_ETHERNET, packet, packet.len() as u64, index as u64);
        }
        traffic
    }

    fn hostnames(packets: &[Vec<u8>]) -> Vec<String> {
        traffic_of(packets).rows(None).first().map(|row| row.hostnames.clone()).unwrap_or_default()
    }

    #[test]
    fn counts_packets_in_each_direction() {
        let mut packets = vec![ip("10.0.0.5", "8.8.8.8", 6, &tcp(50000, 443, 0, 0x10, b"")); 3];
        packets.extend(vec![ip("8.8.8.8", "10.0.0.5", 6, &tcp(443, 50000, 0, 0x10, b"")); 2]);
        packets.push(ip("fd00::5", "2620:fe::fe", 17, &udp(50000, 53, b"")));
        packets.push(ip("10.0.0.5", "192.168.1.1", 17, &udp(50000, 53, b"")));
        let rows = traffic_of(&packets).rows(None);
        assert_eq!(rows.len(), 2);
        assert_eq!((rows[0].ip.to_string().as_str(), rows[0].packets_from, rows[0].packets_to), ("8.8.8.8", 2, 3));
        assert_eq!((rows[0].bytes_from, rows[0].bytes_to), (2 * 54, 3 * 54));
        assert_eq!((rows[0].first_seen, rows[0].last_seen), (0, 4));
        assert_eq!(rows[0].ports, ["443/tcp"]);
        assert_eq!((rows[1].ip.to_string().as_str(), rows[1].packets_to), ("2620:fe::fe", 1));
        assert_eq!(rows[1].ports, ["53/udp"]);
        assert_eq!(traffic_of(&packets).rows(Some(1)).len(), 1);
    }

    #[test]
    fn same_counts_are_ordered_by_address() {
        let packets: Vec<_> = ["2620:fe::fe", "9.9.9.9", "100.0.0.1", "2001:4860:4860::8888"]
            .iter()
            .map(|address| {
                let source = if address.contains(':') { "fd00::5" } else { "10.0.0.5" };
                ip(source, address, 17, &udp(1, 2, b""))
            })
            .collect();
        let order: Vec<String> = traffic_of(&packets).rows(None).iter().map(|row| row.ip.to_string()).collect();
        assert_eq!(order, ["9.9.9.9", "100.0.0.1", "2001:4860:4860::8888", "2620:fe::fe"]);
    }

    #[test]
    fn busiest_ports_come_first_and_stay_limited() {
        let mut packets = Vec::new();
        for port in 1..=200u16 {
            packets.push(ip("10.0.0.5", "8.8.8.8", 6, &tcp(50000, port, 0, 2, b"")));
        }
        for _ in 0..300 {
            packets.push(ip("10.0.0.5", "8.8.8.8", 17, &udp(50000, 53, b"")));
        }
        packets.extend(vec![ip("10.0.0.5", "8.8.8.8", 6, &tcp(50000, 53, 0, 2, b"")); 250]);
        let ports = traffic_of(&packets).rows(None)[0].ports.clone();
        assert_eq!(ports.len(), MAX_PORTS);
        assert_eq!(ports[..2], ["53/udp", "53/tcp"]);
    }

    #[test]
    fn shows_the_hostnames_that_were_looked_up() {
        let answer = dns_answer("Example.COM", &["93.184.216.34", "10.1.2.3", "2606:2800:220:1::1"]);
        let packets = [
            ip("8.8.8.8", "10.0.0.5", 17, &udp(53, 50000, &answer)),
            ip("8.8.8.8", "10.0.0.5", 17, &udp(53, 50000, &dns_answer("other.example", &["93.184.216.34"]))),
            ip("10.0.0.5", "93.184.216.34", 6, &tcp(50000, 80, 0, 2, b"")),
            ip("fd00::5", "2606:2800:220:1::1", 6, &tcp(50000, 80, 0, 2, b"")),
        ];
        let rows = traffic_of(&packets).rows(None);
        let names = |ip: &str| rows.iter().find(|row| row.ip.to_string() == ip).unwrap().hostnames.clone();
        assert_eq!(names("93.184.216.34"), ["example.com", "other.example"]);
        assert_eq!(names("2606:2800:220:1::1"), ["example.com"]);
        assert!(names("8.8.8.8").is_empty());
    }

    #[test]
    fn hostnames_are_limited_and_cleaned() {
        let mut packets = vec![ip("10.0.0.5", "93.184.216.34", 6, &tcp(50000, 80, 0, 2, b""))];
        for index in 0..8 {
            let answer = dns_answer(&format!("Host{index}.Bad\u{1b}Name.example."), &["93.184.216.34"]);
            packets.push(ip("8.8.8.8", "10.0.0.5", 17, &udp(53, 50000, &answer)));
        }
        let rows = traffic_of(&packets).rows(None);
        let names = rows.iter().find(|row| row.ip.to_string() == "93.184.216.34").unwrap().hostnames.clone();
        assert_eq!(names.len(), MAX_HOSTNAMES);
        assert_eq!(names[0], "host0.bad?name.example");
        assert_eq!(clean_hostname(&[b'a'; 300]).len(), 253);
        assert_eq!(clean_hostname(b"caf\xc3\xa9.example.."), "caf??.example");
    }

    #[test]
    fn shows_the_server_names_of_tls_connections() {
        let hello = client_hello("secure.example");
        assert_eq!(hostnames(&tls_packets(&hello, "8.8.8.8", &[], 50000)), ["secure.example"]);
        // Spread over packets, also with one byte in the first
        for sizes in [&[1][..], &[2], &[5], &[6], &[50, 10], &[1, 1, 1, 1, 1, 1, 30]] {
            assert_eq!(hostnames(&tls_packets(&hello, "8.8.8.8", sizes, 50000)), ["secure.example"], "{sizes:?}");
        }
    }

    #[test]
    fn server_names_can_be_spread_over_tls_records() {
        let hello = client_hello("secure.example");
        let message = &hello[5..];
        let mut records = Vec::new();
        for piece in message.chunks(20) {
            records.extend([0x16, 3, 1]);
            records.extend((piece.len() as u16).to_be_bytes());
            records.extend(piece);
        }
        assert_eq!(hostnames(&tls_packets(&records, "8.8.8.8", &[], 50000)), ["secure.example"]);
        assert_eq!(hostnames(&tls_packets(&records, "8.8.8.8", &[30, 30], 50000)), ["secure.example"]);
    }

    #[test]
    fn split_server_names_survive_repeated_and_mixed_packets() {
        let hello = client_hello("secure.example");
        let packets = tls_packets(&hello, "8.8.8.8", &[20, 20], 50000);
        let other = tls_packets(&client_hello("other.example"), "9.9.9.9", &[20, 20], 50001);
        let repeated =
            [&packets[0], &packets[0], &other[0], &packets[1], &other[1], &packets[1], &packets[2], &other[2]];
        let rows = traffic_of(&repeated.map(Clone::clone)).rows(None);
        let names: Vec<_> = rows.iter().map(|row| row.hostnames.join(" ")).collect();
        assert_eq!(names, ["secure.example", "other.example"]);
        // Out of order, as long as the first one comes first
        let mixed = [packets[0].clone(), packets[2].clone(), packets[1].clone()];
        assert_eq!(hostnames(&mixed), ["secure.example"]);
        let mixed = [packets[2].clone(), packets[0].clone(), packets[1].clone()];
        assert!(hostnames(&mixed).is_empty());
    }

    #[test]
    fn new_connections_with_the_same_ports_start_again() {
        let unfinished = tls_packets(&client_hello("first.example"), "8.8.8.8", &[30], 50000);
        let syn = ip_packet("8.8.8.8", 50000, 999, 2, b"");
        let mut second = Vec::new();
        let hello = client_hello("second.example");
        second.push(ip_packet("8.8.8.8", 50000, 1000, 0x18, &hello[..30]));
        second.push(ip_packet("8.8.8.8", 50000, 1030, 0x18, &hello[30..]));
        let packets = [vec![unfinished[0].clone(), syn], second].concat();
        assert_eq!(hostnames(&packets), ["second.example"]);
    }

    #[test]
    fn unfinished_tls_messages_use_little_memory() {
        let hello = client_hello("secure.example");
        let mut traffic = Traffic::default();
        for port in 0..1000u16 {
            let packet = ip_packet("8.8.8.8", 10000 + port, 0, 0x18, &hello[..30]);
            traffic.add(LINK_ETHERNET, &packet, 0, 0);
        }
        assert_eq!(traffic.waiting_hellos(), MAX_HELLOS);
        // A message that never ends is given up
        let mut traffic = Traffic::default();
        let mut endless = vec![0x16, 3, 1, 0xff, 0xff, 1, 0, 0xff, 0xff];
        endless.resize(40_000, 0);
        for (index, piece) in endless.chunks(1000).enumerate() {
            let packet = ip_packet("8.8.8.8", 50000, index as u32 * 1000, 0x18, piece);
            traffic.add(LINK_ETHERNET, &packet, 0, 0);
        }
        assert_eq!(traffic.waiting_hellos(), 0);
        // And so is one that comes in too many packets
        let hello = client_hello(&format!("{}.example", "a".repeat(200)));
        let mut traffic = Traffic::default();
        for index in 0..150u32 {
            let packet = ip_packet("8.8.8.8", 50000, index, 0x18, &hello[index as usize..index as usize + 1]);
            traffic.add(LINK_ETHERNET, &packet, 0, 0);
        }
        assert!(traffic.rows(None)[0].hostnames.is_empty());
    }

    #[test]
    fn damaged_tls_messages_are_ignored() {
        let hello = client_hello("secure.example");
        for position in 0..hello.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut damaged = hello.clone();
                damaged[position] = value;
                traffic_of(&tls_packets(&damaged, "8.8.8.8", &[position], 50000));
            }
        }
        // Not a first message, and a first message without a name
        assert!(hostnames(&tls_packets(&[0x16, 3, 3, 0, 4, 2, 0, 0, 0], "8.8.8.8", &[], 50000)).is_empty());
        assert!(hostnames(&tls_packets(b"\x17\x03\x03\x00\x01x", "8.8.8.8", &[], 50000)).is_empty());
    }

    #[test]
    fn tls_to_a_private_server_is_not_collected() {
        let mut traffic = Traffic::default();
        let hello = client_hello("secure.example");
        traffic.add(LINK_ETHERNET, &ip_packet("192.168.1.1", 50000, 0, 0x18, &hello[..30]), 0, 0);
        assert_eq!(traffic.waiting_hellos(), 0);
    }

    #[test]
    fn shows_the_host_names_of_http_requests() {
        let request = |text: &str| ip("10.0.0.5", "8.8.8.8", 6, &tcp(50000, 80, 0, 0x18, text.as_bytes()));
        let names = |text: &str| hostnames(&[request(text)]);
        assert_eq!(names("GET / HTTP/1.1\r\nHost: Www.Example.com\r\n\r\n"), ["www.example.com"]);
        assert_eq!(names("POST /a?b HTTP/1.0\r\nAccept: */*\r\nHOST:\texample.com:8080 \r\n\r\n"), ["example.com"]);
        assert_eq!(names("OPTIONS * HTTP/1.1\r\nhost:example.com\r\n"), ["example.com"]);
        // Requests to a proxy, an IP as the name, and other text
        assert!(names("GET http://example.com/ HTTP/1.1\r\nHost: example.com\r\n\r\n").is_empty());
        assert!(names("CONNECT example.com:443 HTTP/1.1\r\nHost: example.com:443\r\n\r\n").is_empty());
        assert!(names("GET / HTTP/1.1\r\nHost: 8.8.8.8\r\n\r\n").is_empty());
        assert!(names("GET / HTTP/1.1\r\n\r\nHost: example.com\r\n").is_empty());
        assert!(names("GET / HTTP/2\r\nHost: example.com\r\n\r\n").is_empty());
        // Every request of a connection is read
        let both = [
            request("GET / HTTP/1.1\r\nHost: one.example\r\n\r\n"),
            request("GET / HTTP/1.1\r\nHost: two.example\r\n\r\n"),
        ];
        assert_eq!(hostnames(&both), ["one.example", "two.example"]);
    }

    #[test]
    fn long_requests_do_not_take_long() {
        let mut text = String::from("GET / HTTP/1.1\r\n");
        for _ in 0..2000 {
            text.push_str("X-Header: value\r\n");
        }
        let started = std::time::Instant::now();
        for _ in 0..50 {
            assert!(hostnames(&[ip("10.0.0.5", "8.8.8.8", 6, &tcp(50000, 80, 0, 0x18, text.as_bytes()))]).is_empty());
        }
        assert!(started.elapsed().as_secs() < 5);
    }
}
