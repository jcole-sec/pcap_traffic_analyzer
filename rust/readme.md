# PCAP Traffic Analyzer in Rust

A second build of the analyzer, written in Rust. It reads the same captures, takes the same options and saves the same files as [pcap_analyzer.py](../pcap_analyzer.py), which stays the main build. This one is one program file without Python, and reads captures much faster.

It is new, so its version starts at 0.1.0 and it is not part of the releases yet.

```mermaid
flowchart LR
    A[Capture files] --> R[capfile.rs:<br>pcap, pcapng, gzip]
    I[Network interface] -->|libpcap or Npcap| L[live.rs]
    I -->|without them:<br>sockets of the system| K[sockets.rs]
    K --> L
    R --> P[packet.rs:<br>layers of a packet]
    L --> P
    P --> T[traffic.rs:<br>counts and host names<br>per public IP]
    T --> E[enrich.rs:<br>lookups in the background]
    E --> K[lookup.rs:<br>RIPE and ThreatFox]
    E --> C[cache.rs:<br>saved lookups]
    E --> B[table.rs:<br>results table]
    E -->|with --output| X[export.rs:<br>CSV or JSON]
```

## Build

Needs [Rust](https://rustup.rs/) 1.82 or later.

```
cd rust
cargo build --release
target/release/pcap_analyzer --version
```

The program file is `target/release/pcap_analyzer` (`pcap_analyzer.exe` on Windows). It can be copied anywhere.

## Usage

The options are those of the Python build, which the [main readme](../readme.md) explains:

```
pcap_analyzer -d samples/
pcap_analyzer -d samples/ --no-lookup -o results.json
pcap_analyzer -d samples/ --cache lookups.json --top 10
pcap_analyzer --list-interfaces
sudo pcap_analyzer -i eth0 --duration 60 --filter "tcp port 443"
```

Set `THREATFOX_API_KEY` to check the IPs against ThreatFox, as for the Python build. The file for `--cache` has the same form in both builds, so they can share one.

## How it compares with the Python build

The same:

- The saved CSV and JSON files. For the five sample captures they are identical byte for byte, and a workflow compares them on every change.
- The table, its columns for each window width, and the meaning of `-` and `?`.
- What is sent where: the public IPs to RIPE and, if a key is set, to ThreatFox. Nothing with `--no-lookup`.
- The exit codes: 0, 1 if a pcap could not be read or the results could not be saved, 2 for wrong options, an unknown interface, a bad filter or a `--cache` file with other content.

Different:

- Speed. The five samples take about 0.2 seconds instead of about 45 on the same computer.
- Live capture uses libpcap on Linux and macOS, and [Npcap](https://npcap.com/) on Windows. It is loaded when a capture starts, so files can be read without it.
- Where it is not installed, Linux and Windows capture with what they have built in, see [Capturing without libpcap or Npcap](#capturing-without-libpcap-or-npcap). The Python build needs libpcap or Npcap.
- On Windows, `--list-interfaces` shows the device names with their descriptions, such as `\Device\NPF_{...}  (Intel(R) Ethernet Connection)`. `-i` takes either of the two, not the short names such as `Wi-Fi` that the Python build shows.
- Long messages are not wrapped to the window width, so a path stays in one piece.
- Fewer kinds of tunnels are opened than Scapy knows. Read are Ethernet, VLAN tags, Linux cooked captures, loopback and raw IP captures, IPv4 and IPv6 inside each other, and GRE.
- In pcapng files, a time offset of the interface (`if_tsoffset`) is added to the times. Scapy leaves it out. Few programs write one.
- `3fff::/20`, which is reserved for documentation, does not count as public. Python versions before 3.13 count it.

## Capturing without libpcap or Npcap

If the library is not found, a capture starts anyway on Linux and Windows, and says so. `--filter` is not available then, because libpcap is what turns a filter into a program for the system. Root or administrator rights are needed as before.

| | Linux | Windows |
|---|---|---|
| Uses | a packet socket | two raw sockets, for IPv4 and IPv6 |
| Sees | whole frames in both directions, as libpcap does | IP packets only |
| Sizes | as with libpcap, except that a VLAN tag that the network card removed is not counted | without the Ethernet header, so 14 bytes less for each packet |
| Interfaces | Ethernet, Wi-Fi, loopback and tunnels that carry plain IP packets | chosen by the name or description that Windows shows, by the name that Npcap uses, or by one of its IP addresses |

On Windows the system decides what a raw socket gets to see, so some traffic can be missing, and the firewall can hold back incoming packets. IPv6 packets are counted only if Windows passes them on whole. For a full capture, install Npcap.

macOS always has libpcap, so there is nothing else for it.

To use the built-in capture although the library is installed, set `PCAP_ANALYZER_CAPTURE=built-in`.

## Tests

The tests need no network access or key:

```
cargo test
```

One more test captures real packets, with libpcap and without. It is skipped unless asked for. On Linux it needs root and uses a virtual interface in a network of its own:

```
sudo unshare -n env "PATH=$PATH" "HOME=$HOME" cargo test --test cli -- --ignored
```

On Windows it needs a terminal opened as administrator, tests the raw sockets, and sends three small packets to 192.0.43.8, an address that IANA reserved:

```
cargo test --test cli -- --ignored
```
