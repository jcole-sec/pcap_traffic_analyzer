# The Python build

`pcap_analyzer.py` is the build this tool started with. The [main readme](../readme.md) describes the tool and the Rust program, which is what the releases are built around. This build takes the same options, shows the same table and saves the same files, and both builds can share one `--cache` file.

Use it where Python is at hand and a program file is not wanted, or for the kinds of tunnels that only Scapy reads.

## Install

```
cd python
pip3 install -r requirements.txt
```

Requires Python 3.10 or later. `pcap_analyzer.py` and `requirements.txt` are also part of each [release](https://github.com/jcole-sec/pcap_traffic_analyzer/releases/latest), with a `SHA256SUMS` file to check them with.

Live capture needs libpcap, which Linux and macOS usually have, or [Npcap](https://npcap.com/) on Windows.

## Usage

The options are those of the Rust program:

```
python3 pcap_analyzer.py -d ../samples/
python3 pcap_analyzer.py -d ../samples/ --no-lookup -o results.json
python3 pcap_analyzer.py -d ../samples/ --cache lookups.json --top 10
python3 pcap_analyzer.py --list-interfaces
sudo -E python3 pcap_analyzer.py -i eth0 --duration 60 --filter "tcp port 443"
python3 pcap_analyzer.py --help
```

Set `THREATFOX_API_KEY` to check the IPs against ThreatFox, as the main readme explains.

## How it differs from the Rust program

- Speed. The five samples take about 45 seconds, and about 0.2 seconds with the Rust program on the same computer.
- Live capture always needs libpcap or Npcap. The Rust program can capture without them on Linux and Windows.
- On Windows, `--list-interfaces` shows the short names, such as `Wi-Fi`, and `-i` takes those.
- Long messages are wrapped to the window width.
- Scapy opens more kinds of tunnels. The Rust program reads Ethernet, VLAN tags, Linux cooked captures, loopback and raw IP captures, IPv4 and IPv6 inside each other, and GRE.
- In pcapng files, a time offset of the interface (`if_tsoffset`) is left out of the times. The Rust program adds it. Few programs write one.
- `3fff::/20`, which is reserved for documentation, counts as public with Python versions before 3.13.

The saved CSV and JSON files of the two builds are identical byte for byte for the five sample captures, and a workflow compares them on every change.

## Tests

The tests need no network access or key:

```
python3 -m unittest discover tests
```

One more test captures real packets from a virtual interface. It is skipped unless run as root on Linux:

```
sudo unshare -n python3 -m unittest discover tests -k RealCapture
```

The tests run on Linux, Windows and macOS, each with Python 3.10 and 3.14.
