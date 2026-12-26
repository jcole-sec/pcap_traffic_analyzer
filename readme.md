# PCAP Traffic Analyzer

## What?

pcap_analyzer is a program that will recurse through a provided directory to identify pcaps, or capture live traffic from a network interface, extract unique public IPs, and provide security intelligence via a user-friendly graph output.

It is one program file, written in Rust, for Linux, Windows and macOS. Nothing else has to be installed to read capture files. The earlier [Python build](#python-build), `pcap_analyzer.py`, takes the same options and saves the same files, and stays in this repository.

## Why?

This tool is meant to provide intelligence in available network packet data. The primary objectives are:
- To aid in external network traffic characterization IP enrichment
- To identify the presence of malicious connections within network traffic
- To enumerate specific malware attributes associated with malicious connections

The recursive pcap extraction may be useful where data is hosted on remote share (such as an Arkime or Zeek server) and folder contents hold more than just pcap files.

Anticipated users include:
- Security analysts for threat hunting activities
- DFIR professionals for incident response investigations
- Security and AppSec Engineers for traffic profiling

## How?

```mermaid
flowchart LR
    A[Directory] -->|search recursively| B[Capture files]
    I[Network interface] -->|live capture| C
    B -->|read packets| C[Source and<br>destination IPs<br>with packet counts<br>and host names]
    C -->|remove duplicates,<br>private and reserved| D[Public IPs]
    D --> E[RIPE:<br>network and country]
    D -->|if an API key is set| F[ThreatFox:<br>malware details]
    E --> G[Results table<br>per pcap]
    F --> G
    G -->|with --output| H[CSV or JSON file]
```

Steps:
- Retrieve a list of `.pcap`, `.pcapng` and `.cap` files recursively from a directory. A file with one of these endings that was packed with gzip is read as it is
- Parse source and destination IPv4 and IPv6 address values and count the packets in each direction
- Identify public IP addresses
- Use RIR data to provide IP enrichment data. The program leverages the RIPE API, which is capable of retrieving other RIR data (ARIN, LACNIC, etc.)
- Use ThreatFox's API to identify and characterize malicious IPs (needs a free API key)
- Return enriched IP data to the user via a color-formated graph to aid in visual analysis

Data returned includes:
- Public IP Address, with the busiest first
- Host name of the IP, taken from the DNS answers, the start of TLS connections (such as HTTPS) and unencrypted HTTP requests in the capture. A program can send any name when it connects, so treat it as a hint. (`+1` means there are more; files saved with `--output` list up to five)
- Ports used with that IP, with the busiest first (`+2` means there are more; saved files list the 50 busiest). The lower port of each packet is counted, since the higher one is usually the client's temporary port
- Number of packets and bytes sent from and to that IP
- When the IP was first and last seen (in saved files only)
- Network Range of associated IP (RIPE data)
- Network name (RIPE data)
- Country of IP registration (RIPE data)
- A malware score based on Threatfox's confidence level (reference API documentation link below for details)
- Threatfox's malware type classification (e.g., `botnet_cc`, `payload_delivery`, ...)
- Threatfox's malware alias or common name (e.g., `Bokbot`, `CobaltStrike`, ...)

A narrow terminal window shows fewer columns, so that those it shows are never cut off. The network range and the byte counts are left out first, then the ports and packet counts, and the lookup results last. The line below the table names the hidden columns. A very long host name is shortened and ends in three dots. Files saved with `--output` always have everything.

Up to four lookups run at the same time. If a service is busy or the connection drops, the lookup is tried up to two more times. A service that keeps failing gets one try per IP until it answers again.

In the table, `-` means the service has no data for the IP. `?` means the IP was not checked, because the lookup failed or no ThreatFox key is set, so it is **not** a sign that the IP is clean.

The public IPs found are sent to RIPE and, if a key is set, to ThreatFox. Nothing else from the pcaps leaves your computer. With `--no-lookup`, nothing is sent at all: the table then shows the host names, ports and counts, which come from the traffic itself. This also works without an internet connection.

### API references
- [RIPE Whois API](https://stat.ripe.net/docs/02.data-api/whois.html)
- [Threatfox API](https://threatfox.abuse.ch/api)

## Future Improvements

- [x] Include support for live data capture (real-time monitoring).
- [ ] Additional IP data enrichments (e.g., Greynoise, which needs a key)
- [x] Add counters and directionality (source or destination)

## Install

Download the file for your system from the [latest release](https://github.com/jcole-sec/pcap_traffic_analyzer/releases/latest) and unpack it. It holds the program and this readme.

| System | File |
|---|---|
| Linux, Intel or AMD processor | `pcap_analyzer-v<version>-linux-x86_64.tar.gz` |
| Linux, ARM processor | `pcap_analyzer-v<version>-linux-arm64.tar.gz` |
| Windows | `pcap_analyzer-v<version>-windows-x86_64.zip` |
| macOS, Apple processor | `pcap_analyzer-v<version>-macos-arm64.tar.gz` |
| macOS, Intel processor | `pcap_analyzer-v<version>-macos-x86_64.tar.gz` |

Each release also has a `SHA256SUMS` file to check the downloads with:

```
sha256sum --check --ignore-missing SHA256SUMS
tar -xzf pcap_analyzer-v*-linux-x86_64.tar.gz
./pcap_analyzer-v*/pcap_analyzer --version
```

The program can be copied anywhere, for example to a folder on your `PATH`. The Linux files are built on Ubuntu 22.04, and run on systems with its glibc (2.35) or a later one, such as Debian 12. macOS can refuse to start a program that a browser downloaded; `xattr -d com.apple.quarantine pcap_analyzer` allows it.

To build it yourself, with [Rust](https://rustup.rs/) 1.82 or later:

```
cd rust
cargo build --release
target/release/pcap_analyzer --version
```

To check IPs against ThreatFox, get a free key from [auth.abuse.ch](https://auth.abuse.ch/) and set it as an environment variable. Don't save it in this repository.

```
export THREATFOX_API_KEY="<your key>"      # Linux, macOS
$env:THREATFOX_API_KEY = "<your key>"      # PowerShell
```

## Usage

```
pcap_analyzer is a tool that will:
    * recurse through a provided directory to identify pcaps,
      or capture live traffic from a network interface,
    * extract unique public IPs,
    * and provide security intelligence via a user-friendly graph output.

Usage: pcap_analyzer [OPTIONS]

Options:
  -d, --directory <DIRECTORY>  The directory path to scan for pcap files [default: current directory]
  -i, --interface <INTERFACE>  Capture live traffic from this network interface instead, until Ctrl+C
                               is pressed. Needs administrator or root rights
      --list-interfaces        Show the network interfaces that can be captured from
      --duration <SECONDS>     With --interface: stop after this many seconds
      --count <PACKETS>        With --interface: stop after this many packets
      --filter <EXPRESSION>    With --interface: only capture the packets that match this filter, in
                               tcpdump syntax, such as "tcp port 443" or "not port 22"
      --top <N>                Only look up, show and save the N public IPs with the most packets of
                               each pcap or capture. A live capture looks them up when it ends
      --no-lookup              Send nothing to RIPE or ThreatFox. Shows what the traffic itself tells
      --cache <FILE>           Remember lookup results in this .json file and use them in later runs,
                               those from ThreatFox for a day and those from RIPE for a week
  -o, --output <FILE>          Also save the results to a .csv or .json file. An existing file is
                               replaced
  -h, --help                   Print help
  -V, --version                Print version

Set THREATFOX_API_KEY to check the IPs against ThreatFox.
A free key is available from https://auth.abuse.ch/
```

Some examples:

```
pcap_analyzer -d samples/
pcap_analyzer -d samples/ --no-lookup -o results.json
pcap_analyzer -d samples/ --cache lookups.json --top 10
```

### Live capture

Watch the public IPs in live traffic. The table updates while it runs and shows the 20 busiest IPs. Press Ctrl+C to stop and get the full table.

```
pcap_analyzer --list-interfaces
sudo pcap_analyzer -i eth0
sudo -E pcap_analyzer -i eth0 --duration 60 -o results.json
sudo pcap_analyzer -i eth0 --filter "tcp port 443"
```

- With `--top`, the IPs are looked up when the capture ends, because others can become the busiest ones until then.
- Needs root on Linux and macOS (`sudo -E` keeps `THREATFOX_API_KEY`), and an administrator terminal on Windows.
- The capture uses libpcap, which Linux and macOS usually have, or [Npcap](https://npcap.com/) on Windows. It is loaded when a capture starts. Where it is not installed, Linux and Windows capture with what they have built in, see the next section.
- On Windows with Npcap, `--list-interfaces` shows the device names with their descriptions, such as `\Device\NPF_{...}  (Intel(R) Ethernet Connection)`. `-i` takes either of the two.
- Every public IP the computer talks to during the capture is sent to RIPE and, if a key is set, to ThreatFox, unless you add `--no-lookup`. Only capture on networks you are allowed to monitor.
- `--filter` captures only the packets that match, in [tcpdump syntax](https://www.tcpdump.org/manpages/pcap-filter.7.html): `"tcp port 443"`, `"not port 22"`, `"host 192.0.2.7"`. A filter with a mistake is reported before the capture starts. Filters need libpcap or Npcap.
- The packets themselves are not saved.

### Capturing without libpcap or Npcap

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

### Remembering lookups

With `--cache FILE`, lookup results are kept in a file and used again in later runs, so the services are not asked twice about the same IP:

```
pcap_analyzer -d samples/ --cache lookups.json
```

Results from ThreatFox are used for a day and those from RIPE for a week. Saved results from ThreatFox are also used if no key is set. Failed lookups are not kept. The file contains the IPs that were looked up, but no key. If the file exists and is something else, it is not touched and the exit code is 2.

### Saving results

Save the results of all pcaps, or of a live capture, to one file:

```
pcap_analyzer -d samples/ -o results.csv
```

Values are empty (`null` in JSON) where there is no data. `ripe_checked` and `threatfox_checked` are false where the lookup failed or was skipped. In CSV files, text that a spreadsheet could run as a formula starts with a `'`.

The exit code is 0, or 1 if a pcap could not be read (the others are still processed) or the results could not be saved. It is 2 for wrong options, an unknown interface, a filter that cannot be used or a `--cache` file with other content.

## Python build

`pcap_analyzer.py` is the build this tool started with. It takes the same options, shows the same table and saves the same files, and both builds can share one `--cache` file. Use it where Python is at hand and a program file is not wanted, or for the kinds of tunnels that only Scapy reads.

```
pip3 install -r requirements.txt
python3 pcap_analyzer.py -d samples/
```

It requires Python 3.10 or later. `pcap_analyzer.py` and `requirements.txt` are also part of each release.

How it differs:

- Speed. The five samples take about 45 seconds, and about 0.2 seconds with the Rust build on the same computer.
- Live capture always needs libpcap or Npcap.
- On Windows, `--list-interfaces` shows the short names, such as `Wi-Fi`, and `-i` takes those.
- Long messages are wrapped to the window width.
- Scapy opens more kinds of tunnels. The Rust build reads Ethernet, VLAN tags, Linux cooked captures, loopback and raw IP captures, IPv4 and IPv6 inside each other, and GRE.
- In pcapng files, a time offset of the interface (`if_tsoffset`) is left out of the times. The Rust build adds it. Few programs write one.
- `3fff::/20`, which is reserved for documentation, counts as public with Python versions before 3.13.

The saved CSV and JSON files of the two builds are identical byte for byte for the five sample captures, and a workflow compares them on every change.

## Development

The tests need no network access or key. For the Rust build, whose parts [rust/readme.md](rust/readme.md) describes:

```
cd rust
cargo test
```

For the Python build:

```
python3 -m unittest discover tests
```

Each build has one more test that captures real packets from a virtual interface. They are skipped unless asked for, and need root on Linux:

```
sudo unshare -n env "PATH=$PATH" "HOME=$HOME" cargo test --test cli -- --ignored
sudo unshare -n python3 -m unittest discover tests -k RealCapture
```

The tests run on Linux, Windows and macOS, those of the Python build each with Python 3.10 and 3.14.

### Releases

Releases are made by the `Release` workflow, which is started by hand in the Actions tab. It raises the version number of both builds (patch, minor or major), tests them with that version, builds the program for each system, and only then commits the version, tags it and publishes the release. With `dry_run` it does everything except publishing. If a run pushed the tag but could not publish the release, run it again with `none` to finish that release.

## Demonstration

The output for one of the sample captures, with an API key for ThreatFox:

```
$ pcap_analyzer -d samples/
...
[*] Processing PCAP: samples/2023-03-24-IcedID.pcap

                                  Public IPs from pcap: samples/2023-03-24-IcedID.pcap
+----------------+---------------------------+------+------+--------------+---------+-------+-----------+--------------+
|                |                           | Pkts | Pkts |              |         | Mal   |           |              |
| IP             | Hostname                  | From |   To | Net Name     | Country | Score | Mal Type  | Mal Alias    |
+================+===========================+======+======+==============+=========+=======+===========+==============+
| 31.220.50.207  | voiceinfosys.net          | 3102 | 1484 | HOSTINGER-HO | US      | 100   | botnet_cc | Agentemis,BE |
|                |                           |      |      | STING        |         |       |           | ACON,CobaltS |
|                |                           |      |      |              |         |       |           | trike,cobeac |
|                |                           |      |      |              |         |       |           | on           |
| 195.20.17.21   | gabrikxuira.com +1        | 1535 |  245 | EE-BLUEVPS-2 | IL      | 90    | botnet_cc | BokBot,IceID |
|                |                           |      |      | 0221010      |         |       |           |              |
| 206.166.251.62 | liguspotforsit.com        |  534 |   60 | BLNETWORKS-0 | US      | 75    | botnet_cc | BokBot,IceID |
|                |                           |      |      | 1            |         |       |           |              |
| 142.250.68.10  | firebasestorage.google... |  297 |  120 | GOOGLE       | US      | -     | -         | -            |
| 193.239.85.16  | -                         |   93 |   84 | RO-M247RO    | RO      | 50    | botnet_cc | BokBot,IceID |
| 5.230.73.157   | qonavlecher.com           |   49 |   46 | DE-GHOSTNET- | DE      | 75    | botnet_cc | BokBot,IceID |
|                |                           |      |      | FRA-GN-HOSTI |         |       |           |              |
|                |                           |      |      | NG-VPS       |         |       |           |              |
+----------------+---------------------------+------+------+--------------+---------+-------+-----------+--------------+
                                               - no data   ? not checked
                     A wider window or --output also shows: Ports, Bytes From, Bytes To, Net Range
```

Sample pcaps from [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/2023/) are available within the `samples/` directory of this repository.


 ### Video: 

 - [Demo Video](https://youtu.be/_KTtNDVJ344)
