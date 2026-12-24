# PCAP Traffic Analyzer

## What?

pcap_analyzer.py is a script that will recurse through a provided directory to identify pcaps, or capture live traffic from a network interface, extract unique public IPs, and provide security intelligence via a user-friendly graph output.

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
    B -->|Scapy| C[Source and<br>destination IPs<br>with packet counts<br>and host names]
    C -->|remove duplicates,<br>private and reserved| D[Public IPs]
    D --> E[RIPE:<br>network and country]
    D -->|if an API key is set| F[ThreatFox:<br>malware details]
    E --> G[Results table<br>per pcap]
    F --> G
    G -->|with --output| H[CSV or JSON file]
```

Script steps:
- Use `os.walk()` to retrieve a list of `.pcap`, `.pcapng` and `.cap` files recursively from a directory
- Use Scapy's `PcapReader` to parse source and destination IPv4 and IPv6 address values and count the packets in each direction
- Use Python's `ipaddress` module to identify public IP addresses
- Use RIR data to provide IP enrichment data. The script leverages the RIPE API, which is capable of retrieving other RIR data (ARIN, LACNIC, etc.)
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

- [x] Include support for live data capture via Scapy (real-time monitoring). 
- [ ] Additional IP data enrichments (e.g., Greynoise, which needs a key)
- [x] Add counters and directionality (source or destination)

## Install

```
pip3 install -r requirements.txt
```

Requires Python 3.10 or later. The tests run on Linux, Windows and macOS, each with Python 3.10 and 3.14.

There is also a [build in Rust](rust/readme.md) with the same options and the same saved files. It is one program file without Python and reads captures much faster. It is new, and not part of the releases yet.

Instead of cloning the repository, you can download `pcap_analyzer.py` and `requirements.txt` from the [latest release](https://github.com/jcole-sec/pcap_traffic_analyzer/releases/latest). Each release also has a `SHA256SUMS` file to check the downloads with:

```
sha256sum --check SHA256SUMS
python3 pcap_analyzer.py --version
```

To check IPs against ThreatFox, get a free key from [auth.abuse.ch](https://auth.abuse.ch/) and set it as an environment variable. Don't save it in this repository.

```
export THREATFOX_API_KEY="<your key>"      # Linux, macOS
$env:THREATFOX_API_KEY = "<your key>"      # PowerShell
```

## Usage


```
usage: pcap_analyzer.py [-h] [-d DIRECTORY | -i INTERFACE | --list-interfaces]
                        [--duration SECONDS] [--count PACKETS]
                        [--filter EXPRESSION] [--top N] [--no-lookup]
                        [--cache FILE] [-o FILE] [--version]

pcap_analyzer.py is a script that will:
    * recurse through a provided directory to identify pcaps,
      or capture live traffic from a network interface,
    * extract unique public IPs,
    * and provide security intelligence via a user-friendly graph output.

options:
  -h, --help            show this help message and exit
  -d DIRECTORY, --directory DIRECTORY
                        The directory path to scan for pcap files.
                        Default value: [current directory]
  -i INTERFACE, --interface INTERFACE
                        Capture live traffic from this network interface instead,
                        until Ctrl+C is pressed. Needs administrator or root rights.
  --list-interfaces     Show the network interfaces that can be captured from.
  --duration SECONDS    With --interface: stop after this many seconds.
  --count PACKETS       With --interface: stop after this many packets.
  --filter EXPRESSION   With --interface: only capture the packets that match this filter,
                        in tcpdump syntax, such as "tcp port 443" or "not port 22".
  --top N               Only look up, show and save the N public IPs with the most packets
                        of each pcap or capture. A live capture looks them up when it ends.
  --no-lookup           Send nothing to RIPE or ThreatFox. Shows what the traffic itself tells.
  --cache FILE          Remember lookup results in this .json file and use them in later runs,
                        those from ThreatFox for a day and those from RIPE for a week.
  -o FILE, --output FILE
                        Also save the results to a .csv or .json file.
                        An existing file is replaced.
  --version             show program's version number and exit

Set THREATFOX_API_KEY to check the IPs against ThreatFox.
A free key is available from https://auth.abuse.ch/
```

### Live capture

Watch the public IPs in live traffic. The table updates while it runs and shows the 20 busiest IPs. Press Ctrl+C to stop and get the full table.

```
python3 pcap_analyzer.py --list-interfaces
sudo python3 pcap_analyzer.py -i eth0
sudo -E python3 pcap_analyzer.py -i eth0 --duration 60 -o results.json
sudo python3 pcap_analyzer.py -i eth0 --filter "tcp port 443"
```

- With `--top`, the IPs are looked up when the capture ends, because others can become the busiest ones until then.
- Needs root on Linux and macOS (`sudo -E` keeps `THREATFOX_API_KEY`). On Windows, install [Npcap](https://npcap.com/) and use an administrator terminal.
- Every public IP the computer talks to during the capture is sent to RIPE and, if a key is set, to ThreatFox, unless you add `--no-lookup`. Only capture on networks you are allowed to monitor.
- `--filter` captures only the packets that match, in [tcpdump syntax](https://www.tcpdump.org/manpages/pcap-filter.7.html): `"tcp port 443"`, `"not port 22"`, `"host 192.0.2.7"`. A filter with a mistake is reported before the capture starts. Filters need libpcap, which Linux and macOS usually have and which comes with Npcap on Windows.
- The packets themselves are not saved.

### Remembering lookups

With `--cache FILE`, lookup results are kept in a file and used again in later runs, so the services are not asked twice about the same IP:

```
python3 pcap_analyzer.py -d samples/ --cache lookups.json
```

Results from ThreatFox are used for a day and those from RIPE for a week. Saved results from ThreatFox are also used if no key is set. Failed lookups are not kept. The file contains the IPs that were looked up, but no key. If the file exists and is something else, it is not touched and the exit code is 2.

### Saving results

Save the results of all pcaps, or of a live capture, to one file:

```
python3 pcap_analyzer.py -d samples/ -o results.csv
```

Values are empty (`null` in JSON) where there is no data. `ripe_checked` and `threatfox_checked` are false where the lookup failed or was skipped. In CSV files, text that a spreadsheet could run as a formula starts with a `'`.

The exit code is 0, or 1 if a pcap could not be read (the others are still processed) or the results could not be saved.

Run the tests, which need no network access or key:

```
python3 -m unittest discover tests
```

One more test captures real packets from a virtual interface. It is skipped unless run as root on Linux:

```
sudo unshare -n python3 -m unittest discover tests -k RealCapture
```

### Releases

Releases are made by the `Release` workflow, which is started by hand in the Actions tab. It raises the version number (patch, minor or major), runs all tests on that version, and only then commits the version, tags it and publishes the release. With `dry_run` it does everything except publishing. If a run pushed the tag but could not publish the release, run it again with `none` to finish that release.

## Demonstration

The output for one of the sample captures, with an API key for ThreatFox:

```
$ python3 pcap_analyzer.py -d samples/
...
[*] Processing PCAP: samples/2023-03-24-IcedID.pcap

Working... ---------------------------------------- 100% 0:00:11

                                     Public IPs from samples/2023-03-24-IcedID.pcap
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