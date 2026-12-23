# PCAP Traffic Analyzer

## What?

pcap_analyzer.py is a script that will recurse through a provided directory to identify pcaps, extract unique public IPs, and provide security intelligence via a user-friendly graph output.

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
    B -->|Scapy| C[Source and<br>destination IPs<br>with packet counts]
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
- Number of packets sent from and to that IP
- Network Range of associated IP (RIPE data)
- Network name (RIPE data)
- Country of IP registration (RIPE data)
- A malware score based on Threatfox's confidence level (reference API documentation link below for details)
- Threatfox's malware type classification (e.g., `botnet_cc`, `payload_delivery`, ...)
- Threatfox's malware alias or common name (e.g., `Bokbot`, `CobaltStrike`, ...)

In the table, `-` means the service has no data for the IP. `?` means the IP was not checked, because the lookup failed or no ThreatFox key is set, so it is **not** a sign that the IP is clean.

The public IPs found are sent to RIPE and, if a key is set, to ThreatFox. Nothing else from the pcaps leaves your computer.

### API references
- [RIPE Whois API](https://stat.ripe.net/docs/02.data-api/whois.html)
- [Threatfox API](https://threatfox.abuse.ch/api)

## Future Improvements

- [ ] Include support for live data capture via Scapy (real-time monitoring). 
- [ ] Additional IP data enrichments (e.g., Greynoise, which needs a key)
- [x] Add counters and directionality (source or destination)

## Install

```
pip3 install -r requirements.txt
```

Requires Python 3.10 or later.

To check IPs against ThreatFox, get a free key from [auth.abuse.ch](https://auth.abuse.ch/) and set it as an environment variable. Don't save it in this repository.

```
export THREATFOX_API_KEY="<your key>"      # Linux, macOS
$env:THREATFOX_API_KEY = "<your key>"      # PowerShell
```

## Usage


```
usage: pcap_analyzer.py [-h] [-d DIRECTORY] [-o FILE]

pcap_analyzer.py is a script that will:
    * recurse through a provided directory to identify pcaps,
    * extract unique public IPs,
    * and provide security intelligence via a user-friendly graph output.

options:
  -h, --help            show this help message and exit
  -d DIRECTORY, --directory DIRECTORY
                        The directory path to scan for pcap files.
                        Default value: [current directory]
  -o FILE, --output FILE
                        Also save the results to a .csv or .json file.
                        An existing file is replaced.

Set THREATFOX_API_KEY to check the IPs against ThreatFox.
A free key is available from https://auth.abuse.ch/
```

Save the results of all pcaps to one file:

```
python3 pcap_analyzer.py -d samples/ -o results.csv
```

Values are empty (`null` in JSON) where there is no data. `ripe_checked` and `threatfox_checked` are false where the lookup failed or was skipped. In CSV files, text that a spreadsheet could run as a formula starts with a `'`.

The exit code is 0, or 1 if a pcap could not be read (the others are still processed) or the results could not be saved.

Run the tests, which need no network access or key:

```
python3 -m unittest discover tests
```

## Demonstration

![Screenshot](assets/pcap_analyzer_demo-1.png)

Sample pcaps from [malware-traffic-analysis.net](https://www.malware-traffic-analysis.net/2023/) are available within the `samples/` directory of this repository.


 ### Video: 

 - [Demo Video](https://youtu.be/_KTtNDVJ344)