# The Rust build

The source of `pcap_analyzer`, the program that the [main readme](../readme.md) describes. This page is for those who change it.

## Parts

```mermaid
flowchart LR
    A[Capture files] --> R[capfile.rs:<br>pcap, pcapng, gzip]
    I[Network interface] -->|libpcap or Npcap| L[live.rs]
    I -->|without them| S[sockets.rs:<br>sockets of the system]
    S --> L
    R --> P[packet.rs:<br>layers of a packet]
    L --> P
    P --> T[traffic.rs:<br>counts and host names<br>per public IP]
    T --> E[enrich.rs:<br>lookups in the background]
    E --> K[lookup.rs:<br>RIPE and ThreatFox]
    E --> C[cache.rs:<br>saved lookups]
    E --> B[table.rs:<br>results table]
    E -->|with --output| X[export.rs:<br>CSV or JSON]
```

`main.rs` holds the options and ties the parts together, `netclass.rs` decides which addresses are public, and `console.rs` writes to the terminal.

## Build

Needs [Rust](https://rustup.rs/) 1.82 or later.

```
cargo build --release
target/release/pcap_analyzer --version
```

The program file is `target/release/pcap_analyzer` (`pcap_analyzer.exe` on Windows).

The version in `Cargo.toml` is that of the [Python build](../python/readme.md), and a test keeps the two the same. The `Release` workflow sets it with `.github/scripts/set_version.py`.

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

The saved files have to stay the same as those of the Python build. The `Rust` workflow compares them for the sample captures on every change.
