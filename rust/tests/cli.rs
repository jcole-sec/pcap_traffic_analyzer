//! Runs the program as a user would.

use std::io::{BufRead, BufReader};
use std::net::UdpSocket;
use std::path::Path;
use std::process::{Command, Output, Stdio};

use serde_json::Value;

fn analyzer() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_pcap_analyzer"));
    command.env_remove("THREATFOX_API_KEY").env("COLUMNS", "200");
    command
}

fn run(options: &[&str]) -> (i32, String) {
    let Output { status, stdout, stderr } = analyzer().args(options).output().unwrap();
    (status.code().unwrap(), String::from_utf8_lossy(&stdout).into_owned() + &String::from_utf8_lossy(&stderr))
}

/// An Ethernet frame with a UDP packet
fn udp_packet(source: [u8; 4], destination: [u8; 4], port: u16, data: &[u8]) -> Vec<u8> {
    let mut packet = vec![0; 12];
    packet.extend([0x08, 0x00, 0x45, 0]);
    packet.extend((28 + data.len() as u16).to_be_bytes());
    packet.extend([0, 0, 0, 0, 64, 17, 0, 0]);
    packet.extend(source);
    packet.extend(destination);
    packet.extend(50000u16.to_be_bytes());
    packet.extend(port.to_be_bytes());
    packet.extend((8 + data.len() as u16).to_be_bytes());
    packet.extend([0, 0]);
    packet.extend(data);
    packet
}

fn write_pcap(path: &Path, packets: &[Vec<u8>]) {
    let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0];
    for (index, packet) in packets.iter().enumerate() {
        file.extend((1_679_670_245 + index as u32).to_le_bytes());
        file.extend(123_456u32.to_le_bytes());
        file.extend((packet.len() as u32).to_le_bytes());
        file.extend((packet.len() as u32).to_le_bytes());
        file.extend(packet);
    }
    std::fs::write(path, file).unwrap();
}

fn text(path: &Path) -> &str {
    path.to_str().unwrap()
}

/// A directory with two pcaps, one of them in a directory inside it
fn sample_directory() -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    let mut packets = vec![udp_packet([10, 0, 0, 5], [8, 8, 8, 8], 53, b"question"); 3];
    packets.push(udp_packet([8, 8, 8, 8], [10, 0, 0, 5], 53, b"answer"));
    packets.push(udp_packet([10, 0, 0, 5], [9, 9, 9, 9], 123, b"time"));
    packets.push(udp_packet([10, 0, 0, 5], [192, 168, 1, 1], 123, b"time"));
    write_pcap(&directory.path().join("first.pcap"), &packets);
    std::fs::create_dir(directory.path().join("inner")).unwrap();
    write_pcap(&directory.path().join("inner").join("second.cap"), &[udp_packet([10, 0, 0, 5], [1, 1, 1, 1], 53, b"")]);
    std::fs::write(directory.path().join("notes.txt"), "not a capture").unwrap();
    directory
}

#[test]
fn shows_and_saves_the_public_ips_of_each_pcap() {
    let directory = sample_directory();
    let output = directory.path().join("out.json");
    let (code, shown) = run(&["-d", text(directory.path()), "--no-lookup", "-o", text(&output)]);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("[*] PCAPs found:") && shown.contains("second.cap"), "{shown}");
    assert!(shown.contains("[*] Lookups are off, so nothing is sent to RIPE or ThreatFox."), "{shown}");
    assert!(shown.contains("| 8.8.8.8 | -        | 53/udp  |    1 |    3 |  48 B | 150 B |"), "{shown}");
    assert!(!shown.contains("192.168.1.1") && !shown.contains("Net Name") && !shown.contains("notes.txt"), "{shown}");
    assert!(shown.contains("[*] Saved 3 results to"), "{shown}");
    assert!(shown.is_ascii());

    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    let ips: Vec<&str> = saved.as_array().unwrap().iter().map(|result| result["ip"].as_str().unwrap()).collect();
    assert_eq!(ips, ["8.8.8.8", "9.9.9.9", "1.1.1.1"]);
    assert!(saved[0]["source"].as_str().unwrap().ends_with("first.pcap"));
    assert_eq!(saved[0]["first_seen"], "2023-03-24T15:04:05.123Z");
    assert_eq!(saved[0]["last_seen"], "2023-03-24T15:04:08.123Z");
    assert_eq!((&saved[0]["ripe_checked"], &saved[0]["mal_score"]), (&Value::Bool(false), &Value::Null));
}

#[test]
fn the_current_directory_is_read_by_default() {
    let directory = sample_directory();
    let output = directory.path().join("out.json");
    let result = analyzer().args(["--no-lookup", "-o", "out.json"]).current_dir(directory.path()).output().unwrap();
    assert!(result.status.success());
    let saved: Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    // With the full path, as the Python build names the sources
    let source = Path::new(saved[0]["source"].as_str().unwrap());
    assert!(source.is_absolute() && source.ends_with("first.pcap"), "{source:?}");
}

#[test]
fn only_the_busiest_ips_are_shown() {
    let directory = sample_directory();
    let output = directory.path().join("out.csv");
    let (code, shown) = run(&["-d", text(directory.path()), "--no-lookup", "--top", "1", "-o", text(&output)]);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("[*] Left out because of --top: 1 other public IPs"), "{shown}");
    assert!(!shown.contains("9.9.9.9"), "{shown}");
    let saved = std::fs::read_to_string(&output).unwrap();
    assert_eq!(saved.lines().count(), 3);
    assert!(saved.starts_with("source,ip,hostnames,ports,packets_from,"));
    assert!(saved.contains(",8.8.8.8,,53/udp,1,3,48,150,2023-03-24T15:04:05.123Z,"), "{saved}");
}

#[test]
fn unreadable_pcap_does_not_stop_the_others() {
    let directory = sample_directory();
    std::fs::write(directory.path().join("broken.pcap"), "not a capture").unwrap();
    let (code, shown) = run(&["-d", text(directory.path()), "--no-lookup"]);
    assert_eq!(code, 1, "{shown}");
    assert!(shown.contains("[!] Could not read") && shown.contains("Not a supported capture file"), "{shown}");
    assert!(shown.contains("8.8.8.8") && shown.contains("1.1.1.1"), "{shown}");
}

#[test]
fn empty_and_missing_directories() {
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("out.json");
    let (code, shown) = run(&["-d", text(directory.path()), "-o", text(&output)]);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("[*] No PCAPs found in"), "{shown}");
    assert_eq!(std::fs::read_to_string(&output).unwrap(), "[]\n");
    let (code, shown) = run(&["-d", text(&directory.path().join("missing"))]);
    assert_eq!(code, 2, "{shown}");
    assert!(shown.contains("not a directory"), "{shown}");
}

#[test]
fn files_are_checked_before_the_work_starts() {
    // In a directory without pcaps, so that nothing is looked up if a check is missing
    let directory = tempfile::tempdir().unwrap();
    let path = |name: &str| directory.path().join(name).to_str().unwrap().to_string();
    for (options, problem) in [
        (vec!["-o".to_string(), path("out.txt")], "the output file must end in .csv or .json"),
        (vec!["-o".into(), path("missing/out.csv")], "cannot create the output file"),
        (vec!["--cache".into(), path("first.pcap")], "the file for --cache must end in .json"),
        (vec!["--cache".into(), path("a.json"), "-o".into(), path("A.JSON")], "must be different files"),
        (vec!["--cache".into(), path("a.json"), "--no-lookup".into()], "cannot be used with"),
        (vec!["--duration".into(), "5".into()], "need --interface"),
        (vec!["--count".into(), "5".into()], "need --interface"),
        (vec!["--filter".into(), "tcp".into()], "need --interface"),
    ] {
        let mut all = vec!["-d", text(directory.path())];
        all.extend(options.iter().map(String::as_str));
        let (code, shown) = run(&all);
        assert_eq!(code, 2, "{options:?}: {shown}");
        assert!(shown.contains(problem), "{problem}: {shown}");
    }
    assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 0); // nothing was written
}

#[test]
fn other_files_are_not_replaced_by_the_cache() {
    let directory = sample_directory();
    let cache = directory.path().join("results.json");
    std::fs::write(&cache, "[{\"ip\": \"8.8.8.8\"}]").unwrap();
    let (code, shown) = run(&["-d", text(directory.path()), "--cache", text(&cache)]);
    assert_eq!(code, 2, "{shown}");
    assert!(shown.contains("exists, but has no saved lookup results. Choose another file for --cache."), "{shown}");
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), "[{\"ip\": \"8.8.8.8\"}]");
}

#[test]
fn saved_lookups_are_used_without_asking_again() {
    let directory = sample_directory();
    let cache = directory.path().join("lookups.json");
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs() - 60;
    let entries = |answers: [&str; 3]| {
        let entry = |ip| format!("\"{ip}\": [{now}, {}]", serde_json::to_string(&answers).unwrap());
        ["8.8.8.8", "9.9.9.9", "1.1.1.1"].map(entry).join(", ")
    };
    let content = format!(
        "{{\"format\": \"pcap_analyzer.py lookups 1\", \"ripe\": {{{}}}, \"threatfox\": {{{}}}}}",
        entries(["8.8.8.0/24", "GOOGLE", "US"]),
        entries(["75", "botnet_cc", "-"])
    );
    std::fs::write(&cache, &content).unwrap();
    // Every IP is in the file, so that this test sends nothing
    let (code, shown) = run(&["-d", text(directory.path()), "--cache", text(&cache)]);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.contains("| 8.8.8.0/24 | GOOGLE   | US      | 75    | botnet_cc | -         |"), "{shown}");
    assert!(shown.contains("THREATFOX_API_KEY is not set"), "{shown}");
    assert_eq!(std::fs::read_to_string(&cache).unwrap(), content);
}

#[test]
fn shows_its_version_and_help() {
    let (code, shown) = run(&["--version"]);
    assert_eq!((code, shown.trim()), (0, concat!("pcap_analyzer ", env!("CARGO_PKG_VERSION"))));
    let (code, shown) = run(&["--help"]);
    assert_eq!(code, 0);
    for option in [
        "--directory",
        "--interface",
        "--list-interfaces",
        "--duration",
        "--count",
        "--filter",
        "--top",
        "--no-lookup",
        "--cache",
        "--output",
        "THREATFOX_API_KEY",
    ] {
        assert!(shown.contains(option), "{option}");
    }
}

#[test]
fn unknown_interfaces_and_bad_filters_are_reported() {
    let (code, shown) = run(&["-i", "no-such-interface-0", "--no-lookup"]);
    if shown.contains("was not found") {
        return; // no libpcap on this computer
    }
    assert_eq!(code, 2, "{shown}");
    assert!(shown.contains("Unknown network interface: no-such-interface-0"), "{shown}");
}

/// Captures real packets from a virtual network cable made for the test. Run as root on Linux, in a network
/// of its own: sudo unshare -n cargo test --test cli -- --ignored
#[cfg(target_os = "linux")]
fn real_capture(capture: &str, packets: &[(&str, usize)], options: &[&str]) -> Value {
    let ip = |arguments: &str| {
        let status = Command::new("ip").args(arguments.split(' ')).status().unwrap();
        assert!(status.success(), "ip {arguments}");
    };
    let _ = Command::new("ip").args(["link", "delete", "pcaptest0"]).stderr(Stdio::null()).status();
    ip("link add pcaptest0 type veth peer name pcaptest1");
    // Without IPv6 addresses of their own, so that the interfaces send nothing by themselves
    ip("link set pcaptest0 addrgenmode none");
    ip("link set pcaptest1 addrgenmode none");
    ip("link set pcaptest0 up");
    ip("link set pcaptest1 up");
    // What is sent to 192.0.43.8 goes down the cable, without asking who has that address
    ip("addr add 10.0.0.5/24 dev pcaptest0");
    ip("route add 192.0.43.0/24 dev pcaptest0");
    ip("neigh add 192.0.43.8 lladdr 02:00:00:00:00:01 dev pcaptest0 nud permanent");
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("out.json");
    let mut process = analyzer()
        .env("PCAP_ANALYZER_CAPTURE", capture)
        .args(["-i", "pcaptest1", "--no-lookup", "-o", text(&output)])
        .args(options)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(process.stdout.take().unwrap()).lines();
    assert!(lines.by_ref().any(|line| line.unwrap().contains("Capturing on pcaptest1")));
    let socket = UdpSocket::bind("10.0.0.5:0").unwrap();
    for &(address, count) in packets {
        for _ in 0..count {
            socket.send_to(b"0123456789", address).unwrap();
        }
    }
    let rest: Vec<String> = lines.map(Result::unwrap).collect();
    assert!(process.wait().unwrap().success(), "{rest:#?}");
    ip("link delete pcaptest0");
    serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap()
}

#[test]
#[cfg(target_os = "linux")]
#[ignore = "needs root and a network of its own"]
fn real_capture_from_an_interface() {
    // With libpcap, and with the packet socket that is used on computers without it
    for capture in ["libpcap", "built-in"] {
        let results = real_capture(capture, &[("192.0.43.8:53", 3)], &["--duration", "4"]);
        assert_eq!(results.as_array().unwrap().len(), 1, "{capture}: {results}");
        let result = &results[0];
        assert_eq!(result["ip"], "192.0.43.8");
        assert_eq!((&result["packets_from"], &result["packets_to"]), (&Value::from(0), &Value::from(3)), "{capture}");
        assert_eq!(result["bytes_to"], 3 * 52, "{capture}");
        assert_eq!(result["ports"], serde_json::json!(["53/udp"]));
        assert_eq!(&result["first_seen"].as_str().unwrap()[..2], "20");
        assert_eq!(result["source"], "live capture on pcaptest1");
    }

    // Stops after the two matching packets. The duration only ends the test if the filter lets nothing through.
    let options = ["--filter", "udp port 53", "--count", "2", "--duration", "20"];
    let packets = [("192.0.43.8:123", 3), ("192.0.43.8:53", 2), ("192.0.43.8:80", 1)];
    let results = real_capture("libpcap", &packets, &options);
    assert_eq!(results[0]["packets_to"], 2);
    assert_eq!(results[0]["ports"], serde_json::json!(["53/udp"]));
    assert_eq!(results[0]["source"], "live capture on pcaptest1, filter: udp port 53");
    let results = real_capture("built-in", &[("192.0.43.8:53", 5)], &["--count", "2", "--duration", "20"]);
    assert_eq!(results[0]["packets_to"], 2);

    // The filter is checked on the opened interface, and a network of its own starts with this one down
    let lo = |state: &str| assert!(Command::new("ip").args(["link", "set", "lo", state]).status().unwrap().success());
    let built_in = |options: &[&str]| {
        let output = analyzer().env("PCAP_ANALYZER_CAPTURE", "built-in").args(options).output().unwrap();
        let shown = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
        (output.status.code().unwrap(), shown)
    };
    let (code, shown) = built_in(&["-i", "lo", "--duration", "1", "--no-lookup"]);
    assert_eq!(code, 1, "{shown}");
    assert!(shown.contains("That device is not up"), "{shown}");
    lo("up");
    let (code, shown) = run(&["-i", "lo", "--filter", "tcp prot 443", "--no-lookup"]);
    assert_eq!(code, 2, "{shown}");
    assert!(shown.contains("The capture filter cannot be used:"), "{shown}");

    // Without libpcap there are no filters, and the interfaces are still found
    let (code, shown) = built_in(&["-i", "lo", "--filter", "tcp port 443", "--no-lookup"]);
    assert_eq!(code, 2, "{shown}");
    assert!(shown.contains("filters need libpcap"), "{shown}");
    let (code, shown) = built_in(&["--list-interfaces"]);
    assert_eq!(code, 0, "{shown}");
    assert!(shown.lines().any(|line| line == "lo"), "{shown}");
    let (code, shown) = built_in(&["-i", "no-such-interface-0", "--no-lookup"]);
    assert_eq!(code, 2, "{shown}");
    assert!(shown.contains("Unknown network interface"), "{shown}");
}

/// Captures real packets with Windows raw sockets, which are used on computers without Npcap. Run from a
/// terminal opened as administrator: cargo test --test cli -- --ignored
#[test]
#[cfg(windows)]
#[ignore = "needs administrator rights, and sends three small packets to an address that IANA reserved"]
fn real_capture_with_raw_sockets() {
    // The address of the interface that leads to the internet, which also selects it
    let socket = UdpSocket::bind("0.0.0.0:0").unwrap();
    socket.connect("192.0.43.8:9").unwrap();
    let interface = socket.local_addr().unwrap().ip().to_string();
    let directory = tempfile::tempdir().unwrap();
    let output = directory.path().join("out.json");
    let mut process = analyzer()
        .env("PCAP_ANALYZER_CAPTURE", "built-in")
        .args(["-i", &interface, "--duration", "5", "--no-lookup", "-o", text(&output)])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(process.stdout.take().unwrap()).lines();
    let mut start = Vec::new();
    for line in lines.by_ref() {
        start.push(line.unwrap());
        if start.last().unwrap().contains("Capturing on") {
            break;
        }
    }
    assert!(start.iter().any(|line| line.contains("Packets are read with Windows raw sockets")), "{start:#?}");
    for _ in 0..3 {
        socket.send(b"0123456789").unwrap();
    }
    let rest: Vec<String> = lines.map(Result::unwrap).collect();
    assert!(process.wait().unwrap().success(), "{rest:#?}");
    let results: Value = serde_json::from_str(&std::fs::read_to_string(&output).unwrap()).unwrap();
    let result = results.as_array().unwrap().iter().find(|result| result["ip"] == "192.0.43.8");
    let result = result.unwrap_or_else(|| panic!("the packets were not seen: {results}"));
    assert_eq!(result["packets_to"], 3, "{result}");
    assert_eq!(result["bytes_to"], 3 * 38, "{result}"); // the IP packet, without an Ethernet header
    assert_eq!(result["ports"], serde_json::json!(["9/udp"]));

    let options = ["-i", &interface, "--filter", "tcp", "--no-lookup"];
    let output = analyzer().env("PCAP_ANALYZER_CAPTURE", "built-in").args(options).output().unwrap();
    let shown = String::from_utf8_lossy(&output.stdout).into_owned() + &String::from_utf8_lossy(&output.stderr);
    assert_eq!(output.status.code(), Some(2), "{shown}");
    assert!(shown.contains("filters need Npcap"), "{shown}");
}
