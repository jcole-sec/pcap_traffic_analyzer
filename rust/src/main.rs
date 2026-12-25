//! Extract the public IP addresses from pcap files or live traffic and show what is known about them.

mod cache;
mod capfile;
mod console;
mod enrich;
mod export;
mod live;
mod lookup;
mod netclass;
mod packet;
mod sockets;
mod table;
mod traffic;

use std::path::Path;
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use clap::error::ErrorKind;
use clap::{CommandFactory, Parser};

use cache::{CacheError, SavedLookups};
use enrich::Enricher;
use export::Export;
use live::CaptureError;
use traffic::Traffic;

const PCAP_SUFFIXES: [&str; 3] = ["pcap", "pcapng", ".cap"];
const THREATFOX_KEY_VARIABLE: &str = "THREATFOX_API_KEY";
const LIVE_ROWS: usize = 20; // IPs shown while capturing; the final table has all of them

#[derive(Parser)]
#[command(
    name = "pcap_analyzer",
    version,
    about = "pcap_analyzer is a tool that will:\n    \
             * recurse through a provided directory to identify pcaps,\n      \
             or capture live traffic from a network interface,\n    \
             * extract unique public IPs,\n    \
             * and provide security intelligence via a user-friendly graph output.",
    after_help = "Set THREATFOX_API_KEY to check the IPs against ThreatFox.\n\
                  A free key is available from https://auth.abuse.ch/"
)]
struct Arguments {
    /// The directory path to scan for pcap files [default: current directory]
    #[arg(short, long, conflicts_with_all = ["interface", "list_interfaces"])]
    directory: Option<String>,

    /// Capture live traffic from this network interface instead, until Ctrl+C is pressed.
    /// Needs administrator or root rights.
    #[arg(short, long, conflicts_with = "list_interfaces")]
    interface: Option<String>,

    /// Show the network interfaces that can be captured from
    #[arg(long)]
    list_interfaces: bool,

    /// With --interface: stop after this many seconds
    #[arg(long, value_name = "SECONDS", value_parser = positive_seconds, requires = "interface")]
    duration: Option<f64>,

    /// With --interface: stop after this many packets
    #[arg(long, value_name = "PACKETS", value_parser = clap::value_parser!(u64).range(1..), requires = "interface")]
    count: Option<u64>,

    /// With --interface: only capture the packets that match this filter, in tcpdump syntax,
    /// such as "tcp port 443" or "not port 22"
    #[arg(long, value_name = "EXPRESSION", requires = "interface")]
    filter: Option<String>,

    /// Only look up, show and save the N public IPs with the most packets of each pcap or capture.
    /// A live capture looks them up when it ends.
    #[arg(long, value_name = "N", value_parser = clap::value_parser!(u64).range(1..))]
    top: Option<u64>,

    /// Send nothing to RIPE or ThreatFox. Shows what the traffic itself tells.
    #[arg(long)]
    no_lookup: bool,

    /// Remember lookup results in this .json file and use them in later runs, those from ThreatFox
    /// for a day and those from RIPE for a week
    #[arg(long, value_name = "FILE", conflicts_with = "no_lookup")]
    cache: Option<String>,

    /// Also save the results to a .csv or .json file. An existing file is replaced.
    #[arg(short, long, value_name = "FILE")]
    output: Option<String>,
}

fn positive_seconds(text: &str) -> Result<f64, String> {
    match text.parse::<f64>() {
        Ok(seconds) if seconds > 0.0 && seconds.is_finite() => Ok(seconds),
        Ok(_) => Err("must be more than 0".into()),
        Err(error) => Err(error.to_string()),
    }
}

/// Whether a file with this path can be written: its directory exists, and it is not a directory itself
fn writable(path: &str) -> bool {
    let directory = Path::new(path).parent().filter(|parent| !parent.as_os_str().is_empty());
    !Path::new(path).is_dir() && directory.is_none_or(Path::is_dir)
}

/// Whether two paths lead to the same file, which may not exist yet. For new files, names that only
/// differ in upper and lower case count as the same, as they are on Windows and usually on macOS.
fn same_file(one: &str, other: &str) -> bool {
    if let (Ok(one), Ok(other)) = (std::fs::canonicalize(one), std::fs::canonicalize(other)) {
        return one == other;
    }
    // Of a new file, the directory can still be reached by another path
    let full = |path: &str| {
        let given = std::path::absolute(path).unwrap_or_else(|_| path.into());
        // Without the "." and ".." parts, which Windows removes by itself
        let mut path = std::path::PathBuf::new();
        for part in given.components() {
            match part {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    path.pop();
                }
                part => path.push(part),
            }
        }
        let directory = path.parent().and_then(|parent| std::fs::canonicalize(parent).ok());
        match (directory, path.file_name()) {
            (Some(directory), Some(name)) => directory.join(name),
            _ => path,
        }
        .to_string_lossy()
        .to_lowercase()
    };
    full(one) == full(other)
}

fn parse_arguments() -> Arguments {
    let arguments = Arguments::parse();
    let fail = |message: String| -> ! { Arguments::command().error(ErrorKind::ValueValidation, message).exit() };
    if arguments.interface.is_none() {
        // Checked here too, since the rule above does not apply when --directory is given
        if arguments.duration.is_some() || arguments.count.is_some() || arguments.filter.is_some() {
            fail("--duration, --count and --filter need --interface".into());
        }
        if let Some(directory) = arguments.directory.as_deref().filter(|directory| !Path::new(directory).is_dir()) {
            fail(format!("not a directory: {directory}"));
        }
    }
    if let Some(cache) = &arguments.cache {
        // Above all, it must not look like a pcap
        if !cache.to_lowercase().ends_with(".json") {
            fail("the file for --cache must end in .json".into());
        }
        if !writable(cache) {
            fail(format!("cannot write to {cache}"));
        }
    }
    if let Some(output) = &arguments.output {
        // Checked now, so a long run doesn't end without its results
        let lower = output.to_lowercase();
        if !lower.ends_with(".csv") && !lower.ends_with(".json") {
            fail("the output file must end in .csv or .json".into());
        }
        if !writable(output) {
            fail(format!("cannot create the output file: {output}"));
        }
        if arguments.cache.as_deref().is_some_and(|cache| same_file(cache, output)) {
            fail("--cache and --output must be different files".into());
        }
    }
    arguments
}

/// Returns a sorted list of pcap files recursively identified from supplied directory
fn get_pcaps(directory: &Path) -> Vec<String> {
    fn walk(directory: &Path, found: &mut Vec<String>) {
        let Ok(entries) = std::fs::read_dir(directory) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Ok(kind) = entry.file_type() else { continue };
            if kind.is_dir() {
                walk(&path, found);
            } else if !path.is_dir() {
                // Links to directories are not followed, so that a loop of them cannot keep this going
                let name = entry.file_name().to_string_lossy().to_lowercase();
                if PCAP_SUFFIXES.iter().any(|suffix| name.ends_with(suffix)) {
                    found.push(path.to_string_lossy().into_owned());
                }
            }
        }
    }
    let mut found = Vec::new();
    walk(directory, &mut found);
    found.sort();
    found
}

/// Returns the traffic in a pcap
fn read_pcap(path: &str) -> std::io::Result<Traffic> {
    let mut traffic = Traffic::default();
    let mut reader = capfile::Reader::open(Path::new(path))?;
    // Read one packet at a time, so large files don't have to fit in memory
    while let Some(record) = reader.next()? {
        traffic.add(record.link_type, record.data, record.wire_size, record.time);
    }
    Ok(traffic)
}

/// Saves the results if asked to, and returns the exit code
fn finish(output: Option<&str>, results: &[Export], code: u8) -> u8 {
    let Some(output) = output else { return code };
    if let Err(error) = export::save_results(output, results) {
        console::error(&format!("Could not save {output}: {error}"));
        return 1;
    }
    console::print(&format!("[*] Saved {} results to {}", results.len(), console::printable(output)));
    code
}

fn make_enricher(arguments: &Arguments, saved: Option<SavedLookups>) -> Enricher {
    if arguments.no_lookup {
        console::print("[*] Lookups are off, so nothing is sent to RIPE or ThreatFox.");
        return Enricher::new(None, false, None, lookup::Services::default());
    }
    let key =
        std::env::var(THREATFOX_KEY_VARIABLE).ok().map(|key| key.trim().to_string()).filter(|key| !key.is_empty());
    if key.is_none() {
        console::warn(&format!("{THREATFOX_KEY_VARIABLE} is not set, so ThreatFox is not asked about the IPs."));
    }
    Enricher::new(key, true, saved, lookup::Services::default())
}

fn show_interfaces() -> u8 {
    match live::interfaces() {
        Ok(interfaces) => {
            for (name, description) in interfaces {
                let line = if description.is_empty() || description == name {
                    name
                } else {
                    format!("{name}  ({description})")
                };
                console::print(&console::printable(&line));
            }
            0
        }
        Err(error) => {
            explain_capture_error("the network interfaces", &error);
            1
        }
    }
}

/// Looks up the IPs and shows the table. Returns the results for a file, which name the source.
fn show_table(title: &str, source: &str, traffic: &Traffic, arguments: &Arguments, enricher: &Enricher) -> Vec<Export> {
    let mut rows = traffic.rows(None);
    let top = arguments.top.map_or(usize::MAX, |top| usize::try_from(top).unwrap_or(usize::MAX));
    let left_out = rows.len().saturating_sub(top);
    rows.truncate(top);
    let (rows, problem) = enricher.describe_all(rows);
    if let Some(problem) = problem {
        console::warn(&format!("Could not save the lookup results: {problem}"));
    }
    console::print("");
    for line in table::build_table(title, &rows, &enricher.unused_fields(), console::width()) {
        console::print(&line);
    }
    if left_out > 0 {
        console::print(&format!("[*] Left out because of --top: {left_out} other public IPs"));
    }
    rows.iter().map(|row| export::export_row(source, row)).collect()
}

fn explain_capture_error(target: &str, error: &CaptureError) {
    match error {
        CaptureError::NoLibrary => {
            console::error(&format!("Could not capture on {target}: libpcap was not found"));
            console::print(if cfg!(windows) {
                "    Live capture needs Npcap, from https://npcap.com/"
            } else {
                "    Live capture needs libpcap, which the package manager of the system can install."
            });
        }
        CaptureError::NoPermission(message) => {
            console::error(&format!("Could not capture on {target}: {message}"));
            console::print("    Capturing needs administrator or root rights, for example with sudo.");
        }
        CaptureError::Other(message) => console::error(&format!("Could not capture on {target}: {message}")),
        CaptureError::UnknownInterface | CaptureError::BadFilter(_) | CaptureError::FilterNeedsLibrary => {
            unreachable!("reported before the capture")
        }
    }
}

/// Shows the public IPs in live traffic. Returns 0, 1 if the capture failed and 2 for a bad interface or filter
fn capture_live(arguments: &Arguments, interface: &str, saved: Option<SavedLookups>) -> u8 {
    let traffic = Arc::new(Mutex::new(Traffic::default()));
    let rows = |limit| traffic.lock().unwrap_or_else(|poisoned| poisoned.into_inner()).rows(limit);
    let mut capture = match live::start(interface, traffic.clone(), arguments.count, arguments.filter.as_deref()) {
        Ok(capture) => capture,
        Err(CaptureError::UnknownInterface) => {
            console::error(&format!("Unknown network interface: {interface}. Use --list-interfaces to see the names."));
            return 2;
        }
        Err(CaptureError::BadFilter(reason)) => {
            console::error(&format!("The capture filter cannot be used: {reason}"));
            console::print("    Filters use the tcpdump syntax, for example \"tcp port 443\" or \"not port 22\".");
            return 2;
        }
        Err(CaptureError::FilterNeedsLibrary) => {
            let library = if cfg!(windows) { "Npcap, from https://npcap.com/" } else { "libpcap" };
            console::error(&format!("The capture filter cannot be used: filters need {library}"));
            return 2;
        }
        Err(error) => {
            explain_capture_error(interface, &error);
            return 1;
        }
    };
    let enricher = make_enricher(arguments, saved);
    let filter = arguments.filter.as_ref().map_or(String::new(), |filter| format!(", filter: {filter}"));
    let source = format!("live capture on {interface}{filter}");
    if live::built_in() {
        console::print(if cfg!(windows) {
            "[*] Npcap is not used. Packets are read with Windows raw sockets, which see IP packets only, count \
             sizes without the Ethernet header, and can miss traffic."
        } else {
            "[*] libpcap is not used. Packets are read with a Linux packet socket."
        });
    }
    console::print(&format!("[*] Capturing on {}. Press Ctrl+C to stop.\n", console::printable(interface)));

    static INTERRUPTED: AtomicBool = AtomicBool::new(false);
    let _ = ctrlc::set_handler(|| {
        // The first Ctrl+C ends the capture, and another one the lookups that follow
        if INTERRUPTED.swap(true, Ordering::SeqCst) {
            std::process::exit(130);
        }
    });
    let end = arguments.duration.map(|seconds| Instant::now() + Duration::from_secs_f64(seconds));
    let mut display = console::Live::default();
    let shown_rows = LIVE_ROWS.min(arguments.top.map_or(LIVE_ROWS, |top| usize::try_from(top).unwrap_or(LIVE_ROWS)));
    while capture.is_running() && !INTERRUPTED.load(Ordering::SeqCst) && end.is_none_or(|end| Instant::now() < end) {
        let shown = rows(Some(shown_rows));
        // The lookups run in the background, so they hold up neither the table nor the end of the capture
        // and with --top they wait for the end, because other IPs can still become the busiest ones
        if arguments.top.is_none() {
            for row in &shown {
                enricher.start(row.ip);
            }
        }
        let described: Vec<_> = shown.into_iter().map(|row| enricher.describe(row)).collect();
        display.show(&table::build_table(&source, &described, &enricher.unused_fields(), console::width()));
        // In short steps, so that the end of the capture is noticed soon
        let wait_until = Instant::now() + Duration::from_millis(500);
        while capture.is_running() && !INTERRUPTED.load(Ordering::SeqCst) {
            let now = Instant::now();
            let left = wait_until.min(end.unwrap_or(wait_until)).saturating_duration_since(now);
            if left.is_zero() {
                break;
            }
            std::thread::sleep(left.min(Duration::from_millis(50)));
        }
    }
    display.clear();

    let mut code = 0;
    if let Err(error) = capture.stop() {
        explain_capture_error(interface, &error);
        code = 1;
    }
    let traffic = std::mem::take(&mut *traffic.lock().unwrap_or_else(|poisoned| poisoned.into_inner()));
    if code != 0 && traffic.is_empty() {
        return code;
    }
    finish(arguments.output.as_deref(), &show_table(&source, &source, &traffic, arguments, &enricher), code)
}

/// Returns 0, 1 if a pcap could not be read or the results could not be saved, and 2 for a bad --cache file
fn run() -> u8 {
    let arguments = parse_arguments();
    if arguments.list_interfaces {
        return show_interfaces();
    }
    let mut saved = None;
    if let Some(cache) = &arguments.cache {
        match SavedLookups::open(cache) {
            Ok(lookups) => saved = Some(lookups),
            Err(CacheError::NotACache) => {
                console::error(&format!(
                    "{cache} exists, but has no saved lookup results. Choose another file for --cache."
                ));
                return 2;
            }
            Err(CacheError::Io(error)) => {
                console::error(&format!("Could not read {cache}: {error}"));
                return 2;
            }
        }
    }
    if let Some(interface) = &arguments.interface {
        return capture_live(&arguments, interface, saved);
    }
    // The full path of the current directory by default, which then is in the names of the sources
    let current = || std::env::current_dir().map_or(".".into(), |directory| directory.to_string_lossy().into_owned());
    let directory = arguments.directory.clone().unwrap_or_else(current);
    let pcaps = get_pcaps(Path::new(&directory));
    if pcaps.is_empty() {
        console::print(&format!("[*] No PCAPs found in {}", console::printable(&directory)));
        return finish(arguments.output.as_deref(), &[], 0);
    }
    console::print("[*] PCAPs found:");
    for pcap in &pcaps {
        console::print(&format!("    {}", console::printable(pcap)));
    }

    let enricher = make_enricher(&arguments, saved);
    let mut results = Vec::new();
    let mut unreadable = 0;
    for pcap in &pcaps {
        console::print(&format!("\n[*] Processing PCAP: {}\n", console::printable(pcap)));
        match read_pcap(pcap) {
            Ok(traffic) => results.extend(show_table(&format!("pcap: {pcap}"), pcap, &traffic, &arguments, &enricher)),
            Err(error) => {
                console::error(&format!("Could not read {pcap}: {error}"));
                unreadable += 1;
            }
        }
    }
    finish(arguments.output.as_deref(), &results, u8::from(unreadable > 0))
}

fn main() -> ExitCode {
    ExitCode::from(run())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_capture_format_is_found() {
        let directory = tempfile::tempdir().unwrap();
        let inner = directory.path().join("inner").join("deeper");
        std::fs::create_dir_all(&inner).unwrap();
        for name in ["b.pcap", "a.PCAPNG", "c.cap", "notes.txt", "pcap.txt", "d.pcap.gz"] {
            std::fs::write(directory.path().join(name), "").unwrap();
        }
        std::fs::write(inner.join("e.Pcap"), "").unwrap();
        let found = get_pcaps(directory.path());
        let names: Vec<_> = found.iter().map(|path| Path::new(path).file_name().unwrap().to_str().unwrap()).collect();
        assert_eq!(names, ["a.PCAPNG", "b.pcap", "c.cap", "e.Pcap"]);
        assert!(get_pcaps(&directory.path().join("missing")).is_empty());
    }

    #[test]
    fn results_and_lookups_need_different_files() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name).to_str().unwrap().to_string();
        assert!(same_file(&path("a.json"), &path("a.json")));
        assert!(same_file(&path("a.json"), &path("A.JSON")));
        assert!(same_file(
            &path("a.json"),
            &directory.path().join("inner").join("..").join("a.json").to_string_lossy()
        ));
        assert!(same_file(&path("a.json"), &directory.path().join(".").join("a.json").to_string_lossy()));
        assert!(!same_file(&path("a.json"), &path("b.json")));
        std::fs::write(path("a.json"), "").unwrap();
        std::fs::write(path("b.json"), "").unwrap();
        assert!(same_file(&path("a.json"), &path("a.json")));
        assert!(!same_file(&path("a.json"), &path("b.json")));
    }

    #[test]
    fn files_must_be_in_a_directory_that_exists() {
        let directory = tempfile::tempdir().unwrap();
        let path = |name: &str| directory.path().join(name).to_str().unwrap().to_string();
        assert!(writable(&path("new.json")) && writable("new.json"));
        assert!(!writable(&path("missing/new.json")));
        assert!(!writable(directory.path().to_str().unwrap()));
    }

    #[test]
    fn the_options_are_consistent() {
        Arguments::command().debug_assert();
        let parse = |options: &[&str]| Arguments::try_parse_from([&["pcap_analyzer"], options].concat());
        assert!(parse(&["-d", "x", "--top", "5", "--no-lookup", "-o", "out.csv"]).is_ok());
        assert!(parse(&["-i", "eth0", "--duration", "1.5", "--count", "3", "--filter", "tcp"]).is_ok());
        for options in [
            &["--duration", "5"][..],
            &["--count", "5"],
            &["--filter", "tcp"],
            &["-i", "eth0", "-d", "x"],
            &["-i", "eth0", "--list-interfaces"],
            &["-i", "eth0", "--duration", "0"],
            &["-i", "eth0", "--duration", "nan"],
            &["-i", "eth0", "--count", "0"],
            &["--top", "0"],
            &["--top", "-1"],
            &["--cache", "a.json", "--no-lookup"],
        ] {
            assert!(parse(options).is_err(), "{options:?}");
        }
    }
}
