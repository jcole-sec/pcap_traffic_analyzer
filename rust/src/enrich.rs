//! Looks up IPs in the background, several at a time. Asks about each IP once and reports each problem once.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::IpAddr;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;

use crate::cache::{CacheError, SavedLookups, RIPE, THREATFOX};
use crate::console;
use crate::lookup::{ripe_lookup, threatfox_lookup, Answer, LookupFailed, Services, RETRIES};
use crate::table::{Field, NOT_CHECKED};
use crate::traffic::Row;

const LOOKUPS_AT_ONCE: usize = 4; // several times faster than one at a time, without straining the free services

fn not_checked<const N: usize>() -> [String; N] {
    [NOT_CHECKED; N].map(String::from)
}

#[derive(Default)]
struct State {
    saved: Option<SavedLookups>,
    results: HashMap<IpAddr, [String; 6]>,
    reported: HashSet<String>,
    /// The services, RIPE and ThreatFox, whose last lookup failed
    failing: [bool; 2],
    started: HashSet<IpAddr>,
    waiting: VecDeque<IpAddr>,
    workers: usize,
}

struct Shared {
    threatfox_key: Option<String>,
    ripe: bool,
    services: Services,
    state: Mutex<State>,
    changed: Condvar,
}

#[derive(Clone)]
pub struct Enricher {
    shared: Arc<Shared>,
}

impl Shared {
    fn state(&self) -> MutexGuard<'_, State> {
        // A lookup that failed unexpectedly leaves the state usable
        self.state.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn report(&self, problem: &str) {
        if self.state().reported.insert(problem.to_string()) {
            console::warn(&format!("{problem}. Affected IPs show \"{NOT_CHECKED}\"."));
        }
    }

    fn attempt(&self, service: usize, ip: &str, lookup: impl Fn(u32) -> Result<Answer, LookupFailed>) -> Answer {
        // A service that is failing gets one try per IP until it answers again. Otherwise every IP
        // would wait for the retries when there is no connection.
        let failing = self.state().failing[service];
        match lookup(if failing { 0 } else { RETRIES }) {
            Ok(result) => {
                let mut state = self.state();
                state.failing[service] = false;
                if let Some(saved) = &mut state.saved {
                    saved.add(service, ip, result.clone());
                }
                result
            }
            Err(LookupFailed(problem)) => {
                self.state().failing[service] = true;
                self.report(&problem);
                not_checked()
            }
        }
    }

    /// Returns what the services know about an IP
    fn lookup(&self, ip: IpAddr) -> [String; 6] {
        let ip = ip.to_string();
        // Saved results from ThreatFox can be used without a key too
        let saved = |service| self.state().saved.as_ref().and_then(|saved| saved.get(service, &ip));
        let (mut threat, mut network) = (saved(THREATFOX), saved(RIPE));
        if let (None, Some(key)) = (&threat, &self.threatfox_key) {
            threat = Some(self.attempt(THREATFOX, &ip, |retries| threatfox_lookup(&self.services, &ip, key, retries)));
        }
        if network.is_none() && self.ripe {
            network = Some(self.attempt(RIPE, &ip, |retries| ripe_lookup(&self.services, &ip, retries)));
        }
        let [range, name, country] = network.unwrap_or_else(not_checked);
        let [score, kind, alias] = threat.unwrap_or_else(not_checked);
        [range, name, country, score, kind, alias]
    }

    /// Looks up the waiting IPs, until there are none
    fn work(&self) {
        loop {
            let ip = {
                let mut state = self.state();
                match state.waiting.pop_front() {
                    Some(ip) => ip,
                    None => {
                        state.workers -= 1;
                        return;
                    }
                }
            };
            // Whatever goes wrong, the IP gets a result. Without one, the wait for it would never end.
            let result = catch_unwind(AssertUnwindSafe(|| self.lookup(ip))).unwrap_or_else(|_| {
                self.report("A lookup failed unexpectedly");
                not_checked()
            });
            self.state().results.insert(ip, result);
            self.changed.notify_all();
        }
    }
}

impl Enricher {
    pub fn new(threatfox_key: Option<String>, ripe: bool, saved: Option<SavedLookups>, services: Services) -> Enricher {
        let state = Mutex::new(State { saved, ..State::default() });
        Enricher { shared: Arc::new(Shared { threatfox_key, ripe, services, state, changed: Condvar::new() }) }
    }

    /// Starts looking up an IP in the background, unless that was done before
    pub fn start(&self, ip: IpAddr) {
        if !self.shared.ripe && self.shared.threatfox_key.is_none() {
            return;
        }
        let mut state = self.shared.state();
        if !state.started.insert(ip) {
            return;
        }
        state.waiting.push_back(ip);
        if state.workers < LOOKUPS_AT_ONCE {
            state.workers += 1;
            let shared = self.shared.clone();
            // Not waited for when the program ends, so that Ctrl+C does not have to wait for an answer
            std::thread::spawn(move || shared.work());
        }
    }

    /// Looks up the IPs and shows the progress. Returns when each one has a result.
    fn lookup_all(&self, ips: &[IpAddr]) {
        for &ip in ips {
            self.start(ip);
        }
        let mut state = self.shared.state();
        let unfinished = |state: &State| {
            ips.iter().filter(|ip| state.started.contains(ip) && !state.results.contains_key(ip)).count()
        };
        let total = unfinished(&state);
        if total == 0 {
            return;
        }
        let mut progress = console::Progress::new(total);
        loop {
            let left = unfinished(&state);
            if left == 0 {
                break;
            }
            drop(state);
            progress.update(total - left);
            state = self.shared.state();
            if unfinished(&state) == left {
                state = match self.shared.changed.wait_timeout(state, Duration::from_millis(200)) {
                    Ok((state, _)) => state,
                    Err(poisoned) => poisoned.into_inner().0,
                };
            }
        }
        drop(state);
        progress.finish();
    }

    /// Returns the fields that no lookup fills in, so the table can leave them out
    pub fn unused_fields(&self) -> Vec<Field> {
        let state = self.shared.state();
        let threatfox = self.shared.threatfox_key.is_some()
            || state.saved.as_ref().is_some_and(|saved| saved.has_results(THREATFOX));
        let mut unused = Vec::new();
        if !self.shared.ripe {
            unused.extend((0..3).map(Field::Lookup));
        }
        if !threatfox {
            unused.extend((3..6).map(Field::Lookup));
        }
        unused
    }

    /// Returns the row with the lookup results that are known so far
    pub fn describe(&self, mut row: Row) -> Row {
        row.lookup = self.shared.state().results.get(&row.ip).cloned().unwrap_or_else(not_checked);
        row
    }

    /// Returns the rows with their lookup results, waiting for those. Also returns why the results could not
    /// be kept for later runs, if they could not.
    pub fn describe_all(&self, rows: Vec<Row>) -> (Vec<Row>, Option<CacheError>) {
        self.lookup_all(&rows.iter().map(|row| row.ip).collect::<Vec<_>>());
        let problem = self.shared.state().saved.as_mut().and_then(|saved| saved.save().err());
        (rows.into_iter().map(|row| self.describe(row)).collect(), problem)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::lookup::server::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    const RIPE_OK: &str = r#"{"data": {"records": [[{"key": "netname", "value": "NAME"}]]}}"#;
    const THREATFOX_OK: &str =
        r#"{"query_status": "ok", "data": [{"ioc": "[IP]:443", "confidence_level": 75, "threat_type": "botnet_cc"}]}"#;

    /// Answers lookups as both services would
    fn both_services() -> Server {
        serve(|request, _| {
            if request.starts_with("POST") {
                let ip = request.split("\"search_term\":\"").nth(1).unwrap().split('"').next().unwrap();
                response(200, "", &THREATFOX_OK.replace("IP", ip))
            } else {
                response(200, "", RIPE_OK)
            }
        })
    }

    fn services(url: &str) -> Services {
        Services { ripe_url: url.into(), threatfox_url: url.into(), pause: |_| {} }
    }

    fn rows(ips: &[&str]) -> Vec<Row> {
        let row = |ip: &&str| Row {
            ip: ip.parse().unwrap(),
            hostnames: Vec::new(),
            ports: Vec::new(),
            packets_from: 0,
            packets_to: 0,
            bytes_from: 0,
            bytes_to: 0,
            first_seen: 0,
            last_seen: 0,
            lookup: Default::default(),
        };
        ips.iter().map(row).collect()
    }

    fn lookups(enricher: &Enricher, ips: &[&str]) -> Vec<String> {
        enricher.describe_all(rows(ips)).0.iter().map(|row| row.lookup.join(" ")).collect()
    }

    #[test]
    fn shows_enriched_ips() {
        let server = both_services();
        let enricher = Enricher::new(Some("key".into()), true, None, services(&server.url));
        assert_eq!(lookups(&enricher, &["8.8.8.8", "2620:fe::fe"]), ["- NAME - 75 botnet_cc -"; 2]);
        assert!(enricher.unused_fields().is_empty());
        // Each IP is looked up once
        assert_eq!(lookups(&enricher, &["8.8.8.8", "9.9.9.9"]).len(), 2);
        assert_eq!(server.requests.lock().unwrap().len(), 6);
    }

    #[test]
    fn missing_key_is_not_reported_as_clean() {
        let server = both_services();
        let enricher = Enricher::new(None, true, None, services(&server.url));
        assert_eq!(lookups(&enricher, &["8.8.8.8"]), ["- NAME - ? ? ?"]);
        assert_eq!(enricher.unused_fields(), [Field::Lookup(3), Field::Lookup(4), Field::Lookup(5)]);
        assert!(server.requests.lock().unwrap().iter().all(|request| request.starts_with("GET")));
    }

    #[test]
    fn no_lookup_sends_nothing() {
        let server = both_services();
        let enricher = Enricher::new(None, false, None, services(&server.url));
        assert_eq!(lookups(&enricher, &["8.8.8.8"]), ["? ? ? ? ? ?"]);
        assert_eq!(enricher.unused_fields().len(), 6);
        assert!(server.requests.lock().unwrap().is_empty());
    }

    #[test]
    fn failures_do_not_stop_the_run() {
        // ThreatFox fails, RIPE answers
        let server =
            serve(
                |request, _| {
                    if request.starts_with("POST") {
                        response(401, "", "no")
                    } else {
                        response(200, "", RIPE_OK)
                    }
                },
            );
        let enricher = Enricher::new(Some("key".into()), true, None, services(&server.url));
        assert_eq!(lookups(&enricher, &["8.8.8.8", "9.9.9.9"]), ["- NAME - ? ? ?"; 2]);
    }

    #[test]
    fn failing_service_is_asked_once_per_ip_until_it_answers() {
        static REQUESTS: AtomicUsize = AtomicUsize::new(0);
        let server = serve(|_, _| {
            // Busy for the first IP, with its retries, and for the second
            if REQUESTS.fetch_add(1, Ordering::SeqCst) < 4 {
                response(503, "", "busy")
            } else {
                response(200, "", RIPE_OK)
            }
        });
        let enricher = Enricher::new(None, true, None, services(&server.url));
        assert_eq!(lookups(&enricher, &["8.8.8.8"]), ["? ? ? ? ? ?"]);
        assert_eq!(server.requests.lock().unwrap().len(), 3);
        assert_eq!(lookups(&enricher, &["9.9.9.9"]), ["? ? ? ? ? ?"]);
        assert_eq!(server.requests.lock().unwrap().len(), 4);
        assert_eq!(lookups(&enricher, &["1.1.1.1"]), ["- NAME - ? ? ?"]);
        assert_eq!(server.requests.lock().unwrap().len(), 5);
    }

    #[test]
    fn lookups_run_several_at_a_time() {
        static ACTIVE: AtomicUsize = AtomicUsize::new(0);
        static MOST: AtomicUsize = AtomicUsize::new(0);
        // Each lookup is given its own server thread, so that they can overlap
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                std::thread::spawn(move || {
                    use std::io::{Read, Write};
                    let mut stream = stream.unwrap();
                    MOST.fetch_max(ACTIVE.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    let _ = stream.read(&mut [0; 2048]);
                    std::thread::sleep(Duration::from_millis(100));
                    ACTIVE.fetch_sub(1, Ordering::SeqCst);
                    let _ = stream.write_all(response(200, "", RIPE_OK).as_bytes());
                });
            }
        });
        let enricher = Enricher::new(None, true, None, services(&url));
        let ips: Vec<String> = (1..=12).map(|number| format!("8.8.8.{number}")).collect();
        let results = lookups(&enricher, &ips.iter().map(String::as_str).collect::<Vec<_>>());
        assert!(results.iter().all(|result| result == "- NAME - ? ? ?"));
        // Never more than allowed. On a slow computer, fewer may overlap.
        assert!((2..=LOOKUPS_AT_ONCE).contains(&MOST.load(Ordering::SeqCst)));
    }

    #[test]
    fn saved_lookups_are_used_and_kept() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lookups.json").to_str().unwrap().to_string();
        let server = both_services();
        let saved = SavedLookups::open(&path).unwrap();
        let enricher = Enricher::new(Some("key".into()), true, Some(saved), services(&server.url));
        let (described, problem) = enricher.describe_all(rows(&["8.8.8.8"]));
        assert!(problem.is_none());
        assert_eq!(described[0].lookup.join(" "), "- NAME - 75 botnet_cc -");
        assert_eq!(server.requests.lock().unwrap().len(), 2);
        // The next run asks nothing, and the saved threat reports are used without a key too
        let saved = SavedLookups::open(&path).unwrap();
        let enricher = Enricher::new(None, true, Some(saved), services(&server.url));
        assert!(enricher.unused_fields().is_empty());
        assert_eq!(lookups(&enricher, &["8.8.8.8"]), ["- NAME - 75 botnet_cc -"]);
        assert_eq!(server.requests.lock().unwrap().len(), 2);
        // Failed lookups are not saved
        let failing = serve(|_, _| response(500, "", ""));
        let saved = SavedLookups::open(&path).unwrap();
        let enricher = Enricher::new(None, true, Some(saved), services(&failing.url));
        assert_eq!(lookups(&enricher, &["9.9.9.9"]), ["? ? ? ? ? ?"]);
        assert_eq!(SavedLookups::open(&path).unwrap().get(RIPE, "9.9.9.9"), None);
    }

    #[test]
    fn results_are_shown_if_the_cache_cannot_be_saved() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lookups.json").to_str().unwrap().to_string();
        let server = both_services();
        let saved = SavedLookups::open(&path).unwrap();
        std::fs::write(&path, "important").unwrap();
        let enricher = Enricher::new(None, true, Some(saved), services(&server.url));
        let (described, problem) = enricher.describe_all(rows(&["8.8.8.8"]));
        assert_eq!(described[0].lookup.join(" "), "- NAME - ? ? ?");
        assert!(matches!(problem, Some(CacheError::NotACache)));
    }
}
