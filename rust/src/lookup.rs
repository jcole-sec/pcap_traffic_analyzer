//! Asks RIPE and ThreatFox about an IP.

use std::time::{Duration, SystemTime};

use serde_json::{json, Map, Value};

use crate::table::NO_RESULT;

const TIMEOUT: Duration = Duration::from_secs(30);
pub const RETRIES: u32 = 2; // more tries when a service is busy or the connection drops, after 1 and 2 seconds
const BUSY_STATUSES: [u16; 5] = [429, 500, 502, 503, 504];
const MAX_RETRY_DELAY: u64 = 30; // seconds; if a service asks for more, the lookup fails instead

/// Three results of one service, such as the network range, network name and country
pub type Answer = [String; 3];

/// A lookup service could not be used. The text says why.
#[derive(Debug, PartialEq)]
pub struct LookupFailed(pub String);

/// Where the services are, and how to wait before asking again
#[derive(Clone)]
pub struct Services {
    pub ripe_url: String,
    pub threatfox_url: String,
    pub pause: fn(Duration),
}

impl Default for Services {
    fn default() -> Services {
        Services {
            ripe_url: "https://stat.ripe.net/data/whois/data.json".into(),
            threatfox_url: "https://threatfox-api.abuse.ch/api/v1/".into(),
            pause: std::thread::sleep,
        }
    }
}

fn no_result() -> Answer {
    [NO_RESULT; 3].map(String::from)
}

/// Returns how many seconds to wait before asking a busy service again, or None if that is too long
fn retry_delay(wanted: Option<&str>, attempt: u32) -> Option<u64> {
    let wanted = wanted.unwrap_or("").trim();
    let delay = if !wanted.is_empty() && wanted.bytes().all(|byte| byte.is_ascii_digit()) {
        // More digits than fit: far too long
        wanted.parse().unwrap_or(u64::MAX)
    } else if let Ok(moment) = httpdate::parse_http_date(wanted) {
        // The other form is a moment, such as "Wed, 23 Dec 2026 07:28:00 GMT"
        match moment.duration_since(SystemTime::now()) {
            Ok(wait) => wait.as_secs_f64().ceil() as u64,
            Err(_) => 0,
        }
    } else {
        return Some(1 << attempt); // the service did not say, or not in a form that is understood
    };
    (delay <= MAX_RETRY_DELAY).then_some(delay.max(1))
}

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout_connect(TIMEOUT)
        .timeout_read(TIMEOUT)
        .timeout_write(TIMEOUT)
        .user_agent(concat!("pcap_analyzer/", env!("CARGO_PKG_VERSION")))
        .build()
}

/// Whether the connection dropped, which may work the next time. Waiting for a second timeout would take too long.
fn dropped(error: &ureq::Transport) -> bool {
    use std::error::Error;
    use std::io::ErrorKind::{TimedOut, WouldBlock};
    let mut source = error.source();
    while let Some(cause) = source {
        if cause.downcast_ref::<std::io::Error>().is_some_and(|error| matches!(error.kind(), TimedOut | WouldBlock)) {
            return false;
        }
        source = cause.source();
    }
    matches!(error.kind(), ureq::ErrorKind::Dns | ureq::ErrorKind::ConnectionFailed | ureq::ErrorKind::Io)
}

/// Returns the JSON object a service answered with, asking again if it is busy
fn request_json(
    services: &Services,
    service: &str,
    retries: u32,
    request: impl Fn(&ureq::Agent) -> Result<ureq::Response, ureq::Error>,
) -> Result<Map<String, Value>, LookupFailed> {
    let agent = agent();
    let mut attempt = 0;
    let response = loop {
        let delay = match request(&agent) {
            Ok(response) => break response,
            Err(ureq::Error::Status(status, response)) => {
                let delay = if BUSY_STATUSES.contains(&status) {
                    retry_delay(response.header("Retry-After"), attempt)
                } else {
                    None
                };
                match delay {
                    Some(delay) if attempt < retries => delay,
                    _ => return Err(LookupFailed(format!("{service} answered with HTTP {status}"))),
                }
            }
            Err(ureq::Error::Transport(error)) => {
                if attempt == retries || !dropped(&error) {
                    return Err(LookupFailed(format!("{service} lookup failed ({})", error.kind())));
                }
                1 << attempt
            }
        };
        (services.pause)(Duration::from_secs(delay));
        attempt += 1;
    };
    match response.into_json() {
        Ok(Value::Object(answer)) => Ok(answer),
        Ok(_) => Err(LookupFailed(format!("{service} sent an unexpected answer"))),
        Err(_) => Err(LookupFailed(format!("{service} lookup failed (the answer is not JSON)"))),
    }
}

/// Returns the network range, network name and country registered for an IP
pub fn ripe_lookup(services: &Services, ip: &str, retries: u32) -> Result<Answer, LookupFailed> {
    let answer =
        request_json(services, "RIPE", retries, |agent| agent.get(&services.ripe_url).query("resource", ip).call())?;
    let unexpected = || LookupFailed("RIPE sent an unexpected answer".into());
    // Registries differ in case, and the first record is the most specific
    let collect = |records: &Value| {
        let mut found = Map::new();
        for record in records.as_array()? {
            for item in record.as_array()? {
                let key = item.get("key")?.as_str()?.to_lowercase();
                if !found.contains_key(&key) {
                    found.insert(key, item.get("value")?.clone());
                }
            }
        }
        Some(found)
    };
    let data = answer.get("data").and_then(Value::as_object).ok_or_else(unexpected)?;
    let details = collect(data.get("records").ok_or_else(unexpected)?).ok_or_else(unexpected)?;
    let routes = match data.get("irr_records") {
        None | Some(Value::Null) => Map::new(),
        Some(records) => collect(records).ok_or_else(unexpected)?,
    };
    // The first of the fields that has a value
    let first = |found: &Map<String, Value>, keys: &[&str]| {
        keys.iter().filter_map(|&key| found.get(key)?.as_str()).find(|value| !value.is_empty()).map(String::from)
    };
    Ok([
        first(&details, &["cidr", "inetnum", "inet6num", "netrange"])
            // RIPE has no registration for some networks, such as ARIN's IPv6 ones, but knows their route
            .or_else(|| first(&routes, &["route", "route6"]))
            .unwrap_or_else(|| NO_RESULT.into()),
        first(&details, &["netname"]).or_else(|| first(&routes, &["descr"])).unwrap_or_else(|| NO_RESULT.into()),
        first(&details, &["country"]).unwrap_or_else(|| NO_RESULT.into()).to_uppercase(),
    ])
}

/// Whether the text has the IP as a whole. A search also finds longer addresses, such as 11.2.3.45 for 1.2.3.4
fn has_whole_ip(text: &str, ip: &str) -> bool {
    let is_v6 = ip.contains(':');
    let (text, ip) = (text.to_ascii_lowercase(), ip.to_ascii_lowercase());
    let part_of_address = |character: char| {
        if is_v6 {
            character.is_ascii_hexdigit() || character == ':'
        } else {
            character.is_ascii_digit() || character == '.'
        }
    };
    text.match_indices(&ip).any(|(start, _)| {
        let before = text[..start].chars().next_back();
        let mut after = text[start + ip.len()..].chars();
        let next = after.next();
        if before.is_some_and(part_of_address) {
            return false;
        }
        if is_v6 {
            !next.is_some_and(part_of_address)
        } else {
            // A dot may follow, as at the end of a sentence, but not more of an address
            let after_dot = if next == Some('.') { after.next() } else { next };
            !after_dot.is_some_and(|character| character.is_ascii_digit())
        }
    })
}

/// Returns the confidence level, threat type and malware name ThreatFox has for an IP
pub fn threatfox_lookup(services: &Services, ip: &str, key: &str, retries: u32) -> Result<Answer, LookupFailed> {
    let answer = request_json(services, "ThreatFox", retries, |agent| {
        agent
            .post(&services.threatfox_url)
            .set("Auth-Key", key)
            .send_json(json!({"query": "search_ioc", "search_term": ip}))
    })?;
    let status = answer.get("query_status").and_then(Value::as_str);
    if status == Some("no_result") {
        return Ok(no_result());
    }
    let (Some("ok"), Some(iocs)) = (status, answer.get("data").and_then(Value::as_array)) else {
        return Err(LookupFailed("ThreatFox did not accept the query".into()));
    };
    let text = |value: Option<&Value>| match value {
        Some(Value::String(text)) if !text.is_empty() => Some(text.clone()),
        Some(Value::Number(number)) => Some(number.to_string()),
        _ => None,
    };
    let confidence = |ioc: &&Value| ioc.get("confidence_level").and_then(Value::as_f64).unwrap_or(0.0);
    // The most certain match, and of several the first
    let mut best: Option<&Value> = None;
    for ioc in iocs.iter().filter(|ioc| text(ioc.get("ioc")).is_some_and(|value| has_whole_ip(&value, ip))) {
        if best.is_none_or(|best| confidence(&ioc) > confidence(&best)) {
            best = Some(ioc);
        }
    }
    let Some(best) = best else { return Ok(no_result()) };
    let or_none = |value: Option<String>| value.unwrap_or_else(|| NO_RESULT.into());
    Ok([
        or_none(text(best.get("confidence_level"))),
        or_none(text(best.get("threat_type"))),
        or_none(text(best.get("malware_alias")).or_else(|| text(best.get("malware_printable")))),
    ])
}

/// A small HTTP server for the tests, which answers each request with the next of the given responses
#[cfg(test)]
pub mod server {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::{Arc, Mutex};

    pub struct Server {
        pub url: String,
        /// The first line and the body of each request so far
        pub requests: Arc<Mutex<Vec<String>>>,
    }

    pub fn response(status: u16, headers: &str, body: &str) -> String {
        format!("HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n{headers}\r\n{body}", body.len())
    }

    /// Answers with the response that the function returns for the request and its number
    pub fn serve(answer: impl Fn(&str, usize) -> String + Send + 'static) -> Server {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://{}/", listener.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let seen = requests.clone();
        std::thread::spawn(move || {
            for stream in listener.incoming() {
                let Ok(mut stream) = stream else { return };
                let mut reader = BufReader::new(stream.try_clone().unwrap());
                let (mut first, mut size) = (String::new(), 0);
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                        break;
                    }
                    if first.is_empty() {
                        first = line.trim().to_string();
                    }
                    let lower = line.to_lowercase();
                    if let Some(value) = lower.strip_prefix("content-length:") {
                        size = value.trim().parse().unwrap();
                    } else if lower.starts_with("auth-key:") {
                        first += &format!(" [{}]", line.trim());
                    }
                }
                let mut body = vec![0; size];
                reader.read_exact(&mut body).unwrap();
                let request = format!("{first} {}", String::from_utf8_lossy(&body));
                let number = {
                    let mut seen = seen.lock().unwrap();
                    seen.push(request.clone());
                    seen.len() - 1
                };
                let _ = stream.write_all(answer(&request, number).as_bytes());
            }
        });
        Server { url, requests }
    }
}

#[cfg(test)]
mod tests {
    use super::server::*;
    use super::*;

    fn services(url: &str) -> Services {
        Services { ripe_url: url.into(), threatfox_url: url.into(), pause: |_| {} }
    }

    fn answer(texts: [&str; 3]) -> Result<Answer, LookupFailed> {
        Ok(texts.map(String::from))
    }

    fn failed(text: &str) -> Result<Answer, LookupFailed> {
        Err(LookupFailed(text.into()))
    }

    fn ripe(body: &'static str) -> Result<Answer, LookupFailed> {
        let server = serve(move |_, _| response(200, "", body));
        ripe_lookup(&services(&server.url), "8.8.8.8", 0)
    }

    fn threatfox(ip: &str, body: &'static str) -> Result<Answer, LookupFailed> {
        let server = serve(move |_, _| response(200, "", body));
        threatfox_lookup(&services(&server.url), ip, "key", 0)
    }

    #[test]
    fn ripe_shows_the_network() {
        let server = serve(|_, _| {
            response(
                200,
                "",
                r#"{"data": {"records": [[{"key": "NetRange", "value": "8.8.8.0 - 8.8.8.255"},
                {"key": "CIDR", "value": "8.8.8.0/24"}, {"key": "NetName", "value": "GOGL"},
                {"key": "country", "value": "us"}], [{"key": "NetName", "value": "LVLT"}]], "irr_records": []}}"#,
            )
        });
        assert_eq!(ripe_lookup(&services(&server.url), "8.8.8.8", 0), answer(["8.8.8.0/24", "GOGL", "US"]));
        assert_eq!(server.requests.lock().unwrap()[0], "GET /?resource=8.8.8.8 HTTP/1.1 ");
    }

    #[test]
    fn ripe_falls_back_to_the_route() {
        let body = r#"{"data": {"records": [], "irr_records": [[{"key": "route6", "value": "2620:fe::/48"},
            {"key": "descr", "value": "QUAD9"}]]}}"#;
        assert_eq!(ripe(body), answer(["2620:fe::/48", "QUAD9", "-"]));
        assert_eq!(
            ripe(r#"{"data": {"records": [[{"key": "inetnum", "value": "1.2.3.0 - 1.2.3.255"}]]}}"#),
            answer(["1.2.3.0 - 1.2.3.255", "-", "-"])
        );
        assert_eq!(ripe(r#"{"data": {"records": [], "irr_records": null}}"#), answer(["-", "-", "-"]));
    }

    #[test]
    fn unexpected_answers_are_failures() {
        for body in
            [r#"{"data": {}}"#, r#"{"data": {"records": 5}}"#, r#"{"data": {"records": [[5]]}}"#, r#"{"other": 1}"#]
        {
            assert_eq!(ripe(body), failed("RIPE sent an unexpected answer"), "{body}");
        }
        assert_eq!(ripe("[1, 2]"), failed("RIPE sent an unexpected answer"));
        assert_eq!(ripe("<html>"), failed("RIPE lookup failed (the answer is not JSON)"));
        assert_eq!(
            threatfox("8.8.8.8", r#"{"query_status": "illegal_search_term"}"#),
            failed("ThreatFox did not accept the query")
        );
        assert_eq!(
            threatfox("8.8.8.8", r#"{"query_status": "ok", "data": "text"}"#),
            failed("ThreatFox did not accept the query")
        );
    }

    #[test]
    fn threatfox_shows_the_most_certain_match() {
        let body = r#"{"query_status": "ok", "data": [
            {"ioc": "8.8.8.8:443", "confidence_level": 50, "threat_type": "botnet_cc", "malware_printable": "Old"},
            {"ioc": "8.8.8.8:80", "confidence_level": 100, "threat_type": "payload_delivery", "malware_alias": "BokBot,IcedID", "malware_printable": "IcedID"},
            {"ioc": "8.8.8.8:8080", "confidence_level": 100, "threat_type": "later"},
            {"ioc": "18.8.8.8:80", "confidence_level": 100}, {"ioc": null}]}"#;
        assert_eq!(threatfox("8.8.8.8", body), answer(["100", "payload_delivery", "BokBot,IcedID"]));
        let body = r#"{"query_status": "ok", "data": [{"ioc": "8.8.8.8:443", "malware_alias": null, "malware_printable": "Name"}]}"#;
        assert_eq!(threatfox("8.8.8.8", body), answer(["-", "-", "Name"]));
        assert_eq!(
            threatfox("8.8.8.8", r#"{"query_status": "no_result", "data": "nothing"}"#),
            answer(["-", "-", "-"])
        );
        let server = serve(|_, _| response(200, "", r#"{"query_status": "no_result"}"#));
        threatfox_lookup(&services(&server.url), "8.8.8.8", "secret", 0).unwrap();
        assert_eq!(
            server.requests.lock().unwrap()[0],
            r#"POST / HTTP/1.1 [Auth-Key: secret] {"query":"search_ioc","search_term":"8.8.8.8"}"#
        );
    }

    #[test]
    fn threatfox_ignores_longer_addresses() {
        for (ip, text, whole) in [
            ("1.2.3.4", "1.2.3.4", true),
            ("1.2.3.4", "1.2.3.4:443", true),
            ("1.2.3.4", "http://1.2.3.4/a", true),
            ("1.2.3.4", "seen at 1.2.3.4.", true),
            ("1.2.3.4", "11.2.3.4:443", false),
            ("1.2.3.4", "1.2.3.45:443", false),
            ("1.2.3.4", "1.2.3.4.5", false),
            ("1.2.3.4", "9.1.2.3.4", false),
            ("1.2.3.4", "1.2.3.45 and 1.2.3.4", true),
            ("2620:fe::fe", "[2620:FE::FE]:443", true),
            ("2620:fe::fe", "2620:fe::fe", true),
            ("2620:fe::fe", "2620:fe::fe1", false),
            ("2620:fe::fe", "2620:fe::fe:1", false),
            ("2620:fe::fe", "a2620:fe::fe", false),
        ] {
            assert_eq!(has_whole_ip(text, ip), whole, "{ip} in {text}");
        }
        let body = r#"{"query_status": "ok", "data": [{"ioc": "11.2.3.45:443", "confidence_level": 100}]}"#;
        assert_eq!(threatfox("1.2.3.4", body), answer(["-", "-", "-"]));
    }

    #[test]
    fn busy_services_are_asked_again() {
        let ok = r#"{"data": {"records": [[{"key": "netname", "value": "NAME"}]]}}"#;
        let server = serve(move |_, number| if number < 2 { response(503, "", "busy") } else { response(200, "", ok) });
        assert_eq!(ripe_lookup(&services(&server.url), "8.8.8.8", RETRIES), answer(["-", "NAME", "-"]));
        assert_eq!(server.requests.lock().unwrap().len(), 3);
        // Not more often than the retries allow, and not at all after other errors
        let server = serve(|_, _| response(429, "", "busy"));
        assert_eq!(ripe_lookup(&services(&server.url), "8.8.8.8", RETRIES), failed("RIPE answered with HTTP 429"));
        assert_eq!(server.requests.lock().unwrap().len(), 3);
        let server = serve(|_, _| response(404, "", "no"));
        assert_eq!(ripe_lookup(&services(&server.url), "8.8.8.8", RETRIES), failed("RIPE answered with HTTP 404"));
        assert_eq!(server.requests.lock().unwrap().len(), 1);
        // A service that asks for too much time is not asked again
        let server = serve(|_, _| response(503, "Retry-After: 3600\r\n", "busy"));
        assert_eq!(ripe_lookup(&services(&server.url), "8.8.8.8", RETRIES), failed("RIPE answered with HTTP 503"));
        assert_eq!(server.requests.lock().unwrap().len(), 1);
    }

    #[test]
    fn dropped_connections_are_tried_again() {
        // Nothing listens on this port any more
        let port = std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
        static PAUSES: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let services = Services {
            ripe_url: format!("http://127.0.0.1:{port}/"),
            threatfox_url: String::new(),
            pause: |time| {
                PAUSES.fetch_add(time.as_secs(), std::sync::atomic::Ordering::SeqCst);
            },
        };
        let result = ripe_lookup(&services, "8.8.8.8", RETRIES);
        assert!(matches!(&result, Err(LookupFailed(text)) if text.starts_with("RIPE lookup failed (")), "{result:?}");
        assert_eq!(PAUSES.load(std::sync::atomic::Ordering::SeqCst), 3); // 1 and 2 seconds
    }

    #[test]
    fn waits_as_long_as_the_service_asks() {
        assert_eq!(retry_delay(None, 0), Some(1));
        assert_eq!(retry_delay(None, 1), Some(2));
        assert_eq!(retry_delay(Some("soon"), 1), Some(2));
        assert_eq!(retry_delay(Some(" 7 "), 0), Some(7));
        assert_eq!(retry_delay(Some("0"), 0), Some(1));
        assert_eq!(retry_delay(Some("007"), 0), Some(7));
        assert_eq!(retry_delay(Some("30"), 0), Some(30));
        assert_eq!(retry_delay(Some("31"), 0), None);
        assert_eq!(retry_delay(Some("99999999999999999999999999"), 0), None);
        assert_eq!(retry_delay(Some("-5"), 0), Some(1));
        let moment = |seconds: u64| httpdate::fmt_http_date(SystemTime::now() + Duration::from_secs(seconds));
        assert!(matches!(retry_delay(Some(&moment(10)), 0), Some(9..=11)));
        assert_eq!(retry_delay(Some(&moment(3600)), 0), None);
        assert_eq!(retry_delay(Some("Wed, 23 Dec 2020 07:28:00 GMT"), 0), Some(1));
    }
}
