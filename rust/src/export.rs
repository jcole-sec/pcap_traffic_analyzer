//! Saves the results to a CSV or JSON file.

use std::fs::File;
use std::io::{self, BufWriter, Write};

use serde::Serialize;

use crate::table::{NOT_CHECKED, NO_RESULT};
use crate::traffic::Row;

/// The full-width forms of the four signs count too
const FORMULA_STARTS: [char; 8] = ['=', '+', '-', '@', '\u{ff1d}', '\u{ff0b}', '\u{ff0d}', '\u{ff20}'];

/// The malware score, which is a number unless the service sent something else
#[derive(Serialize, Debug, PartialEq)]
#[serde(untagged)]
pub enum Score {
    Number(i64),
    Text(String),
}

/// A table row for a file, with None where there is no data
#[derive(Serialize, Debug)]
pub struct Export {
    pub source: String,
    pub ip: String,
    pub hostnames: Vec<String>,
    pub ports: Vec<String>,
    pub packets_from: u64,
    pub packets_to: u64,
    pub bytes_from: u64,
    pub bytes_to: u64,
    pub first_seen: String,
    pub last_seen: String,
    pub ripe_checked: bool,
    pub net_range: Option<String>,
    pub net_name: Option<String>,
    pub country: Option<String>,
    pub threatfox_checked: bool,
    pub mal_score: Option<Score>,
    pub mal_type: Option<String>,
    pub mal_alias: Option<String>,
}

const FIELDS: [&str; 18] = [
    "source",
    "ip",
    "hostnames",
    "ports",
    "packets_from",
    "packets_to",
    "bytes_from",
    "bytes_to",
    "first_seen",
    "last_seen",
    "ripe_checked",
    "net_range",
    "net_name",
    "country",
    "threatfox_checked",
    "mal_score",
    "mal_type",
    "mal_alias",
];

/// Returns a time in nanoseconds since 1970 as text such as 2023-03-24T15:04:05.123Z
pub fn iso_time(nanoseconds: u64) -> String {
    // To the nearest microsecond first, as the Python build does, which makes no difference for most captures
    let microseconds = (nanoseconds + 500) / 1000;
    let (seconds, milliseconds) = (microseconds / 1_000_000, microseconds / 1000 % 1000);
    let (days, time) = (seconds / 86400, seconds % 86400);
    // The date from the day number, by Howard Hinnant's method
    let shifted = days + 719_468;
    let (era, day_of_era) = (shifted / 146_097, shifted % 146_097);
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let shifted_month = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * shifted_month + 2) / 5 + 1;
    let month = if shifted_month < 10 { shifted_month + 3 } else { shifted_month - 9 };
    let year = year_of_era + era * 400 + u64::from(month <= 2);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{milliseconds:03}Z",
        time / 3600,
        time / 60 % 60,
        time % 60
    )
}

pub fn export_row(source: &str, row: &Row) -> Export {
    let known = |index: usize| {
        let value = &row.lookup[index];
        (value != NO_RESULT && value != NOT_CHECKED).then(|| value.clone())
    };
    let checked = |fields: std::ops::Range<usize>| row.lookup[fields].iter().any(|value| value != NOT_CHECKED);
    Export {
        source: source.to_string(),
        ip: row.ip.to_string(),
        hostnames: row.hostnames.clone(),
        ports: row.ports.clone(),
        packets_from: row.packets_from,
        packets_to: row.packets_to,
        bytes_from: row.bytes_from,
        bytes_to: row.bytes_to,
        first_seen: iso_time(row.first_seen),
        last_seen: iso_time(row.last_seen),
        ripe_checked: checked(0..3),
        net_range: known(0),
        net_name: known(1),
        country: known(2),
        threatfox_checked: checked(3..6),
        mal_score: known(3).map(|score| score.parse().map_or(Score::Text(score), Score::Number)),
        mal_type: known(4),
        mal_alias: known(5),
    }
}

/// Returns text that a spreadsheet could run as a formula with a leading quote, which stops that
pub fn spreadsheet_safe(value: &str) -> String {
    if value.starts_with(|first: char| first.is_whitespace() || FORMULA_STARTS.contains(&first)) {
        format!("'{value}")
    } else {
        value.to_string()
    }
}

pub fn save_results(path: &str, results: &[Export]) -> io::Result<()> {
    let mut file = BufWriter::new(File::create(path)?);
    if path.to_lowercase().ends_with(".json") {
        serde_json::to_writer_pretty(&mut file, results)?;
        file.write_all(b"\n")?;
        return file.flush();
    }
    let mut writer = csv::WriterBuilder::new().terminator(csv::Terminator::CRLF).from_writer(file);
    writer.write_record(FIELDS)?;
    let truth = |value: bool| if value { "True" } else { "False" }.to_string();
    let text = |value: &Option<String>| spreadsheet_safe(value.as_deref().unwrap_or(""));
    for result in results {
        writer.write_record([
            spreadsheet_safe(&result.source),
            spreadsheet_safe(&result.ip),
            spreadsheet_safe(&result.hostnames.join(" ")),
            spreadsheet_safe(&result.ports.join(" ")),
            result.packets_from.to_string(),
            result.packets_to.to_string(),
            result.bytes_from.to_string(),
            result.bytes_to.to_string(),
            spreadsheet_safe(&result.first_seen),
            spreadsheet_safe(&result.last_seen),
            truth(result.ripe_checked),
            text(&result.net_range),
            text(&result.net_name),
            text(&result.country),
            truth(result.threatfox_checked),
            match &result.mal_score {
                Some(Score::Number(score)) => score.to_string(),
                Some(Score::Text(score)) => spreadsheet_safe(score),
                None => String::new(),
            },
            text(&result.mal_type),
            text(&result.mal_alias),
        ])?;
    }
    writer.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(lookup: [&str; 6]) -> Row {
        Row {
            ip: "8.8.8.8".parse().unwrap(),
            hostnames: vec!["dns.google".into(), "=cmd.example".into()],
            ports: vec!["443/tcp".into(), "53/udp".into()],
            packets_from: 2,
            packets_to: 3,
            bytes_from: 108,
            bytes_to: 162,
            first_seen: 1_679_670_245_123_456_000,
            last_seen: 1_679_670_246_999_999_600,
            lookup: lookup.map(String::from),
        }
    }

    #[test]
    fn times_are_in_iso_form() {
        assert_eq!(iso_time(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(iso_time(1_679_670_245_123_456_000), "2023-03-24T15:04:05.123Z");
        assert_eq!(iso_time(1_672_885_936_032_999_000), "2023-01-05T02:32:16.032Z");
        assert_eq!(iso_time(951_782_399_999_999_600), "2000-02-29T00:00:00.000Z");
        assert_eq!(iso_time(4_102_444_800_000_000_000), "2100-01-01T00:00:00.000Z");
        assert_eq!(iso_time(1_709_251_199_000_000_000), "2024-02-29T23:59:59.000Z");
    }

    #[test]
    fn json_export() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out.JSON").to_str().unwrap().to_string();
        let results = [
            export_row("a.pcap", &row(["8.8.8.0/24", "GOOGLE", "US", "75", "botnet_cc", "-"])),
            export_row("a.pcap", &row(["?", "?", "?", "-", "-", "-"])),
        ];
        save_results(&path, &results).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(
            text.starts_with("[\n  {\n    \"source\": \"a.pcap\",\n    \"ip\": \"8.8.8.8\",\n    \"hostnames\": [\n")
        );
        assert!(text.ends_with("}\n]\n"));
        let saved: serde_json::Value = serde_json::from_str(&text).unwrap();
        assert_eq!(saved[0]["mal_score"], 75);
        assert_eq!(saved[0]["first_seen"], "2023-03-24T15:04:05.123Z");
        assert_eq!(saved[0]["last_seen"], "2023-03-24T15:04:07.000Z");
        assert_eq!((&saved[0]["ripe_checked"], &saved[0]["threatfox_checked"]), (&true.into(), &true.into()));
        assert!(saved[0]["mal_alias"].is_null());
        // An IP that was not checked is not reported as clean
        assert_eq!((&saved[1]["ripe_checked"], &saved[1]["threatfox_checked"]), (&false.into(), &true.into()));
        assert!(saved[1]["net_name"].is_null() && saved[1]["mal_score"].is_null());
        let keys: Vec<&String> = saved[0].as_object().unwrap().keys().collect();
        assert_eq!(keys.len(), FIELDS.len());
    }

    #[test]
    fn csv_export_is_safe_to_open_in_a_spreadsheet() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("out.csv").to_str().unwrap().to_string();
        let results = [export_row("-a.pcap", &row(["8.8.8.0/24", "=1+1", " US", "75", "@type", "a,\"b\""]))];
        save_results(&path, &results).unwrap();
        let text = std::fs::read_to_string(&path).unwrap();
        let expected = "source,ip,hostnames,ports,packets_from,packets_to,bytes_from,bytes_to,first_seen,last_seen,\
            ripe_checked,net_range,net_name,country,threatfox_checked,mal_score,mal_type,mal_alias\r\n\
            '-a.pcap,8.8.8.8,dns.google =cmd.example,443/tcp 53/udp,2,3,108,162,2023-03-24T15:04:05.123Z,\
            2023-03-24T15:04:07.000Z,True,8.8.8.0/24,'=1+1,' US,True,75,'@type,\"a,\"\"b\"\"\"\r\n";
        assert_eq!(text, expected);
    }

    #[test]
    fn formulas_are_recognized() {
        for text in ["=1", "+1", "-1", "@a", "\u{ff1d}1", "\u{ff0b}1", "\u{ff0d}1", "\u{ff20}a", " x", "\tx", "\r=1"] {
            assert_eq!(spreadsheet_safe(text), format!("'{text}"));
        }
        for text in ["", "a=1", "1+1", "example.com", "8.8.8.8"] {
            assert_eq!(spreadsheet_safe(text), text);
        }
    }
}
