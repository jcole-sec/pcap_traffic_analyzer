//! Lookup results from earlier runs, which are kept in a file.

use std::collections::HashMap;
use std::fs;
use std::io::{self, Write};
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{json, Value};

use crate::lookup::Answer;
use crate::table::NO_RESULT;

/// The same as that of the Python build, so that both can use one file
const FORMAT: &str = "pcap_analyzer.py lookups 1";
pub const RIPE: usize = 0;
pub const THREATFOX: usize = 1;
const SERVICES: [&str; 2] = ["ripe", "threatfox"];
const MAX_SAVED_AGE: [f64; 2] = [7.0 * 86400.0, 86400.0]; // seconds that saved results are used for

/// Why the file cannot be used
#[derive(Debug)]
pub enum CacheError {
    /// The file exists but does not contain saved lookup results
    NotACache,
    Io(io::Error),
}

impl std::fmt::Display for CacheError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            CacheError::NotACache => write!(formatter, "the file has other content"),
            CacheError::Io(error) => write!(formatter, "{error}"),
        }
    }
}

pub struct SavedLookups {
    path: PathBuf,
    /// For each service and IP: when it was looked up, and the result
    results: [HashMap<String, (f64, Answer)>; 2],
    changed: bool,
}

fn now() -> f64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0.0, |time| time.as_secs_f64())
}

impl SavedLookups {
    /// Reads the file, if it exists
    pub fn open(path: &str) -> Result<SavedLookups, CacheError> {
        // The full path, so that a later change of directory makes no difference
        let path = std::path::absolute(path).map_err(CacheError::Io)?;
        let mut saved = SavedLookups { path, results: Default::default(), changed: false };
        saved.load()?;
        Ok(saved)
    }

    /// Adds the results in the file, except for old ones
    fn load(&mut self) -> Result<(), CacheError> {
        let text = match fs::read(&self.path) {
            Ok(text) => text,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(CacheError::Io(error)),
        };
        // Another file, perhaps with results, must not be replaced
        let saved: Value = serde_json::from_slice(&text).map_err(|_| CacheError::NotACache)?;
        if saved.get("format").and_then(Value::as_str) != Some(FORMAT) {
            return Err(CacheError::NotACache);
        }
        let now = now();
        for (service, name) in SERVICES.iter().enumerate() {
            let Some(entries) = saved.get(name).and_then(Value::as_object) else {
                continue;
            };
            for (ip, entry) in entries {
                let Some((when, result)) = usable_entry(entry) else {
                    continue;
                };
                // The score from ThreatFox is used as a number
                let is_score =
                    |text: &str| (1..=3).contains(&text.len()) && text.bytes().all(|byte| byte.is_ascii_digit());
                if service == THREATFOX && result[0] != NO_RESULT && !is_score(&result[0]) {
                    continue;
                }
                let known_since = self.results[service].get(ip).map_or(0.0, |known| known.0);
                if now - MAX_SAVED_AGE[service] < when && when <= now && when > known_since {
                    self.results[service].insert(ip.clone(), (when, result));
                }
            }
        }
        Ok(())
    }

    /// Returns a saved result
    pub fn get(&self, service: usize, ip: &str) -> Option<Answer> {
        self.results[service].get(ip).map(|(_, result)| result.clone())
    }

    pub fn add(&mut self, service: usize, ip: &str, result: Answer) {
        self.results[service].insert(ip.to_string(), (now().floor(), result));
        self.changed = true;
    }

    /// Whether there are saved results of the service
    pub fn has_results(&self, service: usize) -> bool {
        !self.results[service].is_empty()
    }

    /// Replaces the file in one step, so that it is never left half written
    pub fn save(&mut self) -> Result<(), CacheError> {
        if !self.changed {
            return Ok(());
        }
        self.load()?; // another run may have added results in the meantime
        let mut content = json!({ "format": FORMAT });
        for (service, name) in SERVICES.iter().enumerate() {
            let entries = self.results[service].iter().map(|(ip, (when, result))| (ip.clone(), json!([when, result])));
            content[name] = Value::Object(entries.collect());
        }
        let directory = self.path.parent().filter(|parent| !parent.as_os_str().is_empty());
        let mut file = tempfile::NamedTempFile::new_in(directory.unwrap_or(".".as_ref())).map_err(CacheError::Io)?;
        serde_json::to_writer(&mut file, &content).map_err(|error| CacheError::Io(error.into()))?;
        file.flush().map_err(CacheError::Io)?;
        file.persist(&self.path).map_err(|error| CacheError::Io(error.error))?;
        self.changed = false;
        Ok(())
    }
}

/// Returns the time and the result of an entry, if it has the form [time, [text, text, text]]
fn usable_entry(entry: &Value) -> Option<(f64, Answer)> {
    let [when, result] = entry.as_array()?.as_slice() else {
        return None;
    };
    let [first, second, third] = result.as_array()?.as_slice() else {
        return None;
    };
    Some((when.as_f64()?, [first.as_str()?.into(), second.as_str()?.into(), third.as_str()?.into()]))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn answer(texts: [&str; 3]) -> Answer {
        texts.map(String::from)
    }

    fn file() -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("lookups.json").to_str().unwrap().to_string();
        (directory, path)
    }

    #[test]
    fn saved_lookups_are_used_in_later_runs() {
        let (_directory, path) = file();
        let mut saved = SavedLookups::open(&path).unwrap();
        assert_eq!(saved.get(RIPE, "8.8.8.8"), None);
        saved.save().unwrap();
        assert!(!std::path::Path::new(&path).exists()); // nothing to save
        saved.add(RIPE, "8.8.8.8", answer(["8.8.8.0/24", "GOGL", "US"]));
        saved.add(THREATFOX, "8.8.8.8", answer(["75", "botnet_cc", "-"]));
        saved.save().unwrap();
        let later = SavedLookups::open(&path).unwrap();
        assert_eq!(later.get(RIPE, "8.8.8.8"), Some(answer(["8.8.8.0/24", "GOGL", "US"])));
        assert_eq!(later.get(THREATFOX, "8.8.8.8"), Some(answer(["75", "botnet_cc", "-"])));
        assert_eq!(later.get(THREATFOX, "9.9.9.9"), None);
        assert!(later.has_results(THREATFOX));
        // In the form that the Python build reads
        let content: Value = serde_json::from_str(&fs::read_to_string(&path).unwrap()).unwrap();
        assert_eq!(content["format"], "pcap_analyzer.py lookups 1");
        assert_eq!(content["ripe"]["8.8.8.8"][1], json!(["8.8.8.0/24", "GOGL", "US"]));
        assert!(content["ripe"]["8.8.8.8"][0].as_f64().unwrap() > 1.7e9);
    }

    #[test]
    fn results_of_other_runs_are_kept() {
        let (_directory, path) = file();
        let mut one = SavedLookups::open(&path).unwrap();
        let mut other = SavedLookups::open(&path).unwrap();
        one.add(RIPE, "8.8.8.8", answer(["a", "b", "c"]));
        other.add(RIPE, "9.9.9.9", answer(["d", "e", "f"]));
        one.save().unwrap();
        other.save().unwrap();
        let later = SavedLookups::open(&path).unwrap();
        assert!(later.get(RIPE, "8.8.8.8").is_some() && later.get(RIPE, "9.9.9.9").is_some());
    }

    #[test]
    fn old_and_damaged_entries_are_ignored() {
        let (_directory, path) = file();
        let now = now();
        let content = json!({"format": FORMAT, "ignored": 5,
            "ripe": {
                "1.1.1.1": [now - 6.0 * 86400.0, ["a", "b", "c"]],
                "2.2.2.2": [now - 8.0 * 86400.0, ["a", "b", "c"]],
                "3.3.3.3": [now + 3600.0, ["a", "b", "c"]],
                "4.4.4.4": [now, ["a", "b"]],
                "5.5.5.5": [now, ["a", "b", 3]],
                "6.6.6.6": ["now", ["a", "b", "c"]],
                "7.7.7.7": {"when": now},
                "8.8.8.8": [now, ["a", "b", "c"], "more"]},
            "threatfox": {
                "1.1.1.1": [now - 2.0 * 86400.0, ["75", "b", "c"]],
                "2.2.2.2": [now - 3600.0, ["75", "b", "c"]],
                "3.3.3.3": [now, ["=1+1", "b", "c"]],
                "4.4.4.4": [now, ["1000", "b", "c"]],
                "5.5.5.5": [now, ["-", "-", "-"]]}});
        fs::write(&path, content.to_string()).unwrap();
        let saved = SavedLookups::open(&path).unwrap();
        let known = |service| {
            let mut ips: Vec<&str> =
                ["1.1.1.1", "2.2.2.2", "3.3.3.3", "4.4.4.4", "5.5.5.5", "6.6.6.6", "7.7.7.7", "8.8.8.8"]
                    .into_iter()
                    .filter(|ip| saved.get(service, ip).is_some())
                    .collect();
            ips.sort();
            ips
        };
        assert_eq!(known(RIPE), ["1.1.1.1"]);
        assert_eq!(known(THREATFOX), ["2.2.2.2", "5.5.5.5"]);
        fs::write(&path, json!({"format": FORMAT, "ripe": [1, 2]}).to_string()).unwrap();
        assert!(!SavedLookups::open(&path).unwrap().has_results(RIPE));
    }

    #[test]
    fn other_files_are_not_replaced() {
        let (_directory, path) = file();
        for content in ["[1, 2]", "{\"format\": \"other\"}", "{\"results\": []}", "not json", ""] {
            fs::write(&path, content).unwrap();
            assert!(matches!(SavedLookups::open(&path), Err(CacheError::NotACache)), "{content}");
        }
        // Also if the file changes while the program runs
        fs::remove_file(&path).unwrap();
        let mut saved = SavedLookups::open(&path).unwrap();
        saved.add(RIPE, "8.8.8.8", answer(["a", "b", "c"]));
        fs::write(&path, "important").unwrap();
        assert!(matches!(saved.save(), Err(CacheError::NotACache)));
        assert_eq!(fs::read_to_string(&path).unwrap(), "important");
        assert_eq!(fs::read_dir(_directory.path()).unwrap().count(), 1); // and no temporary file is left
    }
}
