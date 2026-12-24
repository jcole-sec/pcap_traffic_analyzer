//! Output to the terminal: colors, the width, and text that changes in place.

use std::io::{IsTerminal, Write};
use std::sync::OnceLock;

struct Console {
    terminal: bool,
    color: bool,
}

fn console() -> &'static Console {
    static CONSOLE: OnceLock<Console> = OnceLock::new();
    CONSOLE.get_or_init(|| {
        let mut terminal = std::io::stdout().is_terminal();
        #[cfg(windows)]
        if terminal && enable_ansi_support::enable_ansi_support().is_err() {
            terminal = false; // an old console, which shows the codes for colors as text
        }
        if std::env::var_os("TERM").is_some_and(|term| term == "dumb") {
            terminal = false;
        }
        let color = terminal && std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty());
        Console { terminal, color }
    })
}

/// Whether the output is a terminal, where text can be replaced
pub fn is_terminal() -> bool {
    console().terminal
}

/// The width in characters: COLUMNS if set, or that of the terminal, or 80
pub fn width() -> usize {
    if let Some(columns) = std::env::var("COLUMNS").ok().and_then(|columns| columns.parse().ok()) {
        return columns;
    }
    match terminal_size::terminal_size() {
        Some((terminal_size::Width(width), _)) if width > 0 => usize::from(width),
        _ => 80,
    }
}

pub const BOLD: &str = "1";
pub const ITALIC: &str = "3";
pub const DIM_ITALIC: &str = "2;3";
pub const RED: &str = "31";
pub const YELLOW: &str = "33";
pub const CYAN: &str = "36";
pub const DIM_CYAN: &str = "2;36";

/// Returns the text in a style, if the output shows colors
pub fn styled(style: &str, text: &str) -> String {
    if console().color && !style.is_empty() && !text.is_empty() {
        format!("\x1b[{style}m{text}\x1b[0m")
    } else {
        text.to_string()
    }
}

/// Returns text without characters that could change the terminal
pub fn printable(text: &str) -> String {
    let harmless = |character: char| {
        !(character.is_control()
            || (character.is_whitespace() && character != ' ')
            // Invisible characters, and those that change the direction of the text
            || matches!(character, '\u{ad}' | '\u{61c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}'
                | '\u{2060}'..='\u{206f}' | '\u{feff}' | '\u{fff9}'..='\u{fffb}' | '\u{e000}'..='\u{f8ff}'
                | '\u{e0000}'..='\u{e007f}'))
    };
    text.chars().map(|character| if harmless(character) { character } else { ' ' }).collect()
}

/// Prints a line. The caller makes text that came from outside printable first.
pub fn print(line: &str) {
    let mut stdout = std::io::stdout().lock();
    let _ = writeln!(stdout, "{line}");
}

pub fn warn(message: &str) {
    print(&styled(YELLOW, &format!("[!] {}", printable(message))));
}

pub fn error(message: &str) {
    print(&styled(RED, &format!("[!] {}", printable(message))));
}

/// Text on the terminal that is replaced by its next version, and removed at the end
#[derive(Default)]
pub struct Live {
    lines: usize,
}

impl Live {
    pub fn show(&mut self, lines: &[String]) {
        if !is_terminal() {
            return;
        }
        let mut stdout = std::io::stdout().lock();
        let mut text = self.erase();
        for line in lines {
            text.push_str(line);
            text.push('\n');
        }
        let _ = stdout.write_all(text.as_bytes());
        let _ = stdout.flush();
        self.lines = lines.len();
    }

    fn erase(&mut self) -> String {
        // To the start of the text, and clear from there
        let codes = if self.lines > 0 { format!("\x1b[{}A\r\x1b[J", self.lines) } else { String::new() };
        self.lines = 0;
        codes
    }

    pub fn clear(&mut self) {
        if is_terminal() {
            let codes = self.erase();
            let mut stdout = std::io::stdout().lock();
            let _ = stdout.write_all(codes.as_bytes());
            let _ = stdout.flush();
        }
    }
}

/// Shows how many of the lookups are done
pub struct Progress {
    total: usize,
    started: std::time::Instant,
}

impl Progress {
    pub fn new(total: usize) -> Progress {
        Progress { total, started: std::time::Instant::now() }
    }

    fn line(&self, done: usize) -> String {
        let seconds = self.started.elapsed().as_secs();
        let time = if done >= self.total {
            Some(seconds)
        } else if done > 0 {
            // From the speed so far
            Some((self.started.elapsed().as_secs_f64() / done as f64 * (self.total - done) as f64).ceil() as u64)
        } else {
            None
        };
        let time = time
            .map_or("-:--:--".to_string(), |time| format!("{}:{:02}:{:02}", time / 3600, time / 60 % 60, time % 60));
        let filled = if self.total == 0 { 40 } else { 40 * done / self.total };
        let bar = format!("{}{}", styled(CYAN, &"-".repeat(filled)), styled("2", &"-".repeat(40 - filled)));
        let percent = if self.total == 0 { 100 } else { 100 * done / self.total };
        format!("Working... {bar} {percent:>3}% {time}")
    }

    pub fn update(&mut self, done: usize) {
        if is_terminal() {
            let mut stdout = std::io::stdout().lock();
            let _ = write!(stdout, "\r\x1b[K{}", self.line(done));
            let _ = stdout.flush();
        }
    }

    pub fn finish(&mut self) {
        if is_terminal() {
            self.update(self.total);
            print("");
        } else {
            print(&self.line(self.total));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn text_from_outside_cannot_change_the_terminal() {
        assert_eq!(printable("a\x1b[31mb\x07c\r\nd"), "a [31mb c  d");
        assert_eq!(printable("x\u{202e}y\u{200b}z"), "x y z");
        assert_eq!(printable("Caf\u{e9} \u{65e5}\u{672c}"), "Caf\u{e9} \u{65e5}\u{672c}");
    }
}
