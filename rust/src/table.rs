//! Builds the results table, with as many columns as the terminal has room for.

use unicode_width::UnicodeWidthStr;

use crate::console::{self, printable};
use crate::traffic::Row;

pub const NO_RESULT: &str = "-"; // the service has no data
pub const NOT_CHECKED: &str = "?"; // the lookup failed or was skipped, so nothing is known
const MIN_HOSTNAME_WIDTH: usize = 18;
const GOOD_HOSTNAME_WIDTH: usize = 32;
const MIN_WRAP_WIDTH: usize = 12;
const SHOWN_PORTS: usize = 3; // ports of each IP in the table

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Field {
    Ip,
    Hostnames,
    Ports,
    PacketsFrom,
    PacketsTo,
    BytesFrom,
    BytesTo,
    /// One of the six lookup results
    Lookup(usize),
}

#[derive(Clone, Copy, PartialEq)]
struct Column {
    /// Short ones on two lines save room
    heading: &'static str,
    field: Field,
    style: &'static str,
    right: bool,
    importance: u8,
}

const fn column(heading: &'static str, field: Field, style: &'static str, right: bool, importance: u8) -> Column {
    Column { heading, field, style, right, importance }
}

// When the terminal is too narrow for all columns, those with the highest importance number are left out
// first. The IP always stays. The extras, from EXTRA_COLUMNS up, are only shown if nothing has to be squeezed.
const COLUMNS: [Column; 13] = [
    column("IP", Field::Ip, console::CYAN, false, 0),
    column("Hostname", Field::Hostnames, console::CYAN, false, 1),
    column("Ports", Field::Ports, "", false, 8),
    column("Pkts\nFrom", Field::PacketsFrom, "", true, 7),
    column("Pkts\nTo", Field::PacketsTo, "", true, 7),
    column("Bytes\nFrom", Field::BytesFrom, "", true, 9),
    column("Bytes\nTo", Field::BytesTo, "", true, 9),
    column("Net Range", Field::Lookup(0), console::DIM_CYAN, false, 10),
    column("Net Name", Field::Lookup(1), console::DIM_CYAN, false, 2),
    column("Country", Field::Lookup(2), console::DIM_CYAN, false, 3),
    column("Mal\nScore", Field::Lookup(3), console::RED, false, 4),
    column("Mal Type", Field::Lookup(4), console::RED, false, 5),
    column("Mal Alias", Field::Lookup(5), console::RED, false, 6),
];
const EXTRA_COLUMNS: u8 = 9;

impl Column {
    /// Whether the content stays on one line
    fn fixed(&self) -> bool {
        self.right || matches!(self.field, Field::Ip | Field::Hostnames | Field::Lookup(2 | 3))
    }
}

/// Returns a number of bytes as text, such as 1.5 MB
pub fn readable_size(bytes: u64) -> String {
    let mut size = bytes as f64;
    let mut unit = "TB";
    for smaller in ["B", "kB", "MB", "GB"] {
        if size < 1000.0 {
            unit = smaller;
            break;
        }
        size /= 1000.0;
    }
    if unit == "B" || size >= 100.0 {
        format!("{size:.0} {unit}")
    } else {
        format!("{size:.1} {unit}")
    }
}

/// Returns a list as text for the table: the first values and how many more there are, shortened to the width
/// if one is given
fn display_list(values: &[String], shown: usize, width: Option<usize>) -> String {
    let more = if values.len() > shown { format!(" +{}", values.len() - shown) } else { String::new() };
    let mut text = values[..shown.min(values.len())].join(", ");
    if let Some(width) = width {
        if text.chars().count() + more.len() > width {
            let kept = width.saturating_sub(more.len() + 3).max(1);
            text = text.chars().take(kept).collect::<String>() + "...";
        }
    }
    text += &more;
    printable(if text.is_empty() { NO_RESULT } else { &text })
}

fn cell(row: &Row, field: Field, width: Option<usize>) -> String {
    match field {
        Field::Ip => row.ip.to_string(),
        Field::Hostnames => display_list(&row.hostnames, 1, width),
        Field::Ports => display_list(&row.ports, SHOWN_PORTS, None),
        Field::PacketsFrom => row.packets_from.to_string(),
        Field::PacketsTo => row.packets_to.to_string(),
        Field::BytesFrom => readable_size(row.bytes_from),
        Field::BytesTo => readable_size(row.bytes_to),
        Field::Lookup(index) => printable(&row.lookup[index]),
    }
}

/// Returns the width of a column's content: all of it, or squeezed, the least that shows it properly
fn content_width(column: &Column, rows: &[Row], squeezed: bool, limit: Option<usize>) -> usize {
    let texts: Vec<String> = rows.iter().map(|row| cell(row, column.field, None)).collect();
    let mut content = texts.iter().map(|text| text.width()).max().unwrap_or(0);
    if column.field == Field::Hostnames {
        // A long host name is cut off
        content = content.min(if squeezed { MIN_HOSTNAME_WIDTH } else { limit.unwrap_or(content) });
    } else if squeezed && !column.fixed() {
        // It wraps between words, and inside a long word
        let longest_word = texts.iter().flat_map(|text| text.split_whitespace()).map(|word| word.width()).max();
        content = MIN_WRAP_WIDTH.min(longest_word.unwrap_or(0));
    }
    column.heading.split('\n').map(|line| line.width()).fold(content, usize::max)
}

/// Returns the room that is left beside columns of these widths, which also have padding and borders
fn room(console_width: usize, widths: impl Iterator<Item = usize>) -> isize {
    console_width as isize - 1 - widths.map(|width| 3 + width as isize).sum::<isize>()
}

/// Returns the lines of the table, without the unused fields
pub fn build_table(source: &str, rows: &[Row], unused: &[Field], console_width: usize) -> Vec<String> {
    // When the terminal is too narrow, the least important columns are left out, until the rest fits
    let used: Vec<Column> = COLUMNS.iter().filter(|column| !unused.contains(&column.field)).copied().collect();
    let mut columns = used.clone();
    let mut levels: Vec<u8> =
        used.iter().map(|column| column.importance).filter(|&importance| importance != 0).collect();
    levels.sort_unstable_by(|one, other| other.cmp(one));
    levels.dedup();
    for importance in levels {
        // The extras are only shown if nothing has to be squeezed for them
        let squeezed = importance < EXTRA_COLUMNS;
        let widths = columns.iter().map(|column| content_width(column, rows, squeezed, Some(GOOD_HOSTNAME_WIDTH)));
        if room(console_width, widths) >= 0 {
            break;
        }
        columns.retain(|column| column.importance != importance);
    }
    let hidden: Vec<String> = used
        .iter()
        .filter(|column| !columns.contains(column))
        .map(|column| column.heading.replace('\n', " "))
        .collect();
    let mut caption = format!("{NO_RESULT} no data   {NOT_CHECKED} not checked");
    if !hidden.is_empty() {
        caption += &format!("\nA wider window or --output also shows: {}", hidden.join(", "));
    }

    // The room that is left goes to the host name first, since it says the most, then to the columns
    // that would otherwise wrap, and what is still left to a host name that is longer than most.
    let mut widths: Vec<usize> = columns.iter().map(|column| content_width(column, rows, true, None)).collect();
    let hostname = columns.iter().position(|column| column.field == Field::Hostnames);
    let mut by_importance: Vec<usize> = (0..columns.len()).collect();
    by_importance.sort_by_key(|&index| columns[index].importance);
    let order = hostname
        .map(|index| (index, Some(GOOD_HOSTNAME_WIDTH)))
        .into_iter()
        .chain(by_importance.into_iter().map(|index| (index, None)))
        .chain(hostname.map(|index| (index, None)));
    for (index, limit) in order {
        let wanted = content_width(&columns[index], rows, false, limit) as isize - widths[index] as isize;
        widths[index] += room(console_width, widths.iter().copied()).min(wanted).max(0) as usize;
    }

    let cells: Vec<Vec<String>> = rows
        .iter()
        .map(|row| {
            let text = |(column, &width): (&Column, &usize)| {
                cell(row, column.field, (column.field == Field::Hostnames).then_some(width))
            };
            columns.iter().zip(&widths).map(text).collect()
        })
        .collect();
    render(&format!("Public IPs from {}", printable(source)), &caption, &columns, &widths, &cells)
}

/// Splits text into lines of at most the width, between words where possible. A word that is too long for
/// a line is split over several.
fn wrap(text: &str, width: usize) -> Vec<String> {
    let width = width.max(1);
    let mut lines = Vec::new();
    for paragraph in text.split('\n') {
        let mut line = String::new();
        // Each word with the spaces after it, and the first one also with those before it
        let mut words: Vec<&str> = Vec::new();
        let mut start = 0;
        let mut in_word = false;
        for (position, character) in paragraph.char_indices() {
            if character.is_whitespace() {
                in_word = false;
            } else {
                if !in_word && paragraph[start..position].contains(|character: char| !character.is_whitespace()) {
                    words.push(&paragraph[start..position]);
                    start = position;
                }
                in_word = true;
            }
        }
        words.push(&paragraph[start..]);
        for word in words {
            let size = word.trim_end().width();
            if line.width() + size <= width {
                line.push_str(word);
            } else if size > width {
                if !line.is_empty() {
                    lines.push(std::mem::take(&mut line));
                }
                for character in word.chars() {
                    if line.width() + character.to_string().width() > width {
                        lines.push(std::mem::take(&mut line));
                    }
                    line.push(character);
                }
            } else {
                lines.push(std::mem::replace(&mut line, word.to_string()));
            }
        }
        lines.push(line);
    }
    lines.iter().map(|line| line.trim_end().to_string()).collect()
}

/// Returns the text with spaces around it, so that it is in the middle of the width
fn centered(text: &str, width: usize) -> String {
    let space = width.saturating_sub(text.width());
    format!("{}{text}{}", " ".repeat(space / 2), " ".repeat(space - space / 2))
}

fn render(title: &str, caption: &str, columns: &[Column], widths: &[usize], rows: &[Vec<String>]) -> Vec<String> {
    let total = widths.iter().map(|width| width + 3).sum::<usize>() + 1;
    let border = |line: char| {
        widths.iter().map(|&width| format!("+{}", line.to_string().repeat(width + 2))).collect::<String>() + "+"
    };
    // The lines of a row, which has as many as its tallest cell
    let row_lines = |cells: Vec<Vec<String>>, style: Option<&str>, bottom: bool| {
        let height = cells.iter().map(Vec::len).max().unwrap_or(1);
        let mut lines = Vec::new();
        for line in 0..height {
            let mut text = String::from("|");
            for ((column, &width), cell) in columns.iter().zip(widths).zip(&cells) {
                let index = if bottom { (line + cell.len()).checked_sub(height) } else { Some(line) };
                let content = index.and_then(|index| cell.get(index)).map_or("", String::as_str);
                let space = " ".repeat(width.saturating_sub(content.width()));
                let content = console::styled(style.unwrap_or(column.style), content);
                text += &if column.right { format!(" {space}{content} |") } else { format!(" {content}{space} |") };
            }
            lines.push(text);
        }
        lines
    };
    let fit = |column: &Column, text: &str, width: usize| {
        if column.fixed() {
            // Kept on one line, and cut off if it is too long
            let mut line = String::new();
            for character in text.chars() {
                if line.width() + character.to_string().width() > width {
                    break;
                }
                line.push(character);
            }
            vec![line]
        } else {
            wrap(text, width)
        }
    };

    let mut lines: Vec<String> =
        wrap(title, total).iter().map(|line| console::styled(console::ITALIC, &centered(line, total))).collect();
    lines.push(border('-'));
    let headings = columns.iter().zip(widths).map(|(column, &width)| wrap(column.heading, width)).collect();
    lines.extend(row_lines(headings, Some(console::BOLD), true));
    lines.push(border('='));
    for row in rows {
        let cells = columns.iter().zip(widths).zip(row).map(|((column, &width), text)| fit(column, text, width));
        lines.extend(row_lines(cells.collect(), None, false));
    }
    lines.push(border('-'));
    lines.extend(wrap(caption, total).iter().map(|line| console::styled(console::DIM_ITALIC, &centered(line, total))));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(ip: &str, hostnames: &[&str], lookup: [&str; 6]) -> Row {
        Row {
            ip: ip.parse().unwrap(),
            hostnames: hostnames.iter().map(|name| name.to_string()).collect(),
            ports: vec!["443/tcp".into(), "80/tcp".into(), "53/udp".into(), "22/tcp".into()],
            packets_from: 3102,
            packets_to: 1484,
            bytes_from: 1_500_000,
            bytes_to: 999,
            first_seen: 0,
            last_seen: 0,
            lookup: lookup.map(String::from),
        }
    }

    fn sample() -> Vec<Row> {
        vec![
            row(
                "31.220.50.207",
                &["voiceinfosys.net"],
                ["31.220.48.0/22", "HOSTINGER-HOSTING", "US", "100", "botnet_cc", "CobaltStrike"],
            ),
            row("2620:fe::fe", &["dns.quad9.net", "other.example"], ["-", "-", "-", "?", "?", "?"]),
        ]
    }

    #[test]
    fn sizes_are_readable() {
        let texts: Vec<String> = [
            0,
            999,
            1000,
            1500,
            99_949,
            99_950,
            100_000,
            1_500_000,
            25_073,
            10_641_119,
            2_000_000_000,
            5_000_000_000_000,
            7_000_000_000_000_000,
        ]
        .map(readable_size)
        .to_vec();
        assert_eq!(
            texts,
            [
                "0 B", "999 B", "1.0 kB", "1.5 kB", "99.9 kB", "100.0 kB", "100 kB", "1.5 MB", "25.1 kB", "10.6 MB",
                "2.0 GB", "5.0 TB", "7000 TB"
            ]
        );
    }

    #[test]
    fn wide_terminals_show_everything() {
        let lines = build_table("test", &sample(), &[], 250);
        let expected = "\
|               |                  |                            | Pkts | Pkts |  Bytes | Bytes |                |                   |         | Mal   |           |              |
| IP            | Hostname         | Ports                      | From |   To |   From |    To | Net Range      | Net Name          | Country | Score | Mal Type  | Mal Alias    |
+===============+==================+============================+======+======+========+=======+================+===================+=========+=======+===========+==============+
| 31.220.50.207 | voiceinfosys.net | 443/tcp, 80/tcp, 53/udp +1 | 3102 | 1484 | 1.5 MB | 999 B | 31.220.48.0/22 | HOSTINGER-HOSTING | US      | 100   | botnet_cc | CobaltStrike |
| 2620:fe::fe   | dns.quad9.net +1 | 443/tcp, 80/tcp, 53/udp +1 | 3102 | 1484 | 1.5 MB | 999 B | -              | -                 | -       | ?     | ?         | ?            |";
        assert_eq!(lines[2..7].join("\n"), expected);
        assert_eq!(lines[0].trim(), "Public IPs from test");
        assert_eq!(lines.last().unwrap().trim(), "- no data   ? not checked");
        assert!(lines.iter().all(|line| line.width() == lines[1].width()));
    }

    #[test]
    fn narrow_terminals_get_fewer_columns() {
        let mut shown = Vec::new();
        for width in (20..200).rev() {
            let lines = build_table("test", &sample(), &[], width);
            assert!(lines.iter().all(|line| line.width() <= width.max(17)), "fits in {width}");
            // The title can take several lines, so the headings are found by the line below them
            let below = lines.iter().position(|line| line.starts_with("+=")).unwrap();
            let headings = lines[below - 1].matches('|').count() - 1;
            assert!(shown.last().is_none_or(|&wider| headings <= wider), "no more columns in {width}");
            shown.push(headings);
            // The caption names the columns that were left out
            assert_eq!(lines.join(" ").contains("also"), headings < 13, "{width}");
        }
        assert_eq!((shown[0], *shown.last().unwrap()), (13, 1));
        let lines = build_table("test", &sample(), &[], 100);
        let hidden = "also shows: Ports, Pkts From, Pkts To, Bytes From, Bytes To, Net Range";
        assert!(lines.last().unwrap().contains(hidden), "{lines:#?}");
        assert!(lines.iter().all(|line| line.width() == 100));
        // A long name continues on the next line
        assert!(lines[5].contains("| HOSTINGER-HOSTIN |") && lines[6].contains("| G                |"), "{lines:#?}");
    }

    #[test]
    fn unused_fields_are_left_out() {
        let unused = [Field::Lookup(3), Field::Lookup(4), Field::Lookup(5)];
        let lines = build_table("test", &sample(), &unused, 250);
        assert!(!lines.join("\n").contains("Mal") && lines.join("\n").contains("Net Name"));
    }

    #[test]
    fn long_hostname_leaves_room_for_the_other_columns() {
        let name = format!("{}.example", "a".repeat(80));
        let rows = vec![row("8.8.8.8", &[&name, "other.example"], ["-", "-", "-", "-", "-", "-"])];
        let lines = build_table("test", &rows, &[], 120);
        assert!(lines[5].contains("aaa... +1 |"), "{}", lines[5]);
        assert!(lines[3].contains("Mal Alias"));
        // With all the room, it is shown in full
        let lines = build_table("test", &rows, &[], 300);
        assert!(lines[5].contains(&format!("{name} +1")));
    }

    #[test]
    fn empty_tables_and_long_titles() {
        let lines = build_table(&"long ".repeat(30), &[], &[], 80);
        assert!(lines.iter().all(|line| line.width() <= 80));
        assert!(lines.len() > 6);
    }

    #[test]
    fn wraps_like_the_python_build() {
        assert_eq!(wrap("HOSTINGER-HOSTING", 12), ["HOSTINGER-HO", "STING"]);
        assert_eq!(
            wrap("Agentemis,BEACON,CobaltStrike,cobeacon", 12),
            ["Agentemis,BE", "ACON,CobaltS", "trike,cobeac", "on"]
        );
        assert_eq!(wrap("one two three", 7), ["one two", "three"]);
        assert_eq!(wrap("one  two", 4), ["one", "two"]);
        assert_eq!(wrap("ab abcdefghij", 5), ["ab", "abcde", "fghij"]);
        assert_eq!(wrap("Pkts\nFrom", 10), ["Pkts", "From"]);
        assert_eq!(wrap("", 5), [""]);
    }
}
