//! Reads the packets of pcap and pcapng files, also gzip-compressed ones, one at a time.

use std::fs::File;
use std::io::{self, BufRead, BufReader, Read};
use std::path::Path;

use flate2::bufread::MultiGzDecoder;

const MAX_BLOCK: usize = 1 << 28; // larger sizes mean a damaged file

/// One packet of a capture
pub struct Record<'a> {
    pub link_type: u32,
    /// Nanoseconds since 1970
    pub time: u64,
    /// The size on the network, which is more than was saved if the capture cut packets short
    pub wire_size: u64,
    pub data: &'a [u8],
}

struct Interface {
    link_type: u32,
    /// Timestamp units per second
    resolution: u64,
    /// Seconds to add to each timestamp
    offset: i64,
}

enum Format {
    Pcap { big_endian: bool, nanoseconds: bool, link_type: u32 },
    Pcapng { big_endian: bool, interfaces: Vec<Interface> },
}

pub struct Reader {
    stream: Box<dyn Read>,
    format: Format,
    buffer: Vec<u8>,
}

fn bad(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn u16_at(data: &[u8], position: usize, big_endian: bool) -> u16 {
    let bytes = [data[position], data[position + 1]];
    if big_endian {
        u16::from_be_bytes(bytes)
    } else {
        u16::from_le_bytes(bytes)
    }
}

fn u32_at(data: &[u8], position: usize, big_endian: bool) -> u32 {
    let bytes = [data[position], data[position + 1], data[position + 2], data[position + 3]];
    if big_endian {
        u32::from_be_bytes(bytes)
    } else {
        u32::from_le_bytes(bytes)
    }
}

/// Reads until the buffer is full or the stream ends, and returns how many bytes were read
fn read_full(stream: &mut dyn Read, buffer: &mut [u8]) -> io::Result<usize> {
    let mut done = 0;
    while done < buffer.len() {
        match stream.read(&mut buffer[done..]) {
            Ok(0) => break,
            Ok(count) => done += count,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(done)
}

impl Reader {
    pub fn open(path: &Path) -> io::Result<Reader> {
        let mut file = BufReader::with_capacity(1 << 20, File::open(path)?);
        let compressed = file.fill_buf()?.starts_with(&[0x1f, 0x8b]);
        let stream: Box<dyn Read> = if compressed { Box::new(MultiGzDecoder::new(file)) } else { Box::new(file) };
        Reader::new(stream)
    }

    pub fn new(mut stream: Box<dyn Read>) -> io::Result<Reader> {
        let mut magic = [0; 4];
        if read_full(&mut *stream, &mut magic)? < 4 {
            return Err(bad("Not a supported capture file"));
        }
        let format = match magic {
            [0x0a, 0x0d, 0x0d, 0x0a] => {
                let mut reader = Reader {
                    stream,
                    format: Format::Pcapng { big_endian: false, interfaces: Vec::new() },
                    buffer: Vec::new(),
                };
                reader.section_header()?;
                return Ok(reader);
            }
            [0xa1, 0xb2, 0xc3, 0xd4] => (true, false),
            [0xd4, 0xc3, 0xb2, 0xa1] => (false, false),
            [0xa1, 0xb2, 0x3c, 0x4d] => (true, true),
            [0x4d, 0x3c, 0xb2, 0xa1] => (false, true),
            _ => return Err(bad("Not a supported capture file")),
        };
        let mut header = [0; 20];
        if read_full(&mut *stream, &mut header)? < 20 {
            return Err(bad("The capture file ends inside its header"));
        }
        let (big_endian, nanoseconds) = format;
        // The upper bits of the link type can hold other details
        let link_type = u32_at(&header, 16, big_endian) & 0xffff;
        Ok(Reader { stream, format: Format::Pcap { big_endian, nanoseconds, link_type }, buffer: Vec::new() })
    }

    /// Reads the rest of a pcapng section header, after its block type
    fn section_header(&mut self) -> io::Result<()> {
        let mut start = [0; 8];
        if read_full(&mut *self.stream, &mut start)? < 8 {
            return Err(bad("The capture file ends inside its header"));
        }
        let big_endian = match start[4..8] {
            [0x1a, 0x2b, 0x3c, 0x4d] => true,
            [0x4d, 0x3c, 0x2b, 0x1a] => false,
            _ => return Err(bad("Not a supported capture file")),
        };
        let size = u32_at(&start, 0, big_endian) as usize;
        if !(28..=MAX_BLOCK).contains(&size) {
            return Err(bad("The capture file has a damaged header"));
        }
        self.buffer.resize(size - 12, 0);
        if read_full(&mut *self.stream, &mut self.buffer)? < size - 12 {
            return Err(bad("The capture file ends inside its header"));
        }
        self.format = Format::Pcapng { big_endian, interfaces: Vec::new() }; // each section has its own interfaces
        Ok(())
    }

    /// Returns the next packet, or None at the end of the file. A file that ends inside a packet
    /// ends there, as a capture that was interrupted does.
    pub fn next(&mut self) -> io::Result<Option<Record<'_>>> {
        match self.format {
            Format::Pcap { big_endian, nanoseconds, link_type } => {
                let mut header = [0; 16];
                if read_full(&mut *self.stream, &mut header)? < 16 {
                    return Ok(None);
                }
                let seconds = u64::from(u32_at(&header, 0, big_endian));
                let fraction = u64::from(u32_at(&header, 4, big_endian));
                let saved = u32_at(&header, 8, big_endian) as usize;
                let wire_size = u64::from(u32_at(&header, 12, big_endian));
                if saved > MAX_BLOCK {
                    return Err(bad("The capture file has a damaged packet"));
                }
                self.buffer.resize(saved, 0);
                let size = read_full(&mut *self.stream, &mut self.buffer)?;
                let data = &self.buffer[..size];
                let time = seconds * 1_000_000_000 + if nanoseconds { fraction } else { fraction * 1000 };
                Ok(Some(Record {
                    link_type,
                    time,
                    wire_size: if wire_size == 0 { size as u64 } else { wire_size },
                    data,
                }))
            }
            Format::Pcapng { .. } => self.next_block(),
        }
    }

    fn next_block(&mut self) -> io::Result<Option<Record<'_>>> {
        loop {
            let Format::Pcapng { big_endian, .. } = self.format else { unreachable!() };
            let mut start = [0; 4];
            if read_full(&mut *self.stream, &mut start)? < 4 {
                return Ok(None);
            }
            if start == [0x0a, 0x0d, 0x0d, 0x0a] {
                if self.section_header().is_err() {
                    return Ok(None);
                }
                continue;
            }
            let kind = u32_at(&start, 0, big_endian);
            let mut size = [0; 4];
            if read_full(&mut *self.stream, &mut size)? < 4 {
                return Ok(None);
            }
            let size = u32_at(&size, 0, big_endian) as usize;
            if !(12..=MAX_BLOCK).contains(&size) {
                return Err(bad("The capture file has a damaged block"));
            }
            // The body, and the size once more
            self.buffer.resize(size - 8, 0);
            if read_full(&mut *self.stream, &mut self.buffer)? < size - 8 {
                return Ok(None);
            }
            let body = size - 12;
            let Format::Pcapng { interfaces, .. } = &mut self.format else { unreachable!() };
            match kind {
                1 if body >= 8 => {
                    let link_type = u32::from(u16_at(&self.buffer, 0, big_endian));
                    let (resolution, offset) = time_options(&self.buffer[8..body], big_endian);
                    interfaces.push(Interface { link_type, resolution, offset });
                }
                // Enhanced packet, and its predecessor with the same start
                2 | 6 if body >= 20 => {
                    let interface = if kind == 6 {
                        u32_at(&self.buffer, 0, big_endian) as usize
                    } else {
                        usize::from(u16_at(&self.buffer, 0, big_endian))
                    };
                    let units = u64::from(u32_at(&self.buffer, 4, big_endian)) << 32
                        | u64::from(u32_at(&self.buffer, 8, big_endian));
                    let saved = (u32_at(&self.buffer, 12, big_endian) as usize).min(body - 20);
                    let wire_size = u64::from(u32_at(&self.buffer, 16, big_endian));
                    let Some(interface) = interfaces.get(interface) else {
                        continue;
                    };
                    let time = i128::from(units) * 1_000_000_000 / i128::from(interface.resolution)
                        + i128::from(interface.offset) * 1_000_000_000;
                    let time = u64::try_from(time.max(0)).unwrap_or(u64::MAX);
                    let link_type = interface.link_type;
                    let data = &self.buffer[20..20 + saved];
                    return Ok(Some(Record {
                        link_type,
                        time,
                        wire_size: if wire_size == 0 { saved as u64 } else { wire_size },
                        data,
                    }));
                }
                // Simple packet: of the first interface, without a time
                3 if body >= 4 => {
                    let wire_size = u64::from(u32_at(&self.buffer, 0, big_endian));
                    let Some(interface) = interfaces.first() else { continue };
                    let saved = (wire_size as usize).min(body - 4);
                    let link_type = interface.link_type;
                    return Ok(Some(Record { link_type, time: 0, wire_size, data: &self.buffer[4..4 + saved] }));
                }
                _ => {}
            }
        }
    }
}

/// Returns the timestamp units per second and the seconds to add to each timestamp, from the options of an
/// interface block. Microseconds and nothing to add if not given.
fn time_options(mut options: &[u8], big_endian: bool) -> (u64, i64) {
    let (mut resolution, mut offset) = (1_000_000, 0);
    while options.len() >= 4 {
        let code = u16_at(options, 0, big_endian);
        let size = usize::from(u16_at(options, 2, big_endian));
        if code == 0 || 4 + size > options.len() {
            break;
        }
        if code == 9 && size >= 1 {
            let value = options[4];
            let units = if value & 0x80 != 0 {
                1u64.checked_shl(u32::from(value & 0x7f))
            } else {
                10u64.checked_pow(u32::from(value))
            };
            resolution = units.filter(|&units| units > 0).unwrap_or(1_000_000);
        } else if code == 14 && size == 8 {
            let bytes: [u8; 8] = options[4..12].try_into().unwrap();
            offset = if big_endian { i64::from_be_bytes(bytes) } else { i64::from_le_bytes(bytes) };
        }
        options = options.get((4 + size + 3) & !3..).unwrap_or_default();
    }
    (resolution, offset)
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use std::io::Cursor;

    /// A pcap file with these packets, one second apart from the given time
    pub fn pcap(packets: &[Vec<u8>], seconds: u32) -> Vec<u8> {
        let mut file = vec![0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0];
        for (index, packet) in packets.iter().enumerate() {
            file.extend((seconds + index as u32).to_le_bytes());
            file.extend(250_000u32.to_le_bytes());
            file.extend((packet.len() as u32).to_le_bytes());
            file.extend((packet.len() as u32).to_le_bytes());
            file.extend(packet);
        }
        file
    }

    fn block(kind: u32, body: &[u8]) -> Vec<u8> {
        let size = (body.len() as u32 + 12 + 3) & !3;
        let mut block = kind.to_le_bytes().to_vec();
        block.extend(size.to_le_bytes());
        block.extend(body);
        block.resize(size as usize - 4, 0);
        block.extend(size.to_le_bytes());
        block
    }

    pub fn pcapng(packets: &[Vec<u8>]) -> Vec<u8> {
        let mut file =
            block(0x0a0d0d0a, &[0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        // Ethernet, with a resolution of nanoseconds
        file.extend(block(1, &[1, 0, 0, 0, 0, 0, 0, 0, 9, 0, 1, 0, 9, 0, 0, 0, 0, 0, 0, 0]));
        file.extend(block(5, &[0; 12])); // statistics, which are skipped
        for (index, packet) in packets.iter().enumerate() {
            let time = 1_700_000_000_500_000_000u64 + index as u64;
            let mut body = 0u32.to_le_bytes().to_vec();
            body.extend(((time >> 32) as u32).to_le_bytes());
            body.extend((time as u32).to_le_bytes());
            body.extend((packet.len() as u32).to_le_bytes());
            body.extend((packet.len() as u32 + 100).to_le_bytes());
            body.extend(packet);
            file.extend(block(6, &body));
        }
        file
    }

    /// Link type, time, size on the network and data
    type Saved = (u32, u64, u64, Vec<u8>);

    fn read_all(file: Vec<u8>) -> io::Result<Vec<Saved>> {
        let mut reader = Reader::new(Box::new(Cursor::new(file)))?;
        let mut records = Vec::new();
        while let Some(record) = reader.next()? {
            records.push((record.link_type, record.time, record.wire_size, record.data.to_vec()));
        }
        Ok(records)
    }

    #[test]
    fn reads_pcap_files() {
        let records = read_all(pcap(&[vec![1, 2, 3], vec![4]], 1_700_000_000)).unwrap();
        assert_eq!(
            records,
            [(1, 1_700_000_000_250_000_000, 3, vec![1, 2, 3]), (1, 1_700_000_001_250_000_000, 1, vec![4])]
        );
    }

    #[test]
    fn reads_big_endian_and_nanosecond_pcap_files() {
        let mut file = vec![0xa1, 0xb2, 0x3c, 0x4d, 0, 2, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 113];
        file.extend([0, 0, 0, 5, 0, 0, 0, 7, 0, 0, 0, 2, 0, 0, 0, 9, 8, 9]);
        assert_eq!(read_all(file).unwrap(), [(113, 5_000_000_007, 9, vec![8, 9])]);
    }

    #[test]
    fn reads_pcapng_files() {
        let records = read_all(pcapng(&[vec![1, 2, 3], vec![4, 5, 6, 7]])).unwrap();
        assert_eq!(
            records,
            [(1, 1_700_000_000_500_000_000, 103, vec![1, 2, 3]), (1, 1_700_000_000_500_000_001, 104, vec![4, 5, 6, 7])]
        );
    }

    #[test]
    fn pcapng_time_options_are_used() {
        // Milliseconds, and an hour to add
        let mut options = vec![9, 0, 1, 0, 3, 0, 0, 0, 14, 0, 8, 0];
        options.extend(3600i64.to_le_bytes());
        assert_eq!(time_options(&options, false), (1000, 3600));
        assert_eq!(time_options(&[0, 9, 0, 1, 0x8a, 0, 0, 0], true), (1024, 0));
        assert_eq!(time_options(&[], false), (1_000_000, 0));
        assert_eq!(time_options(&[9, 0, 1, 0, 200, 0, 0, 0], false), (1_000_000, 0)); // more than fits
        let mut file =
            block(0x0a0d0d0a, &[0x4d, 0x3c, 0x2b, 0x1a, 1, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]);
        let mut interface = vec![1, 0, 0, 0, 0, 0, 0, 0];
        interface.extend(options);
        file.extend(block(1, &interface));
        file.extend(block(6, &[0, 0, 0, 0, 0, 0, 0, 0, 0xdc, 5, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 7]));
        // 1500 milliseconds, and the hour
        assert_eq!(read_all(file).unwrap(), [(1, 3_601_500_000_000, 1, vec![7])]);
    }

    #[test]
    fn cut_short_files_show_the_complete_packets() {
        for file in [pcap(&[vec![1, 2, 3], vec![4, 5, 6]], 5), pcapng(&[vec![1, 2, 3], vec![4, 5, 6]])] {
            let records = read_all(file[..file.len() - 5].to_vec()).unwrap();
            assert_eq!(records[0].3, [1, 2, 3]);
        }
        // Whatever is left of a file, reading it ends
        let file = pcapng(&[vec![1, 2, 3]]);
        for size in 0..file.len() {
            let _ = read_all(file[..size].to_vec());
        }
    }

    #[test]
    fn other_files_are_refused() {
        assert!(read_all(b"this is not a capture".to_vec()).is_err());
        assert!(read_all(Vec::new()).is_err());
    }

    #[test]
    fn reads_compressed_files() {
        use flate2::{write::GzEncoder, Compression};
        use std::io::Write;
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("small.pcap");
        let mut encoder = GzEncoder::new(File::create(&path).unwrap(), Compression::default());
        encoder.write_all(&pcap(&[vec![1, 2, 3]], 5)).unwrap();
        encoder.finish().unwrap();
        let mut reader = Reader::open(&path).unwrap();
        assert_eq!(reader.next().unwrap().unwrap().data, [1, 2, 3]);
        assert!(reader.next().unwrap().is_none());
    }
}
