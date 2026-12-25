//! Captures live traffic with libpcap, or Npcap on Windows, which is loaded when it is needed. So the program
//! also starts on computers without it, where it can still read pcap files. Without it, Linux and Windows
//! capture with what they have built in, see sockets.rs.

use std::ffi::{c_char, c_int, c_long, c_uint, c_void, CStr, CString};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{SystemTime, UNIX_EPOCH};

use libloading::Library;

use crate::sockets;
use crate::traffic::Traffic;

const ERROR_BUFFER: usize = 256; // PCAP_ERRBUF_SIZE
const SNAPSHOT: c_int = 65535; // whole packets
const READ_TIMEOUT: c_int = 100; // milliseconds, after which a stop is noticed
const PERMISSION_DENIED: c_int = -8; // PCAP_ERROR_PERM_DENIED
const NO_SUCH_DEVICE: c_int = -5; // PCAP_ERROR_NO_SUCH_DEVICE
const NETMASK_UNKNOWN: u32 = 0xffff_ffff;

#[repr(C)]
struct Device {
    next: *mut Device,
    name: *const c_char,
    description: *const c_char,
    addresses: *mut c_void,
    flags: c_uint,
}

#[repr(C)]
struct Time {
    seconds: c_long,
    #[cfg(target_os = "macos")]
    microseconds: i32,
    #[cfg(not(target_os = "macos"))]
    microseconds: c_long,
}

#[repr(C)]
struct PacketHeader {
    time: Time,
    saved_size: u32,
    wire_size: u32,
}

#[repr(C)]
struct Filter {
    size: c_uint,
    instructions: *mut c_void,
}

/// The functions of libpcap that are used. See https://www.tcpdump.org/manpages/pcap.3pcap.html
struct Pcap {
    findalldevs: unsafe extern "C" fn(*mut *mut Device, *mut c_char) -> c_int,
    freealldevs: unsafe extern "C" fn(*mut Device),
    create: unsafe extern "C" fn(*const c_char, *mut c_char) -> *mut c_void,
    set_snaplen: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    set_promisc: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    set_timeout: unsafe extern "C" fn(*mut c_void, c_int) -> c_int,
    set_immediate_mode: Option<unsafe extern "C" fn(*mut c_void, c_int) -> c_int>,
    activate: unsafe extern "C" fn(*mut c_void) -> c_int,
    datalink: unsafe extern "C" fn(*mut c_void) -> c_int,
    compile: unsafe extern "C" fn(*mut c_void, *mut Filter, *const c_char, c_int, u32) -> c_int,
    setfilter: unsafe extern "C" fn(*mut c_void, *mut Filter) -> c_int,
    freecode: unsafe extern "C" fn(*mut Filter),
    next_ex: unsafe extern "C" fn(*mut c_void, *mut *mut PacketHeader, *mut *const u8) -> c_int,
    geterr: unsafe extern "C" fn(*mut c_void) -> *const c_char,
    statustostr: unsafe extern "C" fn(c_int) -> *const c_char,
    setnonblock: Option<unsafe extern "C" fn(*mut c_void, c_int, *mut c_char) -> c_int>,
    get_selectable_fd: Option<unsafe extern "C" fn(*mut c_void) -> c_int>,
    close: unsafe extern "C" fn(*mut c_void),
}

/// Why a capture could not start, or stopped
#[derive(Debug, PartialEq)]
pub enum CaptureError {
    /// libpcap or Npcap is not installed
    NoLibrary,
    UnknownInterface,
    /// The capture filter cannot be used. The text says why.
    BadFilter(String),
    /// Capture filters are compiled by libpcap, which is not there
    FilterNeedsLibrary,
    /// Capturing needs more rights
    NoPermission(String),
    Other(String),
}

fn load_library() -> Option<Library> {
    #[cfg(windows)]
    {
        // Npcap is in its own folder, which is not searched by default. Its second file is found beside it.
        let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
        let npcap = std::path::Path::new(&root).join("System32").join("Npcap").join("wpcap.dll");
        const SEARCH_BESIDE_THE_FILE: u32 = 0x8; // LOAD_WITH_ALTERED_SEARCH_PATH
                                                 // SAFETY: loading Npcap runs its start-up code, which only prepares the library
        if let Ok(library) = unsafe { libloading::os::windows::Library::load_with_flags(npcap, SEARCH_BESIDE_THE_FILE) }
        {
            return Some(library.into());
        }
    }
    let names: &[&str] = if cfg!(windows) {
        &["wpcap.dll"]
    } else if cfg!(target_os = "macos") {
        &["libpcap.A.dylib", "libpcap.dylib"]
    } else {
        &["libpcap.so.1", "libpcap.so.0.8", "libpcap.so"]
    };
    // SAFETY: as above, for libpcap
    names.iter().find_map(|name| unsafe { Library::new(name) }.ok())
}

/// The name of a setting that makes the capture use what the system has built in, also where libpcap is installed
pub const CAPTURE_SETTING: &str = "PCAP_ANALYZER_CAPTURE";

/// Whether captures use what the system has built in: libpcap is not there, or the setting asks for it
pub fn built_in() -> bool {
    let asked = std::env::var(CAPTURE_SETTING).is_ok_and(|value| value.eq_ignore_ascii_case("built-in"));
    sockets::AVAILABLE && (asked || pcap().is_err())
}

fn pcap() -> Result<&'static Pcap, CaptureError> {
    static PCAP: std::sync::OnceLock<Option<Pcap>> = std::sync::OnceLock::new();
    PCAP.get_or_init(|| {
        // Kept loaded until the program ends, since the functions are used until then
        let library: &'static Library = Box::leak(Box::new(load_library()?));
        // SAFETY: the types are those of the functions with these names in pcap.h
        unsafe {
            Some(Pcap {
                findalldevs: *library.get(b"pcap_findalldevs\0").ok()?,
                freealldevs: *library.get(b"pcap_freealldevs\0").ok()?,
                create: *library.get(b"pcap_create\0").ok()?,
                set_snaplen: *library.get(b"pcap_set_snaplen\0").ok()?,
                set_promisc: *library.get(b"pcap_set_promisc\0").ok()?,
                set_timeout: *library.get(b"pcap_set_timeout\0").ok()?,
                set_immediate_mode: library.get(b"pcap_set_immediate_mode\0").ok().map(|function| *function),
                activate: *library.get(b"pcap_activate\0").ok()?,
                datalink: *library.get(b"pcap_datalink\0").ok()?,
                compile: *library.get(b"pcap_compile\0").ok()?,
                setfilter: *library.get(b"pcap_setfilter\0").ok()?,
                freecode: *library.get(b"pcap_freecode\0").ok()?,
                next_ex: *library.get(b"pcap_next_ex\0").ok()?,
                geterr: *library.get(b"pcap_geterr\0").ok()?,
                statustostr: *library.get(b"pcap_statustostr\0").ok()?,
                setnonblock: library.get(b"pcap_setnonblock\0").ok().map(|function| *function),
                get_selectable_fd: library.get(b"pcap_get_selectable_fd\0").ok().map(|function| *function),
                close: *library.get(b"pcap_close\0").ok()?,
            })
        }
    })
    .as_ref()
    .ok_or(CaptureError::NoLibrary)
}

/// Returns text that libpcap owns
///
/// # Safety
/// The pointer must be null or lead to text that ends with a 0 byte.
unsafe fn text(pointer: *const c_char) -> String {
    if pointer.is_null() {
        String::new()
    } else {
        CStr::from_ptr(pointer).to_string_lossy().into_owned()
    }
}

/// Returns the name and description of each interface that can be captured from
pub fn interfaces() -> Result<Vec<(String, String)>, CaptureError> {
    if built_in() {
        return sockets::interfaces();
    }
    let pcap = pcap()?;
    let mut first = std::ptr::null_mut();
    let mut problem = [0 as c_char; ERROR_BUFFER];
    // SAFETY: both pointers lead to memory of the sizes that libpcap expects, and the list is read before
    // it is freed
    unsafe {
        if (pcap.findalldevs)(&mut first, problem.as_mut_ptr()) != 0 {
            return Err(CaptureError::Other(text(problem.as_ptr())));
        }
        let mut found = Vec::new();
        let mut device = first;
        while !device.is_null() {
            found.push((text((*device).name), text((*device).description)));
            device = (*device).next;
        }
        (pcap.freealldevs)(first);
        Ok(found)
    }
}

/// An open capture, or one that is only used to check a filter
struct Handle {
    pcap: &'static Pcap,
    pointer: *mut c_void,
}

// SAFETY: libpcap allows a handle to be used from another thread, as long as it is one thread at a time
unsafe impl Send for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: the pointer came from libpcap and is not used after this
        unsafe { (self.pcap.close)(self.pointer) }
    }
}

impl Handle {
    /// Makes reads return at once, and returns what to wait on for the next packet. A read of libpcap does not
    /// always end by itself while an interface is silent, and then a stop would not be noticed.
    #[cfg(unix)]
    fn wait_handle(&self) -> Option<c_int> {
        let (setnonblock, get_selectable_fd) = (self.pcap.setnonblock?, self.pcap.get_selectable_fd?);
        let mut problem = [0 as c_char; ERROR_BUFFER];
        // SAFETY: the handle is active and the buffer has the size that libpcap expects
        unsafe {
            let descriptor = get_selectable_fd(self.pointer);
            (descriptor >= 0 && setnonblock(self.pointer, 1, problem.as_mut_ptr()) == 0).then_some(descriptor)
        }
    }

    /// On Windows the reads of Npcap end after the timeout
    #[cfg(not(unix))]
    fn wait_handle(&self) -> Option<c_int> {
        let _ = (self.pcap.setnonblock, self.pcap.get_selectable_fd);
        None
    }

    fn problem(&self) -> String {
        // SAFETY: the handle is open, and libpcap returns text that ends with a 0 byte
        unsafe { text((self.pcap.geterr)(self.pointer)) }
    }

    /// Checks the filter for the link type of the interface, and uses it
    fn filter(&self, expression: &str) -> Result<(), CaptureError> {
        let Ok(expression) = CString::new(expression) else {
            return Err(CaptureError::BadFilter("it contains a 0 byte".into()));
        };
        let mut filter = Filter { size: 0, instructions: std::ptr::null_mut() };
        // SAFETY: the handle is open, the expression ends with a 0 byte, and the filter is freed after use
        unsafe {
            if (self.pcap.compile)(self.pointer, &mut filter, expression.as_ptr(), 1, NETMASK_UNKNOWN) != 0 {
                return Err(CaptureError::BadFilter(self.problem()));
            }
            let result = (self.pcap.setfilter)(self.pointer, &mut filter);
            (self.pcap.freecode)(&mut filter);
            if result != 0 {
                return Err(CaptureError::BadFilter(self.problem()));
            }
        }
        Ok(())
    }
}

/// Waits a short time for a packet, where reads do not wait by themselves
fn wait_for_packet(wait_handle: Option<c_int>) {
    #[cfg(unix)]
    if let Some(descriptor) = wait_handle {
        let mut waiting = libc::pollfd { fd: descriptor, events: libc::POLLIN, revents: 0 };
        // SAFETY: one entry is passed, as the count says
        unsafe { libc::poll(&mut waiting, 1, READ_TIMEOUT) };
    }
    #[cfg(not(unix))]
    let _ = wait_handle;
}

/// A capture that runs in the background
pub struct Capture {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<Result<(), CaptureError>>>,
}

/// Starts capturing in the background, until stopped or count matching packets were seen
pub fn start(
    interface: &str,
    traffic: Arc<Mutex<Traffic>>,
    count: Option<u64>,
    filter: Option<&str>,
) -> Result<Capture, CaptureError> {
    if built_in() {
        return start_built_in(interface, traffic, count, filter);
    }
    let pcap = pcap()?;
    // The name, or on Windows also the description, since the names there are long numbers
    let known = interfaces()?;
    let name = known
        .iter()
        .find(|(name, _)| name == interface)
        .or_else(|| {
            known.iter().find(|(_, description)| !description.is_empty() && description.eq_ignore_ascii_case(interface))
        })
        .map(|(name, _)| name.clone())
        .ok_or(CaptureError::UnknownInterface)?;
    let device = CString::new(name).map_err(|_| CaptureError::UnknownInterface)?;
    let mut problem = [0 as c_char; ERROR_BUFFER];
    // SAFETY: the name ends with a 0 byte and the buffer has the size that libpcap expects
    let pointer = unsafe { (pcap.create)(device.as_ptr(), problem.as_mut_ptr()) };
    if pointer.is_null() {
        // SAFETY: libpcap wrote text that ends with a 0 byte
        return Err(CaptureError::Other(unsafe { text(problem.as_ptr()) }));
    }
    let handle = Handle { pcap, pointer };
    // SAFETY: the handle is open and not yet active, which is when these may be set
    let status = unsafe {
        (pcap.set_snaplen)(pointer, SNAPSHOT);
        (pcap.set_promisc)(pointer, 1);
        (pcap.set_timeout)(pointer, READ_TIMEOUT);
        if let Some(set_immediate_mode) = pcap.set_immediate_mode {
            set_immediate_mode(pointer, 1); // each packet is passed on when it arrives
        }
        (pcap.activate)(pointer)
    };
    if status < 0 {
        let detail = handle.problem();
        // SAFETY: libpcap returns text for every status
        let mut message = unsafe { text((pcap.statustostr)(status)) };
        if !detail.is_empty() && detail != message {
            message = format!("{message} ({detail})");
        }
        return Err(match status {
            PERMISSION_DENIED => CaptureError::NoPermission(message),
            NO_SUCH_DEVICE => CaptureError::UnknownInterface,
            _ => CaptureError::Other(message),
        });
    }
    // Checked on the open interface, since some filters are only valid for its kind of network, and before
    // any packet is read, so that a mistake is reported at once
    if let Some(filter) = filter {
        handle.filter(filter)?;
    }
    // SAFETY: the handle is active
    let link_type = unsafe { (pcap.datalink)(pointer) } as u32;
    let wait_handle = handle.wait_handle();

    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let thread = std::thread::spawn(move || {
        let handle = handle;
        let mut seen = 0;
        while !stopped.load(Ordering::SeqCst) && count.is_none_or(|count| seen < count) {
            let mut header = std::ptr::null_mut();
            let mut data = std::ptr::null();
            // SAFETY: the handle is active and only used by this thread. After a result of 1, the pointers lead
            // to the header and to as many bytes as it says were saved, until the next call.
            let packet = unsafe {
                match (handle.pcap.next_ex)(handle.pointer, &mut header, &mut data) {
                    1 if !header.is_null() && !data.is_null() => {
                        let header = &*header;
                        Some((header, std::slice::from_raw_parts(data, header.saved_size as usize)))
                    }
                    0 | 1 => {
                        wait_for_packet(wait_handle);
                        None // nothing arrived in time
                    }
                    -2 => return Ok(()),
                    _ => return Err(CaptureError::Other(handle.problem())),
                }
            };
            if let Some((header, data)) = packet {
                // The clock of this computer, where the capture has none of its own
                let mut time = header.time.seconds as u64 * 1_000_000_000 + header.time.microseconds as u64 * 1000;
                if header.time.seconds <= 0 {
                    time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_nanos() as u64);
                }
                let wire_size = u64::from(if header.wire_size == 0 { header.saved_size } else { header.wire_size });
                let mut traffic = traffic.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                traffic.add(link_type, data, wire_size, time);
                seen += 1;
            }
        }
        Ok(())
    });
    Ok(Capture { stop, thread: Some(thread) })
}

/// Captures with what the system has built in
fn start_built_in(
    interface: &str,
    traffic: Arc<Mutex<Traffic>>,
    count: Option<u64>,
    filter: Option<&str>,
) -> Result<Capture, CaptureError> {
    if filter.is_some() {
        return Err(CaptureError::FilterNeedsLibrary);
    }
    let mut source = sockets::open(interface)?;
    let link_type = source.link_type;
    let stop = Arc::new(AtomicBool::new(false));
    let stopped = stop.clone();
    let thread = std::thread::spawn(move || {
        let mut seen = 0;
        while !stopped.load(Ordering::SeqCst) && count.is_none_or(|count| seen < count) {
            if let Some((data, wire_size)) = source.next()? {
                let time = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |time| time.as_nanos() as u64);
                let mut traffic = traffic.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
                traffic.add(link_type, data, wire_size, time);
                seen += 1;
            }
        }
        Ok(())
    });
    Ok(Capture { stop, thread: Some(thread) })
}

impl Capture {
    /// Whether the capture is still running
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|thread| !thread.is_finished())
    }

    /// Stops the capture and returns why it ended by itself, if it did
    pub fn stop(&mut self) -> Result<(), CaptureError> {
        self.stop.store(true, Ordering::SeqCst);
        match self.thread.take() {
            Some(thread) => {
                thread.join().unwrap_or_else(|_| Err(CaptureError::Other("the capture failed unexpectedly".into())))
            }
            None => Ok(()),
        }
    }
}
