//! Captures live traffic with what the operating system has built in, for computers without libpcap or Npcap:
//! a packet socket on Linux, and raw sockets on Windows. Capture filters are not available this way.
//!
//! A Linux packet socket passes on whole frames in both directions, as libpcap does. Windows raw sockets pass
//! on IP packets only, without the Ethernet header, and Windows decides which packets they get to see.

use crate::live::CaptureError;

/// How long a read waits, in milliseconds, after which a stop is noticed
const READ_TIMEOUT: u32 = 100;

/// An interface that packets are read from
pub struct Source {
    /// The link type of the packets, as in a pcap file
    pub link_type: u32,
    system: system::Source,
    buffer: Vec<u8>,
}

impl Source {
    /// Waits a short time for a packet. Returns its bytes and its size on the network, or None if none arrived.
    pub fn next(&mut self) -> Result<Option<(&[u8], u64)>, CaptureError> {
        match self.system.read(&mut self.buffer)? {
            Some((saved, size)) => Ok(Some((&self.buffer[..saved], size))),
            None => Ok(None),
        }
    }
}

/// Returns the name and description of each interface that can be captured from
pub fn interfaces() -> Result<Vec<(String, String)>, CaptureError> {
    system::interfaces()
}

/// Opens the interface for reading
pub fn open(interface: &str) -> Result<Source, CaptureError> {
    let (system, link_type) = system::open(interface)?;
    Ok(Source { link_type, system, buffer: vec![0; 262_144] })
}

/// Whether this build can capture without libpcap
pub const AVAILABLE: bool = cfg!(any(target_os = "linux", windows));

#[cfg(target_os = "linux")]
mod system {
    use std::ffi::CString;
    use std::io::Error;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};

    use super::{CaptureError, READ_TIMEOUT};
    use crate::packet::{LINK_ETHERNET, LINK_RAW};

    const KIND_ETHERNET: u32 = 1; // ARPHRD_ETHER
    const KIND_LOOPBACK: u32 = 772; // ARPHRD_LOOPBACK
    const KIND_NONE: u32 = 65534; // ARPHRD_NONE, for example a VPN interface: IP packets without a header
    const UP: u32 = 1; // IFF_UP

    pub struct Source {
        socket: OwnedFd,
        loopback: bool,
    }

    /// Asks Linux for the kind and the flags of an interface. The answers are those of the network that the
    /// program runs in, which the files under /sys are not always.
    fn details(name: &CString) -> Option<(u32, u32)> {
        let bytes = name.as_bytes_with_nul();
        // SAFETY: the request holds the name with its 0 byte, and Linux fills in the part that was asked for
        unsafe {
            let mut request: libc::ifreq = std::mem::zeroed();
            if bytes.len() > request.ifr_name.len() {
                return None;
            }
            for (to, from) in request.ifr_name.iter_mut().zip(bytes) {
                *to = *from as libc::c_char;
            }
            let socket = libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0);
            if socket < 0 {
                return None;
            }
            let socket = OwnedFd::from_raw_fd(socket);
            if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFHWADDR as _, &raw mut request) != 0 {
                return None;
            }
            let kind = u32::from(request.ifr_ifru.ifru_hwaddr.sa_family);
            if libc::ioctl(socket.as_raw_fd(), libc::SIOCGIFFLAGS as _, &raw mut request) != 0 {
                return None;
            }
            Some((kind, request.ifr_ifru.ifru_flags as u16 as u32))
        }
    }

    pub fn interfaces() -> Result<Vec<(String, String)>, CaptureError> {
        let mut found = Vec::new();
        // SAFETY: the list ends with an entry without a name, and is read before it is freed
        unsafe {
            let list = libc::if_nameindex();
            if list.is_null() {
                return Err(CaptureError::Other(Error::last_os_error().to_string()));
            }
            let mut entry = list;
            while !(*entry).if_name.is_null() {
                let name = std::ffi::CStr::from_ptr((*entry).if_name).to_owned();
                let loopback = details(&name).is_some_and(|(kind, _)| kind == KIND_LOOPBACK);
                found.push((loopback, name.to_string_lossy().into_owned()));
                entry = entry.add(1);
            }
            libc::if_freenameindex(list);
        }
        found.sort(); // loopback last, as libpcap lists it
        Ok(found.into_iter().map(|(_, name)| (name, String::new())).collect())
    }

    fn failed(action: &str) -> CaptureError {
        let error = Error::last_os_error();
        let message = format!("{action}: {error}");
        match error.raw_os_error() {
            Some(libc::EPERM | libc::EACCES) => CaptureError::NoPermission(message),
            _ => CaptureError::Other(message),
        }
    }

    pub fn open(interface: &str) -> Result<(Source, u32), CaptureError> {
        let name = CString::new(interface).map_err(|_| CaptureError::UnknownInterface)?;
        let Some((kind, flags)) = details(&name) else {
            return Err(CaptureError::UnknownInterface);
        };
        let link_type = match kind {
            KIND_ETHERNET | KIND_LOOPBACK => LINK_ETHERNET,
            KIND_NONE => LINK_RAW,
            _ => return Err(CaptureError::Other("this kind of interface can only be read with libpcap".into())),
        };
        // SAFETY: the name ends with a 0 byte
        let index = unsafe { libc::if_nametoindex(name.as_ptr()) };
        if index == 0 {
            return Err(CaptureError::UnknownInterface);
        }
        // Without a protocol, so that nothing arrives from other interfaces before the socket is bound to this one
        // SAFETY: a plain system call. The socket is owned from here on, so it is closed on every way out.
        let socket = unsafe {
            let socket = libc::socket(libc::AF_PACKET, libc::SOCK_RAW | libc::SOCK_CLOEXEC, 0);
            if socket < 0 {
                return Err(failed("Could not open a packet socket"));
            }
            OwnedFd::from_raw_fd(socket)
        };
        if flags & UP == 0 {
            return Err(CaptureError::Other("That device is not up".into()));
        }
        // SAFETY: the structures are of the kinds that these calls expect, and are passed with their sizes
        unsafe {
            let mut address: libc::sockaddr_ll = std::mem::zeroed();
            address.sll_family = libc::AF_PACKET as u16;
            address.sll_protocol = (libc::ETH_P_ALL as u16).to_be();
            address.sll_ifindex = index as i32;
            let size = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
            if libc::bind(socket.as_raw_fd(), (&raw const address).cast(), size) != 0 {
                return Err(failed("Could not read from the interface"));
            }
            // Also packets for other computers, as libpcap asks for. Not every interface can do that.
            let mut everything: libc::packet_mreq = std::mem::zeroed();
            everything.mr_ifindex = index as i32;
            everything.mr_type = libc::PACKET_MR_PROMISC as u16;
            let size = size_of::<libc::packet_mreq>() as libc::socklen_t;
            let option = libc::PACKET_ADD_MEMBERSHIP;
            libc::setsockopt(socket.as_raw_fd(), libc::SOL_PACKET, option, (&raw const everything).cast(), size);
            let wait = libc::timeval { tv_sec: 0, tv_usec: (READ_TIMEOUT * 1000) as libc::suseconds_t };
            let size = size_of::<libc::timeval>() as libc::socklen_t;
            if libc::setsockopt(socket.as_raw_fd(), libc::SOL_SOCKET, libc::SO_RCVTIMEO, (&raw const wait).cast(), size)
                != 0
            {
                return Err(failed("Could not set up the packet socket"));
            }
        }
        Ok((Source { socket, loopback: kind == KIND_LOOPBACK }, link_type))
    }

    impl Source {
        pub fn read(&mut self, buffer: &mut [u8]) -> Result<Option<(usize, u64)>, CaptureError> {
            // SAFETY: the buffer and the address are written within the sizes that are passed
            let (size, from) = unsafe {
                let mut from: libc::sockaddr_ll = std::mem::zeroed();
                let mut from_size = size_of::<libc::sockaddr_ll>() as libc::socklen_t;
                // With MSG_TRUNC the result is the size of the whole packet, also if it did not fit
                let size = libc::recvfrom(
                    self.socket.as_raw_fd(),
                    buffer.as_mut_ptr().cast(),
                    buffer.len(),
                    libc::MSG_TRUNC,
                    (&raw mut from).cast(),
                    &mut from_size,
                );
                (size, from)
            };
            if size < 0 {
                let error = Error::last_os_error();
                return match error.raw_os_error() {
                    Some(code) if code == libc::EAGAIN || code == libc::EWOULDBLOCK || code == libc::EINTR => Ok(None),
                    _ => Err(CaptureError::Other(error.to_string())),
                };
            }
            // What the loopback interface sends is also what it receives, so each packet would count twice
            if self.loopback && from.sll_pkttype == libc::PACKET_OUTGOING {
                return Ok(None);
            }
            Ok(Some(((size as usize).min(buffer.len()), size as u64)))
        }
    }
}

#[cfg(windows)]
mod system {
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

    use windows_sys::Win32::NetworkManagement::IpHelper::{
        GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER, GAA_FLAG_SKIP_MULTICAST,
        IP_ADAPTER_ADDRESSES_LH,
    };
    use windows_sys::Win32::NetworkManagement::Ndis::IfOperStatusUp;
    use windows_sys::Win32::Networking::WinSock::{
        bind, closesocket, recv, select, setsockopt, socket, WSAGetLastError, WSAIoctl, WSAStartup, AF_INET, AF_INET6,
        AF_UNSPEC, FD_SET, INVALID_SOCKET, IPPROTO_IP, IPPROTO_IPV6, SIO_RCVALL, SOCKET, SOCK_RAW, SOL_SOCKET,
        SO_RCVBUF, TIMEVAL, WSADATA, WSAEACCES, WSAEMSGSIZE,
    };

    use super::{CaptureError, READ_TIMEOUT};
    use crate::packet::LINK_RAW;

    const BUFFER_TOO_SMALL: u32 = 111; // ERROR_BUFFER_OVERFLOW
    const ALL_PACKETS: u32 = 1; // RCVALL_ON: also packets for other computers
    const OWN_PACKETS: u32 = 3; // RCVALL_IPLEVEL: for interfaces that cannot do the above
    const RECEIVE_BUFFER: i32 = 4 * 1024 * 1024;

    /// A network adapter that is in use, with its addresses as Windows stores them
    struct Adapter {
        id: String,
        name: String,
        description: String,
        addresses: Vec<(IpAddr, Vec<u8>)>,
    }

    /// One raw socket, closed when dropped
    struct Socket(SOCKET);

    impl Drop for Socket {
        fn drop(&mut self) {
            // SAFETY: the socket is open and not used after this
            unsafe { closesocket(self.0) };
        }
    }

    pub struct Source {
        sockets: Vec<(Socket, bool)>, // with whether it is for IPv6
        ready: Vec<usize>,
    }

    /// Returns text that Windows stores as 16-bit characters and ends with a 0
    ///
    /// # Safety
    /// The pointer must be null or lead to such text.
    unsafe fn wide_text(pointer: *const u16) -> String {
        if pointer.is_null() {
            return String::new();
        }
        let mut size = 0;
        while *pointer.add(size) != 0 {
            size += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(pointer, size))
    }

    /// Reads the IP address from an address as Windows stores it
    fn ip_address(address: &[u8]) -> Option<IpAddr> {
        match u16::from_ne_bytes([*address.first()?, *address.get(1)?]) {
            AF_INET => Some(Ipv4Addr::from(<[u8; 4]>::try_from(address.get(4..8)?).ok()?).into()),
            AF_INET6 => Some(Ipv6Addr::from(<[u8; 16]>::try_from(address.get(8..24)?).ok()?).into()),
            _ => None,
        }
    }

    fn adapters() -> Result<Vec<Adapter>, CaptureError> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 64 * 1024;
        let mut memory: Vec<u64> = Vec::new(); // of 64-bit numbers, so that it is aligned for the structures
        let mut listed = false;
        for _ in 0..4 {
            memory = vec![0; (size as usize).div_ceil(8)];
            // SAFETY: the memory has at least the size that is passed
            let status = unsafe {
                GetAdaptersAddresses(
                    u32::from(AF_UNSPEC),
                    flags,
                    std::ptr::null(),
                    memory.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            match status {
                0 => {
                    listed = true;
                    break;
                }
                BUFFER_TOO_SMALL => continue, // the needed size is now known
                code => {
                    return Err(CaptureError::Other(format!("Windows could not list the interfaces (error {code})")))
                }
            }
        }
        if !listed {
            return Err(CaptureError::Other("Windows could not list the interfaces".into()));
        }
        let mut found = Vec::new();
        let mut adapter: *const IP_ADAPTER_ADDRESSES_LH = memory.as_ptr().cast();
        // SAFETY: Windows filled the memory with a list of these structures, whose pointers lead into the same
        // memory, which lives until the end of this function
        unsafe {
            while !adapter.is_null() && (*adapter).Anonymous1.Anonymous.Length != 0 {
                let entry = &*adapter;
                let mut addresses = Vec::new();
                let mut unicast = entry.FirstUnicastAddress;
                while !unicast.is_null() {
                    let stored = (*unicast).Address;
                    if !stored.lpSockaddr.is_null() && stored.iSockaddrLength > 0 {
                        let bytes =
                            std::slice::from_raw_parts(stored.lpSockaddr.cast::<u8>(), stored.iSockaddrLength as usize);
                        if let Some(ip) = ip_address(bytes) {
                            addresses.push((ip, bytes.to_vec()));
                        }
                    }
                    unicast = (*unicast).Next;
                }
                if entry.OperStatus == IfOperStatusUp && !addresses.is_empty() {
                    let id = if entry.AdapterName.is_null() {
                        String::new()
                    } else {
                        std::ffi::CStr::from_ptr(entry.AdapterName.cast()).to_string_lossy().into_owned()
                    };
                    let (name, description) = (wide_text(entry.FriendlyName), wide_text(entry.Description));
                    found.push(Adapter { id, name, description, addresses });
                }
                adapter = entry.Next;
            }
        }
        Ok(found)
    }

    pub fn interfaces() -> Result<Vec<(String, String)>, CaptureError> {
        Ok(adapters()?.into_iter().map(|adapter| (adapter.name, adapter.description)).collect())
    }

    fn failed(action: &str) -> CaptureError {
        // SAFETY: only reads the error of the last socket call of this thread
        let code = unsafe { WSAGetLastError() };
        let message = format!("{action}: {}", std::io::Error::from_raw_os_error(code));
        if code == WSAEACCES {
            CaptureError::NoPermission(message)
        } else {
            CaptureError::Other(message)
        }
    }

    /// Opens a raw socket that gets the IP packets of the interface with this address
    fn open_socket(address: &[u8], ipv6: bool) -> Result<Socket, CaptureError> {
        let (family, protocol) = if ipv6 { (AF_INET6, IPPROTO_IPV6) } else { (AF_INET, IPPROTO_IP) };
        // SAFETY: the address and the options are passed with their sizes, and the socket is closed on every way out
        unsafe {
            let socket = socket(i32::from(family), SOCK_RAW, protocol);
            if socket == INVALID_SOCKET {
                return Err(failed("Could not open a raw socket"));
            }
            let socket = Socket(socket);
            let size = RECEIVE_BUFFER.to_ne_bytes();
            setsockopt(socket.0, SOL_SOCKET, SO_RCVBUF, size.as_ptr(), size.len() as i32); // fewer missed packets
            if bind(socket.0, address.as_ptr().cast(), address.len() as i32) != 0 {
                return Err(failed("Could not read from the interface"));
            }
            let mut result = -1;
            for mode in [ALL_PACKETS, OWN_PACKETS] {
                let mut returned = 0;
                result = WSAIoctl(
                    socket.0,
                    SIO_RCVALL,
                    (&raw const mode).cast(),
                    size_of::<u32>() as u32,
                    std::ptr::null_mut(),
                    0,
                    &mut returned,
                    std::ptr::null_mut(),
                    None,
                );
                if result == 0 {
                    break;
                }
            }
            if result != 0 {
                return Err(failed("Could not read all packets of the interface"));
            }
            Ok(socket)
        }
    }

    pub fn open(interface: &str) -> Result<(Source, u32), CaptureError> {
        // SAFETY: Windows fills in the structure. Starting the sockets more than once is allowed.
        unsafe {
            let mut details: WSADATA = std::mem::zeroed();
            WSAStartup(0x0202, &mut details);
        }
        // The name or the description, as Windows shows them, the name that Npcap uses, or an IP address
        let id = interface.strip_prefix("\\Device\\NPF_").unwrap_or(interface);
        let address: Option<IpAddr> = interface.parse().ok();
        let adapter = adapters()?
            .into_iter()
            .find(|adapter| {
                adapter.name.eq_ignore_ascii_case(interface)
                    || adapter.description.eq_ignore_ascii_case(interface)
                    || (!adapter.id.is_empty() && adapter.id.eq_ignore_ascii_case(id))
                    || address.is_some_and(|address| adapter.addresses.iter().any(|(ip, _)| *ip == address))
            })
            .ok_or(CaptureError::UnknownInterface)?;
        // One socket for IPv4 and one for IPv6. Each gets all packets of the interface, whichever of its
        // addresses it is bound to, so more of them would count every packet more than once.
        let mut sockets: Vec<(Socket, bool)> = Vec::new();
        let mut problem = None;
        for (ip, stored) in &adapter.addresses {
            if sockets.iter().any(|(_, ipv6)| *ipv6 == ip.is_ipv6()) {
                continue;
            }
            match open_socket(stored, ip.is_ipv6()) {
                Ok(socket) => sockets.push((socket, ip.is_ipv6())),
                Err(CaptureError::NoPermission(message)) => return Err(CaptureError::NoPermission(message)),
                Err(error) => problem = Some(error), // some addresses cannot be used, such as those of a tunnel
            }
        }
        if sockets.is_empty() {
            return Err(problem.unwrap_or(CaptureError::UnknownInterface));
        }
        Ok((Source { sockets, ready: Vec::new() }, LINK_RAW))
    }

    impl Source {
        pub fn read(&mut self, buffer: &mut [u8]) -> Result<Option<(usize, u64)>, CaptureError> {
            if self.ready.is_empty() {
                // SAFETY: the list holds no more sockets than fit, and all of them are open
                unsafe {
                    let mut waiting: FD_SET = std::mem::zeroed();
                    for (index, (socket, _)) in self.sockets.iter().enumerate() {
                        waiting.fd_array[index] = socket.0;
                    }
                    waiting.fd_count = self.sockets.len() as u32;
                    let wait = TIMEVAL { tv_sec: 0, tv_usec: (READ_TIMEOUT * 1000) as i32 };
                    if select(0, &mut waiting, std::ptr::null_mut(), std::ptr::null_mut(), &wait) < 0 {
                        return Err(failed("Could not wait for packets"));
                    }
                    // What is left in the list are the sockets with a packet
                    let with_packet = &waiting.fd_array[..waiting.fd_count as usize];
                    self.ready.extend(
                        (0..self.sockets.len()).filter(|&index| with_packet.contains(&self.sockets[index].0 .0)),
                    );
                }
            }
            let Some(index) = self.ready.pop() else {
                return Ok(None);
            };
            let (socket, ipv6) = &self.sockets[index];
            // SAFETY: the buffer is written within the size that is passed
            let size = unsafe { recv(socket.0, buffer.as_mut_ptr(), buffer.len().min(i32::MAX as usize) as i32, 0) };
            if size < 0 {
                // SAFETY: as in failed()
                if unsafe { WSAGetLastError() } == WSAEMSGSIZE {
                    return Ok(None); // larger than any IP packet
                }
                return Err(failed("Could not read a packet"));
            }
            let packet = &buffer[..size as usize];
            // Only whole packets are of use. An IPv6 packet says how much follows its first 40 bytes, or 0 where
            // the network card is left to split up a large packet.
            let whole = match packet.first().map(|first| first >> 4) {
                Some(4) => !ipv6,
                Some(6) => {
                    *ipv6
                        && packet.len() >= 40
                        && [packet.len() - 40, 0].contains(&usize::from(u16::from_be_bytes([packet[4], packet[5]])))
                }
                _ => false,
            };
            Ok(whole.then_some((size as usize, size as u64)))
        }
    }
}

#[cfg(not(any(target_os = "linux", windows)))]
mod system {
    use super::CaptureError;

    pub struct Source;

    pub fn interfaces() -> Result<Vec<(String, String)>, CaptureError> {
        Err(CaptureError::NoLibrary)
    }

    pub fn open(_interface: &str) -> Result<(Source, u32), CaptureError> {
        Err(CaptureError::NoLibrary)
    }

    impl Source {
        pub fn read(&mut self, _buffer: &mut [u8]) -> Result<Option<(usize, u64)>, CaptureError> {
            Err(CaptureError::NoLibrary)
        }
    }
}
