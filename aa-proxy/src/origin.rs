//! Connection-origin check for a governed launch's proxy (AAASM-6496).
//!
//! # What is checked
//!
//! A governed proxy holds the launch's grant, so the gateway binds every check it
//! sends to the launch's registered agent. That is *proxy* identity. Before this
//! module, nothing tied a request to the process that opened the connection, so any
//! same-user process that could reach the loopback port was served and attributed to
//! the launch.
//!
//! [`OriginVerifier::check`] closes that gap, at accept time, for one fact only:
//!
//! > a process of the launch's process tree, owned by the proxy's own user, holds the
//! > **client end** of this TCP connection.
//!
//! "The launch's process tree" is the set of live processes that descend from the
//! pid in `AA_PROXY_PARENT_PID` (the `aasm run` that spawned this proxy) through
//! their *current* parent links. The root is remembered with a start-time marker so a
//! pid that was recycled by an unrelated process is not accepted as the root, and a
//! descendant must not have started before its parent.
//!
//! The client end is found by direction, never by port alone: the proxy is itself a
//! child of the root and holds the *server* end of every accepted connection, so a
//! check that merely asked "does a tree process hold a socket on this port" would
//! pass for everyone. The matched socket has the connection's peer address as its
//! **local** endpoint and the proxy's address as its **foreign** one.
//!
//! Linux reads `/proc/net/tcp{,6}` for the socket inode and then looks for
//! `socket:[inode]` in the descriptors of tree processes. macOS asks `libproc` for
//! each tree process's socket descriptors (`PROC_PIDFDSOCKETINFO`) and compares the
//! 4-tuple. Any other platform refuses every governed connection.
//!
//! # What this does NOT establish
//!
//! It is membership of a process tree, not the identity of the caller. Residuals,
//! none of which this module can close:
//!
//! * **Code inside the tree.** Any process of the tree, including a subprocess the
//!   agent was tricked into starting, passes. A tree process that passes its
//!   connected socket to an outsider (`SCM_RIGHTS`, an inherited descriptor) also
//!   passes, because the tree process still holds the socket.
//! * **Same-user `ptrace`.** A same-user process can inject code into a tree process
//!   and connect from there.
//! * **Grant theft.** The check says nothing about the grant itself. A process that
//!   obtains the grant from a tree process can use it until its lifetime ends.
//! * **Time of check.** The check runs once per accepted connection. A descriptor
//!   handed out after accept, or a holder that exits before the lookup, is not seen
//!   (the second case is a false refusal, below).
//!
//! # False refusals
//!
//! The check fails closed, so a legitimate client is refused when the tree cannot
//! show that it holds the socket:
//!
//! * a **daemonized or reparented** descendant (double fork, `nohup` after its parent
//!   exited): its current parent is `init`/`launchd`, not the tree;
//! * a client in a **different network namespace or a VM** (Linux `/proc/net` is the
//!   proxy's own namespace; a VM guest reaches the proxy through a non-loopback
//!   address): refused as not loopback or not found;
//! * a client that **closed its socket** before the lookup finished;
//! * a **process hidden from the proxy** (another user, or `hidepid` on `/proc`).
//!
//! Each refusal is audited with a reason in the log, and the audit record carries
//! [`RefusalRule::ConnectionOriginNotInLaunchTree`](crate::audit_jsonl::RefusalRule).
//!
//! The process-table access is duplicated from `aa-cli`'s run supervisor (its parent
//! walk and start marker) rather than shared, because `aa-cli` depends on this crate.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::audit_jsonl::ConnectionOrigin;

/// The kernel facts about one process that the tree walk needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ProcInfo {
    /// Parent pid, as the kernel reports it now (a reparented process reports its new parent).
    pub ppid: u32,
    /// A value that changes when the pid is reused by a different process: the process
    /// start time. Comparable only between processes of one host.
    pub start: u64,
    /// The owning user.
    pub uid: u32,
}

/// The two ends of one accepted connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct ConnectionEnds {
    /// The connecting process's end: the accepted socket's `peer_addr()`.
    pub client: SocketAddr,
    /// The proxy's end: the accepted socket's `local_addr()`.
    pub proxy: SocketAddr,
}

/// What the check needs from the host, behind a trait so a test can supply a synthetic
/// process table and the real-process test can use the kernel's.
pub(crate) trait ProcessTable: Send + Sync {
    /// Every process this user can see.
    fn snapshot(&self) -> Result<Vec<(u32, ProcInfo)>, String>;

    /// Which of `candidates` holds the client end of `ends` (the socket whose local
    /// endpoint is `ends.client` and whose foreign endpoint is `ends.proxy`).
    fn client_end_holder(&self, candidates: &[u32], ends: &ConnectionEnds, uid: u32) -> Result<Option<u32>, String>;
}

/// Why a governed connection was refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum OriginRefusal {
    /// A governed proxy was started with no `AA_PROXY_PARENT_PID`, so it has no tree.
    #[error("no launch root: AA_PROXY_PARENT_PID is not set, so there is no process tree to check against")]
    NoLaunchRoot,
    /// The launch root is not a live process of this user, or is not the process the
    /// proxy recorded (its pid was reused).
    #[error("the launch root process is gone or was replaced by another process")]
    LaunchRootGone,
    /// This platform has no implementation of the check.
    #[error("connection-origin checking is not implemented on this platform")]
    UnsupportedPlatform,
    /// The peer is not on a loopback address, so it is not a process of this host's launch tree.
    #[error("the peer {0} is not a loopback address")]
    NotLoopback(IpAddr),
    /// No process of the launch tree holds the client end of this connection.
    #[error("no process of the launch tree holds the client end of this connection")]
    NotHeldByLaunchTree,
    /// The process table could not be read.
    #[error("the process table could not be read: {0}")]
    Lookup(String),
}

impl OriginRefusal {
    /// A platform without an implementation refuses connections rather than the start.
    pub(crate) fn is_unsupported_platform(&self) -> bool {
        matches!(self, Self::UnsupportedPlatform)
    }
}

/// A connection that passed the check. Only [`OriginVerifier::check`] makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VerifiedOrigin {
    holder: u32,
}

impl VerifiedOrigin {
    /// The tree process that held the client end when the check ran.
    pub fn holder_pid(&self) -> u32 {
        self.holder
    }

    /// What the audit record may say about this connection.
    pub fn assurance(&self) -> ConnectionOrigin {
        ConnectionOrigin::LaunchProcessTree
    }
}

/// The launch root as the proxy recorded it at start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct LaunchRoot {
    pid: u32,
    start: u64,
}

/// Checks accepted connections against one launch's process tree.
pub struct OriginVerifier {
    root: LaunchRoot,
    uid: u32,
    table: Box<dyn ProcessTable>,
}

impl OriginVerifier {
    /// Record the launch root (`AA_PROXY_PARENT_PID`) with its start marker, against the
    /// host's own process table.
    pub fn for_launch(root_pid: Option<u32>) -> Result<Self, OriginRefusal> {
        // SAFETY: `getuid` has no preconditions and cannot fail.
        let uid = unsafe { libc::getuid() };
        Self::with_table(root_pid, uid, Box::new(HostTable))
    }

    pub(crate) fn with_table(
        root_pid: Option<u32>,
        uid: u32,
        table: Box<dyn ProcessTable>,
    ) -> Result<Self, OriginRefusal> {
        let pid = root_pid.ok_or(OriginRefusal::NoLaunchRoot)?;
        let procs = table.snapshot().map_err(|e| {
            if e == UNSUPPORTED {
                OriginRefusal::UnsupportedPlatform
            } else {
                OriginRefusal::Lookup(e)
            }
        })?;
        let info = procs
            .iter()
            .find(|(p, _)| *p == pid)
            .map(|(_, info)| *info)
            .filter(|info| info.uid == uid)
            .ok_or(OriginRefusal::LaunchRootGone)?;
        Ok(Self {
            root: LaunchRoot { pid, start: info.start },
            uid,
            table,
        })
    }

    /// Whether a process of the launch tree holds the client end of `ends`.
    ///
    /// Blocking: it reads the process table. Call it from `spawn_blocking`.
    pub(crate) fn check(&self, ends: &ConnectionEnds) -> Result<VerifiedOrigin, OriginRefusal> {
        let ip = ends.client.ip().to_canonical();
        if !ip.is_loopback() {
            return Err(OriginRefusal::NotLoopback(ip));
        }
        let procs = self.table.snapshot().map_err(|e| {
            if e == UNSUPPORTED {
                OriginRefusal::UnsupportedPlatform
            } else {
                OriginRefusal::Lookup(e)
            }
        })?;
        let members = launch_tree(&procs, self.root, self.uid)?;
        match self
            .table
            .client_end_holder(&members, ends, self.uid)
            .map_err(OriginRefusal::Lookup)?
        {
            Some(holder) => Ok(VerifiedOrigin { holder }),
            None => Err(OriginRefusal::NotHeldByLaunchTree),
        }
    }
}

/// Marker error text a table returns when the platform has no implementation.
const UNSUPPORTED: &str = "unsupported platform";

/// Every live process that descends from `root` by current parent links, root included.
///
/// A process joins only when it is owned by `uid` and started no earlier than its parent
/// (a child cannot predate its parent, so an entry that does is a recycled pid). The root
/// itself must still be the process that was recorded.
fn launch_tree(procs: &[(u32, ProcInfo)], root: LaunchRoot, uid: u32) -> Result<Vec<u32>, OriginRefusal> {
    let by_pid: HashMap<u32, ProcInfo> = procs.iter().copied().collect();
    match by_pid.get(&root.pid) {
        Some(info) if info.start == root.start && info.uid == uid => {}
        _ => return Err(OriginRefusal::LaunchRootGone),
    }
    let mut children: HashMap<u32, Vec<u32>> = HashMap::new();
    for (pid, info) in procs {
        children.entry(info.ppid).or_default().push(*pid);
    }
    let mut members = vec![root.pid];
    let mut seen: HashSet<u32> = HashSet::from([root.pid]);
    let mut queue = VecDeque::from([root.pid]);
    while let Some(parent) = queue.pop_front() {
        let parent_start = by_pid[&parent].start;
        for child in children.get(&parent).into_iter().flatten() {
            let info = by_pid[child];
            if info.uid == uid && info.start >= parent_start && seen.insert(*child) {
                members.push(*child);
                queue.push_back(*child);
            }
        }
    }
    Ok(members)
}

/// The host kernel.
struct HostTable;

impl ProcessTable for HostTable {
    fn snapshot(&self) -> Result<Vec<(u32, ProcInfo)>, String> {
        host::snapshot()
    }

    fn client_end_holder(&self, candidates: &[u32], ends: &ConnectionEnds, uid: u32) -> Result<Option<u32>, String> {
        host::client_end_holder(candidates, ends, uid)
    }
}

/// `addr` with an IPv4-mapped IPv6 address reduced to its IPv4 form, so a dual-stack
/// socket compares equal to the same endpoint reported either way.
fn canonical(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

// ---------------------------------------------------------------------------
// Linux: /proc
// ---------------------------------------------------------------------------

/// One row of `/proc/net/tcp` or `/proc/net/tcp6`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct TcpEntry {
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub uid: u32,
    pub inode: u64,
}

/// An address as `/proc/net/tcp{,6}` prints it: each 32-bit word of the address is the
/// kernel's network-order word printed in host byte order, so its in-memory bytes are
/// the address bytes, on any endianness.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
fn parse_proc_net_addr(text: &str) -> Option<SocketAddr> {
    let (addr, port) = text.split_once(':')?;
    let port = u16::from_str_radix(port, 16).ok()?;
    let word = |chunk: &str| u32::from_str_radix(chunk, 16).ok().map(u32::to_ne_bytes);
    let ip = match addr.len() {
        8 => IpAddr::V4(Ipv4Addr::from(word(addr)?)),
        32 => {
            let mut bytes = [0u8; 16];
            for (i, out) in bytes.chunks_mut(4).enumerate() {
                out.copy_from_slice(&word(addr.get(i * 8..i * 8 + 8)?)?);
            }
            IpAddr::V6(Ipv6Addr::from(bytes))
        }
        _ => return None,
    };
    Some(SocketAddr::new(ip, port))
}

/// The rows of one `/proc/net/tcp{,6}` file. A row that does not parse is dropped, which
/// can only turn a match into a refusal.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_net_tcp(text: &str) -> Vec<TcpEntry> {
    text.lines()
        .skip(1)
        .filter_map(|line| {
            let mut cols = line.split_whitespace();
            let _slot = cols.next()?;
            let local = parse_proc_net_addr(cols.next()?)?;
            let remote = parse_proc_net_addr(cols.next()?)?;
            // st, tx_queue:rx_queue, tr:tm->when, retrnsmt
            let mut cols = cols.skip(4);
            let uid = cols.next()?.parse().ok()?;
            let _timeout = cols.next()?;
            let inode = cols.next()?.parse().ok()?;
            Some(TcpEntry {
                local,
                remote,
                uid,
                inode,
            })
        })
        .collect()
}

/// The socket inode of the client end of `ends`, among `entries`.
///
/// Both ends of a loopback connection appear in the table; only the client's has the
/// peer address as its local endpoint, so the proxy's own accepted socket cannot match.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn client_end_inode(entries: &[TcpEntry], ends: &ConnectionEnds, uid: u32) -> Option<u64> {
    entries
        .iter()
        .find(|e| {
            e.uid == uid && canonical(e.local) == canonical(ends.client) && canonical(e.remote) == canonical(ends.proxy)
        })
        .map(|e| e.inode)
}

/// `(parent pid, start time in clock ticks)` from the text of `/proc/<pid>/stat`.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn parse_proc_stat(stat: &str) -> Option<(u32, u64)> {
    // `comm` may contain spaces and parentheses; the fields that matter follow the LAST `)`.
    let rest = stat.get(stat.rfind(')')? + 1..)?;
    let mut fields = rest.split_whitespace();
    let ppid: u32 = fields.nth(1)?.parse().ok()?;
    // After `)`: state(0) ppid(1) ... starttime is stat field 22, index 19 here.
    let start: u64 = fields.nth(17)?.parse().ok()?;
    Some((ppid, start))
}

#[cfg(target_os = "linux")]
mod host {
    use super::*;
    use std::os::unix::fs::MetadataExt;

    pub(super) fn snapshot() -> Result<Vec<(u32, ProcInfo)>, String> {
        let dir = std::fs::read_dir("/proc").map_err(|e| format!("/proc: {e}"))?;
        let mut out = Vec::new();
        for entry in dir.flatten() {
            let Some(pid) = entry.file_name().to_str().and_then(|n| n.parse::<u32>().ok()) else {
                continue;
            };
            // A process that exits mid-scan, or that this user cannot read, is skipped: it
            // can only be missing from the tree, which refuses.
            let Ok(stat) = std::fs::read_to_string(format!("/proc/{pid}/stat")) else {
                continue;
            };
            let Some((ppid, start)) = parse_proc_stat(&stat) else {
                continue;
            };
            let Ok(meta) = std::fs::metadata(format!("/proc/{pid}")) else {
                continue;
            };
            out.push((
                pid,
                ProcInfo {
                    ppid,
                    start,
                    uid: meta.uid(),
                },
            ));
        }
        Ok(out)
    }

    pub(super) fn client_end_holder(
        candidates: &[u32],
        ends: &ConnectionEnds,
        uid: u32,
    ) -> Result<Option<u32>, String> {
        let mut entries = Vec::new();
        for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
            match std::fs::read_to_string(file) {
                Ok(text) => entries.extend(parse_proc_net_tcp(&text)),
                // tcp6 is absent on a kernel without IPv6; tcp is not.
                Err(e) if file.ends_with("tcp6") && e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => return Err(format!("{file}: {e}")),
            }
        }
        let Some(inode) = client_end_inode(&entries, ends, uid) else {
            return Ok(None);
        };
        let wanted = format!("socket:[{inode}]");
        for pid in candidates {
            let Ok(fds) = std::fs::read_dir(format!("/proc/{pid}/fd")) else {
                continue;
            };
            for fd in fds.flatten() {
                if let Ok(target) = std::fs::read_link(fd.path()) {
                    if target.as_os_str() == wanted.as_str() {
                        return Ok(Some(*pid));
                    }
                }
            }
        }
        Ok(None)
    }
}

// ---------------------------------------------------------------------------
// macOS: libproc
// ---------------------------------------------------------------------------

/// Offsets into `struct socket_fdinfo` (792 bytes) for a TCP socket, from
/// `<sys/proc_info.h>` (`psi.soi_*` and `psi.soi_proto.pri_tcp.tcpsi_ini.insi_*`),
/// confirmed with `offsetof` against the macOS SDK and by reading back a real
/// loopback connection. `libc` exposes `proc_pidfdinfo` but not these structs, so they
/// are read from a byte buffer rather than redeclared.
#[cfg(target_os = "macos")]
mod socket_fdinfo {
    pub(super) const SIZE: usize = 792;
    pub(super) const PROC_PIDFDSOCKETINFO: libc::c_int = 3;
    pub(super) const SOI_PROTOCOL: usize = 180;
    pub(super) const SOI_KIND: usize = 256;
    pub(super) const INSI_FPORT: usize = 264;
    pub(super) const INSI_LPORT: usize = 268;
    pub(super) const INSI_VFLAG: usize = 288;
    pub(super) const INSI_FADDR: usize = 296;
    pub(super) const INSI_LADDR: usize = 312;
    /// `SOCKINFO_TCP`.
    pub(super) const KIND_TCP: i32 = 2;
    pub(super) const IPPROTO_TCP: i32 = 6;
    pub(super) const INI_IPV4: u8 = 0x1;
    pub(super) const INI_IPV6: u8 = 0x2;
}

#[cfg(target_os = "macos")]
mod host {
    use super::socket_fdinfo as sfi;
    use super::*;

    pub(super) fn snapshot() -> Result<Vec<(u32, ProcInfo)>, String> {
        // SAFETY: a null buffer with size 0 asks only for the count.
        let count = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
        if count <= 0 {
            return Err("proc_listallpids reported no processes".into());
        }
        // Headroom for processes that start between the two calls.
        let capacity = count as usize + 256;
        let mut pids = vec![0 as libc::c_int; capacity];
        // SAFETY: `pids` is `capacity` ints and the byte size passed matches it.
        let written = unsafe {
            libc::proc_listallpids(
                pids.as_mut_ptr().cast(),
                (capacity * std::mem::size_of::<libc::c_int>()) as libc::c_int,
            )
        };
        if written <= 0 {
            return Err("proc_listallpids failed".into());
        }
        pids.truncate((written as usize).min(capacity));
        Ok(pids
            .into_iter()
            .filter(|p| *p > 0)
            .filter_map(|pid| proc_info(pid as u32).map(|info| (pid as u32, info)))
            .collect())
    }

    fn proc_info(pid: u32) -> Option<ProcInfo> {
        // SAFETY: `info` is a plain-old-data struct the kernel fills; the size passed is
        // exactly its size and the call is checked against it.
        let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
        let size = std::mem::size_of::<libc::proc_bsdinfo>() as libc::c_int;
        let written = unsafe {
            libc::proc_pidinfo(
                pid as libc::c_int,
                libc::PROC_PIDTBSDINFO,
                0,
                (&mut info as *mut libc::proc_bsdinfo).cast(),
                size,
            )
        };
        (written == size).then_some(ProcInfo {
            ppid: info.pbi_ppid,
            start: info.pbi_start_tvsec * 1_000_000 + info.pbi_start_tvusec,
            uid: info.pbi_uid,
        })
    }

    pub(super) fn client_end_holder(
        candidates: &[u32],
        ends: &ConnectionEnds,
        _uid: u32,
    ) -> Result<Option<u32>, String> {
        for pid in candidates {
            if holds_client_end(*pid, ends) {
                return Ok(Some(*pid));
            }
        }
        Ok(None)
    }

    /// Whether `pid` holds a TCP socket whose local endpoint is the client's and whose
    /// foreign endpoint is the proxy's. A process that cannot be read, or that exits
    /// during the scan, does not hold it.
    fn holds_client_end(pid: u32, ends: &ConnectionEnds) -> bool {
        let pid = pid as libc::c_int;
        // SAFETY: a null buffer with size 0 asks only for the size needed.
        let bytes = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDLISTFDS, 0, std::ptr::null_mut(), 0) };
        if bytes <= 0 {
            return false;
        }
        let slots = bytes as usize / std::mem::size_of::<libc::proc_fdinfo>() + 16;
        let mut fds: Vec<libc::proc_fdinfo> = (0..slots)
            .map(|_| libc::proc_fdinfo {
                proc_fd: 0,
                proc_fdtype: 0,
            })
            .collect();
        // SAFETY: `fds` holds `slots` entries and the byte size passed matches it.
        let written = unsafe {
            libc::proc_pidinfo(
                pid,
                libc::PROC_PIDLISTFDS,
                0,
                fds.as_mut_ptr().cast(),
                (slots * std::mem::size_of::<libc::proc_fdinfo>()) as libc::c_int,
            )
        };
        if written <= 0 {
            return false;
        }
        let count = written as usize / std::mem::size_of::<libc::proc_fdinfo>();
        fds.iter()
            .take(count)
            .filter(|fd| fd.proc_fdtype == libc::PROX_FDTYPE_SOCKET as u32)
            .any(|fd| socket_matches(pid, fd.proc_fd, ends))
    }

    fn socket_matches(pid: libc::c_int, fd: i32, ends: &ConnectionEnds) -> bool {
        let mut buf = [0u8; sfi::SIZE];
        // SAFETY: `buf` is `SIZE` bytes and that size is passed; the call is checked for
        // having filled exactly one `socket_fdinfo`.
        let written = unsafe {
            libc::proc_pidfdinfo(
                pid,
                fd,
                sfi::PROC_PIDFDSOCKETINFO,
                buf.as_mut_ptr().cast(),
                sfi::SIZE as libc::c_int,
            )
        };
        if written != sfi::SIZE as libc::c_int {
            return false;
        }
        let i32_at = |off: usize| i32::from_ne_bytes(buf[off..off + 4].try_into().expect("4 bytes"));
        if i32_at(sfi::SOI_KIND) != sfi::KIND_TCP || i32_at(sfi::SOI_PROTOCOL) != sfi::IPPROTO_TCP {
            return false;
        }
        // Ports are stored in network byte order in the low 16 bits of an int.
        let port_at = |off: usize| u16::from_be(i32_at(off) as u16);
        let addr_at = |off: usize| match buf[sfi::INSI_VFLAG] {
            v if v & sfi::INI_IPV4 != 0 => {
                // An IPv4 address sits in the last four bytes of the 16-byte union.
                let octets: [u8; 4] = buf[off + 12..off + 16].try_into().expect("4 bytes");
                Some(IpAddr::V4(Ipv4Addr::from(octets)))
            }
            v if v & sfi::INI_IPV6 != 0 => {
                let octets: [u8; 16] = buf[off..off + 16].try_into().expect("16 bytes");
                Some(IpAddr::V6(Ipv6Addr::from(octets)))
            }
            _ => None,
        };
        let (Some(local_ip), Some(foreign_ip)) = (addr_at(sfi::INSI_LADDR), addr_at(sfi::INSI_FADDR)) else {
            return false;
        };
        let local = SocketAddr::new(local_ip, port_at(sfi::INSI_LPORT));
        let foreign = SocketAddr::new(foreign_ip, port_at(sfi::INSI_FPORT));
        canonical(local) == canonical(ends.client) && canonical(foreign) == canonical(ends.proxy)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod host {
    use super::*;

    pub(super) fn snapshot() -> Result<Vec<(u32, ProcInfo)>, String> {
        Err(UNSUPPORTED.to_string())
    }

    pub(super) fn client_end_holder(_: &[u32], _: &ConnectionEnds, _: u32) -> Result<Option<u32>, String> {
        Err(UNSUPPORTED.to_string())
    }
}
