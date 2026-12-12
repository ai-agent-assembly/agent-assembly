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
//! `OriginChecker::check` closes that gap, at accept time, for one fact only:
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
//! * **Availability.** Every accepted connection costs a process-table read, and a
//!   refused one writes a log line and an audit record, unthrottled. The proxy caps
//!   concurrent checks (excess connections are refused, fail closed), but a local
//!   process can still make the proxy slow or noisy; this check is not a rate limiter.
//! * **Root start marker.** It is read when the proxy starts, not when `aasm run`
//!   spawned it; a root that died and had its pid reused before that moment would be
//!   taken as the root.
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
//! * a holder the proxy may not inspect on Linux, such as a setuid or otherwise
//!   non-dumpable process (`/proc/<pid>/fd` answers EACCES and the process is skipped).
//!
//! Each refusal is audited with a reason in the log. The audit record's rule separates
//! a connection the check examined from one it could not examine
//! ([`OriginRefusal::audit_rule`]):
//!
//! * [`RefusalRule::ConnectionOriginNotInLaunchTree`]: the connection is refused as not
//!   shown to come from the launch tree, because
//!   - the tree was built and no member holds the client end
//!     ([`OriginRefusal::NotHeldByLaunchTree`]), or the peer is not on a loopback address
//!     ([`OriginRefusal::NotLoopback`]); or
//!   - the launch root has exited or its pid was recycled, so the tree can no longer be
//!     built ([`OriginRefusal::LaunchRootGone`]); the check fails closed, and this is not a
//!     finding that this connection is outside a tree that exists. A root that is gone
//!     leaves nothing to be a member of, so every connection after it is refused this way;
//!   - [`OriginRefusal::NoLaunchRoot`] and [`OriginRefusal::ImplausibleLaunchRoot`] map here
//!     too but cannot occur at connection time: the proxy refuses to start without a
//!     usable root;
//! * [`RefusalRule::ConnectionOriginCheckCapacityExceeded`]: the bound on concurrent
//!   checks was reached, so the connection was not examined;
//! * [`RefusalRule::ConnectionOriginLookupFailed`]: the process table or the local
//!   address could not be read;
//! * [`RefusalRule::ConnectionOriginCheckUnsupported`]: the platform has no check and
//!   refuses every connection.
//!
//! The `403` body is the same for all four, so a client learns only that it was refused.
//!
//! The process-table access is duplicated from `aa-cli`'s run supervisor (its parent
//! walk and start marker) rather than shared, because `aa-cli` depends on this crate.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::audit_jsonl::{ConnectionOrigin, RefusalRule};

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
    /// `AA_PROXY_PARENT_PID` is 0 or 1 (or otherwise not a plausible launcher), so the
    /// "tree" would be the whole machine.
    #[error("the launch root pid {0} is not a plausible launcher process")]
    ImplausibleLaunchRoot(u32),
    /// This platform has no implementation of the check.
    #[error("connection-origin checking is not implemented on this platform")]
    UnsupportedPlatform,
    /// The peer is not on a loopback address, so the check does not look for it in the
    /// launch tree (a local process reaching the proxy through a LAN address is refused too).
    #[error("the peer {0} is not a loopback address")]
    NotLoopback(IpAddr),
    /// No process of the launch tree holds the client end of this connection.
    #[error("no process of the launch tree holds the client end of this connection")]
    NotHeldByLaunchTree,
    /// The process table could not be read.
    #[error("the process table could not be read: {0}")]
    Lookup(String),
    /// The bound on concurrent origin checks was reached, so this connection was not examined.
    #[error("too many concurrent origin checks")]
    CapacityExceeded,
}

impl OriginRefusal {
    /// A platform without an implementation refuses connections rather than the start.
    pub(crate) fn is_unsupported_platform(&self) -> bool {
        matches!(self, Self::UnsupportedPlatform)
    }

    /// The audit rule that records this refusal. A refusal because the check could not run
    /// (capacity, lookup failure, unsupported platform) has its own rule so it does not read
    /// as a finding about the connection. The rest map to
    /// [`RefusalRule::ConnectionOriginNotInLaunchTree`]: a non-member of a built tree, a
    /// non-loopback peer, and a launch root that is gone (fail closed, tree not buildable).
    /// `NoLaunchRoot` and `ImplausibleLaunchRoot` map there too but only arise at start,
    /// when the proxy refuses to run, never for an accepted connection.
    pub(crate) fn audit_rule(&self) -> RefusalRule {
        match self {
            Self::CapacityExceeded => RefusalRule::ConnectionOriginCheckCapacityExceeded,
            Self::Lookup(_) => RefusalRule::ConnectionOriginLookupFailed,
            Self::UnsupportedPlatform => RefusalRule::ConnectionOriginCheckUnsupported,
            Self::NoLaunchRoot
            | Self::LaunchRootGone
            | Self::ImplausibleLaunchRoot(_)
            | Self::NotLoopback(_)
            | Self::NotHeldByLaunchTree => RefusalRule::ConnectionOriginNotInLaunchTree,
        }
    }
}

/// A connection that passed the check. Only `OriginChecker::check` makes one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CheckedOrigin {
    holder: u32,
}

impl CheckedOrigin {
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
pub struct OriginChecker {
    root: LaunchRoot,
    uid: u32,
    table: Box<dyn ProcessTable>,
}

impl OriginChecker {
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
        if pid <= 1 {
            return Err(OriginRefusal::ImplausibleLaunchRoot(pid));
        }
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
    pub(crate) fn check(&self, ends: &ConnectionEnds) -> Result<CheckedOrigin, OriginRefusal> {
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
            Some(holder) => Ok(CheckedOrigin { holder }),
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

#[cfg(test)]
mod tests {
    use super::*;

    const UID: u32 = 501;

    fn proc(ppid: u32, start: u64) -> ProcInfo {
        ProcInfo { ppid, start, uid: UID }
    }

    fn addr(text: &str) -> SocketAddr {
        text.parse().unwrap()
    }

    /// A synthetic process table. `sockets` are `(pid, local, remote)` triples as a process
    /// reports them: each end of a connection is a different triple, as in the kernel.
    struct Fake {
        procs: Vec<(u32, ProcInfo)>,
        sockets: Vec<(u32, SocketAddr, SocketAddr)>,
    }

    impl ProcessTable for Fake {
        fn snapshot(&self) -> Result<Vec<(u32, ProcInfo)>, String> {
            Ok(self.procs.clone())
        }

        fn client_end_holder(
            &self,
            candidates: &[u32],
            ends: &ConnectionEnds,
            _uid: u32,
        ) -> Result<Option<u32>, String> {
            Ok(self
                .sockets
                .iter()
                .find(|(pid, local, remote)| {
                    candidates.contains(pid)
                        && canonical(*local) == canonical(ends.client)
                        && canonical(*remote) == canonical(ends.proxy)
                })
                .map(|(pid, _, _)| *pid))
        }
    }

    /// A table that fails: `snapshot_fails` makes the snapshot error, otherwise only the holder lookup errors.
    struct Broken {
        snapshot_fails: bool,
        procs: Vec<(u32, ProcInfo)>,
    }

    impl ProcessTable for Broken {
        fn snapshot(&self) -> Result<Vec<(u32, ProcInfo)>, String> {
            if self.snapshot_fails {
                Err("table unreadable".into())
            } else {
                Ok(self.procs.clone())
            }
        }

        fn client_end_holder(&self, _: &[u32], _: &ConnectionEnds, _: u32) -> Result<Option<u32>, String> {
            Err("fd scan failed".into())
        }
    }

    const CLIENT: &str = "127.0.0.1:50000";
    const PROXY: &str = "127.0.0.1:8080";

    fn ends() -> ConnectionEnds {
        ConnectionEnds {
            client: addr(CLIENT),
            proxy: addr(PROXY),
        }
    }

    /// root 100 -> proxy 101, agent 102 -> tool 103; unrelated 200; every pid started in order.
    fn launch() -> Vec<(u32, ProcInfo)> {
        vec![
            (1, proc(0, 1)),
            (100, proc(1, 10)),
            (101, proc(100, 11)),
            (102, proc(100, 12)),
            (103, proc(102, 13)),
            (200, proc(1, 20)),
        ]
    }

    fn verifier(procs: Vec<(u32, ProcInfo)>, sockets: Vec<(u32, SocketAddr, SocketAddr)>) -> OriginChecker {
        OriginChecker::with_table(Some(100), UID, Box::new(Fake { procs, sockets })).unwrap()
    }

    #[test]
    fn a_process_table_error_at_check_time_refuses_never_admits() {
        let mut v = verifier(launch(), vec![(103, addr(CLIENT), addr(PROXY))]);
        v.table = Box::new(Broken {
            snapshot_fails: true,
            procs: launch(),
        });
        assert!(matches!(v.check(&ends()), Err(OriginRefusal::Lookup(_))));
    }

    #[test]
    fn a_holder_lookup_error_refuses_never_admits() {
        let mut v = verifier(launch(), vec![]);
        v.table = Box::new(Broken {
            snapshot_fails: false,
            procs: launch(),
        });
        assert!(matches!(v.check(&ends()), Err(OriginRefusal::Lookup(_))));
    }

    #[test]
    fn a_launch_root_of_pid_zero_or_one_is_refused() {
        for pid in [0u32, 1] {
            let r = OriginChecker::with_table(
                Some(pid),
                UID,
                Box::new(Fake {
                    procs: launch(),
                    sockets: vec![],
                }),
            );
            assert!(matches!(r, Err(OriginRefusal::ImplausibleLaunchRoot(p)) if p == pid));
        }
    }

    #[test]
    fn a_descendant_holding_the_client_end_is_accepted() {
        let v = verifier(launch(), vec![(103, addr(CLIENT), addr(PROXY))]);
        let verified = v.check(&ends()).unwrap();
        assert_eq!(verified.holder_pid(), 103);
        assert_eq!(verified.assurance(), ConnectionOrigin::LaunchProcessTree);
    }

    #[test]
    fn the_proxys_own_server_end_does_not_satisfy_the_check() {
        // The proxy (101) is in the tree and holds the accepted socket, whose local end is the
        // proxy address. A client outside the tree (200) holds the other end. A check that only
        // asked "does a tree process hold a socket on this connection" would pass here.
        let v = verifier(
            launch(),
            vec![(101, addr(PROXY), addr(CLIENT)), (200, addr(CLIENT), addr(PROXY))],
        );
        assert_eq!(v.check(&ends()), Err(OriginRefusal::NotHeldByLaunchTree));
    }

    #[test]
    fn a_process_outside_the_tree_is_refused() {
        let v = verifier(launch(), vec![(200, addr(CLIENT), addr(PROXY))]);
        assert_eq!(v.check(&ends()), Err(OriginRefusal::NotHeldByLaunchTree));
    }

    #[test]
    fn a_reparented_descendant_is_refused() {
        // 103's parent (102) exited, so the kernel reports launchd (1) as its parent.
        let mut procs = launch();
        procs.retain(|(p, _)| *p != 102);
        procs.iter_mut().find(|(p, _)| *p == 103).unwrap().1.ppid = 1;
        let v = verifier(procs, vec![(103, addr(CLIENT), addr(PROXY))]);
        assert_eq!(v.check(&ends()), Err(OriginRefusal::NotHeldByLaunchTree));
    }

    #[test]
    fn a_recycled_root_pid_is_not_the_launch_root() {
        let v = verifier(launch(), vec![(103, addr(CLIENT), addr(PROXY))]);
        // The root exits and an unrelated process takes pid 100 with the same children
        // still pointing at it: the start marker no longer matches.
        let mut table = launch();
        table.iter_mut().find(|(p, _)| *p == 100).unwrap().1.start = 999;
        let recycled = Fake {
            procs: table,
            sockets: vec![(103, addr(CLIENT), addr(PROXY))],
        };
        let v2 = OriginChecker {
            root: v.root,
            uid: UID,
            table: Box::new(recycled),
        };
        assert_eq!(v2.check(&ends()), Err(OriginRefusal::LaunchRootGone));
    }

    #[test]
    fn a_vanished_root_is_refused() {
        let v = verifier(launch(), vec![(103, addr(CLIENT), addr(PROXY))]);
        let mut table = launch();
        table.retain(|(p, _)| *p != 100);
        let v2 = OriginChecker {
            root: v.root,
            uid: UID,
            table: Box::new(Fake {
                procs: table,
                sockets: vec![(103, addr(CLIENT), addr(PROXY))],
            }),
        };
        assert_eq!(v2.check(&ends()), Err(OriginRefusal::LaunchRootGone));
    }

    #[test]
    fn a_process_that_predates_its_parent_is_a_recycled_pid_and_is_not_in_the_tree() {
        let mut procs = launch();
        // pid 103 claims parent 102 but started before it: its slot was reused.
        procs.iter_mut().find(|(p, _)| *p == 103).unwrap().1.start = 5;
        let v = verifier(procs, vec![(103, addr(CLIENT), addr(PROXY))]);
        assert_eq!(v.check(&ends()), Err(OriginRefusal::NotHeldByLaunchTree));
    }

    #[test]
    fn a_descendant_of_another_user_is_not_in_the_tree() {
        let mut procs = launch();
        procs.iter_mut().find(|(p, _)| *p == 103).unwrap().1.uid = 0;
        let v = verifier(procs, vec![(103, addr(CLIENT), addr(PROXY))]);
        assert_eq!(v.check(&ends()), Err(OriginRefusal::NotHeldByLaunchTree));
    }

    #[test]
    fn a_non_loopback_peer_is_refused_without_reading_the_process_table() {
        let v = verifier(launch(), vec![(103, addr("192.168.1.9:50000"), addr(PROXY))]);
        let remote = ConnectionEnds {
            client: addr("192.168.1.9:50000"),
            proxy: addr(PROXY),
        };
        assert_eq!(
            v.check(&remote),
            Err(OriginRefusal::NotLoopback(addr("192.168.1.9:1").ip()))
        );
    }

    #[test]
    fn an_ipv4_mapped_loopback_peer_matches_its_ipv4_socket() {
        let v = verifier(launch(), vec![(103, addr(CLIENT), addr(PROXY))]);
        let mapped = ConnectionEnds {
            client: addr("[::ffff:127.0.0.1]:50000"),
            proxy: addr("[::ffff:127.0.0.1]:8080"),
        };
        assert_eq!(v.check(&mapped).unwrap().holder_pid(), 103);
    }

    #[test]
    fn a_governed_launch_without_a_root_has_no_tree() {
        let table = Fake {
            procs: launch(),
            sockets: vec![],
        };
        assert!(matches!(
            OriginChecker::with_table(None, UID, Box::new(table)),
            Err(OriginRefusal::NoLaunchRoot)
        ));
    }

    #[test]
    fn a_platform_without_a_table_reports_unsupported() {
        struct Unsupported;
        impl ProcessTable for Unsupported {
            fn snapshot(&self) -> Result<Vec<(u32, ProcInfo)>, String> {
                Err(UNSUPPORTED.to_string())
            }
            fn client_end_holder(&self, _: &[u32], _: &ConnectionEnds, _: u32) -> Result<Option<u32>, String> {
                Err(UNSUPPORTED.to_string())
            }
        }
        let refusal = OriginChecker::with_table(Some(100), UID, Box::new(Unsupported))
            .err()
            .unwrap();
        assert!(refusal.is_unsupported_platform());
    }

    // The Linux parsers are not behind `cfg`, so their fixtures run on every host. The
    // filesystem glue that feeds them only compiles on Linux and is not exercised here.

    const NET_TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000   501        0 11111 1 0000000000000000 100 0 0 10 0\n   \
1: 0100007F:C350 0100007F:1F90 01 00000000:00000000 00:00000000 00000000   501        0 22222 1 0000000000000000 20 4 30 10 -1\n   \
2: 0100007F:1F90 0100007F:C350 01 00000000:00000000 00:00000000 00000000   501        0 33333 1 0000000000000000 20 4 30 10 -1\n   \
3: garbage\n";

    // The fixture is the little-endian rendering of the kernel's host-order words.
    #[cfg(target_endian = "little")]
    #[test]
    fn proc_net_tcp_rows_parse_with_address_port_uid_and_inode() {
        let rows = parse_proc_net_tcp(NET_TCP);
        assert_eq!(rows.len(), 3, "the garbage row is dropped: {rows:?}");
        assert_eq!(rows[1].local, addr("127.0.0.1:50000"));
        assert_eq!(rows[1].remote, addr("127.0.0.1:8080"));
        assert_eq!((rows[1].uid, rows[1].inode), (501, 22222));
    }

    // The fixture is the little-endian rendering of the kernel's host-order words.
    #[cfg(target_endian = "little")]
    #[test]
    fn the_client_inode_is_the_row_whose_local_end_is_the_peer() {
        let rows = parse_proc_net_tcp(NET_TCP);
        // 22222 is the client's socket; 33333 is the proxy's accepted socket, the mirror row.
        assert_eq!(client_end_inode(&rows, &ends(), UID), Some(22222));
        assert_eq!(
            client_end_inode(&rows, &ends(), 0),
            None,
            "another user's socket does not match"
        );
    }

    // The fixture is the little-endian rendering of the kernel's host-order words.
    #[cfg(target_endian = "little")]
    #[test]
    fn proc_net_tcp6_addresses_parse_including_the_mapped_loopback() {
        let text = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n   \
0: 00000000000000000000000001000000:C350 00000000000000000000000001000000:1F90 01 00000000:00000000 00:00000000 00000000   501        0 44444 1 0000000000000000 20 4 30 10 -1\n   \
1: 0000000000000000FFFF00000100007F:C351 0000000000000000FFFF00000100007F:1F90 01 00000000:00000000 00:00000000 00000000   501        0 55555 1 0000000000000000 20 4 30 10 -1\n";
        let rows = parse_proc_net_tcp(text);
        assert_eq!(rows[0].local, addr("[::1]:50000"));
        assert_eq!(rows[1].local.ip().to_canonical(), addr("127.0.0.1:1").ip());
        let mapped = ConnectionEnds {
            client: addr("127.0.0.1:50001"),
            proxy: addr("127.0.0.1:8080"),
        };
        assert_eq!(client_end_inode(&rows, &mapped, UID), Some(55555));
    }

    #[test]
    fn proc_stat_parses_a_comm_with_spaces_and_parentheses() {
        let stat = "123 (we ird) name) S 77 123 123 0 -1 4194560 100 0 0 0 1 2 0 0 20 0 1 0 987654 1000 100 18446744073709551615 0 0 0 0 0 0 0 0 0 0 0 0 17 0 0 0 0 0 0";
        assert_eq!(parse_proc_stat(stat), Some((77, 987654)));
        assert_eq!(parse_proc_stat("garbage"), None);
    }

    // AAASM-6503: only a connection the check examined and did not find is recorded as
    // outside the tree; every case where the check could not run has its own rule.
    #[test]
    fn each_refusal_cause_maps_to_its_audit_rule() {
        let cases = [
            (
                OriginRefusal::NotHeldByLaunchTree,
                RefusalRule::ConnectionOriginNotInLaunchTree,
            ),
            (
                OriginRefusal::NotLoopback(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))),
                RefusalRule::ConnectionOriginNotInLaunchTree,
            ),
            (
                OriginRefusal::CapacityExceeded,
                RefusalRule::ConnectionOriginCheckCapacityExceeded,
            ),
            (
                OriginRefusal::Lookup("x".into()),
                RefusalRule::ConnectionOriginLookupFailed,
            ),
            (
                OriginRefusal::UnsupportedPlatform,
                RefusalRule::ConnectionOriginCheckUnsupported,
            ),
        ];
        for (refusal, rule) in cases {
            assert_eq!(refusal.audit_rule(), rule, "{refusal:?}");
        }
    }

    // Real processes on this host: the macOS libproc backend or the Linux /proc backend,
    // whichever this build targets.

    #[cfg(any(target_os = "linux", target_os = "macos"))]
    mod host_backend {
        use super::*;
        use std::io::Write;
        use std::net::{TcpListener, TcpStream};
        use std::os::unix::process::CommandExt;
        use std::process::{Child, Command, Stdio};

        /// A helper process and everything it spawned, killed and reaped when dropped, so a
        /// test that fails (or panics) part-way cannot leave a process behind. The helper is
        /// the leader of its own process group, which its descendants stay in even when they
        /// are reparented, so one signal to the group reaches the whole tree.
        struct HelperTree(Child);

        impl HelperTree {
            fn spawn(command: &mut Command) -> Self {
                Self(command.process_group(0).spawn().unwrap())
            }

            fn id(&self) -> u32 {
                self.0.id()
            }
        }

        impl Drop for HelperTree {
            fn drop(&mut self) {
                unsafe { libc::kill(-(self.0.id() as libc::pid_t), libc::SIGKILL) }; // GUARD-KILL
                let _ = self.0.wait();
            }
        }

        /// Whether `pid` still names a process, waiting briefly for `init` to reap a killed one.
        fn gone_within_a_few_seconds(pid: libc::pid_t) -> bool {
            for _ in 0..50 {
                if unsafe { libc::kill(pid, 0) } != 0 {
                    return true;
                }
                std::thread::sleep(std::time::Duration::from_millis(100));
            }
            false
        }

        /// A connected loopback pair held by this process: `(client end, accepted end)`.
        fn loopback_pair() -> (TcpStream, TcpStream) {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let client = TcpStream::connect(listener.local_addr().unwrap()).unwrap();
            let (accepted, _) = listener.accept().unwrap();
            (client, accepted)
        }

        fn ends_of(client: &TcpStream, accepted: &TcpStream) -> ConnectionEnds {
            ConnectionEnds {
                client: client.local_addr().unwrap(),
                proxy: accepted.local_addr().unwrap(),
            }
        }

        #[test]
        fn this_process_holding_the_client_end_is_in_its_own_tree() {
            let (client, accepted) = loopback_pair();
            let v = OriginChecker::for_launch(Some(std::process::id())).unwrap();
            let verified = v
                .check(&ends_of(&client, &accepted))
                .expect("the client end is held by this process");
            assert_eq!(verified.holder_pid(), std::process::id());
        }

        #[test]
        fn a_launch_rooted_elsewhere_does_not_contain_this_process() {
            let (client, accepted) = loopback_pair();
            let mut other = Command::new("sleep").arg("30").spawn().unwrap();
            let v = OriginChecker::for_launch(Some(other.id())).unwrap();
            let refusal = v.check(&ends_of(&client, &accepted));
            let _ = other.kill();
            let _ = other.wait();
            assert_eq!(refusal, Err(OriginRefusal::NotHeldByLaunchTree));
        }

        #[test]
        fn a_tree_that_holds_only_the_server_end_refuses_the_outside_client() {
            // The client end is held by a reparented process outside this process's tree; this
            // process (the root) holds only the accepted, server end. Matching on the port alone
            // would accept this connection.
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            // The inner shell's parent exits at once, so the connecting process is reparented.
            let script = format!("( bash -c 'exec 3<>/dev/tcp/127.0.0.1/{port}; sleep 5' & )");
            let mut spawner = HelperTree::spawn(Command::new("bash").args(["-c", &script]).stdout(Stdio::null()));
            let (accepted, peer) = listener.accept().unwrap();
            let _ = spawner.0.wait();
            let ends = ConnectionEnds {
                client: peer,
                proxy: accepted.local_addr().unwrap(),
            };
            let v = OriginChecker::for_launch(Some(std::process::id())).unwrap();
            let verdict = v.check(&ends);
            drop(accepted);
            assert_eq!(verdict, Err(OriginRefusal::NotHeldByLaunchTree));
        }

        #[test]
        fn a_descendant_process_holding_the_client_end_is_accepted() {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            // A plain child of this process (not reparented), which keeps its socket open.
            let mut child = HelperTree::spawn(
                Command::new("bash")
                    .args(["-c", &format!("exec 3<>/dev/tcp/127.0.0.1/{port}; sleep 5; true")])
                    .stdin(Stdio::piped()),
            );
            let (accepted, peer) = listener.accept().unwrap();
            let ends = ConnectionEnds {
                client: peer,
                proxy: accepted.local_addr().unwrap(),
            };
            let v = OriginChecker::for_launch(Some(std::process::id())).unwrap();
            let verdict = v.check(&ends);
            let _ = child.0.stdin.take().map(|mut s| s.flush());
            assert_eq!(verdict.map(|v| v.holder_pid()), Ok(child.id()));
        }

        // AAASM-6503: the helper's own child and a reparented grandchild outlived these tests,
        // which nextest reports as a LEAK. Dropping the tree must take every process of it.
        #[test]
        fn dropping_a_helper_tree_kills_its_grandchildren() {
            use std::io::{BufRead, BufReader};
            let mut tree = HelperTree::spawn(
                Command::new("bash")
                    .args(["-c", "sleep 20 & echo $!; ( sleep 20 & echo $! ) ; sleep 20"])
                    .stdout(Stdio::piped()),
            );
            let mut lines = BufReader::new(tree.0.stdout.take().unwrap()).lines();
            let grandchildren: Vec<libc::pid_t> = (0..2)
                .map(|_| lines.next().unwrap().unwrap().trim().parse().unwrap())
                .collect();
            for pid in &grandchildren {
                assert_eq!(unsafe { libc::kill(*pid, 0) }, 0, "positive control: {pid} is alive");
            }
            drop(tree);
            for pid in grandchildren {
                assert!(
                    gone_within_a_few_seconds(pid),
                    "grandchild {pid} outlived its helper tree"
                );
            }
        }
    }
}
