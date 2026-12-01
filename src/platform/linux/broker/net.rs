//! `connect` and `bind`, performed by the broker on the caller's socket.
//!
//! The address is copied out of the stopped process once and the call is made on
//! that copy, so the address that was judged is the address that is used. The
//! socket is the caller's own: the broker takes a duplicate of the descriptor,
//! which is the same open file description, and acts on it.
//!
//! Outbound TCP may reach one place, the proxy, at its loopback address and
//! port. A unix socket may be connected to unless it belongs to a credential
//! agent or to the user's runtime directory; abstract sockets have no path to
//! check and are refused outright when a read denylist is in force.

use std::net::{Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;

use rustix::fs::ResolveFlags;

use super::home::Context;
use super::notify::{self, Reply};
use super::ops::{Call, Errno, Out, refuse};
use super::resolve::{self, AT_FDCWD, Base, FollowedStat};
use super::sink::Operation;

/// The longest `sockaddr` the kernel accepts, `sizeof(struct sockaddr_storage)`.
const SOCKADDR_MAX: usize = 128;
/// `sizeof(sa_family_t)`.
const FAMILY_LEN: usize = 2;
/// `sizeof(sockaddr_un.sun_path)`.
const SUN_PATH_LEN: usize = 108;

/// What an address names.
enum Address {
    Inet { ip: Ipv4Addr, port: u16 },
    Inet6 { ip: Ipv6Addr, port: u16 },
    Path { len: usize },
    Abstract,
    Other,
}

/// The address argument of a call, stored on the stack alongside its parsed form.
struct Parsed {
    bytes: [u8; SOCKADDR_MAX],
    len: usize,
    address: Address,
}

impl Parsed {
    fn as_bytes(&self) -> &[u8] {
        &self.bytes[..self.len]
    }

    fn unix_path(&self, path_len: usize) -> &[u8] {
        &self.bytes[FAMILY_LEN..FAMILY_LEN + path_len]
    }
}

fn parse(call: &Call<'_>) -> Result<Parsed, Errno> {
    let length = usize::try_from(call.args[2] as i32).map_err(|_| Errno(libc::EINVAL))?;
    if !(FAMILY_LEN..=SOCKADDR_MAX).contains(&length) {
        return Err(Errno(libc::EINVAL));
    }
    let mut bytes = [0u8; SOCKADDR_MAX];
    call.caller
        .read_bytes_into(call.args[1], &mut bytes[..length])?;
    let family = i32::from(u16::from_ne_bytes([bytes[0], bytes[1]]));
    let port = |at: usize| u16::from_be_bytes([bytes[at], bytes[at + 1]]);
    let address = match family {
        libc::AF_INET if length >= 8 => Address::Inet {
            ip: Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]),
            port: port(2),
        },
        libc::AF_INET6 if length >= 24 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Address::Inet6 {
                ip: Ipv6Addr::from(octets),
                port: port(2),
            }
        }
        libc::AF_UNIX if length > FAMILY_LEN && bytes[FAMILY_LEN] == 0 => Address::Abstract,
        libc::AF_UNIX if length > FAMILY_LEN => {
            let path = &bytes[FAMILY_LEN..length];
            let end = path
                .iter()
                .position(|&byte| byte == 0)
                .unwrap_or(path.len());
            Address::Path { len: end }
        }
        _ => Address::Other,
    };
    Ok(Parsed {
        bytes,
        len: length,
        address,
    })
}

/// The IPv4 address an IPv6 address stands for, if it is an IPv4-mapped one.
fn mapped(ip: Ipv6Addr) -> Option<Ipv4Addr> {
    ip.to_ipv4_mapped()
}

pub(crate) fn connect(ctx: &Context, call: &Call<'_>) -> Out {
    let parsed = parse(call)?;
    let shared = ctx.shared();
    match parsed.address {
        Address::Inet { ip, port } => {
            let allowed = shared.proxy_reachable(ip, port)
                || (shared.loopback_outbound_allowed() && ip.is_loopback());
            if !allowed {
                return Err(refuse_network(
                    ctx,
                    call,
                    Operation::NetworkOutbound,
                    &format!("{ip}:{port}"),
                ));
            }
        }
        Address::Inet6 { ip, port } => {
            let allowed = mapped(ip).is_some_and(|ip| shared.proxy_reachable(ip, port))
                || (shared.loopback_outbound_allowed()
                    && (ip.is_loopback() || mapped(ip).is_some_and(|ip| ip.is_loopback())));
            if !allowed {
                return Err(refuse_network(
                    ctx,
                    call,
                    Operation::NetworkOutbound,
                    &format!("[{ip}]:{port}"),
                ));
            }
        }
        Address::Abstract if shared.guard().abstract_sockets_denied() => {
            return Err(refuse_network(
                ctx,
                call,
                Operation::NetworkOutbound,
                "abstract socket",
            ));
        }
        Address::Path { len } => {
            return unix(
                ctx,
                call,
                parsed.unix_path(len),
                parsed.len,
                Syscall::Connect,
            );
        }
        Address::Abstract | Address::Other => {}
    }
    let socket = steal_socket(call)?;
    if socket_blocks(&socket)? {
        ctx.ensure_spare_worker();
    }
    perform(&socket, Syscall::Connect, parsed.as_bytes())
}

pub(crate) fn bind(ctx: &Context, call: &Call<'_>) -> Out {
    let parsed = parse(call)?;
    let shared = ctx.shared();
    match parsed.address {
        Address::Inet { ip, port } => {
            if !ip.is_loopback() {
                return Err(refuse_network(
                    ctx,
                    call,
                    Operation::NetworkBind,
                    &format!("{ip}:{port}"),
                ));
            }
        }
        Address::Inet6 { ip, port } => {
            let loopback = ip.is_loopback() || mapped(ip).is_some_and(|ip| ip.is_loopback());
            if !loopback {
                return Err(refuse_network(
                    ctx,
                    call,
                    Operation::NetworkBind,
                    &format!("[{ip}]:{port}"),
                ));
            }
        }
        Address::Abstract if shared.guard().abstract_sockets_denied() => {
            return Err(refuse_network(
                ctx,
                call,
                Operation::NetworkBind,
                "abstract socket",
            ));
        }
        Address::Path { len } => {
            return unix(ctx, call, parsed.unix_path(len), parsed.len, Syscall::Bind);
        }
        Address::Abstract | Address::Other => {}
    }
    let socket = steal_socket(call)?;
    perform(&socket, Syscall::Bind, parsed.as_bytes())
}

fn refuse_network(ctx: &Context, call: &Call<'_>, operation: Operation, target: &str) -> Errno {
    refuse(ctx, call, operation, &PathBuf::from(target))
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Syscall {
    Connect,
    Bind,
}

fn steal_socket(call: &Call<'_>) -> Result<OwnedFd, Errno> {
    let tgid = call.caller.status()?.tgid;
    let socket = notify::steal_fd(tgid, call.args[0] as i32)?;
    call.caller.still_valid()?;
    Ok(socket)
}

/// Whether `socket` has no `O_NONBLOCK`, so a connect may take long enough to
/// need a worker of its own.
fn socket_blocks(socket: &OwnedFd) -> Result<bool, Errno> {
    let flags = rustix::fs::fcntl_getfl(socket)?;
    Ok(!flags.contains(rustix::fs::OFlags::NONBLOCK))
}

/// Run the call on the caller's socket with the address already judged.
fn perform(socket: &OwnedFd, which: Syscall, address: &[u8]) -> Out {
    let length = libc::socklen_t::try_from(address.len()).map_err(|_| Errno(libc::EINVAL))?;
    // SAFETY: `address` is a copy of `length` bytes and the descriptor is open.
    let result = unsafe {
        match which {
            Syscall::Connect => libc::connect(socket.as_raw_fd(), address.as_ptr().cast(), length),
            Syscall::Bind => libc::bind(socket.as_raw_fd(), address.as_ptr().cast(), length),
        }
    };
    if result == 0 {
        Ok(Reply::Value(0))
    } else {
        Err(Errno(
            std::io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO),
        ))
    }
}

/// Whether `socket` refers to an `AF_UNIX` socket.
fn is_unix_socket(socket: &OwnedFd) -> bool {
    let mut domain: libc::c_int = 0;
    let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
    // SAFETY: `socket` is an open descriptor and `domain`/`len` name one `c_int`.
    let rc = unsafe {
        libc::getsockopt(
            socket.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_DOMAIN,
            (&raw mut domain).cast(),
            &raw mut len,
        )
    };
    rc == 0 && domain == libc::AF_UNIX
}

/// A unix socket at a path: resolved against held directories, judged by real
/// path and inode, and either continued in the caller when its address buffer
/// is private and sibling threads are quiesced (so the kernel records the
/// caller's own `SO_PEERCRED`) or reached through the held parent directory by
/// the broker.
fn unix(ctx: &Context, call: &Call<'_>, path: &[u8], raw_len: usize, which: Syscall) -> Out {
    let shared = ctx.shared();
    let mut frozen = if which == Syscall::Connect {
        call.caller
            .freeze_for_private_buffer(call.args[1], raw_len)
            .ok()
            .flatten()
    } else {
        None
    };
    let mut rechecked: Option<(Parsed, usize)> = None;
    let mut stolen_socket: Option<OwnedFd> = None;
    if let Some(ref f) = frozen {
        match steal_socket(call) {
            Ok(socket) => {
                if !is_unix_socket(&socket) {
                    frozen = None;
                    stolen_socket = Some(socket);
                } else if f.had_siblings() {
                    let fresh = parse(call)?;
                    match fresh.address {
                        Address::Path { len } => rechecked = Some((fresh, len)),
                        Address::Abstract if shared.guard().abstract_sockets_denied() => {
                            return Err(refuse_network(
                                ctx,
                                call,
                                Operation::NetworkOutbound,
                                "abstract socket",
                            ));
                        }
                        _ => {
                            frozen = None;
                            stolen_socket = Some(socket);
                        }
                    }
                }
            }
            Err(_) => frozen = None,
        }
    }
    let effective_path = rechecked
        .as_ref()
        .map_or(path, |(parsed, len)| parsed.unix_path(*len));
    // The name must stay the name from the check to the call that uses it. A
    // bind is served under the lock already; a continued connect takes the
    // exclusive side so no brokered directory mutation runs until the kernel
    // finishes looking up the socket path.
    let held = match (which, frozen.is_some(), shared.guard().watches_reads()) {
        (Syscall::Connect, true, true) => Some(shared.exclusive_lock()),
        (Syscall::Connect, false, _) => Some(shared.read_lock()),
        _ => None,
    };
    let mut place = resolve::resolve(
        call.caller,
        Base::Dirfd(AT_FDCWD),
        effective_path,
        ResolveFlags::empty(),
    )?;
    let followed = if which == Syscall::Connect {
        let (next, stat) = resolve::follow_with_stat(call.caller, place, ResolveFlags::empty())?;
        place = next;
        stat
    } else {
        FollowedStat::Unchecked
    };
    let target = place.target();
    match which {
        Syscall::Connect => {
            let stat = match followed {
                FollowedStat::Present(stat) => Some(stat),
                FollowedStat::Missing => None,
                FollowedStat::Unchecked => place.stat().ok(),
            };
            let id = stat.map(|stat| (stat.st_dev, stat.st_ino));
            if shared.guard().socket_denied(&target, id) {
                return Err(refuse(ctx, call, Operation::NetworkOutbound, &target));
            }
            if let Some(frozen) = frozen {
                ctx.hold_across_continue(call.caller.tid, held, frozen);
                return Ok(Reply::Continue);
            }
        }
        Syscall::Bind => {
            let g = shared.guard();
            if g.write_denied(&target) {
                return Err(refuse(ctx, call, Operation::WriteCreate, &target));
            }
            if !g.can_modify_dir(&place.parent_path) {
                return Err(Errno(libc::EACCES));
            }
            super::ops::apply_umask(call.caller)?;
        }
    }
    let name = place.kernel_name();
    if name.is_empty() || name.len() >= SUN_PATH_LEN {
        return Err(Errno(libc::ENAMETOOLONG));
    }
    let mut local: libc::sockaddr_un = {
        // SAFETY: an all-zero `sockaddr_un` is a valid value.
        unsafe { std::mem::zeroed() }
    };
    local.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, byte) in local.sun_path.iter_mut().zip(name.iter()) {
        *slot = *byte as libc::c_char;
    }
    let length = FAMILY_LEN + name.len() + 1;
    // Only this thread's working directory changes: workers do not share theirs.
    rustix::process::fchdir(&place.parent)?;
    // SAFETY: `local` is a fully initialised `sockaddr_un` and `length` covers
    // its family and the NUL-terminated name.
    let bytes = unsafe { std::slice::from_raw_parts((&raw const local).cast::<u8>(), length) };
    let socket = match stolen_socket {
        Some(socket) => socket,
        None => steal_socket(call)?,
    };
    if which == Syscall::Connect && socket_blocks(&socket)? {
        ctx.ensure_spare_worker();
    }
    let out = perform(&socket, which, bytes)?;
    if which == Syscall::Bind
        && let Ok(stat) = place.stat()
    {
        super::ops::casefold_check(ctx, call, &place, &stat)?;
    }
    Ok(out)
}
