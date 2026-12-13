//! The seccomp user-notification listener and the reading of the stopped
//! process's memory.
//!
//! Linux's `kernel/seccomp.c` defines the lifecycle of a notification:
//!
//! - poll reports `POLLHUP` when the filter has no tasks left. On Linux 6.8
//!   a receive can still sleep forever in that state;
//! - a receive can return `ENOENT` when the stopped task has died;
//! - a send or an added descriptor is refused with `ENOENT` once the task is
//!   gone, and with `EINPROGRESS` before the notification was received;
//! - an added descriptor sent atomically with the reply leaves the notification
//!   unanswered if it could not be installed, so an error reply must follow;
//! - `NOTIF_ID_VALID` is true only while the notification is waiting for a
//!   reply, which is what makes it the check that `/proc` data read about the
//!   task still describes it.

use std::io;
use std::mem::{MaybeUninit, size_of};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::sync::{Mutex, PoisonError};

use rustix::event::{PollFd, PollFlags, poll};

/// `SECCOMP_USER_NOTIF_FD_SYNC_WAKE_UP`, 6.6: wake the supervisor on the stopped
/// task's CPU, which keeps a round trip from migrating.
const SYNC_WAKE_UP: u64 = 1;

/// The largest path the kernel accepts, including the terminator.
pub(crate) const PATH_MAX: usize = 4096;

const PAGE: usize = 4096;

/// The listener of one filter, shared by the threads that serve it.
#[derive(Debug)]
pub(crate) struct Listener {
    receiver: Mutex<()>,
    fd: OwnedFd,
}

/// What a worker answers a notification with.
#[derive(Debug)]
pub(crate) enum Reply {
    /// The call succeeded with this return value.
    Value(i64),
    /// The call failed with this errno.
    Errno(i32),
    /// The call opened this file, to be installed in the caller.
    ///
    /// `writable` is true when the open file description holds a write
    /// reference (`O_WRONLY` / `O_RDWR`), in which case the broker must close
    /// its copy before resuming the caller to avoid `ETXTBSY`.
    Fd {
        fd: OwnedFd,
        cloexec: bool,
        writable: bool,
    },
    /// Let the kernel run the call as the caller made it.
    Continue,
}

/// Inline-first byte buffer for paths and short strings copied from the stopped
/// process, avoiding heap allocation for names up to 256 bytes.
// Inline stack storage is the common case (paths <= 256 bytes); boxing the
// inline variant would defeat the zero-allocation fast path.
#[allow(clippy::large_enum_variant)]
#[derive(Debug)]
pub(crate) enum PathBytes {
    Inline { buf: [u8; 256], len: usize },
    Heap(Vec<u8>),
}

impl PathBytes {
    /// Build a `PathBytes` from `bytes`, staying on the stack up to 256 bytes.
    pub(crate) fn from_slice(bytes: &[u8]) -> Self {
        if bytes.len() <= 256 {
            let mut buf = [0u8; 256];
            buf[..bytes.len()].copy_from_slice(bytes);
            Self::Inline {
                buf,
                len: bytes.len(),
            }
        } else {
            Self::Heap(bytes.to_vec())
        }
    }

    /// Build a `PathBytes` from a final component, optionally appending a
    /// trailing `/`.
    pub(crate) fn from_name(name: &[u8], trailing_slash: bool) -> Self {
        let total = name.len() + usize::from(trailing_slash);
        if total <= 256 {
            let mut buf = [0u8; 256];
            buf[..name.len()].copy_from_slice(name);
            if trailing_slash {
                buf[name.len()] = b'/';
            }
            Self::Inline { buf, len: total }
        } else {
            let mut vec = Vec::with_capacity(total);
            vec.extend_from_slice(name);
            if trailing_slash {
                vec.push(b'/');
            }
            Self::Heap(vec)
        }
    }

    /// Append `extra` bytes to the buffer.
    pub(crate) fn extend_from_slice(&mut self, extra: &[u8]) {
        match self {
            Self::Inline { buf, len } if *len + extra.len() <= buf.len() => {
                buf[*len..*len + extra.len()].copy_from_slice(extra);
                *len += extra.len();
            }
            Self::Inline { buf, len } => {
                let mut vec = Vec::with_capacity(*len + extra.len());
                vec.extend_from_slice(&buf[..*len]);
                vec.extend_from_slice(extra);
                *self = Self::Heap(vec);
            }
            Self::Heap(vec) => vec.extend_from_slice(extra),
        }
    }
}

impl std::ops::Deref for PathBytes {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        match self {
            Self::Inline { buf, len } => &buf[..*len],
            Self::Heap(vec) => vec.as_slice(),
        }
    }
}

impl AsRef<[u8]> for PathBytes {
    fn as_ref(&self) -> &[u8] {
        self
    }
}

/// Check that the kernel's notification structures are the ones this build was
/// written against. They have not changed since the interface appeared, so a
/// difference is a kernel this code has not been checked against.
pub(crate) fn check_sizes() -> crate::error::Result<()> {
    let mut sizes = MaybeUninit::<libc::seccomp_notif_sizes>::zeroed();
    // SAFETY: `SECCOMP_GET_NOTIF_SIZES` writes one `seccomp_notif_sizes`.
    let result = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_NOTIF_SIZES,
            0,
            sizes.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(crate::error::Error::SeccompNotifyUnavailable(
            io::Error::last_os_error(),
        ));
    }
    // SAFETY: the call succeeded, so the structure is initialized.
    let sizes = unsafe { sizes.assume_init() };
    let expected = (
        size_of::<libc::seccomp_notif>(),
        size_of::<libc::seccomp_notif_resp>(),
        size_of::<libc::seccomp_data>(),
    );
    let actual = (
        usize::from(sizes.seccomp_notif),
        usize::from(sizes.seccomp_notif_resp),
        usize::from(sizes.seccomp_data),
    );
    if actual == expected {
        Ok(())
    } else {
        Err(crate::error::Error::InitFailed(format!(
            "the kernel's seccomp notification structures are {actual:?} bytes, not the \
             {expected:?} this build knows"
        )))
    }
}

impl Listener {
    /// Adopt a listener received from a sandboxed process.
    pub(crate) fn new(fd: OwnedFd) -> Self {
        Self {
            fd,
            receiver: Mutex::new(()),
        }
    }

    /// Ask the kernel to wake this supervisor on the stopped task's CPU.
    pub(crate) fn set_sync_wake_up(&self) -> io::Result<()> {
        // SAFETY: `NOTIF_SET_FLAGS` takes the flags by value.
        let result = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_SET_FLAGS,
                SYNC_WAKE_UP,
            )
        };
        cvt(result).map(drop)
    }

    /// Wait for a notification or the exit of the last filtered task.
    pub(crate) fn recv(&self) -> io::Result<Option<libc::seccomp_notif>> {
        // Only one worker may consume readiness. If two saw the same request,
        // the second ioctl could sleep past the last task's exit on Linux 6.8.
        // Answering a call never needs this lock, even if that call blocks.
        let _receiver = self.receiver.lock().unwrap_or_else(PoisonError::into_inner);
        let mut fds = [PollFd::new(&self.fd, PollFlags::IN)];
        poll(&mut fds, None)?;
        let events = fds[0].revents();
        if events.contains(PollFlags::HUP) {
            return Ok(None);
        }
        if !events.contains(PollFlags::IN) {
            return Err(io::Error::other(format!(
                "unexpected listener events {events:?}"
            )));
        }
        let mut notification = MaybeUninit::<libc::seccomp_notif>::zeroed();
        // SAFETY: the kernel requires a zeroed buffer of its structure's size,
        // which `zeroed` provides, and fills it in.
        let result = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_RECV,
                notification.as_mut_ptr(),
            )
        };
        cvt(result)?;
        // SAFETY: the receive succeeded, so the kernel wrote the structure.
        Ok(Some(unsafe { notification.assume_init() }))
    }

    /// Whether the notification `id` is still waiting for a reply, so the task
    /// it stands for is the one that made the call.
    pub(crate) fn is_valid(&self, id: u64) -> bool {
        let mut id = id;
        // SAFETY: `NOTIF_ID_VALID` reads one `u64`.
        let result = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_ID_VALID,
                &raw mut id,
            )
        };
        result == 0
    }

    /// Answer notification `id`.
    pub(crate) fn reply(&self, id: u64, reply: Reply) -> io::Result<()> {
        match reply {
            Reply::Value(value) => self.send(id, value, 0, 0),
            Reply::Errno(errno) => self.send(id, 0, -errno, 0),
            Reply::Continue => self.send(id, 0, 0, libc::SECCOMP_USER_NOTIF_FLAG_CONTINUE as u32),
            Reply::Fd {
                fd,
                cloexec,
                writable,
            } => {
                // For writable descriptors, install without
                // `SECCOMP_ADDFD_FLAG_SEND` so the caller stays stopped until
                // the broker closes its own copy; otherwise a file the caller
                // just wrote is still open for writing here and its `execve`
                // fails with `ETXTBSY`. The filter's `WAIT_KILLABLE_RECV` keeps
                // the caller waiting across both steps. Non-writable
                // descriptors (`O_RDONLY` / `O_PATH`) cannot cause `ETXTBSY`,
                // so `SECCOMP_ADDFD_FLAG_SEND` combines install and reply into
                // one ioctl.
                let atomic = !writable;
                let mut request = libc::seccomp_notif_addfd {
                    id,
                    flags: if atomic {
                        libc::SECCOMP_ADDFD_FLAG_SEND as u32
                    } else {
                        0
                    },
                    srcfd: u32::try_from(fd.as_raw_fd()).map_err(io::Error::other)?,
                    newfd: 0,
                    newfd_flags: if cloexec { libc::O_CLOEXEC as u32 } else { 0 },
                };
                // SAFETY: `NOTIF_ADDFD` reads one `seccomp_notif_addfd`.
                let result = unsafe {
                    libc::ioctl(
                        self.fd.as_raw_fd(),
                        libc::SECCOMP_IOCTL_NOTIF_ADDFD,
                        &raw mut request,
                    )
                };
                drop(fd);
                match cvt(result) {
                    Ok(_) if atomic => Ok(()),
                    Ok(installed) => self.send(id, i64::from(installed), 0, 0),
                    // The task is gone, so there is nobody to answer.
                    Err(error) if error.raw_os_error() == Some(libc::ENOENT) => Err(error),
                    // The descriptor could not be installed, which leaves the
                    // notification waiting for a reply of its own.
                    Err(error) => {
                        let errno = error.raw_os_error().unwrap_or(libc::EIO);
                        self.send(id, 0, -errno, 0)
                    }
                }
            }
        }
    }

    fn send(&self, id: u64, value: i64, error: i32, flags: u32) -> io::Result<()> {
        let mut response = libc::seccomp_notif_resp {
            id,
            val: value,
            error,
            flags,
        };
        // SAFETY: `NOTIF_SEND` reads one `seccomp_notif_resp`.
        let result = unsafe {
            libc::ioctl(
                self.fd.as_raw_fd(),
                libc::SECCOMP_IOCTL_NOTIF_SEND,
                &raw mut response,
            )
        };
        cvt(result).map(drop)
    }
}

fn cvt(result: libc::c_int) -> io::Result<libc::c_int> {
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

/// Copy `buffer.len()` bytes from address `address` of the task `tid` into
/// `buffer`.
pub(crate) fn read_memory_into(tid: u32, address: u64, buffer: &mut [u8]) -> io::Result<()> {
    let mut done = 0;
    while done < buffer.len() {
        let local = libc::iovec {
            iov_base: buffer[done..].as_mut_ptr().cast(),
            iov_len: buffer.len() - done,
        };
        let remote = libc::iovec {
            iov_base: (address as usize + done) as *mut libc::c_void,
            iov_len: buffer.len() - done,
        };
        // SAFETY: both iovecs are valid for the call, the local one points into
        // `buffer`, and the remote one is only ever read by the kernel.
        let read = unsafe { libc::process_vm_readv(tid as libc::pid_t, &local, 1, &remote, 1, 0) };
        match usize::try_from(read) {
            Ok(0) => return Err(io::Error::from_raw_os_error(libc::EFAULT)),
            Ok(read) => done += read,
            Err(_) => return Err(io::Error::last_os_error()),
        }
    }
    Ok(())
}

/// Copy `length` bytes from address `address` of the task `tid`.
pub(crate) fn read_memory(tid: u32, address: u64, length: usize) -> io::Result<Vec<u8>> {
    let mut buffer = vec![0u8; length];
    read_memory_into(tid, address, &mut buffer)?;
    Ok(buffer)
}

/// Copy the NUL-terminated string at `address` of the task `tid`, never
/// crossing a page boundary so that a string ending just before an unmapped
/// page is still read.
pub(crate) fn read_c_string(tid: u32, address: u64) -> io::Result<PathBytes> {
    const INITIAL: usize = 256;
    let mut buf = [0u8; INITIAL];
    let to_page_end = PAGE - (address as usize % PAGE);
    let first = to_page_end.min(INITIAL);
    read_memory_into(tid, address, &mut buf[..first])?;
    if let Some(end) = buf[..first].iter().position(|&byte| byte == 0) {
        return Ok(PathBytes::Inline { buf, len: end });
    }
    read_c_string_rest(tid, address, &buf[..first])
}

#[cold]
fn read_c_string_rest(tid: u32, address: u64, prefix: &[u8]) -> io::Result<PathBytes> {
    let mut bytes = Vec::with_capacity(prefix.len() + 256);
    bytes.extend_from_slice(prefix);
    let mut at = address
        .checked_add(prefix.len() as u64)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::EFAULT))?;
    let mut chunk = [0u8; PAGE];
    loop {
        if bytes.len() >= PATH_MAX {
            return Err(io::Error::from_raw_os_error(libc::ENAMETOOLONG));
        }
        let to_page_end = PAGE - (at as usize % PAGE);
        let len = to_page_end.min(PATH_MAX - bytes.len());
        read_memory_into(tid, at, &mut chunk[..len])?;
        if let Some(end) = chunk[..len].iter().position(|&byte| byte == 0) {
            bytes.extend_from_slice(&chunk[..end]);
            return Ok(PathBytes::Heap(bytes));
        }
        bytes.extend_from_slice(&chunk[..len]);
        at = at
            .checked_add(len as u64)
            .ok_or_else(|| io::Error::from_raw_os_error(libc::EFAULT))?;
    }
}

/// Take descriptor `fd` of the task `tgid` as a descriptor of this process.
pub(crate) fn steal_fd(tgid: u32, fd: RawFd) -> io::Result<OwnedFd> {
    let pid = rustix::process::Pid::from_raw(i32::try_from(tgid).map_err(io::Error::other)?)
        .ok_or_else(|| io::Error::from_raw_os_error(libc::ESRCH))?;
    let pidfd = rustix::process::pidfd_open(pid, rustix::process::PidfdFlags::empty())?;
    let stolen =
        rustix::process::pidfd_getfd(&pidfd, fd, rustix::process::PidfdGetfdFlags::empty())?;
    Ok(stolen)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn read_c_string_handles_short_long_and_path_max_bounds() {
        let pid = std::process::id();

        let short = b"conftest.c\0";
        let got = read_c_string(pid, short.as_ptr() as u64).unwrap();
        assert_eq!(&*got, b"conftest.c");
        assert!(matches!(got, PathBytes::Inline { .. }));

        let empty = b"\0";
        let got = read_c_string(pid, empty.as_ptr() as u64).unwrap();
        assert_eq!(&*got, b"");

        let mut long = vec![b'a'; 500];
        long.push(0);
        let got = read_c_string(pid, long.as_ptr() as u64).unwrap();
        assert_eq!(&*got, &long[..500]);

        let mut max_ok = vec![b'b'; PATH_MAX - 1];
        max_ok.push(0);
        let got = read_c_string(pid, max_ok.as_ptr() as u64).unwrap();
        assert_eq!(got.len(), PATH_MAX - 1);

        let mut too_long = vec![b'c'; PATH_MAX];
        too_long.push(0);
        let err = read_c_string(pid, too_long.as_ptr() as u64).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::ENAMETOOLONG));

        let err = read_c_string(pid, 0).unwrap_err();
        assert_eq!(err.raw_os_error(), Some(libc::EFAULT));
    }

    #[test]
    fn read_c_string_stops_before_unmapped_page() {
        let pid = std::process::id();
        // SAFETY: anonymous private mapping of two pages, second made inaccessible.
        let base = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                PAGE * 2,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert_ne!(base, libc::MAP_FAILED);
        // SAFETY: second page lies within the two-page mapping.
        let rc =
            unsafe { libc::mprotect(base.cast::<u8>().add(PAGE).cast(), PAGE, libc::PROT_NONE) };
        assert_eq!(rc, 0);
        let msg = b"edge.c\0";
        // SAFETY: `msg` fits in the last `msg.len()` bytes of the first writable page.
        let start = unsafe {
            let ptr = base.cast::<u8>().add(PAGE - msg.len());
            std::ptr::copy_nonoverlapping(msg.as_ptr(), ptr, msg.len());
            ptr
        };
        let got = read_c_string(pid, start as u64).unwrap();
        assert_eq!(&*got, b"edge.c");

        // SAFETY: `base` was mapped with length `PAGE * 2`.
        unsafe {
            libc::munmap(base, PAGE * 2);
        }
    }
}
