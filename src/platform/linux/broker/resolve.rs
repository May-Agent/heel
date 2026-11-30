//! Resolving the paths of a stopped process without being fooled by it.
//!
//! The path is copied out of the process once, and only the copy is used
//! afterwards. It is resolved against directory descriptors this process holds,
//! never against a path string, so nothing the sandbox does to the filesystem
//! after the copy can change which directory a name is looked up in. What
//! remains is the final name, which the operation itself is performed on, by the
//! broker, in that held directory.
//!
//! Paths that mean something different to each reader are resolved for the
//! caller: `/proc/self`, `/dev/stdout` and `/dev/fd` would otherwise hand the
//! sandbox this process's own descriptors and memory.
//!
//! The thread that resolves has a descriptor table of its own, so a path to one
//! of its own descriptors is `/proc/thread-self/fd/N` and never `/proc/self/fd/N`,
//! which names the embedder's table (see [`super::table`]).

use std::cell::OnceCell;
use std::ffi::OsStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};

use rustix::fs::{AtFlags, CWD, FileType, Mode, OFlags, ResolveFlags};

use super::notify::{self, Listener, PathBytes};
use super::table::{self, StackPath};

/// `AT_FDCWD`.
pub(crate) const AT_FDCWD: i32 = -100;

/// `PROC_SUPER_MAGIC`.
const PROC_SUPER_MAGIC: i64 = 0x9fa0;

/// Sibling threads in the caller's thread group held in `PTRACE_EVENT_STOP`
/// across a continued syscall so they cannot mutate the caller's memory or
/// descriptor table between validation and kernel entry.
pub(crate) struct FrozenSiblings {
    tgid: libc::pid_t,
    had_siblings: bool,
    attached: Vec<(libc::pid_t, libc::c_int)>,
}

impl FrozenSiblings {
    pub(crate) fn had_siblings(&self) -> bool {
        self.had_siblings
    }
}

/// Detach a seized sibling thread, or reap it if it became a ptrace zombie
/// while held.
///
/// On Linux, `PTRACE_DETACH` returns `ESRCH` on an `EXIT_ZOMBIE` tracee
/// without detaching or reaping it. Leaving a sibling as an un-reaped ptrace
/// zombie of a live broker worker blocks the thread group's real parent from
/// reaping the exited process.
fn reap_or_detach_straggler(tid: libc::pid_t, mut sig: libc::c_int) {
    // SAFETY: `PTRACE_DETACH` takes integer arguments and detaches a thread
    // this worker seized, re-delivering any pending signal `sig`.
    if unsafe { libc::ptrace(libc::PTRACE_DETACH, tid, 0, sig) } == 0 {
        return;
    }
    if io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
        return;
    }
    loop {
        // SAFETY: `PTRACE_INTERRUPT` stops a seized tracee that is still
        // running; it harmlessly returns `ESRCH` on a dying or zombie tracee.
        unsafe {
            libc::ptrace(libc::PTRACE_INTERRUPT, tid, 0, 0);
        }
        let mut status: libc::c_int = 0;
        let waited = loop {
            // SAFETY: `waitpid` writes one `c_int` for the seized tracee `tid`.
            let rc = unsafe { libc::waitpid(tid, &raw mut status, libc::__WALL) };
            if rc < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            break rc;
        };
        if waited < 0 {
            // `ECHILD` / `ESRCH` means the tracee is already detached or reaped.
            break;
        }
        if libc::WIFEXITED(status) || libc::WIFSIGNALED(status) {
            return;
        }
        if libc::WIFSTOPPED(status) {
            let event = (status >> 16) & 0xffff;
            if event != libc::PTRACE_EVENT_STOP {
                sig = libc::WSTOPSIG(status);
            }
            // SAFETY: `PTRACE_DETACH` takes integer arguments and detaches the
            // stopped tracee `tid`, re-delivering any pending signal `sig`.
            if unsafe { libc::ptrace(libc::PTRACE_DETACH, tid, 0, sig) } == 0 {
                return;
            }
            if io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH) {
                return;
            }
        }
    }
}

impl Drop for FrozenSiblings {
    fn drop(&mut self) {
        // Reap or detach non-leader threads before the thread group leader:
        // Linux delays reaping a zombie leader (`delay_group_leader`) until
        // every sub-thread has left the thread group.
        let mut leader = None;
        for &(tid, sig) in &self.attached {
            if tid == self.tgid {
                leader = Some((tid, sig));
            } else {
                reap_or_detach_straggler(tid, sig);
            }
        }
        if let Some((tid, sig)) = leader {
            reap_or_detach_straggler(tid, sig);
        }
    }
}

/// Symbolic links followed by hand before giving up, as in the kernel.
const MAX_SYMLINKS: usize = 40;

/// What `/proc/<tid>/status` says about the stopped task.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Status {
    /// The process the task belongs to.
    pub tgid: u32,
    /// The file creation mask the task's calls are made under.
    pub umask: u32,
    /// Number of threads in the task's thread group.
    pub threads: u32,
}

fn parse_ascii_u32(bytes: &[u8], radix: u32) -> Option<u32> {
    let text = std::str::from_utf8(bytes).ok()?.trim();
    u32::from_str_radix(text, radix).ok()
}

fn parse_status(bytes: &[u8], complete: bool) -> Option<Status> {
    // Unless EOF was reached, stop at the last newline so a truncated value at
    // the end of the buffer (such as `Threads:\t1` cut off from `12`) is never
    // mistaken for a complete field.
    let scan = if complete {
        bytes
    } else {
        let end = bytes.iter().rposition(|&b| b == b'\n')?;
        &bytes[..end]
    };
    let mut tgid = None;
    let mut umask = None;
    let mut threads = None;
    for line in scan.split(|&b| b == b'\n') {
        if let Some(rest) = line.strip_prefix(b"Umask:") {
            umask = parse_ascii_u32(rest, 8);
        } else if let Some(rest) = line.strip_prefix(b"Tgid:") {
            tgid = parse_ascii_u32(rest, 10);
        } else if let Some(rest) = line.strip_prefix(b"Threads:") {
            threads = parse_ascii_u32(rest, 10);
        }
        if let (Some(tgid), Some(umask), Some(threads)) = (tgid, umask, threads) {
            return Some(Status {
                tgid,
                umask,
                threads,
            });
        }
    }
    None
}

fn read_status(tid: u32) -> io::Result<Status> {
    const STACK_LEN: usize = 2048;
    let path = StackPath::proc_status(tid);
    let fd = rustix::fs::openat(
        CWD,
        path.as_c_str(),
        OFlags::RDONLY | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    let mut stack = [MaybeUninit::<u8>::uninit(); STACK_LEN];
    let init = loop {
        match rustix::io::read(&fd, &mut stack) {
            Ok((init, _)) => break init,
            Err(rustix::io::Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
    };
    if let Some(status) = parse_status(init, false) {
        return Ok(status);
    }
    read_status_rest(tid, &fd, init)
}

#[cold]
fn read_status_rest(tid: u32, fd: &OwnedFd, prefix: &[u8]) -> io::Result<Status> {
    let mut full = Vec::with_capacity(prefix.len() + 2048);
    full.extend_from_slice(prefix);
    loop {
        if full.capacity() == full.len() {
            full.reserve(2048);
        }
        match rustix::io::read(fd, rustix::buffer::spare_capacity(&mut full)) {
            Ok(0) => break,
            Ok(_) => {}
            Err(rustix::io::Errno::INTR) => {}
            Err(errno) => return Err(errno.into()),
        }
    }
    parse_status(&full, true)
        .ok_or_else(|| io::Error::other(format!("incomplete /proc/{tid}/status")))
}

/// The stopped task that made a call.
pub(crate) struct Caller<'a> {
    pub(crate) listener: &'a Listener,
    pub(crate) id: u64,
    pub(crate) tid: u32,
    status: OnceCell<Status>,
}

impl<'a> Caller<'a> {
    pub(crate) fn new(listener: &'a Listener, id: u64, tid: u32) -> Self {
        Self {
            listener,
            id,
            tid,
            status: OnceCell::new(),
        }
    }

    /// Fail unless the task is still the one that made the call, which must be
    /// checked after anything read from `/proc` or from its memory.
    pub(crate) fn still_valid(&self) -> io::Result<()> {
        if self.listener.is_valid(self.id) {
            Ok(())
        } else {
            Err(io::Error::from_raw_os_error(libc::ESRCH))
        }
    }

    /// The task's process id and file creation mask.
    pub(crate) fn status(&self) -> io::Result<Status> {
        if let Some(status) = self.status.get() {
            return Ok(*status);
        }
        let status = read_status(self.tid)?;
        self.still_valid()?;
        Ok(*self.status.get_or_init(|| status))
    }

    /// Copy a path out of the task's memory.
    pub(crate) fn read_path(&self, address: u64) -> io::Result<PathBytes> {
        let bytes = notify::read_c_string(self.tid, address)?;
        self.still_valid()?;
        Ok(bytes)
    }

    /// Copy bytes out of the task's memory.
    pub(crate) fn read_bytes(&self, address: u64, length: usize) -> io::Result<Vec<u8>> {
        let bytes = notify::read_memory(self.tid, address, length)?;
        self.still_valid()?;
        Ok(bytes)
    }

    /// Copy `buffer.len()` bytes out of the task's memory into `buffer`.
    pub(crate) fn read_bytes_into(&self, address: u64, buffer: &mut [u8]) -> io::Result<()> {
        notify::read_memory_into(self.tid, address, buffer)?;
        self.still_valid()?;
        Ok(())
    }

    /// Verify `[address, address + length)` belongs to a readable `MAP_PRIVATE`
    /// mapping and, when the thread group has sibling threads, quiesce every
    /// sibling in `PTRACE_EVENT_STOP` so neither the buffer nor the descriptor
    /// table can change while this task remains stopped.
    pub(crate) fn freeze_for_private_buffer(
        &self,
        address: u64,
        length: usize,
    ) -> io::Result<Option<FrozenSiblings>> {
        if length == 0 {
            return Ok(None);
        }
        let status = self.status()?;
        let had_siblings = status.threads > 1;
        let mut frozen = FrozenSiblings {
            tgid: status.tgid as libc::pid_t,
            had_siblings,
            attached: Vec::new(),
        };
        if had_siblings && !self.seize_siblings(status.tgid, &mut frozen)? {
            return Ok(None);
        }
        if !self.is_private_mapping(address, length)? {
            return Ok(None);
        }
        Ok(Some(frozen))
    }

    fn is_private_mapping(&self, address: u64, length: usize) -> io::Result<bool> {
        let Some(end) = address.checked_add(length as u64) else {
            return Ok(false);
        };
        let maps = std::fs::read_to_string(StackPath::proc_maps(self.tid))?;
        let mut cursor = address;
        for line in maps.lines() {
            let mut columns = line.split_whitespace();
            let Some(range) = columns.next() else {
                continue;
            };
            let Some(perms) = columns.next() else {
                continue;
            };
            let Some((lo_hex, hi_hex)) = range.split_once('-') else {
                continue;
            };
            let (Ok(lo), Ok(hi)) = (
                u64::from_str_radix(lo_hex, 16),
                u64::from_str_radix(hi_hex, 16),
            ) else {
                continue;
            };
            if hi <= cursor {
                continue;
            }
            if lo > cursor || !perms.starts_with('r') || !perms.ends_with('p') {
                self.still_valid()?;
                return Ok(false);
            }
            if hi >= end {
                self.still_valid()?;
                return Ok(true);
            }
            cursor = hi;
        }
        self.still_valid()?;
        Ok(false)
    }

    fn seize_siblings(&self, tgid: u32, frozen: &mut FrozenSiblings) -> io::Result<bool> {
        let task_dir = StackPath::proc_task(tgid);
        for _ in 0..4 {
            let entries = std::fs::read_dir(task_dir)?;
            let mut added_any = false;
            for entry in entries {
                let Ok(entry) = entry else {
                    continue;
                };
                let Some(tid) = entry
                    .file_name()
                    .to_str()
                    .and_then(|name| name.parse::<u32>().ok())
                else {
                    continue;
                };
                if tid == self.tid {
                    continue;
                }
                let pid = tid as libc::pid_t;
                if frozen.attached.iter().any(|&(seen, _)| seen == pid) {
                    continue;
                }
                // SAFETY: `PTRACE_SEIZE` attaches without stopping or signaling.
                let rc = unsafe { libc::ptrace(libc::PTRACE_SEIZE, pid, 0, 0) };
                if rc != 0 {
                    if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                        continue;
                    }
                    return Ok(false);
                }
                frozen.attached.push((pid, 0));
                added_any = true;
                // SAFETY: `PTRACE_INTERRUPT` places a seized tracee into `PTRACE_EVENT_STOP`.
                let rc = unsafe { libc::ptrace(libc::PTRACE_INTERRUPT, pid, 0, 0) };
                if rc != 0 {
                    if io::Error::last_os_error().raw_os_error() == Some(libc::ESRCH) {
                        reap_or_detach_straggler(pid, 0);
                        frozen.attached.pop();
                        continue;
                    }
                    return Ok(false);
                }
                let pending_sig = loop {
                    let mut wait_status: libc::c_int = 0;
                    // SAFETY: `waitpid` writes one `c_int` for the seized tracee `pid`.
                    let waited = unsafe { libc::waitpid(pid, &raw mut wait_status, libc::__WALL) };
                    if waited < 0 {
                        let err = io::Error::last_os_error().raw_os_error();
                        if err == Some(libc::EINTR) {
                            continue;
                        }
                        if err == Some(libc::ECHILD) || err == Some(libc::ESRCH) {
                            break None;
                        }
                        return Ok(false);
                    }
                    if libc::WIFSTOPPED(wait_status) {
                        let event = (wait_status >> 16) & 0xffff;
                        if event == libc::PTRACE_EVENT_STOP {
                            break Some(0);
                        }
                        break Some(libc::WSTOPSIG(wait_status));
                    }
                    if libc::WIFEXITED(wait_status) || libc::WIFSIGNALED(wait_status) {
                        break None;
                    }
                    return Ok(false);
                };
                match pending_sig {
                    Some(sig) => {
                        if let Some(last) = frozen.attached.last_mut() {
                            last.1 = sig;
                        }
                    }
                    None => {
                        frozen.attached.pop();
                    }
                }
            }
            if !added_any {
                self.still_valid()?;
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// The directory a relative path is looked up in: the task's working
    /// directory, or the directory descriptor it passed.
    pub(crate) fn base(&self, dirfd: i32) -> io::Result<OwnedFd> {
        let path = if dirfd == AT_FDCWD {
            StackPath::proc_cwd(self.tid)
        } else if dirfd >= 0 {
            StackPath::proc_fd(self.tid, dirfd)
        } else {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        };
        let fd = rustix::fs::openat(
            CWD,
            path.as_c_str(),
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| {
            if dirfd != AT_FDCWD && errno == rustix::io::Errno::NOENT {
                io::Error::from_raw_os_error(libc::EBADF)
            } else {
                errno.into()
            }
        })?;
        self.still_valid()?;
        Ok(reanchor_to_host_mount(
            fd,
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        ))
    }

    /// An `O_PATH` descriptor on descriptor `fd` of the task, whatever it is.
    pub(crate) fn reopen(&self, fd: i32) -> io::Result<OwnedFd> {
        if fd < 0 {
            return Err(io::Error::from_raw_os_error(libc::EBADF));
        }
        let path = StackPath::proc_fd(self.tid, fd);
        let opened = rustix::fs::openat(
            CWD,
            path.as_c_str(),
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(|errno| {
            if errno == rustix::io::Errno::NOENT {
                io::Error::from_raw_os_error(libc::EBADF)
            } else {
                errno.into()
            }
        })?;
        self.still_valid()?;
        Ok(reanchor_to_host_mount(
            opened,
            OFlags::PATH | OFlags::CLOEXEC,
        ))
    }
}

/// Re-open a non-`procfs` `O_PATH` handle through the broker's mount namespace
/// when it resolves to the same `(st_dev, st_ino)`.
///
/// Opening `/proc/<tid>/cwd` or `/proc/<tid>/fd/<n>` yields a handle pinned to
/// the sandboxed task's cloned mount namespace (`CLONE_NEWNS`), while resolving
/// an absolute path starts from the broker's mount namespace. `renameat2` and
/// `linkat` return `EXDEV` whenever their two directory handles sit on
/// different `vfsmount` instances, even when both name the same directory.
fn reanchor_to_host_mount(fd: OwnedFd, flags: OFlags) -> OwnedFd {
    if on_procfs(&fd).unwrap_or(true) {
        return fd;
    }
    let Ok(orig) = rustix::fs::fstat(&fd) else {
        return fd;
    };
    let Ok(path) = real_path(&fd) else {
        return fd;
    };
    let Ok(reopened) = rustix::fs::openat2(
        CWD,
        &path,
        flags,
        Mode::empty(),
        ResolveFlags::NO_SYMLINKS | ResolveFlags::NO_MAGICLINKS,
    ) else {
        return fd;
    };
    let Ok(same) = rustix::fs::fstat(&reopened) else {
        return fd;
    };
    if orig.st_dev == same.st_dev && orig.st_ino == same.st_ino {
        reopened
    } else {
        fd
    }
}

/// Where a relative path starts.
#[derive(Clone, Copy)]
pub(crate) enum Base<'a> {
    /// The descriptor the task passed, or the working directory.
    Dirfd(i32),
    /// A directory this process holds.
    Held(&'a OwnedFd),
}

/// A name in a directory this process holds.
pub(crate) struct Place {
    /// The directory, held as an `O_PATH` descriptor.
    pub parent: OwnedFd,
    /// The directory's real path.
    pub parent_path: PathBuf,
    /// The last component, with a trailing `/` already appended when the
    /// original path ended in a slash.
    kernel_name: PathBytes,
    /// Length of the last component without any trailing `/`.
    name_len: usize,
    /// Whether the directory is on `procfs`, where a symbolic link may be a
    /// magic link that the kernel resolves for whoever follows it.
    pub in_proc: bool,
}

impl Place {
    /// The last component without any trailing slash.
    pub(crate) fn name(&self) -> &[u8] {
        &self.kernel_name[..self.name_len]
    }

    /// The real path the name denotes.
    pub(crate) fn target(&self) -> PathBuf {
        match self.name() {
            b"." | b"" => self.parent_path.clone(),
            b".." => self
                .parent_path
                .parent()
                .map_or_else(|| PathBuf::from("/"), Path::to_path_buf),
            name => self.parent_path.join(OsStr::from_bytes(name)),
        }
    }

    /// The name to hand the kernel when performing an operation.
    pub(crate) fn kernel_name(&self) -> &[u8] {
        &self.kernel_name
    }

    /// What the name is right now, without following a symbolic link.
    pub(crate) fn stat(&self) -> io::Result<rustix::fs::Stat> {
        Ok(rustix::fs::statat(
            &self.parent,
            self.kernel_name(),
            AtFlags::SYMLINK_NOFOLLOW,
        )?)
    }
}

/// The directory part, the last component, and whether a slash ended the path.
fn split(path: &[u8]) -> (&[u8], &[u8], bool) {
    let trailing = path.ends_with(b"/");
    let trimmed = path.trim_ascii_end_slashes();
    if trimmed.is_empty() {
        return (b"/", b".", trailing);
    }
    match trimmed.iter().rposition(|&byte| byte == b'/') {
        None => (b"", trimmed, trailing),
        Some(0) => (b"/", &trimmed[1..], trailing),
        Some(index) => (&trimmed[..index], &trimmed[index + 1..], trailing),
    }
}

trait TrimSlashes {
    fn trim_ascii_end_slashes(&self) -> &[u8];
}

impl TrimSlashes for [u8] {
    fn trim_ascii_end_slashes(&self) -> &[u8] {
        let mut end = self.len();
        while end > 0 && self[end - 1] == b'/' {
            end -= 1;
        }
        &self[..end]
    }
}

fn on_procfs(fd: &impl AsFd) -> io::Result<bool> {
    Ok(rustix::fs::fstatfs(fd)?.f_type as i64 == PROC_SUPER_MAGIC)
}

/// The real path of a descriptor this thread holds.
///
/// Read through `/proc/thread-self`: the thread's table is its own, and
/// `/proc/self/fd` would name the descriptor of that number in the embedder's.
pub(crate) fn real_path(fd: &impl AsRawFd) -> io::Result<PathBuf> {
    const STACK_LEN: usize = 512;
    let path = table::thread_fd_path(fd);
    let mut stack = [MaybeUninit::<u8>::uninit(); STACK_LEN];
    let (init, _) = rustix::fs::readlinkat_raw(CWD, path.as_c_str(), &mut stack)?;
    if init.len() < STACK_LEN {
        return Ok(PathBuf::from(OsStr::from_bytes(init)));
    }
    let link = rustix::fs::readlink(path.as_c_str(), Vec::with_capacity(1024))?;
    Ok(PathBuf::from(OsStr::from_bytes(link.to_bytes())))
}

fn readlink_at_bytes(dirfd: &OwnedFd, name: &[u8]) -> io::Result<PathBytes> {
    const STACK_LEN: usize = 512;
    let mut stack = [MaybeUninit::<u8>::uninit(); STACK_LEN];
    let (init, _) = rustix::fs::readlinkat_raw(dirfd, name, &mut stack)?;
    if init.len() < STACK_LEN {
        return Ok(PathBytes::from_slice(init));
    }
    let link = rustix::fs::readlinkat(dirfd, name, Vec::with_capacity(1024))?;
    Ok(PathBytes::Heap(link.into_bytes()))
}

/// Resolve `path` to the directory that holds its last component.
///
/// `extra` carries the caller's `openat2` resolution flags, which apply to the
/// directories it walks through.
pub(crate) fn resolve(
    caller: &Caller<'_>,
    base: Base<'_>,
    path: &[u8],
    extra: ResolveFlags,
) -> io::Result<Place> {
    if path.is_empty() {
        return Err(io::Error::from_raw_os_error(libc::ENOENT));
    }
    let (directory, name, trailing_slash) = split(path);
    let (parent, in_proc) = open_directory(caller, base, directory, extra)?;
    let parent_path = real_path(&parent)?;
    Ok(Place {
        parent,
        parent_path,
        kernel_name: PathBytes::from_name(name, trailing_slash),
        name_len: name.len(),
        in_proc,
    })
}

fn open_directory(
    caller: &Caller<'_>,
    base: Base<'_>,
    directory: &[u8],
    extra: ResolveFlags,
) -> io::Result<(OwnedFd, bool)> {
    if directory.is_empty() {
        let fd = match base {
            Base::Held(fd) => fd.as_fd().try_clone_to_owned()?,
            Base::Dirfd(dirfd) => caller.base(dirfd)?,
        };
        let in_proc = on_procfs(&fd)?;
        return Ok((fd, in_proc));
    }
    let anchored = extra.intersects(ResolveFlags::BENEATH | ResolveFlags::IN_ROOT);
    let owned_base;
    let start: Option<&OwnedFd> = match base {
        Base::Held(fd) => Some(fd),
        Base::Dirfd(_) if directory.starts_with(b"/") && !anchored => None,
        Base::Dirfd(dirfd) => {
            owned_base = caller.base(dirfd)?;
            Some(&owned_base)
        }
    };

    let from = start.map_or(CWD, |fd| fd.as_fd());
    // Not `RESOLVE_NO_SYMLINKS` or `RESOLVE_BENEATH`: either would change what
    // ordinary paths mean. Magic links are the exception, because they are the
    // only links whose target depends on who follows them.
    match rustix::fs::openat2(
        from,
        directory,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
        Mode::empty(),
        extra | ResolveFlags::NO_MAGICLINKS,
    ) {
        Ok(fd) if !on_procfs(&fd)? => Ok((fd, false)),
        Ok(_) => {
            let fd = walk(caller, start, directory)?;
            let in_proc = on_procfs(&fd)?;
            Ok((fd, in_proc))
        }
        Err(rustix::io::Errno::LOOP) if !extra.contains(ResolveFlags::NO_SYMLINKS) => {
            let fd = walk(caller, start, directory)?;
            let in_proc = on_procfs(&fd)?;
            Ok((fd, in_proc))
        }
        Err(errno) => Err(errno.into()),
    }
}

/// Walk `directory` one component at a time, following links by hand and
/// standing in the task for `self` and `thread-self`.
fn walk(caller: &Caller<'_>, start: Option<&OwnedFd>, directory: &[u8]) -> io::Result<OwnedFd> {
    let root = || {
        rustix::fs::openat(
            CWD,
            "/",
            OFlags::PATH | OFlags::DIRECTORY | OFlags::CLOEXEC,
            Mode::empty(),
        )
        .map_err(io::Error::from)
    };
    let mut current = match start {
        Some(fd) if !directory.starts_with(b"/") => fd.as_fd().try_clone_to_owned()?,
        _ => root()?,
    };
    let mut pending: Vec<Vec<u8>> = directory
        .split(|&byte| byte == b'/')
        .filter(|component| !component.is_empty())
        .map(<[u8]>::to_vec)
        .rev()
        .collect();
    let mut followed = 0;
    while let Some(component) = pending.pop() {
        if component == b"." {
            continue;
        }
        if component == b".." {
            current = open_dir_at(&current, b"..")?;
            continue;
        }
        let in_proc_root = real_path(&current)? == Path::new("/proc");
        let component = match (in_proc_root, component.as_slice()) {
            (true, b"self") => caller.status()?.tgid.to_string().into_bytes(),
            (true, b"thread-self") => {
                let status = caller.status()?;
                pending.push(format!("{}", caller.tid).into_bytes());
                pending.push(b"task".to_vec());
                status.tgid.to_string().into_bytes()
            }
            _ => component,
        };
        let stat = rustix::fs::statat(&current, component.as_slice(), AtFlags::SYMLINK_NOFOLLOW)?;
        if FileType::from_raw_mode(stat.st_mode) == FileType::Symlink {
            followed += 1;
            if followed > MAX_SYMLINKS {
                return Err(io::Error::from_raw_os_error(libc::ELOOP));
            }
            let target = readlink_at_bytes(&current, component.as_slice())?;
            if target.starts_with(b"/") {
                current = root()?;
            }
            pending.extend(
                target
                    .split(|&byte| byte == b'/')
                    .filter(|part| !part.is_empty())
                    .map(<[u8]>::to_vec)
                    .rev(),
            );
        } else {
            current = open_dir_at(&current, &component)?;
        }
        caller.still_valid()?;
    }
    Ok(current)
}

fn open_dir_at(parent: &OwnedFd, name: &[u8]) -> io::Result<OwnedFd> {
    Ok(rustix::fs::openat(
        parent,
        name,
        OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?)
}

/// Outcome of the `statat` that [`follow_with_stat`] performed on the final
/// component.
pub(crate) enum FollowedStat {
    /// The non-symlink entry existed and its metadata was read.
    Present(rustix::fs::Stat),
    /// The entry did not exist (`ENOENT`).
    Missing,
    /// Not checked (e.g. symlink following was skipped or `place.in_proc`).
    Unchecked,
}

/// Follow symbolic links at the last component by hand, as the kernel would for
/// an operation that follows them, returning both the resolved [`Place`] and
/// the [`FollowedStat`] already read while checking whether the final component
/// is a symlink. A magic link is left alone: it is opened, not read.
pub(crate) fn follow_with_stat(
    caller: &Caller<'_>,
    mut place: Place,
    extra: ResolveFlags,
) -> io::Result<(Place, FollowedStat)> {
    for _ in 0..MAX_SYMLINKS {
        if place.in_proc {
            return Ok((place, FollowedStat::Unchecked));
        }
        let stat = match place.stat() {
            Ok(stat) => stat,
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                return Ok((place, FollowedStat::Missing));
            }
            Err(error) => return Err(error),
        };
        if FileType::from_raw_mode(stat.st_mode) != FileType::Symlink {
            return Ok((place, FollowedStat::Present(stat)));
        }
        if extra.contains(ResolveFlags::NO_SYMLINKS) {
            return Err(io::Error::from_raw_os_error(libc::ELOOP));
        }
        let target = readlink_at_bytes(&place.parent, place.name())?;
        place = resolve(caller, Base::Held(&place.parent), &target, extra)?;
    }
    Err(io::Error::from_raw_os_error(libc::ELOOP))
}

/// Follow symbolic links at the last component by hand, discarding the final
/// `statat` result.
pub(crate) fn follow(caller: &Caller<'_>, place: Place, extra: ResolveFlags) -> io::Result<Place> {
    follow_with_stat(caller, place, extra).map(|(place, _)| place)
}

/// The real path of the object a descriptor denotes, and what it is.
pub(crate) fn identify(fd: &OwnedFd) -> io::Result<(PathBuf, rustix::fs::Stat)> {
    let stat = rustix::fs::fstat(fd)?;
    Ok((real_path(fd)?, stat))
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    #[test]
    fn parse_status_extracts_fields_and_rejects_truncated_lines() {
        let sample = b"Name:\tcc1\nUmask:\t0027\nState:\tS (sleeping)\nTgid:\t4321\nPid:\t4322\nThreads:\t12\nSigQ:\t0/100\n";
        let parsed = parse_status(sample, false).unwrap();
        assert_eq!(parsed.tgid, 4321);
        assert_eq!(parsed.umask, 0o027);
        assert_eq!(parsed.threads, 12);

        // If the buffer stops mid-line on `Threads:\t1` before EOF (`complete = false`),
        // `parse_status` must not misread `12` as `1`.
        let truncated = b"Name:\tcc1\nUmask:\t0022\nTgid:\t99\nThreads:\t1";
        assert!(parse_status(truncated, false).is_none());
        let complete = parse_status(truncated, true).unwrap();
        assert_eq!(complete.threads, 1);

        let missing = b"Name:\tcc1\nUmask:\t0022\nTgid:\t99\n";
        assert!(parse_status(missing, true).is_none());
    }

    #[test]
    fn read_status_reads_current_process() {
        let status = read_status(std::process::id()).unwrap();
        assert_eq!(status.tgid, std::process::id());
        assert!(status.threads >= 1);
    }
}
