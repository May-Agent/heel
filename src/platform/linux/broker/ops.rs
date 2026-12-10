//! The calls the broker serves, one function each.
//!
//! Every call follows the same shape. The arguments are copied out of the
//! stopped process, the path is resolved against directories this process holds,
//! the denylist is checked against the name and the inode that resolved to, and
//! the call is then performed here, in the held directory, by this process. The
//! result goes back as the return value, or for an open as a descriptor
//! installed in the caller. Nothing is checked and then used by path.
//!
//! Errors are the exact errno of the call that failed, as the sandboxed
//! process would have seen it. A refusal by the policy is `EACCES`, which is what
//! Landlock reports for the same access.
//!
//! These functions run on workers whose descriptor table is their own (see
//! [`super::table`]), which is why opening and closing a file for the sandbox
//! leaves the embedder's locks alone. It also means that a path to one of the
//! worker's own descriptors is [`table::thread_fd_path`] and never
//! `/proc/self/fd/N`, that nothing here calls `tracing` (a
//! [`Diagnostic`] is handed to the launcher instead), and that nothing here
//! panics: the embedder's panic hook would run on a thread whose descriptor
//! numbers it knows nothing about.

use std::cell::Cell;
use std::ffi::OsStr;
use std::io;
use std::mem::MaybeUninit;
use std::os::fd::OwnedFd;
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

use rustix::fs::{
    AtFlags, CWD, FileType, Gid, Mode, OFlags, RenameFlags, ResolveFlags, Stat, Timestamps, Uid,
    XattrFlags,
};

use super::check::InodeId;
use super::diag::Diagnostic;
use super::filter::{Syscall, WRITE_OPEN_FLAGS};
use super::home::Context;
use super::net;
use super::notify::{self, PathBytes, Reply};
use super::pool::Kind;
use super::resolve::{self, AT_FDCWD, Base, Caller, FollowedStat, Place};
use super::sink::Operation;
use super::table::{self, StackPath};

/// A failed call, as the errno the caller sees.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Errno(pub i32);

impl From<io::Error> for Errno {
    fn from(error: io::Error) -> Self {
        Self(error.raw_os_error().unwrap_or(libc::EIO))
    }
}

impl From<rustix::io::Errno> for Errno {
    fn from(errno: rustix::io::Errno) -> Self {
        Self(errno.raw_os_error())
    }
}

pub(crate) type Out = Result<Reply, Errno>;

const EACCES: Errno = Errno(libc::EACCES);

/// `AT_SYMLINK_FOLLOW`.
const AT_SYMLINK_FOLLOW: u32 = 0x400;
/// `AT_SYMLINK_NOFOLLOW`.
const AT_SYMLINK_NOFOLLOW: u32 = 0x100;
/// `AT_EMPTY_PATH`.
const AT_EMPTY_PATH: u32 = 0x1000;
/// `AT_REMOVEDIR`.
const AT_REMOVEDIR: u32 = 0x200;
/// The longest extended attribute value the kernel accepts.
const XATTR_SIZE_MAX: usize = 65536;
/// The longest extended attribute name, with its terminator.
const XATTR_NAME_MAX: usize = 256;
/// `MAJOR(5)`/`MINOR(0)` of `/dev/tty`.
const DEV_TTY: (u32, u32) = (5, 0);

/// One call, with its arguments as the registers hold them.
pub(crate) struct Call<'a> {
    pub syscall: Syscall,
    pub args: [u64; 6],
    pub caller: &'a Caller<'a>,
}

impl Call<'_> {
    fn fd(&self, index: usize) -> i32 {
        self.args[index] as i32
    }

    fn word(&self, index: usize) -> u32 {
        self.args[index] as u32
    }

    fn address(&self, index: usize) -> u64 {
        self.args[index]
    }
}

/// Serve one call.
pub(crate) fn serve(ctx: &Context, call: &Call<'_>) -> Out {
    use Syscall as S;
    match call.syscall {
        // Opens decide whether they need `rename_lock` after checking flags:
        // read-only opens stay lock-free on the common `Reply::Continue` path.
        S::Open => return open(ctx, call, AT_FDCWD, 0, 1, 2, ResolveFlags::empty()),
        S::Openat => return open(ctx, call, call.fd(0), 1, 2, 3, ResolveFlags::empty()),
        S::Creat => {
            let flags = (libc::O_CREAT | libc::O_WRONLY | libc::O_TRUNC) as u32;
            return open_with(
                ctx,
                call,
                AT_FDCWD,
                0,
                flags,
                call.word(1),
                ResolveFlags::empty(),
            );
        }
        S::Openat2 => return open_how(ctx, call),
        S::Connect => return net::connect(ctx, call),
        _ => {}
    }
    let _held = ctx.shared().hold_for(call.syscall);
    match call.syscall {
        S::Open | S::Openat | S::Creat | S::Openat2 | S::Connect => unreachable!(),
        S::Mkdir => mkdir(ctx, call, AT_FDCWD, 0, 1),
        S::Mkdirat => mkdir(ctx, call, call.fd(0), 1, 2),
        S::Mknod => mknod(ctx, call, AT_FDCWD, 0, 1, 2),
        S::Mknodat => mknod(ctx, call, call.fd(0), 1, 2, 3),
        S::Symlink => symlink(ctx, call, 0, AT_FDCWD, 1),
        S::Symlinkat => symlink(ctx, call, 0, call.fd(1), 2),
        S::Link => link(ctx, call, (AT_FDCWD, 0), (AT_FDCWD, 1), 0),
        S::Linkat => link(ctx, call, (call.fd(0), 1), (call.fd(2), 3), call.word(4)),
        S::Rename => rename(ctx, call, (AT_FDCWD, 0), (AT_FDCWD, 1), 0),
        S::Renameat => rename(ctx, call, (call.fd(0), 1), (call.fd(2), 3), 0),
        S::Renameat2 => rename(ctx, call, (call.fd(0), 1), (call.fd(2), 3), call.word(4)),
        S::Unlink => unlink(ctx, call, AT_FDCWD, 0, 0),
        S::Unlinkat => unlink(ctx, call, call.fd(0), 1, call.word(2)),
        S::Rmdir => unlink(ctx, call, AT_FDCWD, 0, AT_REMOVEDIR),
        S::Truncate => truncate(ctx, call),
        S::Chmod => chmod(ctx, call, path_subject(AT_FDCWD, 0, true), call.word(1)),
        S::Fchmod => chmod(ctx, call, Subject::Fd(call.fd(0)), call.word(1)),
        S::Fchmodat => chmod(ctx, call, path_subject(call.fd(0), 1, true), call.word(2)),
        S::Fchmodat2 => {
            let flags = call.word(3);
            chmod(
                ctx,
                call,
                flagged_subject(call.fd(0), 1, flags),
                call.word(2),
            )
        }
        S::Chown => chown(ctx, call, path_subject(AT_FDCWD, 0, true), 1),
        S::Lchown => chown(ctx, call, path_subject(AT_FDCWD, 0, false), 1),
        S::Fchown => chown(ctx, call, Subject::Fd(call.fd(0)), 1),
        S::Fchownat => {
            let flags = call.word(4);
            chown(ctx, call, flagged_subject(call.fd(0), 1, flags), 2)
        }
        S::Setxattr | S::Lsetxattr => {
            let follow = call.syscall == S::Setxattr;
            set_xattr(
                ctx,
                call,
                path_subject(AT_FDCWD, 0, follow),
                XattrArgs::Registers,
            )
        }
        S::Fsetxattr => set_xattr(ctx, call, Subject::Fd(call.fd(0)), XattrArgs::Registers),
        S::Removexattr | S::Lremovexattr => {
            let follow = call.syscall == S::Removexattr;
            remove_xattr(ctx, call, path_subject(AT_FDCWD, 0, follow), 1)
        }
        S::Fremovexattr => remove_xattr(ctx, call, Subject::Fd(call.fd(0)), 1),
        S::Setxattrat => {
            let flags = call.word(2);
            set_xattr(
                ctx,
                call,
                flagged_subject(call.fd(0), 1, flags),
                XattrArgs::Struct,
            )
        }
        S::Removexattrat => {
            let flags = call.word(2);
            remove_xattr(ctx, call, flagged_subject(call.fd(0), 1, flags), 3)
        }
        S::Utime => utime(ctx, call, Times::Utime, path_subject(AT_FDCWD, 0, true), 1),
        S::Utimes => utime(
            ctx,
            call,
            Times::Timevals,
            path_subject(AT_FDCWD, 0, true),
            1,
        ),
        S::Futimesat => utime(
            ctx,
            call,
            Times::Timevals,
            path_subject(call.fd(0), 1, true),
            2,
        ),
        S::Utimensat => {
            let flags = call.word(3);
            let subject = if call.address(1) == 0 {
                Subject::Fd(call.fd(0))
            } else {
                flagged_subject(call.fd(0), 1, flags)
            };
            utime(ctx, call, Times::Timespecs, subject, 2)
        }
        S::Bind => net::bind(ctx, call),
    }
}

thread_local! {
    /// Cached file creation mask of this worker thread (which called
    /// `unshare(CLONE_FS)` at startup), avoiding redundant `umask(2)` syscalls.
    static WORKER_UMASK: Cell<Option<u32>> = const { Cell::new(None) };
}

/// Make this thread's file creation mask the caller's.
pub(crate) fn apply_umask(caller: &Caller<'_>) -> Result<(), Errno> {
    let umask = caller.status()?.umask;
    WORKER_UMASK.with(|cached| {
        if cached.get() != Some(umask) {
            rustix::process::umask(Mode::from_bits_truncate(umask));
            cached.set(Some(umask));
        }
    });
    Ok(())
}

/// Record a refusal and answer with it.
pub(crate) fn refuse(ctx: &Context, call: &Call<'_>, operation: Operation, target: &Path) -> Errno {
    let tgid = call
        .caller
        .status()
        .map_or(call.caller.tid, |status| status.tgid);
    let said = ctx
        .shared()
        .sink
        .record(operation, target, tgid, call.caller.tid);
    ctx.shared().say(said);
    EACCES
}

/// Answer a positive-allowlist write refusal: record it through [`refuse`] when
/// strict-mode filesystem auditing is enabled, otherwise return bare `EACCES`.
fn refuse_allowlist_write(
    ctx: &Context,
    call: &Call<'_>,
    audit: bool,
    operation: Operation,
    target: &Path,
) -> Errno {
    if audit {
        refuse(ctx, call, operation, target)
    } else {
        EACCES
    }
}

/// Check whether creating `target` in `place.parent_path` is permitted.
///
/// Matches native Linux VFS (`filename_create` / `lookup_one_qstr_excl`): when
/// the parent directory is not writable under the positive allowlist, an
/// already-existing entry whose path is visible under the policy — either
/// granted itself or an ancestor directory traversed to reach a grant (as
/// walked by `mkdir -p` / GNU `install -d`) — returns `EEXIST` instead of
/// `EACCES`. Ungranted sibling paths, missing paths, and denied paths never
/// reveal existence and return `EACCES` (recorded when strict auditing is
/// enabled).
fn check_create_parent_or_eexist(
    ctx: &Context,
    call: &Call<'_>,
    place: &Place,
    target: &Path,
) -> Result<bool, Errno> {
    let (parent_denied, target_visible, audit, is_anc) = {
        let g = ctx.shared().guard();
        if g.write_denied(target) {
            return Err(refuse(ctx, call, Operation::WriteCreate, target));
        }
        let parent_denied = !g.can_modify_dir(&place.parent_path);
        let target_visible = !g.read_denied(target)
            && (g.can_write(target) || g.can_read(target) || g.is_grant_ancestor(target));
        (
            parent_denied,
            target_visible,
            g.audit_strict_reads(),
            g.is_ancestor(&place.parent_path),
        )
    };
    if parent_denied {
        if target_visible && place.stat().is_ok() {
            return Err(Errno(libc::EEXIST));
        }
        return Err(refuse_allowlist_write(
            ctx,
            call,
            audit,
            Operation::WriteCreate,
            target,
        ));
    }
    Ok(is_anc)
}

/// Read the path in argument `index`.
fn path_argument(call: &Call<'_>, index: usize) -> Result<PathBytes, Errno> {
    Ok(call.caller.read_path(call.address(index))?)
}

fn place_of(
    call: &Call<'_>,
    dirfd: i32,
    index: usize,
    extra: ResolveFlags,
) -> Result<Place, Errno> {
    let path = path_argument(call, index)?;
    Ok(resolve::resolve(
        call.caller,
        Base::Dirfd(dirfd),
        &path,
        extra,
    )?)
}

fn mode_of(bits: u32) -> Mode {
    Mode::from_bits_truncate(bits & 0o7777)
}

fn is(stat: &Stat, kind: FileType) -> bool {
    FileType::from_raw_mode(stat.st_mode) == kind
}

fn identity(stat: &Stat) -> InodeId {
    (stat.st_dev, stat.st_ino)
}

// -- Opens ------------------------------------------------------------------

fn open(
    ctx: &Context,
    call: &Call<'_>,
    dirfd: i32,
    path: usize,
    flags: usize,
    mode: usize,
    resolve: ResolveFlags,
) -> Out {
    let dirfd = if dirfd == AT_FDCWD && call.syscall == Syscall::Open {
        AT_FDCWD
    } else {
        dirfd
    };
    open_with(
        ctx,
        call,
        dirfd,
        path,
        call.word(flags),
        call.word(mode),
        resolve,
    )
}

/// `openat2`, whose flags, mode and resolution flags are in a structure.
fn open_how(ctx: &Context, call: &Call<'_>) -> Out {
    let size = usize::try_from(call.args[3]).map_err(|_| Errno(libc::EINVAL))?;
    if !(24..=4096).contains(&size) {
        return Err(Errno(libc::EINVAL));
    }
    let mut stack_how = [0u8; 24];
    let heap_how;
    let how: &[u8] = if size == 24 {
        call.caller
            .read_bytes_into(call.address(2), &mut stack_how)?;
        &stack_how
    } else {
        heap_how = call.caller.read_bytes(call.address(2), size)?;
        if heap_how[24..].iter().any(|&byte| byte != 0) {
            return Err(Errno(libc::E2BIG));
        }
        &heap_how
    };
    let word = |at: usize| u64::from_ne_bytes(how[at..at + 8].try_into().unwrap_or_default());
    let resolve = ResolveFlags::from_bits_retain(word(16));
    open_with(
        ctx,
        call,
        call.fd(0),
        1,
        word(0) as u32,
        word(8) as u32,
        resolve,
    )
}

fn open_with(
    ctx: &Context,
    call: &Call<'_>,
    dirfd: i32,
    path: usize,
    flags: u32,
    mode: u32,
    resolve: ResolveFlags,
) -> Out {
    let by_path = flags & libc::O_PATH as u32 != 0;
    let tmpfile = flags & libc::O_TMPFILE as u32 == libc::O_TMPFILE as u32;
    if by_path || (flags & WRITE_OPEN_FLAGS == 0 && !tmpfile) {
        return open_read(ctx, call, dirfd, path, flags, resolve, by_path);
    }
    if tmpfile {
        return open_tmpfile(ctx, call, dirfd, path, flags, mode, resolve);
    }
    open_write(ctx, call, dirfd, path, flags, mode, resolve)
}

/// An open that only reads. The kernel and Landlock decide it, except that a
/// read of a credential store is refused here so it is recorded, and a directory
/// above one is opened here, because Landlock grants it nothing to list.
///
/// The common `Reply::Continue` path runs without acquiring `rename_lock`
/// because Landlock enforces the kernel open, and skips `still_valid()`
/// because `NOTIF_SEND` validates the notification id atomically in the kernel.
/// Absolute, symlink-following opens without extra `openat2` resolution flags
/// take a single-`openat2` + stack-`readlinkat_raw` fast path with no heap
/// allocation; anything that fails or needs special handling falls through to
/// `resolve::resolve` + `resolve::follow`. Refusals validate `still_valid()`
/// before recording, and the rare ancestor-directory open acquires `read_lock`
/// and re-resolves before opening in the broker's unrestricted domain.
fn open_read(
    ctx: &Context,
    call: &Call<'_>,
    dirfd: i32,
    path: usize,
    flags: u32,
    resolve_flags: ResolveFlags,
    by_path: bool,
) -> Out {
    let shared = ctx.shared();
    if !shared.guard().watches_reads() {
        return Ok(Reply::Continue);
    }
    let Ok(bytes) = notify::read_c_string(call.caller.tid, call.address(path)) else {
        return Ok(Reply::Continue);
    };
    if bytes.starts_with(b"/")
        && flags & libc::O_NOFOLLOW as u32 == 0
        && resolve_flags.is_empty()
        && let Ok(fd) = rustix::fs::openat2(
            CWD,
            &*bytes,
            OFlags::PATH | OFlags::CLOEXEC,
            Mode::empty(),
            ResolveFlags::NO_MAGICLINKS,
        )
    {
        const STACK_LEN: usize = 512;
        let mut stack = [MaybeUninit::<u8>::uninit(); STACK_LEN];
        let fd_path = table::thread_fd_path(&fd);
        if let Ok((real, _)) = rustix::fs::readlinkat_raw(CWD, fd_path.as_c_str(), &mut stack)
            && real.len() < STACK_LEN
        {
            let target = Path::new(OsStr::from_bytes(real));
            let g = shared.guard();
            let strict_denied = !by_path
                && g.audit_strict_reads()
                && !g.can_read(target)
                && !g.is_ancestor(target)
                && !matches!(
                    (shared.pty_slave_inode(), rustix::fs::fstat(&fd)),
                    (Some(slave), Ok(stat))
                        if is(&stat, FileType::CharacterDevice) && identity(&stat) == slave
                );
            if g.read_denied(target) || strict_denied {
                if call.caller.still_valid().is_err() {
                    return Ok(Reply::Continue);
                }
                return Err(refuse(ctx, call, Operation::ReadData, target));
            }
            if !g.is_ancestor(target) {
                return Ok(Reply::Continue);
            }
            drop(fd);
            return open_read_ancestor(ctx, call, dirfd, &bytes, flags, resolve_flags, by_path);
        }
    }
    // Anything this cannot resolve is the kernel's to answer.
    let Ok(mut place) = resolve::resolve(call.caller, Base::Dirfd(dirfd), &bytes, resolve_flags)
    else {
        return Ok(Reply::Continue);
    };
    if flags & libc::O_NOFOLLOW as u32 == 0 {
        match resolve::follow(call.caller, place, resolve_flags) {
            Ok(followed) => place = followed,
            Err(_) => return Ok(Reply::Continue),
        }
    }
    let target = place.target();
    let (denied, is_anc) = {
        let g = shared.guard();
        let is_anc = g.is_ancestor(&target);
        let strict_denied = !by_path
            && g.audit_strict_reads()
            && !g.can_read(&target)
            && !is_anc
            && !matches!(
                (
                    shared.pty_slave_inode(),
                    rustix::fs::statat(&place.parent, place.kernel_name(), AtFlags::SYMLINK_NOFOLLOW),
                ),
                (Some(slave), Ok(stat))
                    if is(&stat, FileType::CharacterDevice) && identity(&stat) == slave
            );
        (g.read_denied(&target) || strict_denied, is_anc)
    };
    if denied {
        if call.caller.still_valid().is_err() {
            return Ok(Reply::Continue);
        }
        return Err(refuse(ctx, call, Operation::ReadData, &target));
    }
    if is_anc {
        return open_read_ancestor(ctx, call, dirfd, &bytes, flags, resolve_flags, by_path);
    }
    Ok(Reply::Continue)
}

fn open_read_ancestor(
    ctx: &Context,
    call: &Call<'_>,
    dirfd: i32,
    bytes: &[u8],
    flags: u32,
    resolve_flags: ResolveFlags,
    by_path: bool,
) -> Out {
    if call.caller.still_valid().is_err() {
        return Ok(Reply::Continue);
    }
    let shared = ctx.shared();
    let _held = shared.read_lock();
    let Ok(mut place) = resolve::resolve(call.caller, Base::Dirfd(dirfd), bytes, resolve_flags)
    else {
        return Ok(Reply::Continue);
    };
    if flags & libc::O_NOFOLLOW as u32 == 0 {
        match resolve::follow(call.caller, place, resolve_flags) {
            Ok(followed) => place = followed,
            Err(_) => return Ok(Reply::Continue),
        }
    }
    let target = place.target();
    let (denied, is_anc) = {
        let g = shared.guard();
        let is_anc = g.is_ancestor(&target);
        let strict_denied = !by_path && g.audit_strict_reads() && !g.can_read(&target) && !is_anc;
        (g.read_denied(&target) || strict_denied, is_anc)
    };
    if denied {
        if call.caller.still_valid().is_err() {
            return Ok(Reply::Continue);
        }
        return Err(refuse(ctx, call, Operation::ReadData, &target));
    }
    if is_anc {
        let fd = rustix::fs::openat(
            &place.parent,
            place.kernel_name(),
            oflags(flags) | OFlags::NOCTTY | nofollow(&place),
            Mode::empty(),
        )?;
        return Ok(installed(fd, flags));
    }
    Ok(Reply::Continue)
}

fn oflags(flags: u32) -> OFlags {
    OFlags::from_bits_retain(flags & !(libc::O_CLOEXEC as u32 | libc::O_TRUNC as u32))
}

/// `O_NOFOLLOW` for every name but one on `procfs`, whose links the kernel
/// resolves for whoever follows them.
fn nofollow(place: &Place) -> OFlags {
    if place.in_proc {
        OFlags::empty()
    } else {
        OFlags::NOFOLLOW
    }
}

fn installed(fd: OwnedFd, flags: u32) -> Reply {
    let writable =
        (flags & libc::O_PATH as u32 == 0) && (flags & (libc::O_WRONLY | libc::O_RDWR) as u32 != 0);
    Reply::Fd {
        fd,
        cloexec: flags & libc::O_CLOEXEC as u32 != 0,
        writable,
    }
}

fn open_write(
    ctx: &Context,
    call: &Call<'_>,
    dirfd: i32,
    path: usize,
    flags: u32,
    mode: u32,
    resolve_flags: ResolveFlags,
) -> Out {
    let shared = ctx.shared();
    let _held = shared.read_lock();
    let bytes = path_argument(call, path)?;
    let mut place = resolve::resolve(call.caller, Base::Dirfd(dirfd), &bytes, resolve_flags)?;
    let creating = flags & libc::O_CREAT as u32 != 0;
    let exclusive = creating && flags & libc::O_EXCL as u32 != 0;
    let followed = if flags & libc::O_NOFOLLOW as u32 == 0 && !exclusive {
        let (next, stat) = resolve::follow_with_stat(call.caller, place, resolve_flags)?;
        place = next;
        stat
    } else {
        FollowedStat::Unchecked
    };
    let target = place.target();
    let operation = if creating {
        Operation::WriteCreate
    } else {
        Operation::WriteData
    };
    if shared.guard().write_denied(&target) {
        return Err(refuse(ctx, call, operation, &target));
    }

    let stat_result = match followed {
        FollowedStat::Present(stat) => Ok(stat),
        FollowedStat::Missing => Err(io::Error::from_raw_os_error(libc::ENOENT)),
        FollowedStat::Unchecked => place.stat(),
    };
    let exists = match stat_result {
        Ok(stat) => {
            {
                let g = shared.guard();
                if g.inode_denied(identity(&stat)) {
                    return Err(refuse(ctx, call, operation, &target));
                }
                if flags & libc::O_ACCMODE as u32 == libc::O_RDWR as u32 && g.read_denied(&target) {
                    return Err(refuse(ctx, call, Operation::ReadData, &target));
                }
                if is(&stat, FileType::CharacterDevice) {
                    let rdev = stat.st_rdev;
                    if (libc::major(rdev), libc::minor(rdev)) == DEV_TTY
                        || shared.pty_slave_inode() == Some(identity(&stat))
                    {
                        // Let the kernel open `/dev/tty` in the caller's own
                        // session context (resolving to its controlling
                        // terminal or `ENXIO`) or open this command's own PTY
                        // slave directly. The child's Landlock ruleset strips
                        // write rights from every non-TTY inode, so a racing
                        // symlink swap to another file is rejected by Landlock.
                        return Ok(Reply::Continue);
                    }
                }
                if place.in_proc
                    && is(&stat, FileType::Symlink)
                    && let Some(slave_inode) = shared.pty_slave_inode()
                    && let Ok(followed) =
                        rustix::fs::statat(&place.parent, place.kernel_name(), AtFlags::empty())
                    && is(&followed, FileType::CharacterDevice)
                    && identity(&followed) == slave_inode
                {
                    // `/dev/fd/N` and `/proc/self/fd/N` pointing at this
                    // command's own PTY slave: continue in the caller so the
                    // kernel opens the slave under the write-stripped Landlock
                    // ruleset (which permits writes only on `/dev/tty` and this
                    // command's slave inode).
                    return Ok(Reply::Continue);
                }
                if !g.can_write(&target) {
                    if exclusive
                        && !g.read_denied(&target)
                        && (g.can_read(&target) || g.is_grant_ancestor(&target))
                    {
                        return Err(Errno(libc::EEXIST));
                    }
                    return Err(refuse_allowlist_write(
                        ctx,
                        call,
                        g.audit_strict_reads(),
                        operation,
                        &target,
                    ));
                }
            }
            if is(&stat, FileType::Fifo) && flags & libc::O_NONBLOCK as u32 == 0 {
                ctx.ensure_spare_worker();
            }
            true
        }
        Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
            if !creating {
                return Err(Errno(libc::ENOENT));
            }
            let g = shared.guard();
            if !g.can_modify_dir(&place.parent_path) {
                return Err(refuse_allowlist_write(
                    ctx,
                    call,
                    g.audit_strict_reads(),
                    Operation::WriteCreate,
                    &target,
                ));
            }
            false
        }
        Err(error) => return Err(error.into()),
    };

    if creating
        && !exists
        && shared.guard().is_ancestor(&place.parent_path)
        && let Some(fd) = open_pooled(ctx, call, &place, flags, mode)?
    {
        return Ok(installed(fd, flags));
    }

    if creating && !exists {
        apply_umask(call.caller)?;
    }

    let fd = rustix::fs::openat(
        &place.parent,
        place.kernel_name(),
        oflags(flags) | OFlags::NOCTTY | nofollow(&place),
        mode_of(mode),
    )?;
    let stat = rustix::fs::fstat(&fd)?;
    if shared.guard().inode_denied(identity(&stat)) {
        return Err(refuse(ctx, call, operation, &target));
    }
    if !exists {
        casefold_check(ctx, call, &place, &stat)?;
    }
    finish_open(call, &fd, &stat, flags)?;
    Ok(installed(fd, flags))
}

/// What is left to do to an opened file: truncate it, and keep `/dev/tty` from
/// meaning this process's terminal.
fn finish_open(call: &Call<'_>, fd: &OwnedFd, stat: &Stat, flags: u32) -> Result<(), Errno> {
    if is(stat, FileType::CharacterDevice) {
        let rdev = stat.st_rdev;
        let (major, minor) = (libc::major(rdev), libc::minor(rdev));
        if (major, minor) == DEV_TTY && !same_terminal(call.caller)? {
            return Err(Errno(libc::ENXIO));
        }
    }
    if flags & libc::O_TRUNC as u32 != 0 && is(stat, FileType::RegularFile) {
        rustix::fs::ftruncate(fd, 0)?;
    }
    Ok(())
}

/// The controlling terminal of `/proc/<pid>/stat`, which is its seventh field.
fn terminal_of(stat: &str) -> Option<i64> {
    let after_name = &stat[stat.rfind(')')? + 1..];
    after_name.split_whitespace().nth(4)?.parse().ok()
}

/// Whether the caller's controlling terminal is the one `/dev/tty` means in this
/// process, so the broker does not hand it a terminal it is not attached to.
fn same_terminal(caller: &Caller<'_>) -> Result<bool, Errno> {
    let theirs = std::fs::read_to_string(StackPath::proc_stat(caller.tid))?;
    caller.still_valid()?;
    let ours = std::fs::read_to_string("/proc/thread-self/stat")?;
    Ok(match (terminal_of(&theirs), terminal_of(&ours)) {
        (Some(theirs), Some(ours)) => theirs != 0 && theirs == ours,
        _ => false,
    })
}

fn open_tmpfile(
    ctx: &Context,
    call: &Call<'_>,
    dirfd: i32,
    path: usize,
    flags: u32,
    mode: u32,
    resolve_flags: ResolveFlags,
) -> Out {
    let _held = ctx.shared().read_lock();
    let mut bytes = path_argument(call, path)?;
    bytes.extend_from_slice(b"/.");
    let place = resolve::resolve(call.caller, Base::Dirfd(dirfd), &bytes, resolve_flags)?;
    {
        let g = ctx.shared().guard();
        if g.write_denied(&place.parent_path) {
            return Err(refuse(
                ctx,
                call,
                Operation::WriteCreate,
                &place.parent_path,
            ));
        }
        if !g.can_modify_dir(&place.parent_path) {
            return Err(refuse_allowlist_write(
                ctx,
                call,
                g.audit_strict_reads(),
                Operation::WriteCreate,
                &place.parent_path,
            ));
        }
    }
    apply_umask(call.caller)?;
    let fd = rustix::fs::openat(
        &place.parent,
        ".",
        oflags(flags) | OFlags::NOCTTY,
        mode_of(mode),
    )?;
    Ok(installed(fd, flags))
}

// -- New entries above a denied path -----------------------------------------

/// Whether the directory `parent` has a default ACL, which a created entry
/// would take its permissions from and which the pooled inode cannot reproduce.
fn has_default_acl(parent: &OwnedFd) -> bool {
    let path = table::thread_fd_path(parent);
    let mut probe: [u8; 0] = [];
    matches!(
        rustix::fs::getxattr(path.as_c_str(), "system.posix_acl_default", &mut probe),
        Ok(size) if size > 0
    )
}

/// Move a pooled inode into `place` and make it what a creation there would
/// have made. `Ok(None)` when no pool serves the directory.
fn pooled(ctx: &Context, place: &Place, kind: Kind) -> Result<Option<(OwnedFd, Stat)>, Errno> {
    let shared = ctx.shared();
    let Some(pool) = &shared.pool else {
        return Ok(None);
    };
    let entry = match pool.acquire(&place.parent_path, kind) {
        Ok(entry) => entry,
        Err(false) => return Ok(None),
        Err(true) => {
            shared.say(
                Diagnostic::error(pool.describe(kind))
                    .field("directory", place.parent_path.display()),
            );
            return Err(Errno(libc::ENOSPC));
        }
    };
    if has_default_acl(&place.parent) {
        pool.restore(entry);
        return Err(Errno(libc::EOPNOTSUPP));
    }
    let (pool_dir, pool_name) = pool.place(&entry);
    let held = rustix::fs::openat(
        pool_dir,
        pool_name,
        OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC,
        Mode::empty(),
    )?;
    if let Err(errno) = rustix::fs::renameat_with(
        pool_dir,
        pool_name,
        &place.parent,
        place.kernel_name(),
        RenameFlags::NOREPLACE,
    ) {
        pool.restore(entry);
        return Err(errno.into());
    }
    let stat = rustix::fs::fstat(&held)?;
    Ok(Some((held, stat)))
}

/// Give a pooled inode the owner group, permissions and times a new entry in its
/// directory has.
fn settle(
    ctx: &Context,
    call: &Call<'_>,
    place: &Place,
    held: &OwnedFd,
    mode: u32,
    directory: bool,
) -> Result<(), Errno> {
    let _ = ctx;
    let parent = rustix::fs::fstat(&place.parent)?;
    let setgid = parent.st_mode & libc::S_ISGID != 0;
    let umask = call.caller.status()?.umask;
    let mut bits = mode & 0o7777 & !umask;
    if directory && setgid {
        bits |= libc::S_ISGID;
    }
    let path = table::thread_fd_path(held);
    rustix::fs::chmodat(
        CWD,
        path.as_c_str(),
        Mode::from_bits_truncate(bits),
        AtFlags::empty(),
    )?;
    if setgid {
        rustix::fs::chownat(
            CWD,
            path.as_c_str(),
            None,
            Gid::from_raw(parent.st_gid).into(),
            AtFlags::empty(),
        )?;
    }
    let now = rustix::fs::Timespec {
        tv_sec: 0,
        tv_nsec: libc::UTIME_NOW as _,
    };
    rustix::fs::utimensat(
        CWD,
        path.as_c_str(),
        &Timestamps {
            last_access: now,
            last_modification: now,
        },
        AtFlags::empty(),
    )?;
    Ok(())
}

fn open_pooled(
    ctx: &Context,
    call: &Call<'_>,
    place: &Place,
    flags: u32,
    mode: u32,
) -> Result<Option<OwnedFd>, Errno> {
    let Some((held, stat)) = pooled(ctx, place, Kind::File)? else {
        return Ok(None);
    };
    let fd = rustix::fs::openat(
        &place.parent,
        place.kernel_name(),
        oflags(flags) & !(OFlags::CREATE | OFlags::EXCL) | OFlags::NOCTTY | OFlags::NOFOLLOW,
        Mode::empty(),
    )?;
    settle(ctx, call, place, &held, mode, false)?;
    casefold_check(ctx, call, place, &stat)?;
    Ok(Some(fd))
}

/// After an entry was created in a directory with denied names in it, check that
/// none of them now resolves to it, which is what a directory that folds case
/// does when the new name differs from a denied one only in case. The filesystem
/// is asked, so no folding rules are written down here.
pub(crate) fn casefold_check(
    ctx: &Context,
    call: &Call<'_>,
    place: &Place,
    created: &Stat,
) -> Result<(), Errno> {
    let denied = ctx.shared().guard().denied_names(&place.parent_path);
    if denied.is_empty() {
        return Ok(());
    }
    for name in denied {
        if name.as_slice() == place.name() {
            continue;
        }
        let Ok(stat) =
            rustix::fs::statat(&place.parent, name.as_slice(), AtFlags::SYMLINK_NOFOLLOW)
        else {
            continue;
        };
        if identity(&stat) == identity(created) {
            let _ = rustix::fs::unlinkat(&place.parent, place.kernel_name(), AtFlags::empty())
                .or_else(|_| {
                    rustix::fs::unlinkat(&place.parent, place.kernel_name(), AtFlags::REMOVEDIR)
                });
            let target = place.parent_path.join(OsStr::from_bytes(name));
            return Err(refuse(ctx, call, Operation::WriteCreate, &target));
        }
    }
    Ok(())
}

// -- Creation ----------------------------------------------------------------

fn mkdir(ctx: &Context, call: &Call<'_>, dirfd: i32, path: usize, mode: usize) -> Out {
    let place = place_of(call, dirfd, path, ResolveFlags::empty())?;
    let target = place.target();
    let is_anc = check_create_parent_or_eexist(ctx, call, &place, &target)?;
    let mode = call.word(mode);
    if is_anc && let Some((held, stat)) = pooled(ctx, &place, Kind::Directory)? {
        settle(ctx, call, &place, &held, mode, true)?;
        casefold_check(ctx, call, &place, &stat)?;
        return Ok(Reply::Value(0));
    }
    apply_umask(call.caller)?;
    rustix::fs::mkdirat(&place.parent, place.kernel_name(), mode_of(mode))?;
    if let Ok(stat) = place.stat() {
        casefold_check(ctx, call, &place, &stat)?;
    }
    Ok(Reply::Value(0))
}

fn mknod(
    ctx: &Context,
    call: &Call<'_>,
    dirfd: i32,
    path: usize,
    mode: usize,
    device: usize,
) -> Out {
    let place = place_of(call, dirfd, path, ResolveFlags::empty())?;
    let target = place.target();
    let is_anc = check_create_parent_or_eexist(ctx, call, &place, &target)?;
    let mode = call.word(mode);
    let kind = match mode & libc::S_IFMT {
        0 => FileType::RegularFile,
        _ => FileType::from_raw_mode(mode),
    };
    if kind == FileType::RegularFile
        && is_anc
        && let Some((held, stat)) = pooled(ctx, &place, Kind::File)?
    {
        settle(ctx, call, &place, &held, mode, false)?;
        casefold_check(ctx, call, &place, &stat)?;
        return Ok(Reply::Value(0));
    }
    apply_umask(call.caller)?;
    rustix::fs::mknodat(
        &place.parent,
        place.kernel_name(),
        kind,
        mode_of(mode),
        call.args[device],
    )?;
    if let Ok(stat) = place.stat() {
        casefold_check(ctx, call, &place, &stat)?;
    }
    Ok(Reply::Value(0))
}

fn symlink(ctx: &Context, call: &Call<'_>, target: usize, dirfd: i32, path: usize) -> Out {
    let contents = path_argument(call, target)?;
    let place = place_of(call, dirfd, path, ResolveFlags::empty())?;
    let name = place.target();
    let _ = check_create_parent_or_eexist(ctx, call, &place, &name)?;
    rustix::fs::symlinkat(&*contents, &place.parent, place.kernel_name())?;
    if let Ok(stat) = place.stat() {
        casefold_check(ctx, call, &place, &stat)?;
    }
    Ok(Reply::Value(0))
}

fn link(ctx: &Context, call: &Call<'_>, old: (i32, usize), new: (i32, usize), flags: u32) -> Out {
    let destination = place_of(call, new.0, new.1, ResolveFlags::empty())?;
    let name = destination.target();
    let _ = check_create_parent_or_eexist(ctx, call, &destination, &name)?;

    let old_path = path_argument(call, old.1)?;
    let linked = if old_path.is_empty() && flags & AT_EMPTY_PATH != 0 {
        // A file named by a descriptor, as `O_TMPFILE` files are linked in.
        let held = if old.0 == AT_FDCWD {
            call.caller.base(AT_FDCWD)?
        } else {
            call.caller.reopen(old.0)?
        };
        let (path, stat) = resolve::identify(&held)?;
        check_source(ctx, call, &path, &stat)?;
        rustix::fs::linkat(
            CWD,
            table::thread_fd_path(&held).as_c_str(),
            &destination.parent,
            destination.kernel_name(),
            AtFlags::SYMLINK_FOLLOW,
        )
    } else {
        let mut source = resolve::resolve(
            call.caller,
            Base::Dirfd(old.0),
            &old_path,
            ResolveFlags::empty(),
        )?;
        let follow = flags & AT_SYMLINK_FOLLOW != 0;
        let stat = if follow {
            let (next, followed) =
                resolve::follow_with_stat(call.caller, source, ResolveFlags::empty())?;
            source = next;
            match followed {
                FollowedStat::Present(stat) => stat,
                FollowedStat::Missing => return Err(Errno(libc::ENOENT)),
                FollowedStat::Unchecked => {
                    rustix::fs::statat(&source.parent, source.kernel_name(), AtFlags::empty())?
                }
            }
        } else {
            rustix::fs::statat(
                &source.parent,
                source.kernel_name(),
                AtFlags::SYMLINK_NOFOLLOW,
            )?
        };
        check_source(ctx, call, &source.target(), &stat)?;
        rustix::fs::linkat(
            &source.parent,
            source.kernel_name(),
            &destination.parent,
            destination.kernel_name(),
            if follow {
                AtFlags::SYMLINK_FOLLOW
            } else {
                AtFlags::empty()
            },
        )
    };
    linked?;
    if let Ok(stat) = destination.stat() {
        casefold_check(ctx, call, &destination, &stat)?;
    }
    Ok(Reply::Value(0))
}

/// A hard link makes the same file reachable under a name the policy does not
/// cover, so a file in a denied tree, or with a name in one, is not linked.
fn check_source(ctx: &Context, call: &Call<'_>, path: &Path, stat: &Stat) -> Result<(), Errno> {
    let denied = {
        let guard = ctx.shared().guard();
        guard.write_denied(path) || guard.read_denied(path) || guard.inode_denied(identity(stat))
    };
    if denied {
        return Err(refuse(ctx, call, Operation::WriteCreate, path));
    }
    Ok(())
}

fn rename(ctx: &Context, call: &Call<'_>, old: (i32, usize), new: (i32, usize), flags: u32) -> Out {
    let shared = ctx.shared();
    let source = place_of(call, old.0, old.1, ResolveFlags::empty())?;
    let destination = place_of(call, new.0, new.1, ResolveFlags::empty())?;
    let (from, to) = (source.target(), destination.target());
    let cross_into_anc = {
        let g = shared.guard();
        if g.removal_denied(&from) {
            return Err(refuse(ctx, call, Operation::WriteUnlink, &from));
        }
        if g.removal_denied(&to) {
            return Err(refuse(ctx, call, Operation::WriteCreate, &to));
        }
        if !g.can_modify_dir(&source.parent_path) {
            return Err(refuse_allowlist_write(
                ctx,
                call,
                g.audit_strict_reads(),
                Operation::WriteUnlink,
                &from,
            ));
        }
        if !g.can_modify_dir(&destination.parent_path) {
            return Err(refuse_allowlist_write(
                ctx,
                call,
                g.audit_strict_reads(),
                Operation::WriteCreate,
                &to,
            ));
        }
        g.is_ancestor(&destination.parent_path)
            && source.parent_path != destination.parent_path
            && !g.is_ancestor(&source.parent_path)
    };
    if cross_into_anc
        && let Ok(stat) = source.stat()
        && (is(&stat, FileType::RegularFile) || is(&stat, FileType::Directory))
    {
        return Err(Errno(libc::EXDEV));
    }
    rustix::fs::renameat_with(
        &source.parent,
        source.kernel_name(),
        &destination.parent,
        destination.kernel_name(),
        RenameFlags::from_bits_retain(flags),
    )?;
    if let Ok(stat) = destination.stat() {
        casefold_check(ctx, call, &destination, &stat)?;
    }
    Ok(Reply::Value(0))
}

fn unlink(ctx: &Context, call: &Call<'_>, dirfd: i32, path: usize, flags: u32) -> Out {
    let place = place_of(call, dirfd, path, ResolveFlags::empty())?;
    let target = place.target();
    {
        let g = ctx.shared().guard();
        if g.removal_denied(&target) {
            return Err(refuse(ctx, call, Operation::WriteUnlink, &target));
        }
        if !g.can_modify_dir(&place.parent_path) {
            return Err(refuse_allowlist_write(
                ctx,
                call,
                g.audit_strict_reads(),
                Operation::WriteUnlink,
                &target,
            ));
        }
    }
    let at = if flags & AT_REMOVEDIR != 0 {
        AtFlags::REMOVEDIR
    } else {
        AtFlags::empty()
    };
    rustix::fs::unlinkat(&place.parent, place.kernel_name(), at)?;
    Ok(Reply::Value(0))
}

fn truncate(ctx: &Context, call: &Call<'_>) -> Out {
    let shared = ctx.shared();
    let place = place_of(call, AT_FDCWD, 0, ResolveFlags::empty())?;
    let (place, followed) = resolve::follow_with_stat(call.caller, place, ResolveFlags::empty())?;
    let target = place.target();
    if shared.guard().write_denied(&target) {
        return Err(refuse(ctx, call, Operation::WriteData, &target));
    }
    let stat = match followed {
        FollowedStat::Present(stat) => Some(stat),
        FollowedStat::Missing => None,
        FollowedStat::Unchecked => place.stat().ok(),
    };
    if let Some(stat) = stat
        && shared.guard().inode_denied(identity(&stat))
    {
        return Err(refuse(ctx, call, Operation::WriteData, &target));
    }
    {
        let g = shared.guard();
        if !g.can_write(&target) {
            return Err(refuse_allowlist_write(
                ctx,
                call,
                g.audit_strict_reads(),
                Operation::WriteData,
                &target,
            ));
        }
    }
    let length = u64::try_from(call.args[1] as i64).map_err(|_| Errno(libc::EINVAL))?;
    let fd = rustix::fs::openat(
        &place.parent,
        place.kernel_name(),
        OFlags::WRONLY | OFlags::NONBLOCK | OFlags::NOCTTY | OFlags::CLOEXEC | nofollow(&place),
        Mode::empty(),
    )?;
    rustix::fs::ftruncate(&fd, length)?;
    Ok(Reply::Value(0))
}

// -- Metadata ----------------------------------------------------------------

/// What a metadata call names.
enum Subject {
    /// A path; `follow` says whether a link at its end is followed.
    Path {
        dirfd: i32,
        path: usize,
        follow: bool,
        empty: bool,
    },
    /// An open descriptor of the caller.
    Fd(i32),
}

fn path_subject(dirfd: i32, path: usize, follow: bool) -> Subject {
    Subject::Path {
        dirfd,
        path,
        follow,
        empty: false,
    }
}

/// A path whose handling follows the `AT_` flags the caller passed.
fn flagged_subject(dirfd: i32, path: usize, flags: u32) -> Subject {
    Subject::Path {
        dirfd,
        path,
        follow: flags & AT_SYMLINK_NOFOLLOW == 0,
        empty: flags & AT_EMPTY_PATH != 0,
    }
}

/// The object a metadata call acts on, held so that it is the one checked.
struct Held {
    fd: OwnedFd,
    stat: Stat,
    /// The name, for the calls that can act on a symbolic link itself.
    place: Option<Place>,
}

impl Held {
    fn proc_path(&self) -> StackPath {
        table::thread_fd_path(&self.fd)
    }

    fn is_symlink(&self) -> bool {
        is(&self.stat, FileType::Symlink)
    }
}

fn hold_subject(
    ctx: &Context,
    call: &Call<'_>,
    subject: &Subject,
    operation: Operation,
) -> Result<Held, Errno> {
    let (fd, place) = match *subject {
        Subject::Fd(fd) => (call.caller.reopen(fd)?, None),
        Subject::Path {
            dirfd,
            path,
            follow,
            empty,
        } => {
            let bytes = path_argument(call, path)?;
            if bytes.is_empty() && empty {
                let fd = if dirfd == AT_FDCWD {
                    call.caller.base(AT_FDCWD)?
                } else {
                    call.caller.reopen(dirfd)?
                };
                (fd, None)
            } else {
                let mut place = resolve::resolve(
                    call.caller,
                    Base::Dirfd(dirfd),
                    &bytes,
                    ResolveFlags::empty(),
                )?;
                if follow {
                    place = resolve::follow(call.caller, place, ResolveFlags::empty())?;
                }
                let fd = rustix::fs::openat(
                    &place.parent,
                    place.kernel_name(),
                    OFlags::PATH
                        | OFlags::CLOEXEC
                        | if follow {
                            OFlags::empty()
                        } else {
                            nofollow(&place)
                        }
                        | if follow && !place.in_proc {
                            OFlags::NOFOLLOW
                        } else {
                            OFlags::empty()
                        },
                    Mode::empty(),
                )?;
                (fd, Some(place))
            }
        }
    };
    let (path, stat) = resolve::identify(&fd)?;
    call.caller.still_valid()?;
    {
        let guard = ctx.shared().guard();
        if guard.write_denied(&path) || guard.inode_denied(identity(&stat)) {
            return Err(refuse(ctx, call, operation, &path));
        }
        if !guard.can_write(&path) {
            return Err(refuse_allowlist_write(
                ctx,
                call,
                guard.audit_strict_reads(),
                operation,
                &path,
            ));
        }
    }
    Ok(Held { fd, stat, place })
}

fn chmod(ctx: &Context, call: &Call<'_>, subject: Subject, mode: u32) -> Out {
    let held = hold_subject(ctx, call, &subject, Operation::WriteMode)?;
    if held.is_symlink() {
        return Err(Errno(if matches!(subject, Subject::Fd(_)) {
            libc::EBADF
        } else {
            libc::EOPNOTSUPP
        }));
    }
    rustix::fs::chmodat(
        CWD,
        held.proc_path().as_c_str(),
        mode_of(mode),
        AtFlags::empty(),
    )?;
    Ok(Reply::Value(0))
}

fn chown(ctx: &Context, call: &Call<'_>, subject: Subject, ids: usize) -> Out {
    let held = hold_subject(ctx, call, &subject, Operation::WriteOwner)?;
    let user = Some(call.word(ids))
        .filter(|&id| id != u32::MAX)
        .map(Uid::from_raw);
    let group = Some(call.word(ids + 1))
        .filter(|&id| id != u32::MAX)
        .map(Gid::from_raw);
    match (&held.place, held.is_symlink()) {
        (Some(place), true) => rustix::fs::chownat(
            &place.parent,
            place.kernel_name(),
            user,
            group,
            AtFlags::SYMLINK_NOFOLLOW,
        )?,
        (None, true) => return Err(Errno(libc::EBADF)),
        (_, false) => rustix::fs::chownat(
            CWD,
            held.proc_path().as_c_str(),
            user,
            group,
            AtFlags::empty(),
        )?,
    }
    Ok(Reply::Value(0))
}

/// How a time call spells the times it sets.
#[derive(Clone, Copy)]
enum Times {
    /// `utimensat`: two `timespec`.
    Timespecs,
    /// `utimes` and `futimesat`: two `timeval`.
    Timevals,
    /// `utime`: a `utimbuf` of two seconds.
    Utime,
}

fn read_times(call: &Call<'_>, kind: Times, index: usize) -> Result<Timestamps, Errno> {
    let now = rustix::fs::Timespec {
        tv_sec: 0,
        tv_nsec: libc::UTIME_NOW as _,
    };
    let address = call.address(index);
    if address == 0 {
        return Ok(Timestamps {
            last_access: now,
            last_modification: now,
        });
    }
    let length = match kind {
        Times::Timespecs | Times::Timevals => 32,
        Times::Utime => 16,
    };
    let mut bytes = [0u8; 32];
    call.caller.read_bytes_into(address, &mut bytes[..length])?;
    let word = |at: usize| i64::from_ne_bytes(bytes[at..at + 8].try_into().unwrap_or_default());
    let stamp = |seconds: i64, fraction: i64| rustix::fs::Timespec {
        tv_sec: seconds,
        tv_nsec: fraction as _,
    };
    Ok(match kind {
        Times::Timespecs => Timestamps {
            last_access: stamp(word(0), word(8)),
            last_modification: stamp(word(16), word(24)),
        },
        Times::Timevals => Timestamps {
            last_access: stamp(word(0), word(8).saturating_mul(1000)),
            last_modification: stamp(word(16), word(24).saturating_mul(1000)),
        },
        Times::Utime => Timestamps {
            last_access: stamp(word(0), 0),
            last_modification: stamp(word(8), 0),
        },
    })
}

fn utime(ctx: &Context, call: &Call<'_>, kind: Times, subject: Subject, times: usize) -> Out {
    let timestamps = read_times(call, kind, times)?;
    let held = hold_subject(ctx, call, &subject, Operation::WriteTimes)?;
    match (&held.place, held.is_symlink()) {
        (Some(place), true) => rustix::fs::utimensat(
            &place.parent,
            place.kernel_name(),
            &timestamps,
            AtFlags::SYMLINK_NOFOLLOW,
        )?,
        (None, true) => return Err(Errno(libc::EBADF)),
        (_, false) => {
            rustix::fs::utimensat(
                CWD,
                held.proc_path().as_c_str(),
                &timestamps,
                AtFlags::empty(),
            )?;
        }
    }
    Ok(Reply::Value(0))
}

/// Where the value and flags of `setxattr` are.
#[derive(Clone, Copy)]
enum XattrArgs {
    /// `setxattr(path, name, value, size, flags)`.
    Registers,
    /// `setxattrat(dfd, path, at_flags, name, args, size)`.
    Struct,
}

fn xattr_name(call: &Call<'_>, index: usize) -> Result<PathBytes, Errno> {
    let name = call.caller.read_path(call.address(index))?;
    if name.is_empty() || name.len() >= XATTR_NAME_MAX {
        return Err(Errno(libc::ERANGE));
    }
    Ok(name)
}

fn set_xattr(ctx: &Context, call: &Call<'_>, subject: Subject, args: XattrArgs) -> Out {
    // The name, value and flags are copied before the subject is resolved.
    let (name, value, flags) = match args {
        XattrArgs::Registers => {
            let size = call.args[3] as usize;
            if size > XATTR_SIZE_MAX {
                return Err(Errno(libc::E2BIG));
            }
            (
                xattr_name(call, 1)?,
                call.caller.read_bytes(call.address(2), size)?,
                call.word(4),
            )
        }
        XattrArgs::Struct => {
            let usize_ = call.args[5] as usize;
            if usize_ < 16 {
                return Err(Errno(libc::EINVAL));
            }
            let mut header = [0u8; 16];
            call.caller.read_bytes_into(call.address(4), &mut header)?;
            let value_address = u64::from_ne_bytes(header[0..8].try_into().unwrap_or_default());
            let size = u32::from_ne_bytes(header[8..12].try_into().unwrap_or_default()) as usize;
            let flags = u32::from_ne_bytes(header[12..16].try_into().unwrap_or_default());
            if size > XATTR_SIZE_MAX {
                return Err(Errno(libc::E2BIG));
            }
            (
                xattr_name(call, 3)?,
                call.caller.read_bytes(value_address, size)?,
                flags,
            )
        }
    };
    let held = hold_subject(ctx, call, &subject, Operation::WriteXattr)?;
    if held.is_symlink() {
        return Err(Errno(libc::EPERM));
    }
    rustix::fs::setxattr(
        held.proc_path().as_c_str(),
        &*name,
        &value,
        XattrFlags::from_bits_retain(flags),
    )?;
    Ok(Reply::Value(0))
}

fn remove_xattr(ctx: &Context, call: &Call<'_>, subject: Subject, name: usize) -> Out {
    let name = xattr_name(call, name)?;
    let held = hold_subject(ctx, call, &subject, Operation::WriteXattr)?;
    if held.is_symlink() {
        return Err(Errno(libc::EPERM));
    }
    rustix::fs::removexattr(held.proc_path().as_c_str(), &*name)?;
    Ok(Reply::Value(0))
}
