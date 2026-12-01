//! The home thread of a broker, and the workers it starts.
//!
//! The home thread owns a descriptor table of its own ([`super::table`]), and so
//! do the workers: they are created with `CLONE_FILES`, which shares the table of
//! the thread that creates them. Everything that opens a file for the sandbox,
//! and closes its own copy once the sandbox has the descriptor, happens in that
//! table, where the close cannot release a POSIX lock the embedder holds. It is
//! also why none of this code calls `tracing`: it builds a
//! [`Diagnostic`] and hands it to the [`Outbox`], whose thread is in the
//! embedder's table.
//!
//! The launcher sends each sandboxed process's seccomp listener over a socket.
//! The home thread builds the [`Serving`] for it, starts its workers, and
//! acknowledges. When the launcher is gone the socket reaches its end and the home
//! thread returns; the workers go on until their listener is orphaned.

use std::io;
use std::net::Ipv4Addr;
use std::ops::Deref;
use std::os::fd::{AsFd, OwnedFd};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, Sender};
use std::sync::{Arc, PoisonError, RwLock, RwLockReadGuard, RwLockWriteGuard};

use super::check::{Guard, InodeId};
use super::diag::{Diagnostic, Outbox};
use super::filter::{self, Syscall};
use super::notify::{Listener, Reply};
use super::ops::{self, Call, Errno};
use super::pool::{Pool, PoolPlan};
use super::resolve::Caller;
use super::sink::DenialSink;
use super::table;

/// The most threads that serve one sandbox, however many calls block.
const MAX_WORKERS: usize = 256;

/// Resources shared by every command tree inside one sandbox.
#[derive(Debug)]
pub(crate) struct Home {
    pub(super) pool: Option<Pool>,
    pub(super) sink: Arc<DenialSink>,
    rename_lock: RwLock<()>,
    proxy_port: Option<u16>,
    allow_loopback_outbound: bool,
    pub(super) sync_wake_up: bool,
    diagnostics: Outbox,
}

/// Per-command policy snapshot paired with the sandbox's shared [`Home`].
#[derive(Debug)]
pub(crate) struct Shared {
    guard: Arc<Guard>,
    pty_slave_inode: Option<InodeId>,
    home: Arc<Home>,
}

impl Deref for Shared {
    type Target = Home;

    fn deref(&self) -> &Self::Target {
        &self.home
    }
}

/// The lock a call holds while it is served.
pub(crate) enum Held<'a> {
    /// Taken by mutating calls other than rename.
    Shared(#[allow(dead_code)] RwLockReadGuard<'a, ()>),
    /// Taken by a rename, so that no name changes under a call that checked it.
    Exclusive(#[allow(dead_code)] RwLockWriteGuard<'a, ()>),
}

impl Shared {
    /// Launch-time policy guard for this command tree.
    pub(crate) fn guard(&self) -> &Guard {
        &self.guard
    }

    /// Device and inode of this command's own PTY slave, when spawned with a PTY.
    pub(crate) fn pty_slave_inode(&self) -> Option<InodeId> {
        self.pty_slave_inode
    }

    /// Lock for serving `syscall`.
    pub(crate) fn hold_for(&self, syscall: Syscall) -> Held<'_> {
        if matches!(
            syscall,
            Syscall::Rename | Syscall::Renameat | Syscall::Renameat2
        ) {
            self.exclusive_lock()
        } else {
            self.read_lock()
        }
    }

    /// The shared side of the lock, for a call that acts on a file.
    pub(crate) fn read_lock(&self) -> Held<'_> {
        Held::Shared(
            self.home
                .rename_lock
                .read()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// The exclusive side of the lock, blocking concurrent directory mutations
    /// while a rename or continued `connect` resolves its pathname in the kernel.
    pub(crate) fn exclusive_lock(&self) -> Held<'_> {
        Held::Exclusive(
            self.home
                .rename_lock
                .write()
                .unwrap_or_else(PoisonError::into_inner),
        )
    }

    /// Whether a connection to `ip:port` is the one the sandbox may make.
    pub(crate) fn proxy_reachable(&self, ip: Ipv4Addr, port: u16) -> bool {
        ip == crate::network::PROXY_ADDRESS && self.home.proxy_port == Some(port)
    }

    /// Whether direct outbound connections to loopback addresses are permitted.
    pub(crate) fn loopback_outbound_allowed(&self) -> bool {
        self.home.allow_loopback_outbound
    }

    /// Hand a diagnostic to the thread that emits them. Never waits.
    pub(crate) fn say(&self, diagnostic: Diagnostic) {
        self.home.diagnostics.say(diagnostic);
    }
}

/// The listener of one sandboxed process tree and the threads serving it.
#[derive(Debug)]
struct Serving {
    listener: Listener,
    shared: Arc<Shared>,
    idle: AtomicUsize,
    threads: AtomicUsize,
    base: usize,
}

/// What a handler needs to serve one call.
pub(crate) struct Context<'a> {
    serving: &'a Arc<Serving>,
    after_continue:
        std::cell::Cell<Option<(u32, Option<Held<'a>>, super::resolve::FrozenSiblings)>>,
}

impl<'a> Context<'a> {
    pub(crate) fn shared(&self) -> &'a Shared {
        &self.serving.shared
    }

    /// Keep `held` and `frozen` across `SECCOMP_USER_NOTIF_FLAG_CONTINUE` until
    /// `tid` has finished or settled in its `connect` call, preventing a
    /// concurrent sibling thread or brokered `symlink`/`rename` from mutating
    /// the address buffer, socket fd, or pathname between check and lookup.
    pub(crate) fn hold_across_continue(
        &self,
        tid: u32,
        held: Option<Held<'a>>,
        frozen: super::resolve::FrozenSiblings,
    ) {
        self.after_continue.set(Some((tid, held, frozen)));
    }

    /// Make sure another thread is listening before this one blocks in a call
    /// that can take long, so that it never holds up the others.
    pub(crate) fn ensure_spare_worker(&self) {
        if self.serving.idle.load(Ordering::Acquire) == 0
            && self.serving.threads.load(Ordering::Acquire) < MAX_WORKERS
            && let Err(error) = spawn_worker(self.serving)
        {
            self.serving
                .shared
                .say(Diagnostic::error("broker: cannot start a worker").field("error", error));
        }
    }
}

fn spawn_worker(serving: &Arc<Serving>) -> io::Result<()> {
    serving.threads.fetch_add(1, Ordering::AcqRel);
    serving.idle.fetch_add(1, Ordering::AcqRel);
    let worker = Arc::clone(serving);
    let spawned = std::thread::Builder::new()
        .name("heel-broker".to_owned())
        .spawn(move || work(&worker));
    if let Err(error) = spawned {
        serving.threads.fetch_sub(1, Ordering::AcqRel);
        serving.idle.fetch_sub(1, Ordering::AcqRel);
        return Err(error);
    }
    Ok(())
}

fn work(serving: &Arc<Serving>) {
    // A thread of its own working directory and file creation mask, so serving
    // one call never changes what another sees.
    // SAFETY: `unshare(CLONE_FS)` takes a flag and touches only this thread.
    if unsafe { libc::unshare(libc::CLONE_FS) } != 0 {
        serving.shared.say(
            Diagnostic::error("broker: unshare(CLONE_FS) failed")
                .field("error", io::Error::last_os_error()),
        );
        serving.threads.fetch_sub(1, Ordering::AcqRel);
        serving.idle.fetch_sub(1, Ordering::AcqRel);
        return;
    }
    loop {
        match serving.listener.recv() {
            Ok(notification) => {
                serving.idle.fetch_sub(1, Ordering::AcqRel);
                serve(serving, &notification);
                let idle = serving.idle.fetch_add(1, Ordering::AcqRel) + 1;
                if serving.threads.load(Ordering::Acquire) > serving.base && idle > 1 {
                    break;
                }
            }
            Err(error) if error.raw_os_error() == Some(libc::EINTR) => {}
            Err(error) if error.raw_os_error() == Some(libc::ENOENT) => {
                if serving.listener.is_orphaned() {
                    break;
                }
            }
            Err(error) => {
                serving
                    .shared
                    .say(Diagnostic::error("broker: receive failed").field("error", error));
                break;
            }
        }
    }
    serving.idle.fetch_sub(1, Ordering::AcqRel);
    serving.threads.fetch_sub(1, Ordering::AcqRel);
}

fn serve(serving: &Arc<Serving>, notification: &libc::seccomp_notif) {
    let listener = &serving.listener;
    let id = notification.id;
    let Some(syscall) = filter::classify(notification.data.nr) else {
        serving.shared.say(
            Diagnostic::error("broker: a call the filter does not name")
                .field("nr", notification.data.nr),
        );
        let _ = listener.reply(id, Reply::Errno(libc::ENOSYS));
        return;
    };
    let caller = Caller::new(listener, id, notification.pid);
    let call = Call {
        syscall,
        args: notification.data.args,
        caller: &caller,
    };
    let context = Context {
        serving,
        after_continue: std::cell::Cell::new(None),
    };
    let reply = match ops::serve(&context, &call) {
        Ok(reply) => reply,
        Err(Errno(errno)) => Reply::Errno(errno),
    };
    let after_continue = context.after_continue.take();
    if let Err(error) = listener.reply(id, reply)
        && error.raw_os_error() != Some(libc::ENOENT)
    {
        serving
            .shared
            .say(Diagnostic::debug("broker: reply failed").field("error", error));
    }
    if let Some((tid, _held, _frozen)) = after_continue {
        wait_connect_settled(tid, i64::from(notification.data.nr));
    }
}

/// Wait briefly after `SECCOMP_USER_NOTIF_FLAG_CONTINUE` until `tid` leaves
/// `connect` (common case: microseconds under `SYNC_WAKE_UP`) or up to 5 ms if
/// the peer's listen backlog is full (`unix_find_other` runs at the very start
/// of `unix_stream_connect` before any backlog wait).
fn wait_connect_settled(tid: u32, connect_nr: i64) {
    let path = table::StackPath::proc_syscall(tid);
    let deadline = std::time::Instant::now() + std::time::Duration::from_millis(5);
    let mut buf = [std::mem::MaybeUninit::<u8>::uninit(); 128];
    for spin in 0u32.. {
        let Ok(fd) = rustix::fs::openat(
            rustix::fs::CWD,
            path.as_c_str(),
            rustix::fs::OFlags::RDONLY | rustix::fs::OFlags::CLOEXEC,
            rustix::fs::Mode::empty(),
        ) else {
            break;
        };
        let Ok((init, _)) = rustix::io::read(&fd, &mut buf) else {
            break;
        };
        let first = init
            .split(|&b| b.is_ascii_whitespace())
            .find(|part| !part.is_empty())
            .and_then(|part| std::str::from_utf8(part).ok())
            .and_then(|part| part.parse::<i64>().ok());
        if first != Some(connect_nr) {
            break;
        }
        if std::time::Instant::now() >= deadline {
            break;
        }
        if spin < 8 {
            std::thread::yield_now();
        } else {
            std::thread::sleep(std::time::Duration::from_micros(50));
        }
    }
}

/// Commands sent from the launcher to the home thread alongside socket fds.
pub(super) enum HomeCommand {
    Adopt {
        guard: Arc<Guard>,
        pty_slave_inode: Option<InodeId>,
    },
    GrantPool {
        reply: Sender<crate::error::Result<()>>,
    },
}

/// What the home thread builds what it shares from.
pub(super) struct Setup {
    pub(super) pool: Option<PoolPlan>,
    pub(super) sink: Arc<DenialSink>,
    pub(super) proxy_port: Option<u16>,
    pub(super) allow_loopback_outbound: bool,
    pub(super) sync_wake_up: bool,
    pub(super) diagnostics: Outbox,
    pub(super) commands: Receiver<HomeCommand>,
}

/// Build what the workers share, from the pool's plan and the pool's
/// descriptors, which arrive first.
fn build(socket: &OwnedFd, setup: &mut Setup) -> io::Result<Arc<Home>> {
    let pool = match setup.pool.take() {
        Some(plan) => {
            let held = table::recv_fds(socket.as_fd())?.ok_or_else(|| {
                io::Error::other("the launcher ended before it sent the inode pool's directories")
            })?;
            Some(
                Pool::from_parts(plan, held)
                    .map_err(|error| io::Error::other(error.to_string()))?,
            )
        }
        None => None,
    };
    Ok(Arc::new(Home {
        pool,
        sink: Arc::clone(&setup.sink),
        rename_lock: RwLock::new(()),
        proxy_port: setup.proxy_port,
        allow_loopback_outbound: setup.allow_loopback_outbound,
        sync_wake_up: setup.sync_wake_up,
        diagnostics: setup.diagnostics.clone(),
    }))
}

/// Start serving the listener a sandboxed process sent.
fn adopt(
    home: &Arc<Home>,
    guard: Arc<Guard>,
    pty_slave_inode: Option<InodeId>,
    listener: Vec<OwnedFd>,
    workers: usize,
) -> io::Result<()> {
    let [listener] = <[OwnedFd; 1]>::try_from(listener)
        .map_err(|_| io::Error::other("a message carried more than one listener"))?;
    let listener = Listener::new(listener);
    if home.sync_wake_up {
        listener.set_sync_wake_up()?;
    }
    let shared = Arc::new(Shared {
        guard,
        pty_slave_inode,
        home: Arc::clone(home),
    });
    let serving = Arc::new(Serving {
        listener,
        shared,
        idle: AtomicUsize::new(0),
        threads: AtomicUsize::new(0),
        base: workers,
    });
    for _ in 0..workers {
        spawn_worker(&serving)?;
    }
    Ok(())
}

/// The home thread: build the shared state, say so, then serve every listener
/// the launcher sends until its end of the socket closes.
pub(super) fn run(socket: &OwnedFd, mut setup: Setup, acknowledge: &Sender<io::Result<()>>) {
    let home = match build(socket, &mut setup) {
        Ok(home) => home,
        Err(error) => {
            let _ = acknowledge.send(Err(error));
            return;
        }
    };
    let _ = acknowledge.send(Ok(()));
    let workers = std::thread::available_parallelism().map_or(2, usize::from);
    let abi = crate::platform::linux::landlock_rules::REQUIRED_ABI;
    let reads = crate::platform::linux::landlock_rules::read_rights(abi);
    while let Ok(command) = setup.commands.recv() {
        match command {
            HomeCommand::Adopt {
                guard,
                pty_slave_inode,
            } => match table::recv_fds(socket.as_fd()) {
                Ok(Some(listener)) => {
                    let _ =
                        acknowledge.send(adopt(&home, guard, pty_slave_inode, listener, workers));
                }
                Ok(None) => return,
                Err(error) => {
                    let _ = acknowledge.send(Err(error));
                    return;
                }
            },
            HomeCommand::GrantPool { reply } => {
                let res = (|| -> crate::error::Result<()> {
                    let received = table::recv_fds(socket.as_fd())
                        .map_err(|err| crate::error::Error::InitFailed(err.to_string()))?
                        .ok_or_else(|| {
                            crate::error::Error::InitFailed(
                                "the launcher ended before sending the ruleset descriptor"
                                    .to_owned(),
                            )
                        })?;
                    let [ruleset_fd] = <[OwnedFd; 1]>::try_from(received).map_err(|_| {
                        crate::error::Error::InitFailed(
                            "expected a single ruleset descriptor".to_owned(),
                        )
                    })?;
                    if let Some(pool) = &home.pool {
                        pool.grant_remaining(&mut |fd, access| {
                            let access = access & reads;
                            if access.is_empty() {
                                Ok(())
                            } else {
                                crate::platform::linux::landlock_rules::add_inode_to_ruleset_fd(
                                    ruleset_fd.as_fd(),
                                    fd,
                                    access,
                                    abi,
                                )
                            }
                        })?;
                    }
                    Ok(())
                })();
                let _ = reply.send(res);
            }
        }
    }
}
