//! The handle a caller holds on a sandboxed process.
//!
//! Unix backends spawn through `std::process::Command`, which cannot express an
//! AppContainer launch: Windows needs process and thread attributes that
//! `std::process` does not expose, so its backend carries a handle of its own.
//! [`ProcessHandle`] is what the two have in common, and [`PlatformChild`]
//! selects between them at compile time rather than behind a trait object.
//!
//! Standard streams are plain [`File`]s on both platforms. `std::process` hands
//! out its own stream types, but the Windows launcher produces pipe handles, and
//! one type for both keeps the public API from changing shape per platform.

use std::fs::File;
use std::io::{self, Read};
use std::process::{ExitStatus, Output};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use blocking::unblock;

use crate::error::Result;
use crate::sandbox::ProcessTracker;

/// A live handle to one spawned process.
pub(crate) trait ProcessHandle: Send + Sync + std::fmt::Debug + 'static {
    /// The process identifier on the host.
    fn id(&self) -> u32;

    /// The process identifier as observed inside the sandbox.
    fn sandbox_id(&self) -> u32 {
        self.id()
    }

    /// Block until the process exits and return its exit status.
    ///
    /// Safe to call concurrently with [`signal_kill`](Self::signal_kill),
    /// [`try_wait`](Self::try_wait), and other [`wait`](Self::wait) calls.
    /// Once the process has exited, later calls return the cached status.
    fn wait(&self) -> io::Result<ExitStatus>;

    /// Report the exit status if the process has already exited, without
    /// blocking.
    fn try_wait(&self) -> io::Result<Option<ExitStatus>>;

    /// Signal the process and every process it spawned to terminate, without
    /// waiting on a concurrent [`wait`](Self::wait).
    ///
    /// Killing an already-exited process succeeds: the caller wants it gone,
    /// and it is.
    fn signal_kill(&self) -> io::Result<()>;

    /// The pipe connected to the process's standard input, if it has one.
    fn stdin(&mut self) -> &mut Option<File>;

    /// The pipe connected to the process's standard output, if it has one.
    fn stdout(&mut self) -> &mut Option<File>;

    /// The pipe connected to the process's standard error, if it has one.
    fn stderr(&mut self) -> &mut Option<File>;
}

/// The process handle this platform's backend produces.
#[cfg(unix)]
pub(crate) type PlatformChild = unix::UnixChild;

/// The process handle this platform's backend produces.
#[cfg(windows)]
pub(crate) type PlatformChild = crate::platform::windows::AppContainerChild;

/// Recover a mutex guard even if a previous holder panicked.
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Preserve an `io::Error`'s OS code or kind when fanning out to multiple waiters.
fn clone_io_error(error: &io::Error) -> io::Error {
    if let Some(code) = error.raw_os_error() {
        io::Error::from_raw_os_error(code)
    } else {
        io::Error::new(error.kind(), error.to_string())
    }
}

#[derive(Debug)]
enum WaitState {
    Idle,
    Waiting(Vec<async_channel::Sender<io::Result<ExitStatus>>>),
    Exited(ExitStatus),
}

/// Shared process lifecycle state backing both [`Child`] and [`ChildControl`].
///
/// Keeping the platform handle behind an `Arc` lets [`Child::wait`] stay
/// cancel-safe across timeouts without losing the handle, ensures at most one
/// blocking waiter thread runs per child even across repeated cancellations,
/// and lets [`ChildControl::kill`] signal the process while another task is
/// waiting for it.
#[derive(Debug)]
struct SharedProcess {
    platform: Arc<PlatformChild>,
    tracker: Mutex<Option<ProcessTracker>>,
    pid: u32,
    sandbox_pid: u32,
    wait: Mutex<WaitState>,
}

impl SharedProcess {
    fn new(platform: PlatformChild) -> Arc<Self> {
        let pid = platform.id();
        let sandbox_pid = platform.sandbox_id();
        Arc::new(Self {
            platform: Arc::new(platform),
            tracker: Mutex::new(None),
            pid,
            sandbox_pid,
            wait: Mutex::new(WaitState::Idle),
        })
    }

    fn set_tracker(&self, tracker: ProcessTracker) {
        *lock(&self.tracker) = Some(tracker);
    }

    fn unregister(&self) {
        if let Some(tracker) = lock(&self.tracker).take() {
            tracker.unregister(self.pid);
        }
    }

    fn finish_exit(&self, status: ExitStatus) {
        self.unregister();
        let waiters = {
            let mut state = lock(&self.wait);
            match std::mem::replace(&mut *state, WaitState::Exited(status)) {
                WaitState::Waiting(waiters) => waiters,
                WaitState::Idle | WaitState::Exited(_) => Vec::new(),
            }
        };
        for tx in waiters {
            let _ = tx.try_send(Ok(status));
        }
    }

    fn drive_wait(&self) {
        match self.platform.wait() {
            Ok(status) => self.finish_exit(status),
            Err(error) => {
                let waiters = {
                    let mut state = lock(&self.wait);
                    match &mut *state {
                        WaitState::Waiting(_) => {
                            let WaitState::Waiting(waiters) =
                                std::mem::replace(&mut *state, WaitState::Idle)
                            else {
                                unreachable!()
                            };
                            waiters
                        }
                        WaitState::Idle | WaitState::Exited(_) => Vec::new(),
                    }
                };
                for tx in waiters {
                    let _ = tx.try_send(Err(clone_io_error(&error)));
                }
            }
        }
    }

    async fn wait_async(self: &Arc<Self>) -> Result<ExitStatus> {
        let receiver = {
            let mut state = lock(&self.wait);
            match &mut *state {
                WaitState::Exited(status) => return Ok(*status),
                WaitState::Waiting(waiters) => {
                    waiters.retain(|tx| !tx.is_closed());
                    let (tx, rx) = async_channel::bounded(1);
                    waiters.push(tx);
                    rx
                }
                WaitState::Idle => {
                    let (tx, rx) = async_channel::bounded(1);
                    *state = WaitState::Waiting(vec![tx]);
                    let shared = Arc::clone(self);
                    unblock(move || shared.drive_wait()).detach();
                    rx
                }
            }
        };

        match receiver.recv().await {
            Ok(Ok(status)) => Ok(status),
            Ok(Err(error)) => Err(error.into()),
            Err(_) => Err(io::Error::other("child process waiter ended unexpectedly").into()),
        }
    }

    fn try_wait(&self) -> Result<Option<ExitStatus>> {
        if let WaitState::Exited(status) = *lock(&self.wait) {
            return Ok(Some(status));
        }
        let status = self.platform.try_wait()?;
        if let Some(status) = status {
            self.finish_exit(status);
        }
        Ok(status)
    }

    fn kill_sync(&self) -> Result<()> {
        if matches!(*lock(&self.wait), WaitState::Exited(_)) {
            return Ok(());
        }
        self.platform.signal_kill()?;
        let status = self.platform.wait()?;
        self.finish_exit(status);
        Ok(())
    }

    async fn kill_async(self: &Arc<Self>) -> Result<()> {
        if matches!(*lock(&self.wait), WaitState::Exited(_)) {
            return Ok(());
        }
        let platform = Arc::clone(&self.platform);
        unblock(move || platform.signal_kill()).await?;
        let _ = self.wait_async().await?;
        Ok(())
    }

    async fn wait_with_pipes(
        self: &Arc<Self>,
        stdout: Option<File>,
        stderr: Option<File>,
    ) -> Result<Output> {
        let (status, (stdout, stderr)) = futures_lite::future::zip(
            self.wait_async(),
            futures_lite::future::zip(drain_pipe(stdout), drain_pipe(stderr)),
        )
        .await;

        Ok(Output {
            status: status?,
            stdout: stdout?,
            stderr: stderr?,
        })
    }
}

/// A cloneable handle for waiting on or killing a [`Child`] concurrently.
///
/// Obtained from [`Child::control`]. One task can wait on the child (or drain
/// its output via [`Child::wait_with_output`]) while another uses this handle
/// to inspect or terminate it without contending on a shared lock.
#[derive(Clone, Debug)]
pub struct ChildControl {
    shared: Arc<SharedProcess>,
}

impl ChildControl {
    /// The process ID on the host.
    pub fn id(&self) -> u32 {
        self.shared.pid
    }

    /// The process ID inside the sandbox's own PID namespace.
    pub fn sandbox_id(&self) -> u32 {
        self.shared.sandbox_pid
    }

    /// Wait for the child to exit.
    ///
    /// Unlike [`Child::wait`], this does not own or close the child's standard
    /// input pipe. Cancel-safe: dropping the future leaves the process handle
    /// intact.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting on the child fails.
    pub async fn wait(&self) -> Result<ExitStatus> {
        self.shared.wait_async().await
    }

    /// Check whether the child has exited, without blocking.
    ///
    /// # Errors
    ///
    /// Returns an error if checking the child's status fails.
    pub fn try_wait(&self) -> Result<Option<ExitStatus>> {
        self.shared.try_wait()
    }

    /// Kill the child and everything it spawned, then wait for it to exit.
    ///
    /// Safe to call while another task is awaiting [`Child::wait`],
    /// [`Child::wait_with_output`], or [`ChildControl::wait`].
    ///
    /// # Errors
    ///
    /// Returns an error if terminating or reaping the child fails.
    pub async fn kill(&self) -> Result<()> {
        self.shared.kill_async().await
    }
}

/// A spawned child process in the sandbox.
#[derive(Debug)]
pub struct Child {
    shared: Arc<SharedProcess>,
    stdin: Option<File>,
    stdout: Option<File>,
    stderr: Option<File>,
}

impl Child {
    /// Wrap a freshly spawned process.
    pub(crate) fn new(mut inner: PlatformChild) -> Self {
        let stdin = inner.stdin().take();
        let stdout = inner.stdout().take();
        let stderr = inner.stderr().take();
        Self {
            shared: SharedProcess::new(inner),
            stdin,
            stdout,
            stderr,
        }
    }

    /// Register the child with the sandbox, so that dropping it kills the child.
    pub(crate) fn with_tracker(self, tracker: ProcessTracker) -> Self {
        self.shared.set_tracker(tracker);
        self
    }

    /// Obtain a cloneable handle that can observe or kill this child while
    /// another task is waiting on it.
    pub fn control(&self) -> ChildControl {
        ChildControl {
            shared: Arc::clone(&self.shared),
        }
    }

    /// Release the sandbox's claim on a child that was reaped elsewhere.
    #[cfg(target_os = "linux")]
    pub(crate) fn forget_reaped(&mut self) {
        self.shared.unregister();
    }

    /// Access the child's standard input.
    pub fn stdin(&mut self) -> Option<&mut File> {
        self.stdin.as_mut()
    }

    /// Access the child's standard output.
    pub fn stdout(&mut self) -> Option<&mut File> {
        self.stdout.as_mut()
    }

    /// Access the child's standard error.
    pub fn stderr(&mut self) -> Option<&mut File> {
        self.stderr.as_mut()
    }

    /// Take ownership of the child's standard input.
    pub fn take_stdin(&mut self) -> Option<File> {
        self.stdin.take()
    }

    /// Take ownership of the child's standard output.
    pub fn take_stdout(&mut self) -> Option<File> {
        self.stdout.take()
    }

    /// Take ownership of the child's standard error.
    pub fn take_stderr(&mut self) -> Option<File> {
        self.stderr.take()
    }

    /// The process ID on the host.
    pub fn id(&self) -> u32 {
        self.shared.pid
    }

    /// The process ID inside the sandbox's own PID namespace.
    ///
    /// On macOS, Windows, and host-access sandboxes this equals [`Child::id`].
    /// On confined Linux sandboxes this is the PID observed by commands running
    /// inside the sandbox (`$$`, `/proc`, and `kill`).
    pub fn sandbox_id(&self) -> u32 {
        self.shared.sandbox_pid
    }

    /// Extract the underlying blocking waiter for a supervisor reaper.
    #[cfg(target_os = "linux")]
    pub(crate) fn take_reaper(&mut self) -> Box<dyn FnOnce() -> io::Result<ExitStatus> + Send> {
        let shared = Arc::clone(&self.shared);
        shared.unregister();
        Box::new(move || {
            let status = shared.platform.wait()?;
            shared.finish_exit(status);
            Ok(status)
        })
    }

    /// Wait for the child to exit.
    ///
    /// Closes the child's piped standard input, if still owned by `Child`,
    /// before waiting so a process reading until EOF does not deadlock. Callers
    /// that want to keep writing to standard input while waiting should detach
    /// it first via [`Child::take_stdin`].
    ///
    /// Cancel-safe: dropping the returned future leaves the process handle
    /// intact so [`Child::kill`], [`Child::try_wait`], or another
    /// [`Child::wait`] call continues to work.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting fails.
    pub async fn wait(&mut self) -> Result<ExitStatus> {
        // Closing standard input releases a child that is blocked reading it.
        drop(self.stdin.take());
        self.shared.wait_async().await
    }

    /// Wait for the child to exit and collect everything it wrote.
    ///
    /// Closes piped standard input and drains standard output and standard
    /// error concurrently on blocking threads while waiting for the process to
    /// exit. Waiting or reading one pipe to completion first would deadlock as
    /// soon as a child fills the other pipe buffer.
    ///
    /// # Errors
    ///
    /// Returns an error if waiting or reading either pipe fails.
    pub async fn wait_with_output(mut self) -> Result<Output> {
        // Closing standard input releases a child that is blocked reading it.
        drop(self.stdin.take());
        let stdout = self.stdout.take();
        let stderr = self.stderr.take();
        self.shared.wait_with_pipes(stdout, stderr).await
    }

    /// Kill the child and everything it spawned, then reap it.
    ///
    /// # Errors
    ///
    /// Returns an error if killing fails for a reason other than the process
    /// already being gone.
    pub fn kill(&mut self) -> Result<()> {
        self.shared.kill_sync()
    }

    /// Check whether the child has exited, without blocking.
    ///
    /// Unlike [`Child::wait`], this does not close standard input.
    ///
    /// # Errors
    ///
    /// Returns an error if checking the child's status fails.
    pub fn try_wait(&mut self) -> Result<Option<ExitStatus>> {
        self.shared.try_wait()
    }
}

/// Read a pipe to end of file off the async executor, or return nothing when
/// there is no pipe.
async fn drain_pipe(pipe: Option<File>) -> io::Result<Vec<u8>> {
    let Some(mut pipe) = pipe else {
        return Ok(Vec::new());
    };
    unblock(move || {
        let mut buffer = Vec::new();
        pipe.read_to_end(&mut buffer)?;
        Ok(buffer)
    })
    .await
}

#[cfg(unix)]
pub(crate) mod unix {
    //! The process handle for Unix backends (either direct `std::process` or a persistent runner).

    use std::os::fd::OwnedFd;
    use std::sync::{Condvar, Mutex, PoisonError};

    use super::{ExitStatus, File, ProcessHandle, io, lock};
    #[cfg(any(target_os = "macos", target_os = "linux"))]
    use crate::platform::runner::RunnerChild;

    /// A child spawned either directly on the host or inside a persistent sandbox runner.
    #[derive(Debug)]
    pub(crate) enum UnixChild {
        Direct(DirectUnixChild),
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        Runner(RunnerChild),
    }

    #[derive(Debug)]
    struct DirectState {
        inner: std::process::Child,
        status: Option<ExitStatus>,
        waiter_active: bool,
    }

    /// A child spawned directly by `std::process::Command`.
    #[derive(Debug)]
    pub(crate) struct DirectUnixChild {
        pid: u32,
        state: Mutex<DirectState>,
        exited: Condvar,
        stdin: Option<File>,
        stdout: Option<File>,
        stderr: Option<File>,
    }

    /// Block until `pid` exits without reaping it, keeping `pid` unrecyclable
    /// until the caller reaps under `DirectUnixChild::state`.
    fn wait_without_reaping(pid: u32) -> io::Result<()> {
        let mut info: libc::siginfo_t = {
            // SAFETY: `siginfo_t` is a plain C struct populated by `waitid`.
            unsafe { std::mem::zeroed() }
        };
        loop {
            // SAFETY: `pid` is an unreaped child owned by this handle, `info` is
            // valid writable memory, and `WNOWAIT` leaves the zombie unreaped so
            // the kernel cannot recycle `pid` before we reap under the mutex.
            let rc = unsafe {
                libc::waitid(
                    libc::P_PID,
                    libc::id_t::from(pid),
                    &raw mut info,
                    libc::WEXITED | libc::WNOWAIT,
                )
            };
            if rc == 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(libc::EINTR) {
                return Err(error);
            }
        }
    }

    impl DirectUnixChild {
        fn wait(&self) -> io::Result<ExitStatus> {
            let mut state = lock(&self.state);
            loop {
                if let Some(status) = state.status {
                    return Ok(status);
                }
                if !state.waiter_active {
                    state.waiter_active = true;
                    break;
                }
                state = self
                    .exited
                    .wait(state)
                    .unwrap_or_else(PoisonError::into_inner);
            }
            drop(state);

            let ready = wait_without_reaping(self.pid);

            let mut state = lock(&self.state);
            let result = match ready {
                Ok(()) => match state.inner.wait() {
                    Ok(status) => {
                        state.status = Some(status);
                        Ok(status)
                    }
                    Err(error) => Err(error),
                },
                Err(error) => {
                    if let Some(status) = state.status {
                        Ok(status)
                    } else {
                        Err(error)
                    }
                }
            };
            state.waiter_active = false;
            self.exited.notify_all();
            result
        }

        fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
            let mut state = lock(&self.state);
            if let Some(status) = state.status {
                return Ok(Some(status));
            }
            // Do not reap while a waiter thread is inside (or entering) `waitid`:
            // reaping here could allow the kernel to recycle `self.pid` before
            // that `waitid` completes. The active waiter reaps as soon as the
            // child exits and records `state.status`.
            if state.waiter_active {
                return Ok(None);
            }
            let status = state.inner.try_wait()?;
            if let Some(status) = status {
                state.status = Some(status);
                self.exited.notify_all();
            }
            Ok(status)
        }

        fn signal_kill(&self) -> io::Result<()> {
            let state = lock(&self.state);
            if state.status.is_some() {
                return Ok(());
            }
            // SAFETY: every reap goes through `self.state` and `state.status` is
            // still `None`, so `self.pid` is guaranteed to be our unreaped child
            // (never recycled). A negative PID targets the process group created
            // at spawn, which is this child and its descendants.
            let result = unsafe { libc::kill(-(self.pid as i32), libc::SIGKILL) };
            if result != 0 {
                let error = io::Error::last_os_error();
                if error.raw_os_error() != Some(libc::ESRCH) {
                    return Err(error);
                }
            }
            Ok(())
        }
    }

    impl UnixChild {
        /// Adopt a freshly spawned host process.
        pub(crate) fn new(mut inner: std::process::Child) -> Self {
            let pid = inner.id();
            let stdin = inner
                .stdin
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe)));
            let stdout = inner
                .stdout
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe)));
            let stderr = inner
                .stderr
                .take()
                .map(|pipe| File::from(OwnedFd::from(pipe)));
            Self::Direct(DirectUnixChild {
                pid,
                state: Mutex::new(DirectState {
                    inner,
                    status: None,
                    waiter_active: false,
                }),
                exited: Condvar::new(),
                stdin,
                stdout,
                stderr,
            })
        }

        /// Adopt a process spawned by the persistent in-sandbox runner.
        #[cfg(any(target_os = "macos", target_os = "linux"))]
        pub(crate) fn from_runner(child: RunnerChild) -> Self {
            Self::Runner(child)
        }
    }

    impl ProcessHandle for UnixChild {
        fn id(&self) -> u32 {
            match self {
                Self::Direct(c) => c.pid,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.id(),
            }
        }

        fn sandbox_id(&self) -> u32 {
            match self {
                Self::Direct(c) => c.pid,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.sandbox_id(),
            }
        }

        fn wait(&self) -> io::Result<ExitStatus> {
            match self {
                Self::Direct(c) => c.wait(),
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.wait(),
            }
        }

        fn try_wait(&self) -> io::Result<Option<ExitStatus>> {
            match self {
                Self::Direct(c) => c.try_wait(),
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.try_wait(),
            }
        }

        fn signal_kill(&self) -> io::Result<()> {
            match self {
                Self::Direct(c) => c.signal_kill(),
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.signal_kill(),
            }
        }

        fn stdin(&mut self) -> &mut Option<File> {
            match self {
                Self::Direct(c) => &mut c.stdin,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.stdin(),
            }
        }

        fn stdout(&mut self) -> &mut Option<File> {
            match self {
                Self::Direct(c) => &mut c.stdout,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.stdout(),
            }
        }

        fn stderr(&mut self) -> &mut Option<File> {
            match self {
                Self::Direct(c) => &mut c.stderr,
                #[cfg(any(target_os = "macos", target_os = "linux"))]
                Self::Runner(c) => c.stderr(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const _: () = {
        const fn assert_send_sync<T: Send + Sync>() {}
        assert_send_sync::<Child>();
        assert_send_sync::<ChildControl>();
    };

    #[cfg(unix)]
    #[test]
    fn drain_pipe_propagates_read_errors() {
        use std::os::fd::{FromRawFd, OwnedFd};

        let mut fds = [0 as libc::c_int; 2];
        // SAFETY: `pipe` initializes `fds` with two valid descriptors on success.
        assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
        // SAFETY: both descriptors were just created by `pipe`.
        let (_read_end, write_end) =
            unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };

        // Reading from the write-only end of a pipe fails deterministically with EBADF.
        let write_as_file = File::from(write_end);
        let result = smol::block_on(drain_pipe(Some(write_as_file)));
        assert!(
            result.is_err(),
            "drain_pipe must propagate read errors instead of swallowing them"
        );
    }
}
