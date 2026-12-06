//! Regression tests for `Child` and `ChildControl` lifecycle guarantees:
//! cancel-safe `wait()`, concurrent `ChildControl::kill()`, and `stdin` EOF
//! handling on `wait()` vs `take_stdin()`.

#![cfg(any(target_os = "macos", target_os = "linux", target_os = "windows"))]
#![allow(clippy::unwrap_used)]

use std::io::Write;
use std::time::Duration;

use heel::{Sandbox, StdioConfig};

const SHORT_TIMEOUT: Duration = Duration::from_millis(80);
const BOUND: Duration = Duration::from_secs(10);

async fn default_sandbox() -> Sandbox {
    Sandbox::with_executor(executor_core::tokio::TokioGlobal)
        .await
        .expect("sandbox starts")
}

/// Spawn a process that reads standard input until EOF and exits 0.
async fn spawn_eof_reader(sandbox: &Sandbox) -> heel::Child {
    #[cfg(unix)]
    {
        sandbox
            .command("/bin/sh")
            .args(["-c", "cat >/dev/null"])
            .stdin(StdioConfig::Piped)
            .stdout(StdioConfig::Null)
            .stderr(StdioConfig::Null)
            .spawn()
            .await
            .expect("spawns eof reader")
    }
    #[cfg(windows)]
    {
        // The Windows backend configures all three streams from `stdout`, so
        // every stream must be `Piped` for piped `stdin` to be created.
        let root = std::env::var_os("SystemRoot").expect("Windows SystemRoot");
        let findstr = std::path::PathBuf::from(root)
            .join("System32")
            .join("findstr.exe");
        sandbox
            .command(findstr.to_string_lossy())
            .arg(".*")
            .stdin(StdioConfig::Piped)
            .stdout(StdioConfig::Piped)
            .stderr(StdioConfig::Piped)
            .spawn()
            .await
            .expect("spawns findstr eof reader")
    }
}

/// Spawn a long-running process alongside an optional guard keeping it alive
/// until killed.
async fn spawn_sleeper(
    sandbox: &Sandbox,
    stdout: StdioConfig,
    stderr: StdioConfig,
) -> (heel::Child, Option<std::fs::File>) {
    #[cfg(unix)]
    {
        let child = sandbox
            .command("/bin/sh")
            .args(["-c", "sleep 60"])
            .stdin(StdioConfig::Null)
            .stdout(stdout)
            .stderr(stderr)
            .spawn()
            .await
            .expect("spawns sleeper");
        (child, None)
    }
    #[cfg(windows)]
    {
        let _ = (stdout, stderr);
        // `findstr .*` blocks with zero CPU while its stdin pipe stays open
        // and exits immediately when the job object is terminated. The Windows
        // backend derives all three stream modes from `stdout`, so all three
        // are piped here.
        let root = std::env::var_os("SystemRoot").expect("Windows SystemRoot");
        let findstr = std::path::PathBuf::from(root)
            .join("System32")
            .join("findstr.exe");
        let mut child = sandbox
            .command(findstr.to_string_lossy())
            .arg(".*")
            .stdin(StdioConfig::Piped)
            .stdout(StdioConfig::Piped)
            .stderr(StdioConfig::Piped)
            .spawn()
            .await
            .expect("spawns blocking findstr");
        let hold_stdin = child.take_stdin();
        (child, hold_stdin)
    }
}

#[tokio::test]
async fn cancelling_wait_keeps_handle_usable_for_kill_try_wait_and_wait() {
    let sandbox = default_sandbox().await;
    let (mut child, _hold_stdin) =
        spawn_sleeper(&sandbox, StdioConfig::Null, StdioConfig::Null).await;

    let timed_out = tokio::time::timeout(SHORT_TIMEOUT, child.wait()).await;
    assert!(timed_out.is_err(), "wait must time out while child runs");

    assert!(
        child
            .try_wait()
            .expect("try_wait after cancelled wait must succeed")
            .is_none(),
        "child should still be running"
    );

    child
        .kill()
        .expect("kill after cancelled wait must succeed");

    assert!(
        child
            .try_wait()
            .expect("try_wait after kill must succeed")
            .is_some(),
        "killed child must report exit status"
    );

    let status = tokio::time::timeout(BOUND, child.wait())
        .await
        .expect("second wait after kill must complete promptly")
        .expect("second wait must return cached status");
    assert!(!status.success(), "killed child must not succeed");
}

#[tokio::test]
async fn cancelling_wait_repeatedly_still_returns_exit_status() {
    let sandbox = default_sandbox().await;

    #[cfg(unix)]
    let (mut child, writer_task) = {
        let child = sandbox
            .command("/bin/sh")
            .args(["-c", "sleep 0.25; exit 42"])
            .stdin(StdioConfig::Null)
            .stdout(StdioConfig::Null)
            .stderr(StdioConfig::Null)
            .spawn()
            .await
            .expect("spawns short sleeper");
        (child, None::<tokio::task::JoinHandle<()>>)
    };

    #[cfg(windows)]
    let (mut child, writer_task) = {
        let mut child = spawn_eof_reader(&sandbox).await;
        let mut stdin = child.take_stdin().expect("piped stdin");
        let task = tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(250)).await;
            stdin.write_all(b"done\r\n").expect("write stdin");
            drop(stdin);
        });
        (child, Some(task))
    };

    for _ in 0..2 {
        let timed_out = tokio::time::timeout(Duration::from_millis(30), child.wait()).await;
        assert!(timed_out.is_err(), "wait must time out before child exits");
    }

    let status = tokio::time::timeout(BOUND, child.wait())
        .await
        .expect("final wait must complete")
        .expect("final wait must succeed");

    if let Some(task) = writer_task {
        task.await.expect("writer finishes");
        assert!(status.success(), "eof reader must exit cleanly");
    } else {
        assert_eq!(status.code(), Some(42));
    }
}

#[cfg(unix)]
#[tokio::test]
async fn cancelling_wait_on_host_access_direct_child_allows_kill() {
    let config = heel::SandboxConfig::builder()
        .network(heel::HostAccess)
        .build();
    let sandbox = Sandbox::with_config_and_executor(config, executor_core::tokio::TokioGlobal)
        .await
        .expect("host-access sandbox starts");

    let mut child = sandbox
        .command("/bin/sh")
        .args(["-c", "sleep 60"])
        .stdin(StdioConfig::Null)
        .stdout(StdioConfig::Null)
        .stderr(StdioConfig::Null)
        .spawn()
        .await
        .expect("spawns direct unix child");

    let timed_out = tokio::time::timeout(SHORT_TIMEOUT, child.wait()).await;
    assert!(timed_out.is_err(), "wait must time out while child runs");

    assert!(
        child
            .try_wait()
            .expect("try_wait after cancelled direct wait must succeed")
            .is_none()
    );

    child
        .kill()
        .expect("kill after cancelled direct wait must succeed");

    let status = tokio::time::timeout(BOUND, child.wait())
        .await
        .expect("wait after direct kill must complete")
        .expect("wait after direct kill must return status");
    assert!(!status.success());
}

#[tokio::test]
async fn child_control_kills_while_wait_is_pending() {
    let sandbox = default_sandbox().await;
    let (mut child, _hold_stdin) =
        spawn_sleeper(&sandbox, StdioConfig::Inherit, StdioConfig::Inherit).await;
    let control = child.control();

    let killer = tokio::spawn(async move {
        tokio::time::sleep(SHORT_TIMEOUT).await;
        control.kill().await.expect("control.kill succeeds");
    });

    let status = tokio::time::timeout(BOUND, child.wait())
        .await
        .expect("wait must finish once control kills child")
        .expect("wait succeeds");
    killer.await.expect("killer task finishes");
    assert!(!status.success(), "killed child must not succeed");
}

#[tokio::test]
async fn child_control_kills_while_wait_with_output_is_pending() {
    let sandbox = default_sandbox().await;
    let (child, _hold_stdin) =
        spawn_sleeper(&sandbox, StdioConfig::Piped, StdioConfig::Piped).await;
    let control = child.control();

    let killer = tokio::spawn(async move {
        tokio::time::sleep(SHORT_TIMEOUT).await;
        control.kill().await.expect("control.kill succeeds");
    });

    let output = tokio::time::timeout(BOUND, child.wait_with_output())
        .await
        .expect("wait_with_output must finish once control kills child")
        .expect("wait_with_output succeeds");
    killer.await.expect("killer task finishes");
    assert!(!output.status.success(), "killed child must not succeed");
}

#[tokio::test]
async fn wait_closes_piped_stdin_so_eof_readers_finish() {
    let sandbox = default_sandbox().await;
    let mut child = spawn_eof_reader(&sandbox).await;

    child
        .stdin()
        .expect("piped stdin")
        .write_all(b"hello\n")
        .expect("write to stdin");

    let status = tokio::time::timeout(BOUND, child.wait())
        .await
        .expect("wait must close stdin so EOF reader does not hang")
        .expect("wait succeeds");
    assert!(status.success(), "EOF reader must exit cleanly: {status}");
}

#[tokio::test]
async fn take_stdin_keeps_stdin_open_across_wait() {
    let sandbox = default_sandbox().await;
    let mut child = spawn_eof_reader(&sandbox).await;
    let mut stdin = child.take_stdin().expect("piped stdin");

    let writer = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(120)).await;
        stdin
            .write_all(b"hello\n")
            .expect("write to detached stdin");
        stdin.flush().expect("flush detached stdin");
        drop(stdin);
    });

    let status = tokio::time::timeout(BOUND, child.wait())
        .await
        .expect("wait finishes after detached stdin closes")
        .expect("wait succeeds");
    writer.await.expect("writer finishes");
    assert!(status.success(), "EOF reader must exit cleanly: {status}");
}
