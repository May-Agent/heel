//! Linux `ProcessIsolation::Subreaper` end-to-end integration tests.
//!
//! These tests run real programs inside real `ProcessIsolation::Subreaper`
//! sandboxes without creating user, mount, or PID namespaces — so they run even
//! on stock Ubuntu 24.04 with `kernel.apparmor_restrict_unprivileged_userns=1`.

#![cfg(target_os = "linux")]
#![allow(clippy::unwrap_used)]

mod fixtures;

use std::io::Read;
use std::os::fd::AsRawFd;
use std::time::{Duration, Instant};

use fixtures::host::{home_with, open_security, sh, start, stderr, stdout};
use heel::{
    Access, AllowList, Error, Grant, ProcessIsolation, ReadDenylist, Sandbox, SandboxConfig,
    SandboxConfigBuilder, WriteDenylist,
};

fn host_pid_alive(pid: u32) -> bool {
    let Ok(pid) = i32::try_from(pid) else {
        return false;
    };
    // SAFETY: signal 0 only probes process existence.
    let rc = unsafe { libc::kill(pid, 0) };
    rc == 0 || std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}

#[tokio::test]
async fn subreaper_strict_file_allowlist_and_working_dir() {
    let allowed_dir = fixtures::tempdir();
    let allowed_file = allowed_dir.path().join("allowed.txt");
    std::fs::write(&allowed_file, "permitted-data").unwrap();

    let secret_dir = fixtures::tempdir();
    let secret_file = secret_dir.path().join("secret.txt");
    std::fs::write(&secret_file, "classified-data").unwrap();

    let sandbox = start(
        SandboxConfigBuilder::default()
            .process_isolation(ProcessIsolation::Subreaper)
            .filesystem_strict(true)
            .readable(fixtures::resolved(allowed_dir.path())),
    )
    .await;

    // Working directory is readable and writable, but not executable.
    let rw = sh(&sandbox, "printf %s written > work.txt && cat work.txt").await;
    assert!(rw.status.success(), "{}", stderr(&rw));
    assert_eq!(stdout(&rw), "written");

    let noexec = sh(
        &sandbox,
        "printf '#!/bin/sh\\necho ran\\n' > payload.sh && chmod +x payload.sh && ./payload.sh",
    )
    .await;
    assert_ne!(
        stdout(&noexec),
        "ran",
        "working directory must stay non-executable under Subreaper"
    );

    // Explicitly readable path is readable, not writable.
    let read_allowed = sh(&sandbox, &format!("cat '{}'", allowed_file.display())).await;
    assert!(read_allowed.status.success(), "{}", stderr(&read_allowed));
    assert_eq!(stdout(&read_allowed), "permitted-data");

    let write_allowed = sh(
        &sandbox,
        &format!(
            "echo nope > '{}'",
            allowed_dir.path().join("escape.txt").display()
        ),
    )
    .await;
    assert!(!write_allowed.status.success());
    assert!(!allowed_dir.path().join("escape.txt").exists());

    // Ungranted path outside the sandbox is neither readable nor writable.
    let read_secret = sh(&sandbox, &format!("cat '{}'", secret_file.display())).await;
    assert!(!read_secret.status.success());
    assert!(!stdout(&read_secret).contains("classified-data"));

    let write_secret = sh(
        &sandbox,
        &format!(
            "echo nope > '{}'",
            secret_dir.path().join("escape.txt").display()
        ),
    )
    .await;
    assert!(!write_secret.status.success());
    assert!(!secret_dir.path().join("escape.txt").exists());
}

#[tokio::test]
async fn subreaper_broker_enforces_read_and_write_denylists() {
    let home = home_with(&[".ssh/id_ed25519", ".bashrc", "notes/hello.txt"]);

    let sandbox = start(
        SandboxConfigBuilder::default()
            .process_isolation(ProcessIsolation::Subreaper)
            .filesystem_strict(false)
            .writable_file_system(true)
            .security(open_security())
            .read_denylist(ReadDenylist::credentials().home(home.path()))
            .write_denylist(WriteDenylist::persistence().home(home.path())),
    )
    .await;

    // Credential read is denied; ordinary file in home is readable.
    let denied_read = sh(
        &sandbox,
        &format!("cat '{}'", home.path().join(".ssh/id_ed25519").display()),
    )
    .await;
    assert!(
        !denied_read.status.success(),
        "credential read must be denied under Subreaper broker"
    );
    assert!(!stdout(&denied_read).contains("secret"));

    let allowed_read = sh(
        &sandbox,
        &format!("cat '{}'", home.path().join("notes/hello.txt").display()),
    )
    .await;
    assert!(allowed_read.status.success(), "{}", stderr(&allowed_read));
    assert_eq!(stdout(&allowed_read), "secret");

    // Persistence write is denied; ordinary file in home is writable.
    let denied_write = sh(
        &sandbox,
        &format!("echo pwn >> '{}'", home.path().join(".bashrc").display()),
    )
    .await;
    assert!(
        !denied_write.status.success(),
        "persistence write must be denied under Subreaper broker"
    );
    assert_eq!(
        std::fs::read_to_string(home.path().join(".bashrc")).unwrap(),
        "secret"
    );

    let new_file = home.path().join("notes/created.txt");
    let allowed_write = sh(
        &sandbox,
        &format!("printf %s ok > '{}'", new_file.display()),
    )
    .await;
    assert!(allowed_write.status.success(), "{}", stderr(&allowed_write));
    assert_eq!(std::fs::read_to_string(&new_file).unwrap(), "ok");
}

#[tokio::test]
async fn subreaper_network_deny_all_and_proxy() {
    let other_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let other_port = other_listener.local_addr().unwrap().port();

    // DenyAll: no proxy, and AF_INET SOCK_STREAM creation is blocked by seccomp.
    let denied =
        start(SandboxConfigBuilder::default().process_isolation(ProcessIsolation::Subreaper)).await;
    assert_eq!(denied.proxy_url(), None);
    let unset = sh(&denied, "printf %s \"${HTTP_PROXY:-unset}\"").await;
    assert_eq!(stdout(&unset), "unset");

    let sock_attempt = sh(
        &denied,
        "python3 -c 'import socket; socket.socket(socket.AF_INET, socket.SOCK_STREAM)'",
    )
    .await;
    assert!(
        !sock_attempt.status.success(),
        "AF_INET TCP socket creation must be refused under DenyAll"
    );

    // AllowList: proxy runs, non-proxy loopback port is refused, and proxy enforces policy.
    let proxied = start(
        SandboxConfigBuilder::default()
            .process_isolation(ProcessIsolation::Subreaper)
            .network(AllowList::new(["allowed.invalid"])),
    )
    .await;
    let proxy_url = proxied.proxy_url().expect("proxy runs");
    let env_proxy = sh(&proxied, "printf %s \"$HTTP_PROXY\"").await;
    assert_eq!(stdout(&env_proxy), proxy_url);

    let proxy_port: u16 = proxy_url
        .rsplit(':')
        .next()
        .unwrap()
        .trim_end_matches('/')
        .parse()
        .unwrap();

    let direct_blocked = sh(
        &proxied,
        &format!(
            "python3 -c 'import socket; s = socket.create_connection((\"127.0.0.1\", {other_port}), timeout=2)'"
        ),
    )
    .await;
    assert!(
        !direct_blocked.status.success(),
        "direct TCP connection to non-proxy port must fail"
    );

    let proxy_reply = sh(
        &proxied,
        &format!(
            "python3 -c 'import socket; s = socket.create_connection((\"127.0.0.1\", {proxy_port}), timeout=2); \
             s.sendall(b\"GET http://denied.invalid/ HTTP/1.1\\r\\nHost: denied.invalid\\r\\nConnection: close\\r\\n\\r\\n\"); \
             print(s.recv(256).decode(\"latin1\", \"replace\").splitlines()[0])'"
        ),
    )
    .await;
    assert!(proxy_reply.status.success(), "{}", stderr(&proxy_reply));
    assert!(
        stdout(&proxy_reply).contains("403"),
        "expected HTTP 403 from proxy for disallowed domain, got: {}",
        stdout(&proxy_reply)
    );
}

#[tokio::test]
async fn subreaper_seccomp_blocks_namespaces_ptrace_and_tiocsti() {
    let dir = fixtures::tempdir();
    let probe = dir.path().join("seccomp-probe");
    std::fs::copy(std::env::current_exe().expect("test binary"), &probe).expect("copy binary");

    let sandbox = start(
        SandboxConfigBuilder::default()
            .process_isolation(ProcessIsolation::Subreaper)
            .executable(fixtures::resolved(&probe)),
    )
    .await;

    let output = sandbox
        .command(probe.to_str().expect("UTF-8 probe path"))
        .args(["--ignored", "--exact", "subreaper_seccomp_probe"])
        .output()
        .await
        .expect("probe runs");
    assert!(
        output.status.success(),
        "{}\n{}",
        stdout(&output),
        stderr(&output)
    );
    assert!(stdout(&output).contains("1 passed"), "{}", stdout(&output));
}

#[test]
#[ignore = "run by subreaper_seccomp_blocks_namespaces_ptrace_and_tiocsti"]
fn subreaper_seccomp_probe() {
    // 1. unshare(CLONE_NEWUSER)
    // SAFETY: unshare is filtered by seccomp and rejected with EPERM.
    let rc = unsafe { libc::unshare(libc::CLONE_NEWUSER) };
    assert_eq!(rc, -1, "unshare(CLONE_NEWUSER) must fail");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM),
        "unshare must fail with EPERM from seccomp"
    );

    // 2. clone(CLONE_NEWUSER | SIGCHLD, ...)
    // SAFETY: flags is arg 0 on both x86_64 and aarch64 and rejected by seccomp with EPERM.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_clone,
            (libc::CLONE_NEWUSER | libc::SIGCHLD) as libc::c_ulong,
            0usize,
            0usize,
            0usize,
            0usize,
        )
    };
    assert_eq!(rc, -1, "clone(CLONE_NEWUSER) must fail");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM),
        "clone(CLONE_NEWUSER) must fail with EPERM from seccomp"
    );

    // 3. ptrace(PTRACE_TRACEME)
    // SAFETY: ptrace is blocked unconditionally by seccomp with EPERM.
    let rc = unsafe {
        libc::ptrace(
            libc::PTRACE_TRACEME,
            0 as libc::pid_t,
            std::ptr::null_mut::<libc::c_void>(),
            std::ptr::null_mut::<libc::c_void>(),
        )
    };
    assert_eq!(rc, -1, "ptrace must fail");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM),
        "ptrace must fail with EPERM from seccomp"
    );

    // 4. ioctl(0, TIOCSTI, &byte)
    let byte: u8 = b'x';
    // SAFETY: seccomp matches request == TIOCSTI before the kernel executes ioctl.
    let rc = unsafe { libc::ioctl(0, libc::TIOCSTI as libc::Ioctl, &raw const byte) };
    assert_eq!(rc, -1, "ioctl(TIOCSTI) must fail");
    assert_eq!(
        std::io::Error::last_os_error().raw_os_error(),
        Some(libc::EPERM),
        "ioctl(TIOCSTI) must fail with EPERM from seccomp"
    );
}

#[tokio::test]
async fn subreaper_fixed_credential_resets_succeed() {
    let dir = fixtures::tempdir();
    let probe = dir.path().join("credential-probe");
    std::fs::copy(std::env::current_exe().expect("test binary"), &probe).expect("copy binary");

    let sandbox = start(
        SandboxConfigBuilder::default()
            .process_isolation(ProcessIsolation::Subreaper)
            .executable(fixtures::resolved(&probe)),
    )
    .await;

    let output = sandbox
        .command(probe.to_str().expect("UTF-8 probe path"))
        .args(["--ignored", "--exact", "subreaper_credential_reset_probe"])
        .output()
        .await
        .expect("probe runs");
    assert!(
        output.status.success(),
        "{}\n{}",
        stdout(&output),
        stderr(&output)
    );
    assert!(stdout(&output).contains("1 passed"), "{}", stdout(&output));
}

#[test]
#[ignore = "run by subreaper_fixed_credential_resets_succeed"]
fn subreaper_credential_reset_probe() {
    // SAFETY: pure queries with no preconditions.
    let (uid, gid) = unsafe { (libc::getuid(), libc::getgid()) };
    let unchanged = u32::MAX;
    for (number, id) in [(libc::SYS_setresuid, uid), (libc::SYS_setresgid, gid)] {
        let invoke = |real: u32, effective: u32, saved: u32| {
            // SAFETY: both syscalls take three scalar IDs.
            unsafe { libc::syscall(number, real, effective, saved) }
        };
        let result = invoke(unchanged, id, unchanged);
        if uid == 0 || gid == 0 {
            assert_eq!(result, -1, "privileged reset for syscall {number}");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        } else {
            assert_eq!(result, 0, "reset for syscall {number}");
        }
        for (real, effective, saved) in [
            (id, id, unchanged),
            (unchanged, id, id),
            (unchanged, u32::from(id == 0), unchanged),
        ] {
            assert_eq!(invoke(real, effective, saved), -1, "syscall {number}");
            assert_eq!(
                std::io::Error::last_os_error().raw_os_error(),
                Some(libc::EPERM)
            );
        }
    }
}

#[tokio::test]
async fn subreaper_live_grants_and_set_grants_work() {
    let dir = fixtures::tempdir();
    let file = dir.path().join("live.txt");
    std::fs::write(&file, "before").unwrap();

    let sandbox = start(
        SandboxConfigBuilder::default()
            .process_isolation(ProcessIsolation::Subreaper)
            .filesystem_strict(true),
    )
    .await;

    let before = sh(&sandbox, &format!("cat '{}'", file.display())).await;
    assert!(!before.status.success());

    sandbox
        .grant([Grant::new(fixtures::resolved(dir.path()), Access::WRITE)])
        .await
        .expect("live grant succeeds");

    let after_grant = sh(
        &sandbox,
        &format!("printf %s after > '{0}' && cat '{0}'", file.display()),
    )
    .await;
    assert!(after_grant.status.success(), "{}", stderr(&after_grant));
    assert_eq!(stdout(&after_grant), "after");

    sandbox
        .set_grants([], [])
        .await
        .expect("set_grants revokes");
    let after_revoke = sh(&sandbox, &format!("cat '{}'", file.display())).await;
    assert!(!after_revoke.status.success());
}

#[tokio::test]
async fn subreaper_pty_spawn_works() {
    let sandbox =
        start(SandboxConfigBuilder::default().process_isolation(ProcessIsolation::Subreaper)).await;

    let (mut child, master) = sandbox
        .command("/bin/sh")
        .args(["-c", "echo pty-subreaper-ok"])
        .spawn_pty(80, 24)
        .await
        .expect("PTY spawn succeeds under Subreaper");

    let mut file = master.try_clone_file().expect("clones PTY master");
    let output = tokio::task::spawn_blocking(move || {
        let fd = file.as_raw_fd();
        // SAFETY: `fd` is an open PTY master owned by `file`.
        let prev = unsafe { libc::fcntl(fd, libc::F_GETFL) };
        // SAFETY: setting `O_NONBLOCK` on master fd.
        let _ = unsafe { libc::fcntl(fd, libc::F_SETFL, prev | libc::O_NONBLOCK) };
        let deadline = Instant::now() + Duration::from_secs(10);
        let mut acc = Vec::new();
        let mut buf = [0u8; 512];
        loop {
            match file.read(&mut buf) {
                Ok(0) => break,
                Ok(n) => {
                    acc.extend_from_slice(&buf[..n]);
                    if String::from_utf8_lossy(&acc).contains("pty-subreaper-ok") {
                        break;
                    }
                }
                Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
        String::from_utf8_lossy(&acc).into_owned()
    })
    .await
    .unwrap();

    let status = child.wait().await.expect("waits on PTY child");
    assert!(status.success());
    assert!(
        output.contains("pty-subreaper-ok"),
        "unexpected PTY output: {output:?}"
    );
}

#[tokio::test]
async fn subreaper_drop_kills_orphaned_and_setsid_grandchildren() {
    let dir = fixtures::tempdir();
    let orphan_pid_file = dir.path().join("orphan.pid");
    let tree_pid_file = dir.path().join("tree.pid");

    let sandbox = start(
        SandboxConfigBuilder::default()
            .process_isolation(ProcessIsolation::Subreaper)
            .writable(fixtures::resolved(dir.path())),
    )
    .await;

    // 1. Spawn a `setsid` grandchild whose immediate parent exits immediately.
    let launch = sh(
        &sandbox,
        &format!(
            "(setsid /bin/sh -c 'echo $$ > \"{0}\"; exec sleep 120' </dev/null >/dev/null 2>&1 &); \
             while [ ! -s \"{0}\" ]; do sleep 0.02; done; cat \"{0}\"",
            orphan_pid_file.display()
        ),
    )
    .await;
    assert!(launch.status.success(), "{}", stderr(&launch));
    let orphan_pid: u32 = stdout(&launch).trim().parse().unwrap();

    // 2. Spawn a live parent with a running grandchild.
    let live_parent = sandbox
        .command("/bin/sh")
        .arg("-c")
        .arg(format!(
            "sleep 120 & echo $! > \"{}\"; wait",
            tree_pid_file.display()
        ))
        .spawn()
        .await
        .expect("spawns live parent");
    let deadline = Instant::now() + Duration::from_secs(5);
    while std::fs::read_to_string(&tree_pid_file)
        .map(|s| s.trim().is_empty())
        .unwrap_or(true)
    {
        assert!(Instant::now() < deadline, "grandchild never wrote its PID");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let tree_grandchild_pid: u32 = std::fs::read_to_string(&tree_pid_file)
        .unwrap()
        .trim()
        .parse()
        .unwrap();

    // Verify `resolve_pid` and `pid_in_sandbox` identify sandbox descendants only.
    assert_eq!(sandbox.resolve_pid(orphan_pid), Some(orphan_pid));
    assert_eq!(sandbox.pid_in_sandbox(orphan_pid), Some(orphan_pid));
    assert_eq!(
        sandbox.resolve_pid(tree_grandchild_pid),
        Some(tree_grandchild_pid)
    );
    assert_eq!(
        sandbox.pid_in_sandbox(tree_grandchild_pid),
        Some(tree_grandchild_pid)
    );
    assert_eq!(
        sandbox.pid_in_sandbox(std::process::id()),
        None,
        "host process must not appear inside the subreaper sandbox"
    );

    assert!(host_pid_alive(orphan_pid));
    assert!(host_pid_alive(tree_grandchild_pid));

    drop(live_parent);
    drop(sandbox);

    let deadline = Instant::now() + Duration::from_secs(5);
    for pid in [orphan_pid, tree_grandchild_pid] {
        while host_pid_alive(pid) {
            assert!(
                Instant::now() < deadline,
                "grandchild {pid} survived Subreaper sandbox drop"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

#[tokio::test]
async fn subreaper_with_parent_fails_fast() {
    let parent =
        start(SandboxConfigBuilder::default().process_isolation(ProcessIsolation::Subreaper)).await;

    // Combining Subreaper + parent(...) fails fast.
    let child_subreaper = SandboxConfigBuilder::default()
        .process_isolation(ProcessIsolation::Subreaper)
        .parent(parent.handle())
        .build();
    let err =
        match Sandbox::with_config_and_executor(child_subreaper, executor_core::tokio::TokioGlobal)
            .await
        {
            Ok(_) => panic!("ProcessIsolation::Subreaper with parent() must fail fast"),
            Err(err) => err,
        };
    assert!(
        matches!(err, Error::InvalidProfile(_)),
        "expected Error::InvalidProfile, got {err:?}"
    );

    // Nesting a Namespace child inside a Subreaper parent also fails fast.
    let child_namespace = SandboxConfigBuilder::default()
        .process_isolation(ProcessIsolation::Namespace)
        .parent(parent.handle())
        .build();
    let err =
        match Sandbox::with_config_and_executor(child_namespace, executor_core::tokio::TokioGlobal)
            .await
        {
            Ok(_) => panic!("nesting inside a Subreaper parent must fail fast"),
            Err(err) => err,
        };
    assert!(
        matches!(err, Error::InvalidProfile(_)),
        "expected Error::InvalidProfile, got {err:?}"
    );
}

#[tokio::test]
#[ignore = "requires kernel.apparmor_restrict_unprivileged_userns=1"]
async fn namespace_returns_unprivileged_userns_restricted_under_apparmor() {
    let sysctl = std::fs::read_to_string("/proc/sys/kernel/apparmor_restrict_unprivileged_userns")
        .expect("apparmor_restrict_unprivileged_userns sysctl must exist");
    assert_eq!(
        sysctl.trim(),
        "1",
        "this test must run while kernel.apparmor_restrict_unprivileged_userns=1"
    );

    let err = match Sandbox::with_config_and_executor(
        SandboxConfig::new(),
        executor_core::tokio::TokioGlobal,
    )
    .await
    {
        Ok(_) => panic!(
            "ProcessIsolation::Namespace must fail with UnprivilegedUsernsRestricted under stock AppArmor"
        ),
        Err(err) => err,
    };
    assert!(
        matches!(err, Error::UnprivilegedUsernsRestricted),
        "expected Error::UnprivilegedUsernsRestricted, got {err:?}"
    );
    let msg = err.to_string();
    assert!(
        msg.contains("kernel.apparmor_restrict_unprivileged_userns=1"),
        "{msg}"
    );
    assert!(msg.contains("ProcessIsolation::Subreaper"), "{msg}");
}

#[test]
fn cli_process_isolation_subreaper_runs_command_in_host_pid_namespace() {
    let host_pid_ns = std::fs::read_link("/proc/self/ns/pid").expect("host pid ns");
    let output = std::process::Command::new(env!("CARGO_BIN_EXE_heel"))
        .args([
            "run",
            "--network",
            "deny",
            "--process-isolation",
            "subreaper",
            "--",
            "/bin/sh",
            "-c",
            "readlink /proc/self/ns/pid",
        ])
        .output()
        .expect("heel runs");
    assert!(
        output.status.success(),
        "heel run --process-isolation subreaper failed: stderr={}",
        String::from_utf8_lossy(&output.stderr)
    );
    let child_pid_ns = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    assert_eq!(child_pid_ns, host_pid_ns.to_string_lossy());
}
