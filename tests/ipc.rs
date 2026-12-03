//! End-to-end IPC: a sandboxed process calling host commands.
//!
//! The sandboxed side runs the real `heel-shim` executable the library embeds
//! through the generated command shims, so these cover the whole path: shim,
//! argument parsing, transport, dispatch and rendering.

#![cfg(all(feature = "shim", any(target_os = "macos", target_os = "linux")))]

use std::borrow::Cow;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use heel::ipc::{IpcCommand, IpcContext, IpcError, IpcRouter, NoArgs, StdinArg};
use heel::{Sandbox, SandboxConfigBuilder};
use serde::Deserialize;

/// Echoes its arguments back, and counts how often it was called.
struct Echo {
    calls: Arc<AtomicUsize>,
}

#[derive(Debug, Deserialize)]
struct EchoArgs {
    #[serde(default)]
    first: String,
    #[serde(default)]
    second: String,
    #[serde(default)]
    flag: bool,
    #[serde(default)]
    piped: String,
}

impl IpcCommand for Echo {
    fn name(&self) -> Cow<'static, str> {
        "echo-args".into()
    }
    fn positional_args(&self) -> Cow<'static, [Cow<'static, str>]> {
        Cow::Borrowed(&[Cow::Borrowed("first"), Cow::Borrowed("second")])
    }
    fn stdin_arg(&self) -> Option<StdinArg> {
        Some(StdinArg::piped("piped"))
    }

    type Args = EchoArgs;
    type Response = String;

    async fn handle(&self, args: EchoArgs, _context: IpcContext) -> Result<String, IpcError> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        Ok(format!(
            "first={} second={} flag={} piped={}",
            args.first,
            args.second,
            args.flag,
            args.piped.trim()
        ))
    }
}

/// Returns structured data rather than a string.
struct Structured;

impl IpcCommand for Structured {
    fn name(&self) -> Cow<'static, str> {
        "structured".into()
    }

    type Args = NoArgs;
    type Response = Vec<u32>;

    async fn handle(&self, _args: NoArgs, _context: IpcContext) -> Result<Vec<u32>, IpcError> {
        Ok(vec![1, 2, 3])
    }
}

/// Build a sandbox whose shims run the shim executable the library embeds.
async fn sandbox_with(router: IpcRouter) -> Sandbox {
    let config = SandboxConfigBuilder::default().ipc(router).build();

    Sandbox::with_config_and_executor(config, executor_core::tokio::TokioGlobal)
        .await
        .expect("sandbox starts")
}

async fn sh(sandbox: &Sandbox, script: &str) -> std::process::Output {
    sandbox
        .command("/bin/sh")
        .arg("-c")
        .arg(script)
        .output()
        .await
        .expect("the shell runs")
}

fn stdout(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stdout).trim().to_string()
}

fn stderr(output: &std::process::Output) -> String {
    String::from_utf8_lossy(&output.stderr).trim().to_string()
}

#[tokio::test]
async fn explicit_path_preserves_ipc_and_caller_entries() {
    let calls = Arc::new(AtomicUsize::new(0));
    let sandbox = sandbox_with(IpcRouter::new().register(Echo {
        calls: Arc::clone(&calls),
    }))
    .await;
    let custom = std::path::PathBuf::from("/opt/managed tools");
    let base = std::env::join_paths(
        std::iter::once(custom).chain(std::env::split_paths(heel::DEFAULT_SANDBOX_PATH)),
    )
    .expect("caller PATH is valid");
    let base = base.to_str().expect("caller PATH is UTF-8");
    let output = sandbox
        .command("/bin/sh")
        .args(["-c", "echo-args alpha beta && printf '%s' \"$PATH\""])
        .env("PATH", "/discarded/path")
        .env("PATH", base)
        .output()
        .await
        .expect("shell runs");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(calls.load(Ordering::Relaxed), 1);
    let rendered = stdout(&output);
    let (response, effective_path) = rendered.split_once('\n').expect("handler and PATH output");
    assert_eq!(response, "first=alpha second=beta flag=false piped=");
    let entries: Vec<_> = std::env::split_paths(effective_path).collect();
    assert_eq!(
        &entries[1..],
        std::env::split_paths(base).collect::<Vec<_>>()
    );
    assert!(!effective_path.contains("/discarded/path"));
}

#[tokio::test]
async fn empty_explicit_path_keeps_ipc_callable() {
    let sandbox = sandbox_with(IpcRouter::new().register(Structured)).await;
    let output = sandbox
        .command("/bin/sh")
        .args(["-c", "structured"])
        .env("PATH", "")
        .output()
        .await
        .expect("shell runs");
    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output).split_whitespace().collect::<String>(),
        "[1,2,3]"
    );
}

#[tokio::test]
async fn positional_arguments_reach_the_host_handler() {
    let calls = Arc::new(AtomicUsize::new(0));
    let sandbox = sandbox_with(IpcRouter::new().register(Echo {
        calls: Arc::clone(&calls),
    }))
    .await;

    let output = sh(&sandbox, "echo-args alpha beta").await;

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), "first=alpha second=beta flag=false piped=");
    assert_eq!(calls.load(Ordering::Relaxed), 1);
}

#[tokio::test]
async fn named_and_boolean_arguments_reach_the_host_handler() {
    let sandbox = sandbox_with(IpcRouter::new().register(Echo {
        calls: Arc::new(AtomicUsize::new(0)),
    }))
    .await;

    let output = sh(&sandbox, "echo-args --first one --second=two --flag").await;

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(stdout(&output), "first=one second=two flag=true piped=");
}

#[tokio::test]
async fn piped_input_reaches_the_host_handler() {
    let sandbox = sandbox_with(IpcRouter::new().register(Echo {
        calls: Arc::new(AtomicUsize::new(0)),
    }))
    .await;

    let output = sh(&sandbox, "printf 'from stdin' | echo-args alpha").await;

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output),
        "first=alpha second= flag=false piped=from stdin"
    );
}

#[tokio::test]
async fn handler_state_persists_across_calls() {
    let calls = Arc::new(AtomicUsize::new(0));
    let sandbox = sandbox_with(IpcRouter::new().register(Echo {
        calls: Arc::clone(&calls),
    }))
    .await;

    sh(
        &sandbox,
        "echo-args one && echo-args two && echo-args three",
    )
    .await;

    assert_eq!(calls.load(Ordering::Relaxed), 3, "state must be shared");
}

#[tokio::test]
async fn structured_responses_render_as_json() {
    let sandbox = sandbox_with(IpcRouter::new().register(Structured)).await;

    let output = sh(&sandbox, "structured").await;

    assert!(output.status.success(), "{}", stderr(&output));
    assert_eq!(
        stdout(&output).split_whitespace().collect::<String>(),
        "[1,2,3]"
    );
}

#[tokio::test]
async fn unknown_commands_fail_with_a_message() {
    let sandbox = sandbox_with(IpcRouter::new().register(Structured)).await;

    // The shim only exists for registered commands, so an unregistered name is
    // simply not on PATH.
    let output = sh(&sandbox, "nonexistent-command").await;
    assert!(!output.status.success());
}

#[tokio::test]
async fn the_ipc_socket_is_not_reachable_by_other_users() {
    use std::os::unix::fs::PermissionsExt;

    let sandbox = sandbox_with(IpcRouter::new().register(Structured)).await;
    let socket = sandbox.ipc_endpoint().expect("IPC is configured");

    let mode = std::fs::metadata(socket)
        .expect("the socket exists")
        .permissions()
        .mode();
    assert_eq!(mode & 0o077, 0, "the socket must be owner-only: {mode:o}");

    let dir_mode = std::fs::metadata(socket.parent().expect("has a parent"))
        .expect("the directory exists")
        .permissions()
        .mode();
    assert_eq!(dir_mode & 0o077, 0, "the directory must be owner-only");
}

#[tokio::test]
async fn ipc_does_not_open_a_network_port() {
    // IPC over a filesystem socket is what keeps the host-side command surface
    // off the loopback interface, where every local process could reach it.
    let sandbox = sandbox_with(IpcRouter::new().register(Structured)).await;
    let socket = sandbox.ipc_endpoint().expect("IPC is configured");

    assert!(socket.exists());
    assert!(
        !socket.to_string_lossy().contains("tcp://"),
        "the endpoint must be a filesystem path"
    );

    let output = sh(&sandbox, "printf %s \"$HEEL_IPC_ENDPOINT\"").await;
    assert_eq!(stdout(&output), socket.to_string_lossy());
}

#[tokio::test]
async fn the_shim_directory_is_the_only_executable_place_in_the_working_directory() {
    let sandbox = sandbox_with(IpcRouter::new().register(Structured)).await;

    // The shims run,
    let allowed = sh(&sandbox, "structured").await;
    assert!(allowed.status.success(), "{}", stderr(&allowed));

    // but a program the sandbox writes itself still does not.
    let denied = sh(
        &sandbox,
        "printf '#!/bin/sh\\necho executed\\n' > p.sh && chmod +x p.sh && ./p.sh",
    )
    .await;
    assert_ne!(stdout(&denied), "executed");
}

#[tokio::test]
async fn the_shim_executable_is_not_writable_from_inside_the_sandbox() {
    let sandbox = sandbox_with(IpcRouter::new().register(Structured)).await;
    let bin_dir = sandbox.config().ipc_bin_dir().expect("shims are written");
    let shim = bin_dir.join("heel-shim");

    let before = std::fs::read(&shim).expect("the shim executable exists");
    let output = sh(
        &sandbox,
        &format!("printf tampered >> '{}'", shim.display()),
    )
    .await;
    assert!(!output.status.success(), "the shim was written to");
    assert_eq!(std::fs::read(&shim).expect("still there"), before);
}

/// Reports the working directory the host handler received with the call.
struct WorkingDir;

impl IpcCommand for WorkingDir {
    fn name(&self) -> Cow<'static, str> {
        "where-am-i".into()
    }

    type Args = NoArgs;
    type Response = String;

    async fn handle(&self, _args: NoArgs, context: IpcContext) -> Result<String, IpcError> {
        Ok(context.working_dir().display().to_string())
    }
}

#[tokio::test]
async fn a_command_after_cd_sees_the_new_directory() {
    let sandbox = sandbox_with(IpcRouter::new().register(WorkingDir)).await;

    let output = sh(
        &sandbox,
        "mkdir -p skills/slide && where-am-i && cd skills/slide && where-am-i && pwd -P",
    )
    .await;

    assert!(output.status.success(), "{}", stderr(&output));
    let lines: Vec<_> = stdout(&output).lines().map(str::to_string).collect();
    let [start, moved, shell_view] = lines.as_slice() else {
        panic!("expected three lines, got {lines:?}");
    };
    assert_eq!(moved, shell_view, "the handler sees the shell's directory");
    assert_eq!(
        std::path::Path::new(moved),
        std::path::Path::new(start).join("skills/slide")
    );
}

#[tokio::test]
async fn concurrent_callers_in_different_directories_each_see_their_own() {
    let sandbox = sandbox_with(IpcRouter::new().register(WorkingDir)).await;
    let made = sh(&sandbox, "mkdir -p one two").await;
    assert!(made.status.success(), "{}", stderr(&made));

    // Many calls per shell, so the two callers overlap on the server.
    let script = |dir: &str| format!("cd {dir} && for _ in 1 2 3 4 5 6 7 8; do where-am-i; done");
    let (script_one, script_two) = (script("one"), script("two"));
    let (one, two) = tokio::join!(sh(&sandbox, &script_one), sh(&sandbox, &script_two));

    for (output, dir) in [(&one, "one"), (&two, "two")] {
        assert!(output.status.success(), "{}", stderr(output));
        let lines: Vec<_> = stdout(output).lines().map(str::to_string).collect();
        assert_eq!(lines.len(), 8);
        for line in lines {
            let name = std::path::Path::new(&line).file_name().expect("a name");
            assert_eq!(name, dir);
        }
    }
}

/// Raw-args command with explicit `-` stdin mode, matching May's `subagent` bridge.
struct ExplicitPrompt;

#[derive(Debug, Deserialize)]
struct ExplicitPromptArgs {
    #[serde(default)]
    args: Vec<String>,
    #[serde(default)]
    prompt: Option<String>,
}

impl IpcCommand for ExplicitPrompt {
    fn name(&self) -> Cow<'static, str> {
        "prompt-tool".into()
    }

    fn raw_args(&self) -> bool {
        true
    }

    fn stdin_arg(&self) -> Option<StdinArg> {
        Some(StdinArg::explicit("prompt"))
    }

    type Args = ExplicitPromptArgs;
    type Response = String;

    async fn handle(
        &self,
        args: ExplicitPromptArgs,
        _context: IpcContext,
    ) -> Result<String, IpcError> {
        Ok(format!(
            "args={:?} prompt={:?}",
            args.args,
            args.prompt.as_deref().map(str::trim)
        ))
    }
}

#[tokio::test]
async fn explicit_stdin_reads_on_dash_and_does_not_block_without_dash() {
    let sandbox = sandbox_with(IpcRouter::new().register(ExplicitPrompt)).await;

    let heredoc = sh(
        &sandbox,
        "prompt-tool general - <<'EOF'\n- bullet one\n- bullet two\nEOF",
    )
    .await;
    assert!(heredoc.status.success(), "{}", stderr(&heredoc));
    assert_eq!(
        stdout(&heredoc),
        r#"args=["general"] prompt=Some("- bullet one\n- bullet two")"#
    );

    let from_file = sh(
        &sandbox,
        "printf 'from file\\n' > brief.txt && prompt-tool general --prompt - < brief.txt",
    )
    .await;
    assert!(from_file.status.success(), "{}", stderr(&from_file));
    assert_eq!(
        stdout(&from_file),
        r#"args=["general"] prompt=Some("from file")"#
    );

    // Inline call without `-` must not read from an open stdin pipe.
    let mut child = sandbox
        .command("prompt-tool")
        .args(["general", "inline text"])
        .stdin(heel::StdioConfig::Piped)
        .stdout(heel::StdioConfig::Piped)
        .stderr(heel::StdioConfig::Piped)
        .spawn()
        .await
        .expect("spawns prompt-tool with open stdin pipe");
    let _held_stdin = child.take_stdin().expect("piped stdin");
    let inline = tokio::time::timeout(std::time::Duration::from_secs(10), child.wait_with_output())
        .await
        .expect("inline call without `-` must not block on open stdin pipe")
        .expect("collects output");
    drop(_held_stdin);
    assert!(inline.status.success(), "{}", stderr(&inline));
    assert_eq!(
        stdout(&inline),
        r#"args=["general", "inline text"] prompt=None"#
    );
}
