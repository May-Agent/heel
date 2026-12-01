//! Direct loopback outbound connections under `allow_loopback_outbound` (#267).

#[cfg(unix)]
mod unix_tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use heel::{AllowAll, ProcessIsolation, Sandbox, SandboxConfig};

    fn spawn_echo_server() -> (u16, thread::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback listener");
        let port = listener.local_addr().expect("local addr").port();
        let handle = thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4];
                if stream.read_exact(&mut buf).is_ok() {
                    let _ = stream.write_all(&buf);
                }
            }
        });
        (port, handle)
    }

    fn connect_script(port: u16) -> String {
        format!(
            "import socket\n\
             s = socket.create_connection(('127.0.0.1', {port}), timeout=5)\n\
             s.sendall(b'ping')\n\
             data = s.recv(4)\n\
             s.close()\n\
             assert data == b'ping', repr(data)\n"
        )
    }

    #[tokio::test]
    async fn default_sandbox_denies_direct_loopback_connect() {
        let (port, _server) = spawn_echo_server();
        let config = SandboxConfig::builder()
            .process_isolation(ProcessIsolation::Subreaper)
            .network(AllowAll)
            .build();
        let sandbox = Sandbox::with_config(config).await.expect("create sandbox");
        let output = sandbox
            .command("python3")
            .args(["-c", &connect_script(port)])
            .output()
            .await
            .expect("run python3");
        assert!(
            !output.status.success(),
            "direct loopback connect must be denied by default"
        );
    }

    #[tokio::test]
    async fn allow_loopback_outbound_permits_direct_loopback_under_deny_all() {
        let (port, server) = spawn_echo_server();
        let config = SandboxConfig::builder()
            .process_isolation(ProcessIsolation::Subreaper)
            .allow_loopback_outbound(true)
            .build();
        let sandbox = Sandbox::with_config(config).await.expect("create sandbox");
        let output = sandbox
            .command("python3")
            .args(["-c", &connect_script(port)])
            .output()
            .await
            .expect("run python3");
        assert!(
            output.status.success(),
            "direct loopback connect failed under allow_loopback_outbound(true):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        server.join().expect("server thread");
    }

    #[tokio::test]
    async fn allow_loopback_outbound_permits_direct_loopback_under_allow_all() {
        let (port, server) = spawn_echo_server();
        let config = SandboxConfig::builder()
            .process_isolation(ProcessIsolation::Subreaper)
            .network(AllowAll)
            .allow_loopback_outbound(true)
            .build();
        let sandbox = Sandbox::with_config(config).await.expect("create sandbox");
        let output = sandbox
            .command("python3")
            .args(["-c", &connect_script(port)])
            .output()
            .await
            .expect("run python3");
        assert!(
            output.status.success(),
            "direct loopback connect failed under AllowAll + allow_loopback_outbound(true):\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        );
        server.join().expect("server thread");
    }
}
