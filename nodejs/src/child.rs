use std::fs::File;
use std::io::{self, Read, Write};
use std::sync::Arc;

use blocking::unblock;
use napi::bindgen_prelude::*;
use napi_derive::napi;
use tokio::sync::Mutex;

use crate::command::{ExitStatusJs, ProcessOutputJs};
use crate::error::IntoNapiResult;

/// A spawned child process in the sandbox
#[napi]
pub struct ChildProcessJs {
    control: heel::ChildControl,
    stdin: Arc<Mutex<Option<File>>>,
    stdout: Arc<Mutex<Option<File>>>,
    stderr: Arc<Mutex<Option<File>>>,
    pid: u32,
}

impl ChildProcessJs {
    pub(crate) fn new(mut child: heel::Child) -> Self {
        let pid = child.id();
        let stdin = Arc::new(Mutex::new(child.take_stdin()));
        let stdout = Arc::new(Mutex::new(child.take_stdout()));
        let stderr = Arc::new(Mutex::new(child.take_stderr()));
        let control = child.control();
        Self {
            control,
            stdin,
            stdout,
            stderr,
            pid,
        }
    }
}

async fn drain_pipe(pipe: Option<File>) -> io::Result<Vec<u8>> {
    let Some(mut pipe) = pipe else {
        return Ok(Vec::new());
    };
    unblock(move || {
        let mut buf = Vec::new();
        pipe.read_to_end(&mut buf)?;
        Ok(buf)
    })
    .await
}

async fn read_stream(
    stream: &Arc<Mutex<Option<File>>>,
    name: &'static str,
    max_bytes: u32,
) -> Result<Buffer> {
    let mut guard = Arc::clone(stream).lock_owned().await;
    let bytes = unblock(move || {
        let Some(file) = guard.as_mut() else {
            return Err(Error::from_reason(format!("{name} not available")));
        };
        let mut buf = vec![0u8; max_bytes as usize];
        match file.read(&mut buf) {
            Ok(n) => {
                buf.truncate(n);
                Ok(buf)
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(Vec::new()),
            Err(e) => Err(Error::from_reason(format!(
                "Failed to read from {name}: {e}"
            ))),
        }
    })
    .await?;
    Ok(bytes.into())
}

#[napi]
impl ChildProcessJs {
    /// Get the process ID
    #[napi(getter)]
    pub fn pid(&self) -> u32 {
        self.pid
    }

    /// Wait for the process to exit
    #[napi]
    pub async fn wait(&self) -> Result<ExitStatusJs> {
        let status = self.control.wait().await.into_napi()?;
        Ok(ExitStatusJs {
            success: status.success(),
            code: status.code(),
        })
    }

    /// Wait for the process to exit and collect all output
    #[napi]
    pub async fn wait_with_output(&self) -> Result<ProcessOutputJs> {
        // Closing standard input releases a child that is blocked reading it.
        drop(self.stdin.lock().await.take());
        let stdout = self.stdout.lock().await.take();
        let stderr = self.stderr.lock().await.take();

        let (status, stdout, stderr) =
            tokio::join!(self.control.wait(), drain_pipe(stdout), drain_pipe(stderr));

        let status = status.into_napi()?;
        let stdout = stdout.map_err(heel::Error::from).into_napi()?;
        let stderr = stderr.map_err(heel::Error::from).into_napi()?;

        Ok(ProcessOutputJs {
            status: ExitStatusJs {
                success: status.success(),
                code: status.code(),
            },
            stdout: stdout.into(),
            stderr: stderr.into(),
        })
    }

    /// Kill the process
    #[napi]
    pub async fn kill(&self) -> Result<()> {
        self.control.kill().await.into_napi()
    }

    /// Check if the process has exited without blocking
    #[napi]
    pub async fn try_wait(&self) -> Result<Option<ExitStatusJs>> {
        let status = self.control.try_wait().into_napi()?;
        Ok(status.map(|s| ExitStatusJs {
            success: s.success(),
            code: s.code(),
        }))
    }

    /// Write data to the process stdin
    #[napi]
    pub async fn write_stdin(&self, data: Buffer) -> Result<()> {
        let mut guard = Arc::clone(&self.stdin).lock_owned().await;
        let bytes = data.to_vec();
        unblock(move || {
            let Some(stdin) = guard.as_mut() else {
                return Err(Error::from_reason("stdin not available"));
            };
            stdin
                .write_all(&bytes)
                .map_err(|e| Error::from_reason(format!("Failed to write to stdin: {e}")))?;
            stdin
                .flush()
                .map_err(|e| Error::from_reason(format!("Failed to flush stdin: {e}")))?;
            Ok(())
        })
        .await
    }

    /// Close the process stdin pipe so the child observes EOF
    #[napi]
    pub async fn close_stdin(&self) -> Result<()> {
        drop(self.stdin.lock().await.take());
        Ok(())
    }

    /// Read available data from stdout (non-blocking)
    #[napi]
    pub async fn read_stdout(&self, max_bytes: u32) -> Result<Buffer> {
        read_stream(&self.stdout, "stdout", max_bytes).await
    }

    /// Read available data from stderr (non-blocking)
    #[napi]
    pub async fn read_stderr(&self, max_bytes: u32) -> Result<Buffer> {
        read_stream(&self.stderr, "stderr", max_bytes).await
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    #[test]
    fn drain_pipe_propagates_read_errors() {
        let dir = tempfile::tempdir().expect("tempdir");
        // Reading from a directory descriptor fails deterministically with EISDIR.
        let dir_file = File::open(dir.path()).expect("open tempdir");
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("tokio runtime");
        let result = rt.block_on(drain_pipe(Some(dir_file)));
        assert!(
            result.is_err(),
            "Node drain_pipe must propagate read errors instead of discarding them"
        );
    }
}
