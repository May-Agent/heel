//! Run alone so the process's broker threads all belong to this test.
#![cfg(target_os = "linux")]

mod fixtures;

use std::io;
use std::time::Duration;

use fixtures::host::{reader, sh, start, stderr, stdout};
use heel::{DenyAll, ProcessIsolation};

fn broker_alive() -> io::Result<bool> {
    for task in std::fs::read_dir("/proc/self/task")? {
        match std::fs::read_to_string(task?.path().join("comm")) {
            Ok(name) if name.starts_with("heel-broker") => return Ok(true),
            Ok(_) => {}
            // A thread can exit between listing the directory and reading comm.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error),
        }
    }
    Ok(false)
}

#[tokio::test]
async fn last_task_releases_each_commands_broker_workers() -> io::Result<()> {
    let home = fixtures::tempdir();
    let sandbox = start(
        reader(DenyAll, home.path())
            .process_isolation(ProcessIsolation::Subreaper)
            .broker_sync_wake_up(false),
    )
    .await;
    assert!(broker_alive()?, "the sandbox must use the broker");
    for _ in 0..3 {
        let output = sh(
            &sandbox,
            "cat /dev/null & cat /dev/null && wait && echo done",
        )
        .await;
        assert!(output.status.success(), "{}", stderr(&output));
        assert_eq!(stdout(&output), "done");
    }
    drop(sandbox);
    tokio::time::timeout(Duration::from_secs(5), async {
        while broker_alive()? {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        Ok(())
    })
    .await
    .expect("broker workers and log thread exit after their last task")
}
