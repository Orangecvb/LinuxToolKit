//! Bounded external command execution with timeout and output limits.

use std::io::Read;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Captured output of a bounded command execution.
#[derive(Debug, Clone)]
pub struct CommandOutput {
    /// Whether the process exited successfully.
    pub success: bool,
    /// UTF-8 lossy stdout (bounded by `max_bytes`).
    pub stdout: String,
    /// UTF-8 lossy stderr (bounded by `max_bytes`).
    pub stderr: String,
}

/// Returns whether `path` exists as an executable regular file (following symlinks).
pub fn executable_exists(path: &str) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path)
        .map(|meta| meta.is_file() && meta.permissions().mode() & 0o111 != 0)
        .unwrap_or(false)
}

fn read_bounded<R: Read>(pipe: Option<R>, max_bytes: usize) -> Vec<u8> {
    let Some(pipe) = pipe else {
        return Vec::new();
    };
    let mut data = Vec::new();
    let _ = pipe.take(max_bytes as u64).read_to_end(&mut data);
    data
}

/// Runs `program` with `args`, a hard timeout, and bounded stdout/stderr capture.
///
/// The process is killed on timeout; output beyond `max_bytes` per stream is discarded.
pub fn run_bounded(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
) -> Result<CommandOutput, String> {
    run_with_env(program, args, timeout, max_bytes, &[])
}

pub(crate) fn run_with_env(
    program: &str,
    args: &[&str],
    timeout: Duration,
    max_bytes: usize,
    env: &[(&str, &std::ffi::OsStr)],
) -> Result<CommandOutput, String> {
    let mut child = Command::new(program)
        .envs(env.iter().copied())
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|err| format!("cannot run {program}: {err}"))?;
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let out_thread = std::thread::spawn(move || read_bounded(stdout, max_bytes));
    let err_thread = std::thread::spawn(move || read_bounded(stderr, max_bytes));
    let deadline = Instant::now() + timeout;
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    let _ = out_thread.join();
                    let _ = err_thread.join();
                    return Err(format!(
                        "{program} timed out after {} ms",
                        timeout.as_millis()
                    ));
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(format!("cannot wait for {program}: {err}"));
            }
        }
    };
    let stdout = out_thread.join().unwrap_or_default();
    let stderr = err_thread.join().unwrap_or_default();
    Ok(CommandOutput {
        success: status.success(),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}
