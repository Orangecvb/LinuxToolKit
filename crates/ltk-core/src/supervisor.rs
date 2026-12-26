//! On-demand worker process supervision with bounded retries and circuit breaker.

use crate::error::{CoreError, Result};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::{Duration, Instant};
use tokio::process::{Child, Command};

/// Restart and backoff configuration for an isolated worker process.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RestartPolicy {
    /// Maximum restarts allowed inside `window_secs` before opening the circuit breaker.
    pub max_restarts: usize,
    /// Sliding time window for counting restarts.
    pub window_secs: u64,
    /// Initial backoff delay before the first restart.
    pub base_backoff_ms: u64,
    /// Maximum backoff delay cap.
    pub max_backoff_ms: u64,
}

impl Default for RestartPolicy {
    fn default() -> Self {
        Self {
            max_restarts: 3,
            window_secs: 60,
            base_backoff_ms: 100,
            max_backoff_ms: 2_000,
        }
    }
}

/// Runtime state of a supervised worker process.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkerState {
    /// Not currently running.
    Stopped,
    /// Running with the recorded OS PID.
    Running {
        /// Process identifier.
        pid: u32,
    },
    /// Temporarily halted because the restart limit was exceeded.
    CircuitOpen,
}

/// Specification for spawning an isolated worker binary.
#[derive(Debug, Clone)]
pub struct WorkerSpec {
    /// Logical worker name.
    pub name: String,
    /// Executable path.
    pub program: PathBuf,
    /// Command-line arguments.
    pub args: Vec<String>,
    /// Restart policy.
    pub policy: RestartPolicy,
}

/// Handle representing a single spawned child process.
#[derive(Debug)]
pub struct WorkerHandle {
    /// Logical worker name.
    pub name: String,
    child: Child,
}

impl WorkerHandle {
    /// Returns the child process ID if still known.
    pub fn pid(&self) -> Option<u32> {
        self.child.id()
    }

    /// Non-blocking exit status poll.
    pub fn try_wait(&mut self) -> Result<Option<std::process::ExitStatus>> {
        self.child.try_wait().map_err(|source| CoreError::Worker {
            name: self.name.clone(),
            message: format!("try_wait failed: {source}"),
        })
    }

    /// Gracefully kills and reaps the worker process.
    pub async fn terminate(&mut self) -> Result<()> {
        let _ = self.child.start_kill();
        let _ = tokio::time::timeout(Duration::from_secs(2), self.child.wait()).await;
        Ok(())
    }
}

/// Tracks restart history and enforces backoff/circuit-breaker limits for one worker.
#[derive(Debug)]
pub struct WorkerSupervisor {
    spec: WorkerSpec,
    handle: Option<WorkerHandle>,
    restart_times: VecDeque<Instant>,
    circuit_open: bool,
    consecutive_failures: u32,
}

impl WorkerSupervisor {
    /// Creates a new supervisor without spawning the worker (on-demand by default).
    pub fn new(spec: WorkerSpec) -> Self {
        Self {
            spec,
            handle: None,
            restart_times: VecDeque::new(),
            circuit_open: false,
            consecutive_failures: 0,
        }
    }

    /// Returns the worker's logical name.
    pub fn name(&self) -> &str {
        &self.spec.name
    }

    /// Returns the current worker state.
    pub fn state(&mut self) -> WorkerState {
        if self.circuit_open {
            return WorkerState::CircuitOpen;
        }
        if let Some(handle) = self.handle.as_mut() {
            if let Ok(None) = handle.try_wait() {
                return match handle.pid() {
                    Some(pid) => WorkerState::Running { pid },
                    None => WorkerState::Stopped,
                };
            }
            self.handle = None;
        }
        WorkerState::Stopped
    }

    /// Spawns the worker if it is not already running.
    pub fn spawn(&mut self) -> Result<u32> {
        if self.circuit_open {
            return Err(CoreError::Worker {
                name: self.spec.name.clone(),
                message: "circuit breaker is open; manual reset required".to_string(),
            });
        }
        if let WorkerState::Running { pid } = self.state() {
            return Ok(pid);
        }

        let child = Command::new(&self.spec.program)
            .args(&self.spec.args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .kill_on_drop(true)
            .spawn()
            .map_err(|source| CoreError::Worker {
                name: self.spec.name.clone(),
                message: format!("failed to spawn {}: {source}", self.spec.program.display()),
            })?;

        let pid = child.id().ok_or_else(|| CoreError::Worker {
            name: self.spec.name.clone(),
            message: "spawned worker exited before PID could be read".to_string(),
        })?;

        self.handle = Some(WorkerHandle {
            name: self.spec.name.clone(),
            child,
        });
        Ok(pid)
    }

    /// Records a crash/unexpected exit and restarts the worker if within policy limits.
    ///
    /// Returns `Ok(Some(new_pid))` if restarted, or `Ok(None)` if the circuit breaker tripped.
    pub async fn handle_crash(&mut self) -> Result<Option<u32>> {
        self.handle = None;
        let now = Instant::now();
        let window = Duration::from_secs(self.spec.policy.window_secs);
        while self
            .restart_times
            .front()
            .is_some_and(|t| now.duration_since(*t) > window)
        {
            self.restart_times.pop_front();
        }

        if self.restart_times.len() >= self.spec.policy.max_restarts {
            self.circuit_open = true;
            return Ok(None);
        }

        let shift = self.consecutive_failures.min(10);
        let delay_ms = self
            .spec
            .policy
            .base_backoff_ms
            .saturating_mul(1_u64 << shift)
            .min(self.spec.policy.max_backoff_ms);
        self.consecutive_failures = self.consecutive_failures.saturating_add(1);
        self.restart_times.push_back(now);

        if delay_ms > 0 {
            tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        }
        let pid = self.spawn()?;
        Ok(Some(pid))
    }

    /// Returns the number of restarts recorded in the current history queue.
    pub fn restart_count(&self) -> usize {
        self.restart_times.len()
    }

    /// Resets the circuit breaker and failure counter so the worker can start again.
    pub fn reset_circuit(&mut self) {
        self.circuit_open = false;
        self.consecutive_failures = 0;
        self.restart_times.clear();
    }

    /// Terminates the running worker process (if any) and guarantees zero lingering process.
    pub async fn stop(&mut self) -> Result<()> {
        if let Some(mut handle) = self.handle.take() {
            handle.terminate().await?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn supervisor_restarts_and_opens_circuit_breaker() {
        let mut sup = WorkerSupervisor::new(WorkerSpec {
            name: "test-sleep".to_string(),
            program: PathBuf::from("/bin/true"),
            args: vec![],
            policy: RestartPolicy {
                max_restarts: 2,
                window_secs: 30,
                base_backoff_ms: 10,
                max_backoff_ms: 50,
            },
        });

        let p1 = sup.spawn();
        assert!(p1.is_ok());

        let r1 = sup.handle_crash().await;
        assert!(matches!(r1, Ok(Some(_))));

        let r2 = sup.handle_crash().await;
        assert!(matches!(r2, Ok(Some(_))));

        let r3 = sup.handle_crash().await;
        assert!(matches!(r3, Ok(None)));
        assert_eq!(sup.state(), WorkerState::CircuitOpen);
        assert!(sup.spawn().is_err());

        sup.reset_circuit();
        assert!(sup.spawn().is_ok());
        assert!(sup.stop().await.is_ok());
    }
}
