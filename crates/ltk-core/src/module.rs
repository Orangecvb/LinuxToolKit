//! Module trait, dependency-checked registry, and independent lifecycle runtime.

use crate::error::{CoreError, Result};
use crate::redaction::redact_text;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::watch;

/// Stable module identifier.
pub type ModuleId = String;

/// Boxed future returned by async module lifecycle hooks.
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Cooperative cancellation token backed by a `tokio::sync::watch` channel.
#[derive(Debug, Clone)]
pub struct CancellationToken {
    rx: watch::Receiver<bool>,
}

/// Sender side paired with [`CancellationToken`].
#[derive(Debug, Clone)]
pub struct CancellationSource {
    tx: watch::Sender<bool>,
}

impl CancellationSource {
    /// Creates a new cancellation source/token pair.
    pub fn new() -> (Self, CancellationToken) {
        let (tx, rx) = watch::channel(false);
        (Self { tx }, CancellationToken { rx })
    }

    /// Signals cancellation to all token holders.
    pub fn cancel(&self) {
        let _ = self.tx.send(true);
    }
}

impl Default for CancellationSource {
    fn default() -> Self {
        Self::new().0
    }
}

impl CancellationToken {
    /// Returns `true` if cancellation has already been requested.
    pub fn is_cancelled(&self) -> bool {
        *self.rx.borrow()
    }

    /// Waits until cancellation is requested.
    pub async fn cancelled(&mut self) {
        if *self.rx.borrow() {
            return;
        }
        while self.rx.changed().await.is_ok() {
            if *self.rx.borrow() {
                return;
            }
        }
    }
}

/// Lifecycle state of a registered module.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ModuleState {
    /// Registered and idle with no active tasks or workers.
    Stopped,
    /// Transitioning from stopped to running.
    Starting,
    /// Active and serving requests.
    Running,
    /// Transitioning from running to stopped.
    Stopping,
    /// Isolated after a start/stop failure or timeout.
    Failed,
}

impl fmt::Display for ModuleState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let label = match self {
            Self::Stopped => "stopped",
            Self::Starting => "starting",
            Self::Running => "running",
            Self::Stopping => "stopping",
            Self::Failed => "failed",
        };
        f.write_str(label)
    }
}

/// Static metadata describing a module and its dependencies.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleDescriptor {
    /// Stable identifier (for example `search`, `clipboard`).
    pub id: ModuleId,
    /// Human-readable display name.
    pub display_name: String,
    /// Module contract version.
    pub version: String,
    /// Other module IDs that must be running before this module starts.
    pub dependencies: Vec<ModuleId>,
    /// Permissions requested by this module (documented for auditability).
    pub permissions: Vec<String>,
    /// Default lifecycle timeout in milliseconds.
    pub timeout_ms: u64,
}

/// Health report returned by a running module.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleHealth {
    /// Whether the module considers itself healthy.
    pub ok: bool,
    /// Human-readable status summary.
    pub message: String,
}

/// Runtime snapshot exposed over IPC and CLI status commands.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ModuleSnapshot {
    /// Module metadata.
    pub descriptor: ModuleDescriptor,
    /// Current lifecycle state.
    pub state: ModuleState,
    /// Last redacted error message, if any.
    pub last_error: Option<String>,
}

/// Lifecycle interface implemented by every LinuxToolKit feature module.
pub trait Module: Send + Sync {
    /// Returns static module metadata.
    fn descriptor(&self) -> ModuleDescriptor;

    /// Starts the module. Implementations must observe `cancel`.
    fn start(&self, cancel: CancellationToken) -> BoxFuture<'_, Result<()>>;

    /// Stops the module and releases all background tasks, sockets, or hooks.
    fn stop(&self) -> BoxFuture<'_, Result<()>>;

    /// Reports current module health.
    fn health(&self) -> BoxFuture<'_, ModuleHealth> {
        Box::pin(async {
            ModuleHealth {
                ok: true,
                message: "ok".to_string(),
            }
        })
    }
}

struct ModuleEntry {
    module: Arc<dyn Module>,
    descriptor: ModuleDescriptor,
    state: ModuleState,
    cancel: Option<CancellationSource>,
    last_error: Option<String>,
}

/// Registry coordinating module registration, dependency ordering, timeouts, and fault isolation.
#[derive(Default)]
pub struct ModuleRegistry {
    entries: BTreeMap<ModuleId, ModuleEntry>,
}

impl ModuleRegistry {
    /// Creates an empty module registry.
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a module. Rejects duplicate IDs.
    pub fn register(&mut self, module: Arc<dyn Module>) -> Result<()> {
        let descriptor = module.descriptor();
        if self.entries.contains_key(&descriptor.id) {
            return Err(CoreError::DuplicateModule(descriptor.id));
        }
        self.entries.insert(
            descriptor.id.clone(),
            ModuleEntry {
                module,
                descriptor,
                state: ModuleState::Stopped,
                cancel: None,
                last_error: None,
            },
        );
        Ok(())
    }

    /// Validates that all declared dependencies exist and the dependency graph is acyclic.
    pub fn validate_dependencies(&self) -> Result<()> {
        for (id, entry) in &self.entries {
            for dep in &entry.descriptor.dependencies {
                if !self.entries.contains_key(dep) {
                    return Err(CoreError::InvalidDependency(format!(
                        "module '{id}' depends on missing module '{dep}'"
                    )));
                }
            }
        }
        let mut visiting = BTreeSet::new();
        let mut visited = BTreeSet::new();
        for id in self.entries.keys() {
            self.visit_cycle(id, &mut visiting, &mut visited)?;
        }
        Ok(())
    }

    fn visit_cycle(
        &self,
        id: &str,
        visiting: &mut BTreeSet<String>,
        visited: &mut BTreeSet<String>,
    ) -> Result<()> {
        if visited.contains(id) {
            return Ok(());
        }
        if !visiting.insert(id.to_string()) {
            return Err(CoreError::InvalidDependency(format!(
                "dependency cycle detected involving module '{id}'"
            )));
        }
        if let Some(entry) = self.entries.get(id) {
            for dep in &entry.descriptor.dependencies {
                self.visit_cycle(dep, visiting, visited)?;
            }
        }
        visiting.remove(id);
        visited.insert(id.to_string());
        Ok(())
    }

    /// Starts a single module after confirming its dependencies are running.
    pub async fn start_module(&mut self, id: &str) -> Result<()> {
        let (module, timeout_ms, deps) = {
            let entry = self
                .entries
                .get(id)
                .ok_or_else(|| CoreError::UnknownModule(id.to_string()))?;
            if entry.state == ModuleState::Running {
                return Ok(());
            }
            if entry.state != ModuleState::Stopped && entry.state != ModuleState::Failed {
                return Err(CoreError::InvalidTransition {
                    id: id.to_string(),
                    from: entry.state.to_string(),
                    action: "start".to_string(),
                });
            }
            (
                Arc::clone(&entry.module),
                entry.descriptor.timeout_ms,
                entry.descriptor.dependencies.clone(),
            )
        };

        for dep in deps {
            let dep_running = self
                .entries
                .get(&dep)
                .is_some_and(|e| e.state == ModuleState::Running);
            if !dep_running {
                return Err(CoreError::InvalidDependency(format!(
                    "cannot start '{id}': dependency '{dep}' is not running"
                )));
            }
        }

        let (cancel_src, cancel_tok) = CancellationSource::new();
        if let Some(entry) = self.entries.get_mut(id) {
            entry.state = ModuleState::Starting;
            entry.cancel = Some(cancel_src.clone());
            entry.last_error = None;
        }

        let start_result =
            tokio::time::timeout(Duration::from_millis(timeout_ms), module.start(cancel_tok)).await;

        match start_result {
            Ok(Ok(())) => {
                if let Some(entry) = self.entries.get_mut(id) {
                    entry.state = ModuleState::Running;
                }
                Ok(())
            }
            Ok(Err(err)) => {
                cancel_src.cancel();
                let message = redact_text(&err.to_string());
                if let Some(entry) = self.entries.get_mut(id) {
                    entry.state = ModuleState::Failed;
                    entry.cancel = None;
                    entry.last_error = Some(message.clone());
                }
                Err(CoreError::ModuleFailure {
                    id: id.to_string(),
                    action: "start".to_string(),
                    message,
                })
            }
            Err(_) => {
                cancel_src.cancel();
                let message = format!("start timed out after {timeout_ms}ms");
                if let Some(entry) = self.entries.get_mut(id) {
                    entry.state = ModuleState::Failed;
                    entry.cancel = None;
                    entry.last_error = Some(message);
                }
                Err(CoreError::Timeout {
                    id: id.to_string(),
                    action: "start".to_string(),
                    timeout_ms,
                })
            }
        }
    }

    /// Stops a single module and cancels its token. Refuses if running dependents remain.
    pub async fn stop_module(&mut self, id: &str) -> Result<()> {
        let dependents_running: Vec<String> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                e.state == ModuleState::Running && e.descriptor.dependencies.iter().any(|d| d == id)
            })
            .map(|(k, _)| k.clone())
            .collect();
        if !dependents_running.is_empty() {
            return Err(CoreError::InvalidDependency(format!(
                "cannot stop '{id}': running dependents remain ({})",
                dependents_running.join(", ")
            )));
        }

        let (module, timeout_ms, cancel_src) = {
            let entry = self
                .entries
                .get_mut(id)
                .ok_or_else(|| CoreError::UnknownModule(id.to_string()))?;
            if entry.state == ModuleState::Stopped {
                return Ok(());
            }
            entry.state = ModuleState::Stopping;
            (
                Arc::clone(&entry.module),
                entry.descriptor.timeout_ms,
                entry.cancel.take(),
            )
        };

        if let Some(src) = cancel_src {
            src.cancel();
        }

        match tokio::time::timeout(Duration::from_millis(timeout_ms), module.stop()).await {
            Ok(Ok(())) => {
                if let Some(entry) = self.entries.get_mut(id) {
                    entry.state = ModuleState::Stopped;
                    entry.last_error = None;
                }
                Ok(())
            }
            Ok(Err(err)) => {
                let message = redact_text(&err.to_string());
                if let Some(entry) = self.entries.get_mut(id) {
                    entry.state = ModuleState::Failed;
                    entry.last_error = Some(message.clone());
                }
                Err(CoreError::ModuleFailure {
                    id: id.to_string(),
                    action: "stop".to_string(),
                    message,
                })
            }
            Err(_) => {
                let message = format!("stop timed out after {timeout_ms}ms");
                if let Some(entry) = self.entries.get_mut(id) {
                    entry.state = ModuleState::Failed;
                    entry.last_error = Some(message);
                }
                Err(CoreError::Timeout {
                    id: id.to_string(),
                    action: "stop".to_string(),
                    timeout_ms,
                })
            }
        }
    }

    /// Stops all running modules in reverse dependency order.
    pub async fn stop_all(&mut self) -> Vec<CoreError> {
        let mut errors = Vec::new();
        let order = self.topological_order_best_effort();
        for id in order.into_iter().rev() {
            if let Err(err) = self.stop_module(&id).await {
                errors.push(err);
            }
        }
        errors
    }

    /// Returns snapshots of all registered modules sorted by ID.
    pub fn snapshots(&self) -> Vec<ModuleSnapshot> {
        self.entries
            .values()
            .map(|entry| ModuleSnapshot {
                descriptor: entry.descriptor.clone(),
                state: entry.state,
                last_error: entry.last_error.clone(),
            })
            .collect()
    }

    /// Returns the state of a specific module, if registered.
    pub fn state(&self, id: &str) -> Option<ModuleState> {
        self.entries.get(id).map(|e| e.state)
    }

    /// Checks health for a registered module.
    pub async fn check_health(&self, id: &str) -> Result<ModuleHealth> {
        let module = self
            .entries
            .get(id)
            .map(|e| Arc::clone(&e.module))
            .ok_or_else(|| CoreError::UnknownModule(id.to_string()))?;
        Ok(module.health().await)
    }

    fn topological_order_best_effort(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.entries.len());
        let mut visited = BTreeSet::new();
        let mut stack = BTreeSet::new();

        for id in self.entries.keys() {
            self.dfs_topo(id, &mut visited, &mut stack, &mut out);
        }
        out
    }

    fn dfs_topo(
        &self,
        id: &str,
        visited: &mut BTreeSet<String>,
        stack: &mut BTreeSet<String>,
        out: &mut Vec<String>,
    ) {
        if visited.contains(id) || !stack.insert(id.to_string()) {
            return;
        }
        if let Some(entry) = self.entries.get(id) {
            for dep in &entry.descriptor.dependencies {
                if self.entries.contains_key(dep) {
                    self.dfs_topo(dep, visited, stack, out);
                }
            }
        }
        stack.remove(id);
        visited.insert(id.to_string());
        out.push(id.to_string());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct DummyModule {
        id: &'static str,
        deps: Vec<&'static str>,
        fail_start: bool,
        delay_ms: u64,
        timeout_ms: u64,
        starts: Arc<AtomicUsize>,
        stops: Arc<AtomicUsize>,
    }

    impl DummyModule {
        fn new(id: &'static str, deps: Vec<&'static str>) -> Self {
            Self {
                id,
                deps,
                fail_start: false,
                delay_ms: 0,
                timeout_ms: 500,
                starts: Arc::new(AtomicUsize::new(0)),
                stops: Arc::new(AtomicUsize::new(0)),
            }
        }
    }

    impl Module for DummyModule {
        fn descriptor(&self) -> ModuleDescriptor {
            ModuleDescriptor {
                id: self.id.to_string(),
                display_name: self.id.to_string(),
                version: "0.1.0".to_string(),
                dependencies: self.deps.iter().map(|s| (*s).to_string()).collect(),
                permissions: vec![],
                timeout_ms: self.timeout_ms,
            }
        }

        fn start(&self, _cancel: CancellationToken) -> BoxFuture<'_, Result<()>> {
            let fail = self.fail_start;
            let delay = self.delay_ms;
            let id = self.id;
            let starts = Arc::clone(&self.starts);
            Box::pin(async move {
                if delay > 0 {
                    tokio::time::sleep(Duration::from_millis(delay)).await;
                }
                if fail {
                    return Err(CoreError::ModuleFailure {
                        id: id.to_string(),
                        action: "start".to_string(),
                        message: "bad api_key=sk-secretvalue1234567890".to_string(),
                    });
                }
                starts.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }

        fn stop(&self) -> BoxFuture<'_, Result<()>> {
            let stops = Arc::clone(&self.stops);
            Box::pin(async move {
                stops.fetch_add(1, Ordering::SeqCst);
                Ok(())
            })
        }
    }

    #[tokio::test]
    async fn enforces_dependency_order_and_isolation() {
        let mut reg = ModuleRegistry::new();
        assert!(reg
            .register(Arc::new(DummyModule::new("core_svc", vec![])))
            .is_ok());
        assert!(reg
            .register(Arc::new(DummyModule::new("search", vec!["core_svc"])))
            .is_ok());
        assert!(reg.validate_dependencies().is_ok());

        // Dependent cannot start before dependency.
        assert!(reg.start_module("search").await.is_err());

        assert!(reg.start_module("core_svc").await.is_ok());
        assert!(reg.start_module("search").await.is_ok());
        assert_eq!(reg.state("search"), Some(ModuleState::Running));

        // Dependency cannot stop while dependent is running.
        assert!(reg.stop_module("core_svc").await.is_err());

        let errs = reg.stop_all().await;
        assert!(errs.is_empty());
        assert_eq!(reg.state("search"), Some(ModuleState::Stopped));
        assert_eq!(reg.state("core_svc"), Some(ModuleState::Stopped));
    }

    #[tokio::test]
    async fn detects_cycle_and_redacts_failure() {
        let mut reg = ModuleRegistry::new();
        assert!(reg
            .register(Arc::new(DummyModule::new("a", vec!["b"])))
            .is_ok());
        assert!(reg
            .register(Arc::new(DummyModule::new("b", vec!["a"])))
            .is_ok());
        assert!(matches!(
            reg.validate_dependencies(),
            Err(CoreError::InvalidDependency(_))
        ));

        let mut bad = DummyModule::new("bad", vec![]);
        bad.fail_start = true;
        assert!(reg.register(Arc::new(bad)).is_ok());
        let err = reg.start_module("bad").await.err();
        assert!(err.is_some());
        if let Some(e) = err {
            assert!(!e.to_string().contains("sk-secretvalue1234567890"));
        }
        assert_eq!(reg.state("bad"), Some(ModuleState::Failed));
    }

    #[tokio::test]
    async fn times_out_stuck_module_start() {
        let mut reg = ModuleRegistry::new();
        let mut slow = DummyModule::new("slow", vec![]);
        slow.delay_ms = 200;
        slow.timeout_ms = 30;
        assert!(reg.register(Arc::new(slow)).is_ok());

        let err = reg.start_module("slow").await.err();
        assert!(matches!(err, Some(CoreError::Timeout { .. })));
        assert_eq!(reg.state("slow"), Some(ModuleState::Failed));
    }
}
