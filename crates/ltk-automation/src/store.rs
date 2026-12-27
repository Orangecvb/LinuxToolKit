//! Atomic local persistence for workflow definitions and execution journals.

use crate::error::{AutomationError, Result};
use crate::workflow::{ExecutionJournal, WorkflowDefinition};
use ltk_core::{write_atomic_private, AppPaths};
use std::path::{Path, PathBuf};

/// Maximum workflow JSON file size (1 MiB).
const MAX_WORKFLOW_BYTES: usize = 1024 * 1024;

/// Default XDG directory locations for automation and todos.
#[derive(Debug, Clone)]
pub struct AutomationPaths {
    /// Directory storing workflow JSON definitions (`$XDG_DATA_HOME/linuxtoolkit/automation/workflows`).
    pub workflows_dir: PathBuf,
    /// Directory storing resumable execution journals (`$XDG_STATE_HOME/linuxtoolkit/automation/runs`).
    pub runs_dir: PathBuf,
    /// Todo JSON database path (`$XDG_DATA_HOME/linuxtoolkit/automation/todos.json`).
    pub todos_file: PathBuf,
}

impl AutomationPaths {
    /// Resolves paths from standard [`AppPaths`].
    pub fn from_app_paths(paths: &AppPaths) -> Self {
        let data_root = paths.data_dir.join("automation");
        let state_root = paths.state_dir.join("automation");
        Self {
            workflows_dir: data_root.join("workflows"),
            runs_dir: state_root.join("runs"),
            todos_file: data_root.join("todos.json"),
        }
    }

    /// Resolves paths from an explicit base directory (useful for isolated tests).
    pub fn under_dir(root: &Path) -> Self {
        Self {
            workflows_dir: root.join("workflows"),
            runs_dir: root.join("runs"),
            todos_file: root.join("todos.json"),
        }
    }
}

/// Persists workflow definitions as individual `0o600` JSON files.
#[derive(Debug, Clone)]
pub struct WorkflowStore {
    dir: PathBuf,
}

impl WorkflowStore {
    /// Creates a store rooted at `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path_for(&self, id: &str) -> Result<PathBuf> {
        if id.is_empty()
            || id.len() > 64
            || !id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        {
            return Err(AutomationError::Validation(format!(
                "invalid workflow id '{id}'"
            )));
        }
        Ok(self.dir.join(format!("{id}.json")))
    }

    /// Validates and atomically saves `workflow`.
    pub fn save(&self, workflow: &WorkflowDefinition) -> Result<PathBuf> {
        let _ = workflow.validate()?;
        let path = self.path_for(&workflow.id)?;
        let encoded = serde_json::to_vec_pretty(workflow)
            .map_err(|err| AutomationError::Serialization(err.to_string()))?;
        if encoded.len() > MAX_WORKFLOW_BYTES {
            return Err(AutomationError::Validation(
                "workflow exceeds 1 MiB limit".into(),
            ));
        }
        write_atomic_private(&path, &encoded)?;
        Ok(path)
    }

    /// Loads a workflow by ID.
    pub fn load(&self, id: &str) -> Result<WorkflowDefinition> {
        let path = self.path_for(id)?;
        if !path.exists() {
            return Err(AutomationError::NotFound(format!(
                "workflow '{id}' not found"
            )));
        }
        let bytes = std::fs::read(&path)?;
        if bytes.len() > MAX_WORKFLOW_BYTES {
            return Err(AutomationError::Validation(
                "workflow file exceeds 1 MiB limit".into(),
            ));
        }
        let wf: WorkflowDefinition = serde_json::from_slice(&bytes)
            .map_err(|err| AutomationError::Serialization(err.to_string()))?;
        let _ = wf.validate()?;
        Ok(wf)
    }

    /// Lists saved workflow IDs in sorted order.
    pub fn list_ids(&self) -> Result<Vec<String>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".json") {
                ids.push(stem.to_string());
            }
        }
        ids.sort();
        Ok(ids)
    }

    /// Deletes a saved workflow definition.
    pub fn delete(&self, id: &str) -> Result<()> {
        let path = self.path_for(id)?;
        if !path.exists() {
            return Err(AutomationError::NotFound(format!(
                "workflow '{id}' not found"
            )));
        }
        std::fs::remove_file(path)?;
        Ok(())
    }
}

/// Persists execution journals atomically for crash inspection and resume.
#[derive(Debug, Clone)]
pub struct JournalStore {
    dir: PathBuf,
}

impl JournalStore {
    /// Creates a journal store rooted at `dir`.
    pub fn new(dir: impl Into<PathBuf>) -> Self {
        Self { dir: dir.into() }
    }

    fn path_for(&self, run_id: &str) -> Result<PathBuf> {
        if run_id.is_empty()
            || run_id.len() > 80
            || !run_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
        {
            return Err(AutomationError::Validation(format!(
                "invalid run_id '{run_id}'"
            )));
        }
        Ok(self.dir.join(format!("{run_id}.json")))
    }

    /// Atomically saves a run journal.
    pub fn save(&self, journal: &ExecutionJournal) -> Result<PathBuf> {
        let path = self.path_for(&journal.run_id)?;
        let encoded = serde_json::to_vec_pretty(journal)
            .map_err(|err| AutomationError::Serialization(err.to_string()))?;
        write_atomic_private(&path, &encoded)?;
        Ok(path)
    }

    /// Loads a run journal by ID.
    pub fn load(&self, run_id: &str) -> Result<ExecutionJournal> {
        let path = self.path_for(run_id)?;
        if !path.exists() {
            return Err(AutomationError::NotFound(format!(
                "run journal '{run_id}' not found"
            )));
        }
        let bytes = std::fs::read(&path)?;
        serde_json::from_slice(&bytes)
            .map_err(|err| AutomationError::Serialization(err.to_string()))
    }

    /// Lists stored run IDs.
    pub fn list_ids(&self) -> Result<Vec<String>> {
        if !self.dir.exists() {
            return Ok(Vec::new());
        }
        let mut ids = Vec::new();
        for entry in std::fs::read_dir(&self.dir)? {
            let entry = entry?;
            let name = entry.file_name().to_string_lossy().to_string();
            if let Some(stem) = name.strip_suffix(".json") {
                ids.push(stem.to_string());
            }
        }
        ids.sort();
        Ok(ids)
    }
}
