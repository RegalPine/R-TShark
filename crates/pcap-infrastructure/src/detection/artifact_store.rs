//! The artifact store of PCAP-SD-011 §4.3, §9.4. A stage's produced content is
//! named by a reference that is always relative to one task's workspace, never
//! by an absolute path: a caller that does not own a task cannot point a stage
//! at somebody else's files, which is the isolation rule of §9.4 restated as a
//! type. Small results stay in memory under a key; large ones are written into
//! the task's temporary area so a run never holds a whole intermediate dataset
//! in RAM (SD-008 §10.4).
//!
//! Everything a task wrote disappears with it: `cleanup_task` drops the memory
//! entries and removes the workspace directory, so a released artifact cannot
//! be read back after the task ended.
use crate::ArtifactsConfig;
use pcap_ports::{ArtifactReference, ArtifactStore, ArtifactStoreError};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, MutexGuard};

/// The content one task holds in memory, keyed by `task|key`.
fn memory_key(task_id: &str, key: &str) -> String {
    format!("{task_id}|{key}")
}

/// One task's bookkeeping.
#[derive(Clone, Debug, Default)]
struct Workspace {
    bytes: u64,
    keys: Vec<String>,
    files: Vec<String>,
}

#[derive(Debug, Default)]
struct State {
    tasks: HashMap<String, Workspace>,
    content: HashMap<String, Vec<u8>>,
}

/// In-memory plus temporary-file artifact store.
#[derive(Debug)]
pub struct MemoryArtifactStore {
    config: ArtifactsConfig,
    state: Mutex<State>,
}

impl MemoryArtifactStore {
    pub fn new(config: ArtifactsConfig) -> Self {
        Self {
            config,
            state: Mutex::new(State::default()),
        }
    }

    /// A store writing under `root`, with the configuration's other defaults.
    pub fn with_root(root: impl Into<PathBuf>) -> Self {
        let config = ArtifactsConfig {
            root: root.into(),
            ..ArtifactsConfig::default()
        };
        Self::new(config)
    }

    pub fn config(&self) -> &ArtifactsConfig {
        &self.config
    }

    /// The directory one task writes into. Never handed to a caller as a
    /// reference: references stay relative (§4.3).
    pub fn workspace_dir(&self, task_id: &str) -> PathBuf {
        self.config.root.join(self.prefix(task_id))
    }

    /// The reference prefix naming one task's area.
    fn prefix(&self, task_id: &str) -> String {
        if self.config.isolate_per_task {
            format!("tasks/{task_id}")
        } else {
            "shared".into()
        }
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    fn workspace(&self, task_id: &str) -> Result<Workspace, ArtifactStoreError> {
        self.lock()
            .tasks
            .get(task_id)
            .cloned()
            .ok_or_else(|| ArtifactStoreError::UnknownTask(task_id.to_string()))
    }

    /// How many bytes one task currently holds, memory and disk together.
    pub fn used_bytes(&self, task_id: &str) -> u64 {
        self.lock()
            .tasks
            .get(task_id)
            .map(|workspace| workspace.bytes)
            .unwrap_or(0)
    }

    /// The tasks with an open workspace, sorted for a stable report.
    pub fn open_tasks(&self) -> Vec<String> {
        let mut tasks: Vec<String> = self.lock().tasks.keys().cloned().collect();
        tasks.sort();
        tasks
    }

    /// Rejects anything that would leave the task workspace, and anything that
    /// is not a plain relative path (PCAP-SD-013 §15.1).
    fn check_relative(path: &str, what: &str) -> Result<(), ArtifactStoreError> {
        if path.trim().is_empty() {
            return Err(ArtifactStoreError::PathEscape(format!(
                "{what} is empty, so it names no place inside a workspace"
            )));
        }
        if path.starts_with('/') || path.starts_with('\\') || Path::new(path).is_absolute() {
            return Err(ArtifactStoreError::PathEscape(format!(
                "{what} {path} is absolute; references are relative to a task workspace"
            )));
        }
        for component in path.split(['/', '\\']) {
            if component == ".." {
                return Err(ArtifactStoreError::PathEscape(format!(
                    "{what} {path} escapes the task workspace"
                )));
            }
        }
        Ok(())
    }

    fn charge(&self, task_id: &str, bytes: u64) -> Result<(), ArtifactStoreError> {
        let limit = self.config.max_task_disk_bytes;
        let mut state = self.lock();
        let Some(workspace) = state.tasks.get_mut(task_id) else {
            return Err(ArtifactStoreError::UnknownTask(task_id.to_string()));
        };
        if workspace.bytes.saturating_add(bytes) > limit {
            return Err(ArtifactStoreError::BudgetExceeded {
                task_id: task_id.to_string(),
                limit_bytes: limit,
            });
        }
        workspace.bytes = workspace.bytes.saturating_add(bytes);
        Ok(())
    }

    /// Gives budget back after a write that was charged and then failed, so a
    /// disk error does not shrink what a task may still produce.
    fn refund(&self, task_id: &str, bytes: u64) {
        let mut state = self.lock();
        if let Some(workspace) = state.tasks.get_mut(task_id) {
            workspace.bytes = workspace.bytes.saturating_sub(bytes);
        }
    }
}

impl ArtifactStore for MemoryArtifactStore {
    fn open_task(&self, task_id: &str) -> Result<(), ArtifactStoreError> {
        // A task identifier becomes one path component, so it must be a single
        // component of its own.
        Self::check_relative(task_id, "task id")?;
        let mut state = self.lock();
        state.tasks.entry(task_id.to_string()).or_default();
        Ok(())
    }

    fn put_memory(
        &self,
        task_id: &str,
        key: &str,
        bytes: Vec<u8>,
    ) -> Result<ArtifactReference, ArtifactStoreError> {
        if key.trim().is_empty() {
            return Err(ArtifactStoreError::PathEscape(
                "a memory artifact needs a non-empty key".into(),
            ));
        }
        let size = bytes.len() as u64;
        self.charge(task_id, size)?;
        let mut state = self.lock();
        state.content.insert(memory_key(task_id, key), bytes);
        if let Some(workspace) = state.tasks.get_mut(task_id) {
            if !workspace.keys.iter().any(|known| known == key) {
                workspace.keys.push(key.to_string());
            }
        }
        Ok(ArtifactReference::Memory {
            key: key.to_string(),
        })
    }

    fn put_temporary(
        &self,
        task_id: &str,
        relative_path: &str,
        bytes: &[u8],
    ) -> Result<ArtifactReference, ArtifactStoreError> {
        Self::check_relative(relative_path, "artifact path")?;
        let size = bytes.len() as u64;
        self.charge(task_id, size)?;

        let directory = self.workspace_dir(task_id);
        let target = directory.join(relative_path);
        let written = std::fs::create_dir_all(target.parent().unwrap_or(&directory))
            .and_then(|()| std::fs::write(&target, bytes));
        if let Err(io) = written {
            self.refund(task_id, size);
            return Err(ArtifactStoreError::Io {
                detail: format!("could not write {}: {io}", target.display()),
            });
        }

        let reference = format!("{}/{}", self.prefix(task_id), relative_path);
        let mut state = self.lock();
        if let Some(workspace) = state.tasks.get_mut(task_id) {
            if !workspace.files.contains(&reference) {
                workspace.files.push(reference.clone());
            }
        }
        Ok(ArtifactReference::TemporaryFile {
            relative_path: reference,
        })
    }

    fn read(
        &self,
        task_id: &str,
        reference: &ArtifactReference,
    ) -> Result<Option<Vec<u8>>, ArtifactStoreError> {
        // A closed workspace has nothing to read, and a caller cannot name a
        // task it never opened (§9.4).
        self.workspace(task_id)?;
        match reference {
            ArtifactReference::Memory { key } => {
                Ok(self.lock().content.get(&memory_key(task_id, key)).cloned())
            }
            ArtifactReference::Indexed { entries } => {
                Err(ArtifactStoreError::MissingContent(format!(
                "an indexed artifact of {entries} entries is read through its index, not as bytes"
            )))
            }
            ArtifactReference::TemporaryFile { relative_path } => {
                let prefix = format!("{}/", self.prefix(task_id));
                if !relative_path.starts_with(&prefix) {
                    return Err(ArtifactStoreError::PathEscape(format!(
                        "{relative_path} is outside the workspace of task {task_id}"
                    )));
                }
                let target = self.config.root.join(relative_path);
                match std::fs::read(&target) {
                    Ok(bytes) => Ok(Some(bytes)),
                    Err(io) if io.kind() == std::io::ErrorKind::NotFound => {
                        Err(ArtifactStoreError::MissingContent(relative_path.clone()))
                    }
                    Err(io) => Err(ArtifactStoreError::Io {
                        detail: format!("could not read {}: {io}", target.display()),
                    }),
                }
            }
        }
    }

    fn cleanup_task(&self, task_id: &str) -> Result<u64, ArtifactStoreError> {
        let mut state = self.lock();
        let Some(workspace) = state.tasks.remove(task_id) else {
            // Cleanup runs from a completion handler, which may fire twice; a
            // second pass has nothing left to drop.
            return Ok(0);
        };
        let freed = workspace.bytes;
        for key in &workspace.keys {
            state.content.remove(&memory_key(task_id, key));
        }
        drop(workspace);

        if self.config.cleanup_on_completion {
            let directory = self.workspace_dir(task_id);
            if let Err(io) = std::fs::remove_dir_all(&directory) {
                // A task that wrote nothing temporary has no directory, which
                // is the same finished state as having removed it.
                if io.kind() != std::io::ErrorKind::NotFound {
                    return Err(ArtifactStoreError::Io {
                        detail: format!("could not remove {}: {io}", directory.display()),
                    });
                }
            }
        }
        Ok(freed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root(tag: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("r-tshark-artifacts-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create the temporary artifact root");
        dir
    }

    fn store(tag: &str) -> MemoryArtifactStore {
        MemoryArtifactStore::with_root(root(tag))
    }

    #[test]
    fn a_memory_artifact_is_written_and_read_back_under_its_key() {
        let store = store("memory");
        store.open_task("task-1").expect("workspace opened");
        let reference = store
            .put_memory("task-1", "flow-index", b"three flows".to_vec())
            .expect("stored");
        assert_eq!(
            reference,
            ArtifactReference::Memory {
                key: "flow-index".into()
            }
        );
        assert_eq!(
            store.read("task-1", &reference).expect("readable"),
            Some(b"three flows".to_vec())
        );
        assert_eq!(store.used_bytes("task-1"), 11);
        assert_eq!(store.open_tasks(), vec!["task-1".to_string()]);
    }

    #[test]
    fn opening_a_workspace_twice_does_not_reset_what_it_holds() {
        let store = store("idempotent-open");
        store.open_task("task-1").expect("opened");
        store
            .put_memory("task-1", "k", vec![1, 2, 3])
            .expect("stored");
        store.open_task("task-1").expect("opened again");
        assert_eq!(store.used_bytes("task-1"), 3);
    }

    #[test]
    fn a_temporary_artifact_is_named_relative_to_its_task_and_never_absolute() {
        let store = store("temporary");
        store.open_task("task-1").expect("opened");
        let reference = store
            .put_temporary("task-1", "indexes/flows.idx", b"payload")
            .expect("written");
        let relative = match &reference {
            ArtifactReference::TemporaryFile { relative_path } => relative_path.clone(),
            other => panic!("a temporary write yields a temporary reference, got {other:?}"),
        };
        assert_eq!(relative, "tasks/task-1/indexes/flows.idx");
        assert!(
            !Path::new(&relative).is_absolute(),
            "a reference must not expose where the store keeps files (§4.3)"
        );
        assert_eq!(
            store.read("task-1", &reference).expect("readable"),
            Some(b"payload".to_vec())
        );
        let _ = std::fs::remove_dir_all(store.config.root.clone());
    }

    #[test]
    fn one_task_cannot_read_another_task_by_guessing_its_path() {
        let store = store("isolation");
        store.open_task("task-1").expect("opened");
        store.open_task("task-2").expect("opened");
        let written = store
            .put_temporary("task-1", "report.md", b"private")
            .expect("written");
        let borrowed = ArtifactReference::TemporaryFile {
            relative_path: match &written {
                ArtifactReference::TemporaryFile { relative_path } => relative_path.clone(),
                _ => unreachable!(),
            },
        };
        assert!(matches!(
            store.read("task-2", &borrowed),
            Err(ArtifactStoreError::PathEscape(_))
        ));
        let _ = std::fs::remove_dir_all(store.config.root.clone());
    }

    #[test]
    fn an_escaping_or_absolute_path_is_refused_rather_than_followed() {
        let store = store("escape");
        store.open_task("task-1").expect("opened");
        for path in ["../outside.bin", "/etc/hosts", "a/../../b.bin", ""] {
            let error = store
                .put_temporary("task-1", path, b"x".as_slice())
                .expect_err("refused");
            assert!(
                matches!(error, ArtifactStoreError::PathEscape(_)),
                "{path} should be refused, got {error:?}"
            );
        }
        assert_eq!(
            store.used_bytes("task-1"),
            0,
            "a refused write charges nothing"
        );
    }

    #[test]
    fn an_invalid_task_identifier_names_no_workspace() {
        let store = store("task-id");
        assert!(matches!(
            store.open_task("../elsewhere"),
            Err(ArtifactStoreError::PathEscape(_))
        ));
        assert!(matches!(
            store.open_task("  "),
            Err(ArtifactStoreError::PathEscape(_))
        ));
        assert!(store.open_tasks().is_empty());
    }

    #[test]
    fn a_write_beyond_the_task_budget_is_refused_before_it_happens() {
        let config = ArtifactsConfig {
            max_task_disk_bytes: 8,
            ..ArtifactsConfig::default()
        };
        let store = MemoryArtifactStore::new(config);
        store.open_task("task-1").expect("opened");
        assert!(store.put_memory("task-1", "small", vec![0; 5]).is_ok());
        assert_eq!(
            store
                .put_memory("task-1", "large", vec![0; 5])
                .expect_err("over budget"),
            ArtifactStoreError::BudgetExceeded {
                task_id: "task-1".into(),
                limit_bytes: 8
            }
        );
        assert_eq!(
            store.used_bytes("task-1"),
            5,
            "the refused write is not kept"
        );
    }

    #[test]
    fn writing_for_a_task_that_was_never_opened_is_refused() {
        let store = store("unopened");
        assert_eq!(
            store
                .put_memory("task-9", "k", vec![1])
                .expect_err("no workspace"),
            ArtifactStoreError::UnknownTask("task-9".into())
        );
        assert!(matches!(
            store
                .read("task-9", &ArtifactReference::Memory { key: "k".into() })
                .expect_err("no workspace"),
            ArtifactStoreError::UnknownTask(_)
        ));
    }

    #[test]
    fn cleanup_drops_the_memory_content_and_the_workspace() {
        let store = store("cleanup-memory");
        store.open_task("task-1").expect("opened");
        let reference = store
            .put_memory("task-1", "k", vec![7; 64])
            .expect("stored");
        assert_eq!(store.cleanup_task("task-1").expect("freed"), 64);
        assert_eq!(store.used_bytes("task-1"), 0);
        assert!(matches!(
            store.read("task-1", &reference),
            Err(ArtifactStoreError::UnknownTask(_))
        ));
        assert_eq!(
            store.cleanup_task("task-1").expect("idempotent"),
            0,
            "a completion handler may run twice"
        );
    }

    #[test]
    fn cleanup_removes_the_task_directory_and_its_files() {
        let store = store("cleanup-disk");
        store.open_task("task-1").expect("opened");
        let reference = store
            .put_temporary("task-1", "indexes/flows.idx", b"payload".as_slice())
            .expect("written");
        let directory = store.workspace_dir("task-1");
        assert!(directory.exists(), "a temporary write creates the area");
        assert_eq!(store.cleanup_task("task-1").expect("freed"), 7);
        assert!(
            !directory.exists(),
            "a released artifact must not stay readable (§9.4)"
        );
        assert!(matches!(
            store.read("task-1", &reference),
            Err(ArtifactStoreError::UnknownTask(_))
        ));
    }

    #[test]
    fn a_reference_to_a_file_that_vanished_reports_missing_content() {
        let store = store("missing");
        store.open_task("task-1").expect("opened");
        let reference = store
            .put_temporary("task-1", "out.bin", b"data".as_slice())
            .expect("written");
        std::fs::remove_file(store.workspace_dir("task-1").join("out.bin")).expect("removed");
        assert_eq!(
            store
                .read("task-1", &reference)
                .expect_err("content is gone"),
            ArtifactStoreError::MissingContent("tasks/task-1/out.bin".into())
        );
        let _ = std::fs::remove_dir_all(store.config.root.clone());
    }

    #[test]
    fn an_indexed_reference_carries_no_bytes_to_read() {
        let store = store("indexed");
        store.open_task("task-1").expect("opened");
        assert!(matches!(
            store.read("task-1", &ArtifactReference::Indexed { entries: 12 }),
            Err(ArtifactStoreError::MissingContent(_))
        ));
    }

    #[test]
    fn a_shared_layout_is_used_when_per_task_isolation_is_off() {
        let config = ArtifactsConfig {
            root: root("shared"),
            isolate_per_task: false,
            ..ArtifactsConfig::default()
        };
        let store = MemoryArtifactStore::new(config);
        store.open_task("task-1").expect("opened");
        let reference = store
            .put_temporary("task-1", "notes.txt", b"hi".as_slice())
            .expect("written");
        assert!(
            matches!(&reference, ArtifactReference::TemporaryFile { relative_path } if relative_path == "shared/notes.txt")
        );
        assert_eq!(
            store.read("task-1", &reference).expect("readable"),
            Some(b"hi".to_vec())
        );
        store.cleanup_task("task-1").expect("cleaned");
        let _ = std::fs::remove_dir_all(store.config.root.clone());
    }

    #[test]
    fn keeping_files_survives_a_cleanup_when_the_configuration_asks_for_it() {
        let config = ArtifactsConfig {
            root: root("keep"),
            cleanup_on_completion: false,
            ..ArtifactsConfig::default()
        };
        let store = MemoryArtifactStore::new(config);
        store.open_task("task-1").expect("opened");
        store
            .put_temporary("task-1", "keep.bin", b"x".as_slice())
            .expect("written");
        store.cleanup_task("task-1").expect("cleaned");
        assert!(
            store.workspace_dir("task-1").exists(),
            "the operator kept the files, so the store leaves them for inspection"
        );
        let _ = std::fs::remove_dir_all(store.config.root.clone());
    }
}
