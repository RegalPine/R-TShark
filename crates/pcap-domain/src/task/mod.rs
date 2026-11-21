//! Analysis task lifecycle concepts.
pub mod model;
pub mod pipeline;

pub use model::{TaskProgress, TaskStatus};
pub use pipeline::{ArtifactKind, ArtifactLifecycle, StageKind};
