//! Analysis task lifecycle concepts.
pub mod model;
pub mod pipeline;
pub mod stage_state;

pub use model::{TaskProgress, TaskStatus};
pub use pipeline::{ArtifactKind, ArtifactLifecycle, StageKind};
pub use stage_state::{StageAttempt, StageState};
