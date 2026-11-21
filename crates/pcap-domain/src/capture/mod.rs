//! Capture resource concepts.
pub mod model;
pub mod quality;

pub use model::{CaptureFormat, CaptureResource, CaptureSource, ContentHash, HashAlgorithm};
pub use quality::{CaptureQualityAssessment, CaptureQualityAssessor, ObservationDirectionality};
