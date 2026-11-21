//! Typed quantities reused across the domain models.
pub mod value_objects;

pub use value_objects::{
    ByteCount, CaptureResourceId, Completeness, DissectionStatus, PacketCount, PacketId,
    TerminationReason, Timestamp,
};
