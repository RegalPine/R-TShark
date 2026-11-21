//! Result coverage concepts.
pub mod model;
pub mod service;

pub use model::{AnalysisResult, AnalysisScope};
pub use service::{
    CategoryTotals, RankedCategory, RankedCounter, StatisticsGrouping, CAPTURED_BYTE_DEFINITION,
    ORIGINAL_BYTE_DEFINITION, OVERFLOW_CATEGORY, PACKET_DEFINITION,
};
