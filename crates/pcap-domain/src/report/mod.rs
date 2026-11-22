//! Troubleshooting report vocabulary (PCAP-SD-007 §7~§12, PCAP-REQ-004 §7.6,
//! PCAP-REQ-007 §3~§11): the standard chapter structure, the data-sufficiency
//! / capture-assessment statements, and the structured document the builder
//! fills and the renderers turn into Markdown or JSON.
pub mod document;
pub mod model;
pub mod summary;

pub use document::{
    AnalysisScopeStatement, AnomalySummaryRow, CaptureInformation, ChapterState,
    EvidenceSummaryRow, ExecutiveSummary, FindingSummaryRow, HypothesisSummaryRow, KeyObservation,
    LimitationRow, PrimaryFindingDigest, RecommendationRow, ReportChapter, ReportValidationResult,
    TroubleshootingReport, REPORT_VERSION,
};
pub use model::ReportSection;
pub use summary::{CaptureAssessment, CaptureQualityGrade, DataSufficiency, SufficiencyStatement};
