//! Engine-independent network capture concepts.
//!
//! Models are grouped by the question they answer: what a capture is
//! ([`capture`]), what a record is ([`packet`]), how records group into flows
//! ([`flow`]) and TCP sessions ([`session`]), how transport behaviour reads
//! ([`transport`]), how requests pair with responses ([`exchange`]), what
//! deviates from normal ([`anomaly`]), what that means ([`diagnosis`]), what
//! evidence supports the claim ([`evidence`]), when it happened
//! ([`timeline`]), and how all of it is presented ([`report`]). How an
//! analysis task and the stages inside it live ([`task`]), and how results
//! declare their coverage ([`result`]). Shared typed quantities live in
//! [`shared`].
//!
//! The troubleshooting modules are the vocabulary that later phases of
//! PCAP-PLAN-001 fill in: each states the specification section it comes from
//! and the phase that implements the computation, so the crate boundary, the
//! module names and the stable labels are settled once instead of per phase.
//!
//! The crate performs no IO and depends on no serialization: engine and wire
//! formats are the job of the adapters.
pub mod anomaly;
pub mod capture;
pub mod diagnosis;
pub mod error;
pub mod evidence;
pub mod exchange;
pub mod flow;
pub mod packet;
pub mod report;
pub mod result;
pub mod session;
pub mod shared;
pub mod task;
pub mod timeline;
pub mod transport;

pub use anomaly::category::{AnomalyCategory, AnomalyType, UnknownAnomalyType};
pub use anomaly::confidence::{Confidence, ConfidenceFactor, ConfidencePolicy, SeverityPolicy};
pub use anomaly::counter_evidence::{CounterEvidence, CounterEvidenceImpact};
pub use anomaly::dedup::{AnomalyDeduplicationKey, TimeBucket, TimeBucketWidth};
pub use anomaly::entity::{Anomaly, AnomalyEntityReference, AnomalyId};
pub use anomaly::finding::{
    AnomalyAttributes, AnomalyFinding, AttributeValue, FindingId, FindingQuality, RuleHit,
};
pub use anomaly::lifecycle::{AnomalyLifecycle, AnomalyLifecycleState};
pub use anomaly::relation::{AnomalyRelation, AnomalyRelationType};
pub use anomaly::rule::{
    DetectionRule, InvalidRuleVersion, ObservationRequirement, ObservationType, ObservationWindow,
    RuleExecutionScope, RuleGroup, RuleId, RuleIdError, RuleInput, RuleTarget, RuleVersion,
};
pub use anomaly::rules::{
    DetectionResourcePolicy, DetectionThresholds, DnsThresholds, HttpThresholds,
    PerformanceThresholds, ResourcePolicyError, RuleTuningSnapshot, TcpThresholds, TlsThresholds,
};
pub use anomaly::severity::{InvalidSeverity, Severity};
pub use anomaly::timeout::{TimeoutDetector, TimeoutKind, TimeoutVerdict};
pub use capture::model::{
    CaptureFormat, CaptureResource, CaptureSource, ContentHash, HashAlgorithm,
};
pub use capture::quality::{
    CaptureQualityAssessment, CaptureQualityAssessor, ObservationDirectionality,
};
pub use diagnosis::confidence::{ConfidenceLevel, ValidationStatus};
pub use diagnosis::context::{
    CaptureMetadata, DiagnosticContext, DiagnosticCoverage, DiagnosticId,
};
pub use diagnosis::fault_event::{
    CorrelationMethod, EventScope, FaultDomain, FaultEvent, FaultEventDraft, FaultEventId,
    FaultSymptomType,
};
pub use diagnosis::finding::{
    CategoryBasis, DiagnosticLimitation, DiagnosticLimitationKind, EvidenceCompleteness,
    FaultFinding, FaultFindingId, FindingAttempt, FindingType, IndeterminateReason,
    PhenomenonTrigger, PrimaryHypothesis, Recommendation, RecommendationKind, RootCauseCategory,
};
pub use diagnosis::hypothesis::{
    verdict_to_status, FaultHypothesis, GenerationMethod, HypothesisId, HypothesisStatus,
    HypothesisTemplate, TemplateTrigger,
};
pub use diagnosis::result::{DiagnosisStatus, DiagnosticResult, HypothesisRankingEntry};
pub use error::DomainError;
pub use evidence::model::{DerivationInfo, Evidence, EvidenceLimitation, EvidenceRole};
pub use evidence::reference::{
    EvidenceId, EvidenceQuality, EvidenceRef, EvidenceSourceRef, EvidenceType, ExchangeEvidence,
    PacketReference, ProtocolEvidenceType,
};
pub use exchange::dns::{
    DnsCorrelationKey, DnsExchange, DnsRetryClassification, DnsTransactionTable,
};
pub use exchange::http::{
    Http2Placeholder, HttpConversationTable, HttpExchange, HttpExchangeFailureType,
};
pub use exchange::model::{ExchangeId, ExchangeQuality, ExchangeState};
pub use exchange::tls::{
    TlsCompletionConfidence, TlsExchange, TlsHandshakeState, TlsHandshakeTable, TlsVisibilityLevel,
};
pub use flow::model::{
    BidirectionalFlow, ByteMeasure, DirectionalComponent, FlowDirection, FlowKey,
    FlowLifecycleState, FlowObservation, FlowStatistics, FlowTerminationReason, PacketRange,
    PayloadMeasure, ProtocolDistribution, StatisticsBasis, TcpBits, TcpFlagStatistics,
    FLOW_STATISTICS_RULES, MAX_PROTOCOL_ENTRIES,
};
pub use flow::service::{
    direction_of, flow_key, observation_flow_key, observation_protocol_label, protocol_label,
    rank_flows, UNKNOWN_PROTOCOL,
};
pub use packet::model::{
    Endpoint, EndpointKind, PacketDetail, PacketNumber, PacketRecord, ProtocolField, ProtocolLayer,
};
pub use packet::observation::{
    ApplicationObservation, DnsFields, FrameObservation, HttpFields, LinkObservation,
    NetworkObservation, ObservationIssues, PacketObservation, PacketQuality, PacketTimestamp,
    TcpObservation, TlsFields, TransportObservation, UdpObservation, BASE_PROTOCOLS,
};
pub use report::document::{
    AnalysisScopeStatement, AnomalySummaryRow, CaptureInformation, ChapterState,
    EvidenceSummaryRow, ExecutiveSummary, FindingSummaryRow, HypothesisSummaryRow, KeyObservation,
    LimitationRow, PrimaryFindingDigest, RecommendationRow, ReportChapter, ReportValidationResult,
    TroubleshootingReport, REPORT_VERSION,
};
pub use report::model::ReportSection;
pub use report::summary::{
    CaptureAssessment, CaptureQualityGrade, DataSufficiency, SufficiencyStatement,
};
pub use result::model::{AnalysisResult, AnalysisScope};
pub use result::service::{
    CategoryTotals, RankedCategory, RankedCounter, StatisticsGrouping, CAPTURED_BYTE_DEFINITION,
    ORIGINAL_BYTE_DEFINITION, OVERFLOW_CATEGORY, PACKET_DEFINITION,
};
pub use session::model::{
    flags, ApplicationSessionRegistration, HandshakeStatus, LifecycleStatus, TcpSessionKey,
    TcpSessionObservation, TransportSessionRef, UdpBoundaryReason, UdpDatagram, UdpPseudoSession,
    UdpSessionKey, UdpSessionPolicy, UdpSessionTable, UdpTableOutcome, UdpWindowDecision,
    DEFAULT_UDP_IDLE_TIMEOUT_MICROS, MAX_UDP_PAIRS, MAX_UDP_WINDOWS_PER_PAIR,
};
pub use session::service::{
    application_names, is_tcp, observe as observe_session_record, register_application_sessions,
    session_of, transport_session_of, udp_datagram_of, udp_session_of, ApplicationSessionRegistry,
    MAX_APPLICATION_SESSIONS,
};
pub use shared::value_objects::{
    ByteCount, CaptureResourceId, Completeness, DissectionStatus, PacketCount, PacketId,
    TerminationReason, Timestamp,
};
pub use task::model::{TaskProgress, TaskStatus};
pub use task::pipeline::{ArtifactKind, ArtifactLifecycle, StageKind};
pub use task::stage_state::{StageAttempt, StageState};
pub use timeline::event::{
    EventGroup, EventSource, EventType, TimelineEvent, TimelineEventId, TimelineScope,
};
pub use timeline::model::{Timeline, TimelineId};
pub use timeline::quality::TimelineQuality;
pub use transport::acknowledgment::{
    AckFact, AcknowledgementObservation, AcknowledgementTracker, DUPLICATE_ACK_THRESHOLD,
};
pub use transport::facts::{
    observation_direction, EngineEvidence, TcpBehaviourFact, TransportFlowState,
    TransportFlowSummary,
};
pub use transport::rtt::{RttEstimator, RttMeasurement, RttStatistics, SampleOutcome};
pub use transport::sequence::{
    seq_delta, seq_ge, seq_gt, seq_le, seq_lt, PayloadRanges, Placement, SequenceAnchor,
    DEFAULT_RANGE_LIMIT, HALF_RING,
};
pub use transport::state::{
    ConnectOutcome, ConnectionEvent, ConnectionFact, ConnectionPhase, ConnectionStateMachine,
};
pub use transport::window::{
    elapsed_micros, WindowAdvertisement, WindowFact, WindowObserver, WINDOW_DEFINITION,
};
