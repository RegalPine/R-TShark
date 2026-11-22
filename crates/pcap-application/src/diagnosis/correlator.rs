//! Seven-dimension correlation of one detection run's anomalies
//! (PCAP-SD-006 §5, PCAP-REQ-006 §4.3, PCAP-PLAN-001 A4.2).
//!
//! The seven dimensions are the ones the plan names: flow, session, endpoint,
//! protocol exchange, time proximity, anomaly type and shared evidence. Six
//! of them merge anomalies into a [`CorrelationCluster`]; the time-proximity
//! dimension never merges on its own and never asserts a cause — it records a
//! hint beside the cluster it sits in, because PCAP-REQ-006 §4.3 allows
//! proximity only as a recorded observation, and a time-ordered coincidence
//! is not a causal chain (PCAP-PLAN-001 DR-020's timeline stance).
//!
//! The cluster carries the correlation rule name ([`CorrelationMethod`]) and
//! the confidence of the association. A confidence here describes how firmly
//! the *association* was established, never how likely a fault is.
use pcap_domain::{
    Anomaly, AnomalyEntityReference, AnomalyId, AnomalyRelation, AnomalyRelationType, AnomalyType,
    ConfidenceLevel, CorrelationMethod, EvidenceId, ExchangeId, FindingId, FlowKey,
    PacketTimestamp, TcpSessionObservation, TransportSessionRef,
};
use std::collections::{BTreeMap, BTreeSet};

/// How close in time two anomalies on the same flow must be to record a
/// proximity hint. Engineering choice, stated here so the number is visible
/// and testable rather than implicit.
pub const PROXIMITY_WINDOW_MS: i64 = 60_000;

/// The seven correlation dimensions (PCAP-PLAN-001 A4.2).
///
/// [`CorrelationDimension::TimeProximity`] participates in hints only: six
/// dimensions merge, the seventh observes.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CorrelationDimension {
    SharedEvidence,
    Session,
    Exchange,
    Flow,
    Endpoint,
    AnomalyType,
    TimeProximity,
}

impl CorrelationDimension {
    /// The dimension's own label, for a report that says which dimension
    /// carried a cluster.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SharedEvidence => "SHARED_EVIDENCE",
            Self::Session => "SESSION",
            Self::Exchange => "EXCHANGE",
            Self::Flow => "FLOW",
            Self::Endpoint => "ENDPOINT",
            Self::AnomalyType => "ANOMALY_TYPE",
            Self::TimeProximity => "TIME_PROXIMITY",
        }
    }

    /// The correlation rule the dimension names when it dominates a cluster
    /// (PCAP-REQ-006 §4.3's seven rules). Shared evidence is not itself one
    /// of the seven rules — two anomalies citing one frame share the target
    /// and the pattern — so it maps to `SameTargetAndPattern` and keeps its
    /// own dimension label for the explanation.
    pub const fn method(self) -> Option<CorrelationMethod> {
        match self {
            Self::SharedEvidence | Self::Endpoint => Some(CorrelationMethod::SameTargetAndPattern),
            Self::Session => Some(CorrelationMethod::SameTcpSession),
            Self::Exchange => Some(CorrelationMethod::HttpRequestResponsePair),
            Self::Flow => Some(CorrelationMethod::SameFlowAndProximity),
            Self::AnomalyType => Some(CorrelationMethod::RepeatedAnomalyAcrossWindows),
            Self::TimeProximity => None,
        }
    }

    /// How firmly the dimension establishes an association. A confidence
    /// here is about the association, never about a fault.
    pub const fn confidence(self) -> ConfidenceLevel {
        match self {
            Self::SharedEvidence | Self::Session => ConfidenceLevel::High,
            Self::Exchange | Self::Flow | Self::Endpoint => ConfidenceLevel::Medium,
            Self::AnomalyType | Self::TimeProximity => ConfidenceLevel::Low,
        }
    }
}

/// One cluster of anomalies the seven dimensions tied together.
///
/// A single-anomaly cluster is honest output, not a failure: it says this
/// anomaly stands alone in the run, with no association support behind it.
#[derive(Clone, Debug, PartialEq)]
pub struct CorrelationCluster {
    /// `cluster-01`, numbered in the order clusters are reported.
    pub cluster_id: String,
    /// The dimension that dominated the merge, `None` for a standalone
    /// anomaly nothing tied to.
    pub dimension: Option<CorrelationDimension>,
    /// The correlation rule the dominant dimension names
    /// (PCAP-REQ-006 §4.3), `None` when no rule was established.
    pub method: Option<CorrelationMethod>,
    /// The anomalies of the cluster, in detection order.
    pub anomalies: Vec<AnomalyId>,
    /// The findings behind those anomalies.
    pub findings: Vec<FindingId>,
    /// The evidence ids those anomalies cite.
    pub evidence: Vec<EvidenceId>,
    /// The flows the anomalies name, first appearance first.
    pub flows: Vec<FlowKey>,
    /// How firmly the association is established.
    pub confidence: ConfidenceLevel,
    /// Recorded proximity hints. A hint states a time-and-place fact; it
    /// never states a cause.
    pub proximity_hints: Vec<String>,
}

/// One anomaly reduced to what the dimensions compare.
struct Observed {
    id: AnomalyId,
    anomaly_type: AnomalyType,
    flows: Vec<FlowKey>,
    sessions: Vec<TransportSessionRef>,
    exchanges: Vec<ExchangeId>,
    endpoints: Vec<String>,
    evidence: Vec<EvidenceId>,
    findings: Vec<FindingId>,
    first: Option<PacketTimestamp>,
}

impl Observed {
    fn describe(anomaly: &Anomaly) -> Self {
        let mut flows = Vec::new();
        let mut sessions = Vec::new();
        let mut exchanges = Vec::new();
        let mut endpoints = Vec::new();
        for entity in &anomaly.affected_entities {
            match entity {
                AnomalyEntityReference::Flow(key) => {
                    for endpoint in [&key.source, &key.destination] {
                        push_unique(&mut endpoints, endpoint_key(endpoint));
                    }
                    push_flow(&mut flows, key.clone());
                }
                AnomalyEntityReference::TransportSession(reference) => {
                    let (a, b) = session_endpoints(reference);
                    push_unique(&mut endpoints, endpoint_key(a));
                    push_unique(&mut endpoints, endpoint_key(b));
                    push_unique(&mut sessions, reference.clone());
                }
                AnomalyEntityReference::ProtocolExchange(id) => {
                    push_unique(&mut exchanges, *id);
                }
                // A packet or the capture as a whole names no endpoint pair.
                AnomalyEntityReference::Packet { .. } | AnomalyEntityReference::Capture { .. } => {}
            }
        }
        Self {
            id: anomaly.anomaly_id,
            anomaly_type: anomaly.anomaly_type,
            flows,
            sessions,
            exchanges,
            endpoints,
            evidence: anomaly.evidence.clone(),
            findings: anomaly.findings.clone(),
            first: anomaly.first_observed_at,
        }
    }

    /// Whether the two observations share one transport session: the same
    /// named session, or both riding one session fact's endpoint pair. The
    /// shared-flow comparison owns its own branch in `compare` — one place
    /// names one dimension, so the flow check never rides in here.
    fn shares_transport(&self, other: &Observed, sessions: &[TcpSessionObservation]) -> bool {
        if self
            .sessions
            .iter()
            .any(|session| other.sessions.iter().any(|other| other == session))
        {
            return true;
        }
        // The session facts extend the entity references: an anomaly that
        // names only endpoints rides the session those endpoints belong to.
        let on_shared_session = |left: &Observed, right: &Observed| {
            sessions.iter().any(|observed| {
                let (a, b) = (&observed.key.a, &observed.key.b);
                left.endpoints.contains(&endpoint_key(a))
                    && left.endpoints.contains(&endpoint_key(b))
                    && right.endpoints.contains(&endpoint_key(a))
                    && right.endpoints.contains(&endpoint_key(b))
            })
        };
        on_shared_session(self, other)
    }

    fn milliseconds_between(&self, other: &Observed) -> Option<i64> {
        let to_millis =
            |stamp: PacketTimestamp| stamp.seconds * 1_000 + (stamp.nanoseconds / 1_000_000) as i64;
        let left = self.first?;
        let right = other.first?;
        Some((to_millis(left) - to_millis(right)).abs())
    }
}

/// The result of one pairwise comparison across the seven dimensions.
enum Hit {
    /// A dimension that merges the pair into one cluster, with the proximity
    /// fact when the two sat close in time as well.
    Merge(CorrelationDimension, Option<i64>),
    /// Time proximity alone: recorded, never merged.
    Proximity(i64),
    Nothing,
}

/// Whether the two observations sat close in time, and how close.
fn near_within_window(left: &Observed, right: &Observed) -> Option<i64> {
    let milliseconds = left.milliseconds_between(right)?;
    (milliseconds <= PROXIMITY_WINDOW_MS).then_some(milliseconds)
}

fn compare(left: &Observed, right: &Observed, sessions: &[TcpSessionObservation]) -> Hit {
    let shared_evidence = left.evidence.iter().any(|id| right.evidence.contains(id))
        || left
            .findings
            .iter()
            .any(|finding| right.findings.contains(finding));
    let shared_session = left.shares_transport(right, sessions);
    let shared_exchange = left.exchanges.iter().any(|id| right.exchanges.contains(id));
    let shared_endpoint = left
        .endpoints
        .iter()
        .any(|endpoint| right.endpoints.contains(endpoint));
    // Priority is the specification's own order of firmness: a shared frame
    // outranks a shared session, which outranks a shared exchange, and so on.
    if shared_evidence {
        return Hit::Merge(CorrelationDimension::SharedEvidence, None);
    }
    if shared_session {
        return Hit::Merge(CorrelationDimension::Session, None);
    }
    if shared_exchange {
        return Hit::Merge(CorrelationDimension::Exchange, None);
    }
    if left.flows.iter().any(|flow| {
        right
            .flows
            .iter()
            .any(|other| flows_equivalent(flow, other))
    }) {
        // Rule one of PCAP-REQ-006 §4.3 is the shared five-tuple *with*
        // nearby timestamps: the proximity fact travels with the merge when
        // it holds, so the cluster can state it as a hint, not a cause.
        return Hit::Merge(CorrelationDimension::Flow, near_within_window(left, right));
    }
    if shared_endpoint {
        return Hit::Merge(CorrelationDimension::Endpoint, None);
    }
    if left.anomaly_type == right.anomaly_type {
        return Hit::Merge(CorrelationDimension::AnomalyType, None);
    }
    match near_within_window(left, right) {
        // Proximity without any shared place is not one of REQ-006 §4.3's
        // rules, so it never merges; the hint is still worth recording.
        Some(ms) => Hit::Proximity(ms),
        None => Hit::Nothing,
    }
}

/// Correlates the run's anomalies into clusters (PCAP-SD-006 §5, A4.2).
///
/// Deterministic: the input order decides the pair order, the pair order
/// decides the cluster order, and equal comparisons keep their order — a
/// second run over the same facts produces the same clusters.
pub fn correlate(
    anomalies: &[Anomaly],
    relations: &[AnomalyRelation],
    sessions: &[TcpSessionObservation],
) -> Vec<CorrelationCluster> {
    let observed: Vec<Observed> = anomalies.iter().map(Observed::describe).collect();
    let mut parent: Vec<usize> = (0..observed.len()).collect();
    let mut hints: BTreeMap<usize, Vec<String>> = BTreeMap::new();
    let mut dominated: BTreeMap<usize, CorrelationDimension> = BTreeMap::new();
    let mut shared_evidence_pairs: BTreeSet<(usize, usize)> = BTreeSet::new();

    // The relations the detection stated are evidence too: a SharesEvidence
    // relation names the same fact two anomalies rest on (§15.4).
    for relation in relations {
        if relation.relation_type == AnomalyRelationType::SharesEvidence {
            if let (Some(left), Some(right)) = (
                position_of(&observed, relation.source_anomaly_id),
                position_of(&observed, relation.target_anomaly_id),
            ) {
                shared_evidence_pairs.insert(order(left, right));
            }
        }
    }

    for left in 0..observed.len() {
        for right in (left + 1)..observed.len() {
            if shared_evidence_pairs.contains(&order(left, right)) {
                union(&mut parent, left, right);
                dominated
                    .entry(left)
                    .and_modify(|current| promote(current, CorrelationDimension::SharedEvidence))
                    .or_insert(CorrelationDimension::SharedEvidence);
                continue;
            }
            match compare(&observed[left], &observed[right], sessions) {
                Hit::Merge(dimension, proximity) => {
                    union(&mut parent, left, right);
                    dominated
                        .entry(left)
                        .and_modify(|current| promote(current, dimension))
                        .or_insert(dimension);
                    if let Some(ms) = proximity {
                        hints.entry(left).or_default().push(shared_flow_hint(
                            &observed[left],
                            &observed[right],
                            ms,
                        ));
                    }
                }
                Hit::Proximity(ms) => {
                    hints.entry(left).or_default().push(co_window_hint(
                        &observed[left],
                        &observed[right],
                        ms,
                    ));
                }
                Hit::Nothing => {}
            }
        }
    }

    // A root is a cluster; members keep detection order, roots keep first
    // appearance, so the output order is stable (§16.3).
    let mut roots: Vec<usize> = Vec::new();
    let mut members: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for index in 0..observed.len() {
        let root = find(&mut parent, index);
        members.entry(root).or_default().push(index);
        if !roots.contains(&root) {
            roots.push(root);
        }
    }

    let mut clusters = Vec::with_capacity(roots.len());
    for (number, root) in roots.into_iter().enumerate() {
        let group = &members[&root];
        let dimension = dominated.get(&root).copied();
        let mut flows = Vec::new();
        let mut findings = Vec::new();
        let mut evidence = Vec::new();
        for index in group {
            for flow in &observed[*index].flows {
                push_flow(&mut flows, flow.clone());
            }
            for finding in &observed[*index].findings {
                push_unique(&mut findings, *finding);
            }
            for id in &observed[*index].evidence {
                push_unique(&mut evidence, id.clone());
            }
        }
        let mut proximity_hints = hints.remove(&root).unwrap_or_default();
        // Hints recorded on any member travel with the cluster: the members
        // share the cluster's place, so the observation does too.
        for index in group {
            if let Some(extra) = hints.remove(index) {
                proximity_hints.extend(extra);
            }
        }
        clusters.push(CorrelationCluster {
            cluster_id: format!("cluster-{:02}", number + 1),
            dimension,
            method: dimension.and_then(CorrelationDimension::method),
            anomalies: group.iter().map(|index| observed[*index].id).collect(),
            findings,
            evidence,
            flows,
            confidence: dimension.map_or(ConfidenceLevel::Low, CorrelationDimension::confidence),
            proximity_hints,
        });
    }
    clusters
}

fn position_of(observed: &[Observed], id: AnomalyId) -> Option<usize> {
    observed.iter().position(|entry| entry.id == id)
}

/// The shared-flow proximity fact: same place, close in time, no cause.
fn shared_flow_hint(left: &Observed, right: &Observed, milliseconds: i64) -> String {
    format!(
        "异常 {} 与异常 {} 在同一流上 {} ms 内相继出现；时间邻近仅作为线索记录，不构成因果断言",
        left.id.get(),
        right.id.get(),
        milliseconds
    )
}

/// The observation-window fact for two anomalies that share no place at all:
/// recorded so the explanation can say what was seen together, and what was
/// not concluded from it.
fn co_window_hint(left: &Observed, right: &Observed, milliseconds: i64) -> String {
    format!(
        "异常 {} 与异常 {} 在 {} ms 内先后出现，但未观察到共同的流或会话；时间邻近仅作为线索记录，不构成因果断言",
        left.id.get(),
        right.id.get(),
        milliseconds
    )
}

/// Orders a pair so both directions share one key.
fn order(left: usize, right: usize) -> (usize, usize) {
    if left <= right {
        (left, right)
    } else {
        (right, left)
    }
}

fn find(parent: &mut [usize], mut index: usize) -> usize {
    while parent[index] != index {
        parent[index] = parent[parent[index]];
        index = parent[index];
    }
    index
}

fn union(parent: &mut [usize], left: usize, right: usize) {
    let (left, right) = (find(parent, left), find(parent, right));
    // The lower root wins, so the cluster's first anomaly stays its root and
    // the member order stays the detection order.
    if left <= right {
        parent[right] = left;
    } else {
        parent[left] = right;
    }
}

/// Keeps the firmer dimension as a cluster's dominator. The enum's
/// declaration order is the firmness order, so a plain max is correct.
fn promote(current: &mut CorrelationDimension, candidate: CorrelationDimension) {
    if candidate < *current {
        *current = candidate;
    }
}

fn push_unique<T: PartialEq + Clone>(items: &mut Vec<T>, item: T) {
    if !items.contains(&item) {
        items.push(item);
    }
}

fn push_unique_owned<T: PartialEq>(items: &mut Vec<T>, item: T) {
    if !items.contains(&item) {
        items.push(item);
    }
}

fn push_flow(flows: &mut Vec<FlowKey>, flow: FlowKey) {
    push_unique_owned(flows, flow);
}

/// Endpoint identity as the endpoint and endpoint dimensions compare it.
fn endpoint_key(endpoint: &pcap_domain::Endpoint) -> String {
    match endpoint.port {
        Some(port) => format!("{}:{}", endpoint.address, port),
        None => endpoint.address.clone(),
    }
}

/// The two endpoints a transport session reference names.
fn session_endpoints(
    reference: &TransportSessionRef,
) -> (&pcap_domain::Endpoint, &pcap_domain::Endpoint) {
    match reference {
        TransportSessionRef::Tcp(key) => (&key.a, &key.b),
        TransportSessionRef::Udp(key) => (&key.a, &key.b),
    }
}

/// Flow identity with the direction folded away: the same pair observed from
/// either side is one flow.
fn flows_equivalent(left: &FlowKey, right: &FlowKey) -> bool {
    canonical_flow(left) == canonical_flow(right)
}

fn canonical_flow(flow: &FlowKey) -> (String, String, String) {
    let source = endpoint_key(&flow.source);
    let destination = endpoint_key(&flow.destination);
    if source <= destination {
        (source, destination, flow.protocol.clone())
    } else {
        (destination, source, flow.protocol.clone())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{AnomalyId, AnomalyType, Confidence, Severity};

    /// A capture-level anomaly carries no entity to correlate on.
    fn capture_anomaly(number: u64, kind: AnomalyType) -> Anomaly {
        Anomaly::new(
            AnomalyId::new(number).expect("valid id"),
            kind,
            Severity::Medium,
            Confidence::new(0.6, Vec::new()),
            Some(PacketTimestamp {
                seconds: 100,
                nanoseconds: 0,
            }),
            AnomalyEntityReference::Capture {
                capture_id: "a.pcap".into(),
            },
        )
    }

    fn host_anomaly(number: u64, kind: AnomalyType, host: &str, port: u16) -> Anomaly {
        let mut anomaly = capture_anomaly(number, kind);
        anomaly.affected_entities = vec![AnomalyEntityReference::Flow(FlowKey {
            source: pcap_domain::Endpoint::network(host, Some(1234)),
            destination: pcap_domain::Endpoint::network("10.0.0.2", Some(port)),
            protocol: "tcp".into(),
            direction: pcap_domain::FlowDirection::Forward,
        })];
        anomaly
    }

    fn flow_anomaly(number: u64, kind: AnomalyType, port: u16) -> Anomaly {
        host_anomaly(number, kind, "10.0.0.1", port)
    }

    #[test]
    fn two_anomalies_on_one_flow_merge_into_one_cluster() {
        let anomalies = vec![
            flow_anomaly(1, AnomalyType::TcpHandshakeIncomplete, 443),
            flow_anomaly(2, AnomalyType::TcpRetransmission, 443),
        ];
        let clusters = correlate(&anomalies, &[], &[]);
        assert_eq!(clusters.len(), 1, "the same flow is one place");
        let cluster = &clusters[0];
        assert_eq!(
            cluster.anomalies,
            vec![AnomalyId::new(1).unwrap(), AnomalyId::new(2).unwrap()]
        );
        assert_eq!(cluster.dimension, Some(CorrelationDimension::Flow));
        assert_eq!(
            cluster.method,
            Some(CorrelationMethod::SameFlowAndProximity),
            "a flow association names REQ-006 §4.3's first rule"
        );
        assert_eq!(cluster.confidence, ConfidenceLevel::Medium);
    }

    #[test]
    fn the_same_flow_from_both_sides_is_one_flow() {
        let mut reverse = flow_anomaly(2, AnomalyType::TcpRetransmission, 443);
        reverse.affected_entities = vec![AnomalyEntityReference::Flow(FlowKey {
            source: pcap_domain::Endpoint::network("10.0.0.2", Some(443)),
            destination: pcap_domain::Endpoint::network("10.0.0.1", Some(1234)),
            protocol: "tcp".into(),
            direction: pcap_domain::FlowDirection::Reverse,
        })];
        let anomalies = vec![
            flow_anomaly(1, AnomalyType::TcpHandshakeIncomplete, 443),
            reverse,
        ];
        let clusters = correlate(&anomalies, &[], &[]);
        assert_eq!(clusters.len(), 1, "direction folds away");
    }

    #[test]
    fn the_same_anomaly_type_across_separate_targets_repeats_across_windows() {
        let anomalies = vec![
            flow_anomaly(1, AnomalyType::TcpHandshakeIncomplete, 443),
            host_anomaly(2, AnomalyType::TcpHandshakeIncomplete, "10.0.0.3", 8080),
        ];
        let clusters = correlate(&anomalies, &[], &[]);
        assert_eq!(clusters.len(), 1, "the type dimension ties them");
        assert_eq!(
            clusters[0].method,
            Some(CorrelationMethod::RepeatedAnomalyAcrossWindows),
            "no shared place, only the repeated pattern"
        );
        assert_eq!(clusters[0].confidence, ConfidenceLevel::Low);
    }

    #[test]
    fn a_standalone_anomaly_is_reported_as_its_own_cluster() {
        let anomalies = vec![capture_anomaly(1, AnomalyType::CaptureIncomplete)];
        let clusters = correlate(&anomalies, &[], &[]);
        assert_eq!(clusters.len(), 1);
        assert_eq!(clusters[0].dimension, None, "nothing tied it to anything");
        assert_eq!(clusters[0].method, None);
        assert_eq!(clusters[0].confidence, ConfidenceLevel::Low);
        assert!(clusters[0].proximity_hints.is_empty());
    }

    #[test]
    fn proximity_without_a_shared_place_records_a_hint_and_never_merges() {
        let mut near = capture_anomaly(2, AnomalyType::HighRtt);
        near.first_observed_at = Some(PacketTimestamp {
            seconds: 130,
            nanoseconds: 0,
        });
        near.last_observed_at = Some(PacketTimestamp {
            seconds: 130,
            nanoseconds: 0,
        });
        let base = capture_anomaly(1, AnomalyType::DnsTimeout);
        let clusters = correlate(&[base, near], &[], &[]);
        assert_eq!(clusters.len(), 2, "time alone is not one of §4.3's rules");
        assert_eq!(
            clusters[0].proximity_hints.len(),
            1,
            "the co-window fact is recorded"
        );
        assert!(clusters[0].proximity_hints[0].contains("不构成因果"));
        assert!(clusters[1].proximity_hints.is_empty());
    }

    #[test]
    fn proximity_on_the_shared_flow_merges_and_records_the_hint() {
        let mut later = flow_anomaly(2, AnomalyType::TcpRetransmission, 443);
        later.first_observed_at = Some(PacketTimestamp {
            seconds: 145,
            nanoseconds: 0,
        });
        let anomalies = vec![
            flow_anomaly(1, AnomalyType::TcpHandshakeIncomplete, 443),
            later,
        ];
        let clusters = correlate(&anomalies, &[], &[]);
        assert_eq!(clusters.len(), 1);
        assert_eq!(
            clusters[0].proximity_hints.len(),
            1,
            "the proximity hint is recorded beside the cluster"
        );
        assert!(
            clusters[0].proximity_hints[0].contains("不构成因果"),
            "the hint states the boundary explicitly"
        );
    }

    #[test]
    fn a_stated_relation_of_shared_evidence_dominates_the_merge() {
        let anomalies = vec![
            flow_anomaly(1, AnomalyType::TcpRetransmission, 443),
            flow_anomaly(2, AnomalyType::TcpZeroWindow, 443),
        ];
        let relations = vec![AnomalyRelation::new(
            AnomalyId::new(1).unwrap(),
            AnomalyId::new(2).unwrap(),
            AnomalyRelationType::SharesEvidence,
        )];
        let clusters = correlate(&anomalies, &relations, &[]);
        assert_eq!(clusters.len(), 1);
        assert_eq!(
            clusters[0].dimension,
            Some(CorrelationDimension::SharedEvidence)
        );
        assert_eq!(clusters[0].confidence, ConfidenceLevel::High);
    }

    #[test]
    fn the_output_order_is_the_detection_order_and_is_stable() {
        let anomalies = vec![
            flow_anomaly(1, AnomalyType::TcpHandshakeIncomplete, 443),
            capture_anomaly(2, AnomalyType::DnsTimeout),
            flow_anomaly(3, AnomalyType::TcpRetransmission, 443),
        ];
        let clusters = correlate(&anomalies, &[], &[]);
        assert_eq!(clusters.len(), 2);
        assert_eq!(clusters[0].cluster_id, "cluster-01");
        assert_eq!(
            clusters[0].anomalies,
            vec![AnomalyId::new(1).unwrap(), AnomalyId::new(3).unwrap()]
        );
        assert_eq!(clusters[1].anomalies, vec![AnomalyId::new(2).unwrap()]);
    }
}
