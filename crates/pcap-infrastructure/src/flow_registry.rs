//! Bounded flow state registry: the in-memory index a streaming analysis keeps
//! between packets (PCAP-SD-003 §15.3, §15.7, §15.8).
//!
//! The registry is the resource-limit enforcement point. It holds at most
//! `max_flows` flows, sharded so that a lookup touches one map, and releases
//! state in the completion order §15.8 defines: a closed flow goes first, one
//! still receiving packets last. Releasing state never rewrites history: the
//! evicted flow keeps its final statistics, its transport fact summary and the
//! recorded reason, and every eviction is counted so that a reader of the
//! results can see that the analysis ran under a limit.
//!
//! Nothing here reads wall-clock timeouts: an offline capture's idle threshold
//! is judged from packet timestamps (§15.5), and it defaults to `None` so no
//! threshold is invented for analyses that did not configure one.
use pcap_domain::{
    observation_flow_key, BidirectionalFlow, ConnectionPhase, FlowDirection, FlowKey,
    FlowLifecycleState, FlowObservation, FlowTerminationReason, PacketObservation,
    TcpBehaviourFact, TransportFlowState, TransportFlowSummary, TransportObservation,
};
use std::collections::hash_map::DefaultHasher;
use std::collections::{HashMap, VecDeque};
use std::hash::{Hash, Hasher};

/// Shards the registry spreads its flows over. Fixed at construction, so the
/// distribution of a key cannot change between runs.
pub const DEFAULT_FLOW_SHARDS: usize = 16;

/// Flows a single analysis retains before the §15.8 order starts releasing them.
pub const DEFAULT_MAX_FLOWS: usize = 65_536;

/// The bounds a registry enforces, all of them configurable (§15.7).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FlowRegistryLimits {
    /// Most flows kept at once. A bound of zero keeps none: every flow is then
    /// refused and counted instead of silently dropped.
    pub max_flows: usize,
    /// Shards the index is spread over. Rounded up to a power of two.
    pub shards: usize,
    /// Most final snapshots of released flows kept for the report. Beyond it
    /// the oldest snapshot is dropped, and the drop is counted.
    pub max_retained_reports: usize,
    /// Timestamp gap after which a flow counts as idle. `None` leaves the
    /// judgement to the caller, which is the honest default offline (§15.5).
    pub idle_threshold_micros: Option<u64>,
}

impl Default for FlowRegistryLimits {
    fn default() -> Self {
        Self {
            max_flows: DEFAULT_MAX_FLOWS,
            shards: DEFAULT_FLOW_SHARDS,
            max_retained_reports: DEFAULT_MAX_FLOWS,
            idle_threshold_micros: None,
        }
    }
}

/// One flow as the registry holds it: the flow itself, the transport behaviour
/// state folded alongside it, and where its observation had reached.
#[derive(Clone, Debug)]
pub struct FlowEntry {
    pub key: FlowKey,
    pub flow: BidirectionalFlow,
    /// Absent while no observation of the flow was TCP: an empty state would
    /// claim a connection that was never seen.
    pub transport: Option<TransportFlowState>,
    pub lifecycle: FlowLifecycleState,
    pub termination: Option<FlowTerminationReason>,
    /// Newest packet time observed, `None` while no packet carried one.
    pub last_activity_micros: Option<i64>,
    pub packets: u64,
}

impl FlowEntry {
    fn new(key: FlowKey) -> Self {
        Self {
            flow: BidirectionalFlow::new(&key),
            key,
            transport: None,
            lifecycle: FlowLifecycleState::Active,
            termination: None,
            last_activity_micros: None,
            packets: 0,
        }
    }

    /// Snapshot of what the flow measured, taken before its state is released
    /// (§15.8: the statistics and the event summary survive the release).
    fn report(&mut self, termination: FlowTerminationReason) -> FlowReport {
        let lifecycle = if self.lifecycle.is_terminal() {
            self.lifecycle
        } else {
            match termination {
                FlowTerminationReason::ResourceEviction => FlowLifecycleState::Evicted,
                FlowTerminationReason::CaptureEof => FlowLifecycleState::Incomplete,
                _ => FlowLifecycleState::Closed,
            }
        };
        self.lifecycle = lifecycle;
        self.termination = Some(termination);
        FlowReport {
            key: self.key.clone(),
            flow: self.flow.clone(),
            transport: self.transport.as_mut().map(TransportFlowState::finish),
            lifecycle,
            termination,
        }
    }
}

/// The final snapshot of one released flow, kept after its state is gone.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlowReport {
    pub key: FlowKey,
    pub flow: BidirectionalFlow,
    pub transport: Option<TransportFlowSummary>,
    pub lifecycle: FlowLifecycleState,
    pub termination: FlowTerminationReason,
}

/// What folding one observation into the registry did.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowRecording {
    /// True when the observation reached a flow, whether an existing one or a
    /// newly created one.
    pub attributed: bool,
    /// The flow the observation was folded into, `None` when it reached none.
    /// Stated beside the facts so a caller that keeps them — the detection
    /// pipeline cites a flow's behaviour facts by flow — does not have to
    /// re-derive the key the registry used.
    pub flow: Option<FlowKey>,
    /// Behaviour facts the flow's transport state produced from it.
    pub facts: Vec<TcpBehaviourFact>,
}

/// Everything the registry could say once the observation ended.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowRegistryOutcome {
    /// Flows still held, ordered by their canonical key.
    pub flows: Vec<FlowReport>,
    /// Flows released earlier, oldest release first, up to the retained bound.
    pub evicted: Vec<FlowReport>,
    pub evictions: u64,
    pub reports_dropped: u64,
    pub refused_flows: u64,
    pub unattributable_packets: u64,
    pub limits: FlowRegistryLimits,
}

impl FlowRegistryOutcome {
    /// Statements about the limits that applied, so a reader of the flow
    /// totals also reads what had been released to produce them (§15.8).
    pub fn observation_limits(&self) -> Vec<String> {
        let mut limits = Vec::new();
        if self.evictions > 0 {
            limits.push(format!(
                "{} flows were released at the bound of {} and are reported from their final snapshot",
                self.evictions, self.limits.max_flows
            ));
        }
        if self.reports_dropped > 0 {
            limits.push(format!(
                "{} released-flow snapshots exceeded the retained bound of {} and were dropped",
                self.reports_dropped, self.limits.max_retained_reports
            ));
        }
        if self.refused_flows > 0 {
            limits.push(format!(
                "{} flows could not be created because the bound admitted none",
                self.refused_flows
            ));
        }
        if self.unattributable_packets > 0 {
            limits.push(format!(
                "{} packets carried no usable addressing and belong to no flow",
                self.unattributable_packets
            ));
        }
        limits
    }
}

/// Sharded, bounded flow index. Single-threaded by construction: one analysis
/// owns one registry, so the same flow is always updated in observation order
/// (§15.4) and no locking can reorder it.
pub struct FlowRegistry {
    shards: Vec<HashMap<FlowKey, FlowEntry>>,
    mask: usize,
    limits: FlowRegistryLimits,
    retained: usize,
    evictions: u64,
    reports_dropped: u64,
    refused_flows: u64,
    unattributable_packets: u64,
    released: VecDeque<FlowReport>,
}

impl FlowRegistry {
    pub fn new(limits: FlowRegistryLimits) -> Self {
        let shards = limits.shards.max(1).next_power_of_two();
        Self {
            shards: (0..shards).map(|_| HashMap::new()).collect(),
            mask: shards - 1,
            retained: 0,
            limits,
            evictions: 0,
            reports_dropped: 0,
            refused_flows: 0,
            unattributable_packets: 0,
            released: VecDeque::new(),
        }
    }

    pub const fn limits(&self) -> &FlowRegistryLimits {
        &self.limits
    }

    pub const fn len(&self) -> usize {
        self.retained
    }

    pub fn is_empty(&self) -> bool {
        self.retained == 0
    }

    /// Flows held right now, in canonical key order.
    pub fn flows(&self) -> Vec<&BidirectionalFlow> {
        let mut flows: Vec<&BidirectionalFlow> = self
            .shards
            .iter()
            .flat_map(|shard| shard.values())
            .map(|entry| &entry.flow)
            .collect();
        flows.sort_by(|left, right| left.key.cmp(&right.key));
        flows
    }

    pub fn entries(&self) -> Vec<&FlowEntry> {
        let mut entries: Vec<&FlowEntry> = self
            .shards
            .iter()
            .flat_map(|shard| shard.values())
            .collect();
        entries.sort_by(|left, right| left.key.cmp(&right.key));
        entries
    }

    /// The flow one observation belongs to, folded in.
    ///
    /// `attributed` is false when the observation named no pair, or when the
    /// bound left no room for a new flow; either way the packet is counted,
    /// never dropped in silence. `facts` are the behaviour facts the flow's
    /// transport state produced from this one observation.
    pub fn record(&mut self, observation: &PacketObservation) -> FlowRecording {
        let Some((key, direction)) = key_of(observation) else {
            self.unattributable_packets = self.unattributable_packets.saturating_add(1);
            return FlowRecording::default();
        };
        let shard = self.shard(&key);
        if !self.shards[shard].contains_key(&key) && self.retained >= self.limits.max_flows {
            // The bound is global, so the candidate is the flow that the
            // §15.8 order releases first, whichever shard it lives in.
            if !self.evict_one() {
                self.refused_flows = self.refused_flows.saturating_add(1);
                return FlowRecording::default();
            }
        }
        let shard = self.shard(&key);
        let limits = self.limits;
        let known = self.shards[shard].contains_key(&key);
        let attribution = key.clone();
        let entry = self.shards[shard]
            .entry(key.clone())
            .or_insert_with(|| FlowEntry::new(key));
        let facts = fold(&limits, entry, observation, direction);
        if !known {
            self.retained = self.retained.saturating_add(1);
        }
        FlowRecording {
            attributed: true,
            flow: Some(attribution),
            facts,
        }
    }

    fn shard(&self, key: &FlowKey) -> usize {
        let mut hasher = DefaultHasher::new();
        key.hash(&mut hasher);
        (hasher.finish() as usize) & self.mask
    }

    /// Releases the flow §15.8 lists first. False when nothing is held.
    fn evict_one(&mut self) -> bool {
        let candidate = self
            .shards
            .iter()
            .flat_map(|shard| shard.values())
            .min_by(|left, right| {
                left.lifecycle
                    .eviction_rank()
                    .cmp(&right.lifecycle.eviction_rank())
                    // The oldest silence goes first; an undated flow cannot
                    // claim to be recent, so it precedes the dated ones.
                    .then_with(|| {
                        left.last_activity_micros
                            .unwrap_or(i64::MIN)
                            .cmp(&right.last_activity_micros.unwrap_or(i64::MIN))
                    })
                    .then_with(|| left.key.cmp(&right.key))
            })
            .map(|entry| entry.key.clone());
        let Some(key) = candidate else {
            return false;
        };
        let shard = self.shard(&key);
        let mut entry = self.shards[shard]
            .remove(&key)
            .expect("the candidate came out of a shard");
        self.retained = self.retained.saturating_sub(1);
        self.evictions = self.evictions.saturating_add(1);
        let report = entry.report(FlowTerminationReason::ResourceEviction);
        if self.limits.max_retained_reports == 0 {
            self.reports_dropped = self.reports_dropped.saturating_add(1);
        } else {
            if self.released.len() >= self.limits.max_retained_reports {
                self.released.pop_front();
                self.reports_dropped = self.reports_dropped.saturating_add(1);
            }
            self.released.push_back(report);
        }
        true
    }

    /// Snapshots of the flows already released, oldest release first.
    pub fn released(&self) -> Vec<&FlowReport> {
        self.released.iter().collect()
    }

    pub const fn evictions(&self) -> u64 {
        self.evictions
    }

    pub const fn reports_dropped(&self) -> u64 {
        self.reports_dropped
    }

    pub const fn refused_flows(&self) -> u64 {
        self.refused_flows
    }

    pub const fn unattributable_packets(&self) -> u64 {
        self.unattributable_packets
    }

    /// Ends the observation: every flow still held gets its final snapshot, and
    /// the capture's end is recorded as what it is, never as a connection that
    /// closed normally (§5.3).
    pub fn finish(&mut self) -> FlowRegistryOutcome {
        let mut held = Vec::with_capacity(self.retained);
        for shard in &mut self.shards {
            for (_, mut entry) in std::mem::take(shard) {
                let termination = match entry.lifecycle {
                    FlowLifecycleState::Closed => FlowTerminationReason::AllSessionsClosed,
                    FlowLifecycleState::Idle => FlowTerminationReason::IdleTimeout,
                    // A flow that was still receiving when the capture ended
                    // cannot be confirmed either way (§5.1 Incomplete).
                    _ => FlowTerminationReason::CaptureEof,
                };
                held.push(entry.report(termination));
            }
        }
        self.retained = 0;
        held.sort_by(|left, right| left.key.cmp(&right.key));
        FlowRegistryOutcome {
            flows: held,
            evicted: by_key(Vec::from(std::mem::take(&mut self.released))),
            evictions: self.evictions,
            reports_dropped: self.reports_dropped,
            refused_flows: self.refused_flows,
            unattributable_packets: self.unattributable_packets,
            limits: self.limits,
        }
    }
}

/// Total order the reports are handed back in, so two runs of the same capture
/// list the same flows in the same place.
fn by_key(mut reports: Vec<FlowReport>) -> Vec<FlowReport> {
    reports.sort_by(|left, right| left.key.cmp(&right.key));
    reports
}

/// Folds one observation into the flow it belongs to: the statistics first,
/// then the transport state the pair had reached. The behaviour facts the
/// transport state produced travel back to the caller.
fn fold(
    limits: &FlowRegistryLimits,
    entry: &mut FlowEntry,
    observation: &PacketObservation,
    direction: FlowDirection,
) -> Vec<TcpBehaviourFact> {
    let at = observation
        .timestamp
        .and_then(|timestamp| timestamp.to_timestamp().as_micros());
    if let Some(idle) = limits.idle_threshold_micros {
        if let (Some(previous), Some(now)) = (entry.last_activity_micros, at) {
            // Only a forward gap can be idle: a packet that arrives out of
            // file order states nothing about the silence before it.
            if now > previous
                && u64::try_from(now - previous).unwrap_or(u64::MAX) > idle
                && entry.lifecycle == FlowLifecycleState::Active
            {
                entry.lifecycle = FlowLifecycleState::Idle;
            }
        }
    }
    entry
        .flow
        .fold(&FlowObservation::of(observation, direction));
    entry.packets = entry.packets.saturating_add(1);
    entry.last_activity_micros = match (entry.last_activity_micros, at) {
        (Some(previous), Some(now)) => Some(previous.max(now)),
        (previous, now) => now.or(previous),
    };
    if is_tcp(observation) {
        let state = entry.transport.get_or_insert_with(TransportFlowState::new);
        let facts = state.observe(observation);
        // A connection the observation saw end closes the flow's own window;
        // a later packet on the same pair simply reopens it (§5.2: a flow
        // outlives the connection it carried).
        if matches!(
            state.phase(),
            ConnectionPhase::Closed | ConnectionPhase::Reset
        ) {
            entry.lifecycle = FlowLifecycleState::Closed;
        } else if entry.lifecycle != FlowLifecycleState::Idle {
            entry.lifecycle = FlowLifecycleState::Active;
        }
        return facts;
    }
    if entry.lifecycle != FlowLifecycleState::Idle {
        entry.lifecycle = FlowLifecycleState::Active;
    }
    Vec::new()
}

fn is_tcp(observation: &PacketObservation) -> bool {
    matches!(observation.transport, Some(TransportObservation::Tcp(_)))
}

/// Canonical key of an observation plus the side it was seen from.
fn key_of(observation: &PacketObservation) -> Option<(FlowKey, FlowDirection)> {
    let (key, direction) = observation_flow_key(observation)?;
    Some((key.canonical(), direction))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        flags, FrameObservation, NetworkObservation, PacketTimestamp, TcpObservation,
    };
    use std::net::IpAddr;

    fn address(text: &str) -> IpAddr {
        text.parse().expect("a literal address")
    }

    #[allow(clippy::too_many_arguments)]
    fn tcp(
        number: u64,
        at_micros: i64,
        source: &str,
        sport: u16,
        destination: &str,
        dport: u16,
        bits: u16,
        payload: u32,
    ) -> PacketObservation {
        PacketObservation {
            packet_number: number,
            timestamp: Some(PacketTimestamp {
                seconds: at_micros.div_euclid(1_000_000),
                nanoseconds: at_micros.rem_euclid(1_000_000) as u32 * 1_000,
            }),
            frame: FrameObservation {
                captured_length: 60 + payload,
                original_length: Some(60 + payload),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: address(source),
                destination: address(destination),
                protocol_number: Some(6),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(TransportObservation::Tcp(TcpObservation {
                source_port: sport,
                destination_port: dport,
                sequence_number: Some(1),
                acknowledgement_number: Some(1),
                flags: Some(bits),
                window_size: Some(64_000),
                payload_length: Some(payload),
            })),
            application: Vec::new(),
            raw_protocols: vec!["frame".into(), "ip".into(), "tcp".into()],
        }
    }

    /// One host pair seen from both sides.
    fn pair(number: u64, at: i64) -> [PacketObservation; 2] {
        [
            tcp(number, at, "10.0.0.1", 1234, "10.0.0.2", 443, flags::SYN, 0),
            tcp(
                number + 1,
                at + 10,
                "10.0.0.2",
                443,
                "10.0.0.1",
                1234,
                flags::SYN | flags::ACK,
                0,
            ),
        ]
    }

    /// A connection the observation saw end, on its own host pair.
    fn closed_flow(registry: &mut FlowRegistry, host: u8) {
        let client = format!("10.0.0.{}", host);
        let server = format!("10.1.0.{}", host);
        let steps: [(u16, u32); 6] = [
            (flags::SYN, 0),
            (flags::SYN | flags::ACK, 0),
            (flags::ACK, 0),
            (flags::FIN | flags::ACK, 0),
            (flags::FIN | flags::ACK, 0),
            (flags::ACK, 0),
        ];
        for (index, (bits, payload)) in steps.iter().enumerate() {
            let from_client = index % 2 == 0;
            let number = index as u64 + 1;
            let observation = if from_client {
                tcp(
                    number,
                    1_000 * i64::try_from(number).expect("a small step count"),
                    &client,
                    1234,
                    &server,
                    443,
                    *bits,
                    *payload,
                )
            } else {
                tcp(
                    number,
                    1_000 * i64::try_from(number).expect("a small step count"),
                    &server,
                    443,
                    &client,
                    1234,
                    *bits,
                    *payload,
                )
            };
            assert!(
                registry.record(&observation).attributed,
                "flow {host} is attributed"
            );
        }
    }

    fn limits(max_flows: usize) -> FlowRegistryLimits {
        FlowRegistryLimits {
            max_flows,
            max_retained_reports: max_flows,
            ..Default::default()
        }
    }

    #[test]
    fn both_directions_fold_into_one_flow() {
        let mut registry = FlowRegistry::new(limits(8));
        let [forward, backward] = pair(1, 1_000);
        assert!(registry.record(&forward).attributed);
        assert!(registry.record(&backward).attributed);
        assert_eq!(registry.len(), 1);
        let flow = registry.flows()[0];
        assert!(flow.is_bidirectional());
        assert_eq!(flow.a_to_b.packets.get(), 1);
        assert_eq!(flow.b_to_a.packets.get(), 1);
        assert_eq!(flow.statistics.captured_bytes.get(), 120);
        assert_eq!(
            flow.statistics.basis.rules,
            pcap_domain::FLOW_STATISTICS_RULES
        );
        let outcome = registry.finish();
        assert_eq!(outcome.flows.len(), 1);
        assert_eq!(
            outcome.flows[0].termination,
            FlowTerminationReason::CaptureEof
        );
        assert_eq!(outcome.flows[0].lifecycle, FlowLifecycleState::Incomplete);
    }

    #[test]
    fn a_new_flow_displaces_the_one_that_finished_first() {
        let mut registry = FlowRegistry::new(limits(2));
        closed_flow(&mut registry, 0);
        // A still-open flow on another pair, seen later than the closed one.
        let open = tcp(1, 5_000, "10.0.2.1", 1234, "10.0.3.1", 443, flags::SYN, 0);
        assert!(registry.record(&open).attributed);
        assert_eq!(registry.len(), 2);
        let newcomer = tcp(2, 6_000, "10.0.4.1", 1234, "10.0.5.1", 443, flags::SYN, 0);
        assert!(registry.record(&newcomer).attributed);
        assert_eq!(registry.len(), 2, "the bound holds");
        assert_eq!(registry.evictions(), 1);
        let released = &registry.released()[0];
        assert_eq!(
            released.termination,
            FlowTerminationReason::ResourceEviction
        );
        assert_eq!(
            released.lifecycle,
            FlowLifecycleState::Closed,
            "a flow that had closed is not re-labelled as merely released"
        );
        assert_eq!(
            released.flow.a_to_b.packets.get() + released.flow.b_to_a.packets.get(),
            6,
            "its packet counts survive the release"
        );
        assert_eq!(
            released
                .transport
                .as_ref()
                .expect("a TCP flow")
                .observations,
            6
        );
        assert_eq!(
            registry.entries()[0].key.source.address,
            "10.0.2.1",
            "the flow still receiving was kept"
        );
    }

    #[test]
    fn the_bound_keeps_the_state_from_growing_with_the_packets() {
        let mut registry = FlowRegistry::new(limits(8));
        let mut peak = 0usize;
        for host in 0..400u64 {
            for step in 0..50u64 {
                let observation = tcp(
                    step,
                    host as i64 * 100 + step as i64,
                    &format!("10.0.{}.{}", host / 250, host % 250),
                    1234,
                    "10.1.0.1",
                    443,
                    flags::ACK,
                    10,
                );
                registry.record(&observation);
            }
            peak = peak.max(registry.len());
        }
        assert_eq!(peak, 8, "state stopped growing at the bound");
        assert_eq!(registry.len(), 8);
        assert_eq!(registry.evictions(), 392);
        let outcome = registry.finish();
        assert_eq!(outcome.flows.len(), 8);
        assert_eq!(outcome.evicted.len(), 8, "only the retained bound of them");
        assert_eq!(
            outcome.reports_dropped, 384,
            "and the rest are counted as dropped"
        );
        assert!(outcome
            .observation_limits()
            .iter()
            .any(|limit| limit.contains("released at the bound")));
    }

    #[test]
    fn the_same_capture_always_yields_the_same_outcome() {
        let run = || {
            let mut registry = FlowRegistry::new(limits(4));
            for host in 0..40u64 {
                registry.record(&tcp(
                    host,
                    host as i64 * 7,
                    &format!("10.0.0.{}", host % 4),
                    1234,
                    &format!("10.1.0.{}", host % 4),
                    443,
                    flags::ACK,
                    4,
                ));
            }
            registry.finish()
        };
        assert_eq!(run(), run(), "deterministic under the same bound");
    }

    #[test]
    fn an_idle_flow_is_judged_from_packet_times() {
        let policy = FlowRegistryLimits {
            idle_threshold_micros: Some(1_000),
            ..limits(4)
        };
        let mut registry = FlowRegistry::new(policy);
        registry.record(&tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::ACK, 0));
        registry.record(&tcp(
            2,
            5_000,
            "10.0.0.1",
            1234,
            "10.0.0.2",
            443,
            flags::ACK,
            0,
        ));
        assert_eq!(
            registry.entries()[0].lifecycle,
            FlowLifecycleState::Idle,
            "the gap between the two packets passed the threshold"
        );
        let outcome = registry.finish();
        assert_eq!(outcome.flows[0].lifecycle, FlowLifecycleState::Closed);
        assert_eq!(
            outcome.flows[0].termination,
            FlowTerminationReason::IdleTimeout,
            "and §5.3 closes the flow on it"
        );
    }

    #[test]
    fn packets_without_addressing_are_counted_not_dropped() {
        let mut registry = FlowRegistry::new(limits(4));
        let mut bare = tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::ACK, 0);
        bare.network = None;
        assert!(!registry.record(&bare).attributed);
        assert_eq!(registry.unattributable_packets(), 1);
        assert!(registry.is_empty());
    }

    #[test]
    fn a_bound_of_zero_refuses_flows_loudly() {
        let mut registry = FlowRegistry::new(limits(0));
        assert!(
            !registry
                .record(&tcp(1, 0, "10.0.0.1", 1234, "10.0.0.2", 443, flags::ACK, 0,))
                .attributed
        );
        assert_eq!(registry.refused_flows(), 1);
        assert_eq!(registry.evictions(), 0, "there was nothing to release");
        assert!(registry.finish().observation_limits()[0].contains("admitted none"));
    }
}
