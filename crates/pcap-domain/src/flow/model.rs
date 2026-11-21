//! Flow models. A flow is the bidirectional pair of five-tuples observed between
//! two endpoints, so each direction keeps its own measured component.
use crate::packet::model::Endpoint;
use crate::shared::value_objects::{ByteCount, PacketCount, Timestamp};
use crate::DomainError;
use std::fmt;

/// Which side of a normalized endpoint pair a record was observed from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum FlowDirection {
    /// Observed in the stored (canonical) order of the pair.
    Forward,
    /// Observed from the second endpoint back to the first.
    Reverse,
}

impl FlowDirection {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Forward => "a_to_b",
            Self::Reverse => "b_to_a",
        }
    }

    pub const fn reversed(self) -> Self {
        match self {
            Self::Forward => Self::Reverse,
            Self::Reverse => Self::Forward,
        }
    }
}

impl fmt::Display for FlowDirection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Five-tuple grouping key plus the direction the record was seen in.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct FlowKey {
    pub source: Endpoint,
    pub destination: Endpoint,
    pub protocol: String,
    pub direction: FlowDirection,
}

impl FlowKey {
    /// Builds a key from an observed record, labelling its direction against the
    /// canonical ordering of the endpoint pair.
    pub fn observed(
        source: Endpoint,
        destination: Endpoint,
        protocol: impl Into<String>,
    ) -> Result<Self, DomainError> {
        if source == destination {
            return Err(DomainError::IdenticalFlowEndpoints);
        }
        let direction = if source <= destination {
            FlowDirection::Forward
        } else {
            FlowDirection::Reverse
        };
        Ok(Self {
            source,
            destination,
            protocol: protocol.into(),
            direction,
        })
    }

    /// The same pair with its endpoints stored in canonical order.
    pub fn canonical(&self) -> Self {
        let (source, destination) = if self.source <= self.destination {
            (self.source.clone(), self.destination.clone())
        } else {
            (self.destination.clone(), self.source.clone())
        };
        Self {
            source,
            destination,
            protocol: self.protocol.clone(),
            direction: FlowDirection::Forward,
        }
    }

    pub fn is_canonical(&self) -> bool {
        self.source <= self.destination
    }

    /// True when both keys describe the same bidirectional pair.
    pub fn same_pair(&self, other: &Self) -> bool {
        self.canonical() == other.canonical()
    }
}

impl fmt::Display for FlowKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} > {} / {}",
            self.source.display(),
            self.destination.display(),
            self.protocol
        )
    }
}

/// Measured traffic of one direction of a flow.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DirectionalComponent {
    pub packets: PacketCount,
    pub bytes: ByteCount,
    pub first_seen: Timestamp,
    pub last_seen: Timestamp,
}

impl DirectionalComponent {
    pub const fn empty() -> Self {
        Self {
            packets: PacketCount::zero(),
            bytes: ByteCount::zero(),
            first_seen: Timestamp::Unknown,
            last_seen: Timestamp::Unknown,
        }
    }

    /// Absorbs one record into this direction's totals.
    pub fn observe(&mut self, at: Timestamp, bytes: ByteCount) {
        self.packets = PacketCount(self.packets.get().saturating_add(1));
        self.bytes = self.bytes.saturating_add(bytes);
        self.first_seen = Timestamp::earliest(Some(self.first_seen), at);
        self.last_seen = Timestamp::latest(Some(self.last_seen), at);
    }

    pub const fn is_empty(&self) -> bool {
        self.packets.get() == 0
    }

    /// Sums two components, keeping the widest observed time bounds.
    pub fn merge(&self, other: &Self) -> Self {
        Self {
            packets: self.packets.saturating_add(other.packets),
            bytes: self.bytes.saturating_add(other.bytes),
            first_seen: Timestamp::earliest(Some(self.first_seen), other.first_seen),
            last_seen: Timestamp::latest(Some(self.last_seen), other.last_seen),
        }
    }
}

impl Default for DirectionalComponent {
    fn default() -> Self {
        Self::empty()
    }
}

/// A flow together with both of its directional components.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BidirectionalFlow {
    /// Canonical endpoint pair; the stored order defines which side is `a`.
    pub key: FlowKey,
    pub a_to_b: DirectionalComponent,
    pub b_to_a: DirectionalComponent,
}

impl BidirectionalFlow {
    /// Starts an empty flow from any key belonging to the pair.
    pub fn new(key: &FlowKey) -> Self {
        Self {
            key: key.canonical(),
            a_to_b: DirectionalComponent::empty(),
            b_to_a: DirectionalComponent::empty(),
        }
    }

    /// Records one observation, routing it to the component it belongs to.
    pub fn observe(&mut self, direction: FlowDirection, at: Timestamp, bytes: ByteCount) {
        match direction {
            FlowDirection::Forward => self.a_to_b.observe(at, bytes),
            FlowDirection::Reverse => self.b_to_a.observe(at, bytes),
        }
    }

    pub fn observe_key(&mut self, key: &FlowKey, at: Timestamp, bytes: ByteCount) {
        self.observe(key.direction, at, bytes);
    }

    /// Total over both directions, never losing a component's contribution.
    pub fn aggregate(&self) -> DirectionalComponent {
        self.a_to_b.merge(&self.b_to_a)
    }

    pub fn is_bidirectional(&self) -> bool {
        !self.a_to_b.is_empty() && !self.b_to_a.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn a() -> Endpoint {
        Endpoint::network("10.0.0.1", Some(1234))
    }

    fn b() -> Endpoint {
        Endpoint::network("10.0.0.2", Some(443))
    }

    #[test]
    fn keys_normalize_the_endpoint_pair() {
        let forward = FlowKey::observed(a(), b(), "tcp").expect("distinct endpoints");
        let backward = FlowKey::observed(b(), a(), "tcp").expect("distinct endpoints");
        assert_eq!(forward.direction, FlowDirection::Forward);
        assert_eq!(backward.direction, FlowDirection::Reverse);
        assert_eq!(forward.canonical(), backward.canonical());
        assert!(forward.same_pair(&backward));
        assert!(forward.is_canonical());
        assert!(!backward.is_canonical());
    }

    #[test]
    fn identical_endpoints_are_not_a_flow() {
        assert!(matches!(
            FlowKey::observed(a(), a(), "tcp"),
            Err(DomainError::IdenticalFlowEndpoints)
        ));
    }

    #[test]
    fn protocol_keeps_a_flow_apart() {
        let tcp = FlowKey::observed(a(), b(), "tcp").expect("valid");
        let udp = FlowKey::observed(a(), b(), "udp").expect("valid");
        assert!(!tcp.same_pair(&udp));
    }

    #[test]
    fn directional_components_keep_their_own_totals() {
        let mut flow = BidirectionalFlow::new(&FlowKey::observed(b(), a(), "tcp").expect("valid"));
        flow.observe(
            FlowDirection::Forward,
            Timestamp::micros(20),
            ByteCount(100),
        );
        flow.observe(FlowDirection::Reverse, Timestamp::micros(10), ByteCount(50));
        flow.observe(FlowDirection::Reverse, Timestamp::micros(30), ByteCount(25));

        assert_eq!(flow.a_to_b.packets, PacketCount(1));
        assert_eq!(flow.a_to_b.bytes, ByteCount(100));
        assert_eq!(flow.b_to_a.packets, PacketCount(2));
        assert_eq!(flow.b_to_a.bytes, ByteCount(75));
        assert!(flow.is_bidirectional());

        let total = flow.aggregate();
        assert_eq!(total.packets, PacketCount(3));
        assert_eq!(total.bytes, ByteCount(175));
        assert_eq!(total.first_seen, Timestamp::micros(10));
        assert_eq!(total.last_seen, Timestamp::micros(30));
    }

    #[test]
    fn unknown_timestamps_do_not_destroy_the_bounds() {
        let mut component = DirectionalComponent::empty();
        component.observe(Timestamp::Unknown, ByteCount(10));
        assert_eq!(component.first_seen, Timestamp::Unknown);
        component.observe(Timestamp::micros(5), ByteCount(10));
        assert_eq!(component.first_seen, Timestamp::micros(5));
        assert_eq!(component.last_seen, Timestamp::micros(5));
        component.observe(Timestamp::Unknown, ByteCount(10));
        assert_eq!(component.last_seen, Timestamp::micros(5));
        assert_eq!(component.packets, PacketCount(3));
    }

    #[test]
    fn counters_saturate_on_absurd_totals() {
        let mut component = DirectionalComponent {
            packets: PacketCount(u64::MAX),
            bytes: ByteCount(u64::MAX),
            first_seen: Timestamp::micros(1),
            last_seen: Timestamp::micros(2),
        };
        component.observe(Timestamp::micros(3), ByteCount(9));
        assert_eq!(component.packets, PacketCount(u64::MAX));
        assert_eq!(component.bytes, ByteCount(u64::MAX));
        assert_eq!(component.last_seen, Timestamp::micros(3));
    }

    #[test]
    fn flow_keys_render_readable_labels() {
        let key = FlowKey::observed(a(), b(), "tcp").expect("valid");
        assert_eq!(key.to_string(), "10.0.0.1:1234 > 10.0.0.2:443 / tcp");
        assert_eq!(FlowDirection::Reverse.as_str(), "b_to_a");
    }
}
