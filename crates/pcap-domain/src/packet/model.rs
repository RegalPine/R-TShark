//! Record-level models: what one packet is and how completely it was dissected.
use crate::shared::value_objects::{ByteCount, Completeness, DissectionStatus, Timestamp};
use crate::DomainError;
use std::fmt;

/// 1-based frame number as reported by the analysis engine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PacketNumber(pub u64);

impl PacketNumber {
    pub fn new(value: u64) -> Result<Self, DomainError> {
        if value == 0 {
            return Err(DomainError::field_out_of_range("frame number", 1));
        }
        Ok(Self(value))
    }

    pub const fn get(self) -> u64 {
        self.0
    }
}

impl fmt::Display for PacketNumber {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.0)
    }
}

/// Which protocol family an endpoint address belongs to.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum EndpointKind {
    /// IPv4/IPv6 address with an optional transport port.
    Network,
    /// Link-layer address, such as an Ethernet MAC.
    Link,
    /// The engine reported no endpoint for this record.
    Unknown,
}

/// A typed communication endpoint. Absent information stays absent.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Endpoint {
    pub kind: EndpointKind,
    pub address: String,
    pub port: Option<u16>,
}

impl Endpoint {
    pub fn network(address: impl Into<String>, port: Option<u16>) -> Self {
        Self {
            kind: EndpointKind::Network,
            address: address.into(),
            port,
        }
    }

    pub fn link(address: impl Into<String>) -> Self {
        Self {
            kind: EndpointKind::Link,
            address: address.into(),
            port: None,
        }
    }

    pub fn unknown() -> Self {
        Self {
            kind: EndpointKind::Unknown,
            address: String::new(),
            port: None,
        }
    }

    pub fn is_unknown(&self) -> bool {
        self.kind == EndpointKind::Unknown
    }

    /// Human readable form used for identifiers and reports.
    pub fn display(&self) -> String {
        match self.kind {
            EndpointKind::Unknown => "unknown".to_owned(),
            EndpointKind::Link => self.address.clone(),
            EndpointKind::Network => match self.port {
                Some(port) => format!("{}:{}", self.address, port),
                None => self.address.clone(),
            },
        }
    }
}

impl fmt::Display for Endpoint {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.display())
    }
}

impl Default for Endpoint {
    fn default() -> Self {
        Self::unknown()
    }
}

/// One named field inside a dissection layer.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolField {
    pub name: String,
    pub value: String,
}

/// A node of the recursive protocol tree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ProtocolLayer {
    /// Short layer name, for example `http`.
    pub name: String,
    /// Formatted name shown by the engine, for example `Hypertext Transfer Protocol`.
    pub show_name: Option<String>,
    pub fields: Vec<ProtocolField>,
    pub children: Vec<ProtocolLayer>,
}

impl ProtocolLayer {
    pub fn new(name: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            show_name: None,
            fields: Vec::new(),
            children: Vec::new(),
        }
    }

    pub fn with_show_name(mut self, show_name: impl Into<String>) -> Self {
        self.show_name = Some(show_name.into());
        self
    }

    pub fn add_field(mut self, name: impl Into<String>, value: impl Into<String>) -> Self {
        self.fields.push(ProtocolField {
            name: name.into(),
            value: value.into(),
        });
        self
    }

    pub fn add_child(mut self, child: ProtocolLayer) -> Self {
        self.children.push(child);
        self
    }

    pub fn field_value(&self, name: &str) -> Option<&str> {
        self.fields
            .iter()
            .find(|field| field.name == name)
            .map(|field| field.value.as_str())
    }

    /// Deepest nesting level below this node, used to bound hostile trees.
    pub fn depth(&self) -> usize {
        1 + self
            .children
            .iter()
            .map(ProtocolLayer::depth)
            .max()
            .unwrap_or(0)
    }
}

/// Decoded contents of one frame.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketDetail {
    pub frame_number: PacketNumber,
    pub layers: Vec<ProtocolLayer>,
    /// Dissection completeness; a capped or failed decode is never reported complete.
    pub completeness: Completeness,
}

/// One packet as observed by the engine, with measured lengths kept separate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PacketRecord {
    pub number: PacketNumber,
    pub timestamp: Timestamp,
    pub source: Endpoint,
    pub destination: Endpoint,
    /// Colon-separated `frame.protocols` list, absent when the engine reported none.
    pub protocols: Option<String>,
    /// Bytes stored in the capture.
    pub captured_length: ByteCount,
    /// Bytes on the wire, which may exceed [`PacketRecord::captured_length`].
    pub original_length: ByteCount,
    pub tcp_flags: Option<u16>,
    pub retransmission: bool,
    pub out_of_order: bool,
    pub dissection: DissectionStatus,
    /// Engine-rendered summary column (`_ws.col.Info`), absent when not requested.
    pub info: Option<String>,
}

impl PacketRecord {
    /// True when the TCP flag bits are known and contain every bit of `mask`.
    pub fn tcp_flags_contain(&self, mask: u16) -> bool {
        self.tcp_flags.is_some_and(|flags| flags & mask == mask)
    }

    /// Highest protocol name in `frame.protocols`, used for coarse grouping.
    pub fn top_protocol(&self) -> Option<&str> {
        self.protocols
            .as_deref()
            .and_then(|list| list.split(':').rfind(|segment| !segment.is_empty()))
    }

    /// Transport protocol carried by the record, when the engine named one.
    pub fn transport(&self) -> Option<&str> {
        let list = self.protocols.as_deref()?;
        ["tcp", "udp", "sctp", "icmp", "icmp6"]
            .iter()
            .find(|candidate| list.split(':').any(|segment| segment == **candidate))
            .copied()
    }

    /// True when the stored record is shorter than what was on the wire.
    pub fn is_truncated(&self) -> bool {
        self.captured_length.get() < self.original_length.get()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::value_objects::Timestamp;

    fn record() -> PacketRecord {
        PacketRecord {
            number: PacketNumber::new(1).expect("valid frame"),
            timestamp: Timestamp::micros(1_700_000_000_000_000),
            source: Endpoint::network("10.0.0.1", Some(1234)),
            destination: Endpoint::network("10.0.0.2", Some(443)),
            protocols: Some("frame:eth:ip:tcp:http".into()),
            captured_length: ByteCount(100),
            original_length: ByteCount(160),
            tcp_flags: Some(0x12),
            retransmission: false,
            out_of_order: false,
            dissection: DissectionStatus::Dissected,
            info: Some("GET / HTTP/1.1".into()),
        }
    }

    #[test]
    fn frame_numbers_start_at_one() {
        assert!(matches!(
            PacketNumber::new(0),
            Err(DomainError::FieldOutOfRange { .. })
        ));
        assert_eq!(PacketNumber::new(7).expect("valid").get(), 7);
        assert_eq!(PacketNumber::new(7).expect("valid").to_string(), "7");
    }

    #[test]
    fn endpoints_render_by_kind_and_keep_absence_explicit() {
        assert_eq!(
            Endpoint::network("10.0.0.1", Some(80)).display(),
            "10.0.0.1:80"
        );
        assert_eq!(Endpoint::network("10.0.0.1", None).display(), "10.0.0.1");
        assert_eq!(
            Endpoint::link("aa:bb:cc:dd:ee:ff").display(),
            "aa:bb:cc:dd:ee:ff"
        );
        assert!(Endpoint::unknown().is_unknown());
        assert_eq!(Endpoint::unknown().display(), "unknown");
    }

    #[test]
    fn protocol_trees_expose_fields_and_depth() {
        let tree = ProtocolLayer::new("frame")
            .with_show_name("Frame")
            .add_field("frame.number", "1")
            .add_child(
                ProtocolLayer::new("tcp")
                    .add_field("tcp.flags", "0x0012")
                    .add_child(ProtocolLayer::new("http")),
            );
        assert_eq!(tree.field_value("frame.number"), Some("1"));
        assert_eq!(tree.field_value("missing"), None);
        assert_eq!(tree.depth(), 3);
        assert_eq!(
            tree.children[0].children[0].name,
            "http".to_owned(),
            "recursive children are preserved"
        );
    }

    #[test]
    fn record_helpers_read_protocol_lists_conservatively() {
        let packet = record();
        assert!(packet.tcp_flags_contain(0x12));
        assert!(!packet.tcp_flags_contain(0x01));
        assert_eq!(packet.top_protocol(), Some("http"));
        assert_eq!(packet.transport(), Some("tcp"));
        assert!(packet.is_truncated());
        let without_list = PacketRecord {
            protocols: None,
            tcp_flags: None,
            captured_length: ByteCount(10),
            original_length: ByteCount(10),
            ..packet.clone()
        };
        assert_eq!(without_list.top_protocol(), None);
        assert_eq!(without_list.transport(), None);
        assert!(!without_list.is_truncated());
    }

    #[test]
    fn records_render_measured_values_without_losing_absence() {
        let packet = record();
        assert_eq!(packet.number.get(), 1);
        assert_eq!(
            packet.timestamp.to_epoch_seconds().as_deref(),
            Some("1700000000")
        );
        assert_eq!(packet.source.display(), "10.0.0.1:1234");
        assert_eq!(packet.destination.port, Some(443));
        assert_eq!(packet.captured_length.get(), 100);
        assert_eq!(packet.info.as_deref(), Some("GET / HTTP/1.1"));
        let unknown = PacketRecord {
            source: Endpoint::unknown(),
            destination: Endpoint::unknown(),
            info: None,
            ..record()
        };
        assert!(unknown.source.is_unknown(), "absence stays explicit");
        assert!(unknown.destination.is_unknown());
        assert_eq!(unknown.info, None);
    }
}
