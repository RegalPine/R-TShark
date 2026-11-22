//! The stable vocabulary that names what deviated (PCAP-SD-005 §4.3, §4.4).
//!
//! `AnomalyType` is the MVP baseline: adding a threshold never adds a new type,
//! because the kinds below describe the observed phenomenon, not the knob that
//! decided to report it (PCAP-SD-005 §4.3). Rules carry the parameters; a type
//! is the stable label a finding, a configuration entry and a test all agree on.
use std::{error::Error, fmt, str::FromStr};

/// The six categories of PCAP-SD-005 §4.4, grouping anomalies by the layer of
/// communication they speak about rather than by the protocol that carried them.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AnomalyCategory {
    /// Whether communication could be established at all.
    #[default]
    Connectivity,
    /// How a transport conversation behaved.
    Transport,
    /// How an application protocol exchange behaved.
    Protocol,
    /// How well communication performed.
    Performance,
    /// How trustworthy the capture itself is.
    CaptureQuality,
    /// How analysis resources were used.
    Resource,
}

impl AnomalyCategory {
    pub const ALL: &'static [Self] = &[
        Self::Connectivity,
        Self::Transport,
        Self::Protocol,
        Self::Performance,
        Self::CaptureQuality,
        Self::Resource,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Connectivity => "connectivity",
            Self::Transport => "transport",
            Self::Protocol => "protocol",
            Self::Performance => "performance",
            Self::CaptureQuality => "capture_quality",
            Self::Resource => "resource",
        }
    }
}

impl fmt::Display for AnomalyCategory {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Every anomaly the MVP detection layer can report (PCAP-SD-005 §4.3). The
/// variants are exactly the documented baseline; a rule maps onto one of these
/// rather than inventing a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum AnomalyType {
    // TCP transport behaviour.
    TcpHandshakeIncomplete,
    TcpRetransmission,
    TcpFastRetransmission,
    TcpDuplicateAck,
    TcpOutOfOrder,
    TcpReset,
    TcpZeroWindow,
    TcpWindowFull,
    // DNS exchange outcomes.
    DnsTimeout,
    DnsNxDomain,
    DnsServFail,
    DnsRefused,
    DnsRetry,
    DnsSlowResponse,
    DnsUnmatchedResponse,
    // TLS handshake outcomes.
    TlsHandshakeIncomplete,
    TlsHandshakeTimeout,
    TlsAlert,
    TlsNegotiationFailure,
    // HTTP exchange outcomes.
    HttpRequestTimeout,
    HttpResponseIncomplete,
    HttpUnmatchedResponse,
    HttpClientError,
    HttpServerError,
    HttpSlowResponse,
    // Performance characteristics.
    HighRtt,
    HighRetransmissionRate,
    LowThroughput,
    LongIdleInterval,
    // Capture and observation quality.
    CaptureIncomplete,
    ProtocolMalformed,
    ObservationAmbiguous,
}

impl AnomalyType {
    /// The documented baseline, in the order the specification lists them.
    pub const ALL: &'static [Self] = &[
        Self::TcpHandshakeIncomplete,
        Self::TcpRetransmission,
        Self::TcpFastRetransmission,
        Self::TcpDuplicateAck,
        Self::TcpOutOfOrder,
        Self::TcpReset,
        Self::TcpZeroWindow,
        Self::TcpWindowFull,
        Self::DnsTimeout,
        Self::DnsNxDomain,
        Self::DnsServFail,
        Self::DnsRefused,
        Self::DnsRetry,
        Self::DnsSlowResponse,
        Self::DnsUnmatchedResponse,
        Self::TlsHandshakeIncomplete,
        Self::TlsHandshakeTimeout,
        Self::TlsAlert,
        Self::TlsNegotiationFailure,
        Self::HttpRequestTimeout,
        Self::HttpResponseIncomplete,
        Self::HttpUnmatchedResponse,
        Self::HttpClientError,
        Self::HttpServerError,
        Self::HttpSlowResponse,
        Self::HighRtt,
        Self::HighRetransmissionRate,
        Self::LowThroughput,
        Self::LongIdleInterval,
        Self::CaptureIncomplete,
        Self::ProtocolMalformed,
        Self::ObservationAmbiguous,
    ];

    /// The stable SCREAMING_SNAKE label a finding, a `profile` filter and a
    /// test expectation all share.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TcpHandshakeIncomplete => "TCP_HANDSHAKE_INCOMPLETE",
            Self::TcpRetransmission => "TCP_RETRANSMISSION",
            Self::TcpFastRetransmission => "TCP_FAST_RETRANSMISSION",
            Self::TcpDuplicateAck => "TCP_DUPLICATE_ACK",
            Self::TcpOutOfOrder => "TCP_OUT_OF_ORDER",
            Self::TcpReset => "TCP_RESET",
            Self::TcpZeroWindow => "TCP_ZERO_WINDOW",
            Self::TcpWindowFull => "TCP_WINDOW_FULL",
            Self::DnsTimeout => "DNS_TIMEOUT",
            Self::DnsNxDomain => "DNS_NXDOMAIN",
            Self::DnsServFail => "DNS_SERVFAIL",
            Self::DnsRefused => "DNS_REFUSED",
            Self::DnsRetry => "DNS_RETRY",
            Self::DnsSlowResponse => "DNS_SLOW_RESPONSE",
            Self::DnsUnmatchedResponse => "DNS_UNMATCHED_RESPONSE",
            Self::TlsHandshakeIncomplete => "TLS_HANDSHAKE_INCOMPLETE",
            Self::TlsHandshakeTimeout => "TLS_HANDSHAKE_TIMEOUT",
            Self::TlsAlert => "TLS_ALERT",
            Self::TlsNegotiationFailure => "TLS_NEGOTIATION_FAILURE",
            Self::HttpRequestTimeout => "HTTP_REQUEST_TIMEOUT",
            Self::HttpResponseIncomplete => "HTTP_RESPONSE_INCOMPLETE",
            Self::HttpUnmatchedResponse => "HTTP_UNMATCHED_RESPONSE",
            Self::HttpClientError => "HTTP_CLIENT_ERROR",
            Self::HttpServerError => "HTTP_SERVER_ERROR",
            Self::HttpSlowResponse => "HTTP_SLOW_RESPONSE",
            Self::HighRtt => "HIGH_RTT",
            Self::HighRetransmissionRate => "HIGH_RETRANSMISSION_RATE",
            Self::LowThroughput => "LOW_THROUGHPUT",
            Self::LongIdleInterval => "LONG_IDLE_INTERVAL",
            Self::CaptureIncomplete => "CAPTURE_INCOMPLETE",
            Self::ProtocolMalformed => "PROTOCOL_MALFORMED",
            Self::ObservationAmbiguous => "OBSERVATION_AMBIGUOUS",
        }
    }

    /// The category this type belongs to, so a report groups findings without
    /// each rule repeating the choice (PCAP-SD-005 §4.4).
    pub const fn category(self) -> AnomalyCategory {
        match self {
            Self::TcpHandshakeIncomplete | Self::TcpReset => AnomalyCategory::Connectivity,
            Self::TcpRetransmission
            | Self::TcpFastRetransmission
            | Self::TcpDuplicateAck
            | Self::TcpOutOfOrder
            | Self::TcpZeroWindow
            | Self::TcpWindowFull => AnomalyCategory::Transport,
            Self::DnsTimeout
            | Self::DnsNxDomain
            | Self::DnsServFail
            | Self::DnsRefused
            | Self::DnsRetry
            | Self::DnsSlowResponse
            | Self::DnsUnmatchedResponse
            | Self::TlsHandshakeIncomplete
            | Self::TlsHandshakeTimeout
            | Self::TlsAlert
            | Self::TlsNegotiationFailure
            | Self::HttpRequestTimeout
            | Self::HttpResponseIncomplete
            | Self::HttpUnmatchedResponse
            | Self::HttpClientError
            | Self::HttpServerError
            | Self::HttpSlowResponse => AnomalyCategory::Protocol,
            Self::HighRtt
            | Self::HighRetransmissionRate
            | Self::LowThroughput
            | Self::LongIdleInterval => AnomalyCategory::Performance,
            Self::CaptureIncomplete => AnomalyCategory::CaptureQuality,
            Self::ProtocolMalformed | Self::ObservationAmbiguous => AnomalyCategory::CaptureQuality,
        }
    }
}

impl fmt::Display for AnomalyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An anomaly-type label that is not one of the documented baseline names.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnknownAnomalyType(String);

impl fmt::Display for UnknownAnomalyType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{:?} is not a documented anomaly type", self.0)
    }
}

impl Error for UnknownAnomalyType {}

impl FromStr for AnomalyType {
    type Err = UnknownAnomalyType;

    /// Accepts the documented labels in any ASCII case, so a `profile` written
    /// by a client and the internal spelling never silently disagree.
    fn from_str(value: &str) -> Result<Self, Self::Err> {
        let want = value.trim().to_ascii_uppercase();
        Self::ALL
            .iter()
            .copied()
            .find(|kind| kind.as_str() == want)
            .ok_or_else(|| UnknownAnomalyType(value.to_owned()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_baseline_has_thirty_two_types() {
        // PCAP-SD-005 §4.3 lists exactly these; a new variant must be a decision.
        assert_eq!(AnomalyType::ALL.len(), 32);
        for kind in AnomalyType::ALL {
            assert!(!kind.as_str().is_empty());
            assert_eq!(
                kind.as_str().to_ascii_uppercase(),
                kind.as_str(),
                "{kind} labels are upper snake case"
            );
        }
    }

    #[test]
    fn labels_round_trip_in_any_case() {
        for kind in AnomalyType::ALL {
            let lower = kind.as_str().to_ascii_lowercase();
            assert_eq!(lower.parse::<AnomalyType>().expect("parsed"), *kind);
        }
    }

    #[test]
    fn unknown_labels_are_refused() {
        for value in ["", "TCP_UNKNOWN", "RETRANSMISSION", "tcp-retransmission"] {
            assert!(
                value.parse::<AnomalyType>().is_err(),
                "{value:?} must not name an anomaly type"
            );
        }
    }

    #[test]
    fn every_type_maps_to_a_category() {
        for kind in AnomalyType::ALL {
            assert!(AnomalyCategory::ALL.contains(&kind.category()));
        }
        // Connectivity speaks of reaching the peer at all.
        assert_eq!(
            AnomalyType::TcpReset.category(),
            AnomalyCategory::Connectivity
        );
        assert_eq!(
            AnomalyType::CaptureIncomplete.category(),
            AnomalyCategory::CaptureQuality
        );
    }

    #[test]
    fn category_labels_are_the_documented_names() {
        assert_eq!(AnomalyCategory::default(), AnomalyCategory::Connectivity);
        assert_eq!(AnomalyCategory::CaptureQuality.as_str(), "capture_quality");
        assert_eq!(AnomalyCategory::ALL.len(), 6);
    }
}
