//! TLS handshake correlation types (SD-004 §6).
//!
//! State transitions track visible handshake messages; encrypted boundaries
//! constrain what may be claimed as confirmed (SD-004 §6.5, §6.8).
use crate::exchange::model::{ExchangeId, ExchangeQuality, ExchangeState};
use crate::packet::observation::{PacketTimestamp, TlsFields};
use std::collections::HashMap;
use std::fmt;
use std::net::IpAddr;

/// SD-004 §6.3 TLS handshake state (extends ExchangeState semantics).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TlsHandshakeState {
    /// No TLS messages observed yet.
    #[default]
    Unknown,
    /// ClientHello seen; awaiting server response.
    ClientHelloObserved,
    /// ServerHello seen after ClientHello.
    ServerHelloObserved,
    /// Intermediate handshake messages in progress.
    Handshaking,
    /// Handshake reached a terminal success state.
    Completed,
    /// TLS Alert received.
    Alerted,
    /// Observation window passed the configured threshold.
    TimedOut,
    /// Capture ended before handshake completion.
    Incomplete,
    /// Multiple candidates cannot be disambiguated.
    Ambiguous,
}

impl TlsHandshakeState {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Unknown => "unknown",
            Self::ClientHelloObserved => "client_hello_observed",
            Self::ServerHelloObserved => "server_hello_observed",
            Self::Handshaking => "handshaking",
            Self::Completed => "completed",
            Self::Alerted => "alerted",
            Self::TimedOut => "timed_out",
            Self::Incomplete => "incomplete",
            Self::Ambiguous => "ambiguous",
        }
    }

    /// Maps to the generic ExchangeState vocabulary.
    pub const fn to_exchange_state(self) -> ExchangeState {
        match self {
            Self::Unknown | Self::ClientHelloObserved | Self::Handshaking => ExchangeState::Pending,
            Self::ServerHelloObserved => ExchangeState::Pending,
            Self::Completed => ExchangeState::Completed,
            Self::Alerted => ExchangeState::Rejected,
            Self::TimedOut => ExchangeState::TimedOut,
            Self::Incomplete => ExchangeState::Incomplete,
            Self::Ambiguous => ExchangeState::Ambiguous,
        }
    }
}

impl fmt::Display for TlsHandshakeState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// SD-004 §6.5 TLS completion confidence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TlsCompletionConfidence {
    /// Confirmed completion: TLS1.2 CCS observed or full handshake evidence.
    Confirmed,
    /// Inferred: TLS1.3 ClientHello+ServerHello observed but no visible Finished.
    #[default]
    Inferred,
    /// Cannot determine completion status.
    Unknown,
}

impl fmt::Display for TlsCompletionConfidence {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Confirmed => "confirmed",
            Self::Inferred => "inferred",
            Self::Unknown => "unknown",
        })
    }
}

/// SD-004 §6.8 encrypted visibility boundary.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum TlsVisibilityLevel {
    /// All TLS messages visible (plaintext or decrypted capture).
    PlaintextVisible,
    /// Only partial handshake visible (e.g. ClientHello/ServerHello).
    HandshakePartiallyVisible,
    /// Application Data records only; handshake evidence is encrypted.
    EncryptedPayloadOnly,
    /// Capture has decryption keys available.
    DecryptionAvailable,
    /// Cannot determine visibility.
    #[default]
    Unknown,
}

impl fmt::Display for TlsVisibilityLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::PlaintextVisible => "plaintext_visible",
            Self::HandshakePartiallyVisible => "handshake_partially_visible",
            Self::EncryptedPayloadOnly => "encrypted_payload_only",
            Self::DecryptionAvailable => "decryption_available",
            Self::Unknown => "unknown",
        })
    }
}

/// One reconstructed TLS handshake exchange (SD-004 §6.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TlsExchange {
    pub exchange_id: ExchangeId,
    /// (src_ip, dst_ip, sport, dport) FlowKey tuple.
    pub flow_key: (IpAddr, IpAddr, u16, u16),
    pub state: TlsHandshakeState,
    pub quality: ExchangeQuality,
    pub completion_confidence: TlsCompletionConfidence,
    pub visibility: TlsVisibilityLevel,
    pub server_name: Option<String>,
    pub alert_level: Option<u8>,
    pub alert_description: Option<u8>,
    pub started_at: Option<PacketTimestamp>,
    pub completed_at: Option<PacketTimestamp>,
    /// ClientHello → ServerHello RTT in microseconds.
    pub rtt_micros: Option<i64>,
    pub packet_references: Vec<u64>,
}

/// FlowKey tuple used as the TLS correlation key (src_ip, dst_ip, sport, dport).
type TlsFlowKey = (IpAddr, IpAddr, u16, u16);

/// Bounded accumulator for TLS handshake exchanges (SD-004 §6.3, §6.4).
pub struct TlsHandshakeTable {
    active: HashMap<TlsFlowKey, TlsExchange>,
    completed: Vec<TlsExchange>,
    next_id: u64,
    max_active: usize,
}

impl TlsHandshakeTable {
    pub fn new(max_active: usize) -> Self {
        Self {
            active: HashMap::new(),
            completed: Vec::new(),
            next_id: 1,
            max_active,
        }
    }

    /// Observe a TLS field set from a packet.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        fields: &TlsFields,
        src: IpAddr,
        dst: IpAddr,
        sport: u16,
        dport: u16,
        timestamp: Option<PacketTimestamp>,
        packet_number: u64,
    ) {
        let flow_key = (src, dst, sport, dport);
        let reversed_key = (dst, src, dport, sport);

        let content_type = fields.content_type.unwrap_or(0);
        let handshake_type = fields.handshake_type.unwrap_or(0);

        // Determine which direction owns the exchange record.
        // ClientHello is always from client → server; we key the exchange
        // by the direction that saw the ClientHello.
        let existing_key = if self.active.contains_key(&flow_key) {
            Some(flow_key)
        } else if self.active.contains_key(&reversed_key) {
            Some(reversed_key)
        } else {
            None
        };

        match existing_key {
            Some(key) => {
                let exchange = self.active.get_mut(&key).unwrap();
                exchange.packet_references.push(packet_number);
                Self::apply_message(
                    exchange,
                    content_type,
                    handshake_type,
                    fields,
                    timestamp,
                    packet_number,
                );
                // If now terminal, move to completed
                if exchange.state.to_exchange_state().is_terminal() {
                    let done = self.active.remove(&key).unwrap();
                    self.completed.push(done);
                }
            }
            None => {
                // Only create on ClientHello or first observed message
                if handshake_type == 1 || content_type == 22 {
                    if self.active.len() >= self.max_active {
                        // Evict one
                        if let Some(k) = self.active.keys().next().copied() {
                            let mut evicted = self.active.remove(&k).unwrap();
                            evicted.state = TlsHandshakeState::Incomplete;
                            evicted.quality = ExchangeQuality::IncompleteCapture;
                            self.completed.push(evicted);
                        }
                    }
                    let id = ExchangeId::new(self.next_id).expect("id starts at 1");
                    self.next_id += 1;
                    let mut exchange = TlsExchange {
                        exchange_id: id,
                        flow_key,
                        state: TlsHandshakeState::Unknown,
                        quality: ExchangeQuality::Complete,
                        completion_confidence: TlsCompletionConfidence::Unknown,
                        visibility: TlsVisibilityLevel::Unknown,
                        server_name: None,
                        alert_level: None,
                        alert_description: None,
                        started_at: timestamp,
                        completed_at: None,
                        rtt_micros: None,
                        packet_references: vec![packet_number],
                    };
                    Self::apply_message(
                        &mut exchange,
                        content_type,
                        handshake_type,
                        fields,
                        timestamp,
                        packet_number,
                    );
                    if exchange.state.to_exchange_state().is_terminal() {
                        self.completed.push(exchange);
                    } else {
                        self.active.insert(flow_key, exchange);
                    }
                }
            }
        }
    }

    fn apply_message(
        exchange: &mut TlsExchange,
        content_type: u8,
        handshake_type: u8,
        fields: &TlsFields,
        timestamp: Option<PacketTimestamp>,
        _packet_number: u64,
    ) {
        match content_type {
            22 => {
                // Handshake
                match handshake_type {
                    1 => {
                        // ClientHello
                        exchange.state = TlsHandshakeState::ClientHelloObserved;
                        exchange.started_at = exchange.started_at.or(timestamp);
                        if let Some(sni) = &fields.server_name {
                            exchange.server_name = Some(sni.clone());
                        }
                    }
                    2 => {
                        // ServerHello
                        if exchange.state == TlsHandshakeState::ClientHelloObserved
                            || exchange.state == TlsHandshakeState::Unknown
                        {
                            exchange.state = TlsHandshakeState::ServerHelloObserved;
                            exchange.completion_confidence = TlsCompletionConfidence::Inferred;
                            exchange.visibility = TlsVisibilityLevel::HandshakePartiallyVisible;
                            if let (Some(start), Some(end)) = (exchange.started_at, timestamp) {
                                let start_us =
                                    start.seconds * 1_000_000 + start.nanoseconds as i64 / 1_000;
                                let end_us =
                                    end.seconds * 1_000_000 + end.nanoseconds as i64 / 1_000;
                                exchange.rtt_micros = Some(end_us - start_us);
                            }
                            exchange.completed_at = timestamp;
                        }
                    }
                    _ => {
                        // Other handshake messages (Certificate, ServerKeyExchange, etc.)
                        if matches!(
                            exchange.state,
                            TlsHandshakeState::ServerHelloObserved
                                | TlsHandshakeState::ClientHelloObserved
                        ) {
                            exchange.state = TlsHandshakeState::Handshaking;
                        }
                    }
                }
            }
            20 => {
                // Change Cipher Spec → TLS1.2 completion
                if exchange.state == TlsHandshakeState::Handshaking
                    || exchange.state == TlsHandshakeState::ServerHelloObserved
                    || exchange.state == TlsHandshakeState::ClientHelloObserved
                {
                    exchange.state = TlsHandshakeState::Completed;
                    exchange.completion_confidence = TlsCompletionConfidence::Confirmed;
                    exchange.visibility = TlsVisibilityLevel::PlaintextVisible;
                    exchange.completed_at = timestamp;
                }
            }
            21 => {
                // Alert
                exchange.state = TlsHandshakeState::Alerted;
                exchange.quality = ExchangeQuality::Partial;
                // Alert level/description would need additional fields not in TlsFields;
                // set to None for now (A3 can enrich)
                exchange.completed_at = timestamp;
            }
            23 if !exchange.state.to_exchange_state().is_terminal() => {
                // Application Data → encrypted payload implies handshake done
                if exchange.state == TlsHandshakeState::ServerHelloObserved
                    || exchange.state == TlsHandshakeState::Handshaking
                {
                    exchange.state = TlsHandshakeState::Completed;
                    exchange.completion_confidence = TlsCompletionConfidence::Inferred;
                    exchange.visibility = TlsVisibilityLevel::EncryptedPayloadOnly;
                    exchange.quality = ExchangeQuality::EncryptedVisibilityLimited;
                } else if exchange.state == TlsHandshakeState::ClientHelloObserved {
                    exchange.visibility = TlsVisibilityLevel::EncryptedPayloadOnly;
                    exchange.state = TlsHandshakeState::Completed;
                    exchange.completion_confidence = TlsCompletionConfidence::Inferred;
                    exchange.quality = ExchangeQuality::EncryptedVisibilityLimited;
                }
            }
            _ => {}
        }
    }

    /// EOF finalization: active exchanges are moved to completed.
    /// States at or before ClientHelloObserved → Incomplete.
    /// ServerHelloObserved keeps its state (observation endpoint for TLS1.3).
    pub fn finalize(&mut self) {
        for (_, mut exchange) in self.active.drain() {
            match exchange.state {
                TlsHandshakeState::Unknown | TlsHandshakeState::ClientHelloObserved => {
                    exchange.state = TlsHandshakeState::Incomplete;
                    exchange.quality = ExchangeQuality::IncompleteCapture;
                }
                TlsHandshakeState::ServerHelloObserved | TlsHandshakeState::Handshaking => {
                    // Keep the observed state; note incomplete capture quality
                    exchange.quality = ExchangeQuality::IncompleteCapture;
                }
                _ => {}
            }
            self.completed.push(exchange);
        }
    }

    pub fn into_exchanges(self) -> Vec<TlsExchange> {
        self.completed
    }
}
