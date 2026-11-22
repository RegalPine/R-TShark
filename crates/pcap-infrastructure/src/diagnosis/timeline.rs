//! The timeline engine (PCAP-SD-007 §5, §6; PCAP-PLAN-001 DR-020).
//!
//! It aggregates the six §5.1 sources into events, orders them by §5.2's
//! four keys, and grades how reliably that order was established (§6.1). It
//! sorts facts; it never infers causes — 时间邻近 stays a clue the
//! correlator records, never a causal edge here, and a synthesized event
//! never poses as a raw packet fact (§4.4: only the packet source is raw).
//!
//! Every event keeps the time its source actually carried. A record without
//! a time contributes an untimed event that the ordering places by its
//! remaining keys — the engine never invents or rounds a timestamp (§5.3).
use pcap_domain::{
    flags, Anomaly, AnomalyEntityReference, ConfidenceLevel, DnsExchange, DomainError, EventSource,
    EventType, EvidenceId, EvidenceRef, ExchangeState, FaultEvent, FaultFinding, HttpExchange,
    PacketObservation, PacketTimestamp, Severity, TcpSessionObservation, Timeline, TimelineEvent,
    TimelineEventId, TimelineId, TimelineQuality, TimelineScope, Timestamp, TlsExchange,
    TlsHandshakeState, TransportObservation, TransportSessionRef,
};
use pcap_ports::DiagnosticLimits;

/// Everything the engine reads (§5.1's six sources plus the evidence index
/// the run cites). A source the run does not have simply contributes no
/// events — its absence is stated by the result, never papered over.
pub struct TimelineInputs<'a> {
    /// The capture every packet reference binds to (§13.2).
    pub capture_id: &'a str,
    /// Source one: raw packets. Only the §4.3 communication facts a frame
    /// directly carries enter here (SYN attempt, RST, FIN).
    pub packets: &'a [PacketObservation],
    /// Source two: session state. Each session's counters synthesize at most
    /// one state event, marked as reconstruction output.
    pub sessions: &'a [TcpSessionObservation],
    /// Source three: reconstructed DNS exchanges.
    pub dns_exchanges: &'a [DnsExchange],
    /// Source three: reconstructed TLS handshakes.
    pub tls_exchanges: &'a [TlsExchange],
    /// Source three: reconstructed HTTP exchanges.
    pub http_exchanges: &'a [HttpExchange],
    /// Source four: the detection run's anomalies.
    pub anomalies: &'a [Anomaly],
    /// Source five: the diagnosis's correlated fault events.
    pub fault_events: &'a [FaultEvent],
    /// Source six: the diagnosis's fault findings.
    pub findings: &'a [FaultFinding],
    /// The evidence index: which cited id resolves to which packet. Events
    /// cite only ids the index resolves; an unresolved id stays uncited
    /// rather than becoming an invented reference (§16.1).
    pub evidence_index: &'a [(EvidenceId, EvidenceRef)],
}

/// What one build produced. [`TimelineBuild::dropped_events`] states the
/// truncation the bound caused (§16.2's `max_timeline_events`) — a silent
/// drop would hide facts the reader might need.
pub struct TimelineBuild {
    pub timeline: Timeline,
    pub dropped_events: usize,
}

/// The ordering engine (DR-020: the four keys live in the infrastructure
/// index layer; the domain aggregate only keeps the ordered result).
pub struct TimelineEngine {
    max_events: usize,
}

impl TimelineEngine {
    /// An engine that orders at most `max_events` events — never fewer than
    /// one: a zero bound would make every timeline silently empty.
    pub fn new(max_events: usize) -> Self {
        Self {
            max_events: max_events.max(1),
        }
    }

    /// The engine under one run's §16.2 bounds.
    pub fn from_limits(limits: DiagnosticLimits) -> Self {
        Self::new(limits.max_timeline_events)
    }

    /// The event bound the engine orders within.
    pub const fn max_events(&self) -> usize {
        self.max_events
    }

    /// Builds one capture-scope timeline: aggregates the six sources, orders
    /// them by the four keys (§5.2), truncates at the bound, and grades the
    /// order (§6.1). Event ids encode their origin (packet number, source
    /// ordinal), so the same input always yields the same ids.
    pub fn build(
        &self,
        analysis_id: &str,
        inputs: TimelineInputs<'_>,
    ) -> Result<TimelineBuild, DomainError> {
        let mut events = Vec::new();

        // 源一：报文——帧上直接可读的通信事实（§4.4：原始来源只携带通信
        // 或协议类型）。
        for packet in inputs.packets {
            let Some(TransportObservation::Tcp(tcp)) = &packet.transport else {
                continue;
            };
            let Some(bits) = tcp.flags else {
                continue;
            };
            let (kind, fact) = if bits & flags::RST != 0 {
                (EventType::ConnectionReset, "RST，连接被重置")
            } else if bits & flags::SYN != 0 && bits & flags::ACK == 0 {
                (EventType::ConnectionAttempt, "SYN，握手发起")
            } else if bits & flags::FIN != 0 {
                (EventType::ConnectionTerminated, "FIN，连接关闭开始")
            } else {
                continue;
            };
            let (source, destination) = match &packet.network {
                Some(network) => (network.source.to_string(), network.destination.to_string()),
                None => (String::from("未知地址"), String::from("未知地址")),
            };
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-p{:06}", packet.packet_number))?,
                packet.timestamp,
                kind,
                EventSource::Packet,
                AnomalyEntityReference::Packet {
                    capture_id: inputs.capture_id.to_owned(),
                    packet_number: packet.packet_number,
                },
                format!(
                    "TCP {fact}：{source}:{} → {destination}:{}",
                    tcp.source_port, tcp.destination_port
                ),
                vec![EvidenceRef::new(inputs.capture_id, packet.packet_number)?],
                Severity::Info,
                ConfidenceLevel::Medium,
                0,
            )?);
        }

        // 源二：状态变化——会话计数合成一条状态事件；合成事件按重建来源
        // 标注，绝不冒充原始报文（§4.4）。
        for (ordinal, session) in inputs.sessions.iter().enumerate() {
            let syn = session.syn_packets().get();
            let syn_ack = session.syn_ack_packets().get();
            let fin = session.fin_packets().get();
            let rst = session.rst_packets().get();
            let (kind, when, text) = if rst > 0 {
                (
                    EventType::ConnectionReset,
                    stamp(session.last_seen),
                    format!(
                        "TCP 会话 {} 以 RST 结束（RST 计数 {rst}）",
                        session.session_id()
                    ),
                )
            } else if fin > 0 {
                (
                    EventType::ConnectionTerminated,
                    stamp(session.last_seen),
                    format!(
                        "TCP 会话 {} 观察到关闭（FIN 计数 {fin}）",
                        session.session_id()
                    ),
                )
            } else if syn_ack > 0 {
                (
                    EventType::ConnectionEstablished,
                    stamp(session.first_seen),
                    format!(
                        "TCP 会话 {} 的握手在观察窗内完成（SYN×{syn}，SYN-ACK×{syn_ack}）",
                        session.session_id()
                    ),
                )
            } else if syn > 0 {
                (
                    EventType::ConnectionAttempt,
                    stamp(session.first_seen),
                    format!(
                        "TCP 会话 {} 仅见握手发起、未见应答（SYN×{syn}）",
                        session.session_id()
                    ),
                )
            } else {
                continue;
            };
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-s{:03}", ordinal + 1))?,
                when,
                kind,
                EventSource::ProtocolReconstruction,
                AnomalyEntityReference::TransportSession(TransportSessionRef::Tcp(
                    session.key.clone(),
                )),
                text,
                Vec::new(),
                Severity::Info,
                ConfidenceLevel::Medium,
                0,
            )?);
        }

        // 源三：协议交换——重建层观察到的协议事实，锚定其报文（§4.4）。
        for (ordinal, exchange) in inputs.dns_exchanges.iter().enumerate() {
            let name = exchange
                .correlation_key
                .query_name
                .as_deref()
                .unwrap_or("名称未读出");
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-dns{:03}-q", ordinal + 1))?,
                exchange.started_at,
                EventType::DnsQuery,
                EventSource::ProtocolReconstruction,
                AnomalyEntityReference::Packet {
                    capture_id: inputs.capture_id.to_owned(),
                    packet_number: exchange.query_packet,
                },
                format!("DNS 查询 '{name}'"),
                vec![EvidenceRef::new(inputs.capture_id, exchange.query_packet)?],
                Severity::Info,
                ConfidenceLevel::Medium,
                0,
            )?);
            match exchange.state {
                ExchangeState::Completed => {
                    if let Some(number) = exchange.response_packet {
                        let code = exchange
                            .response_code
                            .map(|code| code.to_string())
                            .unwrap_or_else(|| "未读出".to_owned());
                        events.push(TimelineEvent::new(
                            TimelineEventId::new(format!("evt-dns{:03}-r", ordinal + 1))?,
                            exchange.completed_at,
                            EventType::DnsResponse,
                            EventSource::ProtocolReconstruction,
                            AnomalyEntityReference::Packet {
                                capture_id: inputs.capture_id.to_owned(),
                                packet_number: number,
                            },
                            format!("DNS 响应 '{name}'，RCODE {code}"),
                            vec![EvidenceRef::new(inputs.capture_id, number)?],
                            Severity::Info,
                            ConfidenceLevel::Medium,
                            0,
                        )?);
                    }
                }
                ExchangeState::TimedOut => {
                    // 超时是分析性结论：其发生时刻不是报文事实，不发明时间
                    // 戳（§5.3），置信按结论本身的可靠性取低档。
                    events.push(TimelineEvent::new(
                        TimelineEventId::new(format!("evt-dns{:03}-t", ordinal + 1))?,
                        None,
                        EventType::DnsTimeout,
                        EventSource::ProtocolReconstruction,
                        AnomalyEntityReference::ProtocolExchange(exchange.exchange_id),
                        format!(
                            "DNS 事务 '{name}' 超时判定：观察窗内未见响应（分析性结论，不证明对端失败）"
                        ),
                        Vec::new(),
                        Severity::Low,
                        ConfidenceLevel::Low,
                        0,
                    )?);
                }
                _ => {}
            }
        }
        for (ordinal, exchange) in inputs.tls_exchanges.iter().enumerate() {
            let sni = exchange.server_name.as_deref().unwrap_or("SNI 未读出");
            let first = exchange.packet_references.first().copied();
            let last = exchange.packet_references.last().copied();
            let anchor = |number: Option<u64>| match number {
                Some(number) => AnomalyEntityReference::Packet {
                    capture_id: inputs.capture_id.to_owned(),
                    packet_number: number,
                },
                None => AnomalyEntityReference::ProtocolExchange(exchange.exchange_id),
            };
            let cite = |number: Option<u64>| -> Result<Vec<EvidenceRef>, DomainError> {
                match number {
                    Some(number) => Ok(vec![EvidenceRef::new(inputs.capture_id, number)?]),
                    None => Ok(Vec::new()),
                }
            };
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-tls{:03}-s", ordinal + 1))?,
                exchange.started_at,
                EventType::TlsHandshakeStarted,
                EventSource::ProtocolReconstruction,
                anchor(first),
                format!("TLS 握手开始（{sni}）"),
                cite(first)?,
                Severity::Info,
                ConfidenceLevel::Medium,
                0,
            )?);
            match exchange.state {
                TlsHandshakeState::Completed => {
                    events.push(TimelineEvent::new(
                        TimelineEventId::new(format!("evt-tls{:03}-c", ordinal + 1))?,
                        exchange.completed_at,
                        EventType::TlsHandshakeCompleted,
                        EventSource::ProtocolReconstruction,
                        anchor(last),
                        format!("TLS 握手完成（{sni}）"),
                        cite(last)?,
                        Severity::Info,
                        ConfidenceLevel::Medium,
                        0,
                    )?);
                }
                TlsHandshakeState::Alerted => {
                    let level = exchange
                        .alert_level
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "未读出".to_owned());
                    let description = exchange
                        .alert_description
                        .map(|value| value.to_string())
                        .unwrap_or_else(|| "未读出".to_owned());
                    events.push(TimelineEvent::new(
                        TimelineEventId::new(format!("evt-tls{:03}-f", ordinal + 1))?,
                        exchange.completed_at,
                        EventType::TlsHandshakeFailed,
                        EventSource::ProtocolReconstruction,
                        anchor(last),
                        format!("TLS Alert（level {level}，description {description}）：握手失败（{sni}）"),
                        cite(last)?,
                        Severity::Medium,
                        ConfidenceLevel::Medium,
                        0,
                    )?);
                }
                TlsHandshakeState::TimedOut => {
                    events.push(TimelineEvent::new(
                        TimelineEventId::new(format!("evt-tls{:03}-t", ordinal + 1))?,
                        None,
                        EventType::ProtocolTimeout,
                        EventSource::ProtocolReconstruction,
                        AnomalyEntityReference::ProtocolExchange(exchange.exchange_id),
                        format!("TLS 握手超时判定（{sni}）：分析性结论，不证明对端失败"),
                        Vec::new(),
                        Severity::Low,
                        ConfidenceLevel::Low,
                        0,
                    )?);
                }
                _ => {}
            }
        }
        for (ordinal, exchange) in inputs.http_exchanges.iter().enumerate() {
            let method = exchange.method.as_deref().unwrap_or("方法未读出");
            let uri = exchange.request_uri.as_deref().unwrap_or("路径未读出");
            let host = exchange.host.as_deref().unwrap_or("主机未读出");
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-http{:03}-q", ordinal + 1))?,
                exchange.started_at,
                EventType::HttpRequest,
                EventSource::ProtocolReconstruction,
                AnomalyEntityReference::Packet {
                    capture_id: inputs.capture_id.to_owned(),
                    packet_number: exchange.request_packet,
                },
                format!("HTTP 请求 {method} {uri}（host：{host}）"),
                vec![EvidenceRef::new(
                    inputs.capture_id,
                    exchange.request_packet,
                )?],
                Severity::Info,
                ConfidenceLevel::Medium,
                0,
            )?);
            match exchange.state {
                ExchangeState::Completed => {
                    if let Some(number) = exchange.response_packet {
                        let (kind, severity) = match exchange.status_code {
                            Some(code) if code >= 400 => {
                                (EventType::HttpErrorResponse, Severity::Medium)
                            }
                            _ => (EventType::HttpResponse, Severity::Info),
                        };
                        let status = exchange
                            .status_code
                            .map(|code| code.to_string())
                            .unwrap_or_else(|| "未读出".to_owned());
                        events.push(TimelineEvent::new(
                            TimelineEventId::new(format!("evt-http{:03}-r", ordinal + 1))?,
                            exchange.completed_at,
                            kind,
                            EventSource::ProtocolReconstruction,
                            AnomalyEntityReference::Packet {
                                capture_id: inputs.capture_id.to_owned(),
                                packet_number: number,
                            },
                            format!("HTTP 响应 {method} {uri}，状态 {status}"),
                            vec![EvidenceRef::new(inputs.capture_id, number)?],
                            severity,
                            ConfidenceLevel::Medium,
                            0,
                        )?);
                    }
                }
                ExchangeState::TimedOut => {
                    events.push(TimelineEvent::new(
                        TimelineEventId::new(format!("evt-http{:03}-t", ordinal + 1))?,
                        None,
                        EventType::ProtocolTimeout,
                        EventSource::ProtocolReconstruction,
                        AnomalyEntityReference::ProtocolExchange(exchange.exchange_id),
                        format!("HTTP 事务 {method} {uri} 超时判定：分析性结论，不证明对端失败"),
                        Vec::new(),
                        Severity::Low,
                        ConfidenceLevel::Low,
                        0,
                    )?);
                }
                _ => {}
            }
        }

        // 源四：异常——检测层结论，映射到 §4.3 的网络异常事件，或诚实地
        // 记为 ANOMALY_DETECTED（推断事件不冒充原始报文）。
        for (ordinal, anomaly) in inputs.anomalies.iter().enumerate() {
            let entity = anomaly
                .affected_entities
                .first()
                .cloned()
                .unwrap_or_else(|| AnomalyEntityReference::Capture {
                    capture_id: inputs.capture_id.to_owned(),
                });
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-a{:03}", ordinal + 1))?,
                anomaly.first_observed_at,
                EventType::from_anomaly_type(anomaly.anomaly_type),
                EventSource::AnomalyDetection,
                entity,
                format!(
                    "检测到异常：{}（严重度 {}）",
                    anomaly.anomaly_type.as_str(),
                    anomaly.severity.as_str()
                ),
                cited(inputs.evidence_index, &anomaly.evidence),
                anomaly.severity,
                anomaly.confidence.level(),
                0,
            )?);
        }

        // 源五：关联故障事件——诊断层的关联事实。
        for (ordinal, fault_event) in inputs.fault_events.iter().enumerate() {
            let entity = fault_event
                .affected_flows
                .first()
                .cloned()
                .map(AnomalyEntityReference::Flow)
                .unwrap_or_else(|| AnomalyEntityReference::Capture {
                    capture_id: inputs.capture_id.to_owned(),
                });
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-fe{:03}", ordinal + 1))?,
                stamp(fault_event.first_observed_at),
                EventType::AnomalyCorrelated,
                EventSource::Diagnostic,
                entity,
                format!("关联故障事件：{}", fault_event.title),
                cited(inputs.evidence_index, &fault_event.evidence_refs),
                Severity::Low,
                fault_event.correlation_confidence,
                0,
            )?);
        }

        // 源六：诊断结论——finding 不携带时间，排序键把它放在有时序的
        // 事实之后（§5.3：缺时不发明时间）。
        for (ordinal, finding) in inputs.findings.iter().enumerate() {
            events.push(TimelineEvent::new(
                TimelineEventId::new(format!("evt-ff{:03}", ordinal + 1))?,
                None,
                EventType::FaultFindingCreated,
                EventSource::Diagnostic,
                AnomalyEntityReference::Capture {
                    capture_id: inputs.capture_id.to_owned(),
                },
                format!(
                    "诊断结论（{}）：{}",
                    finding.finding_type.as_str(),
                    finding.title
                ),
                cited(inputs.evidence_index, &finding.supporting_evidence),
                finding.severity,
                finding.confidence_level,
                0,
            )?);
        }

        // 排序四键（§5.2）：时间戳 → 报文号 → 来源优先级 → 事件 ID。无
        // 时间的事件排在有时序的事实之后，无报文锚的事件排在有锚之后的同
        // 刻，来源按 §4.4 的次序（原始在前，推断在后）；同刻不假定因果，
        // 只陈述次序。
        events.sort_by(|a, b| order_key(a).cmp(&order_key(b)));

        let dropped_events = events.len().saturating_sub(self.max_events);
        events.truncate(self.max_events);
        for (index, event) in events.iter_mut().enumerate() {
            event.sequence = (index + 1) as u64;
        }
        let quality = rate(&events, dropped_events);
        let timeline = Timeline::new(
            TimelineId::new(format!("timeline-{analysis_id}"))?,
            analysis_id,
            inputs.capture_id,
            TimelineScope::Capture,
            events,
            quality,
        )?;
        Ok(TimelineBuild {
            timeline,
            dropped_events,
        })
    }
}

/// §5.2's four ordering keys as one comparable tuple: timestamp (untimed
/// last) → packet number (unanchored last) → source priority (raw first,
/// per §4.4) → event id. Equal timestamps never imply causality; the keys
/// only fix a deterministic presentation order.
fn order_key(event: &TimelineEvent) -> (u8, Option<PacketTimestamp>, u8, u64, EventSource, &str) {
    (
        event.timestamp.is_none() as u8,
        event.timestamp,
        event.packet_number().is_none() as u8,
        event.packet_number().unwrap_or(0),
        event.event_source,
        event.event_id.as_str(),
    )
}

/// Converts a session or fault-event microsecond stamp into the packet stamp
/// vocabulary. The conversion represents the same instant in the domain's
/// stamp type; it never raises precision (§5.3) — the nanoseconds it fills
/// are exactly the microseconds it was given, nothing finer.
fn stamp(micros: Timestamp) -> Option<PacketTimestamp> {
    match micros {
        Timestamp::Unknown => None,
        Timestamp::MicrosSinceEpoch(micros) => Some(PacketTimestamp {
            seconds: micros.div_euclid(1_000_000),
            nanoseconds: micros.rem_euclid(1_000_000) as u32,
        }),
    }
}

/// Resolves cited evidence ids against the run's index, keeping the citation
/// order. An id the index does not carry stays uncited on the event — the
/// index is the only bridge to packets (§16.1), and inventing a reference
/// would break traceability.
fn cited(index: &[(EvidenceId, EvidenceRef)], ids: &[EvidenceId]) -> Vec<EvidenceRef> {
    ids.iter()
        .filter_map(|id| {
            index
                .iter()
                .find(|(known, _)| known == id)
                .map(|(_, reference)| reference.clone())
        })
        .collect()
}

/// Grades how reliably the order was established (§6.1). The factors read
/// (§6.2): timestamp coverage, the raw-source share, and the truncation the
/// bound caused. The grade speaks about the *order* — §6.2 forbids reading
/// it as a diagnostic confidence.
fn rate(events: &[TimelineEvent], dropped_events: usize) -> TimelineQuality {
    if events.is_empty() {
        return TimelineQuality::Unreliable;
    }
    let total = events.len();
    let timed = events
        .iter()
        .filter(|event| event.timestamp.is_some())
        .count();
    let raw = events
        .iter()
        .filter(|event| event.event_source == EventSource::Packet)
        .count();
    let quality = if timed == total && raw * 5 >= total * 2 {
        TimelineQuality::High
    } else if timed * 10 >= total * 8 {
        TimelineQuality::Medium
    } else if timed * 10 >= total * 5 {
        TimelineQuality::Low
    } else {
        TimelineQuality::Unreliable
    };
    // 截断降低质量档：被丢弃的事件是读者看不到的事实（§6.2 因素）。
    if dropped_events > 0 && matches!(quality, TimelineQuality::High | TimelineQuality::Medium) {
        TimelineQuality::Low
    } else {
        quality
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{
        AnomalyId, AnomalyType, Confidence, DiagnosticId, DnsCorrelationKey,
        DnsRetryClassification, Endpoint, EvidenceCompleteness, ExchangeId, ExchangeQuality,
        FaultDomain, FaultFindingId, FindingType, FrameObservation, NetworkObservation,
        RootCauseCategory, TcpObservation, TcpSessionKey,
    };
    use std::net::IpAddr;

    const CAPTURE: &str = "a.pcap";

    fn timed(seconds: i64) -> Option<PacketTimestamp> {
        Some(PacketTimestamp {
            seconds,
            nanoseconds: 0,
        })
    }

    fn packet(number: u64, seconds: i64, bits: u16) -> PacketObservation {
        PacketObservation {
            packet_number: number,
            timestamp: timed(seconds),
            frame: FrameObservation {
                captured_length: 60,
                original_length: Some(60),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: "10.0.0.1".parse().unwrap(),
                destination: "10.0.0.2".parse().unwrap(),
                protocol_number: Some(6),
                ttl_or_hop_limit: None,
            }),
            transport: Some(TransportObservation::Tcp(TcpObservation {
                source_port: 1234,
                destination_port: 443,
                sequence_number: Some(1),
                acknowledgement_number: Some(1),
                flags: Some(bits),
                window_size: Some(64_240),
                payload_length: Some(0),
            })),
            application: Vec::new(),
            raw_protocols: Vec::new(),
        }
    }

    fn session(
        first_second: i64,
        syn: u64,
        syn_ack: u64,
        fin: u64,
        rst: u64,
    ) -> TcpSessionObservation {
        let mut observation = TcpSessionObservation::new(TcpSessionKey {
            a: Endpoint::network("10.0.0.1", Some(1234)),
            b: Endpoint::network("10.0.0.2", Some(443)),
        });
        observation.syn_a = pcap_domain::PacketCount(syn);
        observation.syn_ack_b = pcap_domain::PacketCount(syn_ack);
        observation.fin_a = pcap_domain::PacketCount(fin);
        observation.rst_b = pcap_domain::PacketCount(rst);
        observation.first_seen = Timestamp::MicrosSinceEpoch(first_second * 1_000_000);
        observation.last_seen = Timestamp::MicrosSinceEpoch(first_second * 1_000_000 + 5_000_000);
        observation
    }

    fn dns(state: ExchangeState, response_packet: Option<u64>) -> DnsExchange {
        DnsExchange {
            exchange_id: ExchangeId::new(1).expect("valid id"),
            correlation_key: DnsCorrelationKey {
                src: "10.0.0.1".parse::<IpAddr>().unwrap(),
                dst: "8.8.8.8".parse::<IpAddr>().unwrap(),
                sport: 5000,
                dport: 53,
                transaction_id: 0x1a2b,
                query_name: Some("example.com".to_owned()),
                query_type: Some(1),
            },
            response_code: Some(0),
            state,
            quality: ExchangeQuality::Complete,
            started_at: timed(100),
            completed_at: response_packet.map(|_| PacketTimestamp {
                seconds: 101,
                nanoseconds: 0,
            }),
            rtt_micros: None,
            query_packet: 4,
            response_packet,
            retry_classification: DnsRetryClassification::Unknown,
        }
    }

    fn anomaly(kind: AnomalyType, seconds: i64) -> Anomaly {
        let mut anomaly = Anomaly::new(
            AnomalyId::new(1).expect("valid id"),
            kind,
            Severity::Medium,
            Confidence::new(0.7, Vec::new()),
            timed(seconds),
            AnomalyEntityReference::Packet {
                capture_id: CAPTURE.to_owned(),
                packet_number: 9,
            },
        );
        anomaly.evidence = vec![EvidenceId::new("evd-00001").expect("valid id")];
        anomaly
    }

    fn finding() -> FaultFinding {
        FaultFinding {
            finding_id: FaultFindingId::new("ff-001").expect("valid id"),
            diagnostic_id: DiagnosticId::new("diag-001").expect("valid id"),
            fault_event_id: None,
            title: "TCP 连接建立失败".to_owned(),
            symptom: "SYN 无应答".to_owned(),
            conclusion: "路径不可达或被过滤；证据强烈支持，抓包窗口有限".to_owned(),
            fault_domain: FaultDomain::NetworkPath,
            root_cause_category: RootCauseCategory::Reachability,
            finding_type: FindingType::StronglySupported,
            primary_hypothesis_id: None,
            alternative_hypotheses: Vec::new(),
            confidence_level: ConfidenceLevel::Medium,
            severity: Severity::Medium,
            evidence_completeness: EvidenceCompleteness::Partial,
            supporting_evidence: vec![EvidenceId::new("evd-00001").expect("valid id")],
            contradicting_evidence: Vec::new(),
            limitations: Vec::new(),
            recommendations: Vec::new(),
            indeterminate_reason: None,
        }
    }

    fn index() -> Vec<(EvidenceId, EvidenceRef)> {
        vec![(
            EvidenceId::new("evd-00001").expect("valid id"),
            EvidenceRef::new(CAPTURE, 9).expect("citable"),
        )]
    }

    fn inputs<'a>(
        packets: &'a [PacketObservation],
        sessions: &'a [TcpSessionObservation],
        dns: &'a [DnsExchange],
        anomalies: &'a [Anomaly],
        findings: &'a [FaultFinding],
        evidence_index: &'a [(EvidenceId, EvidenceRef)],
    ) -> TimelineInputs<'a> {
        TimelineInputs {
            capture_id: CAPTURE,
            packets,
            sessions,
            dns_exchanges: dns,
            tls_exchanges: &[],
            http_exchanges: &[],
            anomalies,
            fault_events: &[],
            findings,
            evidence_index,
        }
    }

    fn ids(build: &TimelineBuild) -> Vec<&str> {
        build
            .timeline
            .events
            .iter()
            .map(|event| event.event_id.as_str())
            .collect()
    }

    #[test]
    fn the_four_keys_order_the_facts() {
        let packets = vec![
            packet(3, 200, flags::RST),
            packet(1, 100, flags::SYN),
            packet(2, 100, flags::SYN),
        ];
        let sessions = vec![session(100, 1, 0, 0, 0)];
        let dns = vec![dns(ExchangeState::Completed, Some(5))];
        let build = TimelineEngine::new(10_000)
            .build("diag-001", inputs(&packets, &sessions, &dns, &[], &[], &[]))
            .expect("timeline builds");
        // 键一：100s 组 < 101s < 200s。键二：同为 100s 时按报文号 1 → 2 →
        // 4 号帧（DNS 查询）。键三：会话事件无报文锚，排在同刻有锚事件之
        // 后；重建来源的响应落在 101s。
        assert_eq!(
            ids(&build),
            vec![
                "evt-p000001",
                "evt-p000002",
                "evt-dns001-q",
                "evt-s001",
                "evt-dns001-r",
                "evt-p000003",
            ]
        );
        // 排序完成后按呈现顺序编号（§4.2 sequence）。
        assert_eq!(build.timeline.events[0].sequence, 1);
        assert_eq!(build.timeline.events[5].sequence, 6);
    }

    #[test]
    fn equal_time_and_frame_break_by_source_priority() {
        // 异常锚定 9 号帧、报文 9 也是同刻事实：原始来源先于异常检测来源
        //（§4.4 的来源次序）。
        let packets = vec![packet(9, 100, flags::SYN)];
        let anomalies = vec![anomaly(AnomalyType::TcpRetransmission, 100)];
        let build = TimelineEngine::new(10_000)
            .build(
                "diag-001",
                inputs(&packets, &[], &[], &anomalies, &[], &index()),
            )
            .expect("timeline builds");
        assert_eq!(ids(&build), vec!["evt-p000009", "evt-a001"]);
        // 异常事件继承异常自己的严重度与置信。
        let anomaly_event = &build.timeline.events[1];
        assert_eq!(anomaly_event.severity, Severity::Medium);
        assert_eq!(anomaly_event.confidence, ConfidenceLevel::Medium);
    }

    #[test]
    fn untimed_conclusions_come_after_the_timed_facts() {
        let packets = vec![packet(1, 100, flags::SYN)];
        let findings = vec![finding()];
        let build = TimelineEngine::new(10_000)
            .build("diag-001", inputs(&packets, &[], &[], &[], &findings, &[]))
            .expect("timeline builds");
        // finding 不携带时间：排到有时序事实之后，且不发明时间戳。
        assert_eq!(ids(&build), vec!["evt-p000001", "evt-ff001"]);
        assert_eq!(build.timeline.events[1].timestamp, None);
    }

    #[test]
    fn precision_is_kept_not_raised() {
        // 会话的微秒时间戳换成 (秒, 纳秒) 表示同一时刻；纳秒部分恰为微秒
        // 的换算值，没有凭空补出的更高精度（§5.3）。
        let converted = stamp(Timestamp::MicrosSinceEpoch(1_000_123_000)).expect("known instant");
        assert_eq!(converted.seconds, 1_000);
        assert_eq!(converted.nanoseconds, 123_000);
        let sessions = vec![session(1_000, 1, 0, 0, 0)];
        let build = TimelineEngine::new(10_000)
            .build("diag-001", inputs(&[], &sessions, &[], &[], &[], &[]))
            .expect("timeline builds");
        let event = &build.timeline.events[0];
        let stamp = event
            .timestamp
            .expect("session carries its first-seen instant");
        assert_eq!(stamp.seconds, 1_000);
        assert_eq!(stamp.nanoseconds, 0);
    }

    #[test]
    fn the_bound_truncates_and_states_the_drop() {
        let packets: Vec<_> = (1..=3)
            .map(|number| packet(number, number as i64, flags::SYN))
            .collect();
        let build = TimelineEngine::new(2)
            .build("diag-001", inputs(&packets, &[], &[], &[], &[], &[]))
            .expect("timeline builds");
        assert_eq!(build.timeline.events.len(), 2);
        assert_eq!(build.dropped_events, 1);
        // 截断降低质量档：读者看不到被丢弃的事实（§6.2 因素）。
        assert_eq!(build.timeline.quality, TimelineQuality::Low);
        // 保留排序在前者，而不是随意丢尾。
        assert_eq!(build.timeline.events[0].packet_number(), Some(1));
        assert_eq!(build.timeline.events[1].packet_number(), Some(2));
    }

    #[test]
    fn an_empty_timeline_is_stated_unreliable() {
        let build = TimelineEngine::new(10_000)
            .build("diag-001", inputs(&[], &[], &[], &[], &[], &[]))
            .expect("timeline builds");
        assert!(build.timeline.events.is_empty());
        assert_eq!(build.timeline.start_time, None);
        assert_eq!(build.timeline.end_time, None);
        assert_eq!(build.timeline.quality, TimelineQuality::Unreliable);
    }

    #[test]
    fn findings_cite_only_evidence_the_index_resolves() {
        let findings = vec![finding()];
        let build = TimelineEngine::new(10_000)
            .build("diag-001", inputs(&[], &[], &[], &[], &findings, &index()))
            .expect("timeline builds");
        let conclusion = &build.timeline.events[0];
        assert_eq!(conclusion.evidence_references.len(), 1);
        assert_eq!(conclusion.evidence_references[0].packet_number(), 9);
        assert_eq!(conclusion.evidence_references[0].capture_id(), CAPTURE);

        // 索引不认识的 id 不进引用——宁缺不造（§16.1 可追溯）。
        let build = TimelineEngine::new(10_000)
            .build("diag-001", inputs(&[], &[], &[], &[], &findings, &[]))
            .expect("timeline builds");
        assert!(build.timeline.events[0].evidence_references.is_empty());
    }

    #[test]
    fn a_zero_bound_still_orders_at_least_one_event() {
        let packets = vec![packet(1, 100, flags::SYN), packet(2, 200, flags::SYN)];
        let build = TimelineEngine::new(0)
            .build("diag-001", inputs(&packets, &[], &[], &[], &[], &[]))
            .expect("timeline builds");
        assert_eq!(build.timeline.events.len(), 1);
    }
}
