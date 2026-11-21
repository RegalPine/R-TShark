//! Protocol exchange analysis pipeline (PCAP-PLAN-001 §4-A2.5).
//!
//! [`analyse_exchanges`] folds an observation stream into DNS, TLS, and HTTP
//! exchange records using correlation state machines. It follows the same
//! stream-termination rules as [`transport`]: a record defect is counted and
//! the stream continues; a cancellation, timeout or resource-limit stops it
//! while preserving everything already measured.
use crate::execution::scan::is_record_defect;
use futures::stream::BoxStream;
use futures::StreamExt;
use pcap_domain::{
    ApplicationObservation, DnsTransactionTable, Http2Placeholder, HttpConversationTable,
    PacketObservation, TlsHandshakeTable, TlsVisibilityLevel,
};
use pcap_ports::{AnalysisError, ObservationEvent};
use std::net::IpAddr;

// ---------------------------------------------------------------------------
// Configuration
// ---------------------------------------------------------------------------

/// Exchange analysis configuration (SD-004 §10.1 ProtocolTimeoutPolicy).
#[derive(Clone, Debug)]
pub struct ExchangeConfig {
    pub dns_timeout_micros: i64,
    pub tls_timeout_micros: i64,
    pub http_timeout_micros: i64,
    pub max_pending_exchanges: usize,
}

impl Default for ExchangeConfig {
    fn default() -> Self {
        Self {
            dns_timeout_micros: 3_000_000,
            tls_timeout_micros: 10_000_000,
            http_timeout_micros: 30_000_000,
            max_pending_exchanges: 1024,
        }
    }
}

// ---------------------------------------------------------------------------
// Issues
// ---------------------------------------------------------------------------

/// Issue emitted when correlation cannot be confirmed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExchangeIssue {
    DnsAmbiguous {
        transaction_id: u16,
        count: usize,
    },
    TlsEncryptedHandshake {
        visibility: TlsVisibilityLevel,
    },
    HttpRequestUnmatched {
        packet_number: u64,
    },
    HttpResponseUnmatched {
        packet_number: u64,
    },
    ResourceLimitReached {
        protocol: &'static str,
        pending: usize,
    },
}

// ---------------------------------------------------------------------------
// Outcome
// ---------------------------------------------------------------------------

/// Everything the exchange pipeline produced.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExchangeAnalysisOutcome {
    pub dns: Vec<pcap_domain::DnsExchange>,
    pub tls: Vec<pcap_domain::TlsExchange>,
    pub http: Vec<pcap_domain::HttpExchange>,
    pub http2: Vec<Http2Placeholder>,
    pub processed: u64,
    pub issues: Vec<ExchangeIssue>,
}

// ---------------------------------------------------------------------------
// Pipeline entry point
// ---------------------------------------------------------------------------

/// Extracts the flow tuple (src, dst, sport, dport) from a PacketObservation.
fn extract_flow_key(obs: &PacketObservation) -> Option<(IpAddr, IpAddr, u16, u16)> {
    let network = obs.network.as_ref()?;
    let transport = obs.transport.as_ref()?;
    let (sport, dport) = transport.ports()?;
    Some((network.source, network.destination, sport, dport))
}

/// Folds an observation stream into exchange records.
/// Parallel to `analyse_transport` (A1 pattern).
pub async fn analyse_exchanges(
    mut events: BoxStream<'_, Result<ObservationEvent, AnalysisError>>,
    config: &ExchangeConfig,
) -> ExchangeAnalysisOutcome {
    let mut dns_table = DnsTransactionTable::new(config.max_pending_exchanges);
    let mut tls_table = TlsHandshakeTable::new(config.max_pending_exchanges);
    let mut http_table = HttpConversationTable::new(config.max_pending_exchanges);
    let mut processed = 0u64;
    let issues = Vec::new();

    while let Some(event) = events.next().await {
        match event {
            Ok(ObservationEvent::Packet(obs)) => {
                processed += 1;
                if let Some((src, dst, sport, dport)) = extract_flow_key(&obs) {
                    for app in &obs.application {
                        match app {
                            ApplicationObservation::Dns(fields) => {
                                dns_table.observe(
                                    fields,
                                    src,
                                    dst,
                                    sport,
                                    dport,
                                    obs.timestamp,
                                    obs.packet_number,
                                );
                            }
                            ApplicationObservation::Tls(fields) => {
                                tls_table.observe(
                                    fields,
                                    src,
                                    dst,
                                    sport,
                                    dport,
                                    obs.timestamp,
                                    obs.packet_number,
                                );
                            }
                            ApplicationObservation::Http(fields) => {
                                http_table.observe(
                                    fields,
                                    src,
                                    dst,
                                    sport,
                                    dport,
                                    obs.timestamp,
                                    obs.packet_number,
                                );
                            }
                            ApplicationObservation::Other { .. } => {}
                        }
                    }
                }
            }
            Ok(ObservationEvent::Issue(_)) => {
                // Counted but not processed
            }
            Err(e) if is_record_defect(&e) => {
                // Counted but the stream continues
            }
            Err(_) => {
                // Timeout/cancel/resource-limit: stop but keep results
                break;
            }
        }
    }

    // EOF: finalize all tables (pending → Incomplete, SD-004 §10.4)
    dns_table.finalize();
    tls_table.finalize();
    http_table.finalize();

    ExchangeAnalysisOutcome {
        dns: dns_table.into_exchanges(),
        tls: tls_table.into_exchanges(),
        http: http_table.into_exchanges(),
        http2: Vec::new(), // A3+ placeholder
        processed,
        issues,
    }
}

// ---------------------------------------------------------------------------
// Unit tests (Batch 2 verification: 7 synthetic observation tests)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;
    use pcap_domain::{
        DnsFields, ExchangeState, FrameObservation, HttpFields, NetworkObservation,
        PacketTimestamp, TcpObservation, TlsFields, TransportObservation, UdpObservation,
    };

    fn ts(secs: i64, nanos: u32) -> PacketTimestamp {
        PacketTimestamp {
            seconds: secs,
            nanoseconds: nanos,
        }
    }

    fn make_packet_obs(
        number: u64,
        timestamp: PacketTimestamp,
        src: IpAddr,
        dst: IpAddr,
        transport: TransportObservation,
        application: Vec<ApplicationObservation>,
    ) -> PacketObservation {
        PacketObservation {
            packet_number: number,
            timestamp: Some(timestamp),
            frame: FrameObservation {
                captured_length: 100,
                original_length: Some(100),
                interface_id: None,
            },
            link: None,
            network: Some(NetworkObservation {
                source: src,
                destination: dst,
                protocol_number: Some(17),
                ttl_or_hop_limit: Some(64),
            }),
            transport: Some(transport),
            application,
            raw_protocols: vec!["eth".into(), "ip".into(), "udp".into()],
        }
    }

    fn udp_transport(sport: u16, dport: u16) -> TransportObservation {
        TransportObservation::Udp(UdpObservation {
            source_port: sport,
            destination_port: dport,
            length: Some(50),
        })
    }

    fn tcp_transport(sport: u16, dport: u16) -> TransportObservation {
        TransportObservation::Tcp(TcpObservation {
            source_port: sport,
            destination_port: dport,
            sequence_number: Some(1),
            acknowledgement_number: Some(1),
            flags: Some(0x18),
            window_size: Some(65535),
            payload_length: Some(100),
        })
    }

    async fn fold(observations: Vec<PacketObservation>) -> ExchangeAnalysisOutcome {
        let events: Vec<Result<ObservationEvent, AnalysisError>> = observations
            .into_iter()
            .map(|o| Ok(ObservationEvent::Packet(Box::new(o))))
            .collect();
        let stream = stream::iter(events).boxed();
        analyse_exchanges(stream, &ExchangeConfig::default()).await
    }

    #[tokio::test]
    async fn dns_query_without_response_becomes_incomplete_on_eof() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.53".parse().unwrap();
        let obs = make_packet_obs(
            1,
            ts(1700000000, 0),
            src,
            dst,
            udp_transport(51111, 53),
            vec![ApplicationObservation::Dns(DnsFields {
                transaction_id: 0x1234,
                is_response: false,
                query_name: Some("example.com".into()),
                query_type: Some(1),
                response_code: None,
            })],
        );
        let outcome = fold(vec![obs]).await;
        assert_eq!(outcome.dns.len(), 1);
        assert_eq!(outcome.dns[0].state, ExchangeState::Incomplete);
    }

    #[tokio::test]
    async fn dns_response_completes_transaction_with_rtt() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.53".parse().unwrap();
        let query = make_packet_obs(
            1,
            ts(1700000000, 0),
            src,
            dst,
            udp_transport(51111, 53),
            vec![ApplicationObservation::Dns(DnsFields {
                transaction_id: 0x1234,
                is_response: false,
                query_name: Some("example.com".into()),
                query_type: Some(1),
                response_code: None,
            })],
        );
        let response = make_packet_obs(
            2,
            ts(1700000000, 50_000_000), // 50ms later
            dst,
            src,
            udp_transport(53, 51111),
            vec![ApplicationObservation::Dns(DnsFields {
                transaction_id: 0x1234,
                is_response: true,
                query_name: Some("example.com".into()),
                query_type: Some(1),
                response_code: Some(0),
            })],
        );
        let outcome = fold(vec![query, response]).await;
        assert_eq!(outcome.dns.len(), 1);
        assert_eq!(outcome.dns[0].state, ExchangeState::Completed);
        assert_eq!(outcome.dns[0].rtt_micros, Some(50_000));
        assert_eq!(outcome.dns[0].response_code, Some(0));
    }

    #[tokio::test]
    async fn dns_nxdomain_has_response_code_three() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "10.0.0.53".parse().unwrap();
        let query = make_packet_obs(
            1,
            ts(1700000000, 0),
            src,
            dst,
            udp_transport(51111, 53),
            vec![ApplicationObservation::Dns(DnsFields {
                transaction_id: 0x1234,
                is_response: false,
                query_name: Some("nonexistent.com".into()),
                query_type: Some(1),
                response_code: None,
            })],
        );
        let response = make_packet_obs(
            2,
            ts(1700000000, 30_000_000),
            dst,
            src,
            udp_transport(53, 51111),
            vec![ApplicationObservation::Dns(DnsFields {
                transaction_id: 0x1234,
                is_response: true,
                query_name: Some("nonexistent.com".into()),
                query_type: Some(1),
                response_code: Some(3),
            })],
        );
        let outcome = fold(vec![query, response]).await;
        assert_eq!(outcome.dns[0].response_code, Some(3));
        assert_eq!(outcome.dns[0].state, ExchangeState::Completed);
    }

    #[tokio::test]
    async fn tls_client_hello_then_server_hello_infers_completion() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "93.184.216.34".parse().unwrap();
        let hello = make_packet_obs(
            1,
            ts(1700000000, 0),
            src,
            dst,
            tcp_transport(12345, 443),
            vec![ApplicationObservation::Tls(TlsFields {
                content_type: Some(22),
                handshake_type: Some(1),
                server_name: Some("example.com".into()),
            })],
        );
        let server_hello = make_packet_obs(
            2,
            ts(1700000000, 20_000_000), // 20ms later
            dst,
            src,
            tcp_transport(443, 12345),
            vec![ApplicationObservation::Tls(TlsFields {
                content_type: Some(22),
                handshake_type: Some(2),
                server_name: None,
            })],
        );
        let outcome = fold(vec![hello, server_hello]).await;
        assert_eq!(outcome.tls.len(), 1);
        assert_eq!(
            outcome.tls[0].state,
            pcap_domain::TlsHandshakeState::ServerHelloObserved
        );
        assert_eq!(
            outcome.tls[0].completion_confidence,
            pcap_domain::TlsCompletionConfidence::Inferred
        );
        assert_eq!(outcome.tls[0].rtt_micros, Some(20_000));
        assert_eq!(outcome.tls[0].server_name.as_deref(), Some("example.com"));
    }

    #[tokio::test]
    async fn tls_alert_marks_state_alerted() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "93.184.216.34".parse().unwrap();
        let hello = make_packet_obs(
            1,
            ts(1700000000, 0),
            src,
            dst,
            tcp_transport(12345, 443),
            vec![ApplicationObservation::Tls(TlsFields {
                content_type: Some(22),
                handshake_type: Some(1),
                server_name: None,
            })],
        );
        let alert = make_packet_obs(
            2,
            ts(1700000000, 10_000_000),
            dst,
            src,
            tcp_transport(443, 12345),
            vec![ApplicationObservation::Tls(TlsFields {
                content_type: Some(21),
                handshake_type: None,
                server_name: None,
            })],
        );
        let outcome = fold(vec![hello, alert]).await;
        assert_eq!(
            outcome.tls[0].state,
            pcap_domain::TlsHandshakeState::Alerted
        );
    }

    #[tokio::test]
    async fn http_request_response_pairs_in_fifo_order() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "93.184.216.34".parse().unwrap();
        let request = make_packet_obs(
            1,
            ts(1700000000, 0),
            src,
            dst,
            tcp_transport(12345, 80),
            vec![ApplicationObservation::Http(HttpFields {
                request_method: Some("GET".into()),
                request_uri: Some("/index.html".into()),
                status_code: None,
                host: Some("example.com".into()),
            })],
        );
        let response = make_packet_obs(
            2,
            ts(1700000000, 100_000_000), // 100ms
            dst,
            src,
            tcp_transport(80, 12345),
            vec![ApplicationObservation::Http(HttpFields {
                request_method: None,
                request_uri: None,
                status_code: Some(200),
                host: Some("example.com".into()),
            })],
        );
        let outcome = fold(vec![request, response]).await;
        assert_eq!(outcome.http.len(), 1);
        assert_eq!(outcome.http[0].state, ExchangeState::Completed);
        assert_eq!(outcome.http[0].duration_micros, Some(100_000));
        assert_eq!(outcome.http[0].status_code, Some(200));
    }

    #[tokio::test]
    async fn http_keepalive_produces_multiple_exchanges() {
        let src: IpAddr = "10.0.0.1".parse().unwrap();
        let dst: IpAddr = "93.184.216.34".parse().unwrap();
        let req1 = make_packet_obs(
            1,
            ts(1700000000, 0),
            src,
            dst,
            tcp_transport(12345, 80),
            vec![ApplicationObservation::Http(HttpFields {
                request_method: Some("GET".into()),
                request_uri: Some("/".into()),
                status_code: None,
                host: Some("example.com".into()),
            })],
        );
        let resp1 = make_packet_obs(
            2,
            ts(1700000000, 50_000_000),
            dst,
            src,
            tcp_transport(80, 12345),
            vec![ApplicationObservation::Http(HttpFields {
                request_method: None,
                request_uri: None,
                status_code: Some(200),
                host: None,
            })],
        );
        let req2 = make_packet_obs(
            3,
            ts(1700000001, 0),
            src,
            dst,
            tcp_transport(12345, 80),
            vec![ApplicationObservation::Http(HttpFields {
                request_method: Some("GET".into()),
                request_uri: Some("/about".into()),
                status_code: None,
                host: Some("example.com".into()),
            })],
        );
        let resp2 = make_packet_obs(
            4,
            ts(1700000001, 30_000_000),
            dst,
            src,
            tcp_transport(80, 12345),
            vec![ApplicationObservation::Http(HttpFields {
                request_method: None,
                request_uri: None,
                status_code: Some(404),
                host: None,
            })],
        );
        let outcome = fold(vec![req1, resp1, req2, resp2]).await;
        assert_eq!(outcome.http.len(), 2);
        assert_eq!(outcome.http[0].status_code, Some(200));
        assert_eq!(outcome.http[1].status_code, Some(404));
    }
}
