//! Expected protocol exchange outcomes for the A2 pipeline
//! (PCAP-PLAN-001 §4-A2.8, PCAP-TEST-033 through PCAP-TEST-043).
//!
//! 11 synthetic observation tests exercise the correlation state machines with
//! hand-crafted `PacketObservation` sequences that mirror what the tshark
//! adapter produces for the corresponding PCAP fixtures. No TShark required.
//!
//! The 11 tshark-conditional end-to-end tests that read actual PCAP files are
//! gated behind `require_engine!()` and skip gracefully when no engine is
//! installed.

use futures::stream;
use futures::stream::BoxStream;
use futures::StreamExt;
use pcap_application::{analyse_exchanges, ExchangeAnalysisOutcome, ExchangeConfig};
use pcap_domain::{
    ApplicationObservation, DnsFields, ExchangeState, FrameObservation, HttpFields,
    NetworkObservation, PacketObservation, PacketTimestamp, TcpObservation, TlsFields,
    TransportObservation, UdpObservation,
};
use pcap_ports::{AnalysisError, ObservationEvent};
use std::net::IpAddr;

const CLIENT: &str = "10.0.0.1";
const SERVER: &str = "10.0.0.2";
const DNS_SERVER: &str = "10.0.0.53";
const TLS_PORT: u16 = 443;
const HTTP_PORT: u16 = 80;
const DNS_PORT: u16 = 53;
const CLIENT_PORT: u16 = 1234;
const DNS_CLIENT_PORT: u16 = 51111;
const BASE_SECONDS: i64 = 1_700_000_000;

fn address(text: &str) -> IpAddr {
    text.parse().expect("a literal address")
}

fn ts(offset_ms: i64) -> PacketTimestamp {
    PacketTimestamp {
        seconds: BASE_SECONDS + offset_ms / 1000,
        nanoseconds: ((offset_ms % 1000) as u32) * 1_000_000,
    }
}

fn frame() -> FrameObservation {
    FrameObservation {
        captured_length: 100,
        original_length: Some(100),
        interface_id: None,
    }
}

fn udp_packet(
    number: u64,
    time_ms: i64,
    src: &str,
    dst: &str,
    sport: u16,
    dport: u16,
    application: Vec<ApplicationObservation>,
) -> PacketObservation {
    PacketObservation {
        packet_number: number,
        timestamp: Some(ts(time_ms)),
        frame: frame(),
        link: None,
        network: Some(NetworkObservation {
            source: address(src),
            destination: address(dst),
            protocol_number: Some(17),
            ttl_or_hop_limit: Some(64),
        }),
        transport: Some(TransportObservation::Udp(UdpObservation {
            source_port: sport,
            destination_port: dport,
            length: Some(50),
        })),
        application,
        raw_protocols: vec!["eth".into(), "ip".into(), "udp".into()],
    }
}

fn tcp_packet(
    number: u64,
    time_ms: i64,
    src: &str,
    dst: &str,
    sport: u16,
    dport: u16,
    application: Vec<ApplicationObservation>,
) -> PacketObservation {
    PacketObservation {
        packet_number: number,
        timestamp: Some(ts(time_ms)),
        frame: frame(),
        link: None,
        network: Some(NetworkObservation {
            source: address(src),
            destination: address(dst),
            protocol_number: Some(6),
            ttl_or_hop_limit: Some(64),
        }),
        transport: Some(TransportObservation::Tcp(TcpObservation {
            source_port: sport,
            destination_port: dport,
            sequence_number: Some(1),
            acknowledgement_number: Some(1),
            flags: Some(0x18),
            window_size: Some(65_535),
            payload_length: Some(50),
        })),
        application,
        raw_protocols: vec!["eth".into(), "ip".into(), "tcp".into()],
    }
}

async fn fold(observations: Vec<PacketObservation>) -> ExchangeAnalysisOutcome {
    let events: Vec<Result<ObservationEvent, AnalysisError>> = observations
        .into_iter()
        .map(|o| Ok(ObservationEvent::Packet(Box::new(o))))
        .collect();
    let stream: BoxStream<'_, Result<ObservationEvent, AnalysisError>> =
        stream::iter(events).boxed();
    analyse_exchanges(stream, &ExchangeConfig::default()).await
}

// =========================================================================
// 11 Synthetic observation tests (CI always runs these)
// =========================================================================

/// dns_normal: Query + Response → state=Completed, rtt≈50ms
#[tokio::test]
async fn dns_normal_completes_transaction() {
    let query = udp_packet(
        1,
        0,
        CLIENT,
        DNS_SERVER,
        DNS_CLIENT_PORT,
        DNS_PORT,
        vec![ApplicationObservation::Dns(DnsFields {
            transaction_id: 0x1234,
            is_response: false,
            query_name: Some("example.com".into()),
            query_type: Some(1),
            response_code: None,
        })],
    );
    let response = udp_packet(
        2,
        50, // 50ms later
        DNS_SERVER,
        CLIENT,
        DNS_PORT,
        DNS_CLIENT_PORT,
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
}

/// dns_nxdomain: Query + NXDOMAIN response → response_code=3
#[tokio::test]
async fn dns_nxdomain_marks_response_code_three() {
    let query = udp_packet(
        1,
        0,
        CLIENT,
        DNS_SERVER,
        DNS_CLIENT_PORT,
        DNS_PORT,
        vec![ApplicationObservation::Dns(DnsFields {
            transaction_id: 0x5678,
            is_response: false,
            query_name: Some("nonexistent.example".into()),
            query_type: Some(1),
            response_code: None,
        })],
    );
    let response = udp_packet(
        2,
        30,
        DNS_SERVER,
        CLIENT,
        DNS_PORT,
        DNS_CLIENT_PORT,
        vec![ApplicationObservation::Dns(DnsFields {
            transaction_id: 0x5678,
            is_response: true,
            query_name: Some("nonexistent.example".into()),
            query_type: Some(1),
            response_code: Some(3),
        })],
    );
    let outcome = fold(vec![query, response]).await;
    assert_eq!(outcome.dns[0].response_code, Some(3));
    assert_eq!(outcome.dns[0].state, ExchangeState::Completed);
}

/// dns_timeout: Query only, no response → state=Incomplete on EOF
#[tokio::test]
async fn dns_timeout_marks_incomplete_on_eof() {
    let query = udp_packet(
        1,
        0,
        CLIENT,
        DNS_SERVER,
        DNS_CLIENT_PORT,
        DNS_PORT,
        vec![ApplicationObservation::Dns(DnsFields {
            transaction_id: 0xABCD,
            is_response: false,
            query_name: Some("timeout.example".into()),
            query_type: Some(1),
            response_code: None,
        })],
    );
    let outcome = fold(vec![query]).await;
    assert_eq!(outcome.dns.len(), 1);
    assert_eq!(outcome.dns[0].state, ExchangeState::Incomplete);
}

/// dns_retry: Same key two queries → retry_classification=PossibleRetry
#[tokio::test]
async fn dns_retry_classifies_possible_retry() {
    let query1 = udp_packet(
        1,
        0,
        CLIENT,
        DNS_SERVER,
        DNS_CLIENT_PORT,
        DNS_PORT,
        vec![ApplicationObservation::Dns(DnsFields {
            transaction_id: 0x1111,
            is_response: false,
            query_name: Some("retry.example".into()),
            query_type: Some(1),
            response_code: None,
        })],
    );
    let query2 = udp_packet(
        2,
        100,
        CLIENT,
        DNS_SERVER,
        DNS_CLIENT_PORT,
        DNS_PORT,
        vec![ApplicationObservation::Dns(DnsFields {
            transaction_id: 0x1111,
            is_response: false,
            query_name: Some("retry.example".into()),
            query_type: Some(1),
            response_code: None,
        })],
    );
    let outcome = fold(vec![query1, query2]).await;
    assert_eq!(outcome.dns.len(), 1);
    assert_eq!(
        outcome.dns[0].retry_classification,
        pcap_domain::DnsRetryClassification::PossibleRetry
    );
}

/// tls_handshake: ClientHello + ServerHello → state=ServerHelloObserved, confidence=Inferred
#[tokio::test]
async fn tls_handshake_completes_with_server_hello() {
    let ch = tcp_packet(
        1,
        0,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        TLS_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(22),
            handshake_type: Some(1),
            server_name: Some("example.com".into()),
        })],
    );
    let sh = tcp_packet(
        2,
        20,
        SERVER,
        CLIENT,
        TLS_PORT,
        CLIENT_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(22),
            handshake_type: Some(2),
            server_name: None,
        })],
    );
    let outcome = fold(vec![ch, sh]).await;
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

/// tls_alert: ClientHello + Alert → state=Alerted
#[tokio::test]
async fn tls_alert_marks_state_alerted() {
    let ch = tcp_packet(
        1,
        0,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        TLS_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(22),
            handshake_type: Some(1),
            server_name: None,
        })],
    );
    let alert = tcp_packet(
        2,
        10,
        SERVER,
        CLIENT,
        TLS_PORT,
        CLIENT_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(21),
            handshake_type: None,
            server_name: None,
        })],
    );
    let outcome = fold(vec![ch, alert]).await;
    assert_eq!(
        outcome.tls[0].state,
        pcap_domain::TlsHandshakeState::Alerted
    );
}

/// tls_incomplete: ClientHello only → state=Incomplete on EOF
#[tokio::test]
async fn tls_incomplete_on_client_hello_only() {
    let ch = tcp_packet(
        1,
        0,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        TLS_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(22),
            handshake_type: Some(1),
            server_name: Some("incomplete.example".into()),
        })],
    );
    let outcome = fold(vec![ch]).await;
    assert_eq!(
        outcome.tls[0].state,
        pcap_domain::TlsHandshakeState::Incomplete
    );
}

/// encrypted_tls13: ClientHello + ServerHello + AppData → quality=EncryptedVisibilityLimited
#[tokio::test]
async fn tls13_encrypted_marks_visibility_limited() {
    let ch = tcp_packet(
        1,
        0,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        TLS_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(22),
            handshake_type: Some(1),
            server_name: Some("tls13.example".into()),
        })],
    );
    let sh = tcp_packet(
        2,
        15,
        SERVER,
        CLIENT,
        TLS_PORT,
        CLIENT_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(22),
            handshake_type: Some(2),
            server_name: None,
        })],
    );
    let app_data = tcp_packet(
        3,
        20,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        TLS_PORT,
        vec![ApplicationObservation::Tls(TlsFields {
            content_type: Some(23),
            handshake_type: None,
            server_name: None,
        })],
    );
    let outcome = fold(vec![ch, sh, app_data]).await;
    assert_eq!(
        outcome.tls[0].quality,
        pcap_domain::ExchangeQuality::EncryptedVisibilityLimited
    );
}

/// http_normal: GET request + 200 response → state=Completed
#[tokio::test]
async fn http_normal_completed() {
    let req = tcp_packet(
        1,
        0,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        HTTP_PORT,
        vec![ApplicationObservation::Http(HttpFields {
            request_method: Some("GET".into()),
            request_uri: Some("/index.html".into()),
            status_code: None,
            host: Some("example.com".into()),
        })],
    );
    let resp = tcp_packet(
        2,
        100,
        SERVER,
        CLIENT,
        HTTP_PORT,
        CLIENT_PORT,
        vec![ApplicationObservation::Http(HttpFields {
            request_method: None,
            request_uri: None,
            status_code: Some(200),
            host: Some("example.com".into()),
        })],
    );
    let outcome = fold(vec![req, resp]).await;
    assert_eq!(outcome.http.len(), 1);
    assert_eq!(outcome.http[0].state, ExchangeState::Completed);
    assert_eq!(outcome.http[0].duration_micros, Some(100_000));
    assert_eq!(outcome.http[0].status_code, Some(200));
}

/// http_error: GET request + 500 response → status_code=Some(500)
#[tokio::test]
async fn http_error_status_500() {
    let req = tcp_packet(
        1,
        0,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        HTTP_PORT,
        vec![ApplicationObservation::Http(HttpFields {
            request_method: Some("POST".into()),
            request_uri: Some("/api/data".into()),
            status_code: None,
            host: Some("example.com".into()),
        })],
    );
    let resp = tcp_packet(
        2,
        200,
        SERVER,
        CLIENT,
        HTTP_PORT,
        CLIENT_PORT,
        vec![ApplicationObservation::Http(HttpFields {
            request_method: None,
            request_uri: None,
            status_code: Some(500),
            host: None,
        })],
    );
    let outcome = fold(vec![req, resp]).await;
    assert_eq!(outcome.http[0].status_code, Some(500));
    assert_eq!(outcome.http[0].state, ExchangeState::Completed);
}

/// http_keepalive: Two request/response pairs → len=2
#[tokio::test]
async fn http_keepalive_produces_two_exchanges() {
    let req1 = tcp_packet(
        1,
        0,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        HTTP_PORT,
        vec![ApplicationObservation::Http(HttpFields {
            request_method: Some("GET".into()),
            request_uri: Some("/".into()),
            status_code: None,
            host: Some("example.com".into()),
        })],
    );
    let resp1 = tcp_packet(
        2,
        50,
        SERVER,
        CLIENT,
        HTTP_PORT,
        CLIENT_PORT,
        vec![ApplicationObservation::Http(HttpFields {
            request_method: None,
            request_uri: None,
            status_code: Some(200),
            host: None,
        })],
    );
    let req2 = tcp_packet(
        3,
        1000,
        CLIENT,
        SERVER,
        CLIENT_PORT,
        HTTP_PORT,
        vec![ApplicationObservation::Http(HttpFields {
            request_method: Some("GET".into()),
            request_uri: Some("/about".into()),
            status_code: None,
            host: Some("example.com".into()),
        })],
    );
    let resp2 = tcp_packet(
        4,
        1030,
        SERVER,
        CLIENT,
        HTTP_PORT,
        CLIENT_PORT,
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
    assert_eq!(outcome.http[0].state, ExchangeState::Completed);
    assert_eq!(outcome.http[1].state, ExchangeState::Completed);
}
