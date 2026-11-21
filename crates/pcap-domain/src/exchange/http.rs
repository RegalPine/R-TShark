//! HTTP request/response correlation types (SD-004 §7).
//!
//! HTTP exchanges rely on TShark's dissected fields (`http.request.method`,
//! `http.response.code`) rather than byte-level TCP reassembly (SD-004 §3.3).
use crate::exchange::model::{ExchangeId, ExchangeQuality, ExchangeState};
use crate::packet::observation::{HttpFields, PacketTimestamp};
use std::collections::{HashMap, VecDeque};
use std::fmt;
use std::net::IpAddr;

/// SD-004 §7.8 failure type for incomplete HTTP exchanges.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HttpExchangeFailureType {
    /// Request was observed but incomplete (e.g. headers missing final CRLF).
    RequestIncomplete,
    /// No response was observed within the capture window.
    ResponseNotObserved,
    /// Response was observed but truncated or malformed.
    ResponseIncomplete,
    /// TCP RST terminated the connection before completion.
    ConnectionReset,
    /// Protocol violation detected in request or response.
    ProtocolMalformed,
    /// Capture ended before the exchange could complete.
    CaptureIncomplete,
    /// Unknown failure reason.
    Unknown,
}

impl fmt::Display for HttpExchangeFailureType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::RequestIncomplete => "request_incomplete",
            Self::ResponseNotObserved => "response_not_observed",
            Self::ResponseIncomplete => "response_incomplete",
            Self::ConnectionReset => "connection_reset",
            Self::ProtocolMalformed => "protocol_malformed",
            Self::CaptureIncomplete => "capture_incomplete",
            Self::Unknown => "unknown",
        })
    }
}

/// One reconstructed HTTP request/response exchange (SD-004 §7.2).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HttpExchange {
    pub exchange_id: ExchangeId,
    /// (src_ip, dst_ip, sport, dport) FlowKey tuple.
    pub flow_key: (IpAddr, IpAddr, u16, u16),
    pub method: Option<String>,
    pub request_uri: Option<String>,
    pub status_code: Option<u16>,
    pub host: Option<String>,
    pub state: ExchangeState,
    pub quality: ExchangeQuality,
    pub failure_type: Option<HttpExchangeFailureType>,
    pub started_at: Option<PacketTimestamp>,
    pub completed_at: Option<PacketTimestamp>,
    /// Request → Response duration in microseconds.
    pub duration_micros: Option<i64>,
    pub request_packet: u64,
    pub response_packet: Option<u64>,
}

/// HTTP/2 Stream placeholder (P1 capability, SD-004 §8, REQ-001 APP-011).
/// Not yet functional: tracks ALPN advertised h2 but no Stream correlation.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Http2Placeholder {
    pub alpn_advertised: bool,
}

/// FlowKey tuple for HTTP correlation (src_ip, dst_ip, sport, dport).
type HttpFlowKey = (IpAddr, IpAddr, u16, u16);

/// Bounded FIFO accumulator for HTTP request/response exchanges (SD-004 §7.3, §7.4).
/// Supports Keep-Alive (multiple sequential exchanges per flow) and pipelining
/// (multiple pending requests matched in FIFO order).
pub struct HttpConversationTable {
    /// Per-flow pending request queues.
    pending: HashMap<HttpFlowKey, VecDeque<HttpExchange>>,
    completed: Vec<HttpExchange>,
    next_id: u64,
    max_pending: usize,
}

impl HttpConversationTable {
    pub fn new(max_pending: usize) -> Self {
        Self {
            pending: HashMap::new(),
            completed: Vec::new(),
            next_id: 1,
            max_pending,
        }
    }

    /// Observe an HTTP field set from a packet.
    #[allow(clippy::too_many_arguments)]
    pub fn observe(
        &mut self,
        fields: &HttpFields,
        src: IpAddr,
        dst: IpAddr,
        sport: u16,
        dport: u16,
        timestamp: Option<PacketTimestamp>,
        packet_number: u64,
    ) {
        if let Some(ref _method) = fields.request_method {
            // Request observed → enqueue
            let flow_key = (src, dst, sport, dport);
            let queue = self.pending.entry(flow_key).or_default();
            if queue.len() >= self.max_pending {
                // Evict oldest as Incomplete
                if let Some(mut evicted) = queue.pop_front() {
                    evicted.state = ExchangeState::Incomplete;
                    evicted.quality = ExchangeQuality::IncompleteCapture;
                    evicted.failure_type = Some(HttpExchangeFailureType::CaptureIncomplete);
                    self.completed.push(evicted);
                }
            }
            let id = ExchangeId::new(self.next_id).expect("id starts at 1");
            self.next_id += 1;
            let exchange = HttpExchange {
                exchange_id: id,
                flow_key,
                method: fields.request_method.clone(),
                request_uri: fields.request_uri.clone(),
                status_code: None,
                host: fields.host.clone(),
                state: ExchangeState::Pending,
                quality: ExchangeQuality::Complete,
                failure_type: None,
                started_at: timestamp,
                completed_at: None,
                duration_micros: None,
                request_packet: packet_number,
                response_packet: None,
            };
            queue.push_back(exchange);
        } else if let Some(status_code) = fields.status_code {
            // Response observed → dequeue oldest pending request
            // 1xx informational (except 101 Switching Protocols) does NOT consume
            if (100..200).contains(&status_code) && status_code != 101 {
                return;
            }
            let reversed_key = (dst, src, dport, sport);
            let flow_key = (src, dst, sport, dport);
            // Try reversed (server→client direction) first, then same direction
            let queue = if self.pending.contains_key(&reversed_key) {
                &reversed_key
            } else if self.pending.contains_key(&flow_key) {
                &flow_key
            } else {
                // Unmatched response → create incomplete exchange
                let id = ExchangeId::new(self.next_id).expect("id starts at 1");
                self.next_id += 1;
                let exchange = HttpExchange {
                    exchange_id: id,
                    flow_key,
                    method: None,
                    request_uri: None,
                    status_code: Some(status_code),
                    host: fields.host.clone(),
                    state: ExchangeState::Incomplete,
                    quality: ExchangeQuality::Partial,
                    failure_type: Some(HttpExchangeFailureType::RequestIncomplete),
                    started_at: None,
                    completed_at: timestamp,
                    duration_micros: None,
                    request_packet: packet_number,
                    response_packet: Some(packet_number),
                };
                self.completed.push(exchange);
                return;
            };
            let queue = self.pending.get_mut(queue).unwrap();
            if let Some(mut exchange) = queue.pop_front() {
                exchange.state = ExchangeState::Completed;
                exchange.status_code = Some(status_code);
                exchange.completed_at = timestamp;
                exchange.response_packet = Some(packet_number);
                if let (Some(start), Some(end)) = (exchange.started_at, timestamp) {
                    let start_us = start.seconds * 1_000_000 + start.nanoseconds as i64 / 1_000;
                    let end_us = end.seconds * 1_000_000 + end.nanoseconds as i64 / 1_000;
                    exchange.duration_micros = Some(end_us - start_us);
                }
                self.completed.push(exchange);
            }
        }
    }

    /// EOF finalization: all pending exchanges become Incomplete.
    pub fn finalize(&mut self) {
        for (_, queue) in self.pending.drain() {
            for mut exchange in queue {
                exchange.state = ExchangeState::Incomplete;
                exchange.quality = ExchangeQuality::IncompleteCapture;
                exchange.failure_type = Some(HttpExchangeFailureType::ResponseNotObserved);
                self.completed.push(exchange);
            }
        }
    }

    pub fn into_exchanges(self) -> Vec<HttpExchange> {
        self.completed
    }
}
