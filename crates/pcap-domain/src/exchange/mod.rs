//! Protocol request/response interactions: state and quality vocabulary,
//! plus per-protocol exchange types produced by the A2 engine.
pub mod dns;
pub mod http;
pub mod model;
pub mod tls;

pub use dns::{DnsCorrelationKey, DnsExchange, DnsRetryClassification, DnsTransactionTable};
pub use http::{Http2Placeholder, HttpConversationTable, HttpExchange, HttpExchangeFailureType};
pub use model::{ExchangeId, ExchangeQuality, ExchangeState};
pub use tls::{
    TlsCompletionConfidence, TlsExchange, TlsHandshakeState, TlsHandshakeTable, TlsVisibilityLevel,
};
