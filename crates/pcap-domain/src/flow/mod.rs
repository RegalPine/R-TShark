//! Flow grouping concepts: five-tuple keys and their directional components.
pub mod model;
pub mod service;

pub use model::{BidirectionalFlow, DirectionalComponent, FlowDirection, FlowKey};
pub use service::{
    direction_of, flow_key, observation_flow_key, observation_protocol_label, protocol_label,
    rank_flows, UNKNOWN_PROTOCOL,
};
