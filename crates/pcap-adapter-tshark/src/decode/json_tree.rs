//! `-T json` decoding: the engine's protocol tree onto typed layers.
//!
//! TShark nests sub-dissectors inside their parent and keeps leaf values as
//! strings, so the mapping walks objects recursively. Depth is bounded because a
//! hostile capture can otherwise make the tree arbitrarily deep.
use pcap_domain::{Completeness, PacketDetail, PacketNumber, ProtocolField, ProtocolLayer};
use pcap_ports::AnalysisError;
use serde_json::Value;

/// Deepest nesting accepted before a subtree is reported as uncovered.
pub const MAX_TREE_DEPTH: usize = 32;

/// Keys that carry engine bookkeeping rather than protocol fields.
///
/// The record envelope of `-T json` (`_index`, `_score`, `_source`) and the
/// column pseudo-fields (`_ws.col.*`, `-ws.col.*` in older engines) are both
/// named with a leading mark no protocol field uses, so neither is a layer.
fn is_meta_key(key: &str) -> bool {
    key.is_empty() || key.starts_with('_') || key.starts_with("-ws")
}

/// The protocol map inside one JSON record.
///
/// A current TShark wraps a frame in an Elastic-style envelope and puts the
/// dissected protocols under `_source.layers`. Output that has no envelope, or
/// no `layers` step inside it, is read from wherever the map actually is, so
/// the decoder follows the engine instead of one version of it.
fn tree(packet: &Value) -> &Value {
    let mut node = packet;
    if let Some(source) = node.get("_source") {
        node = source;
    }
    if let Some(layers) = node.get("layers") {
        node = layers;
    }
    node
}

/// Walks one protocol object, splitting leaf values from nested sub-layers.
fn layer(name: &str, node: &Value, depth: usize, uncovered: &mut bool) -> ProtocolLayer {
    let mut built = ProtocolLayer::new(name);
    match node {
        Value::Object(map) => {
            for (key, value) in map {
                if is_meta_key(key) {
                    continue;
                }
                match value {
                    Value::Object(_) => {
                        built.children.push(layer(key, value, depth + 1, uncovered))
                    }
                    // A repeated field arrives as an array of objects; each entry
                    // becomes its own sub-layer so no occurrence is lost.
                    Value::Array(items) => {
                        for item in items {
                            if item.is_object() {
                                built.children.push(layer(key, item, depth + 1, uncovered));
                            } else if let Some(text) = scalar(item) {
                                built.fields.push(ProtocolField {
                                    name: key.clone(),
                                    value: text,
                                });
                            }
                        }
                    }
                    other => {
                        if let Some(text) = scalar(other) {
                            built.fields.push(ProtocolField {
                                name: key.clone(),
                                value: text,
                            });
                        }
                    }
                }
            }
        }
        // A protocol name mapped directly to a scalar cannot be a layer.
        other => {
            if let Some(text) = scalar(other) {
                built.fields.push(ProtocolField {
                    name: name.to_owned(),
                    value: text,
                });
            }
        }
    }
    if depth >= MAX_TREE_DEPTH {
        *uncovered = true;
        built.children.clear();
    }
    built
}

fn scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(text) => Some(text.clone()),
        Value::Null => None,
        other => Some(other.to_string()),
    }
}

/// Reads the frame number the engine recorded, when it recorded one.
pub fn frame_number(layers: &[ProtocolLayer]) -> Option<u64> {
    layers
        .iter()
        .find(|layer| layer.name == "frame")
        .and_then(|frame| frame.field_value("frame.number"))
        .and_then(|raw| raw.parse().ok())
}

/// Maps the JSON document TShark prints for one frame onto a typed detail.
pub fn decode_detail(bytes: &[u8], requested: u64) -> Result<PacketDetail, AnalysisError> {
    let root: Value = serde_json::from_slice(bytes).map_err(|error| {
        AnalysisError::ParseFailed(format!("invalid TShark JSON output: {error}"))
    })?;
    let packet = root
        .as_array()
        .and_then(|packets| packets.first())
        .ok_or_else(|| {
            AnalysisError::CaptureNotFound(format!("frame {requested} not found in capture"))
        })?;
    let mut uncovered = false;
    let mut layers = Vec::new();
    let body = tree(packet);
    if let Some(map) = body.as_object() {
        for (name, node) in map {
            if is_meta_key(name) {
                continue;
            }
            // A protocol dissected more than once arrives as an array of objects;
            // each occurrence keeps its own layer so the grouping survives.
            match node {
                Value::Array(items) if items.iter().all(Value::is_object) => {
                    let mut parent = ProtocolLayer::new(name.as_str());
                    for item in items {
                        parent.children.push(layer(name, item, 1, &mut uncovered));
                    }
                    layers.push(parent);
                }
                other => layers.push(layer(name, other, 1, &mut uncovered)),
            }
        }
    } else if !body.is_null() {
        layers.push(layer("frame", body, 1, &mut uncovered));
    }
    let measured = frame_number(&layers);
    if measured.is_some_and(|number| number != requested) {
        uncovered = true;
    }
    Ok(PacketDetail {
        frame_number: PacketNumber::new(measured.unwrap_or(requested)).map_err(|_| {
            AnalysisError::ParseFailed(format!("frame number {requested} is not usable"))
        })?,
        layers,
        completeness: if uncovered {
            Completeness::Partial
        } else {
            Completeness::Complete
        },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nested_sub_dissectors_keep_their_hierarchy() {
        let document = serde_json::json!([
            {
                "frame": {
                    "frame.number": "1",
                    "frame.len": "120",
                    "_ws.col.Protocol": "HTTP"
                },
                "http": {
                    "http.request.method": "GET",
                    "tcp": { "tcp.stream": "0" }
                }
            }
        ]);
        let detail =
            decode_detail(document.to_string().as_bytes(), 1).expect("decodes the protocol tree");
        assert_eq!(detail.frame_number.get(), 1);
        assert_eq!(detail.completeness, Completeness::Complete);
        let http = detail
            .layers
            .iter()
            .find(|layer| layer.name == "http")
            .expect("http layer");
        assert_eq!(http.field_value("http.request.method"), Some("GET"));
        assert_eq!(http.children.len(), 1);
        assert_eq!(http.children[0].name, "tcp");
        let frame = &detail.layers[0];
        assert!(
            !frame
                .fields
                .iter()
                .any(|field| field.name.starts_with("_ws")),
            "engine bookkeeping is not a protocol field"
        );
    }

    #[test]
    fn the_record_envelope_is_unwrapped_to_the_protocol_map() {
        // Recorded shape of `tshark -T json`: an Elastic-style record whose
        // protocols sit under `_source.layers`, not at the top of the frame.
        let document = serde_json::json!([
            {
                "_index": "packets-2023-11-15",
                "_score": null,
                "_source": {
                    "layers": {
                        "frame": {
                            "frame.number": "1",
                            "frame.len": "54",
                            "_ws.col.Info": "10.0.0.1 → 10.0.0.2 [SYN]"
                        },
                        "eth": {
                            "eth.type": "0x0800",
                            "eth.dst_tree": { "eth.addr": "0a:00:00:00:00:02" }
                        },
                        "ip": { "ip.src": "10.0.0.1" },
                        "tcp": { "tcp.srcport": "1234" }
                    }
                }
            }
        ]);
        let detail = decode_detail(document.to_string().as_bytes(), 1).expect("a framed record");
        let mut names: Vec<&str> = detail
            .layers
            .iter()
            .map(|layer| layer.name.as_str())
            .collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["eth", "frame", "ip", "tcp"],
            "the envelope is not a protocol layer"
        );
        assert_eq!(detail.frame_number.get(), 1);
        assert_eq!(detail.completeness, Completeness::Complete);
        let eth = detail
            .layers
            .iter()
            .find(|layer| layer.name == "eth")
            .expect("link layer");
        assert_eq!(eth.children[0].name, "eth.dst_tree");
    }

    #[test]
    fn repeated_fields_as_objects_become_sibling_layers() {
        let document = serde_json::json!([
            {
                "frame": {"frame.number": "2"},
                "ip": [{"ip.src": "10.0.0.1"}, {"ip.src": "10.0.0.2"}]
            }
        ]);
        let detail = decode_detail(document.to_string().as_bytes(), 2).expect("decodes");
        let ips: Vec<&ProtocolLayer> = detail
            .layers
            .iter()
            .filter(|layer| layer.name == "ip")
            .collect();
        assert_eq!(ips.len(), 1, "one array becomes children of a single layer");
        assert_eq!(ips[0].children.len(), 2);
        assert_eq!(ips[0].children[1].field_value("ip.src"), Some("10.0.0.2"));
    }

    #[test]
    fn a_tree_deeper_than_the_limit_is_reported_as_partial() {
        let mut deepest = serde_json::json!({"leaf": "value"});
        for _ in 0..MAX_TREE_DEPTH + 3 {
            deepest = serde_json::json!({ "child": deepest });
        }
        let document =
            serde_json::json!([{"frame": { "frame.number": "1" }, "root": deepest}]).to_string();
        let detail = decode_detail(document.as_bytes(), 1).expect("decodes");
        assert_eq!(detail.completeness, Completeness::Partial);
        let root = detail
            .layers
            .iter()
            .find(|layer| layer.name == "root")
            .expect("root layer");
        assert!(root.depth() <= MAX_TREE_DEPTH + 1);
    }

    #[test]
    fn an_empty_document_is_not_a_found_frame() {
        let error = decode_detail(b"[]", 5).expect_err("no packet");
        assert_eq!(
            error,
            AnalysisError::CaptureNotFound("frame 5 not found in capture".into())
        );
        assert!(matches!(
            decode_detail(b"{", 1),
            Err(AnalysisError::ParseFailed(_))
        ));
    }

    #[test]
    fn a_frame_number_that_disagrees_with_the_request_is_partial() {
        let document = serde_json::json!([{"frame": {"frame.number": "9"}}]);
        let detail = decode_detail(document.to_string().as_bytes(), 4).expect("decodes");
        assert_eq!(detail.completeness, Completeness::Partial);
        assert_eq!(detail.frame_number.get(), 9);
    }

    #[test]
    fn scalars_that_are_not_strings_survive_as_text() {
        let document =
            serde_json::json!([{"frame": {"frame.number": "1", "frame.tags": [7, true]}}]);
        let detail = decode_detail(document.to_string().as_bytes(), 1).expect("decodes");
        let frame = &detail.layers[0];
        let tags: Vec<&str> = frame
            .fields
            .iter()
            .filter(|field| field.name == "frame.tags")
            .map(|field| field.value.as_str())
            .collect();
        assert_eq!(tags, ["7", "true"]);
    }
}
