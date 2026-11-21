//! Decoders turning engine output into typed records.
pub mod ek;
pub mod fields;
pub mod json_tree;

use crate::command::{FieldSpec, OutputFormat, SUMMARY_FIELDS};
use pcap_domain::PacketRecord;
use pcap_ports::AnalysisError;

/// Decodes the stdout records of a summary scan.
#[derive(Clone, Copy, Debug)]
pub enum RecordDecoder {
    /// Tab separated columns, in the order the command requested them.
    Fields { specs: &'static [FieldSpec] },
    /// One Explicit Kites JSON object per record.
    Ek,
}

impl RecordDecoder {
    /// Chooses the decoder that matches an output format.
    pub const fn for_output(format: OutputFormat) -> Self {
        match format {
            OutputFormat::Fields => Self::Fields {
                specs: SUMMARY_FIELDS,
            },
            OutputFormat::Ek | OutputFormat::Json => Self::Ek,
        }
    }

    /// Decodes one record line. `None` means the line carried no record, which is
    /// how EK announces the start of a new packet block.
    pub fn decode(
        &self,
        line: &[u8],
        sequence: u64,
    ) -> Result<Option<PacketRecord>, AnalysisError> {
        match self {
            Self::Fields { specs } => fields::decode_record(line, specs, sequence).map(Some),
            Self::Ek => ek::decode_record(line, sequence),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pcap_domain::{EndpointKind, Timestamp};

    const TAB_LINE: &str =
        "1\t1700000000.123456\t100\t60\teth:ip:tcp\t10.0.0.1\t\t\t10.0.0.2\t\t\t1234\t\t443\t\t0x00000012\t\t\n";

    #[test]
    fn fields_and_ek_agree_on_the_same_packet() {
        let decoded = |line: &[u8], decoder: RecordDecoder| {
            decoder
                .decode(line, 0)
                .expect("decodes")
                .expect("carries a record")
        };
        let from_fields = decoded(
            TAB_LINE.as_bytes(),
            RecordDecoder::Fields {
                specs: SUMMARY_FIELDS,
            },
        );
        let from_ek = decoded(
            serde_json::to_string(&serde_json::json!({"layers": ek_layers()}))
                .unwrap()
                .as_bytes(),
            RecordDecoder::Ek,
        );
        assert_eq!(from_fields.protocols, from_ek.protocols);
        assert_eq!(from_fields.source, from_ek.source);
        assert_eq!(from_fields.destination, from_ek.destination);
        assert_eq!(from_fields.number, from_ek.number);
        assert_eq!(from_fields.tcp_flags, from_ek.tcp_flags);
        assert_eq!(from_fields.timestamp, from_ek.timestamp);
        assert_eq!(from_fields.captured_length, from_ek.captured_length);
        assert_eq!(from_fields.original_length, from_ek.original_length);
    }

    fn ek_layers() -> serde_json::Value {
        serde_json::json!({
            "frame_frame_number": ["1"],
            "frame_frame_time_epoch": ["1700000000.123456"],
            "frame_frame_len": ["100"],
            "frame_frame_cap_len": ["60"],
            "frame_frame_protocols": ["eth:ip:tcp"],
            "ip_ip_src": ["10.0.0.1"],
            "ip_ip_dst": ["10.0.0.2"],
            "tcp_tcp_srcport": ["1234"],
            "tcp_tcp_dstport": ["443"],
            "tcp_tcp_flags": ["0x00000012"]
        })
    }

    #[test]
    fn empty_columns_stay_absent_rather_than_zero() {
        let line = "\t\t\t\t\t\t\t\t\t\t\t\t\t\t\t\t\t\n";
        let record = RecordDecoder::Fields {
            specs: SUMMARY_FIELDS,
        }
        .decode(line.as_bytes(), 7)
        .expect("decodes")
        .expect("one record");
        assert_eq!(
            record.number.get(),
            8,
            "the sequence number is the fallback"
        );
        assert_eq!(record.timestamp, Timestamp::Unknown);
        assert_eq!(record.source.kind, EndpointKind::Unknown);
        assert_eq!(record.protocols, None);
        assert!(record.original_length.get() == 0 && record.captured_length.get() == 0);
    }

    #[test]
    fn the_decoder_follows_the_output_format() {
        assert!(matches!(
            RecordDecoder::for_output(OutputFormat::Fields),
            RecordDecoder::Fields { .. }
        ));
        assert!(matches!(
            RecordDecoder::for_output(OutputFormat::Ek),
            RecordDecoder::Ek
        ));
    }
}
