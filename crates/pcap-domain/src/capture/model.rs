//! Capture resource models. Identity is an identifier plus measured metadata;
//! a filesystem path is only an access attribute handled by the ports layer.
use crate::shared::value_objects::{ByteCount, CaptureResourceId, PacketCount, Timestamp};
use std::path::PathBuf;

/// Container file family of a capture.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum CaptureFormat {
    Pcap,
    PcapNg,
    Unknown,
}

impl CaptureFormat {
    /// Maps the four leading octets of a file onto a known container.
    pub const fn from_signature(signature: [u8; 4]) -> Self {
        match signature {
            [0x0a, 0x0d, 0x0d, 0x0a] => Self::PcapNg,
            [0xd4, 0xc3, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0xc3, 0xd4]
            | [0x4d, 0x3c, 0xb2, 0xa1]
            | [0xa1, 0xb2, 0x3c, 0x4d] => Self::Pcap,
            _ => Self::Unknown,
        }
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pcap => "pcap",
            Self::PcapNg => "pcapng",
            Self::Unknown => "unknown",
        }
    }

    pub const fn is_known(self) -> bool {
        !matches!(self, Self::Unknown)
    }
}

impl std::fmt::Display for CaptureFormat {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// An authorized capture together with what could be measured about it.
///
/// Unmeasured statistics stay `None`; they are never inferred from other fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureResource {
    pub id: CaptureResourceId,
    pub file_name: String,
    pub format: CaptureFormat,
    pub size: ByteCount,
    pub link_type: Option<String>,
    pub packet_count: Option<PacketCount>,
    pub first_timestamp: Timestamp,
    pub last_timestamp: Timestamp,
}

impl CaptureResource {
    pub fn new(
        id: CaptureResourceId,
        file_name: impl Into<String>,
        format: CaptureFormat,
        size: ByteCount,
    ) -> Self {
        Self {
            id,
            file_name: file_name.into(),
            format,
            size,
            link_type: None,
            packet_count: None,
            first_timestamp: Timestamp::Unknown,
            last_timestamp: Timestamp::Unknown,
        }
    }

    /// True when nothing about this capture could be measured.
    pub fn is_metadata_only(&self) -> bool {
        self.link_type.is_none()
            && self.packet_count.is_none()
            && !self.first_timestamp.is_known()
            && !self.last_timestamp.is_known()
    }
}

/// Location a capture is read from. A path is an access attribute, not identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CaptureSource {
    pub path: PathBuf,
}

impl CaptureSource {
    pub fn new(path: impl Into<PathBuf>) -> Self {
        Self { path: path.into() }
    }
}

/// Digest algorithm a content hash was computed with.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum HashAlgorithm {
    Sha256,
}

impl HashAlgorithm {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
        }
    }
}

/// Digest of a capture file's contents, identifying the input version and
/// grounding analysis traceability (PCAP-SD-002 §3.2).
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct ContentHash {
    pub algorithm: HashAlgorithm,
    /// Lowercase hex digest as computed by the source.
    pub hex: String,
}

impl ContentHash {
    /// Accepts only a complete lowercase SHA-256 hex digest: a truncated or
    /// malformed digest would silently break traceability.
    pub fn sha256(hex: impl Into<String>) -> Result<Self, crate::DomainError> {
        let hex = hex.into();
        let valid = hex.len() == 64
            && hex
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        if !valid {
            return Err(crate::DomainError::invalid_value("content hash", hex));
        }
        Ok(Self {
            algorithm: HashAlgorithm::Sha256,
            hex,
        })
    }
}

impl std::fmt::Display for ContentHash {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}:{}", self.algorithm.as_str(), self.hex)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::shared::value_objects::CaptureResourceId;

    #[test]
    fn known_signatures_map_to_their_container() {
        assert_eq!(
            CaptureFormat::from_signature([0x0a, 0x0d, 0x0d, 0x0a]),
            CaptureFormat::PcapNg
        );
        for signature in [
            [0xd4, 0xc3, 0xb2, 0xa1],
            [0xa1, 0xb2, 0xc3, 0xd4],
            [0x4d, 0x3c, 0xb2, 0xa1],
            [0xa1, 0xb2, 0x3c, 0x4d],
        ] {
            assert_eq!(
                CaptureFormat::from_signature(signature),
                CaptureFormat::Pcap,
                "signature {signature:?}"
            );
        }
        assert_eq!(
            CaptureFormat::from_signature(*b"Pand"),
            CaptureFormat::Unknown
        );
        assert!(!CaptureFormat::Unknown.is_known());
        assert_eq!(CaptureFormat::PcapNg.as_str(), "pcapng");
    }

    #[test]
    fn new_resources_expose_only_measured_facts() {
        let id = CaptureResourceId::new("captures/a.pcap").expect("valid id");
        let resource = CaptureResource::new(id, "a.pcap", CaptureFormat::Pcap, ByteCount(24));
        assert_eq!(resource.packet_count, None);
        assert_eq!(resource.first_timestamp, Timestamp::Unknown);
        assert!(resource.is_metadata_only());
    }

    #[test]
    fn content_hashes_admit_only_a_complete_lowercase_digest() {
        let digest = format!("{:0>64}", "a9");
        let hash = ContentHash::sha256(digest.clone()).expect("64 lowercase hex digits");
        assert_eq!(hash.to_string(), format!("sha256:{digest}"));
        assert_eq!(hash.algorithm.as_str(), "sha256");
        for broken in [
            "".to_string(),
            digest[..63].to_string(),
            format!("{digest}0"),
            digest.to_uppercase(),
            format!("{:0>64}", "z"),
        ] {
            assert!(
                ContentHash::sha256(broken.clone()).is_err(),
                "{broken:?} is not a digest"
            );
        }
    }
}
