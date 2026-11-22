//! Filesystem boundary: authorization, size guard and typed capture metadata.
//!
//! The engine is injected through port traits only, so this crate never depends
//! on a concrete parser adapter and never exposes engine types upward.
use futures::StreamExt;
use pcap_domain::{
    ByteCount, CaptureFormat, CaptureSource, ContentHash, HashAlgorithm, PacketDetail, PacketRecord,
};
use pcap_ports::{
    AnalysisError, AnalysisErrorKind, CaptureInfo, CaptureInfoPort, CaptureMetadata,
    CaptureMetadataReader, PacketAnalyzer, PacketDetailAnalyzer, PacketObservationAnalyzer,
    PacketStreamQuery,
};
use std::{
    io::{Read, Seek},
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio_util::sync::CancellationToken;

mod sha256;

/// Cap accepted when the deployment does not configure one. A capture larger
/// than this is refused rather than partially read.
pub const DEFAULT_MAX_CAPTURE_FILE_BYTES: u64 = 10 * 1024 * 1024 * 1024;

/// Engine capabilities required behind the authorization boundary.
///
/// `PacketObservationAnalyzer` joins the trio (PCAP-PLAN-001 §4-A1.11): every
/// engine that answers the record, detail and capture-info ports must also
/// answer the observation port, so flow/session/statistics output can grow
/// behaviour facts and capture-quality sections without a second boundary.
pub trait AnalysisEngine:
    PacketObservationAnalyzer + PacketAnalyzer + PacketDetailAnalyzer + CaptureInfoPort
{
}
impl<T: PacketObservationAnalyzer + PacketAnalyzer + PacketDetailAnalyzer + CaptureInfoPort>
    AnalysisEngine for T
{
}

/// One authorized directory together with the file size it tolerates.
#[derive(Clone, Debug)]
pub struct CaptureRoot {
    root: PathBuf,
    max_file_bytes: u64,
    /// Whether a capture may arrive through a symbolic link (PCAP-SD-013
    /// section 5.4's default refusal): a replacement under the link cannot
    /// swap the file that ends up read.
    allow_symlinks: bool,
}

/// Every directory the server is allowed to read captures from.
#[derive(Clone, Debug)]
pub struct CaptureRoots {
    roots: Vec<CaptureRoot>,
    /// The external grant ([security].allow_external_paths, PCAP-SD-013
    /// section 5.1): false keeps the allow-list absolute; true authorizes a
    /// named absolute file outside every root, still under the same link
    /// policy and the size bound the roots state.
    allow_external: bool,
    allow_symlinks: bool,
    max_file_bytes: u64,
}

impl CaptureRoots {
    pub fn new(paths: impl IntoIterator<Item = PathBuf>) -> Result<Self, AnalysisError> {
        Self::with_max_file_bytes(paths, DEFAULT_MAX_CAPTURE_FILE_BYTES)
    }

    pub fn with_max_file_bytes(
        paths: impl IntoIterator<Item = PathBuf>,
        max_file_bytes: u64,
    ) -> Result<Self, AnalysisError> {
        let roots = paths
            .into_iter()
            .map(|path| CaptureRoot::with_max_file_bytes(path, max_file_bytes))
            .collect::<Result<Vec<_>, _>>()?;
        if roots.is_empty() {
            return Err(AnalysisError::InvalidArgument(
                "at least one capture root is required".into(),
            ));
        }
        Ok(Self {
            roots,
            allow_external: false,
            allow_symlinks: false,
            max_file_bytes,
        })
    }

    /// States the symbolic-link policy every root enforces (PCAP-SD-013
    /// section 5.4's default refusal).
    pub fn with_symlinks(mut self, allow: bool) -> Self {
        self.allow_symlinks = allow;
        self.roots = self
            .roots
            .into_iter()
            .map(|root| root.with_symlinks(allow))
            .collect();
        self
    }

    /// States the external-path policy (PCAP-SD-013 section 5.1's
    /// allow_external_paths): refused unless the deployment grants it.
    pub fn with_external_paths(mut self, allow: bool) -> Self {
        self.allow_external = allow;
        self
    }

    /// Resolves a requested source inside one of the authorized roots.
    pub fn authorize(&self, source: &CaptureSource) -> Result<PathBuf, AnalysisError> {
        let mut refusal: Option<(AnalysisError, u8)> = None;
        for root in &self.roots {
            match root.authorize(source) {
                Ok(path) => return Ok(path),
                Err(error) => {
                    // Several roots can each explain the failure differently; keep
                    // the most specific one so the caller sees the real reason.
                    let rank = match error.kind() {
                        AnalysisErrorKind::ResourceLimit => 3,
                        AnalysisErrorKind::AccessDenied => 2,
                        AnalysisErrorKind::CaptureNotFound => 1,
                        _ => 0,
                    };
                    if refusal.as_ref().is_none_or(|(_, best)| rank > *best) {
                        refusal = Some((error, rank));
                    }
                }
            }
        }
        // The deployment may trade the allow-list for an explicit external
        // grant (section 5.1's allow_external_paths): a named absolute file is
        // then authorized outside every root, under the same link policy and
        // the size bound the roots state. Any other miss stays refused.
        if self.allow_external && source.path.is_absolute() {
            return self.authorize_external(source);
        }
        refusal.map_or_else(
            || {
                Err(AnalysisError::AccessDenied(
                    "capture path is unavailable or outside authorized roots".into(),
                ))
            },
            |(error, _)| Err(error),
        )
    }

    /// Authorizes one named absolute file outside every root under the
    /// external grant: the same link refusal, existence and size checks as an
    /// in-root path, so a grant widens where a capture may come from, never
    /// how it is checked.
    fn authorize_external(&self, source: &CaptureSource) -> Result<PathBuf, AnalysisError> {
        refuse_link(self.allow_symlinks, &source.path, &source.path)?;
        let path = std::fs::canonicalize(&source.path).map_err(|e| {
            AnalysisError::CaptureNotFound(format!("capture file is unavailable: {e}"))
        })?;
        if !path.is_file() {
            return Err(AnalysisError::AccessDenied(
                "capture path is outside the authorized root or is not a file".into(),
            ));
        }
        let meta = std::fs::metadata(&path)
            .map_err(|_| AnalysisError::CaptureNotFound("capture metadata unavailable".into()))?;
        if self.max_file_bytes > 0 && meta.len() > self.max_file_bytes {
            tracing::warn!(
                capture_id = %source.path.display(),
                file_bytes = meta.len(),
                limit_bytes = self.max_file_bytes,
                reason = "file_too_large",
                "capture.access.denied"
            );
            return Err(AnalysisError::ResourceLimit(format!(
                "capture file of {} bytes exceeds the authorized limit of {} bytes",
                meta.len(),
                self.max_file_bytes
            )));
        }
        Ok(path)
    }

    pub fn roots(&self) -> impl Iterator<Item = &Path> {
        self.roots.iter().map(|root| root.root.as_path())
    }
}

impl CaptureRoot {
    pub fn new(root: impl Into<PathBuf>) -> Result<Self, AnalysisError> {
        Self::with_max_file_bytes(root, DEFAULT_MAX_CAPTURE_FILE_BYTES)
    }

    pub fn with_max_file_bytes(
        root: impl Into<PathBuf>,
        max_file_bytes: u64,
    ) -> Result<Self, AnalysisError> {
        let root = std::fs::canonicalize(root.into())
            .map_err(|e| AnalysisError::InvalidArgument(format!("invalid capture root: {e}")))?;
        if !root.is_dir() {
            return Err(AnalysisError::InvalidArgument(
                "capture root is not a directory".into(),
            ));
        }
        Ok(Self {
            root,
            max_file_bytes,
            allow_symlinks: false,
        })
    }

    /// States whether a capture may arrive through a symbolic link
    /// (PCAP-SD-013 section 5.4's default refusal).
    pub fn with_symlinks(mut self, allow: bool) -> Self {
        self.allow_symlinks = allow;
        self
    }

    /// Canonicalizes the candidate and proves it stays inside this root.
    pub fn authorize(&self, source: &CaptureSource) -> Result<PathBuf, AnalysisError> {
        let candidate = if source.path.is_absolute() {
            source.path.clone()
        } else {
            self.root.join(&source.path)
        };
        // Section 5.4's default refusal: a linked path is turned away before
        // it resolves, so what is read is the file that was named. Only the
        // named path is inspected — the root itself was canonicalized at
        // construction, so macOS's temporary-directory link never trips it.
        refuse_link(self.allow_symlinks, &source.path, &candidate)?;
        let path = std::fs::canonicalize(candidate).map_err(|e| {
            AnalysisError::CaptureNotFound(format!("capture file is unavailable: {e}"))
        })?;
        if !path.starts_with(&self.root) || !path.is_file() {
            // The requested identifier is logged, never the resolved path: an
            // escape attempt is audit information, a real location is not.
            tracing::warn!(
                capture_id = %source.path.display(),
                reason = "outside_authorized_root",
                "capture.access.denied"
            );
            return Err(AnalysisError::AccessDenied(
                "capture path is outside the authorized root or is not a file".into(),
            ));
        }
        self.check_size(&path)?;
        Ok(path)
    }

    /// Rejects captures above the authorized size before the engine is started.
    fn check_size(&self, path: &Path) -> Result<ByteCount, AnalysisError> {
        let meta = std::fs::metadata(path)
            .map_err(|_| AnalysisError::CaptureNotFound("capture metadata unavailable".into()))?;
        let size = ByteCount(meta.len());
        if self.max_file_bytes > 0 && size.get() > self.max_file_bytes {
            tracing::warn!(
                capture_id = %path.file_name().and_then(|name| name.to_str()).unwrap_or("capture"),
                file_bytes = size.get(),
                limit_bytes = self.max_file_bytes,
                reason = "file_too_large",
                "capture.access.denied"
            );
            return Err(AnalysisError::ResourceLimit(format!(
                "capture file of {} bytes exceeds the authorized limit of {} bytes",
                size.get(),
                self.max_file_bytes
            )));
        }
        Ok(size)
    }

    pub fn path(&self) -> &Path {
        &self.root
    }
}

/// Section 5.4's default refusal: a linked named path is turned away before it
/// resolves, so what is read is the file that was named.
fn refuse_link(
    allow_symlinks: bool,
    capture_id: &Path,
    candidate: &Path,
) -> Result<(), AnalysisError> {
    if !allow_symlinks
        && std::fs::symlink_metadata(candidate)
            .map(|meta| meta.file_type().is_symlink())
            .unwrap_or(false)
    {
        // The requested identifier is logged, never the resolved path.
        tracing::warn!(
            capture_id = %capture_id.display(),
            reason = "symbolic_link_refused",
            "capture.access.denied"
        );
        return Err(AnalysisError::AccessDenied(
            "capture path arrives through a symbolic link, which the security policy refuses"
                .into(),
        ));
    }
    Ok(())
}

pub fn capture_root_from(path: &Path) -> Result<CaptureRoot, AnalysisError> {
    CaptureRoot::new(path)
}

/// Reads the container signature and reports measured facts, nothing else.
fn inspect_metadata(path: &Path, size: ByteCount) -> Result<CaptureMetadata, AnalysisError> {
    let file_name = path
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("capture")
        .to_owned();
    let mut file = std::fs::File::open(path)
        .map_err(|_| AnalysisError::AccessDenied("capture file cannot be opened".into()))?;
    let mut signature = [0u8; 4];
    let read = file
        .read(&mut signature)
        .map_err(|_| AnalysisError::UnsupportedFormat("capture header is unreadable".into()))?;
    if read < signature.len() {
        return Err(AnalysisError::UnsupportedFormat(
            "capture file header is incomplete".into(),
        ));
    }
    let format = CaptureFormat::from_signature(signature);
    if !format.is_known() {
        return Err(AnalysisError::UnsupportedFormat(
            "unsupported capture file signature".into(),
        ));
    }
    // A content digest lets a later run prove it read the same bytes, so an
    // observation can be re-verified against the exact sample it came from
    // (PCAP-SD-002 §3.2). Only a known container is hashed: a refused file
    // never costs a full pass.
    let content_hash = ContentHash {
        algorithm: HashAlgorithm::Sha256,
        hex: digest_content(&mut file)?,
    };
    Ok(CaptureMetadata {
        file_name,
        file_size: size,
        format,
        content_hash: Some(content_hash),
    })
}

/// Streams the whole file through SHA-256 in bounded memory: one fixed chunk
/// is in flight regardless of how large the capture is.
fn digest_content(file: &mut std::fs::File) -> Result<String, AnalysisError> {
    const CHUNK_BYTES: usize = 64 * 1024;
    file.rewind()
        .map_err(|_| AnalysisError::Internal("capture content is unreadable".into()))?;
    let mut hasher = sha256::Sha256::new();
    let mut chunk = vec![0u8; CHUNK_BYTES];
    loop {
        let read = file
            .read(&mut chunk)
            .map_err(|_| AnalysisError::Internal("capture content is unreadable".into()))?;
        if read == 0 {
            return Ok(hasher.finalize());
        }
        hasher.update(&chunk[..read]);
    }
}

impl CaptureMetadataReader for CaptureRoot {
    fn inspect(&self, capture_path: &str) -> Result<CaptureMetadata, AnalysisError> {
        let path = self.authorize(&CaptureSource::new(capture_path))?;
        inspect_metadata(&path, self.check_size(&path)?)
    }
}

impl CaptureMetadataReader for CaptureRoots {
    fn inspect(&self, capture_path: &str) -> Result<CaptureMetadata, AnalysisError> {
        let source = CaptureSource::new(capture_path);
        let path = self.authorize(&source)?;
        let size = {
            let meta = std::fs::metadata(&path).map_err(|_| {
                AnalysisError::CaptureNotFound("capture metadata unavailable".into())
            })?;
            ByteCount(meta.len())
        };
        inspect_metadata(&path, size)
    }
}

/// Enforces the configured capture roots and the authorized file size before the
/// engine sees a path, then delegates every port through injected traits.
pub struct AuthorizedAnalyzer<E: AnalysisEngine> {
    roots: CaptureRoots,
    inner: Arc<E>,
}

impl<E: AnalysisEngine> AuthorizedAnalyzer<E> {
    pub fn new(roots: CaptureRoots, inner: Arc<E>) -> Self {
        Self { roots, inner }
    }

    fn authorized(&self, query: &PacketStreamQuery) -> Result<PacketStreamQuery, AnalysisError> {
        let path = self.roots.authorize(&query.source)?;
        Ok(PacketStreamQuery {
            source: CaptureSource::new(path),
            record_limit: query.record_limit,
            filter: query.filter.clone(),
        })
    }
}

impl<E: AnalysisEngine> PacketObservationAnalyzer for AuthorizedAnalyzer<E> {
    fn observe_stream(
        &self,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> futures::stream::BoxStream<'_, Result<pcap_ports::ObservationEvent, AnalysisError>> {
        match self.authorized(&query) {
            // Same authorization rule as `summarize_stream`: the path is
            // rewritten before the engine sees it and a refusal becomes the
            // stream's only item so no engine process starts.
            Ok(authorized) => self.inner.observe_stream(authorized, cancel),
            Err(error) => futures::stream::once(async move { Err(error) }).boxed(),
        }
    }
}

impl<E: AnalysisEngine> PacketAnalyzer for AuthorizedAnalyzer<E> {
    fn summarize_stream(
        &self,
        query: PacketStreamQuery,
        cancel: CancellationToken,
    ) -> futures::stream::BoxStream<'_, Result<PacketRecord, AnalysisError>> {
        match self.authorized(&query) {
            Ok(authorized) => self.inner.summarize_stream(authorized, cancel),
            // The refusal is the stream's only item: no engine process starts.
            Err(error) => futures::stream::once(async move { Err(error) }).boxed(),
        }
    }
}

#[async_trait::async_trait]
impl<E: AnalysisEngine> PacketDetailAnalyzer for AuthorizedAnalyzer<E> {
    async fn detail(
        &self,
        source: &CaptureSource,
        frame_number: u64,
        cancel: CancellationToken,
    ) -> Result<PacketDetail, AnalysisError> {
        let path = self.roots.authorize(source)?;
        self.inner
            .detail(&CaptureSource::new(path), frame_number, cancel)
            .await
    }
}

#[async_trait::async_trait]
impl<E: AnalysisEngine> CaptureInfoPort for AuthorizedAnalyzer<E> {
    async fn capture_info(
        &self,
        source: &CaptureSource,
        cancel: CancellationToken,
    ) -> Result<CaptureInfo, AnalysisError> {
        let path = self.roots.authorize(source)?;
        self.inner
            .capture_info(&CaptureSource::new(path), cancel)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::stream;
    use pcap_domain::{
        Completeness, DissectionStatus, Endpoint, PacketCount, PacketNumber, Timestamp,
    };

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("r-tshark-fs-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("create temporary directory");
        dir
    }

    fn write_capture(dir: &Path, name: &str, signature: [u8; 4], body: &[u8]) -> PathBuf {
        let path = dir.join(name);
        let mut bytes = signature.to_vec();
        bytes.extend_from_slice(body);
        std::fs::write(&path, bytes).expect("write capture");
        path
    }

    const PCAP: [u8; 4] = [0xd4, 0xc3, 0xb2, 0xa1];
    const PCAPNG: [u8; 4] = [0x0a, 0x0d, 0x0d, 0x0a];

    /// Records the sources it was asked to read, so tests can prove the
    /// authorization rewrote the path.
    #[derive(Clone, Default)]
    struct RecordingEngine {
        seen: Arc<std::sync::Mutex<Vec<PathBuf>>>,
    }

    impl RecordingEngine {
        fn record(&self, path: &Path) {
            self.seen.lock().expect("lock").push(path.to_path_buf());
        }
    }

    fn sample_record() -> PacketRecord {
        PacketRecord {
            number: PacketNumber::new(1).expect("valid frame"),
            timestamp: Timestamp::Unknown,
            source: Endpoint::network("10.0.0.1", Some(80)),
            destination: Endpoint::network("10.0.0.2", Some(8080)),
            protocols: Some("frame:eth:ip:tcp".into()),
            captured_length: ByteCount(66),
            original_length: ByteCount(66),
            tcp_flags: Some(0x18),
            retransmission: false,
            out_of_order: false,
            dissection: DissectionStatus::Dissected,
            info: Some("GET / HTTP/1.1".into()),
        }
    }

    impl PacketObservationAnalyzer for RecordingEngine {
        fn observe_stream(
            &self,
            query: PacketStreamQuery,
            _cancel: CancellationToken,
        ) -> futures::stream::BoxStream<'_, Result<pcap_ports::ObservationEvent, AnalysisError>>
        {
            self.record(&query.source.path);
            // The fixture never yields a real observation: the authorization
            // rewiring is what the surrounding tests measure. An empty stream
            // is the smallest behaviour that respects the contract.
            futures::stream::empty().boxed()
        }
    }

    impl PacketAnalyzer for RecordingEngine {
        fn summarize_stream(
            &self,
            query: PacketStreamQuery,
            _cancel: CancellationToken,
        ) -> futures::stream::BoxStream<'_, Result<PacketRecord, AnalysisError>> {
            self.record(&query.source.path);
            stream::iter(vec![Ok(sample_record())]).boxed()
        }
    }

    #[async_trait::async_trait]
    impl PacketDetailAnalyzer for RecordingEngine {
        async fn detail(
            &self,
            source: &CaptureSource,
            frame_number: u64,
            _cancel: CancellationToken,
        ) -> Result<PacketDetail, AnalysisError> {
            self.record(&source.path);
            Ok(PacketDetail {
                frame_number: PacketNumber::new(frame_number).expect("valid frame"),
                layers: Vec::new(),
                completeness: Completeness::Complete,
            })
        }
    }

    #[async_trait::async_trait]
    impl CaptureInfoPort for RecordingEngine {
        async fn capture_info(
            &self,
            source: &CaptureSource,
            _cancel: CancellationToken,
        ) -> Result<CaptureInfo, AnalysisError> {
            self.record(&source.path);
            Ok(CaptureInfo {
                packet_count: Some(PacketCount(7)),
                first_timestamp: Timestamp::Unknown,
                last_timestamp: Timestamp::Unknown,
                completeness: Completeness::Complete,
            })
        }
    }

    fn fixture(tag: &str, max_file_bytes: u64) -> (PathBuf, CaptureRoots) {
        let dir = temp_dir(tag);
        write_capture(&dir, "ok.pcap", PCAP, &[0; 64]);
        let roots = CaptureRoots::with_max_file_bytes(vec![dir.clone()], max_file_bytes)
            .expect("authorized roots");
        (dir, roots)
    }

    #[test]
    fn relative_sources_resolve_inside_the_root() {
        let (dir, roots) = fixture("resolve", 0);
        let path = roots
            .authorize(&CaptureSource::new("ok.pcap"))
            .expect("authorized");
        // Roots are canonicalized, so macOS temporary directories resolve their symlink.
        assert_eq!(path, dir.canonicalize().expect("root").join("ok.pcap"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn a_symbolic_link_inside_the_root_is_refused_by_default() {
        let dir = temp_dir("symlink-default");
        write_capture(&dir, "real.pcap", PCAP, &[0; 64]);
        std::os::unix::fs::symlink(dir.join("real.pcap"), dir.join("linked.pcap"))
            .expect("create the link");
        let roots =
            CaptureRoots::with_max_file_bytes(vec![dir.clone()], 0).expect("authorized roots");
        let error = roots
            .authorize(&CaptureSource::new("linked.pcap"))
            .expect_err("the linked path is refused by default");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::AccessDenied);
        assert!(error.to_string().contains("symbolic link"));
        roots
            .authorize(&CaptureSource::new("real.pcap"))
            .expect("the named file is no link");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[cfg(unix)]
    #[test]
    fn an_allowed_symlink_resolves_inside_the_root() {
        let dir = temp_dir("symlink-allowed");
        write_capture(&dir, "real.pcap", PCAP, &[0; 64]);
        std::os::unix::fs::symlink(dir.join("real.pcap"), dir.join("linked.pcap"))
            .expect("create the link");
        let roots = CaptureRoots::with_max_file_bytes(vec![dir.clone()], 0)
            .expect("authorized roots")
            .with_symlinks(true);
        let path = roots
            .authorize(&CaptureSource::new("linked.pcap"))
            .expect("the deployment allowed links");
        assert_eq!(path, dir.canonicalize().expect("root").join("real.pcap"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_external_path_is_refused_unless_the_deployment_grants_it() {
        let (dir, roots) = fixture("external-refused", 0);
        let outside = temp_dir("external-outside");
        write_capture(&outside, "secret.pcap", PCAP, &[0; 8]);
        let external = outside.join("secret.pcap");
        let error = roots
            .authorize(&CaptureSource::new(external.display().to_string()))
            .expect_err("an external path is refused by default");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::AccessDenied);
        // The grant ([security].allow_external_paths) widens where a capture
        // may come from, never how it is checked.
        let granted = CaptureRoots::with_max_file_bytes(vec![dir.clone()], 1024)
            .expect("authorized roots")
            .with_external_paths(true);
        let path = granted
            .authorize(&CaptureSource::new(external.display().to_string()))
            .expect("the deployment grants external paths");
        assert_eq!(path, external.canonicalize().expect("resolve the file"));
        let big = write_capture(&outside, "big.pcap", PCAP, &[0; 2048]);
        let error = granted
            .authorize(&CaptureSource::new(big.display().to_string()))
            .expect_err("an external file still answers to the size bound");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::ResourceLimit);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn traversal_outside_the_root_is_denied() {
        let (dir, roots) = fixture("traversal", 0);
        let outside = temp_dir("traversal-outside");
        write_capture(&outside, "secret.pcap", PCAP, &[0; 8]);
        let error = roots
            .authorize(&CaptureSource::new(format!(
                "../{}/secret.pcap",
                outside
                    .file_name()
                    .and_then(|name| name.to_str())
                    .expect("utf-8 directory name")
            )))
            .expect_err("escaping the root must fail");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::AccessDenied);
        let _ = std::fs::remove_dir_all(&dir);
        let _ = std::fs::remove_dir_all(&outside);
    }

    #[test]
    fn absolute_paths_outside_the_root_are_denied() {
        let (dir, roots) = fixture("absolute", 0);
        let error = roots
            .authorize(&CaptureSource::new("/etc/hosts"))
            .expect_err("the system directory is not authorized");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::AccessDenied);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn missing_files_are_reported_as_not_found() {
        let (dir, roots) = fixture("missing", 0);
        let error = roots
            .authorize(&CaptureSource::new("absent.pcap"))
            .expect_err("an absent capture is not readable");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::CaptureNotFound);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn oversized_captures_are_refused_before_the_engine_runs() {
        let (dir, roots) = fixture("oversized", 32);
        let error = roots
            .authorize(&CaptureSource::new("ok.pcap"))
            .expect_err("72 bytes exceed a 32 byte budget");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::ResourceLimit);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn metadata_reports_typed_format_and_size() {
        let (dir, _roots) = fixture("metadata", 0);
        write_capture(&dir, "next.pcapng", PCAPNG, &[0; 16]);
        let reader = CaptureRoots::new(vec![dir.clone()]).expect("roots");
        let meta = reader.inspect("ok.pcap").expect("metadata");
        assert_eq!(meta.file_name, "ok.pcap");
        assert_eq!(meta.format, CaptureFormat::Pcap);
        assert_eq!(meta.file_size, ByteCount(68));
        // The fixture bytes are signature plus 64 zero bytes; the digest below
        // comes from an independent SHA-256 implementation, not from this crate.
        let hash = meta.content_hash.clone().expect("content hash");
        assert_eq!(hash.algorithm, HashAlgorithm::Sha256);
        assert_eq!(
            hash.hex,
            "05c76ebec516c3d0c1c0f9b09c68cf9e70d8cf7d6a958eee66202a245e558c57"
        );
        let ng = reader.inspect("next.pcapng").expect("pcapng metadata");
        assert_eq!(ng.format, CaptureFormat::PcapNg);
        assert!(ng.content_hash.is_some());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn content_digest_identifies_the_exact_bytes() {
        let (dir, roots) = fixture("digest", 0);
        let before = roots
            .inspect("ok.pcap")
            .expect("metadata")
            .content_hash
            .expect("hash");
        // Writing the same bytes through a different name must not look like a
        // different capture.
        write_capture(&dir, "copy.pcap", PCAP, &[0; 64]);
        let copy = roots
            .inspect("copy.pcap")
            .expect("metadata")
            .content_hash
            .expect("hash");
        assert_eq!(copy, before);
        // One changed byte is a different input, even at the same size.
        let mut mutated = vec![0u8; 64];
        mutated[63] = 1;
        write_capture(&dir, "ok.pcap", PCAP, &mutated);
        let changed = roots
            .inspect("ok.pcap")
            .expect("metadata")
            .content_hash
            .expect("hash");
        assert_ne!(changed.hex, before.hex);
        assert_eq!(
            changed.hex,
            "79b8e85391a163dd576023530818c94cbb4b6174d310496b9a210b85125af0ed"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unknown_signatures_are_unsupported_formats() {
        let (dir, roots) = fixture("format", 0);
        write_capture(&dir, "mystery.pcap", *b"NOTE", &[0; 8]);
        let error = roots
            .inspect("mystery.pcap")
            .expect_err("an unknown container is refused");
        assert_eq!(
            error.kind(),
            pcap_ports::AnalysisErrorKind::UnsupportedFormat
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A file larger than the internal chunk exercises the streaming path.
    #[test]
    fn large_captures_are_hashed_block_by_block() {
        let (dir, roots) = fixture("large", 0);
        let body: Vec<u8> = (0..200_000u32).map(|index| (index % 251) as u8).collect();
        write_capture(&dir, "big.pcap", PCAP, &body);
        let mut reference = sha256::Sha256::new();
        reference.update(&PCAP);
        reference.update(&body);
        let hash = roots
            .inspect("big.pcap")
            .expect("metadata")
            .content_hash
            .expect("hash");
        assert_eq!(hash.hex, reference.finalize());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn authorization_rewrites_the_source_handed_to_the_engine() {
        let (dir, roots) = fixture("delegate", 0);
        let engine = Arc::new(RecordingEngine::default());
        let analyzer = AuthorizedAnalyzer::new(roots, engine.clone());
        let query =
            PacketStreamQuery::new(CaptureSource::new("ok.pcap")).with_record_limit(Some(5));
        let records =
            pcap_ports::collect_records(analyzer.summarize_stream(query, CancellationToken::new()))
                .await
                .expect("authorized stream");
        assert_eq!(records.len(), 1);
        assert_eq!(
            engine.seen.lock().expect("lock")[0],
            dir.canonicalize().expect("root").join("ok.pcap")
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn a_denied_summary_stream_yields_one_error_and_starts_nothing() {
        let (dir, roots) = fixture("deny-stream", 0);
        let engine = Arc::new(RecordingEngine::default());
        let analyzer = AuthorizedAnalyzer::new(roots, engine.clone());
        let stream = analyzer.summarize_stream(
            PacketStreamQuery::new(CaptureSource::new("elsewhere.pcap")),
            CancellationToken::new(),
        );
        let items = stream.collect::<Vec<_>>().await;
        assert_eq!(items.len(), 1, "the refusal is the only item");
        assert_eq!(
            items[0].as_ref().expect_err("denied").kind(),
            pcap_ports::AnalysisErrorKind::CaptureNotFound
        );
        assert!(engine.seen.lock().expect("lock").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn detail_and_capture_info_delegate_after_authorization() {
        let (dir, roots) = fixture("delegate-ports", 0);
        let engine = Arc::new(RecordingEngine::default());
        let analyzer = AuthorizedAnalyzer::new(roots, engine.clone());
        let source = CaptureSource::new("ok.pcap");
        let detail = analyzer
            .detail(&source, 3, CancellationToken::new())
            .await
            .expect("detail");
        assert_eq!(detail.frame_number.get(), 3);
        let info = analyzer
            .capture_info(&source, CancellationToken::new())
            .await
            .expect("info");
        assert_eq!(info.packet_count, Some(PacketCount(7)));
        assert_eq!(engine.seen.lock().expect("lock").len(), 2);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test]
    async fn unauthorized_detail_and_info_never_reach_the_engine() {
        let (dir, roots) = fixture("deny-ports", 0);
        let engine = Arc::new(RecordingEngine::default());
        let analyzer = AuthorizedAnalyzer::new(roots, engine.clone());
        let source = CaptureSource::new("/etc/hosts");
        assert_eq!(
            analyzer
                .detail(&source, 1, CancellationToken::new())
                .await
                .expect_err("denied")
                .kind(),
            pcap_ports::AnalysisErrorKind::AccessDenied
        );
        assert_eq!(
            analyzer
                .capture_info(&source, CancellationToken::new())
                .await
                .expect_err("denied")
                .kind(),
            pcap_ports::AnalysisErrorKind::AccessDenied
        );
        assert!(engine.seen.lock().expect("lock").is_empty());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_empty_root_set_is_an_invalid_configuration() {
        let error = CaptureRoots::new(Vec::new()).expect_err("no roots");
        assert_eq!(error.kind(), pcap_ports::AnalysisErrorKind::InvalidArgument);
    }
}
