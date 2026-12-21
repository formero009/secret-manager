//! Offline encrypted S3-compatible object store sync backend with native AWS
//! Signature Version 4 (SigV4) request signing.
//!
//! Supports AWS S3, Alibaba Cloud OSS (S3-compatible endpoint), Cloudflare R2,
//! MinIO, and other SigV4-compatible stores in both path-style (`path_style = true`)
//! and virtual-hosted style (`path_style = false`).
//!
//! Security invariants:
//! - Credentials are held in [`Zeroizing`] containers and redacted in `Debug`.
//! - Neither `secret_access_key`, `session_token`, `Authorization` headers, nor
//!   `cluster_key` are ever logged or included in error messages.
//! - HTTP redirects are disabled to prevent credential/signature leakage.
//! - Every remote `.smsync` object is bounded by [`MAX_SYNC_BUNDLE_BYTES`] and
//!   authenticated via [`sm_core::open_sync_bundle`] before any local vault mutation.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::{Client, Method, StatusCode};
use serde::{Deserialize, Serialize};
use url::{Host, Url};
use zeroize::Zeroizing;

use sm_core::{
    export_sync_bundle, merge_sync_bundle, open_sync_bundle, seal_sync_bundle, validate_machine_id,
    LocalMachineIdentity, S3SyncConfig, SmPaths, SyncMergeSummary, MAX_SYNC_BUNDLE_BYTES,
};

use crate::sync_git::{
    accumulate_merge_summary, compute_retired_machine_ids, SYNC_BUNDLES_DIR, SYNC_BUNDLE_EXT,
};
pub use crate::sync_git::{SyncStoreError, SyncStoreResult};

/// Default AWS region used when [`S3SyncConfig::region`] is omitted.
pub const DEFAULT_S3_REGION: &str = "us-east-1";

/// SigV4 service name for S3-compatible object storage.
pub const S3_SIGV4_SERVICE: &str = "s3";

/// Default timeout for S3 HTTP requests.
pub const DEFAULT_S3_TIMEOUT_MS: u64 = 60_000;

/// Maximum `ListObjectsV2` pagination iterations to guard against broken servers.
const MAX_LIST_PAGES: usize = 1_000;

/// Maximum error body preview captured for diagnostics (never includes secrets).
const MAX_ERROR_BODY_PREVIEW: usize = 256;

/// S3-compatible object store access credentials (redacted in `Debug`, zeroized on drop).
#[derive(Clone)]
pub struct S3Credentials {
    pub access_key_id: Zeroizing<String>,
    pub secret_access_key: Zeroizing<String>,
    pub session_token: Option<Zeroizing<String>>,
}

impl S3Credentials {
    pub fn new(access_key_id: impl Into<String>, secret_access_key: impl Into<String>) -> Self {
        Self {
            access_key_id: Zeroizing::new(access_key_id.into()),
            secret_access_key: Zeroizing::new(secret_access_key.into()),
            session_token: None,
        }
    }

    pub fn with_session_token(mut self, session_token: impl Into<String>) -> Self {
        self.session_token = Some(Zeroizing::new(session_token.into()));
        self
    }

    fn validate(&self) -> SyncStoreResult<()> {
        if self.access_key_id.trim().is_empty() {
            return Err(SyncStoreError::InvalidConfig(
                "s3 access_key_id must not be empty".into(),
            ));
        }
        if self.secret_access_key.trim().is_empty() {
            return Err(SyncStoreError::InvalidConfig(
                "s3 secret_access_key must not be empty".into(),
            ));
        }
        if self.access_key_id.contains('\r')
            || self.access_key_id.contains('\n')
            || self.secret_access_key.contains('\r')
            || self.secret_access_key.contains('\n')
        {
            return Err(SyncStoreError::InvalidConfig(
                "s3 credentials must not contain CR/LF".into(),
            ));
        }
        if let Some(ref tok) = self.session_token {
            if tok.contains('\r') || tok.contains('\n') {
                return Err(SyncStoreError::InvalidConfig(
                    "s3 session_token must not contain CR/LF".into(),
                ));
            }
        }
        Ok(())
    }
}

impl fmt::Debug for S3Credentials {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("S3Credentials")
            .field("access_key_id", &"[REDACTED]")
            .field("secret_access_key", &"[REDACTED]")
            .field(
                "session_token",
                &self.session_token.as_ref().map(|_| "[REDACTED]"),
            )
            .finish()
    }
}

/// Result summary of a [`sync_via_s3`] run.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct S3SyncReport {
    pub local_machine_id: String,
    pub bucket: String,
    pub prefix: String,
    /// Peer machine IDs whose encrypted bundles were downloaded, verified, and merged.
    pub pulled_peers: Vec<String>,
    /// Per-peer merge summaries keyed by peer `machine_id`.
    pub merge_summaries: BTreeMap<String, SyncMergeSummary>,
    /// Aggregated merge totals across all merged bundles.
    pub total_merge: SyncMergeSummary,
    /// Whether the local sealed bundle was uploaded to S3.
    pub pushed: bool,
    /// Full object key written for the local machine bundle.
    pub uploaded_key: String,
    /// Size in bytes of the uploaded sealed bundle.
    pub bytes_uploaded: usize,
    /// Retired peer machine IDs whose stale remote `.smsync` bundles were deleted.
    #[serde(default)]
    pub pruned_bundles: Vec<String>,
}

/// Signed S3 HTTP request produced by the SigV4 signer.
#[derive(Clone)]
pub struct SigV4SignedRequest {
    pub method: String,
    pub url: String,
    pub host: String,
    pub canonical_uri: String,
    pub canonical_query: String,
    pub canonical_request: String,
    pub string_to_sign: String,
    pub signed_headers: String,
    pub payload_sha256: String,
    pub amz_date: String,
    pub authorization: Zeroizing<String>,
    /// HTTP headers to transmit (excluding `Host`, which the HTTP client sets from `url`).
    pub headers: Vec<(String, Zeroizing<String>)>,
}

impl fmt::Debug for SigV4SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SigV4SignedRequest")
            .field("method", &self.method)
            .field("url", &self.url)
            .field("host", &self.host)
            .field("canonical_uri", &self.canonical_uri)
            .field("canonical_query", &self.canonical_query)
            .field("signed_headers", &self.signed_headers)
            .field("payload_sha256", &self.payload_sha256)
            .field("amz_date", &self.amz_date)
            .field("authorization", &"[REDACTED]")
            .finish()
    }
}

/// Normalize an optional S3 key prefix into `""` or `"foo/bar/"`.
pub fn normalize_s3_prefix(prefix: Option<&str>) -> String {
    let trimmed = prefix.unwrap_or("").trim().trim_matches('/');
    if trimmed.is_empty() {
        String::new()
    } else {
        format!("{trimmed}/")
    }
}

/// Synchronize the local vault with an S3-compatible object store using SigV4.
///
/// Workflow:
/// 1. `ListObjectsV2` under `<normalized_prefix>bundles/` (following `ContinuationToken` pages);
/// 2. Download all `<prefix>bundles/<peer_id>.smsync` objects (strictly capped at [`MAX_SYNC_BUNDLE_BYTES`]);
/// 3. Authenticate every bundle via [`open_sync_bundle`] before mutating local state, then apply
///    [`merge_sync_bundle`];
/// 4. Export and seal the latest local state and `PUT` to `<prefix>bundles/<local_machine_id>.smsync`.
pub async fn sync_via_s3(
    paths: &SmPaths,
    s3_cfg: &S3SyncConfig,
    creds: &S3Credentials,
) -> SyncStoreResult<S3SyncReport> {
    if !paths.is_initialized() {
        return Err(SyncStoreError::Core(sm_core::Error::NotInitialized));
    }
    creds.validate()?;

    let identity = LocalMachineIdentity::load(paths)?;
    let cluster_key = identity.cluster_key_bytes()?;
    let local_machine_id = identity.machine_id.clone();

    let resolved = ResolvedS3Target::from_config(s3_cfg)?;
    let client = build_s3_http_client(&resolved.endpoint_url)?;

    let bundles_prefix = format!("{}{SYNC_BUNDLES_DIR}/", resolved.prefix);

    // 1. List all bundle objects via paginated `ListObjectsV2`.
    let keys = list_bundle_keys(&client, &resolved, creds, &bundles_prefix).await?;
    let mut remote_bundles: Vec<(String, String)> = keys
        .into_iter()
        .filter_map(|key| {
            let peer_id = extract_peer_id_from_key(&bundles_prefix, &key)?;
            Some((peer_id, key))
        })
        .collect();
    remote_bundles.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));

    // Snapshot already-known retired machines so we avoid downloading or re-merging zombie bundles.
    let initial_retired_ids = compute_retired_machine_ids(paths)?;

    // 2. Download every active `<prefix>bundles/<machine_id>.smsync` object.
    let mut downloaded: Vec<(String, Vec<u8>)> = Vec::new();
    for (peer_id, key) in &remote_bundles {
        if peer_id != &local_machine_id && initial_retired_ids.contains(peer_id) {
            continue;
        }
        let bytes = get_s3_object(&client, &resolved, creds, key).await?;
        downloaded.push((peer_id.clone(), bytes));
    }

    // 3. Authenticate ALL downloaded bundles BEFORE touching the local vault.
    let mut opened = Vec::with_capacity(downloaded.len());
    for (peer_id, raw) in downloaded {
        let bundle = open_sync_bundle(&raw, &cluster_key).map_err(|e| {
            SyncStoreError::AuthFailed(format!(
                "failed to authenticate S3 bundle for '{peer_id}': {e}"
            ))
        })?;
        opened.push((peer_id, bundle));
    }

    let mut report = S3SyncReport {
        local_machine_id: local_machine_id.clone(),
        bucket: resolved.bucket.clone(),
        prefix: resolved.prefix.clone(),
        pulled_peers: Vec::new(),
        merge_summaries: BTreeMap::new(),
        total_merge: SyncMergeSummary::default(),
        pushed: false,
        uploaded_key: format!("{bundles_prefix}{local_machine_id}.{SYNC_BUNDLE_EXT}"),
        bytes_uploaded: 0,
        pruned_bundles: Vec::new(),
    };

    for (peer_id, bundle) in opened {
        let summary = merge_sync_bundle(paths, &bundle)?;
        accumulate_merge_summary(&mut report.total_merge, &summary);
        if peer_id != local_machine_id {
            let entry = report.merge_summaries.entry(peer_id.clone()).or_default();
            accumulate_merge_summary(entry, &summary);
            report.pulled_peers.push(peer_id);
        }
    }
    report.pulled_peers.sort();

    // 4. Export and seal the updated local vault state, then upload via PUT.
    let local_bundle = export_sync_bundle(paths)?;
    let sealed = seal_sync_bundle(&local_bundle, &cluster_key)?;
    put_s3_object(&client, &resolved, creds, &report.uploaded_key, &sealed).await?;

    report.pushed = true;
    report.bytes_uploaded = sealed.len();

    // 5. Recompute retired machine IDs after merging (capturing any newly pulled machine
    // tombstones) and DELETE stale remote zombie `.smsync` objects via SigV4.
    let latest_retired_ids = compute_retired_machine_ids(paths)?;
    if !latest_retired_ids.is_empty() {
        let mut pruned = BTreeSet::new();
        for (peer_id, key) in &remote_bundles {
            if peer_id == &local_machine_id || !latest_retired_ids.contains(peer_id) {
                continue;
            }
            delete_s3_object(&client, &resolved, creds, key).await?;
            pruned.insert(peer_id.clone());
        }
        report.pruned_bundles = pruned.into_iter().collect();
    }

    Ok(report)
}

#[derive(Debug, Clone)]
struct ResolvedS3Target {
    endpoint_url: Url,
    region: String,
    bucket: String,
    prefix: String,
    path_style: bool,
}

impl ResolvedS3Target {
    fn from_config(cfg: &S3SyncConfig) -> SyncStoreResult<Self> {
        let endpoint_raw = cfg
            .endpoint
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SyncStoreError::InvalidConfig("s3 sync requires non-empty endpoint".into())
            })?;
        let endpoint_url = Url::parse(endpoint_raw)
            .map_err(|e| SyncStoreError::InvalidConfig(format!("invalid s3 endpoint url: {e}")))?;
        match endpoint_url.scheme() {
            "http" | "https" => {}
            other => {
                return Err(SyncStoreError::InvalidConfig(format!(
                    "unsupported s3 endpoint scheme: '{other}'"
                )));
            }
        }
        if endpoint_url.host_str().is_none() {
            return Err(SyncStoreError::InvalidConfig(
                "s3 endpoint url missing host".into(),
            ));
        }
        if !endpoint_url.username().is_empty() || endpoint_url.password().is_some() {
            return Err(SyncStoreError::InvalidConfig(
                "s3 endpoint url must not embed credentials".into(),
            ));
        }
        if endpoint_url.query().is_some() || endpoint_url.fragment().is_some() {
            return Err(SyncStoreError::InvalidConfig(
                "s3 endpoint url must not contain query or fragment".into(),
            ));
        }

        let bucket = cfg
            .bucket
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| {
                SyncStoreError::InvalidConfig("s3 sync requires non-empty bucket".into())
            })?
            .to_string();
        if bucket.contains('/')
            || bucket.contains('?')
            || bucket.contains('#')
            || bucket.chars().any(|c| c.is_whitespace() || c.is_control())
        {
            return Err(SyncStoreError::InvalidConfig(format!(
                "invalid s3 bucket name: '{bucket}'"
            )));
        }

        let region = cfg
            .region
            .as_deref()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_S3_REGION)
            .to_string();
        if region.contains('/') || region.chars().any(|c| c.is_whitespace() || c.is_control()) {
            return Err(SyncStoreError::InvalidConfig(format!(
                "invalid s3 region: '{region}'"
            )));
        }

        let prefix = normalize_s3_prefix(cfg.prefix.as_deref());

        Ok(Self {
            endpoint_url,
            region,
            bucket,
            prefix,
            path_style: cfg.path_style,
        })
    }
}

fn build_s3_http_client(endpoint_url: &Url) -> SyncStoreResult<Client> {
    let mut builder = Client::builder()
        .timeout(Duration::from_millis(DEFAULT_S3_TIMEOUT_MS))
        .redirect(RedirectPolicy::none())
        .user_agent("sm-sync-s3/0.1");

    // Avoid hijacking local loopback endpoints through host HTTP_PROXY / ALL_PROXY env vars.
    if matches!(
        endpoint_url.host_str(),
        Some("127.0.0.1" | "localhost" | "::1" | "[::1]")
    ) {
        builder = builder.no_proxy();
    }

    builder
        .build()
        .map_err(|e| SyncStoreError::Http(format!("failed to build s3 http client: {e}")))
}

async fn list_bundle_keys(
    client: &Client,
    target: &ResolvedS3Target,
    creds: &S3Credentials,
    bundles_prefix: &str,
) -> SyncStoreResult<Vec<String>> {
    let mut keys = BTreeSet::new();
    let mut continuation_token: Option<String> = None;

    for _page in 0..MAX_LIST_PAGES {
        let mut query: Vec<(&str, &str)> = vec![("list-type", "2"), ("prefix", bundles_prefix)];
        if let Some(ref tok) = continuation_token {
            query.push(("continuation-token", tok.as_str()));
        }

        let signed = sign_s3_request(
            "GET",
            &target.endpoint_url,
            &target.region,
            &target.bucket,
            None,
            target.path_style,
            &query,
            &[],
            b"",
            creds,
        )?;

        let resp = send_signed_request(client, &signed, None).await?;
        let status = resp.status();
        let body = read_bounded_body(resp, MAX_SYNC_BUNDLE_BYTES).await?;
        if !status.is_success() {
            return Err(classify_s3_http_error("ListObjectsV2", status, &body));
        }

        let xml = String::from_utf8(body).map_err(|_| {
            SyncStoreError::Protocol("ListObjectsV2 response body is not valid UTF-8 XML".into())
        })?;
        let parsed = parse_list_objects_v2_xml(&xml)?;
        for key in parsed.keys {
            keys.insert(key);
        }

        if !parsed.is_truncated {
            return Ok(keys.into_iter().collect());
        }
        let next = parsed.next_continuation_token.ok_or_else(|| {
            SyncStoreError::Protocol(
                "ListObjectsV2 returned IsTruncated=true without NextContinuationToken".into(),
            )
        })?;
        if continuation_token.as_deref() == Some(next.as_str()) {
            return Err(SyncStoreError::Protocol(
                "ListObjectsV2 returned repeated NextContinuationToken".into(),
            ));
        }
        continuation_token = Some(next);
    }

    Err(SyncStoreError::Protocol(format!(
        "ListObjectsV2 exceeded maximum pagination limit ({MAX_LIST_PAGES} pages)"
    )))
}

async fn get_s3_object(
    client: &Client,
    target: &ResolvedS3Target,
    creds: &S3Credentials,
    object_key: &str,
) -> SyncStoreResult<Vec<u8>> {
    let signed = sign_s3_request(
        "GET",
        &target.endpoint_url,
        &target.region,
        &target.bucket,
        Some(object_key),
        target.path_style,
        &[],
        &[],
        b"",
        creds,
    )?;

    let resp = send_signed_request(client, &signed, None).await?;
    let status = resp.status();
    if !status.is_success() {
        let preview = read_bounded_body(resp, 4096).await.unwrap_or_default();
        return Err(classify_s3_http_error("GetObject", status, &preview));
    }

    if let Some(len) = resp.content_length() {
        if len > MAX_SYNC_BUNDLE_BYTES as u64 {
            return Err(SyncStoreError::SizeLimitExceeded(format!(
                "S3 object '{object_key}' content-length {len} exceeds {MAX_SYNC_BUNDLE_BYTES} bytes"
            )));
        }
    }

    read_bounded_body(resp, MAX_SYNC_BUNDLE_BYTES).await
}

async fn put_s3_object(
    client: &Client,
    target: &ResolvedS3Target,
    creds: &S3Credentials,
    object_key: &str,
    payload: &[u8],
) -> SyncStoreResult<()> {
    let extra_headers = [("content-type", "application/octet-stream")];
    let signed = sign_s3_request(
        "PUT",
        &target.endpoint_url,
        &target.region,
        &target.bucket,
        Some(object_key),
        target.path_style,
        &[],
        &extra_headers,
        payload,
        creds,
    )?;

    let resp = send_signed_request(client, &signed, Some(payload.to_vec())).await?;
    let status = resp.status();
    if !status.is_success() {
        let preview = read_bounded_body(resp, 4096).await.unwrap_or_default();
        return Err(classify_s3_http_error("PutObject", status, &preview));
    }
    Ok(())
}

async fn delete_s3_object(
    client: &Client,
    target: &ResolvedS3Target,
    creds: &S3Credentials,
    object_key: &str,
) -> SyncStoreResult<()> {
    let signed = sign_s3_request(
        "DELETE",
        &target.endpoint_url,
        &target.region,
        &target.bucket,
        Some(object_key),
        target.path_style,
        &[],
        &[],
        b"",
        creds,
    )?;

    let resp = send_signed_request(client, &signed, None).await?;
    let status = resp.status();
    if status == StatusCode::OK
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_FOUND
    {
        return Ok(());
    }
    let preview = read_bounded_body(resp, 4096).await.unwrap_or_default();
    Err(classify_s3_http_error("DeleteObject", status, &preview))
}

async fn send_signed_request(
    client: &Client,
    signed: &SigV4SignedRequest,
    body: Option<Vec<u8>>,
) -> SyncStoreResult<reqwest::Response> {
    let method = Method::from_bytes(signed.method.as_bytes())
        .map_err(|e| SyncStoreError::InvalidConfig(format!("invalid http method: {e}")))?;

    let mut req = client.request(method, &signed.url);
    for (name, value) in &signed.headers {
        req = req.header(name.as_str(), value.as_str());
    }
    if let Some(bytes) = body {
        req = req.body(bytes);
    }

    req.send()
        .await
        .map_err(|e| SyncStoreError::Http(format!("s3 {} request failed: {e}", signed.method)))
}

async fn read_bounded_body(
    mut resp: reqwest::Response,
    max_bytes: usize,
) -> SyncStoreResult<Vec<u8>> {
    let mut buf = Vec::new();
    while let Some(chunk) = resp
        .chunk()
        .await
        .map_err(|e| SyncStoreError::Http(format!("failed reading s3 response body: {e}")))?
    {
        if buf.len().saturating_add(chunk.len()) > max_bytes {
            return Err(SyncStoreError::SizeLimitExceeded(format!(
                "s3 response body exceeds {max_bytes} bytes"
            )));
        }
        buf.extend_from_slice(&chunk);
    }
    Ok(buf)
}

fn classify_s3_http_error(op: &str, status: StatusCode, body: &[u8]) -> SyncStoreError {
    let summary = extract_s3_xml_error_summary(body);
    let detail = if summary.is_empty() {
        format!("S3 {op} returned HTTP {}", status.as_u16())
    } else {
        format!("S3 {op} returned HTTP {} ({summary})", status.as_u16())
    };
    if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        SyncStoreError::AuthFailed(detail)
    } else {
        SyncStoreError::Http(detail)
    }
}

fn extract_s3_xml_error_summary(body: &[u8]) -> String {
    let Ok(text) = std::str::from_utf8(body) else {
        return String::new();
    };
    let code = extract_first_xml_tag(text, "Code");
    let message = extract_first_xml_tag(text, "Message");
    let combined = match (code, message) {
        (Some(c), Some(m)) if !c.is_empty() && !m.is_empty() => format!("{c}: {m}"),
        (Some(c), _) if !c.is_empty() => c,
        (_, Some(m)) if !m.is_empty() => m,
        _ => text.trim().lines().next().unwrap_or("").trim().to_string(),
    };
    if combined.len() > MAX_ERROR_BODY_PREVIEW {
        let mut end = MAX_ERROR_BODY_PREVIEW;
        while end > 0 && !combined.is_char_boundary(end) {
            end -= 1;
        }
        format!("{}...", &combined[..end])
    } else {
        combined
    }
}

fn extract_peer_id_from_key(bundles_prefix: &str, key: &str) -> Option<String> {
    let rest = key.strip_prefix(bundles_prefix)?;
    if rest.contains('/') {
        return None;
    }
    let stem = rest.strip_suffix(&format!(".{SYNC_BUNDLE_EXT}"))?;
    validate_machine_id(stem).ok()?;
    Some(stem.to_string())
}

// ---------------------------------------------------------------------------
// AWS Signature Version 4 (SigV4) Signer
// ---------------------------------------------------------------------------

/// Build and sign an S3 HTTP request using the current UTC clock.
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_request(
    method: &str,
    endpoint_url: &Url,
    region: &str,
    bucket: &str,
    object_key: Option<&str>,
    path_style: bool,
    query_params: &[(&str, &str)],
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    creds: &S3Credentials,
) -> SyncStoreResult<SigV4SignedRequest> {
    let amz_date = current_amz_date()?;
    sign_s3_request_at(
        method,
        endpoint_url,
        region,
        bucket,
        object_key,
        path_style,
        query_params,
        extra_headers,
        payload,
        creds,
        &amz_date,
    )
}

/// Build and sign an S3 HTTP request using an explicit UTC `amz_date` (`YYYYMMDDTHHMMSSZ`).
#[allow(clippy::too_many_arguments)]
pub fn sign_s3_request_at(
    method: &str,
    endpoint_url: &Url,
    region: &str,
    bucket: &str,
    object_key: Option<&str>,
    path_style: bool,
    query_params: &[(&str, &str)],
    extra_headers: &[(&str, &str)],
    payload: &[u8],
    creds: &S3Credentials,
    amz_date: &str,
) -> SyncStoreResult<SigV4SignedRequest> {
    creds.validate()?;
    validate_amz_date(amz_date)?;

    let (host_header, canonical_uri) =
        build_s3_host_and_canonical_uri(endpoint_url, bucket, object_key, path_style)?;
    let canonical_query = build_canonical_query_string(query_params);
    let url = if canonical_query.is_empty() {
        format!(
            "{}://{}{}",
            endpoint_url.scheme(),
            host_header,
            canonical_uri
        )
    } else {
        format!(
            "{}://{}{}?{}",
            endpoint_url.scheme(),
            host_header,
            canonical_uri,
            canonical_query
        )
    };

    let payload_sha256 = sha256_hex(payload);

    // Collect and normalize all signed headers (sorted lexicographically by lowercase name).
    let mut header_map: BTreeMap<String, String> = BTreeMap::new();
    header_map.insert("host".into(), normalize_header_value(&host_header));
    header_map.insert("x-amz-content-sha256".into(), payload_sha256.clone());
    header_map.insert("x-amz-date".into(), amz_date.to_string());
    if let Some(ref token) = creds.session_token {
        header_map.insert(
            "x-amz-security-token".into(),
            normalize_header_value(token.as_str()),
        );
    }
    for (k, v) in extra_headers {
        let lk = k.trim().to_ascii_lowercase();
        if lk.is_empty() || lk == "authorization" || lk == "host" {
            continue;
        }
        header_map.insert(lk, normalize_header_value(v));
    }

    let mut canonical_headers = String::new();
    let mut signed_header_names = Vec::with_capacity(header_map.len());
    for (k, v) in &header_map {
        canonical_headers.push_str(k);
        canonical_headers.push(':');
        canonical_headers.push_str(v);
        canonical_headers.push('\n');
        signed_header_names.push(k.as_str());
    }
    let signed_headers = signed_header_names.join(";");

    let method_upper = method.trim().to_ascii_uppercase();
    let canonical_request = format!(
        "{method_upper}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{payload_sha256}"
    );

    let date_stamp = &amz_date[..8];
    let credential_scope = format!("{date_stamp}/{region}/{S3_SIGV4_SERVICE}/aws4_request");
    let canonical_request_hash = sha256_hex(canonical_request.as_bytes());
    let string_to_sign =
        format!("AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n{canonical_request_hash}");

    let signing_key = derive_sigv4_signing_key(
        creds.secret_access_key.as_str(),
        date_stamp,
        region,
        S3_SIGV4_SERVICE,
    );
    let signature = hex_encode(&hmac_sha256(&*signing_key, string_to_sign.as_bytes()));

    let authorization = Zeroizing::new(format!(
        "AWS4-HMAC-SHA256 Credential={}/{credential_scope}, SignedHeaders={signed_headers}, Signature={signature}",
        creds.access_key_id.as_str()
    ));

    let mut headers_out: Vec<(String, Zeroizing<String>)> = Vec::with_capacity(header_map.len());
    for (k, v) in header_map {
        if k == "host" {
            continue;
        }
        headers_out.push((k, Zeroizing::new(v)));
    }
    headers_out.push(("authorization".into(), authorization.clone()));

    Ok(SigV4SignedRequest {
        method: method_upper,
        url,
        host: host_header,
        canonical_uri,
        canonical_query,
        canonical_request,
        string_to_sign,
        signed_headers,
        payload_sha256,
        amz_date: amz_date.to_string(),
        authorization,
        headers: headers_out,
    })
}

fn build_s3_host_and_canonical_uri(
    endpoint_url: &Url,
    bucket: &str,
    object_key: Option<&str>,
    path_style: bool,
) -> SyncStoreResult<(String, String)> {
    let base_host = if path_style {
        endpoint_url
            .host_str()
            .ok_or_else(|| SyncStoreError::InvalidConfig("s3 endpoint missing host".into()))?
            .to_string()
    } else {
        match endpoint_url.host() {
            Some(Host::Domain(domain)) => format!("{bucket}.{domain}"),
            Some(Host::Ipv4(_) | Host::Ipv6(_)) => {
                return Err(SyncStoreError::InvalidConfig(
                    "virtual-hosted s3 style requires a domain endpoint; enable path_style for IP endpoints"
                        .into(),
                ));
            }
            None => {
                return Err(SyncStoreError::InvalidConfig(
                    "s3 endpoint missing host".into(),
                ));
            }
        }
    };

    let default_port = match endpoint_url.scheme() {
        "http" => Some(80),
        "https" => Some(443),
        _ => None,
    };
    let host_header = match endpoint_url.port() {
        Some(port) if Some(port) != default_port => format!("{base_host}:{port}"),
        _ => base_host,
    };

    let base_path = endpoint_url.path().trim_end_matches('/');
    let encoded_base = if base_path.is_empty() {
        String::new()
    } else {
        uri_encode_path(base_path)
    };

    let canonical_uri = if path_style {
        let enc_bucket = uri_encode(bucket, true);
        match object_key {
            Some(key) => {
                let rel = key.trim_start_matches('/');
                format!("{encoded_base}/{enc_bucket}/{}", uri_encode(rel, false))
            }
            None => format!("{encoded_base}/{enc_bucket}"),
        }
    } else {
        match object_key {
            Some(key) => {
                let rel = key.trim_start_matches('/');
                format!("{encoded_base}/{}", uri_encode(rel, false))
            }
            None => {
                if encoded_base.is_empty() {
                    "/".to_string()
                } else {
                    format!("{encoded_base}/")
                }
            }
        }
    };

    Ok((host_header, canonical_uri))
}

fn uri_encode_path(path: &str) -> String {
    let encoded = uri_encode(path, false);
    if encoded.starts_with('/') {
        encoded
    } else {
        format!("/{encoded}")
    }
}

/// RFC 3986 AWS SigV4 percent-encoding (uppercase hex).
///
/// Unreserved bytes (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) are never encoded.
/// When `encode_slash` is `false`, `'/'` is preserved (used for S3 canonical URI paths).
pub fn uri_encode(input: &str, encode_slash: bool) -> String {
    const HEX: &[u8; 16] = b"0123456789ABCDEF";
    let mut out = String::with_capacity(input.len());
    for &b in input.as_bytes() {
        let keep = b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (!encode_slash && b == b'/');
        if keep {
            out.push(b as char);
        } else {
            out.push('%');
            out.push(HEX[(b >> 4) as usize] as char);
            out.push(HEX[(b & 0x0f) as usize] as char);
        }
    }
    out
}

/// Encode and byte-order sort query parameters per AWS SigV4 specification.
pub fn build_canonical_query_string(params: &[(&str, &str)]) -> String {
    let mut encoded: Vec<(String, String)> = params
        .iter()
        .map(|(k, v)| (uri_encode(k, true), uri_encode(v, true)))
        .collect();
    encoded.sort_by(|a, b| {
        a.0.as_bytes()
            .cmp(b.0.as_bytes())
            .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
    });
    encoded
        .into_iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&")
}

fn normalize_header_value(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut prev_space = false;
    for ch in value.trim().chars() {
        if ch == ' ' || ch == '\t' {
            if !prev_space {
                out.push(' ');
                prev_space = true;
            }
        } else {
            out.push(ch);
            prev_space = false;
        }
    }
    out
}

fn derive_sigv4_signing_key(
    secret_access_key: &str,
    date_stamp: &str,
    region: &str,
    service: &str,
) -> Zeroizing<[u8; 32]> {
    let k_secret = Zeroizing::new(format!("AWS4{secret_access_key}"));
    let k_date = Zeroizing::new(hmac_sha256(k_secret.as_bytes(), date_stamp.as_bytes()));
    let k_region = Zeroizing::new(hmac_sha256(&*k_date, region.as_bytes()));
    let k_service = Zeroizing::new(hmac_sha256(&*k_region, service.as_bytes()));
    Zeroizing::new(hmac_sha256(&*k_service, b"aws4_request"))
}

fn validate_amz_date(amz_date: &str) -> SyncStoreResult<()> {
    let b = amz_date.as_bytes();
    let valid = b.len() == 16
        && b[0..8].iter().all(u8::is_ascii_digit)
        && b[8] == b'T'
        && b[9..15].iter().all(u8::is_ascii_digit)
        && b[15] == b'Z';
    if !valid {
        return Err(SyncStoreError::InvalidConfig(format!(
            "invalid amz_date format (expected YYYYMMDDTHHMMSSZ): '{amz_date}'"
        )));
    }
    Ok(())
}

fn current_amz_date() -> SyncStoreResult<String> {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|_| SyncStoreError::Io("system clock precedes UNIX epoch".into()))?
        .as_secs();
    Ok(unix_timestamp_to_amz_date(secs))
}

/// Convert Unix epoch seconds into AWS SigV4 UTC timestamp `YYYYMMDDTHHMMSSZ`.
pub(crate) fn unix_timestamp_to_amz_date(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let secs_of_day = unix_secs % 86_400;
    let hour = secs_of_day / 3_600;
    let minute = (secs_of_day % 3_600) / 60;
    let second = secs_of_day % 60;
    let (year, month, day) = civil_from_days(days);
    format!("{year:04}{month:02}{day:02}T{hour:02}{minute:02}{second:02}Z")
}

/// Howard Hinnant's civil-from-days algorithm (Gregorian calendar, exact for all dates).
fn civil_from_days(days_since_unix_epoch: i64) -> (i64, u32, u32) {
    let z = days_since_unix_epoch + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = (if mp < 10 { mp + 3 } else { mp - 9 }) as u32;
    let year = y + if m <= 2 { 1 } else { 0 };
    (year, m, d)
}

// ---------------------------------------------------------------------------
// Zero-dependency FIPS 180-4 SHA-256 & RFC 2104 HMAC-SHA256
// ---------------------------------------------------------------------------

/// Compute a 32-byte FIPS 180-4 SHA-256 digest.
pub fn sha256_digest(data: &[u8]) -> [u8; 32] {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    let mut h: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
        0x5be0cd19,
    ];

    let bit_len = (data.len() as u64).wrapping_mul(8);
    let mut padded = Vec::with_capacity(data.len() + 72);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while padded.len() % 64 != 56 {
        padded.push(0);
    }
    padded.extend_from_slice(&bit_len.to_be_bytes());

    let mut w = [0u32; 64];
    for chunk in padded.as_chunks::<64>().0 {
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                chunk[4 * i],
                chunk[4 * i + 1],
                chunk[4 * i + 2],
                chunk[4 * i + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }

        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut hh] = h;
        for i in 0..64 {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = hh
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(K[i])
                .wrapping_add(w[i]);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            hh = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }

        h[0] = h[0].wrapping_add(a);
        h[1] = h[1].wrapping_add(b);
        h[2] = h[2].wrapping_add(c);
        h[3] = h[3].wrapping_add(d);
        h[4] = h[4].wrapping_add(e);
        h[5] = h[5].wrapping_add(f);
        h[6] = h[6].wrapping_add(g);
        h[7] = h[7].wrapping_add(hh);
    }

    let mut out = [0u8; 32];
    for (i, word) in h.iter().enumerate() {
        out[4 * i..4 * i + 4].copy_from_slice(&word.to_be_bytes());
    }
    out
}

/// Compute lowercase hex SHA-256 digest.
pub fn sha256_hex(data: &[u8]) -> String {
    hex_encode(&sha256_digest(data))
}

/// Encode bytes as lowercase hex.
pub fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Compute RFC 2104 HMAC-SHA256 with zeroized key block buffers.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    const BLOCK_LEN: usize = 64;

    let mut key_block = Zeroizing::new([0u8; BLOCK_LEN]);
    if key.len() > BLOCK_LEN {
        let hashed = Zeroizing::new(sha256_digest(key));
        key_block[..32].copy_from_slice(&*hashed);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }

    let mut inner = Zeroizing::new(Vec::with_capacity(BLOCK_LEN + data.len()));
    for &b in key_block.iter() {
        inner.push(b ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = sha256_digest(&inner);

    let mut outer = Zeroizing::new([0u8; BLOCK_LEN + 32]);
    for (i, &b) in key_block.iter().enumerate() {
        outer[i] = b ^ 0x5c;
    }
    outer[BLOCK_LEN..].copy_from_slice(&inner_hash);
    sha256_digest(&*outer)
}

// ---------------------------------------------------------------------------
// S3 ListObjectsV2 XML parser (entity-safe, namespace-tolerant)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Eq)]
struct ListObjectsV2Page {
    keys: Vec<String>,
    is_truncated: bool,
    next_continuation_token: Option<String>,
}

fn parse_list_objects_v2_xml(xml: &str) -> SyncStoreResult<ListObjectsV2Page> {
    let mut keys = Vec::new();
    for contents_block in extract_all_xml_tags(xml, "Contents") {
        if let Some(raw_key) = extract_first_xml_tag_raw(&contents_block, "Key") {
            keys.push(unescape_xml_entities(raw_key)?);
        }
    }

    let is_truncated = extract_first_xml_tag(xml, "IsTruncated")
        .map(|v| v.trim().eq_ignore_ascii_case("true"))
        .unwrap_or(false);

    let next_continuation_token =
        extract_first_xml_tag(xml, "NextContinuationToken").filter(|s| !s.is_empty());

    Ok(ListObjectsV2Page {
        keys,
        is_truncated,
        next_continuation_token,
    })
}

fn extract_first_xml_tag(xml: &str, local_name: &str) -> Option<String> {
    let raw = extract_first_xml_tag_raw(xml, local_name)?;
    unescape_xml_entities(raw).ok()
}

fn extract_first_xml_tag_raw<'a>(xml: &'a str, local_name: &str) -> Option<&'a str> {
    let mut pos = 0;
    while pos < xml.len() {
        let rel_open = xml[pos..].find('<')?;
        let open_start = pos + rel_open;
        let rest = &xml[open_start + 1..];
        let rel_close = rest.find('>')?;
        let tag_header = &rest[..rel_close];
        let body_start = open_start + 1 + rel_close + 1;

        if tag_header.starts_with('/') || tag_header.starts_with('?') || tag_header.starts_with('!')
        {
            pos = body_start;
            continue;
        }
        let self_closing = tag_header.ends_with('/');
        let tag_token = tag_header
            .trim_end_matches('/')
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        if xml_local_name(tag_token) == local_name {
            if self_closing {
                return Some("");
            }
            if let Some((content, _end)) = find_matching_close_tag(xml, body_start, local_name) {
                return Some(content);
            }
            return None;
        }
        pos = body_start;
    }
    None
}

fn extract_all_xml_tags(xml: &str, local_name: &str) -> Vec<String> {
    let mut results = Vec::new();
    let mut pos = 0;
    while pos < xml.len() {
        let Some(rel_open) = xml[pos..].find('<') else {
            break;
        };
        let open_start = pos + rel_open;
        let rest = &xml[open_start + 1..];
        let Some(rel_close) = rest.find('>') else {
            break;
        };
        let tag_header = &rest[..rel_close];
        let body_start = open_start + 1 + rel_close + 1;

        if tag_header.starts_with('/') || tag_header.starts_with('?') || tag_header.starts_with('!')
        {
            pos = body_start;
            continue;
        }
        let self_closing = tag_header.ends_with('/');
        let tag_token = tag_header
            .trim_end_matches('/')
            .split(|c: char| c.is_ascii_whitespace())
            .next()
            .unwrap_or("");
        if xml_local_name(tag_token) == local_name {
            if self_closing {
                results.push(String::new());
                pos = body_start;
            } else if let Some((content, after_close)) =
                find_matching_close_tag(xml, body_start, local_name)
            {
                results.push(content.to_string());
                pos = after_close;
            } else {
                break;
            }
        } else {
            pos = body_start;
        }
    }
    results
}

fn find_matching_close_tag<'a>(
    xml: &'a str,
    body_start: usize,
    local_name: &str,
) -> Option<(&'a str, usize)> {
    let mut pos = body_start;
    while pos < xml.len() {
        let rel = xml[pos..].find("</")?;
        let close_start = pos + rel;
        let after_slash = &xml[close_start + 2..];
        let close_end_rel = after_slash.find('>')?;
        let close_token = after_slash[..close_end_rel].trim();
        let after_close = close_start + 2 + close_end_rel + 1;
        if xml_local_name(close_token) == local_name {
            return Some((&xml[body_start..close_start], after_close));
        }
        pos = after_close;
    }
    None
}

fn xml_local_name(tag_token: &str) -> &str {
    match tag_token.rsplit_once(':') {
        Some((_, local)) => local,
        None => tag_token,
    }
}

/// Single-pass XML entity unescaper (`&amp;`, `&lt;`, `&gt;`, `&quot;`, `&apos;`, `&#...;`).
pub(crate) fn unescape_xml_entities(input: &str) -> SyncStoreResult<String> {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(amp_idx) = rest.find('&') {
        out.push_str(&rest[..amp_idx]);
        let after_amp = &rest[amp_idx + 1..];
        let Some(semi_idx) = after_amp.find(';') else {
            return Err(SyncStoreError::Protocol(
                "malformed XML entity without closing ';'".into(),
            ));
        };
        let entity = &after_amp[..semi_idx];
        match entity {
            "amp" => out.push('&'),
            "lt" => out.push('<'),
            "gt" => out.push('>'),
            "quot" => out.push('"'),
            "apos" => out.push('\''),
            num if num.starts_with("#x") || num.starts_with("#X") => {
                let code = u32::from_str_radix(&num[2..], 16).map_err(|_| {
                    SyncStoreError::Protocol(format!("invalid hex XML entity: '&{entity};'"))
                })?;
                let ch = char::from_u32(code).ok_or_else(|| {
                    SyncStoreError::Protocol(format!("invalid unicode XML entity: '&{entity};'"))
                })?;
                out.push(ch);
            }
            num if num.starts_with('#') => {
                let code = num[1..].parse::<u32>().map_err(|_| {
                    SyncStoreError::Protocol(format!("invalid decimal XML entity: '&{entity};'"))
                })?;
                let ch = char::from_u32(code).ok_or_else(|| {
                    SyncStoreError::Protocol(format!("invalid unicode XML entity: '&{entity};'"))
                })?;
                out.push(ch);
            }
            other => {
                return Err(SyncStoreError::Protocol(format!(
                    "unsupported XML entity: '&{other};'"
                )));
            }
        }
        rest = &after_amp[semi_idx + 1..];
    }
    out.push_str(rest);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, TcpStream};

    use sm_core::{
        export_package, import_package, ExportOptions, MigrationKey, ProfileAuth, ProfileStore,
        SecretKind, SshOptions, SshProfileInput, Vault, SYNC_ENVELOPE_MAGIC,
    };
    use tempfile::TempDir;

    // -----------------------------------------------------------------------
    // 1. Cryptographic & SigV4 official vector tests
    // -----------------------------------------------------------------------

    #[test]
    fn sha256_matches_fips_and_workspace_fs() {
        assert_eq!(
            sha256_hex(b""),
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
        );
        assert_eq!(
            sha256_hex(b"abc"),
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
        assert_eq!(
            sha256_hex(b"Welcome to Amazon S3."),
            "44ce7dd67c959e0d3524ffac1771dfbba87d2b6b4b4e99e42034a8b803f8b072"
        );
        assert_eq!(
            sha256_hex(b"cross-check-with-workspace-fs"),
            crate::workspace_fs::sha256_hex(b"cross-check-with-workspace-fs")
        );
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_official_test_vectors() {
        // RFC 4231 Test Case 1
        assert_eq!(
            hex_encode(&hmac_sha256(&[0x0b; 20], b"Hi There")),
            "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
        );

        // RFC 4231 Test Case 2
        assert_eq!(
            hex_encode(&hmac_sha256(b"Jefe", b"what do ya want for nothing?")),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );

        // RFC 4231 Test Case 3
        assert_eq!(
            hex_encode(&hmac_sha256(&[0xaa; 20], &[0xdd; 50])),
            "773ea91e36800e46854db8ebd09181a72959098b3ef8c122d9635514ced565fe"
        );

        // RFC 4231 Test Case 4
        let key4: Vec<u8> = (0x01u8..=0x19u8).collect();
        assert_eq!(
            hex_encode(&hmac_sha256(&key4, &[0xcd; 50])),
            "82558a389a443c0ea4cc819899f2083a85f0faa3e578f8077a2e3ff46729665b"
        );

        // RFC 4231 Test Case 6 (key longer than SHA-256 64-byte block size)
        assert_eq!(
            hex_encode(&hmac_sha256(
                &[0xaa; 131],
                b"Test Using Larger Than Block-Size Key - Hash Key First"
            )),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );

        // RFC 4231 Test Case 7 (long key + long data)
        assert_eq!(
            hex_encode(&hmac_sha256(
                &[0xaa; 131],
                b"This is a test using a larger than block-size key and a larger than block-size data. The key needs to be hashed before being used by the HMAC algorithm."
            )),
            "9b09ffa71b942fcb27635fbcd5b0e944bfdc63644f0713938a7f51535c3a35e2"
        );
    }

    #[test]
    fn aws_sigv4_official_s3_vectors_virtual_hosted_and_path_style() {
        let creds = S3Credentials::new(
            "AKIAIOSFODNN7EXAMPLE",
            "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        );
        let endpoint = Url::parse("https://s3.amazonaws.com").unwrap();

        // Official AWS S3 SigV4 Example 1: GET Object (virtual-hosted style)
        let get_obj = sign_s3_request_at(
            "GET",
            &endpoint,
            "us-east-1",
            "examplebucket",
            Some("test.txt"),
            false,
            &[],
            &[("Range", "bytes=0-9")],
            b"",
            &creds,
            "20130524T000000Z",
        )
        .unwrap();
        assert_eq!(get_obj.host, "examplebucket.s3.amazonaws.com");
        assert_eq!(
            get_obj.url,
            "https://examplebucket.s3.amazonaws.com/test.txt"
        );
        assert_eq!(
            sha256_hex(get_obj.canonical_request.as_bytes()),
            "7344ae5b7ee6c3e7e6b0fe0640412a37625d1fbfff95c48bbb2dc43964946972"
        );
        assert_eq!(
            get_obj.authorization.as_str(),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
        );

        // Official AWS S3 SigV4 Example 2: GET Bucket List (unsorted query input must sort by byte order)
        let list_req = sign_s3_request_at(
            "GET",
            &endpoint,
            "us-east-1",
            "examplebucket",
            None,
            false,
            &[("prefix", "J"), ("max-keys", "2")],
            &[],
            b"",
            &creds,
            "20130524T000000Z",
        )
        .unwrap();
        assert_eq!(list_req.canonical_uri, "/");
        assert_eq!(list_req.canonical_query, "max-keys=2&prefix=J");
        assert_eq!(
            sha256_hex(list_req.canonical_request.as_bytes()),
            "df57d21db20da04d7fa30298dd4488ba3a2b47ca3a489c74750e0f1e7df1b9b7"
        );
        assert_eq!(
            list_req.authorization.as_str(),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7"
        );

        // Official AWS S3 SigV4 Example 3: PUT Object with `$` URI encoding
        let put_req = sign_s3_request_at(
            "PUT",
            &endpoint,
            "us-east-1",
            "examplebucket",
            Some("test$file.text"),
            false,
            &[],
            &[
                ("Date", "Fri, 24 May 2013 00:00:00 GMT"),
                ("x-amz-storage-class", "REDUCED_REDUNDANCY"),
            ],
            b"Welcome to Amazon S3.",
            &creds,
            "20130524T000000Z",
        )
        .unwrap();
        assert_eq!(put_req.canonical_uri, "/test%24file.text");
        assert_eq!(
            put_req.authorization.as_str(),
            "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=date;host;x-amz-content-sha256;x-amz-date;x-amz-storage-class, Signature=98ad721746da40c64f1a55b78f14c238d841ea1380cd77a1b5971af0ece108bd"
        );

        // Path-style URL & Host formatting (MinIO / local / custom port)
        let local_ep = Url::parse("http://127.0.0.1:9000").unwrap();
        let path_req = sign_s3_request_at(
            "GET",
            &local_ep,
            "ap-southeast-1",
            "my-bucket",
            None,
            true,
            &[("prefix", "prod/bundles/"), ("list-type", "2")],
            &[],
            b"",
            &creds,
            "20261220T143842Z",
        )
        .unwrap();
        assert_eq!(path_req.host, "127.0.0.1:9000");
        assert_eq!(path_req.canonical_uri, "/my-bucket");
        assert_eq!(
            path_req.canonical_query,
            "list-type=2&prefix=prod%2Fbundles%2F"
        );
        assert_eq!(
            path_req.url,
            "http://127.0.0.1:9000/my-bucket?list-type=2&prefix=prod%2Fbundles%2F"
        );

        // Debug redaction of credentials and signed request
        let creds_with_tok = creds.clone().with_session_token("session-tok-secret");
        let creds_dbg = format!("{creds_with_tok:?}");
        assert!(!creds_dbg.contains("AKIAIOSFODNN7EXAMPLE"));
        assert!(!creds_dbg.contains("wJalrXUtnFEMI"));
        assert!(!creds_dbg.contains("session-tok-secret"));
        let req_dbg = format!("{get_obj:?}");
        assert!(!req_dbg.contains("f0e8bdb87c964420"));
        assert!(!req_dbg.contains("AKIAIOSFODNN7EXAMPLE"));
    }

    #[test]
    fn unix_timestamp_and_xml_entity_helpers_are_exact() {
        assert_eq!(unix_timestamp_to_amz_date(0), "19700101T000000Z");
        assert_eq!(unix_timestamp_to_amz_date(951_782_400), "20000229T000000Z");
        assert_eq!(
            unix_timestamp_to_amz_date(1_369_353_600),
            "20130524T000000Z"
        );
        assert_eq!(
            unix_timestamp_to_amz_date(1_709_164_800),
            "20240229T000000Z"
        );

        // Single-pass XML unescape prevents double-unescaping `&amp;lt;`
        assert_eq!(
            unescape_xml_entities("a&amp;b&lt;c&gt;&quot;d&quot;&apos;e&apos;&amp;lt;").unwrap(),
            "a&b<c>\"d\"'e'&lt;"
        );

        let xml = r#"<?xml version="1.0" encoding="UTF-8"?>
<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
  <Name>test-bucket</Name>
  <Prefix>team&amp;1/bundles/</Prefix>
  <IsTruncated>true</IsTruncated>
  <NextContinuationToken>tok&amp;page=2</NextContinuationToken>
  <Contents>
    <Key>team&amp;1/bundles/node-a.smsync</Key>
    <Size>123</Size>
  </Contents>
  <Contents>
    <Key>team&amp;1/bundles/node-b.smsync</Key>
    <Size>456</Size>
  </Contents>
</ListBucketResult>"#;
        let parsed = parse_list_objects_v2_xml(xml).unwrap();
        assert!(parsed.is_truncated);
        assert_eq!(
            parsed.next_continuation_token.as_deref(),
            Some("tok&page=2")
        );
        assert_eq!(
            parsed.keys,
            vec![
                "team&1/bundles/node-a.smsync".to_string(),
                "team&1/bundles/node-b.smsync".to_string()
            ]
        );
    }

    // -----------------------------------------------------------------------
    // 2. Real local async TCP Mock S3 server with strict SigV4 verification
    // -----------------------------------------------------------------------

    struct MockS3State {
        bucket: String,
        region: String,
        access_key: String,
        secret_key: String,
        max_keys_per_page: usize,
        objects: Mutex<BTreeMap<String, Vec<u8>>>,
        deleted_keys: Mutex<Vec<String>>,
        verified_requests: AtomicUsize,
        rejected_requests: AtomicUsize,
    }

    struct MockS3Server {
        endpoint: String,
        state: Arc<MockS3State>,
        handle: tokio::task::JoinHandle<()>,
    }

    impl Drop for MockS3Server {
        fn drop(&mut self) {
            self.handle.abort();
        }
    }

    impl MockS3Server {
        async fn start(
            bucket: &str,
            region: &str,
            access_key: &str,
            secret_key: &str,
            max_keys_per_page: usize,
        ) -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let addr = listener.local_addr().unwrap();
            let state = Arc::new(MockS3State {
                bucket: bucket.to_string(),
                region: region.to_string(),
                access_key: access_key.to_string(),
                secret_key: secret_key.to_string(),
                max_keys_per_page,
                objects: Mutex::new(BTreeMap::new()),
                deleted_keys: Mutex::new(Vec::new()),
                verified_requests: AtomicUsize::new(0),
                rejected_requests: AtomicUsize::new(0),
            });
            let st = state.clone();
            let handle = tokio::spawn(async move {
                loop {
                    let Ok((stream, _)) = listener.accept().await else {
                        break;
                    };
                    let st_conn = st.clone();
                    tokio::spawn(async move {
                        let _ = handle_mock_s3_conn(stream, st_conn).await;
                    });
                }
            });
            Self {
                endpoint: format!("http://{addr}"),
                state,
                handle,
            }
        }
    }

    async fn handle_mock_s3_conn(
        mut stream: TcpStream,
        state: Arc<MockS3State>,
    ) -> std::io::Result<()> {
        let mut buf = Vec::new();
        let mut header_end = None;
        let mut tmp = [0u8; 4096];

        while header_end.is_none() {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                return Ok(());
            }
            buf.extend_from_slice(&tmp[..n]);
            if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                header_end = Some(pos + 4);
            }
        }
        let header_end = header_end.unwrap();
        let head_str = String::from_utf8_lossy(&buf[..header_end - 4]).into_owned();
        let mut lines = head_str.split("\r\n");
        let req_line = lines.next().unwrap_or("");
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap_or("").to_string();
        let target = parts.next().unwrap_or("/").to_string();

        let mut headers: BTreeMap<String, String> = BTreeMap::new();
        for line in lines {
            if let Some((k, v)) = line.split_once(':') {
                headers.insert(k.trim().to_ascii_lowercase(), v.trim().to_string());
            }
        }

        let content_len: usize = headers
            .get("content-length")
            .and_then(|v| v.parse().ok())
            .unwrap_or(0);
        let mut body = buf[header_end..].to_vec();
        while body.len() < content_len {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                break;
            }
            body.extend_from_slice(&tmp[..n]);
        }
        body.truncate(content_len);

        // Split raw path and raw query string.
        let (raw_path, raw_query) = match target.split_once('?') {
            Some((p, q)) => (p, q),
            None => (target.as_str(), ""),
        };

        // Strictly verify SigV4 signature and x-amz-content-sha256!
        if !verify_sigv4_server_side(&state, &method, raw_path, raw_query, &headers, &body) {
            state.rejected_requests.fetch_add(1, Ordering::SeqCst);
            let err_xml = "<Error><Code>SignatureDoesNotMatch</Code><Message>SigV4 verification failed</Message></Error>";
            write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/xml",
                err_xml.as_bytes(),
            )
            .await?;
            return Ok(());
        }
        state.verified_requests.fetch_add(1, Ordering::SeqCst);

        let bucket_prefix = format!("/{}", state.bucket);
        if method == "GET" && (raw_path == bucket_prefix || raw_path == format!("{bucket_prefix}/"))
        {
            let query_map = parse_raw_query_map(raw_query);
            if query_map.get("list-type").map(String::as_str) != Some("2") {
                write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "text/plain",
                    b"expected list-type=2",
                )
                .await?;
                return Ok(());
            }
            let prefix = query_map.get("prefix").cloned().unwrap_or_default();
            let cont = query_map.get("continuation-token").cloned();
            let start_idx: usize = cont
                .as_deref()
                .and_then(|s| s.strip_prefix("page-"))
                .and_then(|s| s.parse().ok())
                .unwrap_or(0);

            let matching_keys: Vec<(String, usize)> = {
                let guard = state.objects.lock().unwrap();
                guard
                    .iter()
                    .filter(|(k, _)| k.starts_with(&prefix))
                    .map(|(k, v)| (k.clone(), v.len()))
                    .collect()
            };

            let end_idx = (start_idx + state.max_keys_per_page).min(matching_keys.len());
            let page_slice = if start_idx < matching_keys.len() {
                &matching_keys[start_idx..end_idx]
            } else {
                &[]
            };
            let is_truncated = end_idx < matching_keys.len();

            let mut xml = String::from(
                "<?xml version=\"1.0\" encoding=\"UTF-8\"?><ListBucketResult xmlns=\"http://s3.amazonaws.com/doc/2006-03-01/\">",
            );
            xml.push_str(&format!("<Name>{}</Name>", xml_escape(&state.bucket)));
            xml.push_str(&format!("<Prefix>{}</Prefix>", xml_escape(&prefix)));
            xml.push_str(&format!(
                "<IsTruncated>{}</IsTruncated>",
                if is_truncated { "true" } else { "false" }
            ));
            if is_truncated {
                xml.push_str(&format!(
                    "<NextContinuationToken>page-{end_idx}</NextContinuationToken>"
                ));
            }
            for (k, size) in page_slice {
                xml.push_str(&format!(
                    "<Contents><Key>{}</Key><Size>{size}</Size></Contents>",
                    xml_escape(k)
                ));
            }
            xml.push_str("</ListBucketResult>");
            write_http_response(&mut stream, 200, "OK", "application/xml", xml.as_bytes()).await?;
            return Ok(());
        }

        let Some(encoded_key) = raw_path.strip_prefix(&format!("{bucket_prefix}/")) else {
            write_http_response(
                &mut stream,
                404,
                "Not Found",
                "application/xml",
                b"<Error><Code>NoSuchBucket</Code></Error>",
            )
            .await?;
            return Ok(());
        };
        let key = percent_decode(encoded_key);

        match method.as_str() {
            "GET" => {
                let maybe_obj = state.objects.lock().unwrap().get(&key).cloned();
                match maybe_obj {
                    Some(data) => {
                        write_http_response(
                            &mut stream,
                            200,
                            "OK",
                            "application/octet-stream",
                            &data,
                        )
                        .await?;
                    }
                    None => {
                        write_http_response(
                            &mut stream,
                            404,
                            "Not Found",
                            "application/xml",
                            b"<Error><Code>NoSuchKey</Code></Error>",
                        )
                        .await?;
                    }
                }
            }
            "PUT" => {
                state.objects.lock().unwrap().insert(key, body);
                write_http_response(&mut stream, 200, "OK", "text/plain", b"").await?;
            }
            "DELETE" => {
                let existed = state.objects.lock().unwrap().remove(&key).is_some();
                state.deleted_keys.lock().unwrap().push(key);
                if existed {
                    write_http_response(&mut stream, 204, "No Content", "text/plain", b"").await?;
                } else {
                    write_http_response(
                        &mut stream,
                        404,
                        "Not Found",
                        "application/xml",
                        b"<Error><Code>NoSuchKey</Code></Error>",
                    )
                    .await?;
                }
            }
            _ => {
                write_http_response(&mut stream, 405, "Method Not Allowed", "text/plain", b"")
                    .await?;
            }
        }
        Ok(())
    }

    fn verify_sigv4_server_side(
        state: &MockS3State,
        method: &str,
        raw_path: &str,
        raw_query: &str,
        headers: &BTreeMap<String, String>,
        body: &[u8],
    ) -> bool {
        let Some(auth) = headers.get("authorization") else {
            return false;
        };
        let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
            return false;
        };
        let mut cred = None;
        let mut signed_headers = None;
        let mut signature = None;
        for part in rest.split(',') {
            let p = part.trim();
            if let Some(v) = p.strip_prefix("Credential=") {
                cred = Some(v);
            } else if let Some(v) = p.strip_prefix("SignedHeaders=") {
                signed_headers = Some(v);
            } else if let Some(v) = p.strip_prefix("Signature=") {
                signature = Some(v);
            }
        }
        let (Some(cred), Some(signed_headers), Some(signature)) = (cred, signed_headers, signature)
        else {
            return false;
        };

        let cred_parts: Vec<&str> = cred.split('/').collect();
        if cred_parts.len() != 5 {
            return false;
        }
        let (ak, date_stamp, region, service, term) = (
            cred_parts[0],
            cred_parts[1],
            cred_parts[2],
            cred_parts[3],
            cred_parts[4],
        );
        if ak != state.access_key
            || region != state.region
            || service != S3_SIGV4_SERVICE
            || term != "aws4_request"
        {
            return false;
        }

        let Some(amz_date) = headers.get("x-amz-date") else {
            return false;
        };
        if !amz_date.starts_with(date_stamp) {
            return false;
        }
        let Some(claimed_payload_hash) = headers.get("x-amz-content-sha256") else {
            return false;
        };
        let actual_payload_hash = sha256_hex(body);
        if claimed_payload_hash != &actual_payload_hash {
            return false;
        }

        // Reconstruct CanonicalHeaders strictly from SignedHeaders list.
        let mut canonical_headers = String::new();
        for name in signed_headers.split(';') {
            let Some(val) = headers.get(name) else {
                return false;
            };
            canonical_headers.push_str(name);
            canonical_headers.push(':');
            canonical_headers.push_str(&normalize_header_value(val));
            canonical_headers.push('\n');
        }

        // Re-sort query pairs for canonical query string check.
        let canonical_query = if raw_query.is_empty() {
            String::new()
        } else {
            let mut pairs: Vec<(&str, &str)> = raw_query
                .split('&')
                .map(|p| p.split_once('=').unwrap_or((p, "")))
                .collect();
            pairs.sort_by(|a, b| {
                a.0.as_bytes()
                    .cmp(b.0.as_bytes())
                    .then_with(|| a.1.as_bytes().cmp(b.1.as_bytes()))
            });
            pairs
                .into_iter()
                .map(|(k, v)| format!("{k}={v}"))
                .collect::<Vec<_>>()
                .join("&")
        };

        let canonical_request = format!(
            "{method}\n{raw_path}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{actual_payload_hash}"
        );
        let scope = format!("{date_stamp}/{region}/{service}/aws4_request");
        let string_to_sign = format!(
            "AWS4-HMAC-SHA256\n{amz_date}\n{scope}\n{}",
            sha256_hex(canonical_request.as_bytes())
        );
        let signing_key = derive_sigv4_signing_key(&state.secret_key, date_stamp, region, service);
        let expected_sig = hex_encode(&hmac_sha256(&*signing_key, string_to_sign.as_bytes()));

        constant_time_eq(signature.as_bytes(), expected_sig.as_bytes())
    }

    fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        let mut diff = 0u8;
        for (&x, &y) in a.iter().zip(b.iter()) {
            diff |= x ^ y;
        }
        diff == 0
    }

    fn parse_raw_query_map(raw_query: &str) -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        if raw_query.is_empty() {
            return map;
        }
        for pair in raw_query.split('&') {
            if let Some((k, v)) = pair.split_once('=') {
                map.insert(percent_decode(k), percent_decode(v));
            }
        }
        map
    }

    fn percent_decode(input: &str) -> String {
        let bytes = input.as_bytes();
        let mut out = Vec::with_capacity(bytes.len());
        let mut i = 0;
        while i < bytes.len() {
            if bytes[i] == b'%' && i + 2 < bytes.len() {
                if let (Some(h), Some(l)) = (from_hex(bytes[i + 1]), from_hex(bytes[i + 2])) {
                    out.push((h << 4) | l);
                    i += 3;
                    continue;
                }
            }
            out.push(bytes[i]);
            i += 1;
        }
        String::from_utf8_lossy(&out).into_owned()
    }

    fn from_hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }

    fn xml_escape(s: &str) -> String {
        s.replace('&', "&amp;")
            .replace('<', "&lt;")
            .replace('>', "&gt;")
            .replace('"', "&quot;")
            .replace('\'', "&apos;")
    }

    async fn write_http_response(
        stream: &mut TcpStream,
        status: u16,
        reason: &str,
        content_type: &str,
        body: &[u8],
    ) -> std::io::Result<()> {
        if status == 204 {
            let header = format!("HTTP/1.1 {status} {reason}\r\nConnection: close\r\n\r\n");
            stream.write_all(header.as_bytes()).await?;
            return stream.flush().await;
        }
        let header = format!(
            "HTTP/1.1 {status} {reason}\r\nContent-Type: {content_type}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await?;
        stream.write_all(body).await?;
        stream.flush().await
    }

    fn setup_cluster_pair() -> (
        TempDir,
        SmPaths,
        SmPaths,
        LocalMachineIdentity,
        LocalMachineIdentity,
        String,
    ) {
        let base = TempDir::new().unwrap();
        let dir_a = base.path().join("sm-a");
        let dir_b = base.path().join("sm-b");
        let pkg = base.path().join("seed.smpkg");

        let paths_a = SmPaths::from_root(&dir_a);
        let paths_b = SmPaths::from_root(&dir_b);

        let password = "s3-sync-shared-password".to_string();
        Vault::new(paths_a.clone()).init(&password).unwrap();

        let mig_key = MigrationKey::generate();
        export_package(&paths_a, &pkg, &mig_key, ExportOptions::default()).unwrap();
        import_package(&pkg, &paths_b, &mig_key).unwrap();
        Vault::new(paths_b.clone()).unlock(&password).unwrap();

        let id_a = LocalMachineIdentity::init_cluster(&paths_a, "mac-a").unwrap();
        let id_b =
            LocalMachineIdentity::join_cluster(&paths_b, "linux-b", &id_a.cluster_key).unwrap();

        (base, paths_a, paths_b, id_a, id_b, password)
    }

    fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
        if needle.is_empty() {
            return true;
        }
        haystack.windows(needle.len()).any(|w| w == needle)
    }

    #[tokio::test]
    async fn mock_s3_sigv4_two_node_offline_sync_pagination_tombstone_and_security() {
        let (_base, paths_a, paths_b, id_a, id_b, password) = setup_cluster_pair();

        // Force pagination (`max_keys_per_page = 1`) so ListObjectsV2 ContinuationToken is exercised!
        let server = MockS3Server::start(
            "sm-vault-bucket",
            "us-west-2",
            "AKIA_TEST_KEY_ID",
            "SECRET_TEST_KEY_VALUE_987654321",
            1,
        )
        .await;

        let s3_cfg = S3SyncConfig {
            enabled: true,
            endpoint: Some(server.endpoint.clone()),
            region: Some("us-west-2".into()),
            bucket: Some("sm-vault-bucket".into()),
            prefix: Some("/team-alpha/prod/".into()),
            access_key_secret: Some("sync/s3_ak".into()),
            secret_key_secret: Some("sync/s3_sk".into()),
            path_style: true,
        };
        let creds = S3Credentials::new("AKIA_TEST_KEY_ID", "SECRET_TEST_KEY_VALUE_987654321");

        let vault_a = Vault::new(paths_a.clone());
        let vault_b = Vault::new(paths_b.clone());

        let secret_a = "db/primary_root";
        let secret_a_val = "s3-top-secret-password-A";
        let secret_a_desc = "Primary DB cluster password";
        vault_a
            .set_with_description(
                secret_a,
                SecretKind::Password,
                secret_a_val.into(),
                Some(secret_a_desc.into()),
            )
            .unwrap();
        vault_a
            .set("ephemeral/token", SecretKind::Token, "temp-tok-1".into())
            .unwrap();
        ProfileStore::new(paths_a.clone())
            .set_ssh(SshProfileInput {
                name: "s3-synced-host".into(),
                host: "10.12.34.56".into(),
                port: 22,
                user: "deploy".into(),
                auth: ProfileAuth::Password {
                    secret: secret_a.into(),
                },
                jumps: vec![],
                options: SshOptions::default(),
                description: Some("Synced SSH host".into()),
                via_machine: None,
            })
            .unwrap();

        // 1. Node A pushes while locked.
        vault_a.lock().unwrap();
        let rep_a1 = sync_via_s3(&paths_a, &s3_cfg, &creds).await.unwrap();
        assert!(rep_a1.pushed);
        assert!(rep_a1.pulled_peers.is_empty());
        assert_eq!(
            rep_a1.uploaded_key,
            format!("team-alpha/prod/bundles/{}.smsync", id_a.machine_id)
        );
        assert!(rep_a1.bytes_uploaded > 64);

        // 2. Node B adds its own secret offline, locks, then syncs via S3.
        vault_b
            .set("api/anthropic", SecretKind::Token, "sk-ant-secret-B".into())
            .unwrap();
        vault_b.lock().unwrap();

        let rep_b1 = sync_via_s3(&paths_b, &s3_cfg, &creds).await.unwrap();
        assert!(rep_b1.pushed);
        assert_eq!(rep_b1.pulled_peers, vec![id_a.machine_id.clone()]);
        assert_eq!(rep_b1.total_merge.secrets_added, 2);
        assert_eq!(rep_b1.total_merge.profiles_added, 1);

        // 3. Node A syncs again: ListObjectsV2 now has 2 objects across 2 pages (`max_keys_per_page = 1`)!
        let rep_a2 = sync_via_s3(&paths_a, &s3_cfg, &creds).await.unwrap();
        assert_eq!(rep_a2.pulled_peers, vec![id_b.machine_id.clone()]);
        assert_eq!(rep_a2.total_merge.secrets_added, 1);

        vault_a.unlock(&password).unwrap();
        vault_b.unlock(&password).unwrap();
        assert_eq!(vault_a.get(secret_a).unwrap().value(), secret_a_val);
        assert_eq!(vault_b.get(secret_a).unwrap().value(), secret_a_val);
        assert_eq!(
            vault_a.get("api/anthropic").unwrap().value(),
            "sk-ant-secret-B"
        );
        assert_eq!(
            vault_b.get("ephemeral/token").unwrap().value(),
            "temp-tok-1"
        );

        // 4. Delete tombstone propagation: Node A deletes `ephemeral/token` and syncs; Node B pulls and deletes it.
        vault_a.rm("ephemeral/token").unwrap();
        sync_via_s3(&paths_a, &s3_cfg, &creds).await.unwrap();
        let rep_b2 = sync_via_s3(&paths_b, &s3_cfg, &creds).await.unwrap();
        assert_eq!(rep_b2.total_merge.secrets_deleted, 1);
        assert!(matches!(
            vault_b.get("ephemeral/token"),
            Err(sm_core::Error::NotFound(_))
        ));

        // Every request so far passed strict server-side SigV4 verification!
        assert!(server.state.verified_requests.load(Ordering::SeqCst) >= 8);
        assert_eq!(server.state.rejected_requests.load(Ordering::SeqCst), 0);

        // Verify stored objects in S3 leak ZERO secret names, plaintexts, descriptions, or cluster_key.
        {
            let objs = server.state.objects.lock().unwrap();
            assert_eq!(objs.len(), 2);
            for (k, v) in objs.iter() {
                assert!(k.starts_with("team-alpha/prod/bundles/"));
                assert_eq!(&v[..8], SYNC_ENVELOPE_MAGIC);
                for forbidden in [
                    secret_a.as_bytes(),
                    secret_a_val.as_bytes(),
                    secret_a_desc.as_bytes(),
                    b"sk-ant-secret-B",
                    b"10.12.34.56",
                    b"s3-synced-host",
                    id_a.cluster_key.as_bytes(),
                ] {
                    assert!(
                        !contains_subslice(v, forbidden),
                        "S3 object '{k}' leaked forbidden content"
                    );
                }
            }
        }

        // 5. Wrong S3 secret key -> Mock S3 rejects SigV4 with 403 -> AuthFailed without leaking credentials!
        let bad_creds = S3Credentials::new("AKIA_TEST_KEY_ID", "WRONG_SECRET_KEY_SHOULD_NOT_LEAK");
        let auth_err = sync_via_s3(&paths_a, &s3_cfg, &bad_creds)
            .await
            .unwrap_err();
        assert!(matches!(auth_err, SyncStoreError::AuthFailed(_)));
        let err_msg = auth_err.to_string();
        assert!(!err_msg.contains("WRONG_SECRET_KEY_SHOULD_NOT_LEAK"));
        assert!(!err_msg.contains("AWS4-HMAC-SHA256"));
        assert!(server.state.rejected_requests.load(Ordering::SeqCst) >= 1);

        // 6. Wrong cluster_key on Node C -> rejected without polluting Node C vault!
        let dir_c = TempDir::new().unwrap();
        let paths_c = SmPaths::from_root(dir_c.path());
        Vault::new(paths_c.clone()).init("c-pass").unwrap();
        Vault::new(paths_c.clone())
            .set("c/local", SecretKind::Token, "c-val".into())
            .unwrap();
        let _id_c = LocalMachineIdentity::init_cluster(&paths_c, "node-c").unwrap();
        let err_c = sync_via_s3(&paths_c, &s3_cfg, &creds).await.unwrap_err();
        assert!(matches!(err_c, SyncStoreError::AuthFailed(_)));
        assert_eq!(Vault::new(paths_c.clone()).list().unwrap().len(), 1);
        assert_eq!(
            Vault::new(paths_c.clone()).get("c/local").unwrap().value(),
            "c-val"
        );

        // 7. Tampered ciphertext in S3 -> rejected cleanly without polluting Node B vault!
        let key_a = format!("team-alpha/prod/bundles/{}.smsync", id_a.machine_id);
        {
            let mut objs = server.state.objects.lock().unwrap();
            let blob = objs.get_mut(&key_a).unwrap();
            let last = blob.len() - 1;
            blob[last] ^= 0xff;
        }
        let before_b = vault_b.list().unwrap();
        let tamper_err = sync_via_s3(&paths_b, &s3_cfg, &creds).await.unwrap_err();
        assert!(matches!(tamper_err, SyncStoreError::AuthFailed(_)));
        assert_eq!(vault_b.list().unwrap(), before_b);
    }

    #[test]
    fn sigv4_session_token_and_virtual_hosted_ip_rejection() {
        let creds =
            S3Credentials::new("AKIA_STS", "SECRET_STS").with_session_token("FwoGZXIvYXdzE");
        let oss_ep = Url::parse("https://oss-cn-beijing.aliyuncs.com").unwrap();
        let signed = sign_s3_request_at(
            "PUT",
            &oss_ep,
            "cn-beijing",
            "my-sm-bucket",
            Some("bundles/node-1.smsync"),
            false,
            &[],
            &[],
            b"SMSYNC1\0payload",
            &creds,
            "20261220T143842Z",
        )
        .unwrap();
        assert_eq!(signed.host, "my-sm-bucket.oss-cn-beijing.aliyuncs.com");
        assert_eq!(
            signed.url,
            "https://my-sm-bucket.oss-cn-beijing.aliyuncs.com/bundles/node-1.smsync"
        );
        assert_eq!(
            signed.signed_headers,
            "host;x-amz-content-sha256;x-amz-date;x-amz-security-token"
        );
        assert!(signed
            .headers
            .iter()
            .any(|(k, v)| k == "x-amz-security-token" && v.as_str() == "FwoGZXIvYXdzE"));

        // IP endpoint with path_style=false returns InvalidConfig instead of generating invalid host.
        let ip_ep = Url::parse("http://127.0.0.1:9000").unwrap();
        assert!(matches!(
            sign_s3_request_at(
                "GET",
                &ip_ep,
                "us-east-1",
                "bucket",
                None,
                false,
                &[],
                &[],
                b"",
                &creds,
                "20261220T143842Z",
            ),
            Err(SyncStoreError::InvalidConfig(_))
        ));
    }

    #[tokio::test]
    async fn mock_s3_sigv4_prunes_retired_machine_zombie_bundle_and_node_c_skips_it() {
        let (base, paths_a, paths_b, id_a, id_b, password) = setup_cluster_pair();

        sm_core::MachineStore::new(paths_a.clone())
            .upsert(id_a.to_machine_record(None, None, false).unwrap())
            .unwrap();
        sm_core::MachineStore::new(paths_b.clone())
            .upsert(id_b.to_machine_record(None, None, false).unwrap())
            .unwrap();
        Vault::new(paths_a.clone())
            .set("s3/secret_a", SecretKind::Token, "val-a".into())
            .unwrap();
        Vault::new(paths_b.clone())
            .set("s3/secret_b", SecretKind::Token, "val-b".into())
            .unwrap();

        let server = MockS3Server::start(
            "gc-bucket",
            "us-east-1",
            "AKIA_GC_KEY",
            "SECRET_GC_KEY_1234567890",
            2,
        )
        .await;
        let s3_cfg = S3SyncConfig {
            enabled: true,
            endpoint: Some(server.endpoint.clone()),
            region: Some("us-east-1".into()),
            bucket: Some("gc-bucket".into()),
            prefix: Some("cluster-1".into()),
            access_key_secret: None,
            secret_key_secret: None,
            path_style: true,
        };
        let creds = S3Credentials::new("AKIA_GC_KEY", "SECRET_GC_KEY_1234567890");

        // 1. Node A and Node B sync with each other via Mock S3.
        sync_via_s3(&paths_a, &s3_cfg, &creds).await.unwrap();
        sync_via_s3(&paths_b, &s3_cfg, &creds).await.unwrap();
        let rep_a_pre = sync_via_s3(&paths_a, &s3_cfg, &creds).await.unwrap();
        assert_eq!(rep_a_pre.pulled_peers, vec![id_b.machine_id.clone()]);
        assert!(rep_a_pre.pruned_bundles.is_empty());

        let key_a = format!("cluster-1/bundles/{}.{SYNC_BUNDLE_EXT}", id_a.machine_id);
        let key_b = format!("cluster-1/bundles/{}.{SYNC_BUNDLE_EXT}", id_b.machine_id);
        {
            let objs = server.state.objects.lock().unwrap();
            assert!(objs.contains_key(&key_a));
            assert!(objs.contains_key(&key_b));
        }

        // 2. Node A retires Node B (`linux-b`) and syncs: S3 must receive a SigV4-verified DELETE.
        sm_core::MachineStore::new(paths_a.clone())
            .remove("linux-b")
            .unwrap();
        let rep_gc = sync_via_s3(&paths_a, &s3_cfg, &creds).await.unwrap();
        assert!(rep_gc.pushed);
        assert_eq!(rep_gc.pruned_bundles, vec![id_b.machine_id.clone()]);
        assert!(
            !rep_gc.pulled_peers.contains(&id_b.machine_id),
            "retired peer must not be downloaded or merged"
        );
        {
            let objs = server.state.objects.lock().unwrap();
            assert!(objs.contains_key(&key_a));
            assert!(
                !objs.contains_key(&key_b),
                "retired S3 bundle {key_b} must be physically deleted"
            );
        }
        {
            let deleted = server.state.deleted_keys.lock().unwrap();
            assert_eq!(*deleted, vec![key_b.clone()]);
        }
        assert_eq!(server.state.rejected_requests.load(Ordering::SeqCst), 0);

        // 3. New Node C syncs from the same S3 bucket: must not pull retired `id_b`.
        let dir_c = base.path().join("sm-c");
        let paths_c = SmPaths::from_root(&dir_c);
        let pkg_c = base.path().join("seed-c.smpkg");
        let mig_key_c = MigrationKey::generate();
        export_package(&paths_a, &pkg_c, &mig_key_c, ExportOptions::default()).unwrap();
        import_package(&pkg_c, &paths_c, &mig_key_c).unwrap();
        Vault::new(paths_c.clone()).unlock(&password).unwrap();
        let id_c =
            LocalMachineIdentity::join_cluster(&paths_c, "node-c", &id_a.cluster_key).unwrap();
        sm_core::MachineStore::new(paths_c.clone())
            .upsert(id_c.to_machine_record(None, None, false).unwrap())
            .unwrap();

        let rep_c = sync_via_s3(&paths_c, &s3_cfg, &creds).await.unwrap();
        assert_eq!(rep_c.pulled_peers, vec![id_a.machine_id.clone()]);
        assert!(!rep_c.pulled_peers.contains(&id_b.machine_id));
        let machines_c: Vec<String> = sm_core::MachineStore::new(paths_c.clone())
            .list()
            .unwrap()
            .into_iter()
            .map(|m| m.machine_id)
            .collect();
        assert!(!machines_c.contains(&id_b.machine_id));
        assert!(machines_c.contains(&id_a.machine_id));
        assert!(machines_c.contains(&id_c.machine_id));

        // 4. Verify `delete_s3_object` treats 404 Not Found as idempotent success and rejects bad SigV4.
        let resolved = ResolvedS3Target::from_config(&s3_cfg).unwrap();
        let client = build_s3_http_client(&resolved.endpoint_url).unwrap();
        delete_s3_object(&client, &resolved, &creds, &key_b)
            .await
            .unwrap();
        let bad_creds = S3Credentials::new("AKIA_GC_KEY", "WRONG_DELETE_SECRET");
        let bad_err = delete_s3_object(&client, &resolved, &bad_creds, &key_a)
            .await
            .unwrap_err();
        assert!(matches!(bad_err, SyncStoreError::AuthFailed(_)));
        assert!(!bad_err.to_string().contains("WRONG_DELETE_SECRET"));

        // 5. Indirect tombstone discovery: re-insert zombie `key_b` into S3; fresh Node D without
        // the local tombstone merges `key_a`, discovers the tombstone, and deletes `key_b`.
        let zombie_blob = seal_sync_bundle(
            &export_sync_bundle(&paths_b).unwrap(),
            &id_a.cluster_key_bytes().unwrap(),
        )
        .unwrap();
        server
            .state
            .objects
            .lock()
            .unwrap()
            .insert(key_b.clone(), zombie_blob);

        let dir_d = base.path().join("sm-d");
        let paths_d = SmPaths::from_root(&dir_d);
        let pkg_d = base.path().join("seed-d.smpkg");
        let mig_key_d = MigrationKey::generate();
        export_package(&paths_b, &pkg_d, &mig_key_d, ExportOptions::default()).unwrap();
        import_package(&pkg_d, &paths_d, &mig_key_d).unwrap();
        Vault::new(paths_d.clone()).unlock(&password).unwrap();
        let _id_d =
            LocalMachineIdentity::join_cluster(&paths_d, "node-d", &id_a.cluster_key).unwrap();

        let rep_d = sync_via_s3(&paths_d, &s3_cfg, &creds).await.unwrap();
        assert_eq!(rep_d.pruned_bundles, vec![id_b.machine_id.clone()]);
        assert!(!server.state.objects.lock().unwrap().contains_key(&key_b));
    }
}
