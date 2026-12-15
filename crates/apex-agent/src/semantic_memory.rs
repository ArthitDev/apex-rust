//! Cross-task semantic memory: SSRF-safe embedding clients, a deterministic
//! local fallback embedder, and the memory distillation / recall helpers used
//! by the planner and the `recall_similar_memory` tool.
//!
//! Two embedding backends sit behind a single [`Embedder`] trait:
//!
//! * [`LocalHashEmbedder`] — zero network, zero cost, always available. A
//!   deterministic 256-dim L2-normalized feature-hashing embedder that needs no
//!   API key, so cross-task recall works out-of-the-box.
//! * [`RemoteOpenAiEmbedder`] — opt-in OpenAI-compatible `/v1/embeddings`
//!   client. The endpoint URL is validated strictly against the same
//!   non-public-address policy the server applies to LLM endpoints (reusing the
//!   `apex_sandbox` IP helpers), cross-origin redirects are disabled, and the
//!   request is bounded by timeout and maximum response size. API keys are
//!   never logged.

use std::collections::HashSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::sync::OnceLock;
use std::time::Duration;

use async_trait::async_trait;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use apex_sandbox::never::{nat64_embedded_v4, unmap_ip};
use apex_sandbox::policy::is_default_denied_addr;

use crate::core::{obj_schema, str_prop};

/// Dimensionality of every embedding this module produces or accepts.
pub const EMBED_DIM: usize = 256;

/// Model name recorded for embeddings produced by [`LocalHashEmbedder`].
pub const LOCAL_MODEL_NAME: &str = "apex-local-hash-v1";

/// Default model name for [`RemoteOpenAiEmbedder`] when none is configured.
pub const DEFAULT_REMOTE_MODEL: &str = "text-embedding-3-small";

/// [`MemoryRecord::entry_kind`] value for a distilled finding.
pub const ENTRY_KIND_FINDING: &str = "finding";
/// [`MemoryRecord::entry_kind`] value for a distilled lesson.
pub const ENTRY_KIND_LESSON: &str = "lesson";

/// Confidence assigned to distilled lessons (they are operator/agent lessons,
/// not raw evidence).
pub const LESSON_DEFAULT_CONFIDENCE: f32 = 0.9;

/// Environment variable naming the OpenAI-compatible embeddings base URL
/// (e.g. `https://api.openai.com/v1` or `http://127.0.0.1:11434/v1`).
pub const EMBEDDING_BASE_URL_ENV: &str = "APEX_EMBEDDING_BASE_URL";
/// Environment variable holding the API key (optional; never logged).
pub const EMBEDDING_API_KEY_ENV: &str = "APEX_EMBEDDING_API_KEY";
/// Environment variable naming the embedding model.
pub const EMBEDDING_MODEL_ENV: &str = "APEX_EMBEDDING_MODEL";
/// Shared private-endpoint allowlist (host or `host:port`, comma-separated).
pub const LLM_PRIVATE_ENDPOINTS_ENV: &str = "APEX_LLM_PRIVATE_ENDPOINTS";

/// Total request timeout for a remote embedding call.
const EMBED_TIMEOUT: Duration = Duration::from_secs(30);
/// Connection timeout for a remote embedding call.
const EMBED_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// Maximum response body size accepted from an embedding endpoint (4 MiB).
const MAX_RESPONSE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum number of redirect hops followed before failing.
const MAX_REDIRECTS: usize = 5;

// ---------------------------------------------------------------------------
// Embedder trait
// ---------------------------------------------------------------------------

/// A pluggable text embedder. Implementations must be `Send + Sync` so they can
/// be shared behind an `Arc<dyn Embedder>`.
#[async_trait]
pub trait Embedder: Send + Sync {
    /// Identifier recorded alongside an embedding for traceability.
    fn model_name(&self) -> &str;

    /// Embed `text` into a dense `Vec<f32>`. Implementations must return a
    /// deterministic vector for a fixed model + input.
    async fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>>;
}

// ---------------------------------------------------------------------------
// LocalHashEmbedder
// ---------------------------------------------------------------------------

/// Deterministic feature-hashing embedder with no external dependencies.
///
/// Features are word tokens, character trigrams, and security-domain
/// normalizations (CVE/CWE identifiers, URL paths) that survive punctuation
/// stripping. Each feature hashes into a signed 256-dim bucket via FNV-1a, and
/// the resulting vector is L2-normalized to unit length.
#[derive(Clone, Debug, Default)]
pub struct LocalHashEmbedder;

impl LocalHashEmbedder {
    pub fn new() -> Self {
        LocalHashEmbedder
    }

    /// Synchronous embedding (the hash embedder performs no I/O).
    pub fn embed_sync(&self, text: &str) -> Vec<f32> {
        hash_embed(text)
    }
}

#[async_trait]
impl Embedder for LocalHashEmbedder {
    fn model_name(&self) -> &str {
        LOCAL_MODEL_NAME
    }

    async fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        Ok(hash_embed(text))
    }
}

/// FNV-1a 64-bit. Stable across platforms and Rust versions, so embeddings are
/// reproducible independent of `std`'s (version-sensitive) `DefaultHasher`.
fn fnv1a(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0000_0100_0000_01b3);
    }
    h
}

fn cve_cwe_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"cve-\d{4}-\d{4,}|cwe-\d+").expect("valid CVE/CWE regex"))
}

fn path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| Regex::new(r"/[a-z0-9._~!$&'()*+,;=:@%-]*").expect("valid path regex"))
}

/// Security-domain feature extraction: lowercase, strip punctuation, but keep
/// CVE/CWE identifiers atomic, keep HTTP verbs (alphanumeric words) and paths.
fn feature_tokens(text: &str) -> Vec<String> {
    let lower = text.to_lowercase();
    let mut feats = Vec::new();

    // CVE / CWE identifiers survive hyphen stripping as atomic tokens.
    for m in cve_cwe_re().find_iter(&lower) {
        feats.push(m.as_str().to_string());
    }

    // URL paths: keep the full path plus each slash-separated segment.
    for m in path_re().find_iter(&lower) {
        let p = m.as_str();
        feats.push(p.to_string());
        for seg in p.split('/').filter(|s| !s.is_empty()) {
            feats.push(seg.to_string());
        }
    }

    // Word tokens (covers HTTP verbs and ordinary vocabulary).
    for w in lower
        .split(|c: char| !c.is_alphanumeric())
        .filter(|s| !s.is_empty())
    {
        feats.push(w.to_string());
    }

    // Character trigrams over the alphanumeric skeleton capture sub-word
    // signal ("sql", "inj", "xss") that full-word tokens miss.
    let skeleton: Vec<char> = lower.chars().filter(|c| c.is_alphanumeric()).collect();
    if skeleton.len() >= 3 {
        for i in 0..=(skeleton.len() - 3) {
            feats.push(format!("3:{}{}{}", skeleton[i], skeleton[i + 1], skeleton[i + 2]));
        }
    }

    feats
}

/// Deterministic 256-dim L2-normalized feature-hash embedding.
fn hash_embed(text: &str) -> Vec<f32> {
    let mut v = vec![0.0f32; EMBED_DIM];
    for feat in feature_tokens(text) {
        let h = fnv1a(feat.as_bytes());
        let bucket = (h % EMBED_DIM as u64) as usize;
        let sign = if (h >> 63) & 1 == 0 { 1.0f32 } else { -1.0f32 };
        v[bucket] += sign;
    }
    let norm = v.iter().map(|x| x * x).sum::<f32>().sqrt();
    if norm > 0.0 {
        for x in v.iter_mut() {
            *x /= norm;
        }
    }
    v
}

/// Cosine similarity between two embedding vectors. Returns `0.0` for an empty
/// vector; zips to the shorter length if the two differ.
pub fn cosine_similarity(a: &[f32], b: &[f32]) -> f32 {
    let (mut dot, mut na, mut nb) = (0.0f32, 0.0f32, 0.0f32);
    for (x, y) in a.iter().zip(b.iter()) {
        dot += x * y;
        na += x * x;
        nb += y * y;
    }
    let denom = na.sqrt() * nb.sqrt();
    if denom <= 0.0 {
        0.0
    } else {
        dot / denom
    }
}

// ---------------------------------------------------------------------------
// RemoteOpenAiEmbedder (opt-in OpenAI-compatible /v1/embeddings)
// ---------------------------------------------------------------------------

/// OpenAI-compatible embedding client with SSRF-safe endpoint validation.
///
/// The endpoint URL is checked against the non-public-address policy (loopback,
/// RFC1918, CGNAT, link-local, cloud metadata, IPv4-mapped IPv6, NAT64, 6to4)
/// before any request is sent, a dial-time DNS resolver re-checks every resolved
/// address (DNS-rebinding guard), cross-origin redirects are refused, and the
/// request is bounded by a total timeout and a maximum response size.
pub struct RemoteOpenAiEmbedder {
    base_url: String,
    // Intentionally not `Debug`: the API key must never be logged or printed.
    api_key: Option<String>,
    model: String,
    client: reqwest::Client,
}

impl RemoteOpenAiEmbedder {
    /// Build an embedder against `base_url`, validating it against the SSRF
    /// policy with `allow_raw` (`APEX_LLM_PRIVATE_ENDPOINTS`) as the allowlist.
    pub fn new(
        base_url: &str,
        api_key: Option<String>,
        model: &str,
        allow_raw: &str,
    ) -> Result<Self, String> {
        validate_embedding_endpoint_url_with(base_url, allow_raw)?;
        let client = build_embedding_client(base_url, allow_raw)?;
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            api_key,
            model: model.trim().to_string(),
            client,
        })
    }

    /// Build an embedder from the environment. Returns `Ok(None)` when
    /// `APEX_EMBEDDING_BASE_URL` is unset (embedding is opt-in).
    pub fn from_env() -> Result<Option<Self>, String> {
        let base_url = std::env::var(EMBEDDING_BASE_URL_ENV).unwrap_or_default();
        let base_url = base_url.trim();
        if base_url.is_empty() {
            return Ok(None);
        }
        let api_key = std::env::var(EMBEDDING_API_KEY_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty());
        let model = std::env::var(EMBEDDING_MODEL_ENV)
            .ok()
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| DEFAULT_REMOTE_MODEL.to_string());
        let allow_raw = std::env::var(LLM_PRIVATE_ENDPOINTS_ENV).unwrap_or_default();
        Self::new(base_url, api_key, &model, &allow_raw).map(Some)
    }
}

#[async_trait]
impl Embedder for RemoteOpenAiEmbedder {
    fn model_name(&self) -> &str {
        &self.model
    }

    async fn embed(&self, text: &str) -> anyhow::Result<Vec<f32>> {
        let endpoint = format!("{}/embeddings", self.base_url);
        let body = json!({ "model": self.model, "input": text });
        let mut req = self.client.post(&endpoint).json(&body);
        if let Some(key) = &self.api_key {
            req = req.bearer_auth(key);
        }
        let resp = req
            .send()
            .await
            .map_err(|e| anyhow::anyhow!("embedding request to {endpoint} failed: {e}"))?;
        let status = resp.status();
        let bytes = read_bounded(resp, MAX_RESPONSE_BYTES).await?;
        if !status.is_success() {
            // Truncate and never include the Authorization header / API key.
            let preview: String = String::from_utf8_lossy(&bytes).chars().take(400).collect();
            anyhow::bail!("embedding endpoint returned {status}: {preview}");
        }
        let parsed: Value = serde_json::from_slice(&bytes)
            .map_err(|e| anyhow::anyhow!("invalid embedding response JSON: {e}"))?;
        let arr = parsed
            .get("data")
            .and_then(|d| d.get(0))
            .and_then(|d| d.get("embedding"))
            .and_then(|e| e.as_array())
            .ok_or_else(|| anyhow::anyhow!("embedding response missing data[0].embedding"))?;
        let out: Vec<f32> = arr
            .iter()
            .map(|x| x.as_f64().unwrap_or(0.0) as f32)
            .collect();
        if out.is_empty() {
            anyhow::bail!("embedding response returned an empty vector");
        }
        Ok(out)
    }
}

/// Read a response body up to `max` bytes, streaming so a hostile or
/// misconfigured endpoint cannot exhaust memory.
async fn read_bounded(resp: reqwest::Response, max: usize) -> anyhow::Result<Vec<u8>> {
    use futures::StreamExt;
    let mut body = Vec::new();
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| anyhow::anyhow!("reading embedding response failed: {e}"))?;
        if body.len() + chunk.len() > max {
            anyhow::bail!("embedding response exceeds {max} bytes");
        }
        body.extend_from_slice(&chunk);
    }
    Ok(body)
}

// ---------------------------------------------------------------------------
// SSRF endpoint validation (mirrors apex-server LLM endpoint policy)
// ---------------------------------------------------------------------------

/// Parse the allowlist env string into lowercased `host` / `host:port` entries.
fn allow_set(raw: &str) -> HashSet<String> {
    raw.split(',')
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
        .collect()
}

/// True when `ip` is not a public address an embedding endpoint may reach.
/// IPv4-mapped IPv6 is judged by its IPv4 address; NAT64 (`64:ff9b::/96`) and
/// 6to4 (`2002::/16`) by the IPv4 address they embed. Reuses the `apex_sandbox`
/// helpers rather than re-deriving IP ranges.
fn embedding_ip_is_private(ip: IpAddr) -> bool {
    let ip = unmap_ip(ip);
    if let IpAddr::V6(v6) = ip {
        if let Some(v4) = nat64_embedded_v4(v6) {
            return is_default_denied_addr(IpAddr::V4(v4));
        }
        // 6to4 (RFC 3056): extract the embedded IPv4 address from the 2002::/16
        // prefix. `is_default_denied_addr` also blocks the whole 2002::/16 range
        // directly; this branch keeps the error's underlying address accurate.
        let segs = v6.segments();
        if segs[0] == 0x2002 {
            let inner = Ipv4Addr::new(
                (segs[1] >> 8) as u8,
                segs[1] as u8,
                (segs[2] >> 8) as u8,
                segs[2] as u8,
            );
            return is_default_denied_addr(IpAddr::V4(inner));
        }
    }
    is_default_denied_addr(ip)
}

/// A parsed endpoint target shared by validation and the redirect policy.
struct EmbeddingTarget {
    host: String,
    port: u16,
    host_port: String,
}

fn embedding_target(raw: &str) -> Option<Result<EmbeddingTarget, String>> {
    let raw = raw.trim();
    if raw.is_empty() {
        return None;
    }
    Some((|| {
        let u = url::Url::parse(raw)
            .map_err(|e| format!("invalid embedding endpoint URL: {e}"))?;
        match u.scheme() {
            "http" | "https" => {}
            other => {
                return Err(format!(
                    "embedding endpoint must use http or https, got {other:?}"
                ));
            }
        }
        let Some(host_raw) = u.host_str() else {
            return Err("invalid embedding endpoint URL: missing host".to_string());
        };
        // Trim IPv6 brackets and the FQDN root dot so `localhost.` and `[::1]`
        // are judged like their canonical forms.
        let host = host_raw
            .trim_start_matches('[')
            .trim_end_matches(']')
            .trim_end_matches('.')
            .to_ascii_lowercase();
        // Canonicalize an IPv4-mapped IPv6 host to its IPv4 form.
        let host = match host.parse::<IpAddr>() {
            Ok(ip) => unmap_ip(ip).to_string(),
            Err(_) => host,
        };
        let port = u.port_or_known_default().unwrap_or(match u.scheme() {
            "https" => 443,
            _ => 80,
        });
        let host_port = if host.contains(':') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        Ok(EmbeddingTarget { host, port, host_port })
    })())
}

/// Ollama's documented local endpoint, allowed without an explicit allowlist.
fn embedding_target_is_ollama(t: &EmbeddingTarget) -> bool {
    (t.host == "127.0.0.1" || t.host == "localhost") && t.port == 11434
}

fn embedding_target_is_non_public(t: &EmbeddingTarget) -> bool {
    match t.host.parse::<IpAddr>() {
        Ok(ip) => embedding_ip_is_private(ip),
        Err(_) => t.host == "localhost" || !t.host.contains('.'),
    }
}

/// Synchronous URL guard: refuses a literal non-public host unless it is the
/// Ollama default or explicitly allowlisted.
pub fn validate_embedding_endpoint_url_with(url: &str, allow_raw: &str) -> Result<(), String> {
    let allow = allow_set(allow_raw);
    let t = embedding_target(url).ok_or_else(|| "empty embedding endpoint URL".to_string())??;
    if embedding_target_is_ollama(&t) {
        return Ok(());
    }
    let allowed = allow.contains(&t.host_port) || allow.contains(&t.host);
    if embedding_target_is_non_public(&t) && !allowed {
        return Err(format!(
            "embedding endpoint targets non-public address {}; allowlist it in {LLM_PRIVATE_ENDPOINTS_ENV}",
            t.host_port
        ));
    }
    Ok(())
}

/// [`validate_embedding_endpoint_url_with`] using the process allowlist env.
pub fn validate_embedding_endpoint_url(url: &str) -> Result<(), String> {
    let allow_raw = std::env::var(LLM_PRIVATE_ENDPOINTS_ENV).unwrap_or_default();
    validate_embedding_endpoint_url_with(url, &allow_raw)
}

/// Hosts the client may dial even when they resolve to a non-public address:
/// the Ollama default and any allowlisted host.
fn embedding_allowed_dial_hosts(base_url: &str, allow: &HashSet<String>) -> HashSet<String> {
    let mut hosts = HashSet::new();
    if let Some(Ok(t)) = embedding_target(base_url) {
        if embedding_target_is_ollama(&t)
            || allow.contains(&t.host_port)
            || allow.contains(&t.host)
        {
            hosts.insert(t.host);
        }
    }
    hosts
}

#[derive(Debug)]
struct EmbeddingDnsError(String);

impl std::fmt::Display for EmbeddingDnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for EmbeddingDnsError {}

/// Re-checks every address actually dialed against the policy so a public name
/// cannot be pointed at an internal address at connection time (DNS rebinding).
fn check_embedding_addrs(
    host: &str,
    addrs: &[SocketAddr],
    allowed: bool,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    if addrs.is_empty() {
        return Err(Box::new(EmbeddingDnsError(format!(
            "embedding endpoint host {host:?} resolved to no address"
        ))));
    }
    if !allowed {
        for sa in addrs {
            if embedding_ip_is_private(sa.ip()) {
                return Err(Box::new(EmbeddingDnsError(format!(
                    "embedding endpoint refuses to dial non-public address {} (host {host})",
                    sa.ip()
                ))));
            }
        }
    }
    Ok(())
}

/// reqwest resolver mirroring the server's `LlmSsrfResolver`.
struct EmbeddingSsrfResolver {
    allowed_hosts: HashSet<String>,
}

impl reqwest::dns::Resolve for EmbeddingSsrfResolver {
    fn resolve(&self, name: reqwest::dns::Name) -> reqwest::dns::Resolving {
        let host = name.as_str().to_string();
        let allowed = self.allowed_hosts.contains(&host);
        Box::pin(async move {
            let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
                vec![SocketAddr::new(ip, 0)]
            } else {
                tokio::net::lookup_host((host.as_str(), 0))
                    .await
                    .map_err(|e| {
                        Box::new(EmbeddingDnsError(format!(
                            "embedding endpoint DNS lookup failed for {host:?}: {e}"
                        ))) as Box<dyn std::error::Error + Send + Sync>
                    })?
                    .collect()
            };
            check_embedding_addrs(&host, &addrs, allowed)?;
            Ok(Box::new(addrs.into_iter()) as reqwest::dns::Addrs)
        })
    }
}

/// Refuses redirects to a different origin, or to any non-public address, and
/// caps the hop count.
fn embedding_redirect_policy(origin: String, allow: HashSet<String>) -> reqwest::redirect::Policy {
    reqwest::redirect::Policy::custom(move |attempt| {
        if attempt.previous().len() >= MAX_REDIRECTS {
            return attempt.error("too many embedding redirects");
        }
        match check_embedding_redirect(attempt.url().as_str(), &origin, &allow) {
            Ok(()) => attempt.follow(),
            Err(err) => attempt.error(err),
        }
    })
}

fn check_embedding_redirect(
    url: &str,
    origin: &str,
    allow: &HashSet<String>,
) -> Result<(), String> {
    let t = embedding_target(url).ok_or_else(|| "embedding redirect has no host".to_string())??;
    let allowed = allow.contains(&t.host_port) || allow.contains(&t.host);
    // Cross-origin redirects are disabled: only the original origin or an
    // explicitly allowlisted host may be followed.
    if t.host_port != origin && !allowed {
        return Err(format!(
            "embedding redirect blocked: cross-origin target {}",
            t.host_port
        ));
    }
    // Defense in depth: never follow a redirect to a non-public address.
    if embedding_target_is_non_public(&t) && !allowed && !embedding_target_is_ollama(&t) {
        return Err(format!(
            "embedding redirect targets non-public address {}",
            t.host_port
        ));
    }
    Ok(())
}

/// Build the guarded reqwest client for an embedding endpoint.
fn build_embedding_client(base_url: &str, allow_raw: &str) -> Result<reqwest::Client, String> {
    let allow = allow_set(allow_raw);
    let origin = embedding_target(base_url)
        .ok_or_else(|| "empty embedding endpoint URL".to_string())??
        .host_port;
    let allowed_hosts = embedding_allowed_dial_hosts(base_url, &allow);
    reqwest::Client::builder()
        .dns_resolver(Arc::new(EmbeddingSsrfResolver { allowed_hosts }))
        .redirect(embedding_redirect_policy(origin, allow))
        .connect_timeout(EMBED_CONNECT_TIMEOUT)
        .timeout(EMBED_TIMEOUT)
        .build()
        .map_err(|e| format!("failed to build embedding HTTP client: {e}"))
}

// ---------------------------------------------------------------------------
// Memory distillation & formatting
// ---------------------------------------------------------------------------

/// A distilled cross-task memory candidate, ready to persist. The `embedding`
/// is produced by the configured embedder and drives similarity recall.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct MemoryRecord {
    pub title: String,
    pub content: String,
    pub tags: Vec<String>,
    pub tech_stack: Vec<String>,
    pub entry_kind: String,
    pub embedding: Vec<f32>,
    pub embedding_model: String,
    pub confidence: f32,
}

/// A recalled memory with its similarity score, for planner consumption.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RecallItem {
    pub id: i64,
    pub title: String,
    pub content: String,
    pub tags: Vec<String>,
    pub entry_kind: String,
    pub score: f32,
}

fn clean_strings(items: &[String]) -> Vec<String> {
    let mut seen = HashSet::new();
    let mut out = Vec::new();
    for it in items {
        let t = it.trim().to_string();
        if !t.is_empty() && seen.insert(t.clone()) {
            out.push(t);
        }
    }
    out
}

fn memory_corpus(title: &str, content: &str, tags: &[String], tech_stack: &[String]) -> String {
    let mut parts = vec![title.trim().to_string(), content.trim().to_string()];
    parts.extend(clean_strings(tags));
    parts.extend(clean_strings(tech_stack));
    parts.into_iter().filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ")
}

/// Distill a finding into a [`MemoryRecord`] whose embedding is computed over
/// title + summary + tags + tech stack.
pub async fn distill_finding_to_memory(
    embedder: &dyn Embedder,
    title: &str,
    summary: &str,
    tags: &[String],
    tech_stack: &[String],
    confidence: f32,
) -> anyhow::Result<MemoryRecord> {
    let corpus = memory_corpus(title, summary, tags, tech_stack);
    let embedding = embedder.embed(&corpus).await?;
    Ok(MemoryRecord {
        title: title.trim().to_string(),
        content: summary.trim().to_string(),
        tags: clean_strings(tags),
        tech_stack: clean_strings(tech_stack),
        entry_kind: ENTRY_KIND_FINDING.to_string(),
        embedding,
        embedding_model: embedder.model_name().to_string(),
        confidence: confidence.clamp(0.0, 1.0),
    })
}

/// Distill a lesson into a [`MemoryRecord`]; the title is derived from the
/// first line and confidence is fixed to [`LESSON_DEFAULT_CONFIDENCE`].
pub async fn distill_lesson_to_memory(
    embedder: &dyn Embedder,
    lesson: &str,
    tags: &[String],
    tech_stack: &[String],
) -> anyhow::Result<MemoryRecord> {
    let title = crate::first_line(lesson, 80);
    let corpus = memory_corpus(&title, lesson, tags, tech_stack);
    let embedding = embedder.embed(&corpus).await?;
    Ok(MemoryRecord {
        title,
        content: lesson.trim().to_string(),
        tags: clean_strings(tags),
        tech_stack: clean_strings(tech_stack),
        entry_kind: ENTRY_KIND_LESSON.to_string(),
        embedding,
        embedding_model: embedder.model_name().to_string(),
        confidence: LESSON_DEFAULT_CONFIDENCE,
    })
}

/// Format recalled memories for a planner prompt, each with a provenance tag
/// `[Memory #<id> | kind=… | score=…]`, bounded to `max_chars` (0 = unlimited).
pub fn format_recall_for_planner(hits: &[RecallItem], max_chars: usize) -> String {
    let mut out = String::new();
    for item in hits {
        let block = format_recall_block(item);
        if max_chars > 0 && out.len() + block.len() > max_chars {
            if out.is_empty() {
                return truncate_chars(&block, max_chars);
            }
            break;
        }
        out.push_str(&block);
    }
    out
}

fn format_recall_block(item: &RecallItem) -> String {
    format!(
        "[Memory #{} | kind={} | score={:.3}] {}\n{}\n\n",
        item.id,
        item.entry_kind,
        item.score,
        item.title.trim(),
        item.content.trim()
    )
}

fn truncate_chars(s: &str, max: usize) -> String {
    if max == 0 || s.chars().count() <= max {
        return s.to_string();
    }
    let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

/// JSON definition for the `recall_similar_memory` agent tool.
pub fn recall_memory_tool_definition() -> Value {
    let mut props = Map::new();
    props.insert(
        "query".to_string(),
        str_prop(
            "Free-text query describing what to recall: a vulnerability class, endpoint, \
             technology, or a past lesson. Matched against stored cross-task memories by \
             embedding similarity.",
        ),
    );
    props.insert(
        "tech_stack".to_string(),
        json!({
            "type": "array",
            "items": { "type": "string" },
            "description": "Optional technologies to bias recall toward, e.g. [\"react\", \"postgres\"]."
        }),
    );
    props.insert(
        "entry_kind".to_string(),
        json!({
            "type": "string",
            "enum": [ENTRY_KIND_FINDING, ENTRY_KIND_LESSON],
            "description": "Optional filter: only return memories of this kind."
        }),
    );
    props.insert(
        "limit".to_string(),
        json!({
            "type": "integer",
            "minimum": 1,
            "maximum": 50,
            "description": "Maximum number of memories to return (default 5)."
        }),
    );
    json!({
        "name": "recall_similar_memory",
        "description": "Recall similar findings and lessons from past tasks using semantic \
            similarity. Use it before re-exploring a vulnerability class or endpoint you or \
            another task has already seen, to reuse prior context and avoid repeating work. \
            Read-only.",
        "input_schema": obj_schema(props, &["query"]),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn approx(a: f32, b: f32) -> bool {
        (a - b).abs() < 1e-4
    }

    #[test]
    fn local_embedder_is_deterministic_and_unit_norm() {
        let e = LocalHashEmbedder::new();
        let a = e.embed_sync("SQL injection in the login form");
        let b = e.embed_sync("SQL injection in the login form");
        assert_eq!(a.len(), EMBED_DIM);
        assert_eq!(a, b, "same input must produce identical embeddings");
        let norm = a.iter().map(|x| x * x).sum::<f32>().sqrt();
        assert!(approx(norm, 1.0), "expected unit L2 norm, got {norm}");
    }

    #[test]
    fn local_embedder_ranks_related_findings_higher() {
        let e = LocalHashEmbedder::new();
        let sqli1 = e
            .embed_sync("SQL injection in the login form via the username parameter using UNION SELECT");
        let sqli2 = e.embed_sync(
            "Blind SQL injection vulnerability found in search query parameter allowing boolean-based exfiltration",
        );
        let xss = e.embed_sync("Reflected cross-site scripting XSS in the comment field where alert(1) fires");

        let c_sqli = cosine_similarity(&sqli1, &sqli2);
        let c_xss = cosine_similarity(&sqli1, &xss);
        assert!(
            c_sqli > c_xss,
            "related SQLi pair ({c_sqli}) should beat SQLi-vs-XSS ({c_xss})"
        );

        let idor1 = e.embed_sync(
            "Insecure direct object reference IDOR lets users access other accounts by changing the id parameter",
        );
        let idor2 = e.embed_sync(
            "IDOR vulnerability where object references are not authorized allowing horizontal privilege escalation",
        );
        let c_idor = cosine_similarity(&idor1, &idor2);
        let c_idor_xss = cosine_similarity(&idor1, &xss);
        assert!(
            c_idor > c_idor_xss,
            "related IDOR pair ({c_idor}) should beat IDOR-vs-XSS ({c_idor_xss})"
        );
    }

    #[test]
    fn local_embedder_empty_returns_zero_vector() {
        let e = LocalHashEmbedder::new();
        let v = e.embed_sync("");
        assert_eq!(v.len(), EMBED_DIM);
        assert!(v.iter().all(|x| *x == 0.0));
    }

    #[test]
    fn ssrf_rejects_private_linklocal_and_metadata() {
        for url in [
            "http://127.0.0.1/v1",
            "http://169.254.169.254/",
            "http://10.0.0.1/",
            "http://192.168.1.1/",
            "http://172.16.0.1/",
            "http://100.64.0.1/",
            "http://[::1]/",
            "http://[::ffff:127.0.0.1]/",
            "http://[64:ff9b::169.254.169.254]/",
            "http://[2002:7f00:1::]/",
            "http://localhost/",
            "http://localhost:8080/",
            "ftp://example.com/v1",
            "file:///etc/passwd",
            "gopher://example.com/",
            "ws://example.com/v1",
        ] {
            assert!(
                validate_embedding_endpoint_url_with(url, "").is_err(),
                "{url} should be rejected"
            );
        }
    }

    #[test]
    fn ssrf_accepts_public_ollama_and_allowlisted() {
        assert!(validate_embedding_endpoint_url_with("https://api.openai.com/v1/embeddings", "").is_ok());
        assert!(validate_embedding_endpoint_url_with("https://example.com/v1/embeddings", "").is_ok());
        assert!(validate_embedding_endpoint_url_with("HTTP://example.com/v1/embeddings", "").is_ok());
        assert!(validate_embedding_endpoint_url_with("http://127.0.0.1:11434/v1", "").is_ok());
        assert!(validate_embedding_endpoint_url_with("http://localhost:11434/v1", "").is_ok());
        assert!(
            validate_embedding_endpoint_url_with("http://10.0.0.5:8000/v1", "10.0.0.5:8000").is_ok()
        );
        assert!(validate_embedding_endpoint_url_with("http://10.0.0.5:8000/v1", "10.0.0.5").is_ok());
    }

    #[test]
    fn format_recall_is_bounded_and_provenanced() {
        let hits = vec![
            RecallItem {
                id: 1,
                title: "SQLi in login".into(),
                content: "Found SQL injection in the login form".into(),
                tags: vec!["sqli".into()],
                entry_kind: "finding".into(),
                score: 0.91,
            },
            RecallItem {
                id: 2,
                title: "IDOR on account".into(),
                content: "Object reference not authorized".into(),
                tags: vec![],
                entry_kind: "finding".into(),
                score: 0.80,
            },
        ];

        let full = format_recall_for_planner(&hits, 0);
        assert!(full.contains("[Memory #1 | kind=finding | score=0.910]"));
        assert!(full.contains("[Memory #2 | kind=finding | score=0.800]"));

        let bounded = format_recall_for_planner(&hits, 100);
        assert!(bounded.chars().count() <= 100, "bounded output overflowed");
        assert!(bounded.contains("[Memory #1"));
        assert!(!bounded.contains("[Memory #2"), "second block should not fit");

        let tiny = format_recall_for_planner(&hits, 12);
        assert!(tiny.chars().count() <= 12);
    }

    #[test]
    fn recall_tool_schema_shape() {
        let v = recall_memory_tool_definition();
        assert_eq!(v["name"], "recall_similar_memory");
        let schema = &v["input_schema"];
        assert_eq!(schema["type"], "object");
        let required = schema["required"].as_array().expect("required array");
        assert!(required.iter().any(|r| r == "query"));
        let props = schema["properties"].as_object().expect("properties object");
        assert!(props.contains_key("query"));
        assert!(props.contains_key("tech_stack"));
        assert!(props.contains_key("entry_kind"));
        assert!(props.contains_key("limit"));
    }
}
