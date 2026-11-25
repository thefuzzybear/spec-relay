//! Verify fresh, host-signed engine lease checks over a private Unix socket.
//! This verifier does not itself authorize a model process.

use base64::{engine::general_purpose::STANDARD, Engine};
use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{json, Value};
use serde::de::{Deserialize, Deserializer, Error as DeError, MapAccess, SeqAccess, Visitor};
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

unsafe extern "C" { fn geteuid() -> u32; }
const MAX_FRAME: u64 = 2 * 1024 * 1024;

fn denied(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, message) }

// The signed host response uses ASCII strings and non-negative safe integers.
// This restricted JCS domain avoids ambiguous floating-point serialization.
struct StrictValue(Value);
impl<'de> Deserialize<'de> for StrictValue {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct StrictVisitor;
        impl<'de> Visitor<'de> for StrictVisitor {
            type Value = StrictValue;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result { f.write_str("a strict host JSON value") }
            fn visit_bool<E: DeError>(self, v: bool) -> Result<Self::Value, E> { Ok(StrictValue(Value::Bool(v))) }
            fn visit_unit<E: DeError>(self) -> Result<Self::Value, E> { Ok(StrictValue(Value::Null)) }
            fn visit_u64<E: DeError>(self, v: u64) -> Result<Self::Value, E> {
                if v > 9_007_199_254_740_991 { return Err(E::custom("integer exceeds the JCS safe range")); }
                Ok(StrictValue(Value::Number(v.into())))
            }
            fn visit_i64<E: DeError>(self, v: i64) -> Result<Self::Value, E> {
                if v < 0 { return Err(E::custom("negative numbers are not host response values")); }
                self.visit_u64(v as u64)
            }
            fn visit_f64<E: DeError>(self, _: f64) -> Result<Self::Value, E> { Err(E::custom("floating numbers are not host response values")) }
            fn visit_str<E: DeError>(self, v: &str) -> Result<Self::Value, E> {
                if !v.is_ascii() || v.bytes().any(|b| b.is_ascii_control()) { return Err(E::custom("host strings must use printable ASCII")); }
                Ok(StrictValue(Value::String(v.to_owned())))
            }
            fn visit_string<E: DeError>(self, v: String) -> Result<Self::Value, E> { self.visit_str(&v) }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut values = Vec::new();
                while let Some(StrictValue(value)) = seq.next_element()? { values.push(value); }
                Ok(StrictValue(Value::Array(values)))
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut values = serde_json::Map::new();
                while let Some((key, StrictValue(value))) = map.next_entry::<String, StrictValue>()? {
                    if !key.is_ascii() || key.bytes().any(|b| b.is_ascii_control()) || values.insert(key, value).is_some() {
                        return Err(A::Error::custom("duplicate or invalid host field"));
                    }
                }
                Ok(StrictValue(Value::Object(values)))
            }
        }
        deserializer.deserialize_any(StrictVisitor)
    }
}

fn parse_signed_response(raw: &[u8]) -> io::Result<Value> {
    let bytes = raw.strip_suffix(b"\n").ok_or_else(|| denied("The host response is invalid."))?;
    let mut parser = serde_json::Deserializer::from_slice(bytes);
    let value = StrictValue::deserialize(&mut parser).map_err(|_| denied("The host response is invalid."))?.0;
    parser.end().map_err(|_| denied("The host response is invalid."))?;
    if serde_json::to_vec(&value).map_err(|_| denied("The host response is invalid."))? != bytes {
        return Err(denied("The host response is not canonical."));
    }
    Ok(value)
}

#[derive(Clone)]
pub struct HostLeaseVerifier {
    socket: PathBuf,
    key: VerifyingKey,
    lease: Arc<std::sync::RwLock<Value>>,
    spec_sha256: String,
    report_sha256: String,
    profile_sha256: String,
    engine_run_id: String,
    restart_limit: u8,
    library_sha256: String,
    generation: u64,
    operation_id: String,
    lease_id: String,
}

fn is_sha(s: &str) -> bool { s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) }

impl HostLeaseVerifier {
    /// The caller supplies an operator-pinned host public key and exact lease.
    pub fn new(socket: PathBuf, public_key: [u8; 32], lease: Value, spec_sha256: String,
               report_sha256: String, profile_sha256: String, engine_run_id: String, restart_limit: u8, library_sha256: String, generation: u64) -> io::Result<Self> {
        if !socket.is_absolute() || !is_sha(&spec_sha256) || !is_sha(&report_sha256) || !is_sha(&profile_sha256) || generation == 0
            || engine_run_id.is_empty() || engine_run_id.len() > 128
            || !engine_run_id.bytes().all(|b| b.is_ascii_alphanumeric() || b"._:-".contains(&b))
            || !(1..=8).contains(&restart_limit) || !is_sha(&library_sha256) {
            return Err(denied("The host lease binding is invalid."));
        }
        let operation_id = lease.get("operation_id").and_then(Value::as_str).filter(|s| !s.is_empty() && s.len() <= 256)
            .ok_or_else(|| denied("The host operation is invalid."))?.to_owned();
        let lease_id = lease.get("lease_id").and_then(Value::as_str).filter(|s| is_sha(s) || (s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())))
            .ok_or_else(|| denied("The host lease ID is invalid."))?.to_owned();
        if lease.get("operation_kind").and_then(Value::as_str) != Some("retrieval_engine_run") {
            return Err(denied("The host lease is not an engine lease."));
        }
        let key = VerifyingKey::from_bytes(&public_key).map_err(|_| denied("The host public key is invalid."))?;
        Ok(Self { socket, key, lease: Arc::new(std::sync::RwLock::new(lease)), spec_sha256, report_sha256, profile_sha256, engine_run_id, restart_limit, library_sha256, generation, operation_id, lease_id })
    }

    /// Install a newly signed lease for the same fenced operation.
    pub fn renew(&self, renewed: Value) -> io::Result<()> {
        let previous = self.lease.read().map_err(|_| denied("The host lease state is unavailable."))?.clone();
        let mut old = previous.as_object().ok_or_else(|| denied("The host lease is invalid."))?.clone();
        let mut new = renewed.as_object().ok_or_else(|| denied("The renewed host lease is invalid."))?.clone();
        let old_expiry = old.remove("expires_at").and_then(|v| v.as_f64()).ok_or_else(|| denied("The host lease expiry is invalid."))?;
        let new_expiry = new.remove("expires_at").and_then(|v| v.as_f64()).ok_or_else(|| denied("The renewed host lease expiry is invalid."))?;
        old.remove("signature"); new.remove("signature");
        if old != new || !new_expiry.is_finite() || new_expiry <= old_expiry {
            return Err(denied("The renewed host lease binds another operation."));
        }
        let temporary = Self { lease: Arc::new(std::sync::RwLock::new(renewed.clone())), ..self.clone() };
        temporary.preflight()?;
        let mut current = self.lease.write().map_err(|_| denied("The host lease state is unavailable."))?;
        if *current != previous { return Err(denied("The host lease changed during renewal.")); }
        *current = renewed;
        Ok(())
    }

    /// Check one nonce-bound response and current host lease state.
    pub fn preflight(&self) -> io::Result<()> { self.query("engine.native_check", false) }

    pub fn claim(&self) -> io::Result<()> { self.query("engine.claim_start", true) }

    pub fn check(&self) -> io::Result<()> { self.query("engine.native_check", true) }

    fn query(&self, command: &str, require_claimed: bool) -> io::Result<()> {
        let metadata = fs::symlink_metadata(&self.socket)?;
        if !metadata.file_type().is_socket() || metadata.uid() != unsafe { geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(denied("The host socket is not private."));
        }
        let mut random = [0u8; 32];
        File::open("/dev/urandom")?.read_exact(&mut random)?;
        let challenge: String = random.iter().map(|b| format!("{b:02x}")).collect();
        let request_id = &challenge[..32];
        let lease = self.lease.read().map_err(|_| denied("The host lease state is unavailable."))?.clone();
        let request = json!({"version":1,"request_id":request_id,"command":command,
                             "payload":{"lease":lease,"challenge":challenge}});
        let mut socket = UnixStream::connect(&self.socket)?;
        socket.set_read_timeout(Some(Duration::from_secs(2)))?;
        socket.set_write_timeout(Some(Duration::from_secs(2)))?;
        socket.write_all(&serde_json::to_vec(&request).map_err(|_| denied("The host request is invalid."))?)?;
        socket.write_all(b"\n")?;
        let mut raw = Vec::new();
        BufReader::new(socket).take(MAX_FRAME + 1).read_until(b'\n', &mut raw)?;
        if raw.len() as u64 > MAX_FRAME || raw.last() != Some(&b'\n') { return Err(denied("The host response is invalid.")); }
        let mut response = parse_signed_response(&raw)?;
        let object = response.as_object_mut().ok_or_else(|| denied("The host response is invalid."))?;
        let signature = object.remove("signature").and_then(|v| v.as_str().map(str::to_owned))
            .ok_or_else(|| denied("The host response has no signature."))?;
        let signature = STANDARD.decode(signature).map_err(|_| denied("The host signature is invalid."))?;
        let signature = Signature::from_slice(&signature).map_err(|_| denied("The host signature is invalid."))?;
        let signed = serde_json::to_vec(&response).map_err(|_| denied("The host response is invalid."))?;
        self.key.verify_strict(&signed, &signature).map_err(|_| denied("The host signature is invalid."))?;
        if response.get("version").and_then(Value::as_u64) != Some(1)
            || response.get("request_id").and_then(Value::as_str) != Some(request_id) {
            return Err(denied("The host response identity is invalid."));
        }
        if let Some(error) = response.get("error").and_then(Value::as_str) {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, format!("The host rejected the engine lease: {error}")));
        }
        let value = response.get("result").and_then(Value::as_object).ok_or_else(|| denied("The host result is invalid."))?;
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_err(|_| denied("The host clock is invalid."))?.as_millis();
        if value.len() != 13 || value.get("challenge").and_then(Value::as_str) != Some(challenge.as_str())
            || value.get("engine_spec_sha256").and_then(Value::as_str) != Some(self.spec_sha256.as_str())
            || value.get("qualification_report_sha256").and_then(Value::as_str) != Some(self.report_sha256.as_str())
            || value.get("retrieval_profile_sha256").and_then(Value::as_str) != Some(self.profile_sha256.as_str())
            || value.get("engine_run_id").and_then(Value::as_str) != Some(self.engine_run_id.as_str())
            || value.get("restart_limit").and_then(Value::as_u64) != Some(u64::from(self.restart_limit))
            || (require_claimed && value.get("claimed").and_then(Value::as_bool) != Some(true))
            || value.get("claimed").and_then(Value::as_bool).is_none()
            || value.get("supervisor_generation").and_then(Value::as_u64) != Some(self.generation)
            || value.get("lease_id").and_then(Value::as_str) != Some(self.lease_id.as_str())
            || value.get("operation_id").and_then(Value::as_str) != Some(self.operation_id.as_str())
            || value.get("qualification_receipt_id").and_then(Value::as_str).filter(|s| !s.is_empty()).is_none()
            || value.get("launch_receipt_id").and_then(Value::as_str).filter(|s| !s.is_empty()).is_none()
            || value.get("expires_unix_ms").and_then(Value::as_u64).map(u128::from).filter(|expiry| *expiry > now).is_none() {
            return Err(denied("The host lease does not match the engine generation."));
        }
        Ok(())
    }
}

#[path = "../../engine_supervisor.rs"]
pub mod supervisor;

use sha2::{Digest, Sha256};
use std::sync::Arc;

impl HostLeaseVerifier {
    pub fn generation(&self) -> u64 { self.generation }
}

/// Bind a live host lease to the complete selected native candidate.
/// The signed host qualification must cover the candidate and OS build.
pub fn authorize_launch(candidate: supervisor::EngineCandidate, verifier: HostLeaseVerifier)
    -> io::Result<supervisor::VerifiedLaunchPermit> {
    let guard = candidate.guard_executable.as_ref().ok_or_else(|| denied("A pinned engine guard is required."))?;
    if !cfg!(target_os = "macos") || std::env::consts::ARCH != "aarch64"
        || candidate.host != "127.0.0.1"
        || candidate.weights.sha256 != supervisor::WEIGHTS_SHA256
        || candidate.tokenizer.sha256 != supervisor::TOKENIZER_SHA256
        || candidate.restart_limit != verifier.restart_limit
        || candidate.weights.path != candidate.model_directory.join("model.safetensors")
        || candidate.tokenizer.path != candidate.model_directory.join("tokenizer.json") {
        return Err(denied("The native candidate does not match the selected profile."));
    }
    let build = std::process::Command::new("/usr/bin/sw_vers").arg("-buildVersion")
        .env_clear().output()?;
    if !build.status.success() || build.stdout.len() > 128 {
        return Err(denied("The host build is unavailable."));
    }
    let build = std::str::from_utf8(&build.stdout).map_err(|_| denied("The host build is invalid."))?.trim();
    if build.is_empty() || !build.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return Err(denied("The host build is invalid."));
    }
    let path = |value: &std::path::Path| value.to_str().map(str::to_owned)
        .ok_or_else(|| denied("The candidate path is invalid."));
    let claims = json!({
        "executable_path":path(&candidate.executable.path)?, "executable_sha256":candidate.executable.sha256,
        "executable_max_bytes":candidate.executable.max_bytes,
        "runtime_manifest_path":path(&candidate.runtime_manifest.path)?,
        "runtime_manifest_sha256":candidate.runtime_manifest.sha256,
        "runtime_manifest_max_bytes":candidate.runtime_manifest.max_bytes,
        "model_directory":path(&candidate.model_directory)?, "scratch_directory":path(&candidate.scratch_directory)?,
        "sandbox_profile_path":path(&candidate.sandbox_profile.path)?,
        "sandbox_profile_sha256":candidate.sandbox_profile.sha256,
        "sandbox_profile_max_bytes":candidate.sandbox_profile.max_bytes,
        "weights_max_bytes":candidate.weights.max_bytes, "tokenizer_max_bytes":candidate.tokenizer.max_bytes,
        "qualification_report_sha256":verifier.report_sha256, "os_build":build, "architecture":"arm64",
        "port":candidate.port, "max_batch":candidate.max_batch,
        "startup_ms":u64::try_from(candidate.startup_deadline.as_millis()).map_err(|_| denied("The startup limit is invalid."))?,
        "hash_ms":u64::try_from(candidate.hash_deadline.as_millis()).map_err(|_| denied("The hash limit is invalid."))?,
        "stop_ms":u64::try_from(candidate.stop_deadline.as_millis()).map_err(|_| denied("The stop limit is invalid."))?,
        "restart_limit":candidate.restart_limit, "native_library_sha256":verifier.library_sha256,
        "guard_executable_path":path(&guard.path)?, "guard_executable_sha256":guard.sha256,
        "guard_executable_max_bytes":guard.max_bytes,
        "model_id":supervisor::CANDIDATE_MODEL,
        "model_revision":supervisor::CANDIDATE_REVISION, "source_revision":supervisor::SOURCE_REVISION,
        "weights_sha256":supervisor::WEIGHTS_SHA256, "tokenizer_sha256":supervisor::TOKENIZER_SHA256,
        "engine_revision":supervisor::ENGINE_SOURCE_REVISION, "host":"127.0.0.1", "dimension":768,
        "precision":"bf16", "max_tokens":1600, "overflow_policy":"error", "containment":"D-18A"
    });
    let encoded = serde_json::to_vec(&claims).map_err(|_| denied("The candidate claims are invalid."))?;
    let mut digest = Sha256::new();
    digest.update(b"spec-relay/d18a-engine-launch/v1\0");
    digest.update(encoded);
    let result = format!("{:x}", digest.finalize());
    if result != verifier.spec_sha256 { return Err(denied("The host lease binds another candidate.")); }
    verifier.preflight()?;
    let mut random = [0u8; 32];
    File::open("/dev/urandom")?.read_exact(&mut random)?;
    let secret = random.iter().map(|b| format!("{b:02x}")).collect();
    Ok(supervisor::construct_verified_permit(candidate, secret, Arc::new(verifier)))
}

pub mod ffi;

#[cfg(test)]
mod numeric_tests {
    #[test]
    fn strict_host_response_rejects_ambiguous_json() {
        use super::parse_signed_response;
        for value in [b"{\"x\":1,\"x\":2}\n".as_slice(), b"{\"x\":1e0}\n", b"{\"x\":-0}\n", b"{\"x\":-0.0}\n", b"{\"x\":9007199254740992}\n"] {
            assert!(parse_signed_response(value).is_err());
        }
        assert!(parse_signed_response(b"{\"x\":0}\n").is_ok());
    }

    #[test]
    fn lease_timestamp_keeps_the_signed_float_value() {
        let value = "1795670000.0000003";
        let parsed: f64 = serde_json::from_str(value).unwrap();
        assert_eq!(parsed.to_bits(), value.parse::<f64>().unwrap().to_bits());
    }
}
