//! Process-local C ABI. Callers must provide valid input and output pointers.
use crate::{authorize_launch, HostLeaseVerifier, supervisor::{ArtifactPin, D18ASupervisor, EngineCandidate, ReservedConnection, ConnectionAbort, VerifiedLaunchPermit, WEIGHTS_SHA256, TOKENIZER_SHA256}};
use serde_json::Value;
use std::collections::HashMap;
use std::io;
use std::path::PathBuf;
use std::sync::{Arc, Mutex, OnceLock, atomic::{AtomicU64, Ordering}};
use std::time::{Duration, Instant};

struct Session { supervisor: Mutex<D18ASupervisor>, permit: Mutex<Option<VerifiedLaunchPermit>>, verifier: HostLeaseVerifier, active: Mutex<Option<u64>> }
struct Connection { session: Arc<Session>, lease: Mutex<ReservedConnection>, abort: ConnectionAbort }
static NEXT: AtomicU64 = AtomicU64::new(1);
static SESSIONS: OnceLock<Mutex<HashMap<u64, Arc<Session>>>> = OnceLock::new();
static CONNECTIONS: OnceLock<Mutex<HashMap<u64, Arc<Connection>>>> = OnceLock::new();
fn sessions() -> &'static Mutex<HashMap<u64, Arc<Session>>> { SESSIONS.get_or_init(|| Mutex::new(HashMap::new())) }
fn connections() -> &'static Mutex<HashMap<u64, Arc<Connection>>> { CONNECTIONS.get_or_init(|| Mutex::new(HashMap::new())) }
fn invalid() -> io::Error { io::ErrorKind::InvalidInput.into() }
fn denied() -> io::Error { io::ErrorKind::PermissionDenied.into() }
fn number(value: &Value, key: &str) -> io::Result<u64> { value[key].as_u64().ok_or_else(invalid) }
fn string(value: &Value, key: &str) -> io::Result<String> { value[key].as_str().map(str::to_owned).ok_or_else(invalid) }
fn candidate(spec: &Value) -> io::Result<EngineCandidate> {
    let pin = |path: &str, sha: &str, size: &str| -> io::Result<ArtifactPin> {
        Ok(ArtifactPin { path: PathBuf::from(string(spec, path)?), sha256: string(spec, sha)?, max_bytes: number(spec, size)? })
    };
    let model = PathBuf::from(string(spec, "model_directory")?);
    Ok(EngineCandidate {
        guard_executable: Some(pin("guard_executable_path", "guard_executable_sha256", "guard_executable_max_bytes")?),
        executable: pin("executable_path", "executable_sha256", "executable_max_bytes")?,
        runtime_manifest: pin("runtime_manifest_path", "runtime_manifest_sha256", "runtime_manifest_max_bytes")?,
        sandbox_profile: pin("sandbox_profile_path", "sandbox_profile_sha256", "sandbox_profile_max_bytes")?,
        weights: ArtifactPin {path:model.join("model.safetensors"),sha256:WEIGHTS_SHA256.into(),max_bytes:number(spec,"weights_max_bytes")?},
        tokenizer: ArtifactPin {path:model.join("tokenizer.json"),sha256:TOKENIZER_SHA256.into(),max_bytes:number(spec,"tokenizer_max_bytes")?},
        model_directory:model, scratch_directory:PathBuf::from(string(spec,"scratch_directory")?), host:"127.0.0.1".into(),
        port:number(spec,"port")?.try_into().map_err(|_| invalid())?, max_batch:number(spec,"max_batch")?.try_into().map_err(|_| invalid())?,
        startup_deadline:Duration::from_millis(number(spec,"startup_ms")?), hash_deadline:Duration::from_millis(number(spec,"hash_ms")?),
        stop_deadline:Duration::from_millis(number(spec,"stop_ms")?), restart_limit:number(spec,"restart_limit")?.try_into().map_err(|_| invalid())?,
    })
}
fn decode_key(value: &str) -> io::Result<[u8; 32]> {
    if value.len() != 64 || !value.is_ascii() { return Err(invalid()); }
    let mut key = [0;32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index*2..index*2+2],16).map_err(|_| invalid())?;
    }
    Ok(key)
}
fn session(id: u64) -> io::Result<Arc<Session>> {
    sessions().lock().map_err(|_| denied())?.get(&id).cloned().ok_or_else(denied)
}
fn connection(id: u64) -> io::Result<Arc<Connection>> {
    connections().lock().map_err(|_| denied())?.get(&id).cloned().ok_or_else(denied)
}
fn guarded(f: impl FnOnce() -> io::Result<()> + std::panic::UnwindSafe) -> i32 {
    match std::panic::catch_unwind(f) { Ok(Ok(())) => 0, _ => -1 }
}

/// `input` must point to `len` readable bytes. `output` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sr_engine_create(input: *const u8, len: usize, output: *mut u64) -> i32 {
    guarded(|| {
        if input.is_null() || output.is_null() || len == 0 || len > 2*1024*1024 { return Err(invalid()); }
        let value: Value = serde_json::from_slice(unsafe { std::slice::from_raw_parts(input, len) }).map_err(|_| invalid())?;
        let spec = &value["spec"];
        let candidate = candidate(spec)?;
        let verifier = HostLeaseVerifier::new(PathBuf::from(string(&value,"socket")?), decode_key(&string(&value,"public_key")?)?,
            value["lease"].clone(), string(&value,"spec_sha256")?, string(spec,"qualification_report_sha256")?, string(&value,"profile_sha256")?,
            string(&value,"engine_run_id")?, number(spec,"restart_limit")?.try_into().map_err(|_| invalid())?,
            string(&value,"library_sha256")?, number(&value,"generation")?)?;
        let permit = authorize_launch(candidate.clone(), verifier.clone())?;
        let supervisor = D18ASupervisor::new(candidate)?;
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        if id == 0 { return Err(denied()); }
        sessions().lock().map_err(|_| denied())?.insert(id, Arc::new(Session { supervisor: Mutex::new(supervisor), permit: Mutex::new(Some(permit)), verifier, active: Mutex::new(None) }));
        unsafe { *output = id; }
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn sr_engine_start(id: u64) -> i32 {
    guarded(|| {
        let owner = session(id)?;
        let permit = owner.permit.lock().map_err(|_| denied())?.take().ok_or_else(denied)?;
        let result = owner.supervisor.lock().map_err(|_| denied())?.start(&permit);
        result
    })
}

/// `input` must point to `len` readable bytes containing a signed lease.
#[no_mangle]
pub unsafe extern "C" fn sr_engine_renew(id: u64, input: *const u8, len: usize) -> i32 {
    guarded(|| {
        if input.is_null() || len == 0 || len > 2*1024*1024 { return Err(invalid()); }
        let lease = serde_json::from_slice(unsafe { std::slice::from_raw_parts(input, len) }).map_err(|_| invalid())?;
        session(id)?.verifier.renew(lease)
    })
}

#[no_mangle]
pub extern "C" fn sr_engine_ready(id: u64, timeout_ms: u64) -> i32 {
    guarded(|| {
        if timeout_ms == 0 || timeout_ms > 120000 { return Err(invalid()); }
        session(id)?.supervisor.lock().map_err(|_| denied())?.confirm_ready(Instant::now() + Duration::from_millis(timeout_ms))
    })
}

#[no_mangle]
pub extern "C" fn sr_engine_check(id: u64) -> i32 {
    guarded(|| { if session(id)?.supervisor.lock().map_err(|_| denied())?.is_ready()? { Ok(()) } else { Err(denied()) } })
}

/// `body` must point to `len` readable bytes. `lease_out` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sr_engine_exchange_open(id: u64, body: *const u8, len: usize, timeout_ms: u64,
    lease_out: *mut u64) -> i32 {
    guarded(|| {
        if body.is_null() || lease_out.is_null() || len == 0 || len > 8*1024*1024
            || timeout_ms == 0 || timeout_ms > 120000 { return Err(invalid()); }
        let owner = session(id)?;
        let mut active = owner.active.lock().map_err(|_| denied())?;
        if active.is_some() { return Err(denied()); }
        let mut lease = owner.supervisor.lock().map_err(|_| denied())?.connect_reserved(Instant::now() + Duration::from_millis(timeout_ms))?;
        lease.send_embedding_request(unsafe { std::slice::from_raw_parts(body, len) })?;
        let abort = lease.abort_handle()?;
        let lease_id = NEXT.fetch_add(1, Ordering::Relaxed);
        if lease_id == 0 { return Err(denied()); }
        connections().lock().map_err(|_| denied())?.insert(lease_id, Arc::new(Connection {session: Arc::clone(&owner), lease: Mutex::new(lease), abort}));
        *active = Some(lease_id);
        unsafe { *lease_out = lease_id; }
        Ok(())
    })
}

/// `output` must point to `capacity` writable bytes. `count` must be writable.
#[no_mangle]
pub unsafe extern "C" fn sr_engine_exchange_read(id: u64, output: *mut u8, capacity: usize, count: *mut usize) -> i32 {
    guarded(|| {
        if output.is_null() || count.is_null() || capacity == 0 || capacity > 16*1024*1024 { return Err(invalid()); }
        let item = connection(id)?;
        let bytes = unsafe { std::slice::from_raw_parts_mut(output, capacity) };
        let length = item.lease.lock().map_err(|_| denied())?.read(bytes)?;
        unsafe { *count = length; }
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn sr_engine_exchange_check(id: u64) -> i32 {
    guarded(|| connection(id)?.lease.lock().map_err(|_| denied())?.check())
}

#[no_mangle]
pub extern "C" fn sr_engine_exchange_close(id: u64) -> i32 {
    guarded(|| {
        let item = connection(id)?;
        let _ = item.abort.abort();
        let _guard = item.lease.lock().map_err(|_| denied())?;
        connections().lock().map_err(|_| denied())?.remove(&id).ok_or_else(denied)?;
        let mut active = item.session.active.lock().map_err(|_| denied())?;
        if *active != Some(id) { return Err(denied()); }
        *active = None;
        Ok(())
    })
}

#[no_mangle]
pub extern "C" fn sr_engine_stop(id: u64) -> i32 {
    guarded(|| {
        let owner = session(id)?;
        let active = *owner.active.lock().map_err(|_| denied())?;
        if let Some(lease) = active {
            if sr_engine_exchange_close(lease) != 0 { return Err(denied()); }
        }
        owner.supervisor.lock().map_err(|_| denied())?.stop()?;
        sessions().lock().map_err(|_| denied())?.remove(&id);
        Ok(())
    })
}

/// Test-only fixture constructor. Production libraries do not export it.
#[cfg(test)]
#[no_mangle]
pub unsafe extern "C" fn sr_test_fixture(output: *mut u64, port: *mut u16) -> i32 {
    guarded(|| {
        if output.is_null() || port.is_null() { return Err(invalid()); }
        let (mut supervisor, permit) = if std::env::var_os("UB_ENGINE_GUARD_BINARY").is_some() {
            crate::supervisor::tests::readiness_fixture_guarded("ffi-python")
        } else { crate::supervisor::tests::readiness_fixture("ffi-python") };
        supervisor.start(&permit)?;
        supervisor.confirm_ready(Instant::now() + Duration::from_secs(1))?;
        let key = ed25519_dalek::SigningKey::from_bytes(&[42;32]).verifying_key().to_bytes();
        let lease = serde_json::json!({"operation_id":"fixture","lease_id":"c".repeat(32),"operation_kind":"retrieval_engine_run"});
        let verifier = HostLeaseVerifier::new(PathBuf::from("/synthetic/unused.sock"), key, lease,
            "a".repeat(64), "b".repeat(64), "d".repeat(64), "fixture-run".into(), 2, "e".repeat(64), 1)?;
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let actual_port = supervisor.test_port();
        sessions().lock().map_err(|_| denied())?.insert(id, Arc::new(Session {supervisor: Mutex::new(supervisor),
            permit: Mutex::new(None), verifier, active: Mutex::new(None)}));
        unsafe { *output = id; *port = actual_port; }
        Ok(())
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use serde_json::json;

    #[test]
    fn guarded_exchange_has_no_socket_escape_and_stops_after_abort() {
        let (mut supervisor, permit) = crate::supervisor::tests::readiness_fixture("ffi");
        supervisor.start(&permit).unwrap();
        supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).unwrap();
        let key = SigningKey::from_bytes(&[42;32]).verifying_key().to_bytes();
        let lease = json!({"operation_id":"fixture","lease_id":"c".repeat(32),"operation_kind":"retrieval_engine_run"});
        let verifier = HostLeaseVerifier::new(PathBuf::from("/synthetic/unused.sock"), key, lease,
            "a".repeat(64), "b".repeat(64), "d".repeat(64), "fixture-run".into(), 2, "e".repeat(64), 1).unwrap();
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        sessions().lock().unwrap().insert(id, Arc::new(Session { supervisor: Mutex::new(supervisor),
            permit: Mutex::new(None), verifier, active: Mutex::new(None) }));
        let body = b"{}";
        let mut exchange = 0;
        assert_eq!(unsafe { sr_engine_exchange_open(id, body.as_ptr(), body.len(), 1000, &mut exchange) }, 0);
        assert_ne!(exchange, 0);
        let mut output = [0u8; 1]; let mut count = 0;
        assert_eq!(unsafe { sr_engine_exchange_read(exchange, output.as_mut_ptr(), output.len(), &mut count) }, 0);
        assert_eq!(&output, b"H");
        assert_eq!(sr_engine_exchange_close(exchange), 0);
        output[0] = 0x7f;
        assert_ne!(unsafe { sr_engine_exchange_read(exchange, output.as_mut_ptr(), output.len(), &mut count) }, 0);
        assert_eq!(output[0], 0x7f);
        assert_eq!(sr_engine_stop(id), 0);
    }
}
