//! D-17A process lifecycle primitives. This module does not admit MLX.
//!
//! The native verifier can construct a permit from a current signed host lease.
//! The host must qualify the exact runtime and enforce artifact lifetime.
//! A reserved connection is fenced to a live worker generation. The module
//! does not establish peer process identity or claim semantic readiness.

use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::net::{Shutdown, SocketAddr, TcpListener, TcpStream};
use std::os::fd::AsRawFd;
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

pub const CANDIDATE_MODEL: &str = "mlx-community/embeddinggemma-2-bf16";
pub const CANDIDATE_REVISION: &str = "1a4ffddb7905d3f63486748deabe091a01fb6201";
pub const SOURCE_REVISION: &str = "914f7f89142e33e77833254d9c9b90c3cef7303b";
pub const WEIGHTS_SHA256: &str = "ffaf2604b011ad0634022529bac930a4f6a2feba22687d8d5890434d186b459c";
pub const TOKENIZER_SHA256: &str = "4d777ef5bdc1aa36227abdfb77c3e49e7b9c892d16e1b6bda41c393504828be4";
pub const ENGINE_SOURCE_REVISION: &str = "472e4ec854dde3a8126862bba250a3316e4c7e8a";
const SANDBOX_EXEC: &str = "/usr/bin/sandbox-exec";
const HASH_EXEC: &str = "/usr/bin/shasum";

unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
    fn geteuid() -> u32;
    fn fcntl(fd: i32, command: i32, ...) -> i32;
}

#[derive(Clone, PartialEq, Eq)]
pub struct ArtifactPin {
    pub path: PathBuf,
    pub sha256: String,
    pub max_bytes: u64,
}

#[derive(Clone, PartialEq, Eq)]
pub struct EngineCandidate {
    pub guard_executable: Option<ArtifactPin>,
    pub executable: ArtifactPin,
    pub sandbox_profile: ArtifactPin,
    pub runtime_manifest: ArtifactPin,
    pub weights: ArtifactPin,
    pub tokenizer: ArtifactPin,
    pub model_directory: PathBuf,
    pub scratch_directory: PathBuf,
    pub host: String,
    pub port: u16,
    pub max_batch: u16,
    pub startup_deadline: Duration,
    pub hash_deadline: Duration,
    pub stop_deadline: Duration,
    pub restart_limit: u8,
}

/// A native verifier binds this capability to a signed host lease.
/// Endpoint peer identity and artifact lifetime need separate qualification.
pub struct VerifiedLaunchPermit {
    candidate: EngineCandidate,
    endpoint_secret: String,
    #[cfg(feature = "native-permit")]
    verifier: Option<Arc<crate::HostLeaseVerifier>>,
}

/// A connected socket tied to one live supervisor generation.
/// This lease does not prove that the candidate passed containment checks.
pub struct ReservedConnection {
    stream: TcpStream,
    child: Arc<Mutex<Option<Child>>>,
    listener: Arc<Mutex<Option<TcpListener>>>,
    generation: Arc<AtomicU64>,
    expected_generation: u64,
    deadline: Instant,
    aborted: Arc<AtomicBool>,
    endpoint_secret: String,
    artifacts: Arc<Vec<ArtifactGuard>>,
    #[cfg(feature = "native-permit")]
    verifier: Option<Arc<crate::HostLeaseVerifier>>,
}

#[cfg(feature = "native-permit")]
pub(crate) fn construct_verified_permit(candidate: EngineCandidate, endpoint_secret: String,
    verifier: Arc<crate::HostLeaseVerifier>) -> VerifiedLaunchPermit {
    VerifiedLaunchPermit { candidate, endpoint_secret, verifier: Some(verifier) }
}

pub struct D18ASupervisor {
    candidate: EngineCandidate,
    child: Arc<Mutex<Option<Child>>>,
    listener: Arc<Mutex<Option<TcpListener>>>,
    generation: Arc<AtomicU64>,
    ready_generation: Arc<AtomicU64>,
    startup_expires: Option<Instant>,
    starts: u8,
    endpoint_secret: Option<String>,
    artifacts: Option<Arc<Vec<ArtifactGuard>>>,
    #[cfg(feature = "native-permit")]
    verifier: Option<Arc<crate::HostLeaseVerifier>>,
}

fn invalid(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::InvalidInput, message) }
fn denied(message: &'static str) -> io::Error { io::Error::new(io::ErrorKind::PermissionDenied, message) }

impl EngineCandidate {
    fn validate(&self) -> io::Result<()> {
        if self.host != "127.0.0.1" || self.port == 0 || self.max_batch == 0 || self.max_batch > 64
            || self.restart_limit == 0 || self.restart_limit > 8
            || self.startup_deadline.is_zero() || self.startup_deadline > Duration::from_secs(120)
            || self.hash_deadline.is_zero() || self.hash_deadline > Duration::from_secs(120)
            || self.stop_deadline.is_zero() || self.stop_deadline > Duration::from_secs(30) {
            return Err(invalid("Candidate limits or endpoint are invalid."));
        }
        if !self.model_directory.is_absolute() || !self.scratch_directory.is_absolute()
            || self.weights.path != self.model_directory.join("model.safetensors")
            || self.tokenizer.path != self.model_directory.join("tokenizer.json") {
            return Err(invalid("Candidate paths must bind the exact local model files."));
        }
        let scratch = fs::symlink_metadata(&self.scratch_directory)?;
        if !scratch.is_dir() || scratch.file_type().is_symlink() || scratch.mode() & 0o077 != 0
            || scratch.uid() != unsafe { geteuid() } {
            return Err(denied("The scratch directory must be private."));
        }
        #[cfg(not(test))]
        if self.weights.sha256 != WEIGHTS_SHA256 || self.tokenizer.sha256 != TOKENIZER_SHA256 {
            return Err(denied("The selected model artifact pins do not match."));
        }
        Ok(())
    }
}

struct ArtifactGuard { path: PathBuf, file: File, identity: (u64, u64, u64, i64, i64, i64, i64) }

fn identity(metadata: &fs::Metadata) -> (u64, u64, u64, i64, i64, i64, i64) {
    (metadata.dev(), metadata.ino(), metadata.len(), metadata.mtime(), metadata.mtime_nsec(), metadata.ctime(), metadata.ctime_nsec())
}

impl ArtifactGuard {
    fn check(&self) -> io::Result<()> {
        let path = fs::symlink_metadata(&self.path)?;
        if path.file_type().is_symlink() || !path.is_file() || identity(&path) != self.identity
            || identity(&self.file.metadata()?) != self.identity {
            return Err(denied("An engine artifact changed during the worker lifetime."));
        }
        Ok(())
    }
}

fn artifact_hash(pin: &ArtifactPin, deadline: Instant) -> io::Result<ArtifactGuard> {
    if !pin.path.is_absolute() || pin.max_bytes == 0 || pin.sha256.len() != 64
        || !pin.sha256.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)) {
        return Err(invalid("Artifact pin is invalid."));
    }
    let path_metadata = fs::symlink_metadata(&pin.path)?;
    if path_metadata.file_type().is_symlink() || !path_metadata.is_file() || path_metadata.len() > pin.max_bytes {
        return Err(denied("Artifact is not a bounded regular file."));
    }
    let file = File::open(&pin.path)?;
    let before = file.metadata()?;
    if (before.dev(), before.ino()) != (path_metadata.dev(), path_metadata.ino()) {
        return Err(denied("Artifact identity changed before hashing."));
    }
    let mut hash = Command::new(HASH_EXEC).args(["-a", "256"]).env_clear()
        .stdin(Stdio::from(file.try_clone()?)).stdout(Stdio::piped()).stderr(Stdio::null()).spawn()?;
    loop {
        if let Some(status) = hash.try_wait()? {
            if !status.success() { return Err(denied("Artifact hashing failed.")); }
            break;
        }
        if Instant::now() >= deadline {
            let _ = hash.kill();
            let _ = hash.wait();
            return Err(io::Error::new(io::ErrorKind::TimedOut, "Artifact hashing exceeded its limit."));
        }
        thread::sleep(Duration::from_millis(10));
    }
    let mut output = Vec::new();
    hash.stdout.take().ok_or_else(|| denied("Artifact hash output is unavailable."))?
        .take(128).read_to_end(&mut output)?;
    let digest = std::str::from_utf8(&output).ok().and_then(|s| s.split_whitespace().next());
    let after = file.metadata()?;
    let current = fs::symlink_metadata(&pin.path)?;
    if digest != Some(pin.sha256.as_str()) || (before.dev(), before.ino(), before.len(), before.mtime(), before.mtime_nsec(), before.ctime(), before.ctime_nsec())
        != (after.dev(), after.ino(), after.len(), after.mtime(), after.mtime_nsec(), after.ctime(), after.ctime_nsec())
        || (before.dev(), before.ino()) != (current.dev(), current.ino()) {
        return Err(denied("Artifact digest or identity changed."));
    }
    let guard = ArtifactGuard { path: pin.path.clone(), file, identity: identity(&before) };
    guard.check()?;
    Ok(guard)
}

impl D18ASupervisor {
    pub fn new(candidate: EngineCandidate) -> io::Result<Self> {
        candidate.validate()?;
        Ok(Self { candidate, child: Arc::new(Mutex::new(None)), listener: Arc::new(Mutex::new(None)), generation: Arc::new(AtomicU64::new(0)), ready_generation: Arc::new(AtomicU64::new(0)),
            startup_expires: None, starts: 0, endpoint_secret: None, artifacts: None,
            #[cfg(feature = "native-permit")] verifier: None })
    }

    /// Start only from a host-verified, exact candidate permit. This method
    /// does not establish readiness or authorize embedding input.
    pub fn start(&mut self, permit: &VerifiedLaunchPermit) -> io::Result<()> {
        if permit.candidate != self.candidate || permit.endpoint_secret.len() < 32 || permit.endpoint_secret.len() > 256 {
            return Err(denied("The exact host launch permit is required."));
        }
        if self.child.lock().map_err(|_| denied("The supervisor state is unavailable."))?.is_some()
            || self.starts >= self.candidate.restart_limit {
            return Err(denied("The candidate is active or its restart limit is exhausted."));
        }
        self.candidate.validate()?;
        #[cfg(feature = "native-permit")]
        match permit.verifier.as_ref() {
            Some(verifier) => {
                if verifier.generation() != u64::from(self.starts) + 1 { return Err(denied("The host lease binds another generation.")); }
                verifier.preflight()?;
            },
            None if !cfg!(test) => return Err(denied("A live signed host lease is required.")),
            None => (),
        }
        check_inheritable_descriptors()?;
        let deadline = Instant::now() + self.candidate.hash_deadline;
        let mut guards = Vec::new();
        if let Some(pin) = &self.candidate.guard_executable { guards.push(artifact_hash(pin, deadline)?); }
        for pin in [&self.candidate.executable, &self.candidate.sandbox_profile, &self.candidate.runtime_manifest,
                    &self.candidate.weights, &self.candidate.tokenizer] {
            guards.push(artifact_hash(pin, deadline)?);
        }
        let artifacts = Arc::new(guards);
        for guard in artifacts.iter() { guard.check()?; }
        check_inheritable_descriptors()?;
        #[cfg(feature = "native-permit")]
        if let Some(verifier) = permit.verifier.as_ref() { verifier.preflight()?; }
        // Reserve the endpoint before the child starts. Keep the parent's
        // listener open while the supervisor owns the child, so another
        // process cannot replace the endpoint during this generation.
        let listener = TcpListener::bind((self.candidate.host.as_str(), self.candidate.port))?;
        let listener_fd = listener.as_raw_fd();
        #[cfg(feature = "native-permit")]
        if let Some(verifier) = permit.verifier.as_ref() { verifier.claim()?; }
        self.starts += 1;
        let guarded = self.candidate.guard_executable.is_some();
        let mut command = Command::new(self.candidate.guard_executable.as_ref()
            .map(|pin| pin.path.as_os_str()).unwrap_or_else(|| std::ffi::OsStr::new(SANDBOX_EXEC)));
        command
            .arg("-f").arg(&self.candidate.sandbox_profile.path).arg(&self.candidate.executable.path)
            .arg("serve").arg("--listen-fd").arg(listener_fd.to_string())
            .arg("--embedding-model").arg(&self.candidate.model_directory)
            .arg("--embedding-max-length").arg("1600").arg("--embedding-overflow-policy").arg("error")
            .arg("--embedding-max-inputs").arg(self.candidate.max_batch.to_string())
            .env_clear().env("PATH", "/usr/bin:/bin").env("HF_HUB_OFFLINE", "1")
            .env("TRANSFORMERS_OFFLINE", "1").env("RAPID_MLX_API_KEY", &permit.endpoint_secret)
            .current_dir(&self.candidate.scratch_directory)
            .stdin(if guarded { Stdio::piped() } else { Stdio::null() }).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0);
        // Only the forked child changes the descriptor flag. The parent
        // keeps close-on-exec set for all unrelated future children.
        unsafe {
            command.pre_exec(move || {
                inherit_descriptor(listener_fd)
            });
        }
        let mut child = command.spawn()?;
        match self.listener.lock() {
            Ok(mut held) => *held = Some(listener),
            Err(_) => {
                let _ = terminate_group(&mut child, self.candidate.stop_deadline, guarded);
                return Err(denied("The listener state is unavailable."));
            }
        }
        #[cfg(feature = "native-permit")]
        let generation = permit.verifier.as_ref().map_or(u64::from(self.starts), |verifier| verifier.generation());
        #[cfg(not(feature = "native-permit"))]
        let generation = u64::from(self.starts);
        match self.child.lock() {
            Ok(mut state) => {
                self.generation.store(generation, Ordering::SeqCst);
                *state = Some(child);
            },
            Err(_) => {
                if terminate_group(&mut child, self.candidate.stop_deadline, guarded).is_ok() {
                    if let Ok(mut held) = self.listener.lock() { *held = None; }
                }
                return Err(denied("The supervisor state is unavailable."));
            }
        }
        self.endpoint_secret = Some(permit.endpoint_secret.clone());
        self.artifacts = Some(Arc::clone(&artifacts));
        self.ready_generation.store(0, Ordering::SeqCst);
        let startup_expires = Instant::now() + self.candidate.startup_deadline;
        self.startup_expires = Some(startup_expires);
        #[cfg(feature = "native-permit")]
        { self.verifier = permit.verifier.clone(); }
        let process = Arc::downgrade(&self.child);
        let current_generation = Arc::clone(&self.generation);
        let ready_generation = Arc::clone(&self.ready_generation);
        let listener = Arc::downgrade(&self.listener);
        let stop_deadline = self.candidate.stop_deadline;
        let guarded = self.candidate.guard_executable.is_some();
        #[cfg(feature = "native-permit")]
        let verifier = permit.verifier.clone();
        thread::spawn(move || loop {
            thread::sleep(Duration::from_millis(250));
            if current_generation.load(Ordering::SeqCst) != generation { return; }
            let artifacts_failed = artifacts.iter().any(|guard| guard.check().is_err());
            let startup_failed = ready_generation.load(Ordering::SeqCst) != generation
                && Instant::now() >= startup_expires;
            #[cfg(feature = "native-permit")]
            let authority_failed = verifier.as_ref().map_or(!cfg!(test), |lease| lease.check().is_err());
            #[cfg(not(feature = "native-permit"))]
            let authority_failed = false;
            if startup_failed || authority_failed || artifacts_failed {
                if let Some(process) = process.upgrade() {
                    if let Ok(mut state) = process.lock() {
                        if current_generation.load(Ordering::SeqCst) == generation {
                            if let Some(child) = state.as_mut() {
                                if terminate_group(child, stop_deadline, guarded).is_ok() {
                                    if let Some(listener) = listener.upgrade() {
                                        if let Ok(mut held) = listener.lock() {
                                            *held = None;
                                            *state = None;
                                            ready_generation.store(0, Ordering::SeqCst);
                                            current_generation.store(0, Ordering::SeqCst);
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                return;
            }
        });
        Ok(())
    }

    /// Connect to the reserved endpoint while the same child remains live.
    /// The caller must not send source text until separate admission succeeds.
    pub fn connect_reserved(&self, deadline: Instant) -> io::Result<ReservedConnection> {
        #[cfg(not(test))]
        if self.ready_generation.load(Ordering::SeqCst) != self.generation.load(Ordering::SeqCst)
            || self.ready_generation.load(Ordering::SeqCst) == 0 {
            return Err(denied("The worker has not passed its readiness check."));
        }
        self.connect_for_readiness(deadline)
    }

    fn connect_for_readiness(&self, deadline: Instant) -> io::Result<ReservedConnection> {
        #[cfg(feature = "native-permit")]
        match self.verifier.as_ref() {
            Some(verifier) => verifier.check()?,
            None if !cfg!(test) => return Err(denied("A live signed host lease is required.")),
            None => (),
        }
        let mut state = self.child.lock().map_err(|_| denied("The supervisor state is unavailable."))?;
        let generation = self.generation.load(Ordering::SeqCst);
        let child = state.as_mut().ok_or_else(|| denied("The worker is not running."))?;
        if generation == 0 || child.try_wait()?.is_some() {
            return Err(denied("The worker is not running."));
        }
        let listener = self.listener.lock().map_err(|_| denied("The listener state is unavailable."))?;
        let expected: SocketAddr = format!("{}:{}", self.candidate.host, self.candidate.port)
            .parse().map_err(|_| invalid("The endpoint address is invalid."))?;
        if listener.as_ref().ok_or_else(|| denied("The reserved listener is unavailable."))?.local_addr()? != expected {
            return Err(denied("The reserved listener changed."));
        }
        let remaining = deadline.checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero()).ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "The connection deadline expired."))?;
        let stream = TcpStream::connect_timeout(&expected, remaining)?;
        if stream.peer_addr()? != expected || child.try_wait()?.is_some()
            || self.generation.load(Ordering::SeqCst) != generation {
            return Err(denied("The worker changed during connection."));
        }
        drop(listener);
        drop(state);
        Ok(ReservedConnection { stream, child: Arc::clone(&self.child), listener: Arc::clone(&self.listener),
            generation: Arc::clone(&self.generation), expected_generation: generation, deadline, aborted: Arc::new(AtomicBool::new(false)),
            endpoint_secret: self.endpoint_secret.clone().ok_or_else(|| denied("The endpoint credential is unavailable."))?,
            artifacts: self.artifacts.clone().ok_or_else(|| denied("The engine artifacts are unavailable."))?,
            #[cfg(feature = "native-permit")] verifier: self.verifier.clone() })
    }

    /// Authenticate the selected model listing before accepting embedding work.
    #[cfg(feature = "native-permit")]
    pub fn confirm_ready(&mut self, deadline: Instant) -> io::Result<()> {
        let startup_expires = self.startup_expires.ok_or_else(|| denied("The worker is not starting."))?;
        let deadline = deadline.min(startup_expires);
        let generation = self.generation.load(Ordering::SeqCst);
        if generation == 0 || Instant::now() >= deadline { return Err(denied("The readiness deadline expired.")); }
        let mut lease = self.connect_for_readiness(deadline)?;
        let peer = lease.stream.peer_addr()?;
        let request = format!("GET /v1/models HTTP/1.1\r\nHost: {peer}\r\nAuthorization: Bearer {}\r\nAccept: application/json\r\nConnection: close\r\n\r\n", lease.endpoint_secret);
        lease.write_all(request.as_bytes())?;
        let mut raw = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let count = lease.read(&mut chunk)?;
            if count == 0 { break; }
            raw.extend_from_slice(&chunk[..count]);
            if raw.len() > 128 * 1024 { return Err(denied("The readiness response exceeds its limit.")); }
        }
        let split = raw.windows(4).position(|part| part == b"\r\n\r\n")
            .ok_or_else(|| denied("The readiness response is invalid."))?;
        let header = std::str::from_utf8(&raw[..split]).map_err(|_| denied("The readiness response is invalid."))?;
        let mut lines = header.split("\r\n");
        if !matches!(lines.next(), Some(line) if line.starts_with("HTTP/1.1 200 ") || line == "HTTP/1.1 200") {
            return Err(denied("The worker rejected the readiness request."));
        }
        let mut content_length = None;
        for line in lines {
            let (name, value) = line.split_once(':').ok_or_else(|| denied("The readiness response is invalid."))?;
            if name.eq_ignore_ascii_case("transfer-encoding") { return Err(denied("The readiness encoding is invalid.")); }
            if name.eq_ignore_ascii_case("content-length") {
                if content_length.is_some() { return Err(denied("The readiness length is ambiguous.")); }
                content_length = Some(value.trim().parse::<usize>().map_err(|_| denied("The readiness length is invalid."))?);
            }
        }
        let body = &raw[split + 4..];
        if content_length != Some(body.len()) { return Err(denied("The readiness body is incomplete.")); }
        let value: serde_json::Value = serde_json::from_slice(body).map_err(|_| denied("The readiness body is invalid."))?;
        let data = value.get("data").and_then(serde_json::Value::as_array).ok_or_else(|| denied("The readiness models are invalid."))?;
        let model = self.candidate.model_directory.to_str().ok_or_else(|| denied("The model directory is invalid."))?;
        if data.len() != 1 || data[0].get("id").and_then(serde_json::Value::as_str) != Some(model) {
            return Err(denied("The worker model does not match the signed candidate."));
        }
        lease.check()?;
        let mut state = self.child.lock().map_err(|_| denied("The supervisor state is unavailable."))?;
        if Instant::now() >= startup_expires || self.generation.load(Ordering::SeqCst) != generation
            || state.as_mut().ok_or_else(|| denied("The worker is not running."))?.try_wait()?.is_some() {
            return Err(denied("The worker changed during readiness."));
        }
        self.ready_generation.store(generation, Ordering::SeqCst);
        Ok(())
    }

    #[cfg(test)]
    pub(crate) fn test_port(&self) -> u16 { self.candidate.port }

    #[cfg(feature = "native-permit")]
    pub fn is_ready(&self) -> io::Result<bool> {
        let generation = self.generation.load(Ordering::SeqCst);
        if generation == 0 || self.ready_generation.load(Ordering::SeqCst) != generation { return Ok(false); }
        #[cfg(not(test))]
        self.verifier.as_ref().ok_or_else(|| denied("A live signed host lease is required."))?.check()?;
        let mut state = self.child.lock().map_err(|_| denied("The supervisor state is unavailable."))?;
        match state.as_mut() { Some(child) => Ok(child.try_wait()?.is_none()), None => Ok(false) }
    }

    /// Install a fresh signed host lease for this exact running generation.
    #[cfg(feature = "native-permit")]
    pub fn renew_host_lease(&self, lease: serde_json::Value) -> io::Result<()> {
        let generation = self.generation.load(Ordering::SeqCst);
        let verifier = self.verifier.as_ref().ok_or_else(|| denied("A live signed host lease is required."))?;
        if generation == 0 || verifier.generation() != generation {
            return Err(denied("The host lease binds another generation."));
        }
        verifier.renew(lease)?;
        if self.generation.load(Ordering::SeqCst) != generation {
            return Err(denied("The worker changed during lease renewal."));
        }
        Ok(())
    }

    pub fn poll(&mut self) -> io::Result<Option<ExitStatus>> {
        let mut state = self.child.lock().map_err(|_| denied("The supervisor state is unavailable."))?;
        match state.as_mut() { None => Ok(None), Some(child) => child.try_wait() }
    }

    /// Stop the live process group. Completed results and run state are untouched.
    pub fn stop(&mut self) -> io::Result<()> {
        let mut state = self.child.lock().map_err(|_| denied("The supervisor state is unavailable."))?;
        let Some(child) = state.as_mut() else {
            self.generation.store(0, Ordering::SeqCst);
            self.ready_generation.store(0, Ordering::SeqCst);
            self.startup_expires = None;
            self.endpoint_secret = None;
            self.artifacts = None;
            *self.listener.lock().map_err(|_| denied("The listener state is unavailable."))? = None;
            return Ok(());
        };
        terminate_group(child, self.candidate.stop_deadline, self.candidate.guard_executable.is_some())?;
        *state = None;
        self.endpoint_secret = None;
        self.artifacts = None;
        self.ready_generation.store(0, Ordering::SeqCst);
        self.startup_expires = None;
        *self.listener.lock().map_err(|_| denied("The listener state is unavailable."))? = None;
        self.generation.store(0, Ordering::SeqCst);
        Ok(())
    }

}

impl ReservedConnection {
    pub fn check(&self) -> io::Result<()> {
        if self.aborted.load(Ordering::SeqCst) { return Err(denied("The connection was aborted.")); }
        for artifact in self.artifacts.iter() { artifact.check()?; }
        #[cfg(feature = "native-permit")]
        match self.verifier.as_ref() {
            Some(verifier) => verifier.check()?,
            None if !cfg!(test) => return Err(denied("A live signed host lease is required.")),
            None => (),
        }
        if Instant::now() >= self.deadline { return Err(io::Error::new(io::ErrorKind::TimedOut, "The connection deadline expired.")); }
        let mut state = self.child.lock().map_err(|_| denied("The supervisor state is unavailable."))?;
        let child = state.as_mut().ok_or_else(|| denied("The worker is not running."))?;
        if self.generation.load(Ordering::SeqCst) != self.expected_generation || child.try_wait()?.is_some()
            || self.listener.lock().map_err(|_| denied("The listener state is unavailable."))?.is_none() {
            return Err(denied("The worker lease has ended."));
        }
        if self.aborted.load(Ordering::SeqCst) || Instant::now() >= self.deadline {
            return Err(denied("The connection lease has ended."));
        }
        Ok(())
    }

    /// Send one bounded request to the only admitted engine endpoint.
    pub fn send_embedding_request(&mut self, body: &[u8]) -> io::Result<()> {
        if body.is_empty() || body.len() > 8 * 1024 * 1024 {
            return Err(invalid("The embedding request exceeds its byte limit."));
        }
        let peer = self.stream.peer_addr()?;
        let header = format!("POST /v1/embeddings HTTP/1.1\r\nHost: {peer}\r\nAuthorization: Bearer {}\r\nContent-Type: application/json\r\nAccept: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", self.endpoint_secret, body.len());
        let mut request = header.into_bytes();
        request.extend_from_slice(body);
        self.write_all(&request)
    }

    pub fn write_all(&mut self, bytes: &[u8]) -> io::Result<()> {
        self.check()?;
        let remaining = self.deadline.checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero()).ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "The connection deadline expired."))?;
        self.stream.set_write_timeout(Some(remaining))?;
        self.stream.write_all(bytes)?;
        self.check()
    }

    pub fn read(&mut self, bytes: &mut [u8]) -> io::Result<usize> {
        self.check()?;
        let remaining = self.deadline.checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero()).ok_or_else(|| io::Error::new(io::ErrorKind::TimedOut, "The connection deadline expired."))?;
        self.stream.set_read_timeout(Some(remaining))?;
        if bytes.len() > 16 * 1024 * 1024 { return Err(invalid("The read buffer exceeds its limit.")); }
        let mut received = vec![0; bytes.len()];
        let count = self.stream.read(&mut received)?;
        self.check()?;
        bytes[..count].copy_from_slice(&received[..count]);
        Ok(count)
    }

    #[cfg(feature = "native-permit")]
    pub fn abort_handle(&self) -> io::Result<ConnectionAbort> {
        self.check()?;
        Ok(ConnectionAbort { stream: self.stream.try_clone()?, aborted: Arc::clone(&self.aborted) })
    }

    pub fn abort(&self) -> io::Result<()> {
        self.aborted.store(true, Ordering::SeqCst);
        self.stream.shutdown(Shutdown::Both)
    }
}

#[cfg(feature = "native-permit")]
pub struct ConnectionAbort { stream: TcpStream, aborted: Arc<AtomicBool> }

#[cfg(feature = "native-permit")]
impl ConnectionAbort {
    pub fn abort(&self) -> io::Result<()> {
        self.aborted.store(true, Ordering::SeqCst);
        self.stream.shutdown(Shutdown::Both)
    }
}

impl Drop for ReservedConnection {
    fn drop(&mut self) { let _ = self.stream.shutdown(Shutdown::Both); }
}

fn inherit_descriptor(fd: i32) -> io::Result<()> {
    let flags = unsafe { fcntl(fd, 1) }; // F_GETFD
    if flags < 0 || unsafe { fcntl(fd, 2, flags & !1) } < 0 { // F_SETFD
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn check_inheritable_descriptors() -> io::Result<()> {
    // Enumerate the actual descriptor table. A numeric cap could miss an
    // inheritable descriptor when the host's open-file limit is larger.
    for item in fs::read_dir("/dev/fd")? {
        let item = item?;
        let name = item.file_name();
        let Some(fd) = name.to_str().and_then(|value| value.parse::<i32>().ok()) else { continue; };
        if fd < 3 { continue; }
        let flags = unsafe { fcntl(fd, 1) }; // F_GETFD
        if flags >= 0 && flags & 1 == 0 { // FD_CLOEXEC
            return Err(denied("An inheritable host descriptor is present."));
        }
    }
    Ok(())
}

fn terminate_group(child: &mut Child, limit: Duration, guarded: bool) -> io::Result<()> {
    if let Some(status) = child.try_wait()? {
        if guarded && !status.success() { return Err(denied("The engine guard exited without verified shutdown.")); }
        return Ok(());
    }
    if guarded {
        drop(child.stdin.take());
        let deadline = Instant::now() + limit;
        while Instant::now() < deadline {
            if let Some(status) = child.try_wait()? {
                if !status.success() { return Err(denied("The engine guard exited without verified shutdown.")); }
                return Ok(());
            }
            thread::sleep(Duration::from_millis(10));
        }
        return Err(io::Error::new(io::ErrorKind::TimedOut, "The engine guard did not exit."));
    }
    let group = i32::try_from(child.id()).map_err(|_| invalid("Candidate PID is invalid."))?;
    if unsafe { kill(-group, 15) } != 0 { child.kill()?; }
    let deadline = Instant::now() + limit;
    loop {
        if child.try_wait()?.is_some() { return Ok(()); }
        if Instant::now() >= deadline { break; }
        thread::sleep(Duration::from_millis(10));
    }
    if unsafe { kill(-group, 9) } != 0 { child.kill()?; }
    let reap_deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < reap_deadline {
        if child.try_wait()?.is_some() { return Ok(()); }
        thread::sleep(Duration::from_millis(10));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "The candidate process did not exit."))
}

impl Drop for D18ASupervisor {
    fn drop(&mut self) { let _ = self.stop(); }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::Path;

    fn pin(path: &Path, max: u64) -> ArtifactPin {
        let file = File::open(path).unwrap();
        let output = Command::new(HASH_EXEC).args(["-a", "256"]).stdin(Stdio::from(file)).output().unwrap();
        let sha = String::from_utf8(output.stdout).unwrap().split_whitespace().next().unwrap().to_string();
        ArtifactPin { path: path.to_path_buf(), sha256: sha, max_bytes: max }
    }

    #[test]
    fn starts_and_stops_only_a_pinned_sandboxed_disposable_worker() {
        let root = PathBuf::from(std::env::var("UB_NATIVE_TEST_ROOT").unwrap()).join(format!("worker-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let scratch = root.join("scratch"); let model = root.join("model");
        fs::create_dir(&scratch).unwrap(); fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&model).unwrap();
        let executable = root.join("worker.sh");
        fs::write(&executable, "#!/bin/sh\nwhile :; do /bin/sleep 1; done\n").unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o700)).unwrap();
        let sandbox = root.join("profile.sb");
        fs::write(&sandbox, "(version 1)(deny default)(allow process-exec)(allow process-fork)(allow file-read*)").unwrap();
        let manifest = root.join("runtime.lock"); fs::write(&manifest, "fixture runtime").unwrap();
        let weights = model.join("model.safetensors"); fs::write(&weights, "fixture weights").unwrap();
        let tokenizer = model.join("tokenizer.json"); fs::write(&tokenizer, "fixture tokenizer").unwrap();
        let candidate = EngineCandidate { guard_executable: None, executable: pin(&executable, 4096), sandbox_profile: pin(&sandbox, 4096),
            runtime_manifest: pin(&manifest, 4096), weights: pin(&weights, 4096), tokenizer: pin(&tokenizer, 4096),
            model_directory: model, scratch_directory: scratch, host: "127.0.0.1".into(), port: 12345,
            max_batch: 2, startup_deadline: Duration::from_millis(1000), hash_deadline: Duration::from_secs(5),
            stop_deadline: Duration::from_secs(2), restart_limit: 2 };
        let permit = VerifiedLaunchPermit { candidate: candidate.clone(), endpoint_secret: "x".repeat(32),
            #[cfg(feature = "native-permit")] verifier: None };
        let mut supervisor = D18ASupervisor::new(candidate).unwrap();
        supervisor.start(&permit).unwrap();
        thread::sleep(Duration::from_millis(400));
        assert!(supervisor.poll().unwrap().is_none());
        supervisor.stop().unwrap();
        supervisor.start(&permit).unwrap();
        // The first start's watchdog must not stop the second process.
        thread::sleep(Duration::from_millis(700));
        assert!(supervisor.poll().unwrap().is_none());
        thread::sleep(Duration::from_millis(400));
        assert!(supervisor.poll().unwrap().is_none());
        assert!(supervisor.listener.lock().unwrap().is_none());
        assert!(TcpListener::bind(("127.0.0.1", 12345)).is_ok());
        supervisor.stop().unwrap();
        assert!(supervisor.start(&permit).is_err());
    }

    #[test]
    fn connected_lease_ends_with_its_sandboxed_worker() {
        let root = PathBuf::from(std::env::var("UB_NATIVE_TEST_ROOT").unwrap())
            .join(format!("connection-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let scratch = root.join("scratch"); let model = root.join("model");
        fs::create_dir(&scratch).unwrap(); fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&model).unwrap();
        let source = root.join("worker.c");
        fs::write(&source, r#"#include <sys/socket.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
int main(int n, char **v) {
    if (n < 4) return 1;
    int fd = atoi(v[3]);
    int peer = accept(fd, 0, 0);
    char data[4096] = {0}, auth[512];
    if (peer < 0) return 2;
    int total = 0;
    while (total < (int)sizeof(data) - 1 && !strstr(data, "\r\n\r\n")) {
        int count = (int)read(peer, data + total, sizeof(data) - 1 - total);
        if (count <= 0) return 3;
        total += count;
    }
    const char *key = getenv("RAPID_MLX_API_KEY");
    if (!key) return 4;
    snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", key);
    if (strncmp(data, "POST /v1/embeddings HTTP/1.1\r\n", 30) || !strstr(data, auth)) return 5;
    if (write(peer, "ok", 2) != 2) return 6;
    for (;;) pause();
}
"#).unwrap();
        let executable = root.join("worker");
        assert!(Command::new("/usr/bin/cc").arg(&source).arg("-o").arg(&executable).status().unwrap().success());
        let port = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        let sandbox = root.join("profile.sb");
        fs::write(&sandbox, format!("(version 1)(import \"/System/Library/Sandbox/Profiles/dyld-support.sb\")(deny default)(allow process-exec)(allow file-read* (literal \"{}\") (subpath \"/usr/lib\") (subpath \"/System/Library\"))(allow sysctl-read)(allow syscall-unix syscall-mach)(allow network-inbound (local ip \"localhost:{}\"))", executable.display(), port)).unwrap();
        let manifest = root.join("runtime.lock"); fs::write(&manifest, "fixture runtime").unwrap();
        let weights = model.join("model.safetensors"); fs::write(&weights, "fixture weights").unwrap();
        let tokenizer = model.join("tokenizer.json"); fs::write(&tokenizer, "fixture tokenizer").unwrap();
        let candidate = EngineCandidate { guard_executable: None, executable: pin(&executable, 4 * 1024 * 1024), sandbox_profile: pin(&sandbox, 4096),
            runtime_manifest: pin(&manifest, 4096), weights: pin(&weights, 4096), tokenizer: pin(&tokenizer, 4096),
            model_directory: model, scratch_directory: scratch, host: "127.0.0.1".into(), port,
            max_batch: 2, startup_deadline: Duration::from_secs(5), hash_deadline: Duration::from_secs(5),
            stop_deadline: Duration::from_secs(2), restart_limit: 2 };
        let permit = VerifiedLaunchPermit { candidate: candidate.clone(), endpoint_secret: "x".repeat(32),
            #[cfg(feature = "native-permit")] verifier: None };
        let mut supervisor = D18ASupervisor::new(candidate).unwrap();
        supervisor.start(&permit).unwrap();
        let mut lease = supervisor.connect_reserved(Instant::now() + Duration::from_secs(4)).unwrap();
        lease.send_embedding_request(b"{}").unwrap();
        let mut response = [0; 2];
        assert_eq!(lease.read(&mut response).unwrap(), 2);
        assert_eq!(&response, b"ok");
        assert!(lease.check().is_ok());
        supervisor.stop().unwrap();
        assert!(lease.check().is_err());
        assert!(lease.write_all(b"more").is_err());
        supervisor.start(&permit).unwrap();
        assert!(lease.check().is_err());
        let next = supervisor.connect_reserved(Instant::now() + Duration::from_secs(2)).unwrap();
        next.abort().unwrap();
        assert!(next.check().is_err());
        supervisor.stop().unwrap();
    }

    #[cfg(feature = "native-permit")]
    pub(crate) fn readiness_fixture(label: &str) -> (D18ASupervisor, VerifiedLaunchPermit) {
        let root = PathBuf::from(std::env::var("UB_NATIVE_TEST_ROOT").unwrap())
            .join(format!("ready-{label}-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let scratch = root.join("scratch"); let model = root.join("model");
        fs::create_dir(&scratch).unwrap(); fs::set_permissions(&scratch, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&model).unwrap();
        let source = root.join("worker.c");
        fs::write(&source, r#"#include <sys/socket.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>
int main(int n, char **v) {
    if (n < 6) return 1;
    int fd = atoi(v[3]);
    for (;;) {
        int peer = accept(fd, 0, 0); if (peer < 0) return 2;
        char data[4096] = {0}, auth[512], body[2048], response[4096];
        int total = 0;
        while (total < (int)sizeof(data)-1 && !strstr(data, "\r\n\r\n")) {
            int count = (int)read(peer, data+total, sizeof(data)-1-total);
            if (count <= 0) return 3; total += count;
        }
        const char *key = getenv("RAPID_MLX_API_KEY"); if (!key) return 4;
        snprintf(auth, sizeof(auth), "Authorization: Bearer %s\r\n", key);
        if (!strstr(data, auth)) return 5;
        const char *model = strstr(v[0], "wrong") ? "/wrong/model" : v[5];
        if (!strncmp(data, "GET /v1/models HTTP/1.1\r\n", 25)) {
            snprintf(body, sizeof(body), "{\"object\":\"list\",\"data\":[{\"id\":\"%s\"}]}", model);
        } else if (!strncmp(data, "POST /v1/embeddings HTTP/1.1\r\n", 30)) {
            snprintf(body, sizeof(body), "{\"object\":\"list\",\"model\":\"%s\",\"data\":[{\"object\":\"embedding\",\"index\":0,\"embedding\":[1,0,0]}]}", model);
        } else return 7;
        int size = snprintf(response, sizeof(response), "HTTP/1.1 200 OK\r\nContent-Length: %zu\r\nConnection: close\r\n\r\n%s", strlen(body), body);
        if (write(peer, response, size) != size) return 6;
        close(peer);
    }
}
"#).unwrap();
        let executable = root.join(format!("worker-{label}"));
        assert!(Command::new("/usr/bin/cc").arg(&source).arg("-o").arg(&executable).status().unwrap().success());
        let port = TcpListener::bind(("127.0.0.1", 0)).unwrap().local_addr().unwrap().port();
        let sandbox = root.join("profile.sb");
        fs::write(&sandbox, format!("(version 1)(import \"/System/Library/Sandbox/Profiles/dyld-support.sb\")(deny default)(allow process-exec)(allow file-read* (literal \"{}\") (subpath \"/usr/lib\") (subpath \"/System/Library\"))(allow sysctl-read)(allow syscall-unix syscall-mach)(allow network-inbound (local ip \"localhost:{}\"))", executable.display(), port)).unwrap();
        let manifest = root.join("runtime.lock"); fs::write(&manifest, "fixture runtime").unwrap();
        let weights = model.join("model.safetensors"); fs::write(&weights, "fixture weights").unwrap();
        let tokenizer = model.join("tokenizer.json"); fs::write(&tokenizer, "fixture tokenizer").unwrap();
        let candidate = EngineCandidate { guard_executable: None, executable: pin(&executable, 4 * 1024 * 1024), sandbox_profile: pin(&sandbox, 4096),
            runtime_manifest: pin(&manifest, 4096), weights: pin(&weights, 4096), tokenizer: pin(&tokenizer, 4096),
            model_directory: model, scratch_directory: scratch, host: "127.0.0.1".into(), port,
            max_batch: 2, startup_deadline: Duration::from_millis(1200), hash_deadline: Duration::from_secs(5),
            stop_deadline: Duration::from_secs(2), restart_limit: 2 };
        let permit = VerifiedLaunchPermit { candidate: candidate.clone(), endpoint_secret: "x".repeat(32), verifier: None };
        (D18ASupervisor::new(candidate).unwrap(), permit)
    }

    #[cfg(feature = "native-permit")]
    pub(crate) fn readiness_fixture_guarded(label: &str) -> (D18ASupervisor, VerifiedLaunchPermit) {
        let (supervisor, old_permit) = readiness_fixture(label);
        let mut candidate = supervisor.candidate.clone();
        let guard = PathBuf::from(std::env::var("UB_ENGINE_GUARD_BINARY").unwrap());
        candidate.guard_executable = Some(pin(&guard, 16 * 1024 * 1024));
        let permit = VerifiedLaunchPermit { candidate: candidate.clone(), endpoint_secret: old_permit.endpoint_secret, verifier: None };
        (D18ASupervisor::new(candidate).unwrap(), permit)
    }

    #[cfg(feature = "native-permit")]
    #[test]
    fn guarded_supervisor_stops_its_sandboxed_worker() {
        let (mut supervisor, permit) = readiness_fixture_guarded("guarded");
        supervisor.start(&permit).unwrap();
        supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).unwrap();
        assert!(supervisor.poll().unwrap().is_none());
        supervisor.stop().unwrap();
        assert!(supervisor.child.lock().unwrap().is_none());
    }

    #[cfg(feature = "native-permit")]
    #[test]
    fn authenticated_readiness_keeps_the_worker_until_stop() {
        let (mut supervisor, permit) = readiness_fixture("good");
        supervisor.start(&permit).unwrap();
        supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).unwrap();
        thread::sleep(Duration::from_millis(1500));
        assert!(supervisor.poll().unwrap().is_none());
        assert_eq!(supervisor.ready_generation.load(Ordering::SeqCst), 1);
        supervisor.stop().unwrap();
        assert!(supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).is_err());
        supervisor.start(&permit).unwrap();
        assert_eq!(supervisor.ready_generation.load(Ordering::SeqCst), 0);
        supervisor.stop().unwrap();
    }

    #[cfg(feature = "native-permit")]
    #[test]
    fn artifact_change_invalidates_connection_and_stops_worker() {
        let (mut supervisor, permit) = readiness_fixture("artifact");
        supervisor.start(&permit).unwrap();
        supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).unwrap();
        let mut connection = supervisor.connect_reserved(Instant::now() + Duration::from_secs(2)).unwrap();
        fs::write(&supervisor.candidate.tokenizer.path, "changed tokenizer").unwrap();
        assert!(connection.send_embedding_request(b"{}").is_err());
        thread::sleep(Duration::from_millis(700));
        assert!(supervisor.child.lock().unwrap().is_none());
        assert!(supervisor.listener.lock().unwrap().is_none());
    }

    #[cfg(feature = "native-permit")]
    #[test]
    fn wrong_model_never_becomes_ready_and_watchdog_stops_it() {
        let (mut supervisor, permit) = readiness_fixture("wrong");
        supervisor.start(&permit).unwrap();
        assert!(supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).is_err());
        thread::sleep(Duration::from_millis(1500));
        assert_eq!(supervisor.ready_generation.load(Ordering::SeqCst), 0);
        assert!(supervisor.child.lock().unwrap().is_none());
        assert!(supervisor.listener.lock().unwrap().is_none());
    }

    #[cfg(feature = "native-permit")]
    #[test]
    fn watchdog_stops_on_revocation_and_expiry_after_readiness() {
        use base64::{engine::general_purpose::STANDARD, Engine};
        use ed25519_dalek::{Signer, SigningKey};
        use serde_json::{json, Value};
        use std::io::{BufRead, BufReader};
        use std::os::unix::net::UnixListener;
        use std::time::{SystemTime, UNIX_EPOCH};
        let (mut supervisor, mut permit) = readiness_fixture("lease");
        let socket = PathBuf::from(std::env::var("UB_NATIVE_SOCKET_ROOT").unwrap())
            .join(format!("engine-{}.sock", std::process::id()));
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let signing = SigningKey::from_bytes(&[42; 32]);
        let public = signing.verifying_key().to_bytes();
        let active = Arc::new(AtomicBool::new(true));
        let expired = Arc::new(AtomicBool::new(false));
        let running = Arc::new(AtomicBool::new(true));
        let host_generation = Arc::new(AtomicU64::new(1));
        let flags = (Arc::clone(&active), Arc::clone(&expired), Arc::clone(&running), Arc::clone(&host_generation));
        let server = thread::spawn(move || {
            while flags.2.load(Ordering::SeqCst) {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => { thread::sleep(Duration::from_millis(10)); continue; },
                    Err(_) => break,
                };
                let mut line = String::new();
                if BufReader::new(stream.try_clone().unwrap()).read_line(&mut line).is_err() { continue; }
                let request: Value = serde_json::from_str(&line).unwrap();
                let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_millis() as u64;
                let mut response = if flags.0.load(Ordering::SeqCst) {
                    json!({"version":1,"request_id":request["request_id"],"result":{
                        "challenge":request["payload"]["challenge"],"engine_spec_sha256":"a".repeat(64),
                        "qualification_report_sha256":"b".repeat(64),"retrieval_profile_sha256":"d".repeat(64),
                        "engine_run_id":"fixture-run","restart_limit":2,"claimed":true,"supervisor_generation":flags.3.load(Ordering::SeqCst),
                        "lease_id":"c".repeat(32),"operation_id":"synthetic-run",
                        "qualification_receipt_id":"synthetic-qualification","launch_receipt_id":"synthetic-launch",
                        "expires_unix_ms":if flags.1.load(Ordering::SeqCst) { now - 1 } else { now + 10000 }
                    }})
                } else { json!({"version":1,"request_id":request["request_id"],"error":"revoked"}) };
                let signature = signing.sign(&serde_json::to_vec(&response).unwrap());
                response["signature"] = Value::String(STANDARD.encode(signature.to_bytes()));
                let _ = stream.write_all(&serde_json::to_vec(&response).unwrap());
                let _ = stream.write_all(b"\n");
            }
        });
        let lease = json!({"operation_id":"synthetic-run","lease_id":"c".repeat(32),"operation_kind":"retrieval_engine_run"});
        permit.verifier = Some(Arc::new(crate::HostLeaseVerifier::new(socket.clone(), public, lease.clone(),
            "a".repeat(64), "b".repeat(64), "d".repeat(64), "fixture-run".into(), 2, "e".repeat(64), 1).unwrap()));
        supervisor.start(&permit).unwrap();
        supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).unwrap();
        let mut connection = supervisor.connect_reserved(Instant::now() + Duration::from_secs(2)).unwrap();
        connection.send_embedding_request(b"{}").unwrap();
        let mut first = [0u8; 1];
        assert_eq!(connection.read(&mut first).unwrap(), 1);
        active.store(false, Ordering::SeqCst);
        let mut protected = [0x7fu8; 1];
        assert!(connection.read(&mut protected).is_err());
        assert_eq!(protected, [0x7f]);
        thread::sleep(Duration::from_millis(900));
        assert!(supervisor.child.lock().unwrap().is_none());
        assert_eq!(supervisor.ready_generation.load(Ordering::SeqCst), 0);
        active.store(true, Ordering::SeqCst);
        host_generation.store(2, Ordering::SeqCst);
        permit.verifier = Some(Arc::new(crate::HostLeaseVerifier::new(socket, public, lease,
            "a".repeat(64), "b".repeat(64), "d".repeat(64), "fixture-run".into(), 2, "e".repeat(64), 2).unwrap()));
        supervisor.start(&permit).unwrap();
        supervisor.confirm_ready(Instant::now() + Duration::from_secs(1)).unwrap();
        expired.store(true, Ordering::SeqCst);
        thread::sleep(Duration::from_millis(900));
        assert!(supervisor.child.lock().unwrap().is_none());
        assert_eq!(supervisor.ready_generation.load(Ordering::SeqCst), 0);
        running.store(false, Ordering::SeqCst);
        server.join().unwrap();
    }

    #[test]
    fn passes_only_the_selected_descriptor_to_a_child() {
        use std::os::unix::net::UnixStream;
        let (selected, other) = UnixStream::pair().unwrap();
        let selected_fd = selected.as_raw_fd();
        let other_fd = other.as_raw_fd();
        let selected_flags = unsafe { fcntl(selected_fd, 1) };
        assert_ne!(selected_flags & 1, 0);
        let mut command = Command::new("/bin/sh");
        command.arg("-c").arg("test -e /dev/fd/$1 && test ! -e /dev/fd/$2")
            .arg("fd-check").arg(selected_fd.to_string()).arg(other_fd.to_string())
            .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        unsafe { command.pre_exec(move || inherit_descriptor(selected_fd)); }
        assert!(command.status().unwrap().success());
        assert_eq!(unsafe { fcntl(selected_fd, 1) }, selected_flags);
    }

    #[test]
    fn sandbox_launcher_preserves_the_reserved_listener() {
        use std::os::unix::net::UnixStream;
        let root = PathBuf::from(std::env::var("UB_NATIVE_TEST_ROOT").unwrap());
        let profile = root.join("listener-fd-test.sb");
        fs::write(&profile, "(version 1)(deny default)(allow process-exec)(allow file-read*)").unwrap();
        let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
        let address = listener.local_addr().unwrap();
        assert!(TcpListener::bind(address).is_err());
        let (other, _peer) = UnixStream::pair().unwrap();
        let listener_fd = listener.as_raw_fd();
        let other_fd = other.as_raw_fd();
        let mut command = Command::new(SANDBOX_EXEC);
        command.arg("-f").arg(profile).arg("/bin/sh").arg("-c")
            .arg("test -e /dev/fd/$1 && test ! -e /dev/fd/$2")
            .arg("fd-check").arg(listener_fd.to_string()).arg(other_fd.to_string())
            .env_clear().stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null());
        unsafe { command.pre_exec(move || inherit_descriptor(listener_fd)); }
        assert!(command.status().unwrap().success());
        assert!(TcpListener::bind(address).is_err());
    }

    #[test]
    fn rejects_inheritable_host_descriptors() {
        use std::os::fd::AsRawFd;
        let file = File::open("/dev/null").unwrap();
        let fd = file.as_raw_fd();
        let original = unsafe { fcntl(fd, 1) };
        assert!(original >= 0);
        assert_eq!(unsafe { fcntl(fd, 2, original & !1) }, 0); // F_SETFD
        let result = check_inheritable_descriptors();
        assert_eq!(unsafe { fcntl(fd, 2, original) }, 0);
        assert!(result.is_err());
    }

    #[test]
    fn rejects_changed_and_oversized_artifacts() {
        let root = PathBuf::from(std::env::var("UB_NATIVE_TEST_ROOT").unwrap()).join(format!("hash-{}", std::process::id()));
        fs::create_dir_all(&root).unwrap();
        let path = root.join("artifact"); fs::write(&path, "original").unwrap();
        let expected = pin(&path, 16);
        let guard = artifact_hash(&expected, Instant::now() + Duration::from_secs(5)).unwrap();
        fs::write(&path, "changed").unwrap();
        assert!(guard.check().is_err());
        assert!(artifact_hash(&expected, Instant::now() + Duration::from_secs(5)).is_err());
        let mut small = expected.clone(); small.max_bytes = 1;
        assert!(artifact_hash(&small, Instant::now() + Duration::from_secs(5)).is_err());
        let link = root.join("artifact-link");
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let mut linked = expected; linked.path = link;
        assert!(artifact_hash(&linked, Instant::now() + Duration::from_secs(5)).is_err());
    }
}
