//! Diagnostic entry point for signed synthetic candidate checks.
use spec_relay_native_permit::{authorize_launch, HostLeaseVerifier, supervisor::{ArtifactPin, EngineCandidate, WEIGHTS_SHA256, TOKENIZER_SHA256}};
use serde_json::Value;
use std::io::{self, Read};
use std::path::PathBuf;
use std::time::Duration;

fn main() { if let Err(error) = run() { eprintln!("{error}"); std::process::exit(1); } }
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 10 || args[2].len() != 64 { return Err(io::ErrorKind::InvalidInput.into()); }
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&args[2][index * 2..index * 2 + 2], 16).map_err(|_| io::ErrorKind::InvalidInput)?;
    }
    let generation = args[9].parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut input = Vec::new(); io::stdin().take(2 * 1024 * 1024).read_to_end(&mut input)?;
    let value: Value = serde_json::from_slice(&input).map_err(|_| io::ErrorKind::InvalidInput)?;
    let spec = &value["spec"];
    let string = |key: &str| spec[key].as_str().map(str::to_owned).ok_or(io::ErrorKind::InvalidInput);
    let number = |key: &str| spec[key].as_u64().ok_or(io::ErrorKind::InvalidInput);
    let pin = |path: &str, sha: &str, size: &str| -> io::Result<ArtifactPin> {
        Ok(ArtifactPin { path: PathBuf::from(string(path)?), sha256: string(sha)?, max_bytes: number(size)? })
    };
    let model = PathBuf::from(string("model_directory")?);
    let candidate = EngineCandidate {
        guard_executable: Some(pin("guard_executable_path", "guard_executable_sha256", "guard_executable_max_bytes")?),
        executable: pin("executable_path", "executable_sha256", "executable_max_bytes")?,
        runtime_manifest: pin("runtime_manifest_path", "runtime_manifest_sha256", "runtime_manifest_max_bytes")?,
        sandbox_profile: pin("sandbox_profile_path", "sandbox_profile_sha256", "sandbox_profile_max_bytes")?,
        weights: ArtifactPin {path:model.join("model.safetensors"), sha256:WEIGHTS_SHA256.into(),max_bytes:number("weights_max_bytes")?},
        tokenizer: ArtifactPin {path:model.join("tokenizer.json"), sha256:TOKENIZER_SHA256.into(),max_bytes:number("tokenizer_max_bytes")?},
        model_directory:model, scratch_directory:PathBuf::from(string("scratch_directory")?), host:"127.0.0.1".into(),
        port:number("port")?.try_into().map_err(|_| io::ErrorKind::InvalidInput)?,
        max_batch:number("max_batch")?.try_into().map_err(|_| io::ErrorKind::InvalidInput)?,
        startup_deadline:Duration::from_millis(number("startup_ms")?), hash_deadline:Duration::from_millis(number("hash_ms")?),
        stop_deadline:Duration::from_millis(number("stop_ms")?), restart_limit:number("restart_limit")?.try_into().map_err(|_| io::ErrorKind::InvalidInput)?,
    };
    let verifier = HostLeaseVerifier::new(PathBuf::from(&args[1]), key, value["lease"].clone(),
        args[3].clone(), args[4].clone(), args[5].clone(), args[6].clone(), args[7].parse().map_err(|_| io::ErrorKind::InvalidInput)?, args[8].clone(), generation)?;
    let _permit = authorize_launch(candidate, verifier)?;
    Ok(())
}
