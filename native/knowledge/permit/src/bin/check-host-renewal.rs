//! Diagnostic entry point for a signed lease renewal.
use spec_relay_native_permit::HostLeaseVerifier;
use serde_json::Value;
use std::io::{self, Read};
use std::path::PathBuf;
fn main() { if let Err(error) = run() { eprintln!("{error}"); std::process::exit(1); } }
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 10 || args[2].len() != 64 || !args[2].is_ascii() { return Err(io::ErrorKind::InvalidInput.into()); }
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&args[2][index*2..index*2+2],16).map_err(|_| io::ErrorKind::InvalidInput)?;
    }
    let mut bytes = Vec::new(); io::stdin().take(2*1024*1024).read_to_end(&mut bytes)?;
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| io::ErrorKind::InvalidInput)?;
    let verifier = HostLeaseVerifier::new(PathBuf::from(&args[1]), key, value["initial"].clone(),
        args[3].clone(), args[4].clone(), args[5].clone(), args[6].clone(), args[7].parse().map_err(|_| io::ErrorKind::InvalidInput)?, args[8].clone(), args[9].parse().map_err(|_| io::ErrorKind::InvalidInput)?)?;
    verifier.preflight()?;
    verifier.renew(value["renewed"].clone())?;
    verifier.preflight()
}
