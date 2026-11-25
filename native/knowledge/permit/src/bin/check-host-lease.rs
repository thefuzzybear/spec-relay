//! Diagnostic entry point for a host lease. It does not start an engine.
use spec_relay_native_permit::HostLeaseVerifier;
use std::io::{self, Read};
use std::path::PathBuf;

fn main() {
    if let Err(error) = run() { eprintln!("{error}"); std::process::exit(1); }
}

fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 10 || args[2].len() != 64 { return Err(io::ErrorKind::InvalidInput.into()); }
    let mut key = [0u8; 32];
    for (index, byte) in key.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&args[2][index * 2..index * 2 + 2], 16).map_err(|_| io::ErrorKind::InvalidInput)?;
    }
    let generation = args[9].parse().map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut input = Vec::new();
    io::stdin().take(2 * 1024 * 1024).read_to_end(&mut input)?;
    let lease = serde_json::from_slice(&input).map_err(|_| io::ErrorKind::InvalidInput)?;
    HostLeaseVerifier::new(PathBuf::from(&args[1]), key, lease, args[3].clone(), args[4].clone(), args[5].clone(), args[6].clone(), args[7].parse().map_err(|_| io::ErrorKind::InvalidInput)?, args[8].clone(), generation)?.preflight()
}
