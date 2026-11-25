//! Disposable parent-death guard for one directly owned sandboxed worker.
use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

unsafe extern "C" { fn kill(pid: i32, signal: i32) -> i32; }

fn main() { if run().is_err() { std::process::exit(1); } }
fn run() -> io::Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() < 3 || args[0] != "-f" { return Err(io::ErrorKind::InvalidInput.into()); }
    let mut child = Command::new("/usr/bin/sandbox-exec").args(args)
        .stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::null()).process_group(0).spawn()?;
    let (sender, receiver) = mpsc::channel();
    std::thread::spawn(move || {
        let mut stdin = io::stdin().lock(); let mut buffer = [0u8; 64];
        loop {
            match stdin.read(&mut buffer) {
                Ok(0) | Err(_) => { let _ = sender.send(()); return; }
                Ok(_) => (),
            }
        }
    });
    let unexpected_exit = loop {
        // Keep the exited child waitable until after the group signal. This reserves its PID.
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe { libc::waitid(libc::P_PID, child.id(), &mut info, libc::WEXITED | libc::WNOHANG | libc::WNOWAIT) } != 0 {
            return Err(io::Error::last_os_error());
        }
        if unsafe { info.si_pid() } != 0 { break true; }
        match receiver.recv_timeout(Duration::from_millis(20)) {
            Ok(()) | Err(mpsc::RecvTimeoutError::Disconnected) => break false,
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    };
    // The child remains unreaped here. Its PID cannot yet be reused.
    let group = i32::try_from(child.id()).map_err(|_| io::ErrorKind::InvalidInput)?;
    if unsafe { kill(-group, 9) } != 0 { child.kill()?; }
    let deadline = Instant::now() + Duration::from_secs(3);
    while Instant::now() < deadline {
        if child.try_wait()?.is_some() {
            return if unexpected_exit { Err(io::Error::new(io::ErrorKind::BrokenPipe, "The owned worker exited before shutdown.")) } else { Ok(()) };
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    Err(io::Error::new(io::ErrorKind::TimedOut, "The owned worker did not exit."))
}
