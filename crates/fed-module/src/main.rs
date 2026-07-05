//! The InterSUBC federation module binary.
//!
//! Composes fed-core's protocol layers with the subc loopback side: WAN
//! endpoint (Noise IK listener/dialer per profile), per-(peer, remote module)
//! loopback re-export providers, and exposure-gated tool-call forwarding.
//! Wire contract: docs/fed-wire.md (r3).
//!
//! Build order (charter phase 1): profile/identity + Noise transport landed in
//! fed-core first; the subc wiring (providers, forwarding, keepalive reaper)
//! is the next slice. This binary currently only proves the fed-core layers
//! link and the profile/keygen CLI surface (`fed-module init`) works.

#![forbid(unsafe_code)]

use std::path::PathBuf;
use std::process::ExitCode;

use fed_core::identity::DeviceKeypair;

fn main() -> ExitCode {
    let mut args = std::env::args_os().skip(1);
    match args.next().and_then(|a| a.into_string().ok()).as_deref() {
        Some("init") => {
            let Some(path) = args.next().map(PathBuf::from) else {
                eprintln!("usage: fed-module init <device-key-path>");
                return ExitCode::FAILURE;
            };
            let keypair = match DeviceKeypair::generate() {
                Ok(kp) => kp,
                Err(e) => {
                    eprintln!("keygen failed: {e}");
                    return ExitCode::FAILURE;
                }
            };
            if let Err(e) = keypair.save(&path) {
                eprintln!("could not write key file: {e}");
                return ExitCode::FAILURE;
            }
            // Public half + fingerprint are what the operator pastes into the
            // OTHER machine's profile; print exactly those.
            println!("public_key_hex: {}", keypair.public().to_hex());
            println!("fingerprint:    {}", keypair.public().fingerprint());
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("fed-module: daemon mode not yet implemented; available: init <path>");
            ExitCode::FAILURE
        }
    }
}
