//! The paired app on this process's stdin and stdout. Stderr is only for logs.

#![forbid(unsafe_code)]

use std::{process::ExitCode, sync::Arc};

use fed_app_stdio::Device;
use fed_core::identity::DeviceKeypair;
use tracing_subscriber::{
    filter::{LevelFilter, Targets},
    layer::SubscriberExt,
    util::SubscriberInitExt,
};

/// The same switch that lets Callosum use a private test service without TLS.
const PLAIN_HTTP: &str = "CALLOSUM_ALLOW_INSECURE_ENROLLMENT";

fn main() -> ExitCode {
    // The client's debug lines say why a connection attempt failed.
    let levels = Targets::new()
        .with_default(LevelFilter::WARN)
        .with_target("fed_client", LevelFilter::DEBUG);
    tracing_subscriber::registry()
        .with(
            tracing_subscriber::fmt::layer()
                .with_ansi(false)
                .with_writer(std::io::stderr),
        )
        .with(levels)
        .init();
    match serve() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            ExitCode::FAILURE
        }
    }
}

fn serve() -> Result<(), Box<dyn std::error::Error>> {
    let plain_http = std::env::var_os(PLAIN_HTTP).is_some_and(|value| value == "1");
    // A phone's key. With any other, this device can't be sure to be the one of
    // the two that may open a relay.
    let key = DeviceKeypair::generate_for_app()?;
    let device = Device::new(key).with_plain_http(plain_http);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?;
    let result = runtime.block_on(fed_app_stdio::run(
        Arc::new(device),
        tokio::io::stdin(),
        tokio::io::stdout(),
    ));
    // After a failed output, a thread can still be blocked reading stdin.
    runtime.shutdown_background();
    Ok(result?)
}
