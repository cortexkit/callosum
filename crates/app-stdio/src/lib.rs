//! A paired desktop app without a screen, driven by JSON lines.
//!
//! One process is one device. It joins an account, pairs with a computer and
//! sends calls, through the public API of `cortexkit-fed-client` and in the
//! way the desktop app does it. End-to-end tests in other languages use it as
//! "the app". `docs/development.md` describes the lines.

#![forbid(unsafe_code)]

mod account;
mod calls;
mod device;
mod join;
mod memory;
mod pair;
mod protocol;
mod routes;
mod server;
#[cfg(test)]
#[path = "../tests/support/app.rs"]
mod test_app;
#[cfg(test)]
mod test_rows;

#[cfg(test)]
extern crate self as fed_app_stdio;

pub use device::Device;
pub use memory::MemoryStore;
pub use server::run;
