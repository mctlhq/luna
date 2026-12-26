//! Sandboxed WASM extension host for Luna.
//!
//! The host owns HTTP, credentials, permissions and resource limits; the guest
//! module owns the MCP protocol. See `contract/ABI.md` for the boundary.
//!
//! This crate does not depend on Luna, so the same code runs in Luna and in the
//! `stand` example on machines where Luna itself does not build.

mod abi;
mod config;
mod device;
mod http;
mod runtime;

pub use abi::{Manifest, ABI_VERSION, PERMISSION_DEVICE_READ};
pub use config::{ClientConfig, ExtensionConfig, CONFIG_FILE};
pub use device::{DeviceFuture, DeviceInfo, DeviceSource};
pub use http::{router, start, ENDPOINT, PROTOCOL_VERSION};
pub use runtime::{CallError, DeviceAccess, Extension, Limits};
