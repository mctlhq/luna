//! A fake station around the real extension host, for machines where Luna
//! itself does not build. Usage: `stand <data-dir>`.
//!
//! `<data-dir>/wasm-extensions.toml` is the same file that Luna reads.
//! `<data-dir>/station.json` is the device state; it is read on every call, so
//! a test can change it, or delete it to imitate a failure.

use std::{path::PathBuf, sync::Arc};

use anyhow::{Context, Result};
use luna_wasm_host::{DeviceFuture, DeviceInfo, DeviceSource};

struct FakeStation(PathBuf);

impl DeviceSource for FakeStation {
    fn snapshot(&self) -> DeviceFuture {
        let path = self.0.clone();
        Box::pin(async move {
            let raw = tokio::fs::read(path).await?;
            let info: DeviceInfo = serde_json::from_slice(&raw)?;
            Ok(DeviceInfo::project(
                &info.model,
                &info.architecture,
                info.features.iter().map(String::as_str),
                info.uptime_s,
            ))
        })
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt().with_ansi(false).init();
    let root = PathBuf::from(std::env::args().nth(1).context("usage: stand <data-dir>")?);
    let station = Arc::new(FakeStation(root.join("station.json")));
    if luna_wasm_host::start(&root, station).await?.is_none() {
        tracing::info!("MCP extension is not enabled");
    }
    std::future::pending().await
}
