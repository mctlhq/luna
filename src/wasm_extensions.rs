//! Connects the optional WASM extension host to Luna's device state.

use std::sync::Arc;

use luna_wasm_host::{DeviceFuture, DeviceInfo, DeviceSource};

use super::App;

/// The same state as `GET /api/device`, read without a request to ourselves
/// and without the room, the LED topology or the profile source.
struct Station(App);

impl DeviceSource for Station {
    fn snapshot(&self) -> DeviceFuture {
        let app = self.0.clone();
        Box::pin(async move {
            let profile = app.device.lock().await.clone();
            Ok(DeviceInfo::project(
                &profile.model,
                &profile.architecture,
                profile.features.iter().map(String::as_str),
                app.started.elapsed().as_secs(),
            ))
        })
    }
}

/// Never stops or delays Luna. Call it after Luna has bound its own address, so
/// that a wrong `listen` port costs the extension its socket and not Luna.
pub(super) fn start(app: &App) {
    let app = app.clone();
    tokio::spawn(async move {
        if let Err(error) = luna_wasm_host::start(&app.root, Arc::new(Station(app.clone()))).await {
            tracing::error!(error = %format!("{error:#}"), "MCP extension is not started");
        }
    });
}
