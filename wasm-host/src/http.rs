//! Stateless Streamable HTTP (MCP 2025-11-25) in front of the guest.
//!
//! Order matters: Host, Origin and the token are checked before the body is
//! read, before a queue slot is taken and before the device is asked.

use std::{
    collections::BTreeSet,
    net::SocketAddr,
    path::Path,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{bail, Context, Result};
use axum::{
    body::{to_bytes, Body},
    extract::{Request, State},
    http::{header, HeaderMap, HeaderValue, Method, StatusCode},
    response::{IntoResponse, Response},
    routing::any,
    Router,
};
use http_body_util::LengthLimitError;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::{net::TcpListener, sync::Semaphore, task, time::timeout};

use crate::{
    abi::{Reply, Request as GuestRequest, PERMISSION_DEVICE_READ},
    config::{read_module, read_token, ExtensionConfig},
    device::DeviceSource,
    runtime::{CallError, DeviceAccess, Extension, Limits},
};

pub const ENDPOINT: &str = "/extensions/mcp";
/// The only MCP revision this host and guest implement.
pub const PROTOCOL_VERSION: &str = "2025-11-25";

const BODY_TIMEOUT: Duration = Duration::from_secs(5);
const DEVICE_TIMEOUT: Duration = Duration::from_millis(250);

/// An answer repeats the id, so a longer one could push a correct answer over
/// the output limit. Clients use numbers or UUIDs.
const MAX_ID: usize = 1024;

const PARSE_ERROR: i32 = -32700;
const INVALID_REQUEST: i32 = -32600;
const INTERNAL_ERROR: i32 = -32603;
/// Transport refusals: not a JSON-RPC predefined code.
const REFUSED: i32 = -32000;

struct Client {
    name: String,
    /// Tokens are compared as digests: equal length, no early exit on content.
    token: [u8; 32],
    permissions: BTreeSet<String>,
}

struct Server {
    /// `None` when the module could not be loaded; every call then gets 503.
    extension: Option<Arc<Extension>>,
    device: Arc<dyn DeviceSource>,
    clients: Vec<Client>,
    permissions: BTreeSet<String>,
    port: u16,
    limits: Limits,
    /// Running plus waiting requests.
    admission: Arc<Semaphore>,
    /// One guest at a time, first come first served.
    active: Arc<Semaphore>,
}

/// Starts the listener if `<root>/wasm-extensions.toml` enables it, and returns
/// its address. It runs until the Tokio runtime ends. An error means "no MCP
/// endpoint", never "no Luna": the caller logs it and goes on.
pub async fn start(root: &Path, device: Arc<dyn DeviceSource>) -> Result<Option<SocketAddr>> {
    let Some(config) = ExtensionConfig::load(root)? else {
        return Ok(None);
    };
    let listener = TcpListener::bind(config.listen)
        .await
        .with_context(|| format!("bind {}", config.listen))?;
    let address = listener.local_addr()?;
    let root = root.to_path_buf();
    // Compiling a module is CPU work: keep it off the async threads.
    let app = task::spawn_blocking(move || {
        router(&root, &config, address.port(), device, Limits::default())
    })
    .await
    .context("extension loader")??;
    tokio::spawn(async move {
        if let Err(error) = axum::serve(listener, app).await {
            tracing::error!(%error, "MCP extension listener stopped");
        }
    });
    tracing::info!(%address, "MCP extension listening");
    Ok(Some(address))
}

/// Builds the service. A bad module is logged and answered with 503; bad
/// credentials or configuration are an error.
pub fn router(
    root: &Path,
    config: &ExtensionConfig,
    port: u16,
    device: Arc<dyn DeviceSource>,
    limits: Limits,
) -> Result<Router> {
    config.validate()?;
    let mut clients: Vec<Client> = Vec::new();
    for client in &config.clients {
        let token = digest(
            read_token(&root.join(&client.token_file))
                .with_context(|| format!("client {}", client.name))?
                .as_bytes(),
        );
        if clients.iter().any(|known| known.token == token) {
            bail!("two clients share one token");
        }
        clients.push(Client {
            name: client.name.clone(),
            token,
            permissions: client.permissions.clone(),
        });
    }
    let loaded = read_module(&root.join(&config.module), limits.module_bytes)
        .and_then(|bytes| Extension::load(&bytes, &config.id, &config.sha256, limits));
    let extension = match loaded {
        Ok(extension) => {
            let manifest = extension.manifest();
            tracing::info!(
                id = %manifest.id, version = %manifest.version, sha256 = %extension.sha256(),
                "WASM extension loaded"
            );
            Some(Arc::new(extension))
        }
        Err(error) => {
            tracing::error!(error = %format!("{error:#}"), "WASM extension is unavailable");
            None
        }
    };
    let server = Server {
        extension,
        device,
        clients,
        permissions: config.permissions.clone(),
        port,
        limits,
        admission: Arc::new(Semaphore::new(limits.queue + 1)),
        active: Arc::new(Semaphore::new(1)),
    };
    Ok(Router::new()
        .route(ENDPOINT, any(serve))
        .with_state(Arc::new(server)))
}

async fn serve(State(server): State<Arc<Server>>, request: Request) -> Response {
    let started = Instant::now();
    let request_id = uuid::Uuid::new_v4();
    let mut call = Call::default();
    let response = match server.answer(request, &mut call).await {
        Ok(response) => response,
        Err(refusal) => refusal.into_response(),
    };
    // No headers, bodies, tokens or device data in the log.
    tracing::info!(
        %request_id,
        client = call.client.as_deref().unwrap_or("-"),
        operation = call.operation,
        status = response.status().as_u16(),
        failure = call.failure.map(|f| f.to_string()).as_deref().unwrap_or("-"),
        duration_us = started.elapsed().as_micros() as u64,
        "MCP request"
    );
    response
}

/// What the log line says about a request.
struct Call {
    client: Option<String>,
    operation: &'static str,
    failure: Option<CallError>,
}

impl Default for Call {
    fn default() -> Self {
        Self {
            client: None,
            operation: "refused",
            failure: None,
        }
    }
}

struct Refusal {
    status: StatusCode,
    code: i32,
    message: &'static str,
    /// MCP allows no `null` here: an answer to an unknown request has no id.
    id: Option<Value>,
}

fn refuse(status: StatusCode, message: &'static str) -> Refusal {
    Refusal {
        status,
        code: REFUSED,
        message,
        id: None,
    }
}

impl IntoResponse for Refusal {
    fn into_response(self) -> Response {
        let mut body = json!({
            "jsonrpc": "2.0",
            "error": {"code": self.code, "message": self.message},
        });
        if let Some(id) = self.id {
            body["id"] = id;
        }
        let mut response = json_response(self.status, &body);
        let extra = match self.status {
            StatusCode::UNAUTHORIZED => Some((header::WWW_AUTHENTICATE, "Bearer")),
            StatusCode::METHOD_NOT_ALLOWED => Some((header::ALLOW, "POST")),
            StatusCode::SERVICE_UNAVAILABLE => Some((header::RETRY_AFTER, "1")),
            _ => None,
        };
        if let Some((name, value)) = extra {
            response
                .headers_mut()
                .insert(name, HeaderValue::from_static(value));
        }
        response
    }
}

impl Server {
    async fn answer(&self, request: Request, call: &mut Call) -> Result<Response, Refusal> {
        let (parts, body) = request.into_parts();
        let headers = &parts.headers;
        self.check_host(headers)?;
        // Only browsers send Origin, and no web page is a client of this endpoint.
        if headers.contains_key(header::ORIGIN) {
            return Err(refuse(StatusCode::FORBIDDEN, "Origin is not allowed"));
        }
        let client = self.authenticate(headers)?;
        call.client = Some(client.name.clone());
        if parts.method != Method::POST {
            return Err(refuse(
                StatusCode::METHOD_NOT_ALLOWED,
                "only POST is supported",
            ));
        }
        check_media_types(headers)?;
        let version = check_version(headers)?;
        let extension = self.extension.clone().ok_or_else(|| {
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "the extension module is not available",
            )
        })?;
        // Taken before the body, so buffered bodies are bounded as well.
        let slot = self.admission.clone().try_acquire_owned().map_err(|_| {
            refuse(
                StatusCode::SERVICE_UNAVAILABLE,
                "too many requests are waiting",
            )
        })?;

        let body = read_body(headers, body, self.limits.input_bytes).await?;
        let deadline = Instant::now() + self.limits.deadline;
        let message: Value = serde_json::from_slice(&body).map_err(|_| Refusal {
            code: PARSE_ERROR,
            ..refuse(StatusCode::BAD_REQUEST, "the body is not valid JSON")
        })?;
        let kind = Kind::of(&message)?;
        call.operation = kind.operation();
        if version.is_none() && !matches!(kind, Kind::Request("initialize", _)) {
            // Without the header the specification assumes 2025-03-26, which
            // is not implemented here.
            return Err(refuse(
                StatusCode::BAD_REQUEST,
                "MCP-Protocol-Version: 2025-11-25 is required",
            ));
        }
        let fail = |status, message| Refusal {
            status,
            code: INTERNAL_ERROR,
            message,
            id: kind.id().cloned(),
        };

        let input = serde_json::to_vec(&GuestRequest {
            protocol_version: PROTOCOL_VERSION,
            message: &message,
        })
        .map_err(|_| {
            fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "cannot encode the request",
            )
        })?;
        if input.len() > self.limits.input_bytes {
            return Err(refuse(
                StatusCode::PAYLOAD_TOO_LARGE,
                "the message is too large",
            ));
        }

        // The wait is bounded: the running guest stops at its own deadline.
        let turn = self
            .active
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| fail(StatusCode::SERVICE_UNAVAILABLE, "shutting down"))?;
        let device = if matches!(kind, Kind::Request("tools/call", _)) {
            self.device_access(client, &extension).await
        } else {
            // No other method may look at the device.
            DeviceAccess::Unavailable
        };
        let output = task::spawn_blocking(move || {
            // The slots live as long as the interpreter really runs, also when
            // the client has gone away.
            let _held = (turn, slot);
            extension.handle(&input, device, deadline)
        })
        .await;
        let output = match output {
            Ok(Ok(output)) => output,
            Ok(Err(error)) => {
                let status = match error {
                    CallError::Deadline => StatusCode::GATEWAY_TIMEOUT,
                    _ => StatusCode::INTERNAL_SERVER_ERROR,
                };
                call.failure = Some(error);
                return Err(fail(status, "the extension module failed"));
            }
            Err(_) => {
                call.failure = Some(CallError::Trap("host worker panicked".into()));
                return Err(fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    "the extension module failed",
                ));
            }
        };
        reply(&kind, &output).ok_or_else(|| {
            call.failure = Some(CallError::Contract("invalid reply"));
            fail(
                StatusCode::INTERNAL_SERVER_ERROR,
                "the extension module returned an invalid reply",
            )
        })
    }

    /// The listener is loopback only; a foreign name here is DNS rebinding.
    fn check_host(&self, headers: &HeaderMap) -> Result<(), Refusal> {
        let allowed = single(headers, header::HOST).is_some_and(|host| {
            ["127.0.0.1", "localhost", "[::1]"].iter().any(|name| {
                host.eq_ignore_ascii_case(&format!("{name}:{}", self.port))
                    // Clients leave out the default port.
                    || (self.port == 80 && host.eq_ignore_ascii_case(name))
            })
        });
        if !allowed {
            return Err(refuse(StatusCode::FORBIDDEN, "Host is not allowed"));
        }
        Ok(())
    }

    fn authenticate(&self, headers: &HeaderMap) -> Result<&Client, Refusal> {
        let denied = || refuse(StatusCode::UNAUTHORIZED, "a valid bearer token is required");
        let (scheme, token) = single(headers, header::AUTHORIZATION)
            .and_then(|value| value.split_once(' '))
            .ok_or_else(denied)?;
        if !scheme.eq_ignore_ascii_case("bearer") {
            return Err(denied());
        }
        let presented = digest(token.trim_start_matches(' ').as_bytes());
        // Look at every client: the time does not tell which one matched.
        let mut found = None;
        for client in &self.clients {
            let difference = client
                .token
                .iter()
                .zip(presented)
                .fold(0, |acc, (a, b)| acc | (a ^ b));
            if std::hint::black_box(difference) == 0 {
                found = Some(client);
            }
        }
        found.ok_or_else(denied)
    }

    /// `device.read` needs the manifest, the configuration and the client.
    async fn device_access(&self, client: &Client, extension: &Extension) -> DeviceAccess {
        let granted = self.permissions.contains(PERMISSION_DEVICE_READ)
            && client.permissions.contains(PERMISSION_DEVICE_READ)
            && extension
                .manifest()
                .permissions
                .iter()
                .any(|p| p == PERMISSION_DEVICE_READ);
        if !granted {
            return DeviceAccess::Denied;
        }
        match timeout(DEVICE_TIMEOUT, self.device.snapshot()).await {
            Ok(Ok(info)) => match serde_json::to_vec(&info) {
                Ok(raw) => DeviceAccess::Ready(raw.into()),
                Err(_) => DeviceAccess::Unavailable,
            },
            Ok(Err(_)) | Err(_) => {
                tracing::warn!("device state is unavailable to the extension");
                DeviceAccess::Unavailable
            }
        }
    }
}

/// The part of JSON-RPC the transport itself depends on.
enum Kind<'a> {
    Request(&'a str, &'a Value),
    /// A notification or a response: there is nothing to answer.
    OneWay,
}

impl<'a> Kind<'a> {
    fn of(message: &'a Value) -> Result<Self, Refusal> {
        let invalid = |message| Refusal {
            code: INVALID_REQUEST,
            ..refuse(StatusCode::BAD_REQUEST, message)
        };
        let Some(object) = message.as_object() else {
            return Err(invalid("the body must be one JSON-RPC message"));
        };
        if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(invalid("jsonrpc must be \"2.0\""));
        }
        if object
            .get("id")
            .and_then(Value::as_str)
            .is_some_and(|id| id.len() > MAX_ID)
        {
            return Err(invalid("id is longer than 1024 bytes"));
        }
        let id_is_valid = |id: &Value| id.is_string() || id.is_i64() || id.is_u64();
        match (object.get("method"), object.get("id")) {
            (Some(Value::String(method)), Some(id)) if id_is_valid(id) => {
                Ok(Self::Request(method, id))
            }
            (Some(Value::String(_)), None) => Ok(Self::OneWay),
            (None, _) if object.contains_key("result") != object.contains_key("error") => {
                Ok(Self::OneWay)
            }
            _ => Err(invalid("not a valid JSON-RPC message")),
        }
    }

    fn id(&self) -> Option<&Value> {
        match self {
            Self::Request(_, id) => Some(id),
            Self::OneWay => None,
        }
    }

    /// A fixed name for the log; the client's own text never gets there.
    fn operation(&self) -> &'static str {
        match self {
            Self::Request("initialize", _) => "initialize",
            Self::Request("ping", _) => "ping",
            Self::Request("tools/list", _) => "tools/list",
            Self::Request("tools/call", _) => "tools/call",
            Self::Request(..) => "other",
            Self::OneWay => "one-way",
        }
    }
}

/// Turns guest output into HTTP, or `None` if it does not fit the request.
/// The guest chooses neither the status nor any header.
fn reply(kind: &Kind<'_>, output: &[u8]) -> Option<Response> {
    match (kind, serde_json::from_slice(output).ok()?) {
        (Kind::OneWay, Reply::Accepted {}) => Some(StatusCode::ACCEPTED.into_response()),
        (Kind::Request(_, id), Reply::Response { message }) => {
            let object = message.as_object()?;
            let fits = object.get("jsonrpc")? == "2.0"
                && object.get("id")? == *id
                && object.contains_key("result") != object.contains_key("error")
                && object.len() == 3;
            fits.then(|| json_response(StatusCode::OK, &message))
        }
        _ => None,
    }
}

fn json_response(status: StatusCode, body: &Value) -> Response {
    (
        status,
        [
            (header::CONTENT_TYPE, "application/json"),
            (header::CACHE_CONTROL, "no-store"),
        ],
        body.to_string(),
    )
        .into_response()
}

async fn read_body(headers: &HeaderMap, body: Body, limit: usize) -> Result<Vec<u8>, Refusal> {
    let too_large = || refuse(StatusCode::PAYLOAD_TOO_LARGE, "the message is too large");
    let declared = single(headers, header::CONTENT_LENGTH).and_then(|v| v.parse::<u64>().ok());
    if declared.is_some_and(|length| length > limit as u64) {
        return Err(too_large());
    }
    match timeout(BODY_TIMEOUT, to_bytes(body, limit)).await {
        Ok(Ok(bytes)) => Ok(bytes.to_vec()),
        Ok(Err(error)) => {
            let limited = std::error::Error::source(&error)
                .is_some_and(|source| source.is::<LengthLimitError>());
            Err(if limited {
                too_large()
            } else {
                refuse(StatusCode::BAD_REQUEST, "the body could not be read")
            })
        }
        Err(_) => Err(refuse(
            StatusCode::REQUEST_TIMEOUT,
            "the body did not arrive in time",
        )),
    }
}

fn check_media_types(headers: &HeaderMap) -> Result<(), Refusal> {
    let essence = |value: &str| {
        value
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase()
    };
    if single(headers, header::CONTENT_TYPE).map(essence) != Some("application/json".into()) {
        return Err(refuse(
            StatusCode::UNSUPPORTED_MEDIA_TYPE,
            "Content-Type must be application/json",
        ));
    }
    let accepted: BTreeSet<String> = headers
        .get_all(header::ACCEPT)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .map(essence)
        .collect();
    let accepts = |exact: &str, group: &str| {
        [exact, group, "*/*"]
            .iter()
            .any(|range| accepted.contains(*range))
    };
    if !accepts("application/json", "application/*") || !accepts("text/event-stream", "text/*") {
        return Err(refuse(
            StatusCode::NOT_ACCEPTABLE,
            "Accept must list application/json and text/event-stream",
        ));
    }
    Ok(())
}

/// `Ok(None)` when the header is absent.
fn check_version(headers: &HeaderMap) -> Result<Option<()>, Refusal> {
    const NAME: &str = "mcp-protocol-version";
    if !headers.contains_key(NAME) {
        return Ok(None);
    }
    if single(headers, NAME) != Some(PROTOCOL_VERSION) {
        return Err(refuse(
            StatusCode::BAD_REQUEST,
            "unsupported MCP-Protocol-Version",
        ));
    }
    Ok(Some(()))
}

/// A header that occurs exactly once and is readable text.
fn single(headers: &HeaderMap, name: impl header::AsHeaderName) -> Option<&str> {
    let mut values = headers.get_all(name).iter();
    let value = values.next()?.to_str().ok()?;
    values.next().is_none().then_some(value)
}

fn digest(value: &[u8]) -> [u8; 32] {
    Sha256::digest(value).into()
}
