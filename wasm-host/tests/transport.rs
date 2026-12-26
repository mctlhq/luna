//! The HTTP boundary: who gets in, what reaches the guest, what comes back.

mod common;

use std::{
    fs,
    os::unix::fs::PermissionsExt,
    path::PathBuf,
    sync::{
        atomic::{AtomicUsize, Ordering},
        Arc,
    },
    time::Duration,
};

use axum::{
    body::{to_bytes, Body, Bytes},
    http::{Request, StatusCode},
    Router,
};
use common::{sha256, Guest, ID};
use luna_wasm_host::{
    router, start, DeviceFuture, DeviceInfo, DeviceSource, ExtensionConfig, Limits, CONFIG_FILE,
    ENDPOINT, PROTOCOL_VERSION,
};
use serde_json::{json, Value};
use tower::ServiceExt;

const PORT: u16 = 8098;
const TOKEN: &str = "test-token-0123456789-0123456789-ab";
const LIMITED: &str = "test-token-without-any-permission-0";

/// Counts reads: a refused request must not even ask for the state.
#[derive(Default)]
struct FakeStation(AtomicUsize);
impl DeviceSource for FakeStation {
    fn snapshot(&self) -> DeviceFuture {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(async {
            Ok(DeviceInfo::project(
                "yandexmidi",
                "aarch64",
                ["led.ring.rgb"],
                120,
            ))
        })
    }
}

struct Stand {
    root: PathBuf,
    app: Router,
    station: Arc<FakeStation>,
}
impl Drop for Stand {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.root);
    }
}

fn data_dir(wasm: &[u8]) -> PathBuf {
    let root = std::env::temp_dir().join(format!("luna-wasm-test-{}", uuid::Uuid::new_v4()));
    fs::create_dir(&root).unwrap();
    fs::write(root.join("guest.wasm"), wasm).unwrap();
    for (name, token) in [("token", TOKEN), ("limited", LIMITED)] {
        fs::write(root.join(name), format!("{token}\n")).unwrap();
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(0o600)).unwrap();
    }
    fs::write(
        root.join(CONFIG_FILE),
        format!(
            r#"[mcp]
enabled = true
listen = "127.0.0.1:0"
module = "guest.wasm"
sha256 = "{}"
id = "{ID}"
permissions = ["device.read"]
clients = [
  {{ name = "owner", token_file = "token", permissions = ["device.read"] }},
  {{ name = "limited", token_file = "limited" }},
]
"#,
            sha256(wasm)
        ),
    )
    .unwrap();
    root
}

fn stand_with(wasm: &[u8], limits: Limits) -> Stand {
    open(data_dir(wasm), limits)
}

fn open(root: PathBuf, limits: Limits) -> Stand {
    let config = ExtensionConfig::load(&root).unwrap().unwrap();
    let station = Arc::new(FakeStation::default());
    let app = router(&root, &config, PORT, station.clone(), limits).unwrap();
    Stand { root, app, station }
}

fn stand(guest: Guest) -> Stand {
    stand_with(&guest.wasm(), Limits::default())
}

type Headers = Vec<(&'static str, String)>;

fn headers() -> Headers {
    vec![
        ("host", format!("127.0.0.1:{PORT}")),
        ("authorization", format!("Bearer {TOKEN}")),
        ("content-type", "application/json".into()),
        ("accept", "application/json, text/event-stream".into()),
        ("mcp-protocol-version", PROTOCOL_VERSION.into()),
    ]
}

/// Replaces a header, or removes it when `value` is `None`.
fn with(name: &'static str, value: Option<&str>) -> Headers {
    let mut headers = headers();
    headers.retain(|(known, _)| *known != name);
    headers.extend(value.map(|value| (name, value.to_owned())));
    headers
}

impl Stand {
    async fn send(
        &self,
        method: &str,
        headers: Headers,
        body: impl Into<Body>,
    ) -> (StatusCode, Value) {
        let mut request = Request::builder().method(method).uri(ENDPOINT);
        for (name, value) in headers {
            request = request.header(name, value);
        }
        let response = self
            .app
            .clone()
            .oneshot(request.body(body.into()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let raw = to_bytes(response.into_body(), 1 << 20).await.unwrap();
        (status, serde_json::from_slice(&raw).unwrap_or(Value::Null))
    }

    fn reads(&self) -> usize {
        self.station.0.load(Ordering::SeqCst)
    }
}

const CALL: &str =
    r#"{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"station_status"}}"#;
const NOTE: &str = r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#;

#[tokio::test]
async fn strangers_are_refused_before_the_device_is_read() {
    let stand = stand(Guest::default());
    let cases = [
        (with("authorization", None), 401),
        (with("authorization", Some("Bearer ")), 401),
        (with("authorization", Some("Bearer wrong")), 401),
        (with("authorization", Some(TOKEN)), 401),
        (with("authorization", Some(&format!("Basic {TOKEN}"))), 401),
        (
            with("authorization", Some(&format!("Bearer {TOKEN}x"))),
            401,
        ),
        (with("origin", Some("https://evil.example")), 403),
        (with("origin", Some("null")), 403),
        (with("origin", Some("")), 403),
        (
            with("origin", Some(&format!("http://127.0.0.1:{PORT}"))),
            403,
        ),
        (with("host", Some("evil.example:8098")), 403),
        (with("host", Some("127.0.0.1:9999")), 403),
        (with("host", Some("192.168.1.5:8098")), 403),
        (with("host", None), 403),
    ];
    for (headers, status) in cases {
        let shown = format!("{headers:?}");
        let (actual, body) = stand.send("POST", headers, CALL).await;
        assert_eq!(actual, status, "{shown}");
        assert!(!body.to_string().contains(TOKEN));
    }
    let mut twice = headers();
    twice.push(("authorization", format!("Bearer {TOKEN}")));
    assert_eq!(stand.send("POST", twice, CALL).await.0, 401);
    assert_eq!(stand.reads(), 0);
}

#[tokio::test]
async fn transport_rules_of_the_specification() {
    let stand = stand(Guest::default());
    for (headers, status) in [
        (headers(), 202),
        (with("host", Some("LOCALHOST:8098")), 202),
        (with("host", Some("[::1]:8098")), 202),
        (
            with("content-type", Some("application/json; charset=utf-8")),
            202,
        ),
        (with("accept", Some("*/*")), 202),
        (with("accept", Some("application/json")), 406),
        (with("accept", Some("text/html")), 406),
        (with("accept", None), 406),
        (with("content-type", Some("text/plain")), 415),
        (with("content-type", None), 415),
        (with("mcp-protocol-version", Some("2025-03-26")), 400),
        (with("mcp-protocol-version", Some("nonsense")), 400),
        (with("mcp-protocol-version", None), 400),
    ] {
        let shown = format!("{headers:?}");
        assert_eq!(stand.send("POST", headers, NOTE).await.0, status, "{shown}");
    }
    for method in ["GET", "DELETE", "PUT", "OPTIONS"] {
        assert_eq!(stand.send(method, headers(), "").await.0, 405);
    }
    // An accepted notification has no body at all.
    let mut request = Request::post(ENDPOINT);
    for (name, value) in headers() {
        request = request.header(name, value);
    }
    let response = stand
        .app
        .clone()
        .oneshot(request.body(Body::from(NOTE)).unwrap())
        .await
        .unwrap();
    assert!(!response.headers().contains_key("mcp-session-id"));
    assert!(to_bytes(response.into_body(), 10).await.unwrap().is_empty());
}

#[tokio::test]
async fn malformed_messages_do_not_reach_the_guest() {
    // This guest traps, so 500 would show that it was entered.
    let stand = stand(Guest::handle("unreachable"));
    let deep = "[".repeat(10_000);
    for (body, code) in [
        ("", -32700),
        ("{", -32700),
        (deep.as_str(), -32700),
        ("\u{0}", -32700),
        ("[]", -32600),
        (r#"[{"jsonrpc":"2.0","id":1,"method":"ping"}]"#, -32600),
        (r#"{"id":1,"method":"ping"}"#, -32600),
        (r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":null,"method":"ping"}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":1.5,"method":"ping"}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":{},"method":"ping"}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":1,"method":5}"#, -32600),
        (r#"{"jsonrpc":"2.0","id":1}"#, -32600),
    ] {
        let (status, reply) = stand.send("POST", headers(), body.to_owned()).await;
        assert_eq!(
            (status.as_u16(), &reply["error"]["code"]),
            (400, &json!(code))
        );
        assert_eq!(reply["id"], Value::Null);
    }
    assert_eq!(stand.send("POST", headers(), "\u{fffd}").await.0, 400);
    assert_eq!(stand.send("POST", headers(), &b"\xff\xfe"[..]).await.0, 400);
    assert_eq!(stand.reads(), 0);
}

#[tokio::test]
async fn oversized_bodies_are_refused_with_and_without_a_length() {
    let stand = stand(Guest::default());
    let big = " ".repeat(64 * 1024 + 1);
    assert_eq!(stand.send("POST", headers(), big.clone()).await.0, 413);
    let mut declared = headers();
    declared.push(("content-length", big.len().to_string()));
    assert_eq!(stand.send("POST", declared, "").await.0, 413);
    assert_eq!(stand.send("POST", headers(), NOTE).await.0, 202);
}

#[tokio::test]
async fn a_guest_failure_is_an_error_with_the_request_id() {
    for body in [
        "unreachable",
        "(i64.const 0)",
        // `accepted` is not an answer to a request.
        "ok",
        // Neither is text that is not JSON: here, the guest's own manifest.
        "(i64.const 4398046511109)",
    ] {
        let stand = stand(Guest::handle(body));
        let (status, reply) = stand.send("POST", headers(), CALL).await;
        assert_eq!(status, 500, "{body}");
        assert_eq!(reply["id"], 7);
        assert_eq!(reply["error"]["code"], -32603);
        assert!(reply.get("result").is_none());
    }
}

#[tokio::test]
async fn permission_needs_configuration_client_and_manifest() {
    // Each guest answers for one result of `device_info` and traps otherwise.
    let expects = |condition: &str| {
        Guest::handle(&format!(
            "(if (i32.eqz ({condition} (call $device (i32.const 8192) (i32.const 4096)) \
             (i32.const -1))) (then unreachable)) answer"
        ))
    };
    let silent = |permissions: &str| Guest {
        manifest: common::MANIFEST.replace("[\"device.read\"]", permissions),
        imports_device: false,
        ..Guest::handle("answer")
    };
    for (guest, granted, token, reads) in [
        (expects("i32.gt_s"), true, TOKEN, 1),
        (expects("i32.eq"), true, LIMITED, 0),
        (expects("i32.eq"), false, TOKEN, 0),
        (silent("[\"device.read\"]"), true, TOKEN, 1),
        (silent("[]"), true, TOKEN, 0),
    ] {
        let root = data_dir(&guest.wasm());
        let path = root.join(CONFIG_FILE);
        if !granted {
            let text = fs::read_to_string(&path).unwrap();
            let without = text.replacen("permissions = [\"device.read\"]", "permissions = []", 1);
            fs::write(&path, without).unwrap();
        }
        let stand = open(root, Limits::default());
        let caller = with("authorization", Some(&format!("Bearer {token}")));
        assert_eq!(stand.send("POST", caller, CALL).await.0, 200);
        assert_eq!(stand.reads(), reads);
    }
}

#[tokio::test]
async fn only_a_tool_call_reads_the_device() {
    let stand = stand(Guest::handle("answer"));
    for method in ["initialize", "ping", "tools/list", "other"] {
        let body = format!(r#"{{"jsonrpc":"2.0","id":7,"method":"{method}"}}"#);
        assert_eq!(stand.send("POST", headers(), body).await.0, 200);
    }
    assert_eq!(stand.reads(), 0);
}

#[tokio::test]
async fn an_answer_to_another_request_is_refused() {
    let stand = stand(Guest::handle("answer"));
    for (id, status) in [("7", 200), ("8", 500), ("\"7\"", 500)] {
        let body = CALL.replace("\"id\":7", &format!("\"id\":{id}"));
        assert_eq!(stand.send("POST", headers(), body).await.0, status);
    }
}

#[tokio::test]
async fn an_id_that_could_overflow_the_answer_is_refused() {
    let stand = stand(Guest::default());
    // This guest accepts everything, so a request that reaches it gives 500.
    for (id, status) in [
        ("x".repeat(1024), 500),
        ("x".repeat(1025), 400),
        ("ж".repeat(513), 400),
    ] {
        let body = json!({"jsonrpc": "2.0", "id": id, "method": "ping"}).to_string();
        assert_eq!(stand.send("POST", headers(), body).await.0, status);
    }
}

#[tokio::test]
async fn an_answer_that_is_not_json_rpc_is_refused() {
    let good = r#"{"jsonrpc":"2.0","id":7,"result":{}}"#;
    for (message, status) in [
        (good, 200),
        (r#"{"jsonrpc":"2.0","id":7,"error":{}}"#, 200),
        (r#"{"id":7,"result":{}}"#, 500),
        (r#"{"jsonrpc":"1.0","id":7,"result":{}}"#, 500),
        (r#"{"jsonrpc":"2.0","result":{}}"#, 500),
        (r#"{"jsonrpc":"2.0","id":7}"#, 500),
        (r#"{"jsonrpc":"2.0","id":7,"result":{},"error":{}}"#, 500),
        (r#"{"jsonrpc":"2.0","id":7,"result":{},"extra":1}"#, 500),
        ("[]", 500),
    ] {
        let stand = stand(Guest {
            answer: format!(r#"{{"type":"response","message":{message}}}"#),
            ..Guest::handle("answer")
        });
        let (actual, reply) = stand.send("POST", headers(), CALL).await;
        assert_eq!(actual, status, "{message}");
        assert_eq!(reply["id"], 7);
    }
}

#[tokio::test]
async fn an_unusable_module_answers_503() {
    let stand = stand_with(b"not wasm", Limits::default());
    let (status, reply) = stand.send("POST", headers(), CALL).await;
    assert_eq!(status, 503);
    assert!(reply.get("result").is_none());
    // The reason is for the log only, and strangers do not see even this much.
    assert_eq!(
        stand
            .send("POST", with("authorization", None), CALL)
            .await
            .0,
        401
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn the_queue_is_bounded_and_recovers() {
    let limits = Limits {
        fuel: u64::MAX / 2,
        deadline: Duration::from_millis(300),
        ..Limits::default()
    };
    let stand = Arc::new(stand_with(
        &Guest::handle("(loop $l (br $l)) unreachable").wasm(),
        limits,
    ));
    let started = std::time::Instant::now();
    let calls: Vec<_> = (0..40)
        .map(|_| {
            let stand = stand.clone();
            tokio::spawn(async move { stand.send("POST", headers(), CALL).await.0.as_u16() })
        })
        .collect();
    let mut statuses = Vec::new();
    for call in calls {
        statuses.push(call.await.unwrap());
    }
    let count = |status| statuses.iter().filter(|s| **s == status).count();
    // One runs, four wait; the rest are refused at once.
    assert_eq!((count(504), count(503)), (5, 35), "{statuses:?}");
    // The deadline counts from the arrival, so waiting does not add up to
    // five deadlines in a row.
    assert!(started.elapsed() < Duration::from_millis(1200));
    // All slots came back.
    assert_eq!(stand.send("POST", headers(), CALL).await.0, 504);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_next_request_waits_until_the_guest_has_stopped() {
    let limits = Limits {
        fuel: u64::MAX / 2,
        deadline: Duration::from_millis(500),
        ..Limits::default()
    };
    let stand = Arc::new(stand_with(
        &Guest::handle("(loop $l (br $l)) unreachable").wasm(),
        limits,
    ));
    let calls: Vec<_> = (0..5)
        .map(|_| {
            let stand = stand.clone();
            tokio::spawn(async move { stand.send("POST", headers(), CALL).await })
        })
        .collect();
    tokio::time::sleep(Duration::from_millis(200)).await;
    // The device is read right before the guest is entered.
    assert_eq!(stand.reads(), 1);
    for call in calls {
        assert_eq!(call.await.unwrap().0, 504);
    }
}

/// Takes `delay` to answer and notes how many callers were inside at once.
struct SlowStation {
    delay: Duration,
    inside: AtomicUsize,
    most: AtomicUsize,
}
struct Slow(Arc<SlowStation>);
impl DeviceSource for Slow {
    fn snapshot(&self) -> DeviceFuture {
        let station = self.0.clone();
        Box::pin(async move {
            let inside = station.inside.fetch_add(1, Ordering::SeqCst) + 1;
            station.most.fetch_max(inside, Ordering::SeqCst);
            tokio::time::sleep(station.delay).await;
            station.inside.fetch_sub(1, Ordering::SeqCst);
            Ok(DeviceInfo::project("m", "a", [], 1))
        })
    }
}

async fn five_calls(guest: Guest, delay: Duration) -> (Vec<u16>, usize) {
    let station = Arc::new(SlowStation {
        delay,
        inside: AtomicUsize::new(0),
        most: AtomicUsize::new(0),
    });
    let root = data_dir(&guest.wasm());
    let config = ExtensionConfig::load(&root).unwrap().unwrap();
    let limits = Limits {
        deadline: Duration::from_secs(5),
        ..Limits::default()
    };
    let app = router(
        &root,
        &config,
        PORT,
        Arc::new(Slow(station.clone())),
        limits,
    )
    .unwrap();
    let stand = Arc::new(Stand {
        root,
        app,
        station: Arc::default(),
    });
    let calls: Vec<_> = (0..5)
        .map(|_| {
            let stand = stand.clone();
            tokio::spawn(async move { stand.send("POST", headers(), CALL).await.0.as_u16() })
        })
        .collect();
    let mut statuses = Vec::new();
    for call in calls {
        statuses.push(call.await.unwrap());
    }
    (statuses, station.most.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread")]
async fn requests_are_served_one_at_a_time() {
    let served = five_calls(Guest::handle("answer"), Duration::from_millis(40)).await;
    assert_eq!(served, (vec![200; 5], 1));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_station_that_does_not_answer_is_unavailable() {
    // This guest answers only when `device_info` returned -3.
    let guest = Guest::handle(
        "(if (i32.ne (call $device (i32.const 8192) (i32.const 4096)) (i32.const -3)) \
         (then unreachable)) answer",
    );
    let started = std::time::Instant::now();
    let (statuses, _) = five_calls(guest, Duration::from_secs(60)).await;
    assert_eq!(statuses, [200; 5]);
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_client_that_leaves_does_not_free_the_slot_of_a_running_guest() {
    let limits = Limits {
        fuel: u64::MAX / 2,
        deadline: Duration::from_millis(600),
        queue: 0,
        ..Limits::default()
    };
    let stand = Arc::new(stand_with(
        &Guest::handle("(loop $l (br $l)) unreachable").wasm(),
        limits,
    ));
    let leaving = {
        let stand = stand.clone();
        tokio::spawn(async move { stand.send("POST", headers(), CALL).await })
    };
    tokio::time::sleep(Duration::from_millis(150)).await;
    leaving.abort();
    let _ = leaving.await;
    assert_eq!(stand.send("POST", headers(), CALL).await.0, 503);
    tokio::time::sleep(Duration::from_millis(900)).await;
    assert_eq!(stand.send("POST", headers(), CALL).await.0, 504);
}

#[tokio::test(start_paused = true)]
async fn a_body_that_never_ends_gives_its_slot_back() {
    let limits = Limits {
        queue: 0,
        ..Limits::default()
    };
    let stand = stand_with(&Guest::default().wasm(), limits);
    let (_sender, receiver) = tokio::sync::mpsc::channel::<Result<Bytes, std::io::Error>>(1);
    let body = Body::new(Endless(receiver));
    assert_eq!(stand.send("POST", headers(), body).await.0, 408);
    assert_eq!(stand.send("POST", headers(), NOTE).await.0, 202);
}

struct Endless(tokio::sync::mpsc::Receiver<Result<Bytes, std::io::Error>>);
impl axum::body::HttpBody for Endless {
    type Data = Bytes;
    type Error = std::io::Error;
    fn poll_frame(
        mut self: std::pin::Pin<&mut Self>,
        context: &mut std::task::Context<'_>,
    ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, std::io::Error>>> {
        self.0
            .poll_recv(context)
            .map(|next| next.map(|chunk| chunk.map(http_body::Frame::data)))
    }
}

#[tokio::test]
async fn nothing_listens_without_an_enabled_configuration() {
    let root = data_dir(&Guest::default().wasm());
    let path = root.join(CONFIG_FILE);
    let full = fs::read_to_string(&path).unwrap();
    let start = |text: Option<String>| {
        match text {
            Some(text) => fs::write(&path, text).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        start(&root, Arc::new(FakeStation::default()))
    };
    let address = start(Some(full.clone())).await.unwrap().unwrap();
    assert!(address.ip().is_loopback());
    for text in ["", "[mcp]\nenabled = false\nlisten = \"127.0.0.1:0\"\nmodule = \"m\"\nsha256 = \"\"\nid = \"\"\nclients = []\n"] {
        assert!(start(Some(text.into())).await.unwrap().is_none());
    }
    for (from, to, expected) in [
        ("127.0.0.1:0", "0.0.0.0:0", "loopback"),
        ("127.0.0.1:0", "192.168.1.5:0", "loopback"),
        ("127.0.0.1:0", "127.0.0.2:0", "loopback"),
        (
            "enabled = true",
            "enabled = true\nshell = true",
            "near line",
        ),
        (
            "[\"device.read\"]",
            "[\"device.write\"]",
            "unknown permission",
        ),
        (
            "\"limited\", token_file = \"limited\"",
            "\"limited\", token_file = \"token\"",
            "share one token",
        ),
        ("\"limited\", token_file", "\"owner\", token_file", "unique"),
        (
            "token_file = \"token\"",
            "token_file = \"absent\"",
            "client owner: open token_file",
        ),
    ] {
        assert!(full.contains(from), "{from}");
        let error = start(Some(full.replace(from, to))).await.expect_err(to);
        let error = format!("{error:#}");
        assert!(error.contains(expected), "{error}");
        assert!(!error.contains(TOKEN));
    }
    // A token in the wrong place must not get into the log.
    for (from, to) in [
        (
            "token_file = \"token\"",
            format!("token_file = \"{TOKEN}\""),
        ),
        ("module = \"guest.wasm\"", format!("module = \"{TOKEN}\"")),
        ("enabled = true", format!("enabled = \"{TOKEN}\"")),
        ("enabled = true", format!("{TOKEN} = true")),
        ("name = \"owner\"", format!("name = \"{TOKEN}\"")),
        ("id = \"test.guest\"", format!("id = \"{TOKEN}\"")),
        ("sha256 = \"", format!("sha256 = \"{TOKEN}")),
        ("[\"device.read\"]", format!("[\"{TOKEN}\"]")),
    ] {
        assert!(full.contains(from), "{from}");
        if let Err(error) = start(Some(full.replacen(from, &to, 1))).await {
            assert!(!format!("{error:#}").contains(TOKEN), "{from}");
        }
    }
    let mode = |name: &str, mode| {
        fs::set_permissions(root.join(name), fs::Permissions::from_mode(mode)).unwrap()
    };
    fs::write(&path, &full).unwrap();
    mode("token", 0o644);
    assert!(start(Some(full.clone())).await.is_err());
    mode("token", 0o600);
    mode(CONFIG_FILE, 0o666);
    assert!(
        luna_wasm_host::start(&root, Arc::new(FakeStation::default()))
            .await
            .is_err()
    );
    mode(CONFIG_FILE, 0o644);
    for bad in [
        "short",
        &"x".repeat(257),
        "with space 0123456789 0123456789 0123",
    ] {
        fs::write(root.join("token"), bad).unwrap();
        assert!(start(Some(full.clone())).await.is_err());
    }
    assert!(start(None).await.unwrap().is_none());
    fs::remove_dir_all(root).unwrap();
}
