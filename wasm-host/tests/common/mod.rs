//! Small guests written as text, each with one defect.
#![allow(dead_code)]

use luna_wasm_host::{Extension, Limits};
use sha2::{Digest, Sha256};

pub const ID: &str = "test.guest";
pub const MANIFEST: &str =
    r#"{"id":"test.guest","version":"1","abi":1,"permissions":["device.read"]}"#;
/// A reply to a request with id 7.
pub const ANSWER: &str = r#"{"type":"response","message":{"jsonrpc":"2.0","id":7,"result":{}}}"#;
pub const ACCEPTED: &str = r#"{"type":"accepted"}"#;

pub fn sha256(bytes: &[u8]) -> String {
    Sha256::digest(bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn text(value: &str) -> String {
    value.replace('\\', "\\\\").replace('"', "\\\"")
}

fn packed(offset: usize, len: usize) -> i64 {
    ((offset as i64) << 32) | len as i64
}

/// A guest whose `handle` body can be anything. In the body, `ok` stands for the
/// packed address of an `accepted` reply and `answer` for that of the field `answer`.
pub struct Guest {
    pub manifest: String,
    pub manifest_body: Option<String>,
    pub alloc: String,
    pub handle: String,
    pub extra: String,
    pub memory: String,
    pub imports_device: bool,
    pub answer: String,
}

impl Default for Guest {
    fn default() -> Self {
        Self {
            manifest: MANIFEST.into(),
            manifest_body: None,
            alloc: "(i32.const 4096)".into(),
            handle: "ok".into(),
            extra: String::new(),
            memory: "(memory (export \"memory\") 2)".into(),
            imports_device: true,
            answer: ANSWER.into(),
        }
    }
}

impl Guest {
    pub fn handle(body: &str) -> Self {
        Self {
            handle: body.into(),
            ..Self::default()
        }
    }

    pub fn wasm(&self) -> Vec<u8> {
        let ok = format!("(i64.const {})", packed(16, ACCEPTED.len()));
        let manifest = self
            .manifest_body
            .clone()
            .unwrap_or_else(|| format!("(i64.const {})", packed(1024, self.manifest.len())));
        let wat = format!(
            r#"(module
              {import}
              {memory}
              {extra}
              (data (i32.const 16) "{accepted}")
              (data (i32.const 1024) "{manifest_text}")
              (data (i32.const 2048) "{answer}")
              (func (export "alloc") (param $len i32) (result i32) {alloc})
              (func (export "manifest") (result i64) {manifest})
              (func (export "handle") (param $ptr i32) (param $len i32) (result i64) {handle}))"#,
            import = if self.imports_device {
                r#"(import "luna_v1" "device_info" (func $device (param i32 i32) (result i32)))"#
            } else {
                ""
            },
            answer = text(&self.answer),
            memory = self.memory,
            extra = self.extra,
            accepted = text(ACCEPTED),
            manifest_text = text(&self.manifest),
            alloc = self.alloc,
            handle = self.handle.replace("ok", &ok).replace(
                "answer",
                &format!("(i64.const {})", packed(2048, self.answer.len()))
            ),
        );
        wat::parse_str(&wat).unwrap_or_else(|error| panic!("{error}\n{wat}"))
    }

    pub fn load(&self) -> anyhow::Result<Extension> {
        self.load_with(Limits::default())
    }

    pub fn load_with(&self, limits: Limits) -> anyhow::Result<Extension> {
        let wasm = self.wasm();
        Extension::load(&wasm, ID, &sha256(&wasm), limits)
    }
}
