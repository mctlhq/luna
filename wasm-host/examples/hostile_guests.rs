//! Writes the defective guests for the end-to-end check.
//! Usage: `hostile_guests <directory>`.

#[path = "../tests/common/mod.rs"]
mod common;

use std::{fs, path::PathBuf};

use common::Guest;

const MANIFEST: &str =
    r#"{"id":"mctl.luna-mcp","version":"0","abi":1,"permissions":["device.read"]}"#;

fn main() -> anyhow::Result<()> {
    let directory = PathBuf::from(std::env::args().nth(1).expect("usage: <directory>"));
    fs::create_dir_all(&directory)?;
    let handles = |body: &str| Guest {
        manifest: MANIFEST.into(),
        ..Guest::handle(body)
    };
    let guests = [
        ("trap", handles("unreachable")),
        ("loop", handles("(loop $l (br $l)) unreachable")),
        (
            "grow",
            handles("(loop $l (drop (memory.grow (i32.const 16))) (br $l)) unreachable"),
        ),
        ("pointer", handles("(i64.const 9223372036854775807)")),
        (
            "abi9",
            Guest {
                manifest: MANIFEST.replace("\"abi\":1", "\"abi\":9"),
                ..Guest::default()
            },
        ),
    ];
    for (name, guest) in guests {
        fs::write(directory.join(format!("{name}.wasm")), guest.wasm())?;
    }
    let escape = wat::parse_str(
        r#"(module (import "wasi_snapshot_preview1" "path_open"
            (func (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32))))"#,
    )?;
    fs::write(directory.join("escape.wasm"), escape)?;
    Ok(())
}
