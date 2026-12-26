//! Broken and hostile guests must fail alone.

mod common;

use std::{
    sync::Arc,
    time::{Duration, Instant},
};

use common::{sha256, Guest, ACCEPTED, ID};
use luna_wasm_host::{CallError, DeviceAccess, Extension, Limits};

/// Little enough that a debug build runs out of it long before the deadline.
fn little_fuel() -> Limits {
    Limits {
        fuel: 2_000_000,
        ..Limits::default()
    }
}

type Check = fn(&CallError) -> bool;

fn call(extension: &Extension) -> Result<Vec<u8>, CallError> {
    call_with(extension, DeviceAccess::Denied)
}

fn call_with(extension: &Extension, device: DeviceAccess) -> Result<Vec<u8>, CallError> {
    extension.handle(b"{}", device, Instant::now() + Duration::from_secs(5))
}

fn load_error(guest: Guest) -> String {
    match guest.load() {
        Ok(_) => panic!("the module was accepted"),
        Err(error) => format!("{error:#}"),
    }
}

#[test]
fn a_correct_guest_works_repeatedly_without_shared_state() {
    let extension = Guest {
        // Traps on the second call if the global survived the first one.
        extra: "(global $used (mut i32) (i32.const 0))".into(),
        handle: "(if (global.get $used) (then unreachable)) (global.set $used (i32.const 1)) ok"
            .into(),
        ..Guest::default()
    }
    .load()
    .unwrap();
    for _ in 0..3 {
        assert_eq!(call(&extension).unwrap(), ACCEPTED.as_bytes());
    }
}

#[test]
fn guest_failures_are_contained() {
    let far = (1_i64 << 32) * 0x7fff_0000;
    let cases: Vec<(&str, String, Check)> = vec![
        ("trap", "unreachable".into(), |e| {
            matches!(e, CallError::Trap(_))
        }),
        (
            "endless loop",
            "(loop $l (br $l)) unreachable".into(),
            |e| *e == CallError::OutOfFuel,
        ),
        (
            "memory growth",
            "(loop $l (drop (memory.grow (i32.const 16))) (br $l)) unreachable".into(),
            |e| *e == CallError::ResourceLimit,
        ),
        ("endless recursion", "(call $deep) ok".into(), |e| {
            matches!(e, CallError::Trap(_))
        }),
        (
            "read outside memory",
            "(drop (i32.load (i32.const -4))) ok".into(),
            |e| matches!(e, CallError::Trap(_)),
        ),
        (
            "output offset outside memory",
            format!("(i64.const {})", far + 8),
            |e| matches!(e, CallError::Contract(_)),
        ),
        (
            "output crosses the end of memory",
            format!("(i64.const {})", ((131_072_i64 - 4) << 32) + 8),
            |e| matches!(e, CallError::Contract(_)),
        ),
        (
            "offset plus length overflows",
            "(i64.const -4294967295)".into(),
            |e| matches!(e, CallError::Contract(_)),
        ),
        (
            "output too large",
            format!("(i64.const {})", 64 * 1024 + 1),
            |e| matches!(e, CallError::Contract(_)),
        ),
        ("empty output", "(i64.const 0)".into(), |e| {
            matches!(e, CallError::Contract(_))
        }),
        (
            "too many host calls",
            "(loop $l (drop (call $device (i32.const 0) (i32.const 0))) (br $l)) unreachable"
                .into(),
            |e| matches!(e, CallError::Trap(_)),
        ),
    ];
    let good = Guest::default().load().unwrap();
    for (name, body, expected) in cases {
        let extension = Guest {
            extra: "(func $deep (call $deep) (call $deep))".into(),
            ..Guest::handle(&body)
        }
        .load_with(little_fuel())
        .unwrap();
        let error = call(&extension).expect_err(name);
        assert!(expected(&error), "{name}: unexpected {error:?}");
        assert!(call(&good).is_ok(), "no recovery after: {name}");
    }
}

#[test]
fn a_bad_alloc_is_reported_before_handle_runs() {
    for (alloc, expected) in [
        ("(i32.const 0)", "alloc failed"),
        ("(i32.const -1)", "alloc returned an address outside memory"),
        (
            "(i32.const 131071)",
            "alloc returned an address outside memory",
        ),
    ] {
        let extension = Guest {
            alloc: alloc.into(),
            handle: "unreachable".into(),
            ..Guest::default()
        }
        .load()
        .unwrap();
        assert_eq!(call(&extension), Err(CallError::Contract(expected)));
    }
    let endless = Guest {
        alloc: "(loop $l (br $l)) unreachable".into(),
        ..Guest::default()
    }
    .load_with(little_fuel())
    .unwrap();
    assert_eq!(call(&endless), Err(CallError::OutOfFuel));
}

#[test]
fn the_deadline_stops_the_interpreter_itself() {
    let extension = Guest::handle("(loop $l (br $l)) unreachable")
        .load_with(Limits {
            fuel: u64::MAX / 2,
            ..Limits::default()
        })
        .unwrap();
    let started = Instant::now();
    // `handle` runs on this thread, so returning means that the guest stopped.
    let result = extension.handle(
        b"{}",
        DeviceAccess::Denied,
        started + Duration::from_millis(100),
    );
    assert_eq!(result, Err(CallError::Deadline));
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[test]
fn slicing_does_not_change_the_fuel_limit_or_the_result() {
    // About three million iterations: more than one slice, within the budget
    // only when the slices add up correctly.
    let body = "(local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) \
                (br_if $l (i32.lt_u (local.get $i) (i32.const 300000)))) ok";
    for fuel_slice in [1_000, 200_000, 10_000_000] {
        let limits = Limits {
            fuel_slice,
            ..Limits::default()
        };
        let extension = Guest::handle(body).load_with(limits).unwrap();
        assert_eq!(call(&extension).unwrap(), ACCEPTED.as_bytes());
        let extension = Guest::handle(body)
            .load_with(Limits {
                fuel: 100_000,
                ..limits
            })
            .unwrap();
        assert_eq!(call(&extension), Err(CallError::OutOfFuel));
    }
}

#[test]
fn growing_memory_at_the_end_of_a_slice_is_a_pause_and_not_a_failure() {
    // Spend a varying amount of fuel, then grow by 64 pages (4 MiB) at once.
    let body = |spins: u32| {
        format!(
            "(local $i i32) (loop $l (local.set $i (i32.add (local.get $i) (i32.const 1))) \
             (br_if $l (i32.lt_u (local.get $i) (i32.const {spins})))) \
             (if (i32.eq (memory.grow (i32.const 64)) (i32.const -1)) (then unreachable)) ok"
        )
    };
    for spins in (1..100_000).step_by(4_999) {
        for fuel_slice in [1, 1_000, 200_000] {
            // One unit at a time is slow, and one position is enough.
            if fuel_slice == 1 && spins > 1 {
                continue;
            }
            let extension = Guest::handle(&body(spins))
                .load_with(Limits {
                    fuel_slice,
                    ..Limits::default()
                })
                .unwrap();
            assert_eq!(
                call(&extension).as_deref(),
                Ok(ACCEPTED.as_bytes()),
                "slice {fuel_slice}, {spins} spins"
            );
        }
    }
    // The guest's own maximum is not an attack: it gets -1 and goes on.
    let modest = Guest {
        memory: "(memory (export \"memory\") 2 3)".into(),
        ..Guest::handle(
            "(if (i32.ne (memory.grow (i32.const 2)) (i32.const -1)) (then unreachable)) ok",
        )
    };
    assert!(call(&modest.load().unwrap()).is_ok());
}

#[test]
fn default_limits_are_the_documented_ones() {
    let contract = include_str!("../contract/ABI.md");
    let limits = Limits::default();
    for (row, documented) in [
        ("Файл модуля | 1 МиБ", limits.module_bytes == 1 << 20),
        ("Память экземпляра | 8 МиБ", limits.memory_bytes == 8 << 20),
        ("4096 элементов", limits.table_elements == 4096),
        (
            "по 64 КиБ",
            limits.input_bytes == 64 << 10 && limits.output_bytes == 64 << 10,
        ),
        ("не больше 8 КиБ", limits.manifest_bytes == 8 << 10),
        (
            "256 КиБ и 512",
            limits.stack_bytes == 256 << 10 && limits.recursion == 512,
        ),
        ("Fuel | 40 млн", limits.fuel == 40_000_000),
        ("Дедлайн | 1 с", limits.deadline == Duration::from_secs(1)),
        ("четыре ждущих", limits.queue == 4),
        ("больше восьми вызовов", limits.host_calls == 8),
    ] {
        assert!(contract.contains(row), "ABI.md no longer says {row:?}");
        assert!(documented, "the code differs from {row:?}");
    }
}

#[test]
fn recursion_is_limited_by_depth() {
    let recurse = |depth: u32| {
        Guest {
            extra: "(func $down (param $n i32) (if (local.get $n) \
                    (then (call $down (i32.sub (local.get $n) (i32.const 1))))))"
                .into(),
            ..Guest::handle(&format!("(call $down (i32.const {depth})) ok"))
        }
        .load()
        .unwrap()
    };
    assert!(call(&recurse(400)).is_ok());
    assert!(matches!(call(&recurse(600)), Err(CallError::Trap(_))));
}

#[test]
fn device_info_follows_the_contract() {
    // The guest returns what the host wrote, or traps with the code's branch.
    let echo = "(local $n i32) (local.set $n (call $device (i32.const 8192) (i32.const 64))) \
        (if (i32.eq (local.get $n) (i32.const CODE)) (then (return ok))) \
        (if (i32.lt_s (local.get $n) (i32.const 0)) (then unreachable)) \
        (i64.or (i64.const 35184372088832) (i64.extend_i32_u (local.get $n)))";
    let extension = |code: i32| {
        Guest::handle(&echo.replace("CODE", &code.to_string()))
            .load()
            .unwrap()
    };
    let ready = |len: usize| DeviceAccess::Ready(Arc::from(vec![b'x'; len]));
    assert_eq!(call_with(&extension(-1), ready(64)).unwrap(), [b'x'; 64]);
    for (device, code) in [
        (DeviceAccess::Denied, -1),
        (ready(65), -2),
        (DeviceAccess::Unavailable, -3),
    ] {
        assert_eq!(
            call_with(&extension(code), device).unwrap(),
            ACCEPTED.as_bytes()
        );
    }
    for pointer in [-1, 131_071] {
        let outside = Guest::handle(&format!(
            "(drop (call $device (i32.const {pointer}) (i32.const 64))) ok"
        ))
        .load()
        .unwrap();
        assert!(matches!(
            call_with(&outside, ready(64)),
            Err(CallError::Trap(_))
        ));
    }
}

#[test]
fn unsuitable_modules_are_refused_at_load() {
    let manifest = |text: &str| Guest {
        manifest: text.into(),
        ..Guest::default()
    };
    let cases = [
        (
            manifest(r#"{"id":"test.guest","version":"1","abi":2,"permissions":["device.read"]}"#),
            "ABI 2",
        ),
        (
            manifest(r#"{"id":"other","version":"1","abi":1,"permissions":["device.read"]}"#),
            "id does not match",
        ),
        (
            manifest(r#"{"id":"test.guest","version":"1","abi":1,"permissions":[]}"#),
            "does not request device.read",
        ),
        (
            Guest {
                manifest_body: Some("(i64.const 8193)".into()),
                ..Guest::default()
            },
            "output is too large",
        ),
        (
            Guest {
                manifest_body: Some("(loop $l (br $l)) unreachable".into()),
                ..Guest::default()
            },
            // Fuel in a release build, the deadline in a debug build.
            "reached",
        ),
        (
            Guest {
                manifest_body: Some(
                    "(drop (call $device (i32.const 0) (i32.const 99))) (i64.const 1)".into(),
                ),
                ..Guest::default()
            },
            "while the module is loading",
        ),
        (
            Guest {
                extra: "(func $s) (start $s)".into(),
                ..Guest::default()
            },
            "invalid module",
        ),
        (
            // Few bytes, much compiled code: every branch copies 32 values.
            Guest {
                extra: format!(
                    "(func (param i32) (result {0}) (block (result {0}) {1} (br_if 0 (local.get 0))))",
                    "i64 ".repeat(32),
                    "(i64.const 1)".repeat(32)
                ),
                ..Guest::default()
            },
            "invalid module",
        ),
        (
            Guest {
                extra: "(data (i32.const 131070) \"abcdef\")".into(),
                ..Guest::default()
            },
            "cannot be instantiated",
        ),
        (
            Guest {
                memory: "(memory (export \"memory\") 129)".into(),
                ..Guest::default()
            },
            "memory or table limit",
        ),
        (
            Guest {
                memory: "(memory 2)".into(),
                ..Guest::default()
            },
            "missing export: memory",
        ),
        (
            Guest {
                extra: "(table 4097 funcref)".into(),
                ..Guest::default()
            },
            "memory or table limit",
        ),
    ];
    for (guest, expected) in cases {
        let error = load_error(guest);
        assert!(error.contains(expected), "wanted {expected:?}, got {error}");
    }
}

#[test]
fn undocumented_imports_are_refused() {
    for import in [
        r#"(import "wasi_snapshot_preview1" "fd_write" (func (param i32 i32 i32 i32) (result i32)))"#,
        r#"(import "luna_v1" "shell" (func (param i32 i32) (result i32)))"#,
        r#"(import "luna_v1" "device_info" (func (param i64) (result i32)))"#,
        r#"(import "env" "memory" (memory 1))"#,
    ] {
        let wasm = wat::parse_str(format!("(module {import})")).unwrap();
        let error = Extension::load(&wasm, ID, &sha256(&wasm), Limits::default())
            .err()
            .expect("accepted");
        assert!(error.to_string().contains("ABI v1 does not define"));
    }
}

#[test]
fn damaged_or_unexpected_files_are_refused() {
    let wasm = Guest::default().wasm();
    let load = |bytes: &[u8]| Extension::load(bytes, ID, &sha256(bytes), Limits::default());
    assert!(load(&wasm).is_ok());
    for damaged in [
        &b""[..],
        &b"not wasm"[..],
        &wasm[..wasm.len() / 2],
        &wasm[..8],
    ] {
        assert!(load(damaged).is_err());
    }
    // Flip every byte in turn: any result is fine except a panic or a hang.
    for index in 8..wasm.len() {
        let mut changed = wasm.clone();
        changed[index] ^= 0xff;
        if let Ok(extension) = load(&changed) {
            let _ = call(&extension);
        }
    }
    let error = Extension::load(&wasm, ID, &"0".repeat(64), Limits::default())
        .err()
        .unwrap();
    assert!(error.to_string().contains("checksum"));
    let limits = Limits {
        module_bytes: wasm.len() - 1,
        ..Limits::default()
    };
    assert!(Extension::load(&wasm, ID, &sha256(&wasm), limits).is_err());
}
