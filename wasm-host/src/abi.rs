//! ABI v1 between the host and a guest module. The normative text is
//! `contract/ABI.md`; the examples in `contract/fixtures` are tested here.

use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::Value;

pub const ABI_VERSION: u32 = 1;
pub const PERMISSION_DEVICE_READ: &str = "device.read";

pub(crate) const IMPORT_MODULE: &str = "luna_v1";
pub(crate) const IMPORT_DEVICE_INFO: &str = "device_info";

/// Results of `luna_v1.device_info`. Non-negative values are byte counts.
pub(crate) const ERR_DENIED: i32 = -1;
pub(crate) const ERR_BUFFER_TOO_SMALL: i32 = -2;
pub(crate) const ERR_UNAVAILABLE: i32 = -3;

/// What `manifest()` returns.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Manifest {
    pub id: String,
    pub version: String,
    pub abi: u32,
    pub permissions: Vec<String>,
}

impl Manifest {
    pub(crate) fn parse(raw: &[u8]) -> Result<Self> {
        let manifest: Self = serde_json::from_slice(raw).context("manifest is not valid JSON")?;
        if manifest.abi != ABI_VERSION {
            bail!(
                "module ABI {} is not supported, expected {ABI_VERSION}",
                manifest.abi
            );
        }
        if !plain(&manifest.id, 64) {
            bail!("manifest id must be 1..64 characters of [A-Za-z0-9._-]");
        }
        if !plain(&manifest.version, 32) {
            bail!("manifest version must be 1..32 characters of [A-Za-z0-9._-]");
        }
        for (index, permission) in manifest.permissions.iter().enumerate() {
            known_permission(permission)?;
            if manifest.permissions[..index].contains(permission) {
                bail!("manifest repeats a permission");
            }
        }
        Ok(manifest)
    }
}

pub(crate) fn known_permission(name: &str) -> Result<()> {
    if name != PERMISSION_DEVICE_READ {
        bail!("unknown permission");
    }
    Ok(())
}

/// Identifier characters that are safe in logs, JSON and model-visible text.
pub(crate) fn plain(value: &str, max: usize) -> bool {
    (1..=max).contains(&value.len())
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// What the host passes to `handle`. It carries no headers and no credentials.
#[derive(Debug, Serialize)]
pub(crate) struct Request<'a> {
    pub protocol_version: &'a str,
    pub message: &'a Value,
}

/// What `handle` returns.
#[derive(Debug, PartialEq, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
pub(crate) enum Reply {
    /// A JSON-RPC response to a request.
    Response { message: Value },
    /// A notification or a client response was taken; there is nothing to say.
    Accepted {},
}

/// Splits the packed result: offset in the high half, length in the low half.
pub(crate) fn unpack(value: i64) -> (u32, u32) {
    let value = value as u64;
    ((value >> 32) as u32, value as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unpacks_addresses_above_two_gigabytes_as_unsigned() {
        assert_eq!(
            unpack(0x8000_0000_ffff_ffff_u64 as i64),
            (0x8000_0000, u32::MAX)
        );
        assert_eq!(unpack(0x0000_0010_0000_0005), (16, 5));
    }

    #[test]
    fn accepts_the_contract_fixtures() {
        let manifest =
            Manifest::parse(include_bytes!("../contract/fixtures/manifest.json")).unwrap();
        assert_eq!(manifest.id, "mctl.luna-mcp");
        assert_eq!(manifest.permissions, [PERMISSION_DEVICE_READ]);

        let input: Value =
            serde_json::from_slice(include_bytes!("../contract/fixtures/handle-input.json"))
                .unwrap();
        let ours = serde_json::to_value(Request {
            protocol_version: crate::PROTOCOL_VERSION,
            message: &input["message"],
        })
        .unwrap();
        assert_eq!(ours, input);

        let reply: Reply =
            serde_json::from_slice(include_bytes!("../contract/fixtures/handle-output.json"))
                .unwrap();
        assert!(matches!(reply, Reply::Response { message } if message["id"] == 7));
        let reply: Reply =
            serde_json::from_slice(include_bytes!("../contract/fixtures/handle-accepted.json"))
                .unwrap();
        assert_eq!(reply, Reply::Accepted {});

        let device: crate::DeviceInfo =
            serde_json::from_slice(include_bytes!("../contract/fixtures/device-info.json"))
                .unwrap();
        assert_eq!(device.model, "yandexmidi");
    }

    #[test]
    fn rejects_bad_manifests() {
        for raw in [
            r#"{"id":"a","version":"1","abi":2,"permissions":[]}"#,
            r#"{"id":"a b","version":"1","abi":1,"permissions":[]}"#,
            r#"{"id":"a","version":"1\n","abi":1,"permissions":[]}"#,
            r#"{"id":"a","version":"1","abi":1,"permissions":["shell"]}"#,
            r#"{"id":"a","version":"1","abi":1,"permissions":["device.read","device.read"]}"#,
            r#"{"id":"a","version":"1","abi":1,"permissions":[],"extra":1}"#,
            r#"{"id":"a","version":"1","permissions":[]}"#,
            "not json",
        ] {
            assert!(Manifest::parse(raw.as_bytes()).is_err(), "accepted {raw}");
        }
    }
}
