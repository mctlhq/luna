//! Trusted local configuration: `<data-dir>/wasm-extensions.toml`.
//!
//! It is deliberately not part of `settings.toml`: `PUT /api/settings` has no
//! authentication, and this file decides which code runs and who may call it.

use std::{
    collections::BTreeSet,
    fs::File,
    io::Read,
    net::{Ipv4Addr, Ipv6Addr, SocketAddr},
    path::{Path, PathBuf},
};

use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;

use crate::abi::{known_permission, plain};

pub const CONFIG_FILE: &str = "wasm-extensions.toml";
const MAX_CONFIG: usize = 64 * 1024;
const MIN_TOKEN: usize = 32;
const MAX_TOKEN: usize = 256;

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct Root {
    mcp: Option<ExtensionConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionConfig {
    #[serde(default)]
    pub enabled: bool,
    /// Loopback address of the separate listener.
    pub listen: SocketAddr,
    /// Relative paths start at the data directory.
    pub module: PathBuf,
    pub sha256: String,
    pub id: String,
    #[serde(default)]
    pub permissions: BTreeSet<String>,
    pub clients: Vec<ClientConfig>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClientConfig {
    pub name: String,
    pub token_file: PathBuf,
    #[serde(default)]
    pub permissions: BTreeSet<String>,
}

impl ExtensionConfig {
    /// `None` when there is no file, no `[mcp]` table, or it is switched off.
    pub fn load(root: &Path) -> Result<Option<Self>> {
        let path = root.join(CONFIG_FILE);
        let file = match File::open(&path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(error) => return Err(error).with_context(|| format!("open {}", path.display())),
        };
        // Another local user must not be able to point Luna at other code.
        require_mode(&file, 0o022, "is writable by other users")
            .with_context(|| path.display().to_string())?;
        let raw = read_limited(file, MAX_CONFIG)?;
        let raw = String::from_utf8(raw).context("configuration is not UTF-8")?;
        // Only the line: the text of a TOML error quotes the value, and that
        // could be a token that somebody put in the wrong place.
        let parsed: Root = toml::from_str(&raw).map_err(|error| {
            let start = error.span().map_or(0, |span| span.start);
            let line = raw.bytes().take(start).filter(|b| *b == b'\n').count() + 1;
            anyhow!("{CONFIG_FILE}: syntax error, unknown field or wrong type near line {line}")
        })?;
        let Some(config) = parsed.mcp.filter(|mcp| mcp.enabled) else {
            return Ok(None);
        };
        config.validate()?;
        Ok(Some(config))
    }

    pub(crate) fn validate(&self) -> Result<()> {
        // Exactly these two: `Host` is checked against the same names.
        if self.listen.ip() != Ipv4Addr::LOCALHOST && self.listen.ip() != Ipv6Addr::LOCALHOST {
            bail!("mcp.listen must be a loopback address: 127.0.0.1 or [::1]");
        }
        if self.sha256.len() != 64 || !self.sha256.bytes().all(|b| b.is_ascii_hexdigit()) {
            bail!("mcp.sha256 must be 64 hexadecimal characters");
        }
        if self.clients.is_empty() {
            bail!("mcp.clients must list at least one client");
        }
        for permission in self
            .permissions
            .iter()
            .chain(self.clients.iter().flat_map(|c| &c.permissions))
        {
            known_permission(permission)?;
        }
        let mut names = BTreeSet::new();
        for client in &self.clients {
            if !plain(&client.name, 32) || !names.insert(&client.name) {
                bail!("client names must be unique identifiers of 1..32 characters");
            }
        }
        Ok(())
    }
}

pub(crate) fn read_module(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = File::open(path).context("open mcp.module")?;
    require_mode(&file, 0, "").context("mcp.module")?;
    read_limited(file, max).context("read mcp.module")
}

/// Reads a bearer token that only the owner of the file can see. Errors do not
/// name the path: it may be a token written in place of a file name.
pub(crate) fn read_token(path: &Path) -> Result<String> {
    let file = File::open(path).context("open token_file")?;
    require_mode(&file, 0o077, "is accessible to other users; use mode 0600")
        .context("token_file")?;
    let raw = read_limited(file, MAX_TOKEN + 2)?;
    let token = std::str::from_utf8(&raw)
        .ok()
        .map(|raw| raw.trim_end_matches(['\r', '\n']))
        .filter(|token| (MIN_TOKEN..=MAX_TOKEN).contains(&token.len()))
        .filter(|token| token.bytes().all(|b| b.is_ascii_graphic()));
    match token {
        Some(token) => Ok(token.to_owned()),
        None => bail!(
            "token_file must hold one token of {MIN_TOKEN}..{MAX_TOKEN} printable ASCII characters"
        ),
    }
}

fn read_limited(file: File, max: usize) -> Result<Vec<u8>> {
    let mut raw = Vec::new();
    file.take(max as u64 + 1).read_to_end(&mut raw)?;
    if raw.len() > max {
        bail!("file is larger than {max} bytes");
    }
    Ok(raw)
}

fn require_mode(file: &File, forbidden: u32, problem: &str) -> Result<()> {
    let metadata = file.metadata()?;
    if !metadata.is_file() {
        bail!("not a regular file");
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if metadata.permissions().mode() & forbidden != 0 {
            bail!("file {problem}");
        }
    }
    Ok(())
}
