use crate::registry::TargetNetwork;
use alloy::primitives::Address;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{
    io::{self, ErrorKind, Write},
    path::PathBuf,
    str::FromStr,
};

const PROFILE_FILE_NAME: &str = "drop-angel-profile.toml";

/// Stores ONLY public addresses (`safe_recipient`, `wrapper`, `delegate`) per network so users
/// never have to re-type or understand internal contract addresses.
/// NEVER stores private keys or secrets!
#[derive(Debug, Default, Clone, Serialize, Deserialize)]
pub struct UserProfile {
    pub mainnet: Option<NetworkProfile>,
    pub sepolia: Option<NetworkProfile>,
    pub ethereum: Option<NetworkProfile>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkProfile {
    pub safe_recipient: String,
    pub wrapper: String,
    pub delegate: String,
}

impl NetworkProfile {
    pub fn parsed(&self) -> Result<(Address, Address, Address)> {
        let safe = parse_checked_address(self.safe_recipient.trim())
            .context("invalid saved safe_recipient address in drop-angel-profile.toml")?;
        let wrapper = parse_checked_address(self.wrapper.trim())
            .context("invalid saved wrapper address in drop-angel-profile.toml")?;
        let delegate = parse_checked_address(self.delegate.trim())
            .context("invalid saved delegate address in drop-angel-profile.toml")?;
        if safe == Address::ZERO || wrapper == Address::ZERO || delegate == Address::ZERO {
            bail!("zero address found in drop-angel-profile.toml");
        }
        Ok((safe, wrapper, delegate))
    }
}

/// Parses an EVM address and enforces EIP-55 checksum validation whenever mixed-case hex is entered
/// (protects against mistyping an address that gets locked into immutable contracts).
pub fn parse_checked_address(raw: &str) -> Result<Address> {
    let trimmed = raw.trim();
    let hex_body = trimmed.strip_prefix("0x").or_else(|| trimmed.strip_prefix("0X")).unwrap_or(trimmed);
    let has_upper = hex_body.bytes().any(|b| b.is_ascii_uppercase());
    let has_lower = hex_body.bytes().any(|b| b.is_ascii_lowercase());
    if has_upper && has_lower {
        Address::parse_checksummed(trimmed, None)
            .with_context(|| format!("invalid EIP-55 checksum on address '{trimmed}' — double-check for typos!"))
    } else {
        Address::from_str(trimmed).with_context(|| format!("invalid EVM address '{trimmed}'"))
    }
}

impl UserProfile {
    pub fn default_path() -> PathBuf {
        PathBuf::from(PROFILE_FILE_NAME)
    }

    /// Loads `drop-angel-profile.toml`. Returns an empty profile ONLY when the file does not exist;
    /// propagates parse/IO errors so a corrupted profile is never silently overwritten!
    pub fn load_default() -> Result<Self> {
        let path = Self::default_path();
        match std::fs::read_to_string(&path) {
            Ok(raw) => toml::from_str(&raw)
                .with_context(|| format!("failed to parse existing {} — fix or back it up before continuing", path.display())),
            Err(e) if e.kind() == ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(e).with_context(|| format!("failed to read {}", path.display())),
        }
    }

    /// Atomically saves ONLY public addresses (writes temp file then renames).
    pub fn save_default(&self) -> Result<PathBuf> {
        let path = Self::default_path();
        let tmp_path = PathBuf::from(format!("{PROFILE_FILE_NAME}.tmp"));
        let header = "# drop-angel saved public setup (contains ONLY public 0x addresses — NEVER private keys!)\n\n";
        let body = toml::to_string_pretty(self)?;
        std::fs::write(&tmp_path, format!("{header}{body}"))
            .with_context(|| format!("failed to write temporary profile {}", tmp_path.display()))?;
        std::fs::rename(&tmp_path, &path)
            .or_else(|_| {
                // Windows fallback if destination exists on older filesystems
                std::fs::copy(&tmp_path, &path)?;
                let _ = std::fs::remove_file(&tmp_path);
                Ok::<(), io::Error>(())
            })
            .with_context(|| format!("failed to save {}", path.display()))?;
        Ok(path)
    }

    pub fn get(&self, net: TargetNetwork) -> Option<&NetworkProfile> {
        match net {
            TargetNetwork::ArbitrumOne => self.mainnet.as_ref(),
            TargetNetwork::ArbitrumSepolia => self.sepolia.as_ref(),
            TargetNetwork::EthereumMainnet => self.ethereum.as_ref(),
        }
    }

    pub fn set(&mut self, net: TargetNetwork, safe: Address, wrapper: Address, delegate: Address) {
        let entry = NetworkProfile {
            safe_recipient: safe.to_checksum(None),
            wrapper: wrapper.to_checksum(None),
            delegate: delegate.to_checksum(None),
        };
        match net {
            TargetNetwork::ArbitrumOne => self.mainnet = Some(entry),
            TargetNetwork::ArbitrumSepolia => self.sepolia = Some(entry),
            TargetNetwork::EthereumMainnet => self.ethereum = Some(entry),
        }
    }
}

pub fn prompt_line(label: &str) -> Result<String> {
    print!("{label}");
    io::stdout().flush()?;
    let mut input = String::new();
    let n = io::stdin().read_line(&mut input)?;
    if n == 0 {
        bail!("input stream closed (EOF) — operation cancelled (use `docker run -it` for interactive mode)");
    }
    Ok(input.trim().to_string())
}

pub fn prompt_address(label: &str) -> Result<Address> {
    loop {
        let raw = prompt_line(label)?;
        if raw.is_empty() {
            println!("  Please paste a 0x wallet address (or press Ctrl+C to cancel).");
            continue;
        }
        match parse_checked_address(&raw) {
            Ok(addr) if addr != Address::ZERO => return Ok(addr),
            Ok(_) => println!("  Zero address (0x0000...0000) is not allowed. Please try again."),
            Err(e) => println!("  {e}"),
        }
    }
}

pub fn prompt_optional_address(label: &str) -> Result<Option<Address>> {
    loop {
        let raw = prompt_line(label)?;
        if raw.is_empty() {
            return Ok(None);
        }
        match parse_checked_address(&raw) {
            Ok(addr) if addr != Address::ZERO => return Ok(Some(addr)),
            Ok(_) => println!("  Zero address is not allowed. Press Enter to skip or paste a valid address."),
            Err(e) => println!("  {e}"),
        }
    }
}

pub fn prompt_yes_no(label: &str, default_yes: bool) -> Result<bool> {
    let hint = if default_yes { "[Y/n]" } else { "[y/N]" };
    loop {
        let ans = prompt_line(&format!("{label} {hint}: "))?;
        if ans.is_empty() {
            return Ok(default_yes);
        }
        match ans.to_ascii_lowercase().as_str() {
            "y" | "yes" => return Ok(true),
            "n" | "no" => return Ok(false),
            _ => println!("  Please type 'y' or 'n'."),
        }
    }
}

pub fn prompt_network(default: TargetNetwork) -> Result<TargetNetwork> {
    let def_label = match default {
        TargetNetwork::ArbitrumOne => "1",
        TargetNetwork::ArbitrumSepolia => "2",
        TargetNetwork::EthereumMainnet => "1",
    };
    println!("Choose network:");
    println!("  1. Arbitrum One (Mainnet — real funds)");
    println!("  2. Arbitrum Sepolia (Testnet — free practice)");
    loop {
        let choice = prompt_line(&format!("Enter 1 or 2 [default {def_label}]: "))?;
        let pick = if choice.is_empty() {
            def_label.to_string()
        } else {
            choice.to_ascii_lowercase()
        };
        match pick.as_str() {
            "1" | "mainnet" | "arb" | "arbitrum" => return Ok(TargetNetwork::ArbitrumOne),
            "2" | "testnet" | "sepolia" => return Ok(TargetNetwork::ArbitrumSepolia),
            _ => println!("  Please enter 1 (Mainnet) or 2 (Testnet)."),
        }
    }
}
