use alloy::primitives::Address;
use anyhow::{bail, Context, Result};
use serde::{Deserialize, Serialize};
use std::{path::Path, str::FromStr};

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkRegistry {
    pub arbitrum_one: NetworkConfig,
    pub arbitrum_sepolia: NetworkConfig,
    pub ethereum_mainnet: NetworkConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    pub name: String,
    pub chain_id: u64,
    pub rpc_http: String,
    pub sequencer_rpc: String,
    pub sequencer_feed_ws: String,
    pub fast_feed_ws: String,
    pub fast_feed_tickets: String,
    pub fast_feed_payment_token: String,
    pub usdc: String,
    pub usdc_eip712_name: String,
    pub usdc_eip712_version: String,
    pub permit2: String,
    pub multicall3: String,
    pub variational_settlement_pool_factory: String,
    pub variational_settlement_pool_impl: String,
    pub variational_oracle: String,
    pub variational_lazy_pool_helper: String,
    pub variational_olp_vault: String,
    pub variational_treasury: String,
    pub variational_deployers: Vec<String>,
    pub var_token: String,
    pub var_distributor: String,
    #[serde(default)]
    pub known_spoof_tokens: Vec<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum TargetNetwork {
    #[value(name = "mainnet", alias = "arb1", alias = "arbitrum-one")]
    ArbitrumOne,
    #[value(name = "sepolia", alias = "testnet", alias = "arbitrum-sepolia")]
    ArbitrumSepolia,
    #[value(name = "ethereum", alias = "l1")]
    EthereumMainnet,
}

const EMBEDDED_NETWORKS_TOML: &str = include_str!("../../config/networks.toml");

impl NetworkRegistry {
    pub fn load(path: &Path) -> Result<Self> {
        let raw = std::fs::read_to_string(path)
            .with_context(|| format!("failed to read network registry at {}", path.display()))?;
        let reg: Self = toml::from_str(&raw).context("failed to parse networks.toml")?;
        reg.validate()?;
        Ok(reg)
    }

    /// Loads strictly from `--registry <PATH>` when explicitly provided, otherwise uses the
    /// verified built-in `config/networks.toml` embedded inside the binary (never silently
    /// overridden by stray files in the working directory!).
    pub fn load_or_embedded(path: Option<&Path>) -> Result<Self> {
        if let Some(p) = path {
            let reg = Self::load(p)?;
            eprintln!("[REGISTRY] Loaded explicit registry from {}", p.display());
            return Ok(reg);
        }
        let reg: Self = toml::from_str(EMBEDDED_NETWORKS_TOML)
            .context("failed to parse embedded networks.toml")?;
        reg.validate()?;
        Ok(reg)
    }

    fn validate(&self) -> Result<()> {
        if self.arbitrum_one.chain_id != 42161 {
            bail!("invalid arbitrum_one.chain_id ({}), expected 42161", self.arbitrum_one.chain_id);
        }
        if self.arbitrum_sepolia.chain_id != 421614 {
            bail!("invalid arbitrum_sepolia.chain_id ({}), expected 421614", self.arbitrum_sepolia.chain_id);
        }
        if self.ethereum_mainnet.chain_id != 1 {
            bail!("invalid ethereum_mainnet.chain_id ({}), expected 1", self.ethereum_mainnet.chain_id);
        }
        for net in [&self.arbitrum_one, &self.arbitrum_sepolia, &self.ethereum_mainnet] {
            let _ = net.usdc_address()?;
            let _ = net.permit2_address()?;
            let _ = net.oracle_address()?;
            let _ = NetworkConfig::parse_opt_addr(&net.var_distributor)?;
            let _ = NetworkConfig::parse_opt_addr(&net.var_token)?;
            let _ = net.deployer_addresses()?;
            for spoof in &net.known_spoof_tokens {
                Address::from_str(spoof.trim())
                    .with_context(|| format!("invalid spoof token address '{spoof}' in {}", net.name))?;
            }
        }
        Ok(())
    }

    pub fn get(&self, net: TargetNetwork) -> &NetworkConfig {
        match net {
            TargetNetwork::ArbitrumOne => &self.arbitrum_one,
            TargetNetwork::ArbitrumSepolia => &self.arbitrum_sepolia,
            TargetNetwork::EthereumMainnet => &self.ethereum_mainnet,
        }
    }
}

impl NetworkConfig {
    pub fn parse_opt_addr(s: &str) -> Result<Option<Address>> {
        let trimmed = s.trim();
        if trimmed.is_empty() {
            return Ok(None);
        }
        let addr = Address::from_str(trimmed)
            .with_context(|| format!("invalid EVM address in registry: {trimmed}"))?;
        Ok(Some(addr))
    }

    pub fn usdc_address(&self) -> Result<Address> {
        Self::parse_opt_addr(&self.usdc)?
            .context("usdc address is missing in network config")
    }

    pub fn permit2_address(&self) -> Result<Option<Address>> {
        Self::parse_opt_addr(&self.permit2)
    }

    #[allow(dead_code)]
    pub fn oracle_address(&self) -> Result<Option<Address>> {
        Self::parse_opt_addr(&self.variational_oracle)
    }

    pub fn deployer_addresses(&self) -> Result<Vec<Address>> {
        self.variational_deployers
            .iter()
            .filter(|s| !s.trim().is_empty())
            .map(|s| Address::from_str(s.trim()).with_context(|| format!("invalid deployer: {s}")))
            .collect()
    }

    /// Resolves the target $VAR token address, refusing known spoof/counterfeit tokens.
    pub fn resolve_var_token(&self, override_addr: Option<Address>) -> Result<Address> {
        let candidate = match override_addr {
            Some(a) => a,
            None => match Self::parse_opt_addr(&self.var_token)? {
                Some(a) => a,
                None => bail!(
                    "$VAR token address is UNCONFIRMED (TBD) for {}. Wait for official confirmation across two Variational channels, or pass --var-token <0x...> (e.g., MockVAR on Sepolia).",
                    self.name
                ),
            },
        };

        for spoof in &self.known_spoof_tokens {
            if let Ok(spoof_addr) = Address::from_str(spoof.trim()) {
                if spoof_addr == candidate {
                    bail!(
                        "BLOCKED: {candidate:?} is a known counterfeit/spoof token on {}! Refusing to interact.",
                        self.name
                    );
                }
            }
        }
        Ok(candidate)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    #[test]
    fn loads_registry_and_blocks_known_sepolia_spoof() {
        let path = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .parent()
            .unwrap()
            .join("config")
            .join("networks.toml");
        let reg = NetworkRegistry::load(&path).expect("networks.toml should load");
        assert_eq!(reg.arbitrum_one.chain_id, 42161);
        assert_eq!(reg.arbitrum_sepolia.chain_id, 421614);

        let fake_sepolia_var =
            Address::from_str("0xFDf2531E3628A9Cf12c04c834BdA92EAe5B37DE8").unwrap();
        let err = reg
            .arbitrum_sepolia
            .resolve_var_token(Some(fake_sepolia_var))
            .unwrap_err();
        assert!(err.to_string().contains("BLOCKED"));

        // Inline TBD fixture check (won't break when mainnet var_token is populated post-TGE!)
        let mut tbd_cfg = reg.arbitrum_one.clone();
        tbd_cfg.var_token = String::new();
        assert!(tbd_cfg.resolve_var_token(None).is_err());
    }
}
