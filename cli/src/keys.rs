use alloy::{
    primitives::Address,
    signers::local::PrivateKeySigner,
};
use anyhow::{bail, Context, Result};
use std::{
    io::{self, Write},
    path::Path,
    str::FromStr,
};
use zeroize::Zeroizing;

/// Loads a private key strictly from a masked interactive TTY prompt (in-memory Zeroizing)
/// or an encrypted Ethereum V3 keystore file.
/// NEVER reads private keys from CLI arguments or `.env` files (protection against shell history
/// leaks, process list inspection, and supply-chain secret scrapers).
pub fn load_signer(label: &str, keystore_path: Option<&Path>) -> Result<PrivateKeySigner> {
    if let Some(path) = keystore_path {
        let prompt = format!("Enter keystore password for {label} ({}): ", path.display());
        let password = Zeroizing::new(rpassword::prompt_password(prompt)?);
        let signer = PrivateKeySigner::decrypt_keystore(path, password.as_str())
            .with_context(|| format!("failed to decrypt keystore for {label}"))?;
        println!("  [OK] Loaded {label}: {}", signer.address().to_checksum(None));
        return Ok(signer);
    }

    let prompt = format!("Paste {label} private key (hidden — nothing appears as you paste, just press Enter): ");
    let raw = Zeroizing::new(rpassword::prompt_password(prompt)?);
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        bail!("empty private key provided for {label}");
    }
    if trimmed.contains(char::is_whitespace) {
        bail!(
            "that looks like a seed phrase (multiple words) for {label}; export and paste the 0x... hex private key instead!"
        );
    }
    let signer = PrivateKeySigner::from_str(trimmed)
        .with_context(|| format!("invalid hex private key for {label}"))?;
    println!("  [OK] Loaded {label}: {}", signer.address().to_checksum(None));
    Ok(signer)
}

/// Requires the user to independently confirm the last 8 characters of their SAFE_RECIPIENT
/// address from their own Safe Wallet app / hardware device (does NOT print the 8-char answer
/// inline, preventing blind confirmation if clipboard malware swapped the pasted address!).
pub fn confirm_safe_recipient(expected: Address, skip_prompt: bool) -> Result<()> {
    let checksum = expected.to_checksum(None);
    if skip_prompt {
        println!("[INFO] Safe Wallet (confirmed via flag): {checksum}");
        return Ok(());
    }
    println!("\n[SAFETY CHECK] Verify your SAFE WALLET address independently!");
    println!("  Entered address: {checksum}");
    print!("  Look at your Safe Wallet app/hardware device and type its LAST 8 characters: ");
    io::stdout().flush()?;

    let mut input = String::new();
    let n = io::stdin().read_line(&mut input)?;
    if n == 0 {
        bail!("input stream closed (EOF) — safety check cancelled");
    }
    let tail = &checksum[checksum.len() - 8..];
    if !input.trim().eq_ignore_ascii_case(tail) {
        bail!("Safe Wallet confirmation mismatch — aborting for safety (possible typo or clipboard swap!)");
    }
    Ok(())
}
