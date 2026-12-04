# Security Policy & User Safety Notice

## Important Warnings
1. **Build from source only.** Never run pre-compiled binaries downloaded from third parties, Telegram, Discord, or X replies. Clone this repository, inspect the contracts (`contracts/src/SafeWrapper.sol`, `contracts/src/DropAngelDelegate.sol`) and Rust CLI (`cli/src/`), and build locally with `cargo build --release --locked`.
2. **Use a clean machine.** If your wallet was compromised due to malware or an infostealer, do **not** run `drop-angel` on the infected device. Use a clean machine or fresh OS.
3. **Never enter your Safe Wallet's private key.** `drop-angel` only ever needs your Safe Wallet's public `0x...` address.
4. **Protect your Gas Wallet (`SAFE_SPONSOR`) key until all rescues complete.** `SAFE_SPONSOR` is permanently authorized on your deployed `SafeWrapper` (including `claimAndSweep` helpers). Keep only the ETH needed for fees on it, and do not share or discard its key while your wallet is still active.
5. **Verify `$VAR` on at least two official Variational channels** before supplying a token address.
6. **No warranty / unaudited software.** This toolkit is provided AS-IS under the MIT License without warranty of any kind. Always test on Arbitrum Sepolia (`testnet`) first.

## Reproducing Embedded Contract Bytecode
The Rust CLI embeds `contracts/out/SafeWrapper.json` and `contracts/out/DropAngelDelegate.json`. To independently reproduce and verify they match `contracts/src/*.sol` byte-for-byte:
```bash
cd contracts
npm ci
node compile.mjs
git diff --exit-code out/SafeWrapper.json out/DropAngelDelegate.json
```

## Reporting a Vulnerability
If you discover a security bug in `SafeWrapper.sol`, `DropAngelDelegate.sol`, or the Rust CLI, please open a private GitHub Security Advisory on this repository rather than a public issue.
