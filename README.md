# `drop-angel`

Rescue USDC withdrawals and upcoming `$VAR` tokens from a hacked Variational Omni wallet — **without ever sending ETH to the hacked wallet**.

> **Security & License Notice:** Licensed under the [MIT License](LICENSE). Provided **AS-IS** with no warranty — always build from source yourself (never download prebuilt binaries from third parties) and read [SECURITY.md](SECURITY.md) first.

---

## How to Use It (One Command)

### Before you start (on a clean computer):
1. **Hacked Wallet** — your compromised wallet. **Keep it at `0 ETH`.**
2. **Safe Wallet** — a brand-new clean wallet (or hardware wallet) where rescued money will go. You only ever give this tool its public `0x...` address (never its key).
3. **Gas Wallet** — a dedicated fresh wallet used to pay network fees. Fund it with at least **`0.0005 ETH`** on Arbitrum One for one-time setup, and **`~0.015–0.05 ETH`** before arming a live competitive rescue. **Keep this Gas Wallet key safe until all rescues finish** (it is permanently authorized on your rescue vault — keep only your fee ETH on it).

### Install & Run (requires [Rust](https://rustup.rs) 1.85+):
```bash
git clone <THIS_REPO_URL>
cd drop-angel
cargo install --path cli --locked
drop-angel
```
*(Or build without installing globally: `cd cli && cargo build --release --locked`, then run `./cli/target/release/drop-angel` — on Windows `.\cli\target\release\drop-angel.exe`.)*

### What happens when you run `drop-angel`:
1. Pick **1. Arbitrum One (Mainnet)** or **2. Arbitrum Sepolia (Testnet — free practice)**.
2. **First time only:** Paste your **Safe Wallet** public address, independently verify its last 8 characters from your Safe Wallet app, and paste your **Gas Wallet** key (hidden input — never saved to disk). It simulates and deploys your personal rescue vault, saving **only the public addresses** to `drop-angel-profile.toml` so future runs skip setup.
3. Paste your **Hacked Wallet** key (hidden input — kept in RAM only, erased when you close the window).
4. **Automatic checks:**
   - Verifies all on-chain vault bindings before signing anything.
   - If delegation code is blocking Variational login, offers a 1-step clear and verifies your wallet is clean on-chain.
   - If USDC is already sitting in your hacked wallet, offers an immediate sweep (keeping your wallet clean for Variational login).
5. Pick **1** (Rescue USDC withdrawal from Variational Omni) or **2** (Rescue `$VAR` airdrop) and leave the window open.

*(Want a read-only check first with zero private keys? Run `drop-angel check`. Hit public RPC rate limits? Pass `drop-angel --rpc-url https://YOUR_PRIVATE_ARB_RPC`.)*

---

## Docker (AWS `us-east-1` Low-Latency Deployment)

```bash
docker build -t drop-angel:latest .
docker run --rm -it --init -v drop-angel-data:/home/dropangel drop-angel:latest
```
*(The `-v drop-angel-data:/home/dropangel` volume keeps your saved public setup file across runs so you don't redeploy.)*

---

## Reproducing the Embedded Smart Contracts

The CLI embeds `contracts/out/SafeWrapper.json` and `contracts/out/DropAngelDelegate.json` (compiled with exact pinned `solc 0.8.28`, `evmVersion = "cancun"`, `optimizer.runs = 10000`, `prod.standard-json.json` included for Arbiscan verification). Verify byte-for-byte from source:
```bash
cd contracts
npm ci
node compile.mjs
git diff --exit-code out/SafeWrapper.json out/DropAngelDelegate.json
```

---

## Advanced / Power-User Options

Hidden subcommands (`deploy`, `rescue-usdc`, `rescue-var --turbo`, `buy-fast-feed`, `clean`, `clear-7702`, `pre-approve`, `sweep-now`, `watch-deployers`, `triage`) remain available directly for scripted or dual-lane `--turbo` runs (always pass `--network mainnet|sepolia|ethereum` and `--broadcast` explicitly). See [COMBINED_RESEARCH.md](COMBINED_RESEARCH.md) for full contract architecture, gas measurements, and live Arbitrum Sepolia test benchmarks.
