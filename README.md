# drop-angel

Recover USDC withdrawals or a `$VAR` airdrop from a compromised Variational Omni wallet on Arbitrum. A separate wallet pays the fees. **Keep the compromised wallet at 0 ETH.**

## Before you start

Use a clean computer, build from source, and read the [security notes](SECURITY.md). You’ll need three wallets.

| Wallet | What you need |
| --- | --- |
| Compromised wallet | Its private key to authorize the rescue. |
| Safe wallet | A clean wallet to receive the funds. Enter only its public address and verify it in your wallet app. |
| Gas wallet | A dedicated wallet with ETH on Arbitrum One. The project estimates at least `0.0005 ETH` for setup and `0.015–0.05 ETH` for a competitive rescue. Keep only fee funds here and protect its key because it stays authorized on your vault. |

## Run locally

Install [Rust](https://rustup.rs) 1.85 or later, then run:

```bash
git clone https://github.com/NoCritics/drop-angel.git
cd drop-angel
cargo install --path cli --locked
drop-angel
```

Choose **Arbitrum Sepolia** to practice or **Arbitrum One** for real funds. The wizard sets up your rescue vault, checks the compromised wallet, and guides you through a USDC or `$VAR` rescue. Keep it running while you wait. The saved profile contains public setup details. Private keys are entered through hidden prompts.

For a read-only wallet check that needs no private keys, run `drop-angel check`.

## Run with Docker (optional)

Docker packages the same CLI so you can run it locally or on a trusted server with Docker installed. An AWS EC2 instance in **us-east-1** is one option for keeping the watcher online while your computer is off. A server closer to your RPC endpoint may reduce network delay. Docker itself does not speed up transactions or deploy anything to AWS.

From the cloned repository on your chosen machine, run:

```bash
docker build -t drop-angel .
docker run --rm -it --init -v drop-angel-data:/home/dropangel drop-angel
```

Keep the session running during the rescue. The named volume keeps your public setup profile between runs on that machine.

## Verify the contracts

Rebuild the two contract artifacts embedded in the CLI and compare them with the committed copies:

```bash
cd contracts
npm ci
node compile.mjs
git diff --exit-code -- out/SafeWrapper.json out/DropAngelDelegate.json
```

For the contract design and testnet results, see the [research notes](COMBINED_RESEARCH.md). Released under the [MIT License](LICENSE).
