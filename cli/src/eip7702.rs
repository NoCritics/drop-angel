use alloy::{
    consensus::{SignableTransaction, TxEip7702, TxEnvelope},
    eips::eip2718::Encodable2718,
    eips::eip7702::{Authorization, SignedAuthorization},
    primitives::{Address, Bytes, U256},
    signers::{local::PrivateKeySigner, SignerSync},
};
use anyhow::{bail, Result};

/// Builds a multi-nonce EIP-7702 authorization ladder `[base_nonce, base_nonce+1, ..., base_nonce+depth-1]`
/// bound strictly to `chain_id` (NEVER `chain_id == 0`, preventing cross-chain replay!).
///
/// Why a ladder works cleanly on Arbitrum One / Ethereum:
/// - Under EIP-7702, tuples with a mismatched nonce skip silently without reverting.
/// - If the attacker bumped `victim`'s nonce once or twice between signing and inclusion,
///   a later tuple in the ladder still matches and delegates `victim` to `delegate_address`.
/// - If the attacker did NOT bump the nonce, all tuples in the ladder apply sequentially to the
///   exact same `delegate_address` (costing +25,000 gas per extra tuple; keep `depth` = 1..=3).
pub fn sign_authorization_ladder(
    victim_signer: &PrivateKeySigner,
    chain_id: u64,
    delegate_address: Address,
    base_nonce: u64,
    ladder_depth: u64,
) -> Result<Vec<SignedAuthorization>> {
    if chain_id == 0 {
        bail!("SECURITY REFUSAL: chain_id=0 EIP-7702 authorizations are forbidden (cross-chain replay risk)");
    }
    if ladder_depth == 0 || ladder_depth > 5 {
        bail!("ladder_depth must be between 1 and 5 (got {ladder_depth})");
    }

    let mut out = Vec::with_capacity(ladder_depth as usize);
    for offset in 0..ladder_depth {
        let auth = Authorization {
            chain_id: U256::from(chain_id),
            address: delegate_address,
            nonce: base_nonce + offset,
        };
        let sig = victim_signer.sign_hash_sync(&auth.signature_hash())?;
        out.push(auth.into_signed(sig));
    }
    Ok(out)
}

/// Signs a sponsored EIP-7702 Type-4 (`0x04`) transaction where `sponsor_signer` pays 100% of gas
/// and `victim` receives ZERO ETH (`value = 0`).
/// Returns the raw EIP-2718 hex payload (`0x04...`) ready to blast directly to `eth_sendRawTransaction`.
#[allow(clippy::too_many_arguments)]
pub fn build_signed_type4_raw_tx(
    sponsor_signer: &PrivateKeySigner,
    chain_id: u64,
    sponsor_nonce: u64,
    to: Address,
    calldata: Bytes,
    authorization_list: Vec<SignedAuthorization>,
    gas_limit: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
) -> Result<String> {
    if chain_id == 0 {
        bail!("chain_id must be non-zero");
    }
    if max_fee_per_gas < max_priority_fee_per_gas {
        bail!(
            "PGA FEE ERROR: max_fee_per_gas ({max_fee_per_gas}) < max_priority_fee_per_gas ({max_priority_fee_per_gas}). Arbitrum PGA computes priority_fee = min(maxPriorityFee, maxFee - baseFee)!"
        );
    }
    if authorization_list.is_empty() {
        bail!("EIP-7702 Type-4 transaction requires a non-empty authorization_list");
    }

    let tx = TxEip7702 {
        chain_id,
        nonce: sponsor_nonce,
        gas_limit,
        max_fee_per_gas,
        max_priority_fee_per_gas,
        to,
        value: U256::ZERO, // STRICT INVARIANT: ZERO ETH ever leaves sponsor to target!
        access_list: Default::default(),
        authorization_list,
        input: calldata,
    };

    let sig = sponsor_signer.sign_hash_sync(&tx.signature_hash())?;
    let envelope = TxEnvelope::Eip7702(tx.into_signed(sig));
    let mut encoded = Vec::new();
    envelope.encode_2718(&mut encoded);
    Ok(format!("0x{}", hex::encode(encoded)))
}

/// Builds a sponsored Type-4 transaction that clears `victim`'s EIP-7702 delegation back to
/// `Address::ZERO` (required before logging into `omni.variational.io` per Help Center #18179744).
pub fn build_clear_7702_raw_tx(
    victim_signer: &PrivateKeySigner,
    sponsor_signer: &PrivateKeySigner,
    chain_id: u64,
    victim_nonce: u64,
    sponsor_nonce: u64,
    max_priority_fee_per_gas: u128,
    max_fee_per_gas: u128,
) -> Result<String> {
    let auths = sign_authorization_ladder(victim_signer, chain_id, Address::ZERO, victim_nonce, 1)?;
    // Send 0-value, empty-data call to sponsor itself so the outer tx succeeds with minimal gas
    // while processing victim's clearing authorization tuple.
    build_signed_type4_raw_tx(
        sponsor_signer,
        chain_id,
        sponsor_nonce,
        sponsor_signer.address(),
        Bytes::new(),
        auths,
        800_000, // Safe Arbitrum gas limit covering L2 exec + L1 data posting (`gasUsedForL1`)
        max_priority_fee_per_gas,
        max_fee_per_gas,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_chain_id_zero_and_builds_type4_ladder() {
        let victim = PrivateKeySigner::random();
        let sponsor = PrivateKeySigner::random();
        let delegate = Address::repeat_byte(0x11);
        let wrapper = Address::repeat_byte(0x22);

        assert!(sign_authorization_ladder(&victim, 0, delegate, 5, 1).is_err());

        let ladder = sign_authorization_ladder(&victim, 42161, delegate, 5, 3).unwrap();
        assert_eq!(ladder.len(), 3);
        assert_eq!(ladder[0].nonce, 5);
        assert_eq!(ladder[2].nonce, 7);
        assert_eq!(ladder[0].recover_authority().unwrap(), victim.address());

        let raw_hex = build_signed_type4_raw_tx(
            &sponsor,
            42161,
            0,
            wrapper,
            Bytes::from_static(&[0xde, 0xad, 0xbe, 0xef]),
            ladder,
            260_000,
            5_000_000_000,
            6_000_000_000,
        )
        .unwrap();

        assert!(raw_hex.starts_with("0x04"), "must be EIP-2718 Type 0x04 envelope");
    }
}
