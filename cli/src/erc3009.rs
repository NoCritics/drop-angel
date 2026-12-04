use crate::abi::{Permit, ReceiveWithAuthorization};
use alloy::{
    primitives::{Address, B256, U256},
    signers::{local::PrivateKeySigner, SignerSync},
    sol_types::{eip712_domain, SolStruct},
};
use anyhow::Result;
use rand::RngCore;
use std::borrow::Cow;

#[derive(Debug, Clone)]
pub struct SignedErc3009 {
    pub from: Address,
    #[allow(dead_code)]
    pub to: Address,
    pub value: U256,
    pub valid_after: U256,
    pub valid_before: U256,
    pub nonce: B256,
    pub v: u8,
    pub r: B256,
    pub s: B256,
}

/// Offline EIP-712 signer for Circle FiatTokenV2_2 `receiveWithAuthorization` (ERC-3009).
///
/// Key advantages for Variational Omni USDC withdrawal rescue:
/// 1. ZERO on-chain transaction required before withdrawal (completely stealthy).
/// 2. Random 32-byte `nonce` — immune to sequential EOA nonce bumps by a sweeper.
/// 3. `to` (typically `SafeWrapper`) MUST be `msg.sender` on USDC — cannot be front-run!
/// 4. Keep `victim` EIP-7702 code empty (`0x`) so FiatTokenV2_2 uses fast ECDSA `ecrecover`.
#[allow(clippy::too_many_arguments)]
pub fn sign_usdc_receive_with_authorization(
    victim_signer: &PrivateKeySigner,
    chain_id: u64,
    usdc_address: Address,
    eip712_name: &str,
    eip712_version: &str,
    to: Address,
    value: U256,
    valid_after: u64,
    valid_before: u64,
) -> Result<SignedErc3009> {
    let mut nonce_bytes = [0u8; 32];
    rand::thread_rng().fill_bytes(&mut nonce_bytes);
    let nonce = B256::from(nonce_bytes);

    let domain = eip712_domain! {
        name: Cow::Owned(eip712_name.to_string()),
        version: Cow::Owned(eip712_version.to_string()),
        chain_id: chain_id,
        verifying_contract: usdc_address,
    };

    let msg = ReceiveWithAuthorization {
        from: victim_signer.address(),
        to,
        value,
        validAfter: U256::from(valid_after),
        validBefore: U256::from(valid_before),
        nonce,
    };

    let digest = msg.eip712_signing_hash(&domain);
    let sig = victim_signer.sign_hash_sync(&digest)?;
    let v = if sig.v() { 28 } else { 27 };

    Ok(SignedErc3009 {
        from: victim_signer.address(),
        to,
        value,
        valid_after: U256::from(valid_after),
        valid_before: U256::from(valid_before),
        nonce,
        v,
        r: sig.r().into(),
        s: sig.s().into(),
    })
}

#[derive(Debug, Clone)]
pub struct SignedErc2612Permit {
    pub owner: Address,
    #[allow(dead_code)]
    pub spender: Address,
    pub value: U256,
    pub deadline: U256,
    pub v: u8,
    pub r: B256,
    pub s: B256,
}

/// Offline EIP-712 signer for ERC-2612 `permit(owner, spender, value, deadline, v, r, s)`.
/// Enables a zero-7702, zero-pre-approval Type-2 `SafeWrapper.permitAndPull` sweep on USDC
/// (and on `$VAR` if `$VAR` implements ERC-2612!).
#[allow(clippy::too_many_arguments)]
pub fn sign_erc2612_permit(
    victim_signer: &PrivateKeySigner,
    chain_id: u64,
    token_address: Address,
    eip712_name: &str,
    eip712_version: &str,
    spender: Address,
    value: U256,
    token_nonce: U256,
    deadline: u64,
) -> Result<SignedErc2612Permit> {
    let domain = eip712_domain! {
        name: Cow::Owned(eip712_name.to_string()),
        version: Cow::Owned(eip712_version.to_string()),
        chain_id: chain_id,
        verifying_contract: token_address,
    };

    let msg = Permit {
        owner: victim_signer.address(),
        spender,
        value,
        nonce: token_nonce,
        deadline: U256::from(deadline),
    };

    let digest = msg.eip712_signing_hash(&domain);
    let sig = victim_signer.sign_hash_sync(&digest)?;
    let v = if sig.v() { 28 } else { 27 };

    Ok(SignedErc2612Permit {
        owner: victim_signer.address(),
        spender,
        value,
        deadline: U256::from(deadline),
        v,
        r: sig.r().into(),
        s: sig.s().into(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::str::FromStr;

    #[test]
    fn signs_arbitrum_usdc_erc3009() {
        let victim = PrivateKeySigner::random();
        let wrapper = Address::repeat_byte(0x99);
        let usdc = Address::from_str("0xaf88d065e77c8cC2239327C5EDb3A432268e5831").unwrap();

        let signed = sign_usdc_receive_with_authorization(
            &victim,
            42161,
            usdc,
            "USD Coin",
            "2",
            wrapper,
            U256::from(999_900_000u64), // 999.90 USDC (after 0.10 USDC Omni fee)
            0,
            u64::MAX,
        )
        .unwrap();

        assert_eq!(signed.from, victim.address());
        assert_eq!(signed.to, wrapper);
        assert!(signed.v == 27 || signed.v == 28);
    }
}
