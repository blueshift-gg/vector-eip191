//! The SDK of the EIP-191 verifier for Vector accounts.
//!
//! The identity is the Ethereum address. A signature is the 65-byte
//! `(r, s, v)` of a wallet's `personal_sign` over `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use solana_address::Address;

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-eip191");
// A placeholder until the program has its deployment key.
declare_id!("eip191G8MwVXPBkUc9dcMZUtJRcx3iq52xcre29b7fi");

/// Length of the identity: the Ethereum address.
pub const IDENTITY_LEN: usize = 20;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 65;

/// An Ethereum address, for everything in `vector-signer`. Its wallet signs
/// the message as `personal_sign` does.
#[cfg(feature = "client")]
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eip191 {
    address: [u8; IDENTITY_LEN],
}

#[cfg(feature = "client")]
impl Eip191 {
    /// The key of `address`.
    pub fn new(address: [u8; IDENTITY_LEN]) -> Self {
        Self { address }
    }
}

#[cfg(feature = "client")]
impl vector_signer::Key for Eip191 {
    type Update = ();

    fn verifier(&self) -> Address {
        ID
    }

    fn identity(&self) -> Vec<u8> {
        self.address.to_vec()
    }

    fn update(&self, _: &()) -> Result<Vec<u8>, vector_signer::SignError> {
        Ok(Vec::new())
    }

    fn signature_len(&self) -> usize {
        SIGNATURE_LEN
    }
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone: the key never
/// changes, so the account's `state_len` is 0 and it has no state.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(name = "vector", docs = "The vector account, which stores the key")),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there"
    ))
)]
struct Verify {
    signature: [u8; 65],
}
const _: () = assert!(size_of::<Verify>() == SIGNATURE_LEN);
#[cfg(test)]
mod tests {
    use super::*;
    use vector_signer::Key;

    #[test]
    fn key_metadata_matches_eip191_constants() {
        let header = [0x11u8; IDENTITY_LEN];
        let key = Eip191::new(header);
        assert_eq!(key.identity(), vec![0x11u8; IDENTITY_LEN]);
        assert_eq!(key.signature_len(), SIGNATURE_LEN);
        assert_eq!(key.verifier(), ID);
    }
}
