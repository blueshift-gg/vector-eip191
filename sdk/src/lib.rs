//! The EIP-191 verifier for Vector accounts: its address and its lengths.
//!
//! The identity is the Ethereum address. A signature is the 65-byte
//! `(r, s, v)` of a wallet's `personal_sign` over `"vector:" || message`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use solana_vector_sdk::{signed, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-eip191");
// A placeholder until the program has its deployment key.
declare_id!("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/// Length of the identity: the Ethereum address.
pub const IDENTITY_LEN: usize = 20;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 65;

/// The signer of an Ethereum address, for everything in `solana-vector-sdk`. `sign`
/// signs the bytes it is given as a wallet's `personal_sign` does.
#[cfg(feature = "client")]
pub fn signer<'a>(
    address: &[u8; IDENTITY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, address, move |message| {
        Ok(sign(&signed(message))?.to_vec())
    })
}

/// The instruction, as the IDL has it: `solana_vector_sdk::execute` builds it.
#[allow(dead_code)]
#[cfg_attr(feature = "idl", derive(codama::CodamaInstructions))]
#[repr(u8)]
enum Instruction {
    /// Check that the account's key signed `message`. Vector's `Advance`, later
    /// in the transaction, checks that the message is that transaction.
    #[cfg_attr(
        feature = "idl",
        codama(account(name = "vector", docs = "The vector account, which stores the key")),
        codama(account(
            name = "message",
            docs = "The message, as an address: no account is there"
        ))
    )]
    Verify { signature: [u8; 65] } = 0,
}
const _: () = assert!(size_of::<Instruction>() == 1 + SIGNATURE_LEN);
