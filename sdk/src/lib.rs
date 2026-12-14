//! The SDK of the EIP-191 verifier for Vector accounts.
//!
//! The identity is the Ethereum address. A signature is the 65-byte
//! `(r, s, v)` of a wallet's `personal_sign` over `"vector:" || digest`.
#![cfg_attr(not(feature = "client"), no_std)]

use solana_address::declare_id;
#[cfg(feature = "client")]
use vector_signer::{signed, SignError, VectorSigner};

#[cfg(feature = "idl")]
codama::codama_program!(name = "vector-eip191");
// A placeholder until the program has its deployment key.
declare_id!("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/// Length of the identity: the Ethereum address.
pub const IDENTITY_LEN: usize = 20;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 65;

/// The signer of an Ethereum address, for everything in `vector-signer`. `sign`
/// signs the bytes it is given as a wallet's `personal_sign` does.
#[cfg(feature = "client")]
pub fn signer<'a>(
    address: &[u8; IDENTITY_LEN],
    mut sign: impl FnMut(&[u8]) -> Result<[u8; SIGNATURE_LEN], SignError> + 'a,
) -> VectorSigner<'a> {
    VectorSigner::new(ID, address, SIGNATURE_LEN, move |digest| {
        Ok(sign(&signed(digest))?.to_vec())
    })
}

/// `Verify`, the program's one instruction, as the IDL has it:
/// `vector_signer::execute` builds it. Check that the account's key signed
/// `digest`. Vector's `Advance`, later in the transaction, checks that the
/// digest is that transaction. The data is the signature alone.
#[allow(dead_code)]
#[cfg_attr(
    feature = "idl",
    derive(codama::CodamaInstruction),
    codama(account(name = "vector", docs = "The vector account, which stores the key")),
    codama(account(
        name = "digest",
        docs = "The digest, as an address: no account is there"
    )),
    codama(account(name = "next", docs = "The vector account again: the key stays"))
)]
struct Verify {
    signature: [u8; 65],
}
const _: () = assert!(size_of::<Verify>() == SIGNATURE_LEN);
