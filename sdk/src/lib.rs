//! The EIP-191 verifier for Vector accounts: its address and its lengths.
//!
//! The identity is the Ethereum address. A signature is the 65-byte
//! `(r, s, v)` of a wallet's `personal_sign` over `"vector:" || message`.
#![no_std]

use solana_address::declare_id;

// A placeholder until the program has its deployment key.
declare_id!("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/// Length of the identity: the Ethereum address.
pub const IDENTITY_LEN: usize = 20;

/// Length of a signature.
pub const SIGNATURE_LEN: usize = 65;
