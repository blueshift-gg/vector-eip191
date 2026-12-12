//! EIP-191 (Ethereum `personal_sign`): what every verifier has to support,
//! every recovery byte `v`, and signatures over another envelope.

use k256::ecdsa::{signature::hazmat::PrehashSigner, Signature, SigningKey as Secp256k1SigningKey};
use mollusk_svm::{result::Check, Mollusk};
use sha3::{Digest, Keccak256};
use solana_account::Account;
use solana_address::Address;
use solana_instruction::Instruction;
use solana_program_error::ProgramError;
use solana_vector_eip191_sdk::{signer, ID as EIP191};
use solana_vector_sdk::{
    advance_message, create_advance_instructions, create_close_instruction,
    create_passthrough_instruction, find_vector_pda, signed, AdvanceSigner, PassthroughSigner,
};
use solana_vector_testing::{
    account_len, build_vector_account, load_vector, process_transaction, sign_advance_instructions,
    Key, NONCE,
};

const REJECTED: Option<ProgramError> = Some(ProgramError::MissingRequiredSignature);

/// Vector and this verifier, as built.
fn mollusk() -> Mollusk {
    let mut mollusk = Mollusk::new(&EIP191, "../target/deploy/vector_eip191");
    load_vector(&mut mollusk);
    mollusk
}

/// The private key `k`, for a small `k`.
fn small(k: u8) -> Secp256k1SigningKey {
    let mut private = [0u8; 32];
    private[31] = k;
    Secp256k1SigningKey::from_bytes(&private.into()).unwrap()
}

/// The identity of an EIP-191 key, its Ethereum address: the end of the
/// Keccak-256 of its point, `x || y`.
fn eip191_eth_address(signing_key: &Secp256k1SigningKey) -> [u8; 20] {
    let uncompressed = signing_key.verifying_key().to_encoded_point(false);
    // Without the leading `0x04`.
    let hash = Keccak256::digest(&uncompressed.as_bytes()[1..]);
    hash[12..].try_into().expect("20 bytes")
}

/// What a wallet's `personal_sign` of `bytes` signs.
fn personal_sign_hash(bytes: &[u8]) -> [u8; 32] {
    Keccak256::new()
        .chain_update(format!("\x19Ethereum Signed Message:\n{}", bytes.len()))
        .chain_update(bytes)
        .finalize()
        .into()
}

fn eip191_envelope_hash(message: &[u8; 32]) -> [u8; 32] {
    personal_sign_hash(&signed(message))
}

/// `r || s || v`, with `v` the recovery id.
fn personal_sign(signing_key: &Secp256k1SigningKey, bytes: &[u8]) -> [u8; 65] {
    let (rs, recid) = signing_key
        .sign_prehash(&personal_sign_hash(bytes))
        .expect("secp256k1 signing failed");
    let mut signature = [0u8; 65];
    signature[..64].copy_from_slice(&rs.to_bytes());
    signature[64] = recid.to_byte();
    signature
}

/// The scenarios every scheme shares, with the key 1.
fn with_key(run: impl FnOnce(Key)) {
    let key = small(1);
    run(Key {
        name: "eip191",
        signer: signer(&eip191_eth_address(&key), |bytes| {
            Ok(personal_sign(&key, bytes))
        }),
        mollusk,
    });
}

#[test]
fn initialize() {
    with_key(|key| key.initialize());
}

#[test]
fn advance_empty() {
    with_key(|key| key.advance_empty());
}

#[test]
fn advance_round_trips_spl_mint_authority() {
    with_key(|key| key.round_trip_spl());
}

#[test]
fn close_via_advance() {
    with_key(|key| key.close_via_advance());
}

#[test]
fn withdraw_via_advance() {
    with_key(|key| key.withdraw_via_advance());
}

/// `[verify, advance]`, the accounts, and the message.
type SignedAdvance = (Vec<Instruction>, Vec<(Address, Account)>, [u8; 32]);

/// An EIP-191 account and an advance signed for it by `key`. Its `v` is the
/// last byte of the `Verify`'s data.
fn signed_advance(key: &Secp256k1SigningKey) -> SignedAdvance {
    let identity = eip191_eth_address(key);
    let (vector, _) = find_vector_pda(&EIP191, &identity);
    let lamports = mollusk()
        .sysvars
        .rent
        .minimum_balance(account_len(&identity));
    let accounts = vec![(
        vector,
        build_vector_account(NONCE, &EIP191, &identity, lamports, &identity),
    )];
    let message = advance_message(
        &[(AdvanceSigner::new(&EIP191, &identity), NONCE)],
        &[],
        &[],
        None,
        None,
    );
    let (signature, recovery): (Signature, _) =
        key.sign_prehash(&eip191_envelope_hash(&message)).unwrap();
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte();
    (
        create_advance_instructions(
            &message,
            &[(AdvanceSigner::new(&EIP191, &identity), &bytes)],
            None,
        ),
        accounts,
        message,
    )
}

fn run_with_v(
    ixs: &[Instruction],
    accounts: &[(Address, Account)],
    v: u8,
    expected: Option<ProgramError>,
) {
    let mut ixs = ixs.to_vec();
    *ixs[0].data.last_mut().unwrap() = v;
    let check = match expected {
        None => Check::success(),
        Some(error) => Check::err(error),
    };
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        accounts,
        &[check],
    );
}

#[test]
fn takes_only_the_recovery_ids_v() {
    for k in [3u8, 4, 5, 6] {
        let (ix, accounts, _) = signed_advance(&small(k));
        let recovery = *ix[0].data.last().unwrap();
        assert!(recovery <= 1);
        let wrong = 1 - recovery;

        // The right id as 0 or 1, and as 27 or 28.
        for v in [recovery, recovery + 27] {
            run_with_v(&ix, &accounts, v, None);
        }
        // The other id recovers another key, and 2 and 3 no key or another.
        for v in [wrong, wrong + 27, 2, 3, 29, 30] {
            run_with_v(&ix, &accounts, v, REJECTED);
        }
        // Not recovery ids: no other byte is taken for one.
        for v in [4, 26, 31, recovery + 54, 255] {
            run_with_v(
                &ix,
                &accounts,
                v,
                Some(ProgramError::InvalidInstructionData),
            );
        }
    }
}

#[test]
fn refuses_a_personal_sign_of_another_length() {
    let key = small(3);
    let (ix, accounts, message) = signed_advance(&key);
    let keccak = |length: &str, message: &[u8]| -> [u8; 32] {
        Keccak256::new()
            .chain_update(format!("\x19Ethereum Signed Message:\n{length}"))
            .chain_update(message)
            .finalize()
            .into()
    };
    // The 32 bytes of the message alone, and the 39 bytes under another
    // length, are the messages a careless wallet flow would sign.
    let other = [
        keccak("32", &message),
        keccak("32", &signed(&message)),
        keccak("39", &message),
        keccak("7", b"vector:"),
    ];
    // The control: the envelope the program means.
    assert_eq!(
        keccak("39", &signed(&message)),
        eip191_envelope_hash(&message)
    );
    for hash in other {
        for v in [0u8, 1] {
            let (signature, _): (Signature, _) = key.sign_prehash(&hash).unwrap();
            let mut ix = ix.clone();
            let end = ix[0].data.len();
            ix[0].data[end - 65..end - 1].copy_from_slice(&signature.to_bytes());
            run_with_v(&ix, &accounts, v, REJECTED);
        }
    }
}

#[test]
fn a_wallets_v_closes_an_account() {
    let key = Secp256k1SigningKey::from_bytes(&[3u8; 32].into()).unwrap();
    let address = eip191_eth_address(&key);
    let (vector, _) = find_vector_pda(&EIP191, &address);
    let account = build_vector_account(NONCE, &EIP191, &address, 10_000_000_000, &address);
    let receiver = Address::new_unique();
    let post = create_passthrough_instruction(
        &[PassthroughSigner::vector(&EIP191, &address)],
        &[create_close_instruction(
            &find_vector_pda(&EIP191, &address).0,
            &receiver,
        )],
    );
    let advance = sign_advance_instructions(
        AdvanceSigner::new(&EIP191, &address),
        &NONCE,
        |message| personal_sign(&key, &signed(message)),
        &[],
        std::slice::from_ref(&post),
        None,
        None,
    );
    let accounts = vec![
        (vector, account),
        (receiver, Account::new(1_000_000, 0, &Address::default())),
    ];
    // Past the slot the account was created in.
    let mut later = mollusk();
    later.warp_to_slot(1);
    for add in [0, 27] {
        let [mut verify, advance] = advance.clone().try_into().unwrap();
        // `v` ends the signature, which ends the `Verify`.
        *verify.data.last_mut().unwrap() += add;
        process_transaction(
            &later,
            &[&verify, &advance, &post],
            &accounts,
            &[Check::success()],
        );
    }
}

/// The key never changes. A `Verify` that carries a next key, validly
/// signed, is refused by the verifier: the account keeps the key its address
/// was derived from.
#[test]
fn a_next_key_is_refused() {
    let key = small(3);
    let identity = eip191_eth_address(&key);
    let next_key = eip191_eth_address(&small(4));
    let (_, accounts, _) = signed_advance(&key);
    let message = advance_message(
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&EIP191, &identity)
            },
            NONCE,
        )],
        &[],
        &[],
        None,
        None,
    );
    let (signature, recovery): (Signature, _) =
        key.sign_prehash(&eip191_envelope_hash(&message)).unwrap();
    let mut bytes = [0u8; 65];
    bytes[..64].copy_from_slice(&signature.to_bytes());
    bytes[64] = recovery.to_byte();
    let ixs = create_advance_instructions(
        &message,
        &[(
            AdvanceSigner {
                next_key: &next_key,
                ..AdvanceSigner::new(&EIP191, &identity)
            },
            &bytes,
        )],
        None,
    );
    process_transaction(
        &mollusk(),
        &ixs.iter().collect::<Vec<_>>(),
        &accounts,
        &[Check::err(ProgramError::InvalidInstructionData)],
    );
}
