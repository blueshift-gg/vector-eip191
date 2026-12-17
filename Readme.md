# EIP-191 for Vector

A [Vector](https://github.com/blueshift-gg/vector) account controlled by an Ethereum address. Any wallet with `personal_sign` can sign for it: the wallet needs to know nothing about Solana.

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3` |
| Identity | the 20-byte Ethereum address |
| Signature | 65 bytes, `(r, s, v)`, as wallets return it |
| The key signs | `personal_sign` of `"vector:" \|\| message` |
| Compute units | 26.8K, with the `Advance` |

## Use it

```rust
use vector_eip191::Eip191;
use vector_signer::{execute, Account, Options};

let account = Account::new(Eip191::new(eth_address));
let executed = execute(
    &mut [account.at(nonce, ()).sign_with(|message| Ok(wallet.personal_sign(message).to_vec()))],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

```ts
import { execute, vector } from "@blueshift-gg/vector";
import { eip191 } from "@blueshift-gg/vector-eip191";

const account = vector(eip191(ethAddress));
const { instructions } = await execute({
  signers: [{ ...account.at(nonce), sign: (message) => wallet.personalSign(message) }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

The wallet gets 39 bytes to `personal_sign`, and adds its own prefix and hash. It returns `r || s || v`.

`account.initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## How it verifies

It recovers the public key from the signature with the `sol_secp256k1_recover` syscall, and compares the end of its Keccak-256 with the address. `v` may be a recovery id, 0 to 3, or 27 more, as wallets return it.

It has no account of its own, so it refuses a `Verify` with any account after the digest.

## This repository

```text
program/    the verifier: one `verify` function on vector-interface
sdk/        vector-eip191: its address, lengths and key. The program takes its ID from here
sdk/ts/     @blueshift-gg/vector-eip191: the same key in TypeScript, checked against the Rust one by fixtures/sdk.json
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v3 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
