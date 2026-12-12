# EIP-191 for Vector

[![mainnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-eip191/badges/mainnet.json)](https://github.com/blueshift-gg/vector-eip191/actions/workflows/badges.yml)
[![devnet](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-eip191/badges/devnet.json)](https://github.com/blueshift-gg/vector-eip191/actions/workflows/badges.yml)
[![audit](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-eip191/badges/audit.json)](https://github.com/blueshift-gg/vector-eip191/actions/workflows/badges.yml)
[![formal verification](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/blueshift-gg/vector-eip191/badges/formal-verification.json)](https://github.com/blueshift-gg/vector-eip191/actions/workflows/badges.yml)

A [Vector](https://github.com/blueshift-gg/vector) account controlled by an Ethereum address. Any wallet with `personal_sign` can sign for it: the wallet needs to know nothing about Solana.

> [!WARNING]
> Unaudited, and not deployed. The program ID is a placeholder.

| | |
|---|---|
| Program ID | `2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3` |
| Identity | the 20-byte Ethereum address |
| Signature | 65 bytes, `(r, s, v)`, as wallets return it |
| The key signs | `personal_sign` of `"vector:" \|\| message` |
| Compute units | 26.5K, with the `Advance` |

## Use it

```ts
import { execute } from "@blueshift-gg/vector";
import { eip191Signer } from "@blueshift-gg/vector/eip191";

const signer = eip191Signer(ethAddress, (bytes) => wallet.personalSign(bytes));
const { instructions } = await execute({
  signers: [{ signer, nonce }],
  feePayer,
  instructions: actions,
  validUntil: slot + 150,
});
```

```rust
use solana_vector_sdk::{execute, Options};

let mut signer = solana_vector_eip191_sdk::signer(&eth_address, |bytes| Ok(wallet.personal_sign(bytes)));
let executed = execute(
    &mut [signer.at(nonce)],
    &fee_payer,
    &instructions,
    &Options { valid_until: Some(slot + 150), ..Options::default() },
)?;
```

The wallet gets 39 bytes to `personal_sign`, and adds its own prefix and hash. It returns `r || s || v`.

`initialize` creates the account, and everything else that is the same for every verifier is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## How it verifies

It recovers the public key from the signature with the `sol_secp256k1_recover` syscall, and compares the end of its Keccak-256 with the address. `v` may be a recovery id, 0 to 3, or 27 more, as wallets return it.

It refuses a next key: an Ethereum account keeps its address.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-eip191-sdk: its address, lengths and signer. The program takes its ID from here
idl.json    the IDL, read from the SDK by Codama
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace

# The exact bytes that are deployed, in Docker.
solana-verify build --library-name vector_eip191
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
