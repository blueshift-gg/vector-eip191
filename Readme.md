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
| Compute units | 26.6K, with the `Advance` |

## Use it

```ts
import { EIP191, signMessageEip191 } from "@blueshift-gg/vector/eip191";

const advance = signAdvanceInstructions(
  { verifier: EIP191, identity: ethAddress, nonce },
  (message) => signMessageEip191(key, message),
  [],
  [passthrough]
);
```

With a browser wallet, compute the message with `advanceMessage`, ask the wallet for `personal_sign` of `signed(message)`, and build the transaction with `createAdvanceInstructions`.

In Rust, `solana_vector_eip191_sdk` holds the verifier's address and lengths. Sign with any secp256k1 library, over:

```text
keccak256("\x19Ethereum Signed Message:\n39" || "vector:" || message)
```

`passthrough` is what the account does. Creating an account, and everything else that is the same for every verifier, is in the [Vector Readme](https://github.com/blueshift-gg/vector#use-it).

## How it verifies

It recovers the public key from the signature with the `sol_secp256k1_recover` syscall, and compares the end of its Keccak-256 with the address. `v` may be a recovery id, 0 to 3, or 27 more, as wallets return it.

It refuses a next key: an Ethereum account keeps its address.

## This repository

```text
program/    the verifier: one `verify` function on solana-vector-verifier
sdk/        solana-vector-eip191-sdk: its address and lengths, which the program uses too
```

```sh
cargo build-sbf --arch v0 --manifest-path program/Cargo.toml
cargo test --workspace
```

The tests run this program with Vector's, through Vector's [test harness](https://github.com/blueshift-gg/vector/tree/master/crates/testing).

## License

[MIT](LICENSE)
