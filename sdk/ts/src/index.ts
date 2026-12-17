import { PublicKey } from "@solana/web3.js";

import { verifierKey, type Key } from "@blueshift-gg/vector";

/** A copy of `bytes`, which came from the caller, if there are `length` of them. */
function exactly(length: number, bytes: Uint8Array, what: string): Uint8Array {
  if (bytes.length !== length) throw new Error(`${what} is ${length} bytes, got ${bytes.length}`);
  return Uint8Array.from(bytes);
}

/** Length of an EIP-191 signature: r, s, and the recovery id. */
export const EIP191_SIGNATURE_LEN = 65;

/** The EIP-191 verifier: Ethereum wallets. */
export const EIP191 = new PublicKey("2qdiekznRVFMRWSYFkSsc3uB66fPg4z8jbvj9ScTVXg3");

/**
 * A 20-byte Ethereum address. Its signature is a wallet's `personal_sign` of
 * the message: `r || s || v`, 65 bytes.
 */
export function eip191(address: Uint8Array): Key {
  return verifierKey({
    verifier: EIP191,
    signatureLength: EIP191_SIGNATURE_LEN,
    identity: exactly(20, address, "An Ethereum address"),
  });
}
