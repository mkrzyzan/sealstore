# WOTS+-Signed Payment Scheme

A short, high-level description of how every SealStore message is **signed and
verified** with a Winternitz one-time signature (WOTS+). For the full WOTS+
construction, parameters, and security analysis, see the **NIST FIPS 205**
standard (SLH-DSA / SPHINCS+), in which WOTS+ is the inner one-time signature
component. SealStore uses only `sha256`.

> **How signing and verification relate to one-time keys:** WOTS+ keys are
> *one-time* — a key is derived deterministically from the wallet seed and the
> key index, so reusing it to sign two different messages would let an attacker
> forge new signatures. Every send therefore uses a fresh key, and the account
> never signs twice with the same one.
>
> The one-time keys are packed into a **Merkle tree**; the account stores only
> the **tree root** `P` as its auth hash. Signing with a leaf proves two things
> at once: knowledge of that leaf's WOTS+ key, and membership of the leaf in the
> tree `P` (via a Merkle authentication path).

---

## The signing/verification pattern (every message)

All SealStore messages (`ClaimSeq`, `SignPaymentTx`, `RotateTreeTx`) follow the
same pattern. They differ only in *which region's key* signs them and *what
body* is committed — see [`claim-reveal-protocol.md`](claim-reveal-protocol.md).

**Signing** (wallet):

1. Derive the key index `k` for this send from the account's sequence, and the
   tree `t = k / TreeSize` it belongs to.
2. Compute the message digest `d = sha256(body)` — the body is the protobuf
   encoding of the message (for a payment, the body plus the rotation target).
3. `sig = WOTSSign(seed, k, d)` — reveal a point partway up each WOTS+ chain.
4. `auth_path = MerkleAuthPath(tree t, leaf k%TreeSize)` — the sibling hashes
   proving the leaf belongs to the tree.

**Verification** (chain):

1. `leaf_root = WOTSPublicKey(d, sig)` — rebuild each chain's public value from
   the signature to reconstruct the spent leaf's WOTS+ root. No separate public
   key is needed.
2. `assert MerkleVerify(P, leaf_root, leaf, TreeSize, auth_path)` — walk the
   auth path up to the stored root `P`.

The signature therefore both proves knowledge of the key and pins the exact
body it was made for (a miner cannot swap in a different body), and the auth
path pins the exact leaf. On success the account advances to a fresh key, so the
spent one-time key is burned.

---

## Post-quantum

Everything rests on `sha256` one-wayness. A quantum computer only halves hash
strength via Grover's algorithm; it does not break the scheme the way Shor's
algorithm breaks ECDSA.

---

## Key properties

| Property | How achieved |
|----------|--------------|
| Static receiving address | The address is the first tree root; it never changes and receiving needs no key |
| One-time signature | Each key is used for exactly one `seq`; the account advances and the spent key cannot sign again |
| Replacement-theft prevention | The signature covers the exact message body |
| Leaf membership | The Merkle auth path proves the leaf is committed to by the stored root `P` |
| Replay protection | `seq` advances per successful send; a rotated tree's auth paths can never verify again |
| Quantum resistance | Only `sha256` is used (NIST FIPS 205 WOTS+/SPHINCS+) |

---

## References

- **NIST FIPS 205 (SLH-DSA / SPHINCS+)**, *Stateless Hash-Based Digital
  Signature Standard*, published 2024-08-13. WOTS+ is the inner one-time
  signature component. https://doi.org/10.6028/NIST.FIPS.205
- **A. Hülsing, "W-OTS+ – Shorter Signatures for Hash-Based Signature
  Schemes"**, the paper introducing WOTS+ (keyed `F`, per-position masks).
  https://eprint.iacr.org/2017/965