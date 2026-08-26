# Security

Known properties, limitations, and open issues in the WOTS-signed payment
scheme. This supersedes the previous commit–reveal scheme, which was removed.

## Why the substitution attack does not land

A malicious miner who sees a broadcast `SignPaymentTx` cannot substitute their
own transaction:

1. **The signature binds the exact body.** The WOTS signature is computed over
   `Hash(Encode(payment_body))`. Any change to `from`, `seq`, `transfers`, or
   `fee` changes the signed digest, and SHA-256 preimage resistance means the
   attacker cannot produce a valid signature for a different body (they would
   need the account's WOTS secret for this key index).
2. **Verification needs no separate public key.** The chain reconstructs the
   per-chain public values from the signature and requires them to hash to the
   stored root `P`; a substituted body fails this check.

## Why a spent key cannot be reused

Each key index signs exactly one transaction:

- The signature reveals only partial chain values (`Hash^(ChainLen-v)(sk)`).
- On success the account rotates `P := next_root` (the key at `seq+1`) and
  increments `seq`; the spent key index can never authorise again because the
  stored root has moved on.

## Forging by raising chunk values is blocked

Classic WOTS forgery raises message chunk values so fewer hashes are needed to
reach the public value. The base-16 **checksum** over the message chunks makes
this impossible: raising message values lowers the checksum, so at least one
chain would have to be advanced — which an attacker cannot do without the
secret. The checksum is included in `DefaultParams`.

## Open issue 1 — Root does not pin the account's current state

`P` is a commitment to the current key's per-chain public values but does not
itself encode `seq` or `balance`. Replay is prevented by the `seq` check and
rotation; this is the same trust model as before and is considered acceptable.

## Accepted limitations

- **Master-seed compromise is out of scope** — `S` must be protected
  off-chain; anyone with the seed can derive every WOTS key and spend the
  account.
- **One-time signature; no re-keying within a seq.** A wallet that signs two
  different bodies with the same key index (e.g. a client bug) leaks enough
  partial chains that the key should be treated as compromised; the chain
  rejects the second `seq` anyway.
