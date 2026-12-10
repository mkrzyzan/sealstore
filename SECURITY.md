# Security

Known properties, limitations, and open issues in the WOTS-signed payment
scheme. This supersedes the previous commit–reveal scheme, which was removed.

## Why the substitution attack does not land

A malicious miner who sees a broadcast `SignPaymentTx` cannot substitute their
own transaction:

1. **The signature binds the exact body and rotation target.** The WOTS
   signature is computed over `Hash(Encode(payment_body) || next_root)`. Any
   change to `from`, `seq`, `transfers`, `fee`, **or `next_root`** changes the
   signed digest, and SHA-256 preimage resistance means the attacker cannot
   produce a valid signature for a different message (they would need the
   account's WOTS secret for this key index).
2. **Verification needs no separate public key.** The chain reconstructs the
   per-chain public values from the signature and requires them to hash to the
   stored root `P`; a substituted body fails this check.

## Why the rotation target cannot be swapped

`next_root` is folded into the signed digest, so it is authenticated by the
signature just like the body. An attacker who sees a valid `SignPaymentTx`
cannot replace `next_root` with garbage and rebroadcast — that would change the
digest and the signature would no longer verify. Without this, an attacker could
trick the chain into rotating `P` to an unknown root and permanently lock the
account; the signed digest closes that hole.

## Why a spent key cannot be reused

Each key index signs exactly one transaction:

- The signature reveals only partial chain values (`c_{ChainLen-v}(sk)` under
  the WOTS+ keyed, masked chain).
- On success the account rotates `P := next_root` (the key at `seq+1`) and
  increments `seq`; the spent key index can never authorise again because the
  stored root has moved on.

## Forging by raising chunk values is blocked

Raising message chunk values so fewer hashes are needed to reach the public
value is the classic WOTS forgery. The base-16 **checksum** over the message
chunks makes this impossible: raising message values lowers the checksum, so at
least one chain would have to be advanced — which an attacker cannot do without
the secret. The checksum is included in `DefaultParams`.

## WOTS+ (keyed, masked chains)

This chain uses **WOTS+** (the inner one-time signature of NIST FIPS 205 /
SPHINCS+), not classic WOTS: each chain step is `F(K, r_i, x) =
sha256(K || (x XOR r_i))[:n]` with a public constant key `K`, per-position public
masks `r_i`, and an internal chain length `n = 24`. Randomising each step with a
mask makes it harder to amortise one-way-function preimages across many chain
positions and keys, closing the multi-target attacks that apply to a plain
iterated hash.

For the specification and the security argument behind the keyed, masked WOTS+
construction, see:

- **NIST FIPS 205 (2024)**, *Stateless Hash-Based Digital Signature Standard*
  (SLH-DSA, based on SPHINCS+, of which WOTS+ is the inner OTS):
  https://doi.org/10.6028/NIST.FIPS.205
- **A. Hülsing**, *WOTS+ – Shorter Signatures for Hash-Based Signature
  Schemes* (proof of strong unforgeability under chosen-message attacks in the
  standard model): https://eprint.iacr.org/2017/965

The internal chain length is smaller than the digest because the two need
different properties: the digest (`DigestLen = 32`) needs collision resistance
(birthday bound `2^128`), while the chain only needs one-wayness. Because WOTS+
steps are keyed and masked, a shorter chain does not weaken the scheme the way
an unkeyed iterated hash would. Parameters: `w=8`, `n=24`, `DigestLen=32`.

## Security level

The parameter set in `DefaultParams` is `w = 8`, `n = 24` bytes, 34 chains
(32 message chunks + 2 checksum), 256 leaves per tree. Its security:

| | Classical | Grover (quantum) |
|---|---|---|
| Hash-based one-time signature | 192-bit | 96-bit |
| Merkle tree root (`sha256`) | 256-bit collision | 128-bit collision |

The chain is genuinely hash-based — no curve math, nothing for Shor to attack —
and 96-bit post-quantum is a defensible prototyping level rather than a
production one. `n = 32` gives 256/128-bit at 4/3× the signature size (1,088 B).
Changing `n` changes every WOTS+ root, so every address and every stored `P`:
it is a hard fork, and `n = 16 -> 24` was taken as one while the chain had no
users.

## Open issue 1 — Root does not pin the account's current state

`P` is a commitment to the current key's per-chain public values but does not
itself encode `seq` or `balance`. Replay is prevented by the `seq` check and
rotation; this is the same trust model as before and is considered acceptable.

## Resolved — a claim that is never settled no longer bricks the account

A wallet that crashed between claim and settle used to leave the account
permanently unspendable: `processClaimSeq` refused a new claim while `Pending`
was set, and only a matching settle or rotation cleared it — no expiry, no
cancel, no override.

Reservations now carry `expiry_height`, set to `height + DefaultClaimTTL` (100
blocks) when the claim lands. After it passes, the sequence can be claimed
again and the stale reservation is replaced. Re-claiming is safe because a
claim signs only `(from, seq)`: the owner re-issues a byte-identical signature
and reveals nothing new, while a squatter still cannot settle without the
transaction-region key. The expiry is measured in consensus height, never in
wall-clock time, so every node agrees.

What remains open: there is no explicit `CancelClaim` transaction, so recovery
costs one extra claim transaction rather than an immediate cancel. That is a
usability gap, not a liveness one.

## How a wallet learns it won a sequence

Two wallets sharing a seed emit byte-identical claims, so winning is decided by
which copy the network saw first, and there are two independent guards:

1. **Mempool dedupe (per node).** CometBFT's mempool hashes each tx and returns
   `ErrTxInCache` ("tx already exists in cache") from `CheckTx` *before* the
   ABCI app is called. The cache is an LRU of `mempool.cache_size` (10,000 by
   default) with no TTL, so a duplicate is refused until it is evicted or the
   node restarts.
2. **Consensus (global).** When a duplicate does reach the app — a different
   node, a restart, or an evicted cache entry — `processClaimSeq` rejects it
   with "sequence already reserved", or "sequence out of order or replay" if the
   sequence has since been settled.

In both cases the client aborts before signing a settle, because
`claimAndSettle` returns on the claim's error. That is the property that
matters: **the loser never produces a settle signature**, and a settle
signature is the only thing that could leak a one-time key.

Two things this does *not* mean:

- **A cache hit is not proof of losing.** A client retrying its own claim gets
  the same `ErrTxInCache`. Treat the result as "abort", never as "I won".
- **Dedupe is per node.** Two wallets broadcasting to different nodes both pass
  their local `CheckTx`; only consensus stops the second. The app-level check is
  therefore required, not redundant.

### Residual risk: two live instances and the expiry window

The one way to get two *different* settles signed for the same sequence is an
account used by two live wallets where one goes quiet for longer than
`DefaultClaimTTL`. The stale wallet re-claims after expiry and settles; the
fresh wallet also claims and settles. Both bodies use transaction key
`128 + (seq % 128)`, one is applied and one rejected — but both signatures were
published, which is a one-time-key leak.

Mitigations, in order: keep exactly one live wallet per account; or bind the
settle to the claim height (`Pending{seq, claim_height}`) so a settle signed
against an older claim can never coexist with a newer one.

## Open issue — a claim carries no identity, so two instances can both think they won

The claim is deliberately unattributable: it signs `(from, seq)` and nothing
else, so two wallets sharing a seed emit byte-identical claims and neither can
leak the claim key. That property is what makes the scheme safe under races, and
it is also what makes the winner undecidable **from committed state**: only one
claim can be in a block, but both wallets observe the same code 0 for that
identical transaction, so both are entitled to believe the reservation is theirs.

Committed-state synchronisation does not help here. The information needed to
break the tie — which client claimed — was destroyed on purpose, so no amount of
re-reading the chain recovers it.

Consequences today: if an account is driven by two live wallets, both may sign a
settle with different bodies at transaction key `128 + (seq % 128)`. One settle
is applied, one is rejected, and both signatures are public: the key leaks.

### Proposed fix: per-instance claim keys

Derive the claim key from `(seq, instance)` rather than `seq` alone:

- wallet A signs with claim leaf `claimLeaf(seq, A)`, wallet B with
  `claimLeaf(seq, B)` — different one-time keys, so different signatures leak
  nothing
- `processClaimSeq` accepts one and records `Pending{seq, claim_leaf, expiry}`
- after the block commits, each wallet checks whether the stored
  `claim_leaf` equals the one it signed with; if not, it aborts without ever
  touching the transaction-region key
- the winner proceeds to settle

This makes the winner decidable from committed state alone, and it keeps the
one-signature-per-key invariant. It costs claim-region space (leaves shared among
instances instead of one per sequence) and is another hard fork.

### Why this cannot be fixed on-chain

Consensus only observes signatures that reach it. A settle signed by a second
instance and then rejected — or never broadcast — is invisible to every
validator, so no rule in `FinalizeBlock` can prevent it. Prevention therefore
has exactly two homes: the signer, or a signature scheme that tolerates reuse.

The signer side is implemented: `lockWallet` takes an exclusive `flock` on the
wallet, so a second process refuses to start, and `recordSettle` keeps a local
ledger of the digest signed per sequence, so a retry with a different body is
refused rather than signed. Both live in `cmd/sealstore-cli/` and are tested. It
is the same discipline XMSS and LMS require, for the same reason.

What this does not cover is a copy of the seed file on a second machine. That is
structural, not advisory: one account per device gives every key exactly one
holder, and costs a sentence of UX instead of a protocol redesign.

The alternative — replacing the settle with a stateless or few-time hash-based
signature — removes the hazard entirely, at roughly 10× the signature size, and
deletes the claim phase along with it.

## Accepted limitations

- **Master-seed compromise is out of scope** — `S` must be protected
  off-chain; anyone with the seed can derive every WOTS key and spend the
  account.
- **One-time signature; no re-keying within a seq.** A wallet that signs two
  different bodies with the same key index (e.g. a client bug) leaks enough
  partial chains that the key should be treated as compromised; the chain
  rejects the second `seq` anyway.
