# WOTS+-Signed Payment Scheme

A concise specification of the Winternitz one-time signature (WOTS+) based,
account-only protocol for authorising payments without ECDSA-style public-key
signatures. WOTS+ keys are packed into **Merkle trees**: the account's auth
hash is a tree root, and spending a leaf proves membership with a Merkle
authentication path.

---

## Overview

Each payment is a **single signed transaction**: the wallet hashes the payment
body and signs it with a WOTS+ one-time key derived deterministically from its
seed. The chain verifies the signature against the account's stored Merkle tree
root and, on success, advances to the next leaf — so the spent one-time key is
burned the moment it is used. When the payment leaves of a tree run low, the
account rotates to a fresh tree; a dedicated **emergency rotation** message
lets the wallet switch trees at any time if the current tree is compromised.

Unlike the hash-preimage commit–reveal scheme it replaces, no spend secret is
revealed and no two-phase flow is needed: the signature alone is sufficient
authorisation, and the body is bound by the signed hash (a miner cannot swap in
a different payment, because the signature covers it).

---

## WOTS+ Parameters

The scheme uses the **WOTS+** variant (the inner one-time signature of NIST
FIPS 205 / SPHINCS+): a keyed, masked hash chain rather than classic WOTS's
plain iterated hash. It is parameterised so signature size and chunking can be
tweaked:

| Parameter       | Default | Meaning                                      |
|-----------------|---------|----------------------------------------------|
| `DigestLen`     | 32 B    | signed message digest length (sha256) — needs collision resistance |
| `HashLen`       | 16 B    | WOTS+ internal chain output length `n` — needs only one-wayness |
| `ChunkBits`     | 8       | bits per message chunk (`w` in the literature) |
| `TreeSize`      | 256     | WOTS+ roots packed into one Merkle tree      |
| `TreeThreshold` | 204     | payment slots per tree (80%); the rest is the emergency reserve |

The digest and the internal chain length are **independent**. The digest stays
32 bytes because a signature must resist collision attacks (birthday bound
`2^(DigestLen/2)`); the internal chain can be half that because WOTS+ only
needs a one-way function, and the per-step masks already harden it against
multi-target attacks. Halving `HashLen` halves the signature size without
weakening collision security.

Derived values (defaults in parentheses):

```
Base       = 1 << ChunkBits            (256)
ChainLen   = Base - 1                  (255)   // hashes per chain, max chunk value
m          = DigestLen*8 / ChunkBits   (32)    // message chunks
L2         = ceil(log_Base(m*ChainLen)) (2)    // checksum chunks
numChains  = m + L2                    (34)
SigLen     = numChains * HashLen       (544 B)
```

A larger `ChunkBits` yields a smaller signature (fewer, wider chunks) but longer
chains — verification walks `~m * Base/2 ≈ 4k` hashes on average with `w=8`
versus ~500 with `w=4`. `DefaultParams` picks the smaller-signature `w=8`.

The `L2`-chunk **checksum** (base-`Base` encoding of `sum(ChainLen - value)`
over the message chunks) is mandatory: without it an attacker could take a
valid signature and forge one for a different body by raising chunk values. It
is included by `DefaultParams`.

## Wallet Secrets (never on-chain)

| Secret | Description |
|--------|-------------|
| `S` | Master seed, kept secret forever (the only thing the wallet stores) |
| `sk_{k,j}` | `j`-th chain secret for the `k`-th key: `Hash("sealstore-wots+-v2" \|\| S \|\| uvarint(k) \|\| uvarint(j))[:HashLen]` |

Every WOTS+ key pair is derived deterministically from `S` and the key index
`k`, so the wallet needs no on-disk secret state beyond the seed and can re-derive
the `k`-th key at any time.

### WOTS+ chain

Each chain is built with a **keyed, masked** one-way step (matching the WOTS+
construction used inside SPHINCS+):

```
c_0(x) = x
c_i(x) = F( K, r_i, c_{i-1}(x) )          i = 1..ChainLen
       = sha256( K || ( c_{i-1}(x) XOR r_i ) )[:HashLen]
```

- `K` — public constant keying `F`: `sha256("sealstore-wots+-key-v1")[:HashLen]`.
  Like SPHINCS+ (which keys `F` with a public seed), it is shared and not secret.
- `r_i` — public per-position random mask:
  `sha256("sealstore-wots+-mask-v1" \|\| uvarint(i))[:HashLen]`, identical for
  every key.

Every chain value — secrets, masks, keys and each step's output — is `HashLen`
bytes (truncated from sha256), while the signed digest stays `DigestLen` bytes.

Each chain starts from its secret `sk_j` and is revealed up to a position:
signing reveals `c_{ChainLen-v}(sk_j)` for a chunk value `v`; verification
resumes with the **same** mask positions (`r_{ChainLen-v+1}..r_{ChainLen}`),
which is why the chain is indexed by absolute position rather than "hash `v`
more times". Because `F` is keyed and each step is masked, WOTS+ resists the
multi-target forgery attacks that weaken classic WOTS.

## Merkle Tree of WOTS+ Roots

The account's auth hash is the root of a **Merkle tree** over `TreeSize` WOTS+
roots derived from one seed:

```
leaf_j      = WOTSRoot(S, tree*TreeSize + j)          j = 0..TreeSize-1
tree root   = MerkleRoot(leaf_0, ..., leaf_{TreeSize-1})
```

The Merkle tree is a balanced binary tree (TreeSize is a power of two, so the
default tree has height 8). Hashing is domain-separated to prevent
second-preimage attacks:

```
leaf hash     = sha256("sealstore-merkle-v1" || 0x00 || leaf)
internal hash = sha256("sealstore-merkle-v1" || 0x01 || left || right)
```

A **Merkle authentication path** for leaf `j` is the set of sibling hashes from
leaf `j` up to the root; combined with the leaf value it recomputes the root,
proving the leaf belongs to the tree without revealing any other leaf.

The `TreeSize` leaves are split into two ranges:

- **Payment slots** `[0, TreeThreshold)` — used by `SignPaymentTx`.
- **Emergency reserve** `[TreeThreshold, TreeSize)` — used only by
  `RotateTreeTx`. Payments never touch them, so a reserve leaf is always
  unused without the chain tracking a spent-leaf bitmap.

## Account State

Each account has a stable, static identifier `A` — the **Merkle root of the
first WOTS+ tree** derived from the owner's seed: `A = WOTSTreeRoot(S, 0)` —
64 hex chars. Accounts are created lazily at the **first credit**: the account
is keyed by `A` itself and its auth hash is seeded from the address, `P = A`.
Only the wallet whose seed derives that tree can spend, so the address is
self-authenticating.

```
AccountState {
  balance : uint64
  seq     : uint64   // monotonically increasing; anti-replay and ordering
  P       : bytes32  // current WOTS+ tree root
}
```

The tree and the leaf are **derived** from the single counter `seq`:

```
tree = seq / TreeThreshold
leaf = seq % TreeThreshold
```

so the chain stores no separate tree index. The invariant: at any moment `P =
WOTSTreeRoot(S, tree)` and the next spend uses leaf `leaf` of that tree. A
payment advances `seq` by one (leaf within the tree); at the threshold the
payment also rotates `P` to the next tree; an emergency rotation jumps `seq` to
the start of the next tree.

## Receiving Funds (offline-compatible)

Accounts come into existence in two ways, both without any action by the payee:

1. **Genesis pre-credit** — accounts listed in the chain's genesis `app_state`
   are created at `InitChain` (see below).
2. **First payment** — a payment's transfer leg credits `A`; if the account
   does not exist yet it is created on the spot, keyed by `A` with `P = A`.

No WOTS+ key is required to receive; `A` is static and never changes, and later
credits only add balance. Payee addresses must be valid addresses (64 lowercase
hex chars) — the chain never invents a hash, since funds sent to an address
whose seed nobody knows would be locked forever.

## Genesis Pre-credit

The cometbft `genesis.json` `app_state` carries pre-credited accounts, applied
once at chain start (useful for spinning up test networks):

```json
"app_state": {
  "accounts": [
    {"address": "<64 hex chars>", "balance": 1000000}
  ]
}
```

Each account is created keyed by its address with `P` seeded from the address
itself — spendable by exactly the wallet whose first WOTS+ tree root is that
address. Malformed entries (bad address, malformed JSON) fail `InitChain`.

---

## Signing a Payment

```
SignPaymentTx {
  payment_body    : PaymentBody   // { from: A, seq, transfers, fee }
  sig             : bytes[]       // WOTS+ signature over the signed digest (below)
  auth_path       : bytes[][]     // Merkle auth path for leaf seq%TreeThreshold
  next_tree_root  : bytes32       // present only at the rotation threshold
}
```

**Signing** (wallet, tree `t = acct.seq / TreeThreshold`, leaf `l =
acct.seq % TreeThreshold`, key index `k = t*TreeSize + l`):

```
digest = Hash(Encode(payment_body) || next_tree_root)  // binds body AND rotation target
sig    = WOTSSign(S, k, digest)
path   = MerkleAuthPath(leaves of tree t, l)
next   = WOTSTreeRoot(S, t+1)   // only when l == TreeThreshold-1
```

`WOTSSign` splits the digest into `n` `ChunkBits`-wide chunks plus `L2` checksum
chunks; for each chunk value `v` it reveals `c_{ChainLen-v}(sk_j)` — a point
partway up the WOTS+ chain that still reaches the public value under `F` and the
corresponding masks.

The signed digest includes `next_tree_root`, so the rotation target is
authenticated by the signature. This prevents an attacker from taking a valid
signed payment and substituting a different `next_tree_root` (e.g. garbage that
would lock the account forever): any change to the body **or** to
`next_tree_root` invalidates the signature.

**Verification** (chain, against stored `P = WOTSTreeRoot(S, tree)`):

```
digest = Hash(Encode(payment_body) || next_tree_root)
leaf_root = WOTSPublicKey(digest, sig)          // reconstruct the spent leaf's root
assert MerkleVerify(P, leaf_root, leaf, TreeSize, auth_path)
```

`WOTSPublicKey` needs no separate public key: it re-derives the chunk values
from `digest`, walks each revealed chain value up `v` more hashes to reconstruct
the per-chain public values, and re-hashes them all to the leaf's WOTS+ root.
`MerkleVerify` then walks the auth path up to the stored tree root `P`. So the
signature both proves knowledge of the key *and* pins the exact body and
rotation target it was made for, and the auth path pins the exact leaf.

---

## Processing a SignPaymentTx

**Consensus validation pseudocode:**

```
validate_sign(tx, acct):
  assert tx.payment_body.from == acct.id
  for (to, amount) in transfers: assert valid_address(to)

  // Replay protection
  assert tx.payment_body.seq == acct.seq + 1

  // Rotation rule: at the last payment slot the tx must carry a fresh tree
  // root; below it next_tree_root must be absent
  leaf = acct.seq % TreeThreshold
  if leaf == TreeThreshold-1:
      assert len(tx.next_tree_root) == 32
  else:
      assert len(tx.next_tree_root) == 0

  // Authorisation: WOTS+ signature reconstructs the leaf root, whose Merkle
  // auth path must lead to the stored tree root
  leaf_root = WOTSPublicKey(Hash(Encode(tx.payment_body) || tx.next_tree_root), tx.sig)
  assert MerkleVerify(acct.P, leaf_root, leaf, TreeSize, tx.auth_path)

  // Balance check
  total_cost = sum(amounts) + tx.payment_body.fee
  assert acct.balance >= total_cost

  // Apply transfers
  acct.balance -= total_cost
  for (to, amount) in transfers:
      Accounts[to].balance += amount   // creates payee if absent (P = its address)

  // Advance the leaf; rotate to a fresh tree at the threshold — the spent
  // one-time key is burned either way
  if leaf == TreeThreshold-1:
      acct.P = tx.next_tree_root
  acct.seq += 1
```

---

## Emergency Tree Rotation

`RotateTreeTx` is the **emergency switch** for a compromised tree. It moves no
funds: it only rotates the account to a fresh WOTS+ tree. It is signed by any
**unused reserve leaf** of the current tree — leaves `[TreeThreshold, TreeSize)`
that payments never touch — so an attacker who has learned some spent payment
leaves (e.g. from observing signatures) still cannot forge a rotation.

```
RotateTreeTx {
  body      : RotateTreeBody  // { from: A, leaf, next_tree_root }
  sig       : bytes[]         // WOTS+ signature over the body
  auth_path : bytes[][]       // Merkle auth path for the reserve leaf
}
```

**Signing** (wallet, tree `t = acct.seq / TreeThreshold`):

```
leaf = random in [TreeThreshold, TreeSize)     // a reserve leaf, never a payment slot
digest = Hash(Encode(rotate_body))             // binds from, leaf AND rotation target
sig    = WOTSSign(S, t*TreeSize + leaf, digest)
path   = MerkleAuthPath(leaves of tree t, leaf)
next   = WOTSTreeRoot(S, t+1)
```

**Verification** (chain):

```
assert valid_address(body.from)
assert TreeThreshold <= body.leaf < TreeSize   // reserve leaf, hence unused
assert len(body.next_tree_root) == 32
leaf_root = WOTSPublicKey(Hash(Encode(body)), sig)
assert MerkleVerify(acct.P, leaf_root, body.leaf, TreeSize, auth_path)

// Rotate: P becomes the new root, seq jumps to the start of the next tree
acct.P   = body.next_tree_root
acct.seq = (acct.seq / TreeThreshold + 1) * TreeThreshold
```

The rotation is **replay-safe without extra state**: once applied, `P` has
changed, so the old auth path (which leads to the old root) can never verify
again. Because reserve leaves are never used by payments, the chain does not
need a spent-leaf bitmap to reject a reused reserve leaf — after a rotation the
whole old tree is gone.

---

## Key Properties

| Property | How achieved |
|----------|--------------|
| Static receiving address | `A` never changes; receiving requires no key |
| No master secret reveal | Only partial chain values (`Hash^(ChainLen-v)(sk)`) are ever revealed; `S` stays off-chain |
| One-time signature | Each leaf is used for exactly one `seq`; the account advances and the spent key cannot sign again |
| Replacement-theft prevention | The signature covers `Hash(Encode(payment_body) \|\| next_tree_root)`; a substituted body or rotation target fails verification |
| Rotation-target authentication | `next_tree_root` is inside the signed digest, so an attacker cannot swap in a garbage root to lock the account |
| Leaf membership | The Merkle auth path proves the spent leaf is committed to by the stored tree root |
| Replay protection | `seq` increments per successful spend; a rotated tree's auth paths can never verify again |
| Emergency rotation | A reserve leaf (never used by payments) can rotate the account to a fresh tree at any time |
| Quantum resistance | Only `sha256` is used — a quantum computer halves hash strength (Grover) rather than breaking it |

---

## Sequence Diagram

```mermaid
sequenceDiagram
    participant Bob
    participant Chain

    Note over Bob: tree = seq/T, leaf = seq%T<br/>digest = Hash(Encode(body) ‖ next_tree_root)<br/>sig = WOTSSign(S, tree*N + leaf, digest)<br/>path = MerkleAuthPath(tree, leaf)

    Bob->>Chain: SignPaymentTx(body, sig, auth_path, next_tree_root?)
    Chain->>Chain: leaf_root = WOTSPublicKey(digest, sig)<br/>MerkleVerify(P, leaf_root, leaf, N, auth_path)<br/>Verify seq == acct.seq+1<br/>Apply transfers
    Chain->>Chain: Advance seq (rotate P at threshold)

    Note over Bob: Compromise detected — pick a random reserve leaf R<br/>digest = Hash(Encode(rotate_body))<br/>sig = WOTSSign(S, tree*N + R, digest)

    Bob->>Chain: RotateTreeTx(body, sig, auth_path)
    Chain->>Chain: Verify reserve leaf R<br/>MerkleVerify(P, leaf_root, R, N, auth_path)
    Chain->>Chain: P := next_tree_root, seq := (seq/T + 1)*T
    Note over Chain: Old tree discarded —<br/>its auth paths can never verify again
```

---

## Threat Model Summary

- **Signature forgery (raising chunk values):** Prevented by the checksum —
  raising message values lowers the checksum, so no chain can be advanced.
- **Replay attack:** Prevented — `seq` is single-use and the leaf advances on
  success; a rotated tree's auth paths can never verify again.
- **Replacement theft:** Prevented — the signature binds the exact payment body.
- **Rotation-target substitution:** Prevented — `next_tree_root` is part of the
  signed digest, so an attacker cannot replace it with garbage to lock the account.
- **Leaf forgery:** Prevented — the auth path must lead to the stored tree root,
  and the signature reconstructs exactly the claimed leaf's root.
- **Partial compromise (some spent leaf secrets leaked):** Mitigated by
  `RotateTreeTx` — the wallet races to rotate to a fresh tree; the attacker
  cannot forge a rotation without an unused reserve leaf's secret.
- **Front-running (copy exact SignPaymentTx):** Harmless — copying the
  transaction verbatim produces the same outcome for Bob.
- **Master seed compromise:** Not mitigated by this protocol; `S` must be
  protected off-chain.
- **Spent-key reuse:** Prevented — each leaf is single-use and the chain refuses
  to advance twice on the same `seq`.