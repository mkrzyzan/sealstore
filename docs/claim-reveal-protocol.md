> **Status (v0.1.1): the commitment is gone.** The claim now signs
> `(from, seq)` only, so two concurrent claims are byte-identical and cannot leak
> the claim key. Wherever this document says `commitment`, read *none*: the
> settle's own WOTS+ signature is the authorisation, and the claim is a pure
> reservation (`Pending{seq}`). Section numbers and the sequence diagram below
> describe the superseded design; the reasoning about key regions, rotation and
> replay still holds.

# Message Classes and the Claim-Reveal Protocol

This document describes how SealStore prevents the one failure mode a WOTS+
payment chain must avoid at all costs: **two distinct messages ever being signed
with the same one-time key**. It introduces a separation of messages into two
classes (critical and relaxed) and the **claim-reveal** two-phase protocol that
exploits it. All cryptographic primitives are post-quantum — only `sha256`.

---

## Motivation: the one-time-key collision attack

WOTS+ keys are *one-time*: a key at global index `k` is derived
deterministically from the wallet seed, so anyone who obtains **two different
signatures made by the same key** can, by the core WOTS+ property, forge a new
signature under that key. The chain's stored auth hash `P` is a Merkle root; a
forged signature whose reconstructed leaf still leads to `P` is accepted.

The dangerous scenario:

1. Two clients (or two concurrent sends from one wallet) both hold the same
   seed. Both read the account at `seq = N`.
2. Both derive the *same* WOTS+ key (leaf `N`) and sign **different** messages.
3. If an attacker captures both signatures in transit, they now hold two
   signatures under one one-time key and can forge a new WOTS+ signature —
   e.g. a spend to their own address at `seq = N+1`.

The chain's `seq == state.Seq` check does **not** stop this: the forged
transaction *is* the next sequence. The on-chain sequence is a **settlement**
ledger, not a **signing** guard.

The fix is not to make signing stateful or stateless — it is to make the chain
**grant** each sequence to exactly one client **before** anyone signs with that
sequence's key, and to separate the messages whose key reuse is catastrophic
from those where it is merely inconvenient.

---

## Two message classes

Every message in SealStore carries a WOTS+ signature and a Merkle auth path to
the account's tree root `P`. What differs is **what a forged signature is worth
to an attacker**:

| Class      | Message types          | On-chain effect if forged | Consequence of key reuse |
|------------|------------------------|---------------------------|--------------------------|
| **critical** | `SignPaymentTx`, `RotateTreeTx` | moves funds / rotates the tree | catastrophic — must never happen |
| **relaxed** | `ClaimSeq`              | reserves a sequence, moves no funds | harmless — the owner just claims the next sequence |

### Critical messages (`SignPaymentTx`, `RotateTreeTx`)

These change the account's balance or its authentication tree. A forged one is
a direct theft. Therefore **their one-time keys must never be reused across two
different messages.** The protocol guarantees this (see below): the key is
derived from a sequence the chain has already granted to exactly one client.

### Relaxed messages (`ClaimSeq`)

A `ClaimSeq` only **reserves the next sequence** for a follow-up critical
message; it moves no funds. It carries:

- `from` — the account,
- `seq` — the sequence being reserved,
- `commitment` — the digest of the settle message (payment body or rotation
  body) that will use that sequence,
- `sig` + `auth_path` — a WOTS+ signature over `sha256(from ‖ seq ‖ commitment)`
  made by the **claim-region** key.

Because a forged claim can at worst reserve a sequence the rightful owner
re-claims next, **claim-key reuse is harmless.** Yet claims are still
authenticated (only the seed holder can produce a valid claim-region WOTS+
signature), so an attacker cannot forge claims to spam or DoS an account.

---

## Claim-reveal: the two-phase protocol

The tree is split into two regions, so claim keys and settle keys never
overlap. Both regions are committed to by the *same* stored root `P`, so both
verify against the same auth hash.

```
Leaf 0                                          Leaf 255
├── [0, 128)  claim region (relaxed) ──────────┤
│     key for sequence s  = leaf s % 128       │
├── [128, 256) transaction region (critical) ──┤
│     key for sequence s  = leaf 128 + s % 128 │
└──────────────────────────────────────────────┘
```

Both the claim and the settle for one send live in the **same tree**
`tree = s / 128`, so they verify against the same `P`. When `s % 128 == 127`
the settle must carry `next_tree_root` and the account rotates `P` to the next
tree.

Each send is **two on-chain steps**:

```
step 1  CLAIM     ClaimSeq(from, s, commitment)          ─ signed with claim key (s % 128)
step 2  SETTLE    SignPaymentTx / RotateTreeTx(body)     ─ signed with tx key (128 + s % 128)
```

```mermaid
sequenceDiagram
    autonumber
    participant W as Wallet
    participant C as Chain

    Note over W: read account seq = s<br/>build body, commitment = Hash(body ‖ next_tree_root)

    W->>C: ClaimSeq(from, s, commitment)<br/>(signed with claim key s%128)
    C->>C: outstanding Pending? s == seq?<br/>verify claim WOTS+ sig vs P
    alt already reserved / wrong seq
        C-->>W: "sequence already reserved" (retry next s)
    else accepted
        C->>C: Pending := {seq: s, commitment}
    end

    Note over W: only the claim winner continues<br/>sign with tx key 128 + (s%128)

    W->>C: SignPaymentTx / RotateTreeTx(body)<br/>(signed with tx key 128 + s%128)
    C->>C: Pending exists? s == Pending.seq?<br/>digest == Pending.commitment?<br/>verify tx WOTS+ sig vs P
    C->>C: apply, seq += 1, clear Pending<br/>(rotate P at s%128 == 127)
```

### Step 1 — Claim (relaxed)

The client reads the account's current `seq`, and builds `s = seq`. It signs a
`ClaimSeq` with the **claim-region** key `s % 128` and broadcasts it. The chain
(`processClaimSeq`) atomically:

1. rejects if the account already has an outstanding `Pending` reservation,
2. rejects unless `s == state.Seq`,
3. verifies the claim-region WOTS+ signature against `P`,
4. records `Pending{seq: s, commitment}` and returns.

Exactly **one** claim can win a given sequence — the single-slot `Pending`
field is the serialization point that replaces the racy "read seq, sign" flow.
The losing client (or the attacker) is told "sequence already reserved" and must
re-claim the next one.

### Step 2 — Settle (critical)

Only the client that won the claim signs the critical message. It signs with
the **transaction-region** key `128 + (s % 128)` and broadcasts. The chain
(`processSignPayment` / `processRotateTree`) accepts only if:

1. there is an outstanding `Pending` reservation,
2. `Pending.seq == body.Seq`,
3. the message digest **equals `Pending.commitment`** — so the claimed sequence
   cannot be redirected to a different message,
4. the transaction-region WOTS+ signature verifies against `P`.

On success it applies the effect, advances `seq`, and clears `Pending`.

---

## Why this closes the attack

- **Critical keys are used once.** The chain grants each sequence to exactly one
  claim, and a settle is only accepted for a granted sequence. Therefore only
  one client ever signs with the transaction-region key for that sequence — no
  two distinct critical messages share a key.
- **Commitment binding.** Even if an attacker captures a settle in transit, they
  cannot swap in a different message: the digest must equal the commitment the
  winning claim committed to.
- **Claims are relaxed yet authenticated.** A forged claim cannot move funds and
  cannot DoS the account (forging one requires the seed), but even a successful
  claim collision only forces the owner to re-claim the next sequence.
- **Post-quantum throughout.** Claim signing, settle signing, commitment, and
  the Merkle auth paths use only `sha256` — no new asymmetric primitive is
  introduced.

### Cost: two on-chain steps per send

Because the chain must have already decided the sequence *before* the client
signs, each send is two blocks (claim, then settle). This is inherent to a
stateful scheme with chain-enforced uniqueness; a stateless scheme such as
SPHINCS+ avoids it only by making signing independent of prior state. The
trade-off is accepted here so that the on-chain sequence is the source of truth.

---

## Wire format and state

- `proto/sealstore/sealstore.proto` defines `ClaimSeq`, `Reservation`, and the
  `Tx` envelope's `claim_seq` variant.
- `AccountState` gains a `pending` field (`Reservation{seq, commitment}`); it is
  set by a successful claim and cleared by the matching settle.
- Region helpers live in `internal/tx/wots.go` (`ClaimSize`, `ClaimLeaf`,
  `TxLeaf`, `TreeOf`, `ClaimKeyIndex`, `TxKeyIndex`, `AtRotationBound`); the
  handlers are in `internal/app/accounts.go` (`processClaimSeq`,
  `processSignPayment`, `processRotateTree`).

---

## Replay behaviour

- Replaying a `ClaimSeq` fails: the account's `seq` has advanced, so
  `s == state.Seq` no longer holds.
- Replaying a `Settle` fails: the account's `Pending` was cleared by the first
  settle, and `seq` has advanced.
- After a rotation, `P` changes, so old auth paths can never verify again.