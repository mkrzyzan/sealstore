# 🔐 SealStore — a WOTS+-signed payments chain (CometBFT)

A sovereign CometBFT blockchain where every payment is authorised by a
**Winternitz one-time signature (WOTS+)** instead of an ECDSA key. The wallet
signs each payment with a hash-chain one-time key derived from its seed; only
`sha256` stands between an attacker and the funds, and the spent key is burned
on use.

[![ci](https://github.com/mkrzyzan/sealstore/actions/workflows/ci.yml/badge.svg)](https://github.com/mkrzyzan/sealstore/actions/workflows/ci.yml)
[![Go](https://img.shields.io/badge/go-1.25%2B-00ADD8?logo=go)](go.mod)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Try it in one command** — no node, no network, ~4 seconds:

```bash
go run ./cmd/sealstore-demo
```

It creates a genesis account, reserves a sequence, settles a WOTS+-signed
payment through the real ABCI path (`InitChain` → `FinalizeBlock` → `Commit`),
prints the resulting balances, and shows a replayed claim being rejected. For
measured timings and byte sizes see [BENCHMARKS.md](BENCHMARKS.md).

## 🤔 What problem it solves

Shor's algorithm breaks ECDSA: every signed payment exposes the public key, and
every exposed key is a future forged spend. SealStore replaces ECDSA with WOTS+ —
a hash-based signature scheme that is secure against quantum adversaries (a
quantum computer merely halves hash strength via Grover, it doesn't break it).
Each payment is a single transaction carrying a WOTS+ signature and a Merkle
auth path; the account advances to a fresh leaf afterward (and to a fresh tree
when the payment slots run low), so nothing reusable is ever exposed.

## ⚙️ How it works

![How a SealStore payment works](docs/anim/claim-reveal.gif)

*12-second loop: the account, two wallets racing for one sequence, the settle,
and why neither claim leaks a key. Regenerate with `python3 docs/anim/claim_reveal.py`.*

A **WOTS+ key** is a set of **keyed, masked** hash chains. Each chain step is
`F(K, r_i, x) = sha256(K || (x XOR r_i))` — a per-position random mask `r_i` and
a public key `K` — matching the inner one-time signature of NIST FIPS 205
(SPHINCS+), which is more robust than classic WOTS's plain iterated hash
(see [References](#-references) below). The
wallet derives the `k`-th key deterministically from its seed and packs
`TreeSize` of them into a **Merkle tree**; the **tree root** is what the chain
stores as the account's auth hash `P` (and, for the first tree, the address).
To pay, the wallet signs the hash of the payment body **and** the next tree
root with the key at the account's current leaf, and carries the Merkle
**auth path** proving that leaf belongs to the stored tree. When the payment
slots of a tree run low, the next payment rotates to a fresh tree; a dedicated
`RotateTreeTx` rotates at any time as an emergency switch.

- **WOTS+ parameters** are tunable (`DigestLen`, `HashLen`, `ChunkBits`,
  `TreeSize`, `ClaimSize`); the defaults sign a 32-byte digest over 24-byte
  internal chains in 8-bit chunks: 32 message chunks + 2 checksum chunks = 34
  chains, an 816-byte signature, packed 256 per Merkle tree with a **128/128
  claim/transaction split** (each tree holds 128 relaxed claim keys and 128
  critical transaction keys).
- **Verification needs no public key.** The chain rebuilds each chain's public
  value from the signature to recover the spent leaf's WOTS+ root, then walks
  the auth path up to the stored tree root `P` — so the signature both proves
  knowledge of the key and pins the exact payment body (a miner cannot swap in
  a different payment).

**Security level, stated plainly.** With 24-byte chains the scheme is
**192-bit classical and 96-bit under Grover's algorithm** — 34 chains of 24-byte
values, 32 message chunks plus a 2-chunk checksum. The digest stays 32 bytes
because it needs collision resistance; the chain needs only one-wayness.
`HashLen = 32` gives 256/128-bit at 4/3× the signature size (1,088 B). This is
still a prototyping parameter — 96-bit post-quantum is defensible rather than
comfortable — and changing it changes every address and root, so it is a hard
fork. See [SECURITY.md](SECURITY.md).

Transactions are protobuf-encoded (`proto/sealstore/sealstore.proto`). Full
spec: [`docs/wots-signed-payments.md`](docs/wots-signed-payments.md). The
message-class model and the two-phase **claim-reveal** protocol that prevents
one-time-key reuse are specified in
[`docs/claim-reveal-protocol.md`](docs/claim-reveal-protocol.md).

### 🆚 vs ECDSA-signature payments

| | WOTS+ (this chain) | ECDSA payment (typical) |
|---|---|---|
| **Byte footprint** | 816 B signature + 256 B auth path = 1,072 B; ~1,235 B protobuf per settle, plus a ~1,160 B claim | ~110 B in 1 tx — Bitcoin P2WPKH or Ethereum (65 B r‖s‖v) |
| **Computation** | ~34 chains × ~4k sha256 to verify — measured **1.0 ms** per verify, no curve math | 1 ECDSA verify (double scalar multiplication, ~50–100 µs) |
| **Post-quantum** | Resistant (hash-based); Grover halves strength only | Broken by Shor's algorithm |
| **Blockchain ops** | 2 txs *and 2 WOTS+ signatures* per send: a signed claim (1,160 B) then the signed settle (1,235 B), in two blocks | 1 tx, 1 signature; two balance writes |

- **You pay:** a much larger signature and one-time keys (each send burns one
  key; the account rotates to a fresh tree root every 128 sends), plus **two
  on-chain steps per send**
  (a claim reserves the sequence, then the settle signs it — see
  [`docs/claim-reveal-protocol.md`](docs/claim-reveal-protocol.md)).
- **You gain:** quantum-resistant signatures with only stdlib `sha256`, no curve
  math, and one-time keys that are never reused.

## 📦 Requirements

- Go 1.25+
- `cometbft` (pure Go): `go install github.com/cometbft/cometbft/cmd/cometbft@v0.40.0`

## 🚀 Build & run (pure Go, no Docker)

```bash
# 1. build the ABCI app + CLI
go build -o sealstore ./cmd/sealstore && go build -o sealstore-cli ./cmd/sealstore-cli

# 2. create wallets and copy their addresses (balances start at genesis)
./sealstore-cli wallet my-secret
# → address: 9f86d08fb044…

# 3. init the node (do init once), then pre-credit accounts in the genesis
cometbft init --home /tmp/cometbft-home
# edit /tmp/cometbft-home/config/genesis.json and add an app_state:
#   "app_state": {
#     "accounts": [
#       {"address": "<64 hex from step 2>", "balance": 1000000}
#     ]
#   }
# Each account is created keyed by its address with P seeded from the address
# itself — spendable by exactly the wallet that printed it.

# 4. start the app + node
./sealstore -kv-home $HOME/.kvstore
cometbft node --home /tmp/cometbft-home --proxy_app=unix:///tmp/example.sock
```

The node RPC is then at `localhost:26657`.

## 💻 Use via the CLI

**One user (quick path):**

```bash
./sealstore-cli health
./sealstore-cli wallets                          # list wallets (address)
./sealstore-cli wallet                           # create a wallet (random seed)
./sealstore-cli transfer addr1 addr2 1 2         # a single WOTS+-signed payment
./sealstore-cli rotate addr1                     # emergency tree rotation
./sealstore-cli account addr1                    # → balance, seq, tree/leaf, P
```

## 💸 WOTS+ payments (accounts)

Payments are authorised by a **WOTS+ signature** — no ECDSA keys (see
[`docs/wots-signed-payments.md`](docs/wots-signed-payments.md)). Accounts hold
`{balance, seq, P}`; spending signs with the current leaf of the current WOTS+
tree and proves membership with a Merkle auth path, advancing `seq` and burning
the spent one-time key.

**The address is the first WOTS+ tree root.** A public address is exactly 64
hex chars — `WOTSTreeRoot(seed, 0)`, the Merkle root of the wallet's first tree
of 256 WOTS+ roots. The address *is* the account id. Accounts come into
existence in two ways: pre-credited in the genesis `app_state`, or lazily when
they receive their first payment — either way the account is keyed by the
address with auth hash `P` seeded from the address bytes (so `P` equals the
address until the first spend). Anything that isn't a 64-hex address is
rejected — the chain never invents a hash, since funds sent to a hash whose seed
nobody knows would be locked forever.

### Why two phases: the multi-wallet problem

One WOTS+ key signs exactly one message. Two wallets sharing a seed — laptop and
phone, or a retry after an RPC timeout — both read `seq = 5` and both sign a
payment with the key at leaf `128 + 5`. That is a key used twice, and two
signatures under one WOTS+ key recover it.

The claim makes the key index a function of *committed chain state* rather than
of what the wallet last saw:

```
seq 5 ─┬─ claim from laptop ─▶ granted ─▶ settles with tx key 128+5 (burned)
       └─ claim from phone  ─▶ refused ─▶ re-reads seq, retries at 6
```

Only the wallet the chain grants the sequence to ever signs with the critical
key. The claim itself is signed with a separate **claim-region** key, so a lost
race costs a claim key, not the payment key.

Claims are byte-identical for the same `(account, seq)`, because the claim signs
nothing else — so a concurrent claim reveals no new signature material. The
settle's own WOTS+ signature is what authorises the funds; the claim only
decides who gets to produce it.

**Funds move by a two-phase claim-reveal send** (a `ClaimSeq` then a
`SignPaymentTx`). Each send reserves the account's current `seq` with a relaxed
**claim**, then signs the payment with the **transaction-region** key for that
reserved sequence. See [`docs/claim-reveal-protocol.md`](docs/claim-reveal-protocol.md)
for the full protocol; the short version:

1. **Claim:** the wallet reads `seq = s`, derives `tree = s/128`, and signs a
   `ClaimSeq` over `(account, s)` with the **claim key** at leaf `s % 128`. The
   chain grants the sequence to exactly one claim (`Pending{s}`), so two
   concurrent senders cannot both sign a payment with the same one-time key.
2. **Settle:** the winner signs the payment body with the **transaction key** at
   leaf `128 + (s % 128)`, carrying the Merkle auth path proving that leaf
   belongs to the stored tree root `P`. The chain accepts it for the claimed
   sequence, applies the transfers, advances `seq`, and clears `Pending`. When
   `s % 128 == 127` the settle must carry
   `next_tree_root = WOTSTreeRoot(seed, tree+1)` and the account rotates to a
   fresh tree; the rotation target is bound into the signed digest, so an
   attacker cannot substitute a garbage root to lock the account.

**Emergency rotation:** a `RotateTreeTx` rotates the account to a fresh tree at
any time without moving funds. Like a payment it is a **critical** message: it
settles a claimed sequence with the transaction-region key, so its one-time key
is used exactly once. The emergency switch for a compromised tree.

**Wallets** store only the seed locally (`~/.sealstore-cli/wallets/`, one file
per address); every WOTS+ key and tree is derived deterministically from it and
never leaves your machine. Commands identify a wallet by its full address:

```bash
./sealstore-cli wallet -                  # create a wallet (random seed)
# → address: 9f86d08fb044…                # put this in genesis to fund it
./sealstore-cli wallets                   # list wallets (address)
```

**Transfer** claims and settles a payment:

```bash
./sealstore-cli transfer <from-address> <to-address> 10 1
# → amount 10, fee 1
./sealstore-cli account <to-address>      # balance=10 seq=0 tree=0 leaf=0 P=<its address>
./sealstore-cli account <from-address>    # balance, seq=1, tree=0 leaf=1, P=<tree 0 root>
./sealstore-cli rotate <from-address>     # emergency tree rotation (no funds moved)
```

Replaying a claim or settle (stale `seq`), settling a sequence that was never
claimed, redirecting a claimed sequence to a different message, reusing a spent
key, or substituting the payee all fail — the claim reserves the exact sequence
and the settle's signature binds the exact body.

## ✅ Tests and benchmarks

```bash
go test ./...     # unit + state tests (~3 min)
make bench        # timings, pinned wire sizes, end-to-end demo
make demo         # one payment through the ABCI path, in-process, ~4 s
```

Measured numbers and their method: [BENCHMARKS.md](BENCHMARKS.md). The gaps
worth fixing, ranked, are listed in [CONTRIBUTING.md](CONTRIBUTING.md).

## 📚 References

- **NIST FIPS 205 (SLH-DSA / SPHINCS+)**, *Stateless Hash-Based Digital
  Signature Standard*, published 2024-08-13. WOTS+ is the inner one-time
  signature component of SLH-DSA/SPHINCS+.
  https://doi.org/10.6028/NIST.FIPS.205
- **A. Hülsing, "W-OTS+ – Shorter Signatures for Hash-Based Signature
  Schemes"**, the paper introducing the WOTS+ construction (keyed `F` and
  per-position random masks).
  https://eprint.iacr.org/2017/965
