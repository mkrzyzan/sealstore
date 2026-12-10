# Benchmarks

Measured on this repository, not estimated. Every number below is reproducible
with the two commands at the bottom.

**Environment:** linux/amd64, AMD EPYC-Genoa (shared vCPU), Go 1.27.4,
`DefaultParams` (32-byte digest, 24-byte chains, 8-bit chunks, 34 chains,
256 leaves per tree, 128/128 claim/transaction split).

## Signature operations

| Operation | Time | Allocated | Allocations |
|---|---|---|---|
| `WOTSSign` (wallet, one payment) | 963 µs | 282 KB | 8,740 |
| `WOTSVerify` (chain, one payment) | 1,023 µs | 278 KB | 8,672 |
| `WOTSTreeRoot` (derive one 256-leaf tree) | 469 ms | 143 MB | 4,457,737 |
| `WOTSTreeAuthPath` (rebuild tree + extract path) | 473 ms | 143 MB | 4,457,738 |

`go test ./internal/tx -bench . -benchtime 200x -run '^$' -benchmem`

## Wire sizes

Pinned by `TestWireSizes`, so a parameter change that silently grows the
transaction fails the build.

| Item | Bytes |
|---|---|
| WOTS+ signature (34 chains × 24 B) | 816 |
| Merkle auth path (8 nodes × 32 B) | 256 |
| Signature + path (what the README quotes) | 1,072 |
| `ClaimSeq` transaction as protobuf on the wire | 1,160 |
| `SignPaymentTx` transaction as protobuf on the wire | 1,235 |

The two transactions per payment (claim, then settle) are why a send costs
~1.9 KB of block space, not the ~110 B of an ECDSA spend.

## What the numbers say

1. **Verification is ~1 ms per payment.** That is roughly 1,000 signature
   verifications per second per core before any disk or consensus overhead —
   and verification is 3.4 million sha256 calls, so it is CPU-bound and
   embarrassingly parallel across transactions.
2. **The wallet pays 469 ms and 143 MB per payment** just to rebuild the tree
   holding its signing leaf. That is ~490× the signing cost, and it is the
   single worst number in the project. The tree is fully determined by the
   seed, so it should be built once and cached, not rebuilt per send.
3. **8,700 allocations per signature** is the second problem: `wotsPlusStep`
   allocates two buffers per chain step. Precomputing the 255 masks and the
   per-chain key once per `Params` value, and hashing into a fixed buffer,
   should remove most of both the allocation count and the 282 KB churn.
4. **`n = 24` is the current trade.** Going to `n = 32` raises the signature to
   1,088 B and roughly 4/3× the hashing cost, and lifts the security level from
   192/96-bit (classical/Grover) to 256/128-bit. See `SECURITY.md` — this is a
   parameter decision, not a bug.

## Reproducing

```bash
go test ./internal/tx -bench . -benchtime 200x -run '^$' -benchmem   # timings
go test ./internal/tx -run TestWireSizes -v                         # byte sizes
go run ./cmd/sealstore-demo                                         # end-to-end, ~4 s
```

`make bench` runs all three.
