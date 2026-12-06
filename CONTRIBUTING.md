# Contributing

SealStore is a small, readable codebase (≈4.5k lines of Go) and the most useful
contributions are precise ones: a measured number, a failing test that captures
a real attack, a fix to a known gap. Discussion of the cryptography is welcome —
that is the point of publishing it.

## First, run it

```bash
make demo     # one WOTS+ payment through the real ABCI path, in-process, ~4 s
make test     # unit + state tests (~3 min: key derivation is deliberately slow)
make bench    # timings and pinned wire sizes
```

If `make demo` does not complete, that is a bug worth reporting on its own.

## Ground rules

- **Parameters are wire format.** Changing `HashLen`, `TreeSize`, `ClaimSize` or
  the domain-separation strings changes every address and invalidates every
  existing root. Open an issue before changing them; do not slip them into an
  unrelated PR.
- **Every fix needs a test that fails first.** The state tests in
  `internal/app` are the right home for handler behaviour; `internal/tx` for
  primitives.
- **Byte sizes are pinned.** `TestWireSizes` fails if a change grows the
  signature or auth path. If the growth is intended, update `BENCHMARKS.md` in
  the same commit.
- **Say what you ran.** A PR that claims a speedup should include
  `go test -bench` before/after output.
- `gofmt` and `go vet` must be clean; CI enforces both.

## Known gaps, ranked by usefulness

These are the issues that matter most. Each names the file it touches.

1. **Claim expiry / cancel path** — `internal/app/accounts.go`. A wallet that
   crashes between claim and settle leaves `Pending` set forever; the account
   can never spend again, because a new claim is refused while a reservation
   exists. Needs either a block-height deadline on the reservation or an
   explicit cancel message signed with the claim-region key.
2. **App hash** — `internal/app/state.go`. `Info` returns an empty `AppHash`, so
   two nodes can silently diverge and there is no light-client story. Commit a
   root over the written key/value set.
3. **Cache the tree instead of rebuilding it** — `internal/tx/wots.go`. The
   wallet spends 469 ms and 143 MB per payment rebuilding a tree that is fully
   determined by the seed (see `BENCHMARKS.md`).
4. **Cut the allocations** — `internal/tx/wots.go`. 8,700 allocations per
   signature, mostly two buffers per chain step in `wotsPlusStep`. Precompute
   the 255 masks and the per-chain key once per `Params`.
5. **`CheckTx` parity** — `internal/app/state.go`. `isValid` only decodes the
   envelope; garbage enters the mempool and is only rejected inside a block.
6. **`PrepareProposal` limits** — `internal/app/state.go`. Currently a
   pass-through with no size cap or ordering rule.
7. **Encrypt wallet seeds at rest** — `cmd/sealstore-cli/main.go`. Seeds are
   plain hex in a 0600 file; mode bits are not encryption. Passphrase + Argon2id.

If you want to work on one of these, say so in the issue thread first so two
people do not write the same patch.

## Reporting a security issue

Do not open a public issue for a signature-forgery or key-reuse finding. See
`SECURITY.md` for the scope and the contact route.
