package tx

import (
	"crypto/sha256"
	"testing"
)

// Benchmarks for the WOTS+ layer. The wallet-side costs (WOTSSign) include
// deriving the key from the seed, which is the real cost a client pays; the
// chain-side costs (WOTSPublicKey) are what a validator pays per transaction,
// because verification reconstructs the public root from the signature alone.
//
// Run with: go test ./internal/tx -bench . -benchtime 5x -run '^$'
// The low -benchtime is deliberate: WOTSTreeRoot is ~2.2M sha256 calls and
// dominates the wall clock.

var benchParams = DefaultParams()

func benchSeed() []byte {
	s := sha256.Sum256([]byte("sealstore-benchmark-seed"))
	return s[:]
}

func benchDigest() [32]byte {
	return sha256.Sum256([]byte("sealstore-benchmark-digest"))
}

func BenchmarkWOTSSign(b *testing.B) {
	seed := benchSeed()
	digest := benchDigest()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = benchParams.WOTSSign(seed, 7, digest)
	}
}

func BenchmarkWOTSVerify(b *testing.B) {
	seed := benchSeed()
	digest := benchDigest()
	sig := benchParams.WOTSSign(seed, 7, digest)
	root := benchParams.WOTSRoot(seed, 7)
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if !benchParams.WOTSVerify(root, digest, sig) {
			b.Fatal("signature did not verify")
		}
	}
}

// BenchmarkWOTSTreeRoot measures deriving one 256-leaf tree: the wallet cost
// before a single payment can be made against that tree.
func BenchmarkWOTSTreeRoot(b *testing.B) {
	seed := benchSeed()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = benchParams.WOTSTreeRoot(seed, 0)
	}
}

// BenchmarkWOTSTreeAuthPath measures rebuilding the tree to extract an auth
// path — the current wallet recomputes it per payment rather than caching.
func BenchmarkWOTSTreeAuthPath(b *testing.B) {
	seed := benchSeed()
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = benchParams.WOTSTreeAuthPath(seed, 0, 128)
	}
}

// TestWireSizes pins the on-the-wire footprint of a settle transaction so the
// README's byte figures cannot drift from the code.
func TestWireSizes(t *testing.T) {
	p := DefaultParams()
	seed := benchSeed()

	sig := p.WOTSSign(seed, 128, benchDigest())
	path := p.WOTSTreeAuthPath(seed, 0, 128)

	sigLen := p.SigLen()
	pathBytes := 0
	for _, s := range path {
		pathBytes += len(s)
	}
	txBytes := sigLen + pathBytes

	t.Logf("chains=%d sig=%d B authpath=%d nodes/%d B total=%d B",
		p.numChains(), sigLen, len(path), pathBytes, txBytes)
	if len(sig) != sigLen {
		t.Errorf("signature length mismatch: got %d, want %d", len(sig), sigLen)
	}
	if sigLen != 816 {
		t.Errorf("signature length changed: got %d, want 816", sigLen)
	}
	if txBytes != 1072 {
		t.Errorf("settle footprint changed: got %d, want 1072", txBytes)
	}
}
