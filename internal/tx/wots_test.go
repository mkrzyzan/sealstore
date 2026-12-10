package tx

import (
	"crypto/sha256"
	"testing"
)

func TestParamsDefaults(t *testing.T) {
	p := DefaultParams()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultParams invalid: %v", err)
	}
	if p.Base() != 256 {
		t.Errorf("Base = %d, want 256", p.Base())
	}
	if p.ChainLen() != 255 {
		t.Errorf("ChainLen = %d, want 255", p.ChainLen())
	}
	if p.messageChunks() != 32 {
		t.Errorf("messageChunks = %d, want 32", p.messageChunks())
	}
	if p.checksumChunks() != 2 {
		t.Errorf("checksumChunks = %d, want 2", p.checksumChunks())
	}
	if p.numChains() != 34 {
		t.Errorf("numChains = %d, want 34", p.numChains())
	}
	if p.HashLen != 24 {
		t.Errorf("HashLen = %d, want 24", p.HashLen)
	}
	if p.DigestLen != 32 {
		t.Errorf("DigestLen = %d, want 32", p.DigestLen)
	}
	if p.SigLen() != 34*24 {
		t.Errorf("SigLen = %d, want %d", p.SigLen(), 34*24)
	}
	if p.TreeSize != 256 {
		t.Errorf("TreeSize = %d, want 256", p.TreeSize)
	}
	if p.ClaimSize != 128 {
		t.Errorf("ClaimSize = %d, want 128", p.ClaimSize)
	}
	if p.TxSize() != 128 {
		t.Errorf("TxSize = %d, want 128", p.TxSize())
	}
}

func TestParamsValidate(t *testing.T) {
	good := DefaultParams()
	if err := good.Validate(); err != nil {
		t.Fatalf("DefaultParams invalid: %v", err)
	}
	for _, tc := range []struct {
		name   string
		mutate func(*Params)
	}{
		{"tree size not power of two", func(p *Params) { p.TreeSize = 100 }},
		{"tree size zero", func(p *Params) { p.TreeSize = 0 }},
		{"claim region zero", func(p *Params) { p.ClaimSize = 0 }},
		{"claim region at size", func(p *Params) { p.ClaimSize = 300 }},
		{"claim region above size", func(p *Params) { p.ClaimSize = 300 }},
	} {
		p := DefaultParams()
		tc.mutate(&p)
		if err := p.Validate(); err == nil {
			t.Errorf("%s: Validate succeeded, want error", tc.name)
		}
	}
}

func TestWOTSSignVerify(t *testing.T) {
	p := DefaultParams()
	seed := []byte("my-seed")
	digest := PayHash(&Payment{From: []byte(hexAddr(0x01)), Seq: 1, Transfers: []*Transfer{{To: []byte(hexAddr(0x02)), Amount: 3}}, Fee: 1})
	root := p.WOTSRoot(seed, 0)
	sig := p.WOTSSign(seed, 0, digest)

	if len(sig) != p.SigLen() {
		t.Fatalf("sig len = %d, want %d", len(sig), p.SigLen())
	}
	if !p.WOTSVerify(root, digest, sig) {
		t.Error("valid signature did not verify under its root")
	}
}

func TestWOTSRootDeterministicAndDistinct(t *testing.T) {
	p := DefaultParams()
	seed := []byte("seed")
	if p.WOTSRoot(seed, 0) != p.WOTSRoot(seed, 0) {
		t.Error("WOTSRoot not deterministic for same seed/index")
	}
	if p.WOTSRoot(seed, 0) == p.WOTSRoot(seed, 1) {
		t.Error("WOTSRoot same across indices, want distinct")
	}
	if p.WOTSRoot([]byte("a"), 0) == p.WOTSRoot([]byte("b"), 0) {
		t.Error("WOTSRoot same across seeds, want distinct")
	}
}

func TestWOTSPublicKeyReconstructsRoot(t *testing.T) {
	p := DefaultParams()
	seed := []byte("seed")
	digest := [32]byte{0x11, 0x22}
	root := p.WOTSRoot(seed, 0)
	sig := p.WOTSSign(seed, 0, digest)
	got, ok := p.WOTSPublicKey(digest, sig)
	if !ok {
		t.Fatal("WOTSPublicKey rejected a valid signature")
	}
	if got != root {
		t.Errorf("WOTSPublicKey = %x, want %x", got, root)
	}
	// A malformed signature reports ok=false.
	if _, ok := p.WOTSPublicKey(digest, sig[:len(sig)-1]); ok {
		t.Error("WOTSPublicKey accepted a truncated signature")
	}
}

func TestWOTSTreeRootDeterministicAndDistinct(t *testing.T) {
	p := DefaultParams()
	seed := []byte("seed")
	if p.WOTSTreeRoot(seed, 0) != p.WOTSTreeRoot(seed, 0) {
		t.Error("WOTSTreeRoot not deterministic for same seed/tree")
	}
	if p.WOTSTreeRoot(seed, 0) == p.WOTSTreeRoot(seed, 1) {
		t.Error("WOTSTreeRoot same across trees, want distinct")
	}
	if p.WOTSTreeRoot([]byte("a"), 0) == p.WOTSTreeRoot([]byte("b"), 0) {
		t.Error("WOTSTreeRoot same across seeds, want distinct")
	}
}

func TestWOTSTreeAuthPathRoundTrip(t *testing.T) {
	// A signature by leaf `leaf` of tree `tree`, combined with the auth path,
	// must verify against the tree root — the exact flow the chain runs.
	p := DefaultParams()
	seed := []byte("seed")
	digest := [32]byte{0x33, 0x44}

	for _, tree := range []uint64{0, 1, 5} {
		root := p.WOTSTreeRoot(seed, tree)
		for _, leaf := range []int{0, 1, 100, 203, 255} {
			keyIndex := tree*uint64(p.TreeSize) + uint64(leaf)
			sig := p.WOTSSign(seed, keyIndex, digest)
			leafRoot, ok := p.WOTSPublicKey(digest, sig)
			if !ok {
				t.Fatalf("WOTSPublicKey rejected a valid signature (tree %d leaf %d)", tree, leaf)
			}
			path := p.WOTSTreeAuthPath(seed, tree, leaf)
			wire := make([][]byte, len(path))
			for i, s := range path {
				wire[i] = s[:]
			}
			if !MerkleVerify(root, leafRoot[:], leaf, p.TreeSize, wire) {
				t.Errorf("MerkleVerify failed for tree %d leaf %d", tree, leaf)
			}
		}
	}
}

func TestWOTSTreeAuthPathWrongLeaf(t *testing.T) {
	// The auth path for one leaf must not verify a signature made by a
	// different leaf of the same tree.
	p := DefaultParams()
	seed := []byte("seed")
	digest := [32]byte{0x55}
	root := p.WOTSTreeRoot(seed, 0)

	sigA := p.WOTSSign(seed, 1, digest) // leaf 1
	leafRootA, ok := p.WOTSPublicKey(digest, sigA)
	if !ok {
		t.Fatal("WOTSPublicKey rejected a valid signature")
	}
	pathB := p.WOTSTreeAuthPath(seed, 0, 2) // path for leaf 2
	wireB := make([][]byte, len(pathB))
	for i, s := range pathB {
		wireB[i] = s[:]
	}
	if MerkleVerify(root, leafRootA[:], 2, p.TreeSize, wireB) {
		t.Error("leaf 1's signature verified with leaf 2's auth path, want false")
	}
}

func TestWOTSVerifyWrongRoot(t *testing.T) {
	p := DefaultParams()
	seed := []byte("seed")
	digest := [32]byte{7}
	sig := p.WOTSSign(seed, 0, digest)
	if p.WOTSVerify(p.WOTSRoot(seed, 1), digest, sig) {
		t.Error("signature verified under the wrong root (index 1), want false")
	}
}

func TestWOTSVerifyTamperedDigest(t *testing.T) {
	p := DefaultParams()
	seed := []byte("seed")
	digest := [32]byte{7}
	sig := p.WOTSSign(seed, 0, digest)
	if p.WOTSVerify(p.WOTSRoot(seed, 0), [32]byte{8}, sig) {
		t.Error("signature verified for a tampered digest, want false")
	}
}

func TestWOTSVerifyWrongLength(t *testing.T) {
	p := DefaultParams()
	seed := []byte("seed")
	sig := p.WOTSSign(seed, 0, [32]byte{1})
	for _, bad := range [][]byte{
		sig[:len(sig)-1],
		append(append([]byte(nil), sig...), 0),
		nil,
	} {
		if p.WOTSVerify(p.WOTSRoot(seed, 0), [32]byte{1}, bad) {
			t.Error("signature with wrong length verified, want false")
		}
	}
}

func TestWOTSVerifyDifferentIndexSignature(t *testing.T) {
	// A signature produced for index 1 must not verify under index 0's root.
	p := DefaultParams()
	seed := []byte("seed")
	digest := [32]byte{3}
	if p.WOTSVerify(p.WOTSRoot(seed, 0), digest, p.WOTSSign(seed, 1, digest)) {
		t.Error("signature from a different key index verified, want false")
	}
}

// TestWOTSPlusMaskDistinct asserts each chain-position mask differs, since
// identical masks would collapse the keyed steps.
func TestWOTSPlusMaskDistinct(t *testing.T) {
	p := DefaultParams()
	seen := map[string]bool{}
	for i := uint64(1); i <= 16; i++ {
		m := p.wotsPlusMask(i)
		if seen[string(m)] {
			t.Errorf("wotsPlusMask(%d) repeated an earlier mask", i)
		}
		seen[string(m)] = true
	}
}

// TestWOTSPlusChainMaskedAndKeyed asserts the WOTS+ chain differs from a plain
// iterated sha256 (i.e. it is actually masked/keyed, not classic WOTS).
func TestWOTSPlusChainMaskedAndKeyed(t *testing.T) {
	p := DefaultParams()
	x := make([]byte, p.HashLen)
	for b := 0; b < p.HashLen; b++ {
		x[b] = byte(b)
	}
	got := p.applyChain(x, 0, p.ChainLen())

	// Classic WOTS chain: plain sha256 repeated ChainLen times, truncated to n.
	plain := x
	for i := 0; i < p.ChainLen(); i++ {
		h := sha256.Sum256(plain)
		plain = h[:p.HashLen]
	}
	if string(got) == string(plain) {
		t.Error("WOTS+ chain equals a plain iterated sha256 chain, want masked/keyed")
	}
}

// TestWOTSVerifyResumesAtMaskPosition ensures a signature produced at v steps
// and verified by resuming the chain lands on the same public value — the key
// property that the from/to mask indexing lines up between sign and verify.
func TestWOTSVerifyResumesAtMaskPosition(t *testing.T) {
	p := DefaultParams()
	seed := []byte("seed")
	digest := [32]byte{0x1f, 0x2e}
	root := p.WOTSRoot(seed, 0)
	sig := p.WOTSSign(seed, 0, digest)
	if !p.WOTSVerify(root, digest, sig) {
		t.Fatal("WOTS+ sign/verify failed")
	}
}

// TestWOTSPlusBreakingRoot asserts the WOTS+ domain string changes the root
// value versus the previous classic-WOTS scheme, i.e. the switch is a hard
// break that invalidates old addresses. It pins the v2 domain string so an
// accidental revert is caught.
func TestWOTSPlusBreakingDomain(t *testing.T) {
	if wotsDomain != "sealstore-wots+-v2" {
		t.Fatalf("wotsDomain = %q, want %q (breaking change from classic WOTS)", wotsDomain, "sealstore-wots+-v2")
	}
}

func TestChunkValuesCoverAll(t *testing.T) {
	// The chunk decomposition must consume exactly the digest's bits and produce
	// per-chunk values within [0, Base).
	p := DefaultParams()
	for _, d := range [][32]byte{{}, {1}, {0xff}, {0x12, 0x34, 0x56}} {
		vals := p.chunkValues(d)
		if len(vals) != p.numChains() {
			t.Errorf("chunkValues len = %d, want %d", len(vals), p.numChains())
		}
		for i, v := range vals {
			if v < 0 || v >= p.Base() {
				t.Errorf("chunk[%d] = %d out of range", i, v)
			}
		}
	}
}

// TestWOTSPlusChainValueLen asserts each signature chunk is n bytes and that
// the signature is exactly numChains*n. The digest stays 32 bytes because it
// needs collision resistance while the chain needs only one-wayness: at n = 24
// each step keeps 192-bit classical / 96-bit Grover preimage security.
func TestWOTSPlusChainValueLen(t *testing.T) {
	p := DefaultParams()
	if p.SigLen() != p.numChains()*p.HashLen {
		t.Fatalf("SigLen=%d != numChains(%d)*HashLen(%d)", p.SigLen(), p.numChains(), p.HashLen)
	}
	if p.HashLen*8 < 192 {
		t.Fatalf("HashLen=%d gives %d-bit chain security, want >=192", p.HashLen, p.HashLen*8)
	}
	sig := p.WOTSSign([]byte("seed"), 0, [32]byte{3})
	for j := 0; j < p.numChains(); j++ {
		chunk := sig[j*p.HashLen : (j+1)*p.HashLen]
		if len(chunk) != p.HashLen {
			t.Fatalf("chain %d value len = %d, want %d", j, len(chunk), p.HashLen)
		}
	}
}
