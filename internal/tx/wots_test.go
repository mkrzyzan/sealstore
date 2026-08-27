package tx

import (
	"testing"
)

func TestParamsDefaults(t *testing.T) {
	p := DefaultParams()
	if err := p.Validate(); err != nil {
		t.Fatalf("DefaultParams invalid: %v", err)
	}
	if p.Base() != 16 {
		t.Errorf("Base = %d, want 16", p.Base())
	}
	if p.ChainLen() != 15 {
		t.Errorf("ChainLen = %d, want 15", p.ChainLen())
	}
	if p.messageChunks() != 64 {
		t.Errorf("messageChunks = %d, want 64", p.messageChunks())
	}
	if p.checksumChunks() != 3 {
		t.Errorf("checksumChunks = %d, want 3", p.checksumChunks())
	}
	if p.numChains() != 67 {
		t.Errorf("numChains = %d, want 67", p.numChains())
	}
	if p.SigLen() != 67*32 {
		t.Errorf("SigLen = %d, want %d", p.SigLen(), 67*32)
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