package tx

import (
	"testing"
)

// merkleLeaves builds a power-of-two leaf set from a seed byte.
func merkleLeaves(n int, seed byte) [][]byte {
	leaves := make([][]byte, n)
	for i := range leaves {
		leaves[i] = []byte{seed, byte(i)}
	}
	return leaves
}

// wirePath converts a fixed-size auth path into the wire form MerkleVerify
// expects.
func wirePath(path [][32]byte) [][]byte {
	out := make([][]byte, len(path))
	for i, p := range path {
		out[i] = p[:]
	}
	return out
}

func TestMerkleRootAndVerify(t *testing.T) {
	leaves := merkleLeaves(256, 0xab)
	root, err := MerkleRoot(leaves)
	if err != nil {
		t.Fatalf("MerkleRoot: %v", err)
	}

	for _, index := range []int{0, 1, 127, 128, 255} {
		path, err := MerkleAuthPath(leaves, index)
		if err != nil {
			t.Fatalf("MerkleAuthPath(%d): %v", index, err)
		}
		if len(path) != 8 {
			t.Fatalf("path len = %d, want 8 (height of a 256-leaf tree)", len(path))
		}
		if !MerkleVerify(root, leaves[index], index, len(leaves), wirePath(path)) {
			t.Errorf("MerkleVerify failed for leaf %d", index)
		}
	}
}

func TestMerkleVerifyWrongIndex(t *testing.T) {
	leaves := merkleLeaves(256, 0x01)
	root, err := MerkleRoot(leaves)
	if err != nil {
		t.Fatalf("MerkleRoot: %v", err)
	}
	path, err := MerkleAuthPath(leaves, 5)
	if err != nil {
		t.Fatalf("MerkleAuthPath: %v", err)
	}
	// The path for leaf 5 must not verify for leaf 4.
	if MerkleVerify(root, leaves[4], 4, len(leaves), wirePath(path)) {
		t.Error("auth path for leaf 5 verified for leaf 4, want false")
	}
}

func TestMerkleVerifyTamperedLeaf(t *testing.T) {
	leaves := merkleLeaves(256, 0x02)
	root, err := MerkleRoot(leaves)
	if err != nil {
		t.Fatalf("MerkleRoot: %v", err)
	}
	path, err := MerkleAuthPath(leaves, 10)
	if err != nil {
		t.Fatalf("MerkleAuthPath: %v", err)
	}
	tampered := append([]byte(nil), leaves[10]...)
	tampered[0] ^= 0xff
	if MerkleVerify(root, tampered, 10, len(leaves), wirePath(path)) {
		t.Error("tampered leaf verified, want false")
	}
}

func TestMerkleVerifyTamperedPath(t *testing.T) {
	leaves := merkleLeaves(256, 0x03)
	root, err := MerkleRoot(leaves)
	if err != nil {
		t.Fatalf("MerkleRoot: %v", err)
	}
	path, err := MerkleAuthPath(leaves, 20)
	if err != nil {
		t.Fatalf("MerkleAuthPath: %v", err)
	}
	bad := make([][]byte, len(path))
	for i, p := range path {
		bad[i] = append([]byte(nil), p[:]...)
	}
	bad[0][0] ^= 0xff
	if MerkleVerify(root, leaves[20], 20, len(leaves), bad) {
		t.Error("tampered auth path verified, want false")
	}
}

func TestMerkleVerifyWrongRoot(t *testing.T) {
	leaves := merkleLeaves(256, 0x04)
	path, err := MerkleAuthPath(leaves, 30)
	if err != nil {
		t.Fatalf("MerkleAuthPath: %v", err)
	}
	other := merkleLeaves(256, 0x05)
	otherRoot, err := MerkleRoot(other)
	if err != nil {
		t.Fatalf("MerkleRoot: %v", err)
	}
	if MerkleVerify(otherRoot, leaves[30], 30, len(leaves), wirePath(path)) {
		t.Error("leaf verified under a different tree's root, want false")
	}
}

func TestMerkleVerifyBadInputs(t *testing.T) {
	leaves := merkleLeaves(256, 0x06)
	root, err := MerkleRoot(leaves)
	if err != nil {
		t.Fatalf("MerkleRoot: %v", err)
	}
	path, err := MerkleAuthPath(leaves, 0)
	if err != nil {
		t.Fatalf("MerkleAuthPath: %v", err)
	}
	// Wrong path length (truncated).
	if MerkleVerify(root, leaves[0], 0, len(leaves), wirePath(path[:len(path)-1])) {
		t.Error("truncated path verified, want false")
	}
	// Index out of range.
	if MerkleVerify(root, leaves[0], 256, len(leaves), wirePath(path)) {
		t.Error("out-of-range index verified, want false")
	}
	// Non-power-of-two leaf count.
	if MerkleVerify(root, leaves[0], 0, 100, wirePath(path)) {
		t.Error("non-power-of-two leaf count verified, want false")
	}
}

func TestMerkleRootRejectsBadLeafCount(t *testing.T) {
	for _, n := range []int{0, 3, 100, 255, 257} {
		if _, err := MerkleRoot(merkleLeaves(n, 0x07)); err == nil {
			t.Errorf("MerkleRoot(%d leaves) succeeded, want error", n)
		}
	}
}

func TestMerkleAuthPathRejectsBadIndex(t *testing.T) {
	leaves := merkleLeaves(256, 0x08)
	for _, index := range []int{-1, 256} {
		if _, err := MerkleAuthPath(leaves, index); err == nil {
			t.Errorf("MerkleAuthPath(%d) succeeded, want error", index)
		}
	}
}

func TestMerkleRootDeterministic(t *testing.T) {
	a, _ := MerkleRoot(merkleLeaves(256, 0x09))
	b, _ := MerkleRoot(merkleLeaves(256, 0x09))
	if a != b {
		t.Error("MerkleRoot not deterministic for identical leaves")
	}
	c, _ := MerkleRoot(merkleLeaves(256, 0x0a))
	if a == c {
		t.Error("MerkleRoot identical across different leaves, want distinct")
	}
}
