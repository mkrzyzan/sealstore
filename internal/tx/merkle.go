package tx

import (
	"crypto/sha256"
	"errors"
)

// Merkle tree over WOTS+ roots.
//
// A wallet's account is authenticated by a Merkle tree whose leaves are N
// WOTS+ roots derived from one seed. The tree root is the account's auth hash
// P (and, for the first tree, the address); spending a leaf proves membership
// with a Merkle authentication path instead of rotating a single WOTS root.
//
// The tree is a balanced binary tree over a power-of-two number of leaves
// (Params.TreeSize, default 256 → height 8). Domain separation prevents
// second-preimage attacks: leaves are hashed with a 0x00 prefix and internal
// nodes with a 0x01 prefix, so a leaf value can never be re-interpreted as an
// internal node.

// merkleDomain separates Merkle hashing from every other hash usage.
const merkleDomain = "sealstore-merkle-v1"

// merkleLeafHash hashes a single leaf value.
func merkleLeafHash(leaf []byte) []byte {
	buf := make([]byte, 0, len(merkleDomain)+1+len(leaf))
	buf = append(buf, merkleDomain...)
	buf = append(buf, 0x00)
	buf = append(buf, leaf...)
	h := sha256.Sum256(buf)
	return h[:]
}

// merkleNodeHash hashes two sibling values into their parent.
func merkleNodeHash(left, right []byte) []byte {
	buf := make([]byte, 0, len(merkleDomain)+1+2*sha256.Size)
	buf = append(buf, merkleDomain...)
	buf = append(buf, 0x01)
	buf = append(buf, left...)
	buf = append(buf, right...)
	h := sha256.Sum256(buf)
	return h[:]
}

// MerkleRoot returns the Merkle root of the given leaves. The leaf count must
// be a power of two (the tree is balanced); empty input is an error.
func MerkleRoot(leaves [][]byte) ([32]byte, error) {
	var out [32]byte
	if len(leaves) == 0 {
		return out, errors.New("tx: merkle root of empty leaf set")
	}
	if len(leaves)&(len(leaves)-1) != 0 {
		return out, errors.New("tx: merkle tree leaf count must be a power of two")
	}
	level := make([][]byte, len(leaves))
	for i, l := range leaves {
		level[i] = merkleLeafHash(l)
	}
	for len(level) > 1 {
		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			next = append(next, merkleNodeHash(level[i], level[i+1]))
		}
		level = next
	}
	copy(out[:], level[0])
	return out, nil
}

// MerkleAuthPath returns the sibling hashes on the path from leaf `index` to
// the root, ordered bottom-up (the sibling of the leaf first, the sibling of
// the root's child last). Combined with the leaf value it recomputes the root.
func MerkleAuthPath(leaves [][]byte, index int) ([][32]byte, error) {
	if len(leaves) == 0 || len(leaves)&(len(leaves)-1) != 0 {
		return nil, errors.New("tx: merkle tree leaf count must be a power of two")
	}
	if index < 0 || index >= len(leaves) {
		return nil, errors.New("tx: merkle auth path index out of range")
	}
	level := make([][]byte, len(leaves))
	for i, l := range leaves {
		level[i] = merkleLeafHash(l)
	}
	path := make([][32]byte, 0, 8)
	for len(level) > 1 {
		sibling := index ^ 1
		var s [32]byte
		copy(s[:], level[sibling])
		path = append(path, s)
		next := make([][]byte, 0, len(level)/2)
		for i := 0; i < len(level); i += 2 {
			next = append(next, merkleNodeHash(level[i], level[i+1]))
		}
		level = next
		index /= 2
	}
	return path, nil
}

// MerkleVerify checks that `leaf` is the value at position `index` of a tree
// whose root is `root`, given the bottom-up authentication path `path` (the
// wire form: variable-length byte slices). The path length must equal the tree
// height (log2 of the leaf count).
func MerkleVerify(root [32]byte, leaf []byte, index int, numLeaves int, path [][]byte) bool {
	if numLeaves == 0 || numLeaves&(numLeaves-1) != 0 {
		return false
	}
	if index < 0 || index >= numLeaves {
		return false
	}
	height := 0
	for n := numLeaves; n > 1; n /= 2 {
		height++
	}
	if len(path) != height {
		return false
	}
	h := merkleLeafHash(leaf)
	for _, s := range path {
		if index&1 == 0 {
			h = merkleNodeHash(h, s)
		} else {
			h = merkleNodeHash(s, h)
		}
		index /= 2
	}
	var got [32]byte
	copy(got[:], h)
	return got == root
}
