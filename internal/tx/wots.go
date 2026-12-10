package tx

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Winternitz One-Time Signature (WOTS+) scheme used to authorise a payment.
//
// Unlike commit-reveal (which proved knowledge of a single hash preimage), a
// WOTS key lets the wallet sign an arbitrary payment body once: the signature
// is a set of hash-chain values that a verifier walks up to the stored root.
// Each signature burns that key pair, so the account rotates to a fresh WOTS
// root on every transaction (see processSignPayment in the app).
//
// Keys are packed into Merkle trees (see merkle.go): a tree of TreeSize WOTS+
// roots is derived from the seed, and the account's auth hash P is the tree
// root. Spending a leaf proves membership with a Merkle authentication path
// instead of rotating a single root; when the payment leaves of a tree run
// low, the account rotates to a fresh tree (see RotateTreeTx).
//
// Everything is derived deterministically from the wallet seed and the key
// index, so no secrets are stored on disk: the i-th key pair's root is
// `WOTSRoot(params, seed, i)` and the i-th signature is
// `WOTSSign(params, seed, i, digest)`.
//
// Two lengths are independent, as they must be for security:
//
//   - DigestLen: the signed message digest (always 32 bytes, sha256). It needs
//     collision resistance, so it stays 256-bit even though the chains shrink.
//   - HashLen: the WOTS+ internal chain output length `n` (default 24 bytes).
//     The chain needs only one-wayness, not collision resistance, so `n` is
//     smaller than the digest: 24-byte chains retain 192-bit classical and
//     96-bit Grover preimage resistance, matching the intended security level
//     of the address format. The digest stays 32 bytes because it does need
//     collision resistance.
//
// Parameters are tunable so the signature size and chunking can be
// experimented with later; the defaults sign 32-byte digests over 24-byte
// chains in 8-bit chunks.

// Params are the WOTS parameters. Zero value is unusable; use DefaultParams.
type Params struct {
	DigestLen int  // message digest length in bytes (32, sha256)
	HashLen   int  // WOTS+ internal chain output length, n (24)
	ChunkBits uint // bits per message chunk (8)

	// TreeSize is the number of WOTS+ roots packed into one Merkle tree
	// (256). The tree root is the account's auth hash P; spending a leaf
	// proves membership with a Merkle authentication path.
	TreeSize int
	// ClaimSize is the number of leading leaves reserved for Claim messages,
	// counted from leaf 0. Leaves [0, ClaimSize) are the relaxed claim region,
	// used only to reserve the sequence for a follow-up critical message;
	// leaves [ClaimSize, TreeSize) are the critical transaction region, used
	// to sign payments and rotations. For a send at sequence s the claim key
	// is at leaf s%ClaimSize and the settle key at ClaimSize+(s%TxSize), both
	// in the tree s/ClaimSize, so claim and settle share the stored root P.
	ClaimSize int
}

// DefaultParams returns the standard parameters: a sha256 digest split into
// 8-bit chunks over 24-byte WOTS+ chains, giving 32 message chunks plus a
// 2-chunk checksum, packed 256 per Merkle tree with a 128/128 claim/transaction
// split. A signature is 34*24 = 816 bytes; the tree root, and therefore the
// address, stays 32 bytes.
func DefaultParams() Params {
	return Params{DigestLen: 32, HashLen: 24, ChunkBits: 8, TreeSize: 256, ClaimSize: 128}
}

// Base is the number of distinct chunk values (2^ChunkBits).
func (p Params) Base() int { return 1 << p.ChunkBits }

// ChainLen is the number of hashes in each WOTS chain (Base-1), and also the
// largest chunk value that can be signed.
func (p Params) ChainLen() int { return p.Base() - 1 }

// messageChunks is the number of chunks the digest splits into.
func (p Params) messageChunks() int { return p.DigestLen * 8 / int(p.ChunkBits) }

// checksumChunks is how many Base-ary digits encode the checksum
// ceil(log_Base(messageChunks * ChainLen)).
func (p Params) checksumChunks() int {
	// Number of Base-ary digits needed to represent maxSum = n*(Base-1).
	maxSum := p.messageChunks() * p.ChainLen()
	digits := 0
	for s := maxSum; s > 0; s /= p.Base() {
		digits++
	}
	if digits == 0 {
		digits = 1
	}
	return digits
}

// numChains is the total number of WOTS chains (message + checksum chunks).
func (p Params) numChains() int { return p.messageChunks() + p.checksumChunks() }

// NumChains exposes the derived chain count for callers outside the package
// (benchmarks, the demo, cost accounting). It is always messageChunks +
// checksumChunks, so it is a property of the parameters, not a tunable.
func (p Params) NumChains() int { return p.numChains() }

// TxSize is the number of leaves in the critical transaction region.
func (p Params) TxSize() int { return p.TreeSize - p.ClaimSize }

// ClaimLeaf returns the in-tree claim-region leaf for the send at sequence s.
func (p Params) ClaimLeaf(s uint64) int { return int(s % uint64(p.ClaimSize)) }

// TxLeaf returns the in-tree transaction-region leaf for the send at sequence
// s. Claim and settle for one send share a tree, so they verify against the
// same stored root P.
func (p Params) TxLeaf(s uint64) int { return p.ClaimSize + int(s%uint64(p.TxSize())) }

// TreeOf returns the Merkle tree index containing the send at sequence s.
func (p Params) TreeOf(s uint64) uint64 { return s / uint64(p.ClaimSize) }

// ClaimKeyIndex returns the global key index of the claim WOTS key for send s.
func (p Params) ClaimKeyIndex(s uint64) uint64 {
	return p.TreeOf(s)*uint64(p.TreeSize) + uint64(p.ClaimLeaf(s))
}

// TxKeyIndex returns the global key index of the transaction WOTS key for
// send s.
func (p Params) TxKeyIndex(s uint64) uint64 {
	return p.TreeOf(s)*uint64(p.TreeSize) + uint64(p.TxLeaf(s))
}

// AtRotationBound reports whether send s is the last transaction leaf of its
// tree, i.e. the settle must carry next_tree_root and P must rotate.
func (p Params) AtRotationBound(s uint64) bool {
	return p.ClaimLeaf(s) == p.ClaimSize-1
}

// SigLen is the length in bytes of a WOTS signature.
func (p Params) SigLen() int { return p.numChains() * p.HashLen }

// Validate checks the parameters are sane and returns an error otherwise.
func (p Params) Validate() error {
	if p.DigestLen <= 0 || p.DigestLen*8%int(p.ChunkBits) != 0 {
		return errors.New("tx: WOTS digest length must be a whole number of chunks")
	}
	if p.HashLen <= 0 {
		return errors.New("tx: WOTS internal hash length must be positive")
	}
	if p.ChunkBits < 2 || p.ChunkBits > 8 {
		return errors.New("tx: WOTS chunk size must be 2..8 bits")
	}
	if p.Base() > 256 || p.Base() == 1 {
		return errors.New("tx: WOTS base out of range")
	}
	if p.TreeSize <= 0 || p.TreeSize&(p.TreeSize-1) != 0 {
		return errors.New("tx: WOTS tree size must be a positive power of two")
	}
	if p.ClaimSize <= 0 || p.ClaimSize >= p.TreeSize {
		return errors.New("tx: WOTS claim region must be in (0, tree size)")
	}
	return nil
}

// wotsDomain separates WOTS+ secret derivation from any other hash usage. It
// carries a "v2" marker: v1 was classic WOTS, and v2 first switched to WOTS+
// with 32-byte chains; the internal chain length is now 16 bytes, so v2 also
// invalidates those earlier WOTS+ roots. Upgrading is always a hard break.
const wotsDomain = "sealstore-wots+-v2"

// wotsPlusMaskDomain separates the public per-position bitmask derivation.
const wotsPlusMaskDomain = "sealstore-wots+-mask-v1"

// wotsPlusKeyDomain separates the per-chain keyed-F key derivation.
const wotsPlusKeyDomain = "sealstore-wots+-key-v1"

// skAt derives the j-th chain secret for the key at index k, truncated to the
// internal chain length n:
//
//	sk = sha256("sealstore-wots+-v2" || uvarint(k) || uvarint(j))[:n]
func (p Params) skAt(seed []byte, k, j uint64) []byte {
	buf := make([]byte, 0, len(wotsDomain)+2*binary.MaxVarintLen64+len(seed))
	buf = append(buf, wotsDomain...)
	buf = append(buf, seed...)
	var kb [binary.MaxVarintLen64]byte
	kn := binary.PutUvarint(kb[:], k)
	buf = append(buf, kb[:kn]...)
	var jb [binary.MaxVarintLen64]byte
	jn := binary.PutUvarint(jb[:], j)
	buf = append(buf, jb[:jn]...)
	h := sha256.Sum256(buf)
	return h[:p.HashLen]
}

// wotsPlusMask returns the public random bitmask for chain position i (1-based),
// truncated to n bytes and identical for every key. Masks randomise the input
// before each keyed step, which is what distinguishes WOTS+ from classic WOTS.
func (p Params) wotsPlusMask(i uint64) []byte {
	buf := make([]byte, 0, len(wotsPlusMaskDomain)+binary.MaxVarintLen64)
	buf = append(buf, wotsPlusMaskDomain...)
	var ib [binary.MaxVarintLen64]byte
	n := binary.PutUvarint(ib[:], i)
	buf = append(buf, ib[:n]...)
	h := sha256.Sum256(buf)
	return h[:p.HashLen]
}

// wotsPlusKey returns the public constant that keys the WOTS+ one-way function
// F, truncated to n bytes. Unlike the chain secrets, this must be known to the
// verifier (which only holds the root, not the seed), so it is a fixed value
// shared by every chain — exactly as SPHINCS+ keys F with a public seed.
// Security rests on the per-position random masks plus the one-wayness of
// sha256, not on this key being secret.
func (p Params) wotsPlusKey() []byte {
	h := sha256.Sum256([]byte(wotsPlusKeyDomain))
	return h[:p.HashLen]
}

// wotsPlusStep is the keyed one-way function F for one chain step. It hashes
// the masked (XOR-ed) previous value with the key, truncated to n bytes:
//
//	F(key, r, x) = sha256( key || (x XOR r) )[:n]
func (p Params) wotsPlusStep(key, r, x []byte) []byte {
	masked := make([]byte, p.HashLen)
	for b := 0; b < p.HashLen; b++ {
		masked[b] = x[b] ^ r[b]
	}
	buf := make([]byte, 0, 2*p.HashLen)
	buf = append(buf, key...)
	buf = append(buf, masked...)
	h := sha256.Sum256(buf)
	return h[:p.HashLen]
}

// applyChain computes c_{to}(x) for a WOTS+ chain, applying steps from+1..to
// (1-based positions, so masks r_{from+1}..r_to are used). from/to let a
// verifier resume a partial chain at exactly the right mask positions, which
// classic WOTS's "hash n more times" could not express. Every value is n bytes.
func (p Params) applyChain(x []byte, from, to int) []byte {
	key := p.wotsPlusKey()
	h := x
	for i := from + 1; i <= to; i++ {
		r := p.wotsPlusMask(uint64(i))
		h = p.wotsPlusStep(key, r, h)
	}
	return h
}

// chunkValues splits the digest plus its checksum into per-chain chunk values
// in [0, Base). The first messageChunks values come from the digest; the last
// checksumChunks encode the checksum (which rises when message values fall).
func (p Params) chunkValues(digest [32]byte) []int {
	n := p.messageChunks()
	mask := p.Base() - 1
	vals := make([]int, 0, p.numChains())

	// Read the digest as little-endian chunks of ChunkBits bits.
	bit := 0
	for c := 0; c < n; c++ {
		byteIdx := bit / 8
		bitIdx := bit % 8
		var v int
		if bitIdx+int(p.ChunkBits) <= 8 {
			v = int(digest[byteIdx] >> bitIdx & byte(mask))
		} else {
			// Chunk straddles a byte boundary.
			lo := int(digest[byteIdx]) >> bitIdx
			hi := int(digest[byteIdx+1]) << (8 - bitIdx)
			v = (lo | hi) & mask
		}
		vals = append(vals, v)
		bit += int(p.ChunkBits)
	}

	// Checksum: sum of (ChainLen - value) over message chunks, in base-Base.
	var sum uint64
	for _, x := range vals {
		sum += uint64(p.ChainLen() - x)
	}
	for c := 0; c < p.checksumChunks(); c++ {
		vals = append(vals, int(sum%uint64(p.Base())))
		sum /= uint64(p.Base())
	}
	return vals
}

// WOTSRoot returns the public root hash of the key pair derived from seed at
// index k. It is the value the chain stores as the account's auth hash, and for
// k=0 it is the account id (the address).
func (p Params) WOTSRoot(seed []byte, k uint64) [32]byte {
	pk := make([]byte, 0, p.numChains()*p.HashLen)
	for j := uint64(0); j < uint64(p.numChains()); j++ {
		sk := p.skAt(seed, k, j)
		h := p.applyChain(sk, 0, p.ChainLen())
		pk = append(pk, h...)
	}
	return sha256.Sum256(pk)
}

// WOTSSign signs a 32-byte digest with the key at index k, returning a
// signature of len == p.SigLen(). The signature reveals a partial chain for
// each chunk; combined with the stored root it is enough to verify without
// sending the public key.
func (p Params) WOTSSign(seed []byte, k uint64, digest [32]byte) []byte {
	vals := p.chunkValues(digest)
	sig := make([]byte, 0, p.SigLen())
	for j, v := range vals {
		sk := p.skAt(seed, k, uint64(j))
		h := p.applyChain(sk, 0, p.ChainLen()-v)
		sig = append(sig, h...)
	}
	return sig
}

// WOTSPublicKey reconstructs the WOTS+ public key (the root) from a signature
// of digest, without needing the seed. The bool reports whether the signature
// had the expected length; a malformed signature yields the zero root and
// false. Callers compare the returned root against the key they expect.
func (p Params) WOTSPublicKey(digest [32]byte, sig []byte) ([32]byte, bool) {
	var out [32]byte
	if len(sig) != p.SigLen() {
		return out, false
	}
	vals := p.chunkValues(digest)
	pk := make([]byte, 0, p.numChains()*p.HashLen)
	for j, v := range vals {
		chunk := sig[j*p.HashLen : (j+1)*p.HashLen]
		h := p.applyChain(chunk, p.ChainLen()-v, p.ChainLen())
		pk = append(pk, h...)
	}
	return sha256.Sum256(pk), true
}

// WOTSVerify checks that sig is a valid WOTS signature of digest under root. It
// reconstructs each chain's public value from the signature and confirms they
// hash to root. It needs no separate public key.
func (p Params) WOTSVerify(root [32]byte, digest [32]byte, sig []byte) bool {
	got, ok := p.WOTSPublicKey(digest, sig)
	return ok && got == root
}

// ---- Merkle trees of WOTS+ roots ----

// treeLeaves returns the TreeSize WOTS+ roots of the tree at index `tree`,
// leaf j being the key derived at global index tree*TreeSize + j. Every leaf
// is derived deterministically from the seed, so the wallet can rebuild the
// tree (and any auth path) on demand without storing it.
func (p Params) treeLeaves(seed []byte, tree uint64) [][]byte {
	leaves := make([][]byte, p.TreeSize)
	for j := 0; j < p.TreeSize; j++ {
		r := p.WOTSRoot(seed, tree*uint64(p.TreeSize)+uint64(j))
		leaves[j] = r[:]
	}
	return leaves
}

// WOTSTreeRoot returns the Merkle root of the WOTS+ tree at index `tree`: the
// hash committing to all TreeSize WOTS+ roots derived from seed. For tree 0 it
// is the account id (the address); the chain stores it as the account's auth
// hash P.
func (p Params) WOTSTreeRoot(seed []byte, tree uint64) [32]byte {
	root, err := MerkleRoot(p.treeLeaves(seed, tree))
	if err != nil {
		// TreeSize is validated to be a positive power of two, so the Merkle
		// tree always builds.
		panic(err)
	}
	return root
}

// WOTSTreeAuthPath returns the bottom-up Merkle authentication path proving
// that the WOTS+ root at leaf `leaf` of the tree at index `tree` is committed
// to by WOTSTreeRoot(seed, tree). The wallet sends it with a signature made
// by that leaf's key.
func (p Params) WOTSTreeAuthPath(seed []byte, tree uint64, leaf int) [][32]byte {
	path, err := MerkleAuthPath(p.treeLeaves(seed, tree), leaf)
	if err != nil {
		panic(err)
	}
	return path
}
