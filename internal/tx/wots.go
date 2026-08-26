package tx

import (
	"crypto/sha256"
	"encoding/binary"
	"errors"
)

// Winternitz One-Time Signature (WOTS) scheme used to authorise a payment.
//
// Unlike commit-reveal (which proved knowledge of a single hash preimage), a
// WOTS key lets the wallet sign an arbitrary payment body once: the signature
// is a set of hash-chain values that a verifier walks up to the stored root.
// Each signature burns that key pair, so the account rotates to a fresh WOTS
// root on every transaction (see processSignPayment in the app).
//
// Everything is derived deterministically from the wallet seed and the key
// index, so no secrets are stored on disk: the i-th key pair's root is
// `WOTSRoot(params, seed, i)` and the i-th signature is
// `WOTSSign(params, seed, i, digest)`.
//
// Parameters are tunable so the signature size and chunking can be
// experimented with later; the defaults hash 32-byte digests in 4-bit chunks.

// Params are the WOTS parameters. Zero value is unusable; use DefaultParams.
type Params struct {
	HashLen   int  // bytes per chain / of the digest (32)
	ChunkBits uint // bits per message chunk (4)
}

// DefaultParams returns the standard parameters: a sha256 digest split into
// 4-bit chunks, giving 64 message chunks plus a 3-chunk checksum.
func DefaultParams() Params {
	return Params{HashLen: 32, ChunkBits: 4}
}

// Base is the number of distinct chunk values (2^ChunkBits).
func (p Params) Base() int { return 1 << p.ChunkBits }

// ChainLen is the number of hashes in each WOTS chain (Base-1), and also the
// largest chunk value that can be signed.
func (p Params) ChainLen() int { return p.Base() - 1 }

// messageChunks is the number of chunks the digest splits into.
func (p Params) messageChunks() int { return p.HashLen * 8 / int(p.ChunkBits) }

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

// SigLen is the length in bytes of a WOTS signature.
func (p Params) SigLen() int { return p.numChains() * p.HashLen }

// Validate checks the parameters are sane and returns an error otherwise.
func (p Params) Validate() error {
	if p.HashLen <= 0 || p.HashLen*8%int(p.ChunkBits) != 0 {
		return errors.New("tx: wots digest length must be a whole number of chunks")
	}
	if p.ChunkBits < 2 || p.ChunkBits > 8 {
		return errors.New("tx: WOTS chunk size must be 2..8 bits")
	}
	if p.Base() > 256 || p.Base() == 1 {
		return errors.New("tx: WOTS base out of range")
	}
	return nil
}

// wotsDomain separates WOTS secret derivation from any other hash usage.
const wotsDomain = "sealstore-wots-v1"

// skAt derives the j-th chain secret for the key at index k:
//
//	sk = sha256("sealstore-wots-v1" || uvarint(k) || uvarint(j))
func (p Params) skAt(seed []byte, k, j uint64) [32]byte {
	buf := make([]byte, 0, len(wotsDomain)+2*binary.MaxVarintLen64+len(seed))
	buf = append(buf, wotsDomain...)
	buf = append(buf, seed...)
	var kb [binary.MaxVarintLen64]byte
	kn := binary.PutUvarint(kb[:], k)
	buf = append(buf, kb[:kn]...)
	var jb [binary.MaxVarintLen64]byte
	jn := binary.PutUvarint(jb[:], j)
	buf = append(buf, jb[:jn]...)
	return sha256.Sum256(buf)
}

// hashChain applies sha256 n times to x.
func hashChain(x []byte, n int) [32]byte {
	var h [32]byte
	copy(h[:], x)
	for i := 0; i < n; i++ {
		h = sha256.Sum256(h[:])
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
		h := hashChain(sk[:], p.ChainLen())
		pk = append(pk, h[:]...)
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
		h := hashChain(sk[:], p.ChainLen()-v)
		sig = append(sig, h[:]...)
	}
	return sig
}

// WOTSVerify checks that sig is a valid WOTS signature of digest under root. It
// reconstructs each chain's public value from the signature and confirms they
// hash to root. It needs no separate public key.
func (p Params) WOTSVerify(root [32]byte, digest [32]byte, sig []byte) bool {
	if len(sig) != p.SigLen() {
		return false
	}
	vals := p.chunkValues(digest)
	pk := make([]byte, 0, p.numChains()*p.HashLen)
	for j, v := range vals {
		chunk := sig[j*p.HashLen : (j+1)*p.HashLen]
		h := hashChain(chunk, v)
		pk = append(pk, h[:]...)
	}
	got := sha256.Sum256(pk)
	return got == root
}