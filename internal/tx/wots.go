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
// Everything is derived deterministically from the wallet seed and the key
// index, so no secrets are stored on disk: the i-th key pair's root is
// `WOTSRoot(params, seed, i)` and the i-th signature is
// `WOTSSign(params, seed, i, digest)`.
//
// Two lengths are independent, as they must be for security:
//
//   - DigestLen: the signed message digest (always 32 bytes, sha256). It needs
//     collision resistance, so it stays 256-bit even though the chains shrink.
//   - HashLen: the WOTS+ internal chain output length `n` (default 16 bytes).
//     The chain only needs one-wayness, so `n` can be half the digest. Because
//     each step is keyed and masked, the smaller `n` does not weaken the scheme
//     the way it would in classic WOTS.
//
// Parameters are tunable so the signature size and chunking can be
// experimented with later; the defaults sign 32-byte digests over 16-byte
// chains in 8-bit chunks.

// Params are the WOTS parameters. Zero value is unusable; use DefaultParams.
type Params struct {
	DigestLen int  // message digest length in bytes (32, sha256)
	HashLen   int  // WOTS+ internal chain output length, n (16)
	ChunkBits uint // bits per message chunk (8)
}

// DefaultParams returns the standard parameters: a sha256 digest split into
// 8-bit chunks over 16-byte WOTS+ chains, giving 32 message chunks plus a
// 2-chunk checksum.
func DefaultParams() Params {
	return Params{DigestLen: 32, HashLen: 16, ChunkBits: 8}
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
		h := p.applyChain(chunk, p.ChainLen()-v, p.ChainLen())
		pk = append(pk, h...)
	}
	got := sha256.Sum256(pk)
	return got == root
}