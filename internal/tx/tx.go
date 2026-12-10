// Package tx defines the SealStore transaction wire format and the WOTS
// signing scheme.
//
// Transaction and account messages are protobuf messages generated from
// proto/sealstore/sealstore.proto (see the go:generate directive below). The
// wire form of a transaction is the protobuf-encoded Tx envelope, whose oneof
// selects the concrete payload — replacing the former hand-rolled binary codec.
//
// A payment is a single signed transaction: the wallet signs the canonical
// payment body with a Winternitz one-time signature (see wots.go) derived from
// its seed, and carries the WOTS root to rotate the account to for the next
// transaction.
//
//go:generate protoc --go_out=../.. --go_opt=paths=source_relative --proto_path=../.. proto/sealstore/sealstore.proto
package tx

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"

	"google.golang.org/protobuf/proto"

	"github.com/mkrzyzan/sealstore/proto/sealstore"
)

// Transfer, Payment, SignPaymentTx, RotateTreeBody, RotateTreeTx and ClaimSeq
// are the generated protobuf messages.
type (
	Transfer       = sealstore.Transfer
	Payment        = sealstore.Payment
	SignPaymentTx  = sealstore.SignPaymentTx
	RotateTreeBody = sealstore.RotateTreeBody
	RotateTreeTx   = sealstore.RotateTreeTx
	ClaimSeq       = sealstore.ClaimSeq
)

// Parse decodes a raw transaction (the Tx envelope) into the concrete payload.
func Parse(raw []byte) (*SignPaymentTx, *RotateTreeTx, *ClaimSeq, error) {
	var env sealstore.Tx
	if err := proto.Unmarshal(raw, &env); err != nil {
		return nil, nil, nil, fmt.Errorf("tx: malformed transaction: %w", err)
	}
	switch p := env.GetPayload().(type) {
	case *sealstore.Tx_SignPayment:
		return p.SignPayment, nil, nil, nil
	case *sealstore.Tx_RotateTree:
		return nil, p.RotateTree, nil, nil
	case *sealstore.Tx_ClaimSeq:
		return nil, nil, p.ClaimSeq, nil
	default:
		return nil, nil, nil, errors.New("tx: unknown or empty transaction")
	}
}

// EncodeTx wraps the payload in the Tx envelope and marshals it.
func EncodeTx(m *SignPaymentTx) ([]byte, error) {
	return proto.Marshal(&sealstore.Tx{Payload: &sealstore.Tx_SignPayment{SignPayment: m}})
}

// EncodeRotateTree wraps the payload in the Tx envelope and marshals it.
func EncodeRotateTree(m *RotateTreeTx) ([]byte, error) {
	return proto.Marshal(&sealstore.Tx{Payload: &sealstore.Tx_RotateTree{RotateTree: m}})
}

// EncodeClaimSeq wraps the payload in the Tx envelope and marshals it.
func EncodeClaimSeq(m *ClaimSeq) ([]byte, error) {
	return proto.Marshal(&sealstore.Tx{Payload: &sealstore.Tx_ClaimSeq{ClaimSeq: m}})
}

// PayHash is the hash of the canonical payment body. The canonical body is the
// deterministic protobuf encoding of Payment, so the wallet signs and the chain
// verifies the same bytes.
func PayHash(p *Payment) [32]byte {
	b, err := proto.Marshal(p)
	if err != nil {
		// Payment is a plain protobuf message; marshal cannot fail.
		panic(fmt.Sprintf("tx: marshal payment: %v", err))
	}
	return sha256.Sum256(b)
}

// SignDigest is the message a WOTS signature actually signs: the canonical
// payment body and the next_tree_root it rotates to, hashed together. Binding
// the rotation target into the signed digest prevents an attacker from taking
// a valid signed payment and substituting a different next_tree_root (e.g.
// garbage that would lock the account forever); any change to the body or
// next_tree_root invalidates the signature. Below the rotation threshold
// nextTreeRoot is empty, so the digest is just the body hash.
func SignDigest(p *Payment, nextTreeRoot []byte) [32]byte {
	body, err := proto.Marshal(p)
	if err != nil {
		panic(fmt.Sprintf("tx: marshal payment: %v", err))
	}
	buf := make([]byte, 0, len(body)+len(nextTreeRoot))
	buf = append(buf, body...)
	buf = append(buf, nextTreeRoot...)
	return sha256.Sum256(buf)
}

// RotateDigest is the message a RotateTreeTx signature signs: the canonical
// encoding of the rotation body (from, leaf, next_tree_root). Binding the
// rotation target and the reserve leaf into the signed digest prevents an
// attacker from substituting either.
func RotateDigest(b *RotateTreeBody) [32]byte {
	body, err := proto.Marshal(b)
	if err != nil {
		panic(fmt.Sprintf("tx: marshal rotate body: %v", err))
	}
	return sha256.Sum256(body)
}

// ClaimDigest is the message a ClaimSeq signature signs: the account and the
// sequence being reserved — and deliberately nothing else.
//
// It does not bind the settle message. That is a security property, not an
// omission: WOTS+ signing is deterministic in (seed, key index, digest), so two
// concurrent senders sharing a seed who claim the same sequence produce
// byte-identical signatures. Nothing cross-references, so the claim key cannot
// be recovered the way two different signatures under one one-time key would
// allow. Binding anything here would make the two claims differ and leak the
// claim key to anyone watching the mempool; the settle's own signature is the
// authorisation, which is why the old `commitment` field was removed rather
// than kept unused.
func ClaimDigest(from []byte, seq uint64) [32]byte {
	buf := make([]byte, 0, len(from)+8)
	buf = append(buf, from...)
	var sb [8]byte
	for i := 0; i < 8; i++ {
		sb[i] = byte(seq >> (8 * i))
	}
	buf = append(buf, sb[:]...)
	return sha256.Sum256(buf)
}

// hashLen is the length of a sha256 digest, the fixed-size payload of a commit.
const hashLen = 32

// ParseAddress validates a public account address: exactly 64 lowercase hex
// chars (a sha256 digest). The address IS the on-chain account key and the
// first WOTS root of the wallet that owns it; when the account is first created
// its auth hash P is seeded from the address itself — so the chain never
// invents a hash: funds credited to anything else would be locked forever (no
// one knows its WOTS preimage) or spendable by anyone (public string).
func ParseAddress(addr []byte) ([32]byte, error) {
	var out [32]byte
	if len(addr) != 2*hashLen {
		return out, fmt.Errorf("tx: address %q is not %d hex chars", addr, 2*hashLen)
	}
	for _, c := range addr {
		// hex.DecodeString alone would accept uppercase, which would let two
		// spellings of one address create two accounts.
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return out, fmt.Errorf("tx: address %q is not lowercase hex", addr)
		}
	}
	h, err := hex.DecodeString(string(addr))
	if err != nil || len(h) != hashLen {
		return out, fmt.Errorf("tx: address %q is not valid hex", addr)
	}
	copy(out[:], h)
	return out, nil
}
