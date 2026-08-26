// Package tx defines the binary wire format for SealStore transactions.
//
// SealStore's WOTS-signed payments are transmitted as typed structs marshaled
// to a pure binary form with the standard library's encoding/binary package.
// This package is the single source of truth for that format, shared by the
// ABCI app (state.go/accounts.go) and the CLI (cmd/sealstore-cli/main.go).
//
// A payment is a single signed transaction: the wallet signs the canonical
// payment body with a Winternitz one-time signature (see wots.go) derived from
// its seed, and carries the WOTS root to rotate the account to for the next
// transaction.
//
// Layout (all multi-byte lengths are uvarints; hashes are raw byte arrays, so
// there is no endianness in play):
//
//	SignPaymentTx: Tag(1) | Payment body | uvarint(len(sig)) | sig | 32 raw NextRoot bytes
package tx

import (
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
)

// TxType is the 1-byte leading tag of a serialized transaction.
type TxType uint8

const (
	TxUnknown   TxType = iota
	TxCommit           // reserved: the plain key/value seal tx was removed; the chain is payments-only
	TxReveal           // reserved: the plain key/value seal tx was removed; the chain is payments-only
	TxTransfer         // reserved: the standalone transfer tx was removed; funds move only via sign_payment
	TxSignPayment
)

// hashLen is the length of a sha256 digest, the fixed-size payload of a commit.
const hashLen = 32

// Message is any typed transaction that can be marshaled to its binary form.
type Message interface {
	Type() TxType
	Marshal() []byte
}

// ---- WOTS-signed payment scheme (accounts) ----

// Transfer is one credit leg of a payment body: pay `Amount` to the payee
// account at address `To` (64 lowercase hex chars).
type Transfer struct {
	To     []byte
	Amount uint64
}

// Payment is the signed payment body: who paid (their address), the sequence
// number, the credit legs, and the fee. Its canonical encoding (see
// EncodePayment) is what the WOTS signature binds.
type Payment struct {
	From      []byte
	Seq       uint64
	Transfers []Transfer
	Fee       uint64
}

// SignPaymentTx authorises a payment with a WOTS signature over the payment
// body. The account's stored auth hash is the WOTS root whose secret the
// signer knows; `Sig` verifies under that root, and `NextRoot` is the WOTS root
// to rotate the account to so the spent key cannot be reused.
type SignPaymentTx struct {
	Body     Payment
	Sig      []byte
	NextRoot [32]byte
}

func (m *SignPaymentTx) Type() TxType { return TxSignPayment }

func (m *SignPaymentTx) Marshal() []byte {
	body := EncodePayment(m.Body)
	buf := make([]byte, 1+len(body)+binary.MaxVarintLen64+len(m.Sig)+hashLen)
	n := 1
	buf[0] = byte(TxSignPayment)
	n += copy(buf[n:], body)
	n += binary.PutUvarint(buf[n:], uint64(len(m.Sig)))
	n += copy(buf[n:], m.Sig)
	n += copy(buf[n:], m.NextRoot[:])
	return buf[:n]
}

// Parse decodes a raw transaction into a typed Message.
func Parse(raw []byte) (Message, error) {
	if len(raw) < 1 {
		return nil, errors.New("tx: empty transaction")
	}
	switch TxType(raw[0]) {
	case TxSignPayment:
		return parseSignPayment(raw[1:])
	default:
		return nil, fmt.Errorf("tx: unknown type tag %d", raw[0])
	}
}

func parseSignPayment(b []byte) (*SignPaymentTx, error) {
	body, rest, err := readPayment(b)
	if err != nil {
		return nil, err
	}
	sig, rest, err := readBytes(rest)
	if err != nil {
		return nil, err
	}
	if len(rest) < hashLen {
		return nil, errors.New("tx: sign payment next root truncated")
	}
	var next [32]byte
	copy(next[:], rest[:hashLen])
	return &SignPaymentTx{Body: body, Sig: sig, NextRoot: next}, nil
}

// readPayment parses a canonical Payment and returns it plus the remaining bytes.
func readPayment(b []byte) (Payment, []byte, error) {
	var p Payment
	from, rest, err := readBytes(b)
	if err != nil {
		return p, nil, err
	}
	p.From = from
	p.Seq, rest, err = readUvar(rest)
	if err != nil {
		return p, nil, err
	}
	count, rest, err := readUvar(rest)
	if err != nil {
		return p, nil, err
	}
	p.Transfers = make([]Transfer, 0, count)
	for i := uint64(0); i < count; i++ {
		to, r, err := readBytes(rest)
		if err != nil {
			return p, nil, err
		}
		amt, r, err := readUvar(r)
		if err != nil {
			return p, nil, err
		}
		p.Transfers = append(p.Transfers, Transfer{To: to, Amount: amt})
		rest = r
	}
	p.Fee, rest, err = readUvar(rest)
	if err != nil {
		return p, nil, err
	}
	return p, rest, nil
}

// readUvar reads a single uvarint field, returning the value and the remainder.
func readUvar(b []byte) (uint64, []byte, error) {
	v, n := binary.Uvarint(b)
	if n <= 0 {
		return 0, nil, errors.New("tx: malformed uvarint field")
	}
	return v, b[n:], nil
}

// ---- canonical body encoding (single source of truth) ----

// EncodePayment is the canonical binary encoding of a Payment used for the wire
// form of a SignPaymentTx, so the wallet signs and the chain verifies the same
// bytes.
func EncodePayment(p Payment) []byte {
	s := varintSize(uint64(len(p.From))) + len(p.From)
	s += varintSize(p.Seq)
	s += varintSize(uint64(len(p.Transfers)))
	for _, tr := range p.Transfers {
		s += varintSize(uint64(len(tr.To))) + len(tr.To) + varintSize(tr.Amount)
	}
	s += varintSize(p.Fee)
	buf := make([]byte, s)
	n := 0
	n += binary.PutUvarint(buf[n:], uint64(len(p.From)))
	n += copy(buf[n:], p.From)
	n += binary.PutUvarint(buf[n:], p.Seq)
	n += binary.PutUvarint(buf[n:], uint64(len(p.Transfers)))
	for _, tr := range p.Transfers {
		n += binary.PutUvarint(buf[n:], uint64(len(tr.To)))
		n += copy(buf[n:], tr.To)
		n += binary.PutUvarint(buf[n:], tr.Amount)
	}
	n += binary.PutUvarint(buf[n:], p.Fee)
	return buf[:n]
}

// PayHash is the hash of the canonical payment body.
func PayHash(p Payment) [32]byte {
	return sha256.Sum256(EncodePayment(p))
}

// SignDigest is the message a WOTS signature actually signs: the canonical
// payment body and the NextRoot it rotates to, hashed together. Binding the
// rotation target into the signed digest prevents an attacker from taking a
// valid signed payment and substituting a different NextRoot (e.g. garbage
// that would lock the account forever); any change to the body or NextRoot
// invalidates the signature.
func SignDigest(p Payment, nextRoot [32]byte) [32]byte {
	body := EncodePayment(p)
	buf := make([]byte, 0, len(body)+hashLen)
	buf = append(buf, body...)
	buf = append(buf, nextRoot[:]...)
	return sha256.Sum256(buf)
}

// varintSize returns an upper bound for the encoded size of v.
func varintSize(v uint64) int { return binary.MaxVarintLen64 }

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

// readBytes reads a uvarint length prefix and returns that many bytes plus the
// remainder. n<=0 covers both truncation (n==0) and varint overflow (n<0); the
// bounds check rejects lengths that exceed the remaining data.
func readBytes(b []byte) (val, rest []byte, err error) {
	l, n := binary.Uvarint(b)
	if n <= 0 {
		return nil, nil, errors.New("tx: malformed length prefix")
	}
	if l > uint64(len(b)-n) {
		return nil, nil, errors.New("tx: length prefix exceeds remaining data")
	}
	end := n + int(l)
	return b[n:end], b[end:], nil
}