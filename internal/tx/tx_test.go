package tx

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestParseEmpty(t *testing.T) {
	for _, raw := range [][]byte{nil, {}} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%v) succeeded, want error", raw)
		}
	}
}

func TestParseUnknownTag(t *testing.T) {
	if _, err := Parse([]byte{0x09, 0x01, 'k'}); err == nil {
		t.Error("Parse with unknown tag succeeded, want error")
	}
}

func TestParseTruncatedVarint(t *testing.T) {
	// Acct length prefix sets the continuation bit but is never completed.
	if _, err := Parse([]byte{byte(TxSignPayment), 0x80}); err == nil {
		t.Error("Parse with truncated length prefix succeeded, want error")
	}
}

func TestParseLengthExceedsData(t *testing.T) {
	// Declared acct length 5, but only 3 bytes follow the prefix.
	if _, err := Parse([]byte{byte(TxSignPayment), 0x05, 'k', 'e', 'y'}); err == nil {
		t.Error("Parse with over-long length prefix succeeded, want error")
	}
}

func TestParseOverflowVarint(t *testing.T) {
	// A 10-byte uvarint whose last byte is 0x02 overflows 64 bits; binary.Uvarint
	// reports it with a negative byte count, which readBytes must reject.
	prefix := bytes.Repeat([]byte{0xff}, 9)
	prefix = append(prefix, 0x02)
	raw := append([]byte{byte(TxSignPayment)}, prefix...)
	if _, err := Parse(raw); err == nil {
		t.Error("Parse with overflowing length prefix succeeded, want error")
	}
}

func TestParseRemovedTagsRejected(t *testing.T) {
	// The seal (commit/reveal), standalone-transfer, and old pay_commit/pay_reveal
	// tags are reserved: bytes carrying them must fail Parse as unknown tags.
	for _, tag := range []TxType{TxCommit, TxReveal, TxTransfer} {
		if _, err := Parse([]byte{byte(tag), 0x01, 'k'}); err == nil {
			t.Errorf("Parse with removed tag %d succeeded, want error", tag)
		}
	}
}

func TestParseSignPaymentShortNextRoot(t *testing.T) {
	// A valid body and sig length, but fewer than 32 trailing bytes for the root.
	body := Payment{From: []byte(hexAddr(0xab)), Seq: 1}
	raw := (&SignPaymentTx{Body: body, Sig: []byte{1, 2, 3}, NextRoot: [32]byte{}}).Marshal()
	raw = raw[:len(raw)-1]
	if _, err := Parse(raw); err == nil {
		t.Error("Parse with truncated next root succeeded, want error")
	}
}

// ---- signatureless payment scheme ----

// hexAddr returns a syntactically valid address: 64 lowercase hex chars built
// from a repeated byte pattern.
func hexAddr(b byte) string {
	return hex.EncodeToString(bytes.Repeat([]byte{b}, 32))
}

func TestParseAddress(t *testing.T) {
	valid := hexAddr(0x1f)
	raw := bytes.Repeat([]byte{0x1f}, 32)

	h, err := ParseAddress([]byte(valid))
	if err != nil {
		t.Fatalf("ParseAddress: %v", err)
	}
	if !bytes.Equal(h[:], raw) {
		t.Errorf("decoded = %x, want %x", h[:], raw)
	}

	bad := []string{
		"",                                     // empty
		"bob",                                  // not an address
		"1f1f",                                 // too short
		valid + "a",                            // too long
		string(bytes.Repeat([]byte("zz"), 32)), // 64 chars, not hex
		strings.ToUpper(valid),                 // uppercase is not canonical
	}
	for _, s := range bad {
		if _, err := ParseAddress([]byte(s)); err == nil {
			t.Errorf("ParseAddress(%q) succeeded, want error", s)
		}
	}
}

func TestRoundTripSignPayment(t *testing.T) {
	params := DefaultParams()
	seed := []byte("some-seed")
	body := Payment{From: []byte(hexAddr(0xaa)), Seq: 1, Transfers: []Transfer{{To: []byte(hexAddr(0xbb)), Amount: 10}}, Fee: 5}
	next := params.WOTSRoot(seed, 1)
	in := &SignPaymentTx{
		Body:     body,
		Sig:      params.WOTSSign(seed, 0, SignDigest(body, next)),
		NextRoot: next,
	}

	out, err := Parse(in.Marshal())
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	got, ok := out.(*SignPaymentTx)
	if !ok {
		t.Fatalf("Parse returned %T, want *SignPaymentTx", out)
	}
	if !bytes.Equal(got.Body.From, in.Body.From) || got.Body.Seq != in.Body.Seq || got.Body.Fee != in.Body.Fee {
		t.Errorf("Body = %+v, want %+v", got.Body, in.Body)
	}
	if len(got.Body.Transfers) != len(in.Body.Transfers) {
		t.Fatalf("transfer count = %d, want %d", len(got.Body.Transfers), len(in.Body.Transfers))
	}
	if !bytes.Equal(got.Sig, in.Sig) {
		t.Errorf("Sig = %x, want %x", got.Sig, in.Sig)
	}
	if !bytes.Equal(got.NextRoot[:], in.NextRoot[:]) {
		t.Errorf("NextRoot = %x, want %x", got.NextRoot, in.NextRoot)
	}
}

func TestPayHashDeterministic(t *testing.T) {
	p := Payment{From: []byte(hexAddr(0xab)), Seq: 1, Transfers: []Transfer{{To: []byte(hexAddr(0xcd)), Amount: 7}}, Fee: 2}
	if PayHash(p) != PayHash(p) {
		t.Error("PayHash not deterministic")
	}
	p2 := p
	p2.Fee = 99
	if PayHash(p) == PayHash(p2) {
		t.Error("PayHash unchanged despite body change")
	}
}