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

func TestParseMalformed(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte("nonsense"),             // not a valid protobuf transaction
		[]byte{0x0a, 0x02, 0x00, 0x00}, // truncated embedded SignPaymentTx
	} {
		if _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%x) succeeded, want error", raw)
		}
	}
}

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
	body := &Payment{From: []byte(hexAddr(0xaa)), Seq: 1, Transfers: []*Transfer{{To: []byte(hexAddr(0xbb)), Amount: 10}}, Fee: 5}
	next := params.WOTSRoot(seed, 1)
	in := &SignPaymentTx{
		Body:     body,
		Sig:      params.WOTSSign(seed, 0, SignDigest(body, next[:])),
		NextRoot: next[:],
	}

	raw, err := EncodeTx(in)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	out, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !bytes.Equal(out.Body.From, in.Body.From) || out.Body.Seq != in.Body.Seq || out.Body.Fee != in.Body.Fee {
		t.Errorf("Body = %+v, want %+v", out.Body, in.Body)
	}
	if len(out.Body.Transfers) != len(in.Body.Transfers) {
		t.Fatalf("transfer count = %d, want %d", len(out.Body.Transfers), len(in.Body.Transfers))
	}
	if !bytes.Equal(out.Sig, in.Sig) {
		t.Errorf("Sig = %x, want %x", out.Sig, in.Sig)
	}
	if !bytes.Equal(out.NextRoot, in.NextRoot) {
		t.Errorf("NextRoot = %x, want %x", out.NextRoot, in.NextRoot)
	}
}

func TestPayHashDeterministic(t *testing.T) {
	p := &Payment{From: []byte(hexAddr(0xab)), Seq: 1, Transfers: []*Transfer{{To: []byte(hexAddr(0xcd)), Amount: 7}}, Fee: 2}
	if PayHash(p) != PayHash(p) {
		t.Error("PayHash not deterministic")
	}
	p2 := &Payment{From: p.From, Seq: p.Seq, Transfers: p.Transfers, Fee: 99}
	if PayHash(p) == PayHash(p2) {
		t.Error("PayHash unchanged despite body change")
	}
}
