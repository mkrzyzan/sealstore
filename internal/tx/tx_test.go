package tx

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func TestParseEmpty(t *testing.T) {
	for _, raw := range [][]byte{nil, {}} {
		if _, _, _, err := Parse(raw); err == nil {
			t.Errorf("Parse(%v) succeeded, want error", raw)
		}
	}
}

func TestParseMalformed(t *testing.T) {
	for _, raw := range [][]byte{
		[]byte("nonsense"),             // not a valid protobuf transaction
		[]byte{0x0a, 0x02, 0x00, 0x00}, // truncated embedded SignPaymentTx
	} {
		if _, _, _, err := Parse(raw); err == nil {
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
	next := params.WOTSTreeRoot(seed, 1)
	path := params.WOTSTreeAuthPath(seed, 0, 0)
	in := &SignPaymentTx{
		Body:         body,
		Sig:          params.WOTSSign(seed, 0, SignDigest(body, next[:])),
		AuthPath:     authPathBytesForTest(path),
		NextTreeRoot: next[:],
	}

	raw, err := EncodeTx(in)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	out, _, _, err := Parse(raw)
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
	if len(out.AuthPath) != len(in.AuthPath) {
		t.Errorf("AuthPath len = %d, want %d", len(out.AuthPath), len(in.AuthPath))
	}
	for i := range in.AuthPath {
		if !bytes.Equal(out.AuthPath[i], in.AuthPath[i]) {
			t.Errorf("AuthPath[%d] = %x, want %x", i, out.AuthPath[i], in.AuthPath[i])
		}
	}
	if !bytes.Equal(out.NextTreeRoot, in.NextTreeRoot) {
		t.Errorf("NextTreeRoot = %x, want %x", out.NextTreeRoot, in.NextTreeRoot)
	}
}

func TestRoundTripRotateTree(t *testing.T) {
	params := DefaultParams()
	seed := []byte("some-seed")
	next := params.WOTSTreeRoot(seed, 1)
	body := &RotateTreeBody{
		From:         []byte(hexAddr(0xaa)),
		Seq:          128,
		NextTreeRoot: next[:],
	}
	path := params.WOTSTreeAuthPath(seed, 1, params.TxLeaf(128))
	in := &RotateTreeTx{
		Body:     body,
		Sig:      params.WOTSSign(seed, params.TxKeyIndex(128), RotateDigest(body)),
		AuthPath: authPathBytesForTest(path),
	}

	raw, err := EncodeRotateTree(in)
	if err != nil {
		t.Fatalf("EncodeRotateTree: %v", err)
	}
	_, out, _, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !bytes.Equal(out.Body.From, in.Body.From) || out.Body.Seq != in.Body.Seq {
		t.Errorf("Body = %+v, want %+v", out.Body, in.Body)
	}
	if !bytes.Equal(out.Body.NextTreeRoot, in.Body.NextTreeRoot) {
		t.Errorf("NextTreeRoot = %x, want %x", out.Body.NextTreeRoot, in.Body.NextTreeRoot)
	}
	if !bytes.Equal(out.Sig, in.Sig) {
		t.Errorf("Sig = %x, want %x", out.Sig, in.Sig)
	}
	if len(out.AuthPath) != len(in.AuthPath) {
		t.Errorf("AuthPath len = %d, want %d", len(out.AuthPath), len(in.AuthPath))
	}
}

func TestRoundTripClaimSeq(t *testing.T) {
	params := DefaultParams()
	seed := []byte("some-seed")
	from := []byte(hexAddr(0xaa))
	commitment := [32]byte{0x0f, 0x1e}
	seq := uint64(1)
	digest := ClaimDigest(from, seq, commitment[:])
	path := params.WOTSTreeAuthPath(seed, 0, params.ClaimLeaf(seq))
	in := &ClaimSeq{
		From:       from,
		Seq:        seq,
		Commitment: commitment[:],
		Sig:        params.WOTSSign(seed, params.ClaimKeyIndex(seq), digest),
		AuthPath:   authPathBytesForTest(path),
	}

	raw, err := EncodeClaimSeq(in)
	if err != nil {
		t.Fatalf("EncodeClaimSeq: %v", err)
	}
	_, _, out, err := Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if !bytes.Equal(out.From, in.From) || out.Seq != in.Seq {
		t.Errorf("Body = %+v, want %+v", out, in)
	}
	if !bytes.Equal(out.Commitment, in.Commitment) {
		t.Errorf("Commitment = %x, want %x", out.Commitment, in.Commitment)
	}
	if !bytes.Equal(out.Sig, in.Sig) {
		t.Errorf("Sig = %x, want %x", out.Sig, in.Sig)
	}
	if len(out.AuthPath) != len(in.AuthPath) {
		t.Errorf("AuthPath len = %d, want %d", len(out.AuthPath), len(in.AuthPath))
	}
}

// authPathBytesForTest converts a fixed-size auth path into the wire form.
func authPathBytesForTest(path [][32]byte) [][]byte {
	out := make([][]byte, len(path))
	for i, p := range path {
		out[i] = p[:]
	}
	return out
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
