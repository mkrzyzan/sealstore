package app

import (
	"bytes"
	"context"
	"encoding/hex"
	"fmt"
	"strings"
	"testing"

	abcitypes "github.com/cometbft/cometbft/abci/types"
	"github.com/dgraph-io/badger/v3"
	"google.golang.org/protobuf/proto"

	"sealstore/internal/tx"
)

// newTestApp opens an in-memory Badger instance so tests touch no filesystem.
func newTestApp(t *testing.T) *SealStoreApp {
	t.Helper()
	db, err := badger.Open(badger.DefaultOptions("").WithInMemory(true))
	if err != nil {
		t.Fatalf("opening in-memory badger: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return SealstoreAbciApp(db)
}

// apply runs a block of txs through FinalizeBlock, then Commit to flush to the
// DB, and returns the FinalizeBlock response (mirrors the real ABCI flow).
func apply(t *testing.T, app *SealStoreApp, txs ...[]byte) *abcitypes.ResponseFinalizeBlock {
	t.Helper()
	resp, err := app.FinalizeBlock(context.Background(), &abcitypes.RequestFinalizeBlock{Txs: txs})
	if err != nil {
		t.Fatalf("FinalizeBlock: %v", err)
	}
	if _, err := app.Commit(context.Background(), &abcitypes.RequestCommit{}); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return resp
}

// query looks up a key through the app's Query handler.
func query(t *testing.T, app *SealStoreApp, key []byte) *abcitypes.ResponseQuery {
	t.Helper()
	resp, err := app.Query(context.Background(), &abcitypes.RequestQuery{Data: key})
	if err != nil {
		t.Fatalf("Query(%q): %v", key, err)
	}
	return resp
}

// ---- WOTS payment scheme helpers ----

// acctKey builds the on-chain key of the account at address addr.
func acctKey(addr string) []byte { return []byte("a/" + addr) }

// wotsRoot returns the WOTS root for the wallet seed at key index k.
func wotsRoot(seed string, k uint64) [32]byte {
	return tx.DefaultParams().WOTSRoot([]byte(seed), k)
}

// addrFor returns the address (account id) of a wallet seed: its first WOTS root.
func addrFor(seed string) string {
	r := wotsRoot(seed, 0)
	return hex.EncodeToString(r[:])
}

// genesisFor builds a genesis app_state crediting the given accounts, given
// as address/balance pairs: genesisFor(bob, 100, eve, 0).
func genesisFor(pairs ...any) string {
	var b strings.Builder
	b.WriteString(`{"accounts":[`)
	for i := 0; i+1 < len(pairs); i += 2 {
		if i > 0 {
			b.WriteByte(',')
		}
		fmt.Fprintf(&b, `{"address":%q,"balance":%d}`, pairs[i], pairs[i+1])
	}
	b.WriteString("]}")
	return b.String()
}

// initChain runs InitChain with the given genesis app_state JSON.
func initChain(t *testing.T, app *SealStoreApp, appState string) {
	t.Helper()
	if _, err := app.InitChain(context.Background(), &abcitypes.RequestInitChain{AppStateBytes: []byte(appState)}); err != nil {
		t.Fatalf("InitChain: %v", err)
	}
}

// signedTx builds a WOTS-signed SignPaymentTx from the wallet `seed`: the body
// sequence is `seq` and the signing key index is seq-1 (the account's current
// WOTS root at index seq-1 must equal the stored P).
func signedTx(seed string, seq uint64, transfers []*tx.Transfer, fee uint64) []byte {
	from := addrFor(seed)
	body := &tx.Payment{From: []byte(from), Seq: seq, Transfers: transfers, Fee: fee}
	params := tx.DefaultParams()
	index := seq - 1
	next := params.WOTSRoot([]byte(seed), index+1)
	msg := &tx.SignPaymentTx{
		Body:     body,
		Sig:      params.WOTSSign([]byte(seed), index, tx.SignDigest(body, next[:])),
		NextRoot: next[:],
	}
	raw, err := tx.EncodeTx(msg)
	if err != nil {
		panic(err)
	}
	return raw
}

// validSignTxs returns a single well-formed signed payment tx from the wallet at
// `seed` — enough for mempool-style validity checks, which only require a
// successful Parse.
func validSignTxs(seed string) [][]byte {
	to := addrFor("payee-seed")
	transfers := []*tx.Transfer{{To: []byte(to), Amount: 1}}
	return [][]byte{signedTx(seed, 1, transfers, 0)}
}

// applyCode runs one block and returns the first tx's exec code (0 = accepted).
func applyCode(t *testing.T, app *SealStoreApp, raw []byte) uint32 {
	t.Helper()
	return apply(t, app, raw).TxResults[0].Code
}

func TestIsValid(t *testing.T) {
	app := newTestApp(t)

	for _, raw := range validSignTxs("mempool-seed") {
		if code := app.isValid(raw); code != 0 {
			t.Errorf("isValid(%x) = %d, want 0", raw, code)
		}
	}

	invalid := [][]byte{
		nil,
		[]byte("nonsense"),             // not a valid protobuf transaction
		[]byte{0x0a, 0x02, 0x00, 0x00}, // truncated embedded SignPaymentTx
	}
	for _, raw := range invalid {
		if code := app.isValid(raw); code == 0 {
			t.Errorf("isValid(%x) = 0, want nonzero", raw)
		}
	}
}

func TestMalformedRejected(t *testing.T) {
	app := newTestApp(t)

	for _, raw := range [][]byte{
		[]byte("nonsense"),             // not a valid protobuf transaction
		[]byte{0x0a, 0x02, 0x00, 0x00}, // truncated embedded SignPaymentTx
	} {
		if resp := apply(t, app, raw); resp.TxResults[0].Code == 0 {
			t.Errorf("malformed tx %x: code = 0, want nonzero", raw)
		}
	}
}

func TestCheckTxValidates(t *testing.T) {
	app := newTestApp(t)
	ctx := context.Background()

	for _, raw := range validSignTxs("checktx-seed") {
		resp, err := app.CheckTx(ctx, &abcitypes.RequestCheckTx{Tx: raw})
		if err != nil {
			t.Fatalf("CheckTx(%x): %v", raw, err)
		}
		if resp.Code != 0 {
			t.Errorf("CheckTx(%x) code = %d, want 0", raw, resp.Code)
		}
	}

	invalid := [][]byte{[]byte("nonsense")}
	for _, raw := range invalid {
		resp, err := app.CheckTx(ctx, &abcitypes.RequestCheckTx{Tx: raw})
		if err != nil {
			t.Fatalf("CheckTx(%x): %v", raw, err)
		}
		if resp.Code == 0 {
			t.Errorf("CheckTx(%x) code = 0, want nonzero", raw)
		}
	}
}

func accountState(t *testing.T, app *SealStoreApp, addr string) *AccountState {
	t.Helper()
	q := query(t, app, acctKey(addr))
	if q.Log != "exists" {
		t.Fatalf("account %q missing: %q", addr, q.Log)
	}
	got, err := unmarshalAccount(q.Value)
	if err != nil {
		t.Fatalf("account %q decode: %v", addr, err)
	}
	return got
}

func TestInitChainPreCredits(t *testing.T) {
	app := newTestApp(t)
	alice, bob := addrFor("alice-seed"), addrFor("bob-seed")

	initChain(t, app, genesisFor(alice, 1000000, bob, 5))

	a := accountState(t, app, alice)
	if a.Balance != 1000000 || a.Seq != 0 {
		t.Errorf("alice = %d/%d, want 1000000/0", a.Balance, a.Seq)
	}
	aliceRoot := wotsRoot("alice-seed", 0)
	if !bytes.Equal(a.P, aliceRoot[:]) {
		t.Errorf("alice P = %x, want her first WOTS root", a.P)
	}
	b := accountState(t, app, bob)
	if b.Balance != 5 {
		t.Errorf("bob balance = %d, want 5", b.Balance)
	}

	// A pre-credited account is immediately spendable via a WOTS-signed payment.
	if code := applyCode(t, app, signedTx("alice-seed", 1, []*tx.Transfer{{To: []byte(bob), Amount: 7}}, 1)); code != 0 {
		t.Fatalf("spend from genesis account rejected: code = %d", code)
	}
	b2 := accountState(t, app, bob)
	if b2.Balance != 5+7 {
		t.Errorf("bob balance after payment = %d, want %d", b2.Balance, 5+7)
	}
}

func TestInitChainValidates(t *testing.T) {
	ctx := context.Background()

	for _, tc := range []struct {
		name     string
		appState string
	}{
		{"bad address", `{"accounts":[{"address":"bob","balance":1}]}`},
		{"uppercase address", fmt.Sprintf(`{"accounts":[{"address":%q,"balance":1}]}`, strings.ToUpper(addrFor("x")))},
		{"malformed json", `{"accounts":`},
	} {
		app := newTestApp(t)
		_, err := app.InitChain(ctx, &abcitypes.RequestInitChain{AppStateBytes: []byte(tc.appState)})
		if err == nil {
			t.Errorf("%s: InitChain succeeded, want error", tc.name)
		}
	}

	// Empty or absent app_state is a no-op, not an error.
	app := newTestApp(t)
	if _, err := app.InitChain(ctx, &abcitypes.RequestInitChain{AppStateBytes: nil}); err != nil {
		t.Fatalf("InitChain(nil): %v", err)
	}
	if _, err := app.InitChain(ctx, &abcitypes.RequestInitChain{AppStateBytes: []byte(`{}`)}); err != nil {
		t.Fatalf("InitChain(empty): %v", err)
	}
}

func TestSignPaymentOpensPayeeAccount(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Carol has never received funds; her account does not exist yet.
	carol := addrFor("carol-seed")
	if q := query(t, app, acctKey(carol)); q.Log != "key does not exist" {
		t.Fatalf("carol account pre-exists; Query log = %q", q.Log)
	}

	// Bob pays carol; the credit lazily creates her account keyed by her
	// address, with P seeded from the address itself.
	if code := applyCode(t, app, signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 10}}, 0)); code != 0 {
		t.Fatalf("sign code = %d, want 0", code)
	}

	ca := accountState(t, app, carol)
	if ca.Balance != 10 {
		t.Errorf("carol balance = %d, want 10", ca.Balance)
	}
	if ca.Seq != 0 {
		t.Errorf("carol seq = %d, want 0", ca.Seq)
	}
	caRoot := wotsRoot("carol-seed", 0)
	if !bytes.Equal(ca.P, caRoot[:]) {
		t.Errorf("carol P = %x, want %x (seeded from her address)", ca.P, caRoot)
	}
}

func TestSignPaymentBadPayeeRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	// A payment leg to a non-address is rejected at FinalizeBlock: the chain
	// never invents a hash (funds could lock forever).
	if code := applyCode(t, app, signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte("bob"), Amount: 1}}, 0)); code == 0 {
		t.Fatal("payment to bad payee accepted, want rejection")
	}
	if q := query(t, app, []byte("a/bob")); q.Log != "key does not exist" {
		t.Fatalf("account created despite rejection; Query log = %q", q.Log)
	}
}

func TestSignPaymentHappyPathRotatesAndApplies(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	if code := applyCode(t, app, signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 10}}, 5)); code != 0 {
		t.Fatalf("sign code = %d, want 0", code)
	}

	b := accountState(t, app, bob)
	if b.Balance != 100-5-10 {
		t.Errorf("bob balance = %d, want %d", b.Balance, 100-5-10)
	}
	if b.Seq != 1 {
		t.Errorf("bob seq = %d, want 1", b.Seq)
	}
	bRoot := wotsRoot("bob-seed", 1)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (rotated to next WOTS root)", b.P, bRoot)
	}
	ca := accountState(t, app, carol)
	if ca.Balance != 10 {
		t.Errorf("carol balance = %d, want 10", ca.Balance)
	}
}

func TestSignPaymentReplayRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	txBytes := signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	if code := applyCode(t, app, txBytes); code != 0 {
		t.Fatalf("first spend code = %d, want 0", code)
	}
	// Replaying the same tx (stale seq) must be rejected.
	if code := applyCode(t, app, txBytes); code == 0 {
		t.Fatal("replayed signed tx accepted, want rejection")
	}
}

func TestSignPaymentWrongSignatureRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	raw := signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	// Corrupt the signature bytes in the marshaled form: find the sig length
	// prefix and flip a byte inside the sig.
	st, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	bad := proto.Clone(st).(*tx.SignPaymentTx)
	bad.Sig = append([]byte(nil), st.Sig...)
	bad.Sig[0] ^= 0xff
	badRaw, err := tx.EncodeTx(bad)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if code := applyCode(t, app, badRaw); code == 0 {
		t.Fatal("signed tx with corrupted signature accepted, want rejection")
	}
}

func TestSignPaymentTamperedBodyRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Sign a payment of 1, then substitute the payee amount in the body without
	// re-signing: the signature no longer verifies against the stored root.
	raw := signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	evil := proto.Clone(st).(*tx.SignPaymentTx)
	evil.Body = proto.Clone(st.Body).(*tx.Payment)
	evil.Body.Transfers = []*tx.Transfer{{To: []byte(carol), Amount: 999}}
	evilRaw, err := tx.EncodeTx(evil)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if code := applyCode(t, app, evilRaw); code == 0 {
		t.Fatal("signed tx with tampered body accepted, want rejection")
	}
}

func TestSignPaymentInsufficientBalance(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 10))

	if code := applyCode(t, app, signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 11}}, 0)); code == 0 {
		t.Fatal("payment exceeding balance accepted, want rejection")
	}
}

func TestSignPaymentOutOfOrderSeq(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Seq 2 when the account is still at 0 is out of order.
	if code := applyCode(t, app, signedTx("bob-seed", 2, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)); code == 0 {
		t.Fatal("out-of-order signed tx accepted, want rejection")
	}
}

func TestSignPaymentTamperedNextRootRejected(t *testing.T) {
	// The NextRoot is bound into the signed digest, so an attacker cannot take a
	// valid signed payment and substitute a garbage NextRoot to lock the account.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	raw := signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	evil := proto.Clone(st).(*tx.SignPaymentTx)
	evil.NextRoot = []byte{0xde, 0xad, 0xbe, 0xef} // garbage, not a real next root
	evilRaw, err := tx.EncodeTx(evil)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if code := applyCode(t, app, evilRaw); code == 0 {
		t.Fatal("signed tx with tampered NextRoot accepted, want rejection")
	}

	// The account must be untouched (still at seq 0, spendable by its own wallet).
	b := accountState(t, app, bob)
	if b.Seq != 0 {
		t.Errorf("bob seq = %d after tampered tx, want 0 (account locked?)", b.Seq)
	}
	bRoot := wotsRoot("bob-seed", 0)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (must not have rotated)", b.P, bRoot)
	}
}
