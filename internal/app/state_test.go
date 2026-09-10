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

// ---- WOTS+ payment scheme helpers ----

// acctKey builds the on-chain key of the account at address addr.
func acctKey(addr string) []byte { return []byte("a/" + addr) }

// treeRoot returns the Merkle root of the WOTS+ tree at index tree.
func treeRoot(seed string, tree uint64) [32]byte {
	return tx.DefaultParams().WOTSTreeRoot([]byte(seed), tree)
}

// addrFor returns the address (account id) of a wallet seed: the Merkle root
// of its first WOTS+ tree.
func addrFor(seed string) string {
	r := treeRoot(seed, 0)
	return hex.EncodeToString(r[:])
}

// authPathBytes converts a fixed-size Merkle auth path into the wire form.
func authPathBytes(path [][32]byte) [][]byte {
	out := make([][]byte, len(path))
	for i, p := range path {
		out[i] = p[:]
	}
	return out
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

// signedTx builds a WOTS+-signed SignPaymentTx from the wallet `seed`: the body
// sequence is `seq` and the signing key is the account's current leaf (index
// seq-1), whose WOTS+ root the auth path proves belongs to the stored tree
// root. At the rotation threshold (leaf == TreeThreshold-1) it carries the
// next tree root.
func signedTx(seed string, seq uint64, transfers []*tx.Transfer, fee uint64) []byte {
	from := addrFor(seed)
	body := &tx.Payment{From: []byte(from), Seq: seq, Transfers: transfers, Fee: fee}
	params := tx.DefaultParams()
	tree := (seq - 1) / uint64(params.TreeThreshold)
	leaf := int((seq - 1) % uint64(params.TreeThreshold))
	keyIndex := tree*uint64(params.TreeSize) + uint64(leaf)
	var nextTreeRoot []byte
	if leaf == params.TreeThreshold-1 {
		next := params.WOTSTreeRoot([]byte(seed), tree+1)
		nextTreeRoot = next[:]
	}
	msg := &tx.SignPaymentTx{
		Body:         body,
		Sig:          params.WOTSSign([]byte(seed), keyIndex, tx.SignDigest(body, nextTreeRoot)),
		AuthPath:     authPathBytes(params.WOTSTreeAuthPath([]byte(seed), tree, leaf)),
		NextTreeRoot: nextTreeRoot,
	}
	raw, err := tx.EncodeTx(msg)
	if err != nil {
		panic(err)
	}
	return raw
}

// rotateTx builds a WOTS+-signed RotateTreeTx from the wallet `seed`. `seq` is
// the account's current sequence (to derive the tree), `leaf` the reserve leaf
// used to authorise the rotation, and `nextTree` the tree index to rotate to.
func rotateTx(seed string, seq, leaf, nextTree uint64) []byte {
	from := addrFor(seed)
	params := tx.DefaultParams()
	tree := seq / uint64(params.TreeThreshold)
	keyIndex := tree*uint64(params.TreeSize) + leaf
	next := params.WOTSTreeRoot([]byte(seed), nextTree)
	body := &tx.RotateTreeBody{
		From:         []byte(from),
		Leaf:         leaf,
		NextTreeRoot: next[:],
	}
	msg := &tx.RotateTreeTx{
		Body:     body,
		Sig:      params.WOTSSign([]byte(seed), keyIndex, tx.RotateDigest(body)),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte(seed), tree, int(leaf))),
	}
	raw, err := tx.EncodeRotateTree(msg)
	if err != nil {
		panic(err)
	}
	return raw
}

// setSeq rewrites an account's stored sequence directly, simulating the
// account state after `seq` successful spends without paying the cost of
// actually running them (each spend rebuilds a 256-leaf tree).
func setSeq(t *testing.T, app *SealStoreApp, addr string, seq uint64) {
	t.Helper()
	txn := app.db.NewTransaction(true)
	defer txn.Discard()
	a, err := loadAccount(txn, []byte(addr))
	if err != nil {
		t.Fatalf("loadAccount: %v", err)
	}
	if a == nil {
		t.Fatalf("account %q does not exist", addr)
	}
	a.Seq = seq
	val, err := marshalAccount(a)
	if err != nil {
		t.Fatalf("marshalAccount: %v", err)
	}
	if err := txn.Set(accountKey([]byte(addr)), val); err != nil {
		t.Fatalf("txn.Set: %v", err)
	}
	if err := txn.Commit(); err != nil {
		t.Fatalf("txn.Commit: %v", err)
	}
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
	aliceRoot := treeRoot("alice-seed", 0)
	if !bytes.Equal(a.P, aliceRoot[:]) {
		t.Errorf("alice P = %x, want her first WOTS+ tree root", a.P)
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
	caRoot := treeRoot("carol-seed", 0)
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
	// One spend advances the leaf within tree 0; P is still the tree 0 root.
	bRoot := treeRoot("bob-seed", 0)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (tree 0 root, leaf advanced)", b.P, bRoot)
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
	st, _, err := tx.Parse(raw)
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
	st, _, err := tx.Parse(raw)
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

func TestSignPaymentNextTreeRootBelowThresholdRejected(t *testing.T) {
	// Below the rotation threshold next_tree_root must be absent; carrying one
	// (even a well-formed root) is rejected.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	raw := signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	evil := proto.Clone(st).(*tx.SignPaymentTx)
	evil.NextTreeRoot = []byte{0xde, 0xad, 0xbe, 0xef} // non-empty below threshold
	evilRaw, err := tx.EncodeTx(evil)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if code := applyCode(t, app, evilRaw); code == 0 {
		t.Fatal("payment below threshold carrying next_tree_root accepted, want rejection")
	}
}

func TestSignPaymentTamperedNextTreeRootRejected(t *testing.T) {
	// At the rotation threshold the NextTreeRoot is bound into the signed
	// digest, so an attacker cannot take a valid signed payment and substitute
	// a garbage root to lock the account.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Simulate 203 prior spends: the next spend (seq 204) is at the threshold.
	setSeq(t, app, bob, 203)

	raw := signedTx("bob-seed", 204, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	evil := proto.Clone(st).(*tx.SignPaymentTx)
	evil.NextTreeRoot = []byte{0xde, 0xad, 0xbe, 0xef} // garbage, not a real next root
	evilRaw, err := tx.EncodeTx(evil)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if code := applyCode(t, app, evilRaw); code == 0 {
		t.Fatal("signed tx with tampered NextTreeRoot accepted, want rejection")
	}

	// The account must be untouched (still at seq 203, spendable by its wallet).
	b := accountState(t, app, bob)
	if b.Seq != 203 {
		t.Errorf("bob seq = %d after tampered tx, want 203 (account locked?)", b.Seq)
	}
	bRoot := treeRoot("bob-seed", 0)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (must not have rotated)", b.P, bRoot)
	}
}

func TestSignPaymentTamperedAuthPathRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	raw := signedTx("bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	evil := proto.Clone(st).(*tx.SignPaymentTx)
	evil.AuthPath = append([][]byte(nil), st.AuthPath...)
	evil.AuthPath[0] = append([]byte(nil), st.AuthPath[0]...)
	evil.AuthPath[0][0] ^= 0xff
	evilRaw, err := tx.EncodeTx(evil)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if code := applyCode(t, app, evilRaw); code == 0 {
		t.Fatal("signed tx with tampered auth path accepted, want rejection")
	}
}

func TestSignPaymentRotatesTreeAtThreshold(t *testing.T) {
	// When the payment slots of a tree are exhausted, the next payment must
	// carry next_tree_root and the account rotates to a fresh tree.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Simulate 203 prior spends: the next spend (seq 204) is the last payment
	// slot (leaf 203) of tree 0.
	setSeq(t, app, bob, 203)

	if code := applyCode(t, app, signedTx("bob-seed", 204, []*tx.Transfer{{To: []byte(carol), Amount: 10}}, 5)); code != 0 {
		t.Fatalf("threshold spend code = %d, want 0", code)
	}

	b := accountState(t, app, bob)
	if b.Seq != 204 {
		t.Errorf("bob seq = %d, want 204", b.Seq)
	}
	// P rotated to tree 1's root; the next payment uses leaf 0 of tree 1.
	bRoot := treeRoot("bob-seed", 1)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (rotated to tree 1)", b.P, bRoot)
	}

	// Tree 1's leaf 0 is now spendable (seq 205, tree 1, leaf 0).
	if code := applyCode(t, app, signedTx("bob-seed", 205, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)); code != 0 {
		t.Fatalf("spend in tree 1 rejected: code = %d", code)
	}
}

func TestRotateTreeHappyPath(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Bob has spent 100 leaves of tree 0 (seq 100); a reserve leaf (e.g. 220)
	// authorises the emergency rotation to tree 1.
	setSeq(t, app, bob, 100)
	if code := applyCode(t, app, rotateTx("bob-seed", 100, 220, 1)); code != 0 {
		t.Fatalf("rotate code = %d, want 0", code)
	}

	b := accountState(t, app, bob)
	if b.Seq != 204 {
		t.Errorf("bob seq = %d, want 204 (start of tree 1)", b.Seq)
	}
	bRoot := treeRoot("bob-seed", 1)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (rotated to tree 1)", b.P, bRoot)
	}

	// Tree 1 is immediately spendable from leaf 0 (seq 205).
	if code := applyCode(t, app, signedTx("bob-seed", 205, []*tx.Transfer{{To: []byte(addrFor("carol-seed")), Amount: 1}}, 0)); code != 0 {
		t.Fatalf("spend after emergency rotation rejected: code = %d", code)
	}
}

func TestRotateTreeReplayRejected(t *testing.T) {
	// After a rotation, P has changed: the old auth path can never verify
	// again, so replaying the rotation message is rejected.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	setSeq(t, app, bob, 100)
	rot := rotateTx("bob-seed", 100, 220, 1)
	if code := applyCode(t, app, rot); code != 0 {
		t.Fatalf("first rotate code = %d, want 0", code)
	}
	if code := applyCode(t, app, rot); code == 0 {
		t.Fatal("replayed rotate tx accepted, want rejection")
	}
}

func TestRotateTreeReserveLeafEnforced(t *testing.T) {
	// Only reserve leaves [TreeThreshold, TreeSize) can authorise a rotation;
	// payment-slot leaves and out-of-range leaves are rejected.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	setSeq(t, app, bob, 100)
	for _, leaf := range []uint64{0, 203} {
		if code := applyCode(t, app, rotateTx("bob-seed", 100, leaf, 1)); code == 0 {
			t.Errorf("rotate with payment-slot leaf %d accepted, want rejection", leaf)
		}
	}

	// Out-of-range leaves are rejected by the range check before signature
	// verification, so a valid auth path for a reserve leaf is used.
	params := tx.DefaultParams()
	next := params.WOTSTreeRoot([]byte("bob-seed"), 1)
	body := &tx.RotateTreeBody{From: []byte(bob), Leaf: 256, NextTreeRoot: next[:]}
	msg := &tx.RotateTreeTx{
		Body:     body,
		Sig:      params.WOTSSign([]byte("bob-seed"), 220, tx.RotateDigest(body)),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte("bob-seed"), 0, 220)),
	}
	raw, err := tx.EncodeRotateTree(msg)
	if err != nil {
		t.Fatalf("EncodeRotateTree: %v", err)
	}
	if code := applyCode(t, app, raw); code == 0 {
		t.Error("rotate with out-of-range leaf accepted, want rejection")
	}

	// A reserve leaf is accepted.
	if code := applyCode(t, app, rotateTx("bob-seed", 100, 220, 1)); code != 0 {
		t.Fatalf("rotate with reserve leaf rejected: code = %d", code)
	}
}

func TestRotateTreeWrongSignatureRejected(t *testing.T) {
	// A rotation signed by a payment-slot leaf's key (even though the body
	// claims a reserve leaf) must fail: the auth path proves the claimed leaf,
	// and the signature reconstructs a different leaf's root.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	setSeq(t, app, bob, 100)
	// Sign with key index 0 (leaf 0) but claim leaf 220 in the body.
	params := tx.DefaultParams()
	next := params.WOTSTreeRoot([]byte("bob-seed"), 1)
	body := &tx.RotateTreeBody{From: []byte(bob), Leaf: 220, NextTreeRoot: next[:]}
	msg := &tx.RotateTreeTx{
		Body:     body,
		Sig:      params.WOTSSign([]byte("bob-seed"), 0, tx.RotateDigest(body)),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte("bob-seed"), 0, 220)),
	}
	raw, err := tx.EncodeRotateTree(msg)
	if err != nil {
		t.Fatalf("EncodeRotateTree: %v", err)
	}
	if code := applyCode(t, app, raw); code == 0 {
		t.Fatal("rotate signed by the wrong leaf accepted, want rejection")
	}
}
