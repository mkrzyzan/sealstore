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

	"github.com/mkrzyzan/sealstore/internal/tx"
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

// paymentBody builds the canonical payment body for a send at sequence seq.
func paymentBody(seed string, seq uint64, transfers []*tx.Transfer, fee uint64) *tx.Payment {
	return &tx.Payment{From: []byte(addrFor(seed)), Seq: seq, Transfers: transfers, Fee: fee}
}

// nextRootFor returns the next_tree_root a settle at seq must carry (a fresh
// tree root at the rotation bound, else empty).
func nextRootFor(seed string, seq uint64) []byte {
	params := tx.DefaultParams()
	if !params.AtRotationBound(seq) {
		return nil
	}
	next := params.WOTSTreeRoot([]byte(seed), params.TreeOf(seq)+1)
	return next[:]
}

// claimTx builds a ClaimSeq reserving seq, signed by the claim-region key with
// an auth path proving the leaf belongs to the stored tree.
//
// The commitment argument is accepted and deliberately NOT put in the message:
// it names the settle body the caller intends to use, so a test can build two
// claims for two different payments and assert they are byte-identical. Signing
// it would make concurrent senders produce different signatures under one
// one-time key and leak it.
func claimTx(seed string, seq uint64, commitment [32]byte) []byte {
	from := []byte(addrFor(seed))
	params := tx.DefaultParams()
	tree := params.TreeOf(seq)
	msg := &tx.ClaimSeq{
		From:     from,
		Seq:      seq,
		Sig:      params.WOTSSign([]byte(seed), params.ClaimKeyIndex(seq), tx.ClaimDigest(from, seq)),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte(seed), tree, params.ClaimLeaf(seq))),
	}
	raw, err := tx.EncodeClaimSeq(msg)
	if err != nil {
		panic(err)
	}
	return raw
}

// settleTx builds the WOTS+-signed settle (SignPaymentTx) for the claimed
// sequence seq, using the transaction-region key. At the rotation bound it
// carries the next tree root.
func settleTx(seed string, seq uint64, transfers []*tx.Transfer, fee uint64) []byte {
	body := paymentBody(seed, seq, transfers, fee)
	next := nextRootFor(seed, seq)
	params := tx.DefaultParams()
	tree := params.TreeOf(seq)
	msg := &tx.SignPaymentTx{
		Body:         body,
		Sig:          params.WOTSSign([]byte(seed), params.TxKeyIndex(seq), tx.SignDigest(body, next)),
		AuthPath:     authPathBytes(params.WOTSTreeAuthPath([]byte(seed), tree, params.TxLeaf(seq))),
		NextTreeRoot: next,
	}
	raw, err := tx.EncodeTx(msg)
	if err != nil {
		panic(err)
	}
	return raw
}

// sendTxs builds the full two-phase send (claim + settle) for a payment, to be
// applied together in one block: the claim reserves seq, the settle uses it.
func sendTxs(seed string, seq uint64, transfers []*tx.Transfer, fee uint64) [][]byte {
	body := paymentBody(seed, seq, transfers, fee)
	next := nextRootFor(seed, seq)
	return [][]byte{claimTx(seed, seq, tx.SignDigest(body, next)), settleTx(seed, seq, transfers, fee)}
}

// rotateSendTxs builds the full two-phase send (claim + settle) for an
// emergency rotation to tree nextTree.
func rotateSendTxs(seed string, seq uint64, nextTree uint64) [][]byte {
	from := []byte(addrFor(seed))
	params := tx.DefaultParams()
	next := params.WOTSTreeRoot([]byte(seed), nextTree)
	body := &tx.RotateTreeBody{From: from, Seq: seq, NextTreeRoot: next[:]}
	commitment := tx.RotateDigest(body)
	tree := params.TreeOf(seq)
	claim := &tx.ClaimSeq{
		From:     from,
		Seq:      seq,
		Sig:      params.WOTSSign([]byte(seed), params.ClaimKeyIndex(seq), tx.ClaimDigest(from, seq)),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte(seed), tree, params.ClaimLeaf(seq))),
	}
	rot := &tx.RotateTreeTx{
		Body:     body,
		Sig:      params.WOTSSign([]byte(seed), params.TxKeyIndex(seq), commitment),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte(seed), tree, params.TxLeaf(seq))),
	}
	cr, err := tx.EncodeClaimSeq(claim)
	if err != nil {
		panic(err)
	}
	rr, err := tx.EncodeRotateTree(rot)
	if err != nil {
		panic(err)
	}
	return [][]byte{cr, rr}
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
	a.Pending = nil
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

// validSignTxs returns well-formed transaction raw bytes — enough for
// mempool-style validity checks, which only require a successful Parse.
func validSignTxs(seed string) [][]byte {
	to := addrFor("payee-seed")
	transfers := []*tx.Transfer{{To: []byte(to), Amount: 1}}
	return [][]byte{settleTx(seed, 1, transfers, 0), claimTx(seed, 1, [32]byte{0})}
}

// applyCode runs one block and returns the first tx's exec code (0 = accepted).
func applyCode(t *testing.T, app *SealStoreApp, raw []byte) uint32 {
	t.Helper()
	return apply(t, app, raw).TxResults[0].Code
}

// send applies a full two-phase send and returns the settle's exec code
// (0 = accepted). The claim (index 0) and settle (index 1) run in one block.
func send(t *testing.T, app *SealStoreApp, seed string, seq uint64, transfers []*tx.Transfer, fee uint64) uint32 {
	t.Helper()
	raws := sendTxs(seed, seq, transfers, fee)
	return apply(t, app, raws...).TxResults[1].Code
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

	// A pre-credited account is immediately spendable via a claim+settle.
	if code := send(t, app, "alice-seed", 0, []*tx.Transfer{{To: []byte(bob), Amount: 7}}, 1); code != 0 {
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
	if code := send(t, app, "bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 10}}, 0); code != 0 {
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
	if code := send(t, app, "bob-seed", 0, []*tx.Transfer{{To: []byte("bob"), Amount: 1}}, 0); code == 0 {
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

	if code := send(t, app, "bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 10}}, 5); code != 0 {
		t.Fatalf("sign code = %d, want 0", code)
	}

	b := accountState(t, app, bob)
	if b.Balance != 100-5-10 {
		t.Errorf("bob balance = %d, want %d", b.Balance, 100-5-10)
	}
	if b.Seq != 1 {
		t.Errorf("bob seq = %d, want 1", b.Seq)
	}
	// One spend advances the sequence within tree 0; P is still the tree 0
	// root.
	bRoot := treeRoot("bob-seed", 0)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (tree 0 root, sequence advanced)", b.P, bRoot)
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

	raws := sendTxs("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	if resp := apply(t, app, raws...); resp.TxResults[1].Code != 0 {
		t.Fatalf("first spend code = %d, want 0", resp.TxResults[1].Code)
	}
	// Replaying the same send (stale seq) must be rejected: the claim no
	// longer matches the account's advanced sequence.
	if resp := apply(t, app, raws...); resp.TxResults[1].Code == 0 {
		t.Fatal("replayed signed tx accepted, want rejection")
	}
}

func TestSignPaymentWrongSignatureRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Build a valid claim, but corrupt the settle signature.
	body := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	commitment := tx.SignDigest(body, nextRootFor("bob-seed", 0))
	claim := claimTx("bob-seed", 0, commitment)
	raw := settleTx("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, _, err := tx.Parse(raw)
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
	if resp := apply(t, app, claim, badRaw); resp.TxResults[1].Code == 0 {
		t.Fatal("signed tx with corrupted signature accepted, want rejection")
	}
}

func TestSignPaymentTamperedBodyRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Claim a commitment for a payment of 1, then submit a settle of 999: the
	// settle digest no longer matches the claimed commitment.
	body := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	commitment := tx.SignDigest(body, nextRootFor("bob-seed", 0))
	claim := claimTx("bob-seed", 0, commitment)
	raw := settleTx("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, _, err := tx.Parse(raw)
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
	if resp := apply(t, app, claim, evilRaw); resp.TxResults[1].Code == 0 {
		t.Fatal("settle with tampered body accepted, want rejection")
	}
}

func TestSignPaymentInsufficientBalance(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 10))

	if code := send(t, app, "bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 11}}, 0); code == 0 {
		t.Fatal("payment exceeding balance accepted, want rejection")
	}
}

func TestSignPaymentOutOfOrderSeq(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Seq 1 when the account is still at 0 is out of order: the claim reserves
	// seq == state.Seq only.
	if code := send(t, app, "bob-seed", 1, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0); code == 0 {
		t.Fatal("out-of-order signed tx accepted, want rejection")
	}
}

func TestSettleWithoutClaimRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// A settle for a sequence that was never claimed must be rejected: the
	// critical WOTS key must be reserved before use.
	raw := settleTx("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	if code := applyCode(t, app, raw); code == 0 {
		t.Fatal("settle without a prior claim accepted, want rejection")
	}
}

func TestDoubleClaimRejected(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Two claims for the same sequence: only the first can reserve it, so an
	// attacker (or a concurrent sender sharing the seed) cannot both win the
	// sequence. The second claim is rejected.
	body := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	commitment := tx.SignDigest(body, nextRootFor("bob-seed", 0))
	claim := claimTx("bob-seed", 0, commitment)
	other := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 999}}, 0)
	otherCommitment := tx.SignDigest(other, nextRootFor("bob-seed", 0))
	otherClaim := claimTx("bob-seed", 0, otherCommitment)

	if resp := apply(t, app, claim, otherClaim); resp.TxResults[0].Code != 0 {
		t.Fatalf("first claim code = %d, want 0", resp.TxResults[0].Code)
	}
	if resp := apply(t, app, claim, otherClaim); resp.TxResults[1].Code == 0 {
		t.Fatal("second claim for the same sequence accepted, want rejection")
	}
}

func TestConcurrentClaimsAreByteIdentical(t *testing.T) {
	// Two senders sharing a seed, racing for the same sequence, must produce
	// byte-identical claim transactions: the claim signs (account, seq) and
	// nothing else. Identical signatures leak nothing, whereas two different
	// signatures under the same one-time claim key would hand an observer the
	// partial chains needed to recover it.
	app := newTestApp(t)
	initChain(t, app, genesisFor(addrFor("bob-seed"), 100))

	carol := addrFor("carol-seed")
	bodyA := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	bodyB := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 50}}, 0)

	claimA := claimTx("bob-seed", 0, tx.SignDigest(bodyA, nextRootFor("bob-seed", 0)))
	claimB := claimTx("bob-seed", 0, tx.SignDigest(bodyB, nextRootFor("bob-seed", 0)))
	if !bytes.Equal(claimA, claimB) {
		t.Fatal("two claims for one sequence differ; the claim key would leak")
	}

	// Whichever body wins, the settle is authorised by its own signature, so
	// the second claim changes nothing on-chain.
	if resp := apply(t, app, claimB); resp.TxResults[0].Code != 0 {
		t.Fatalf("claim code = %d, want 0", resp.TxResults[0].Code)
	}
	if resp := apply(t, app, settleTx("bob-seed", 0, bodyB.Transfers, 0)); resp.TxResults[0].Code != 0 {
		t.Fatalf("settle code = %d, want 0 (the claim is a reservation, not a commitment)", resp.TxResults[0].Code)
	}
}

func TestSignPaymentNextTreeRootBelowThresholdRejected(t *testing.T) {
	// Below the rotation bound next_tree_root must be absent; carrying one
	// (even a well-formed root) is rejected.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	body := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	commitment := tx.SignDigest(body, nextRootFor("bob-seed", 0))
	claim := claimTx("bob-seed", 0, commitment)
	raw := settleTx("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, _, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	evil := proto.Clone(st).(*tx.SignPaymentTx)
	evil.NextTreeRoot = []byte{0xde, 0xad, 0xbe, 0xef} // non-empty below bound
	evilRaw, err := tx.EncodeTx(evil)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if resp := apply(t, app, claim, evilRaw); resp.TxResults[1].Code == 0 {
		t.Fatal("payment below threshold carrying next_tree_root accepted, want rejection")
	}
}

func TestSignPaymentTamperedNextTreeRootRejected(t *testing.T) {
	// At the rotation bound the NextTreeRoot is bound into the signed digest
	// and the claim commitment, so an attacker cannot substitute a garbage root
	// to lock the account.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Simulate 127 prior sends: the next send (seq 127) is at the rotation
	// bound of tree 0.
	setSeq(t, app, bob, 127)

	body := paymentBody("bob-seed", 127, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	commitment := tx.SignDigest(body, nextRootFor("bob-seed", 127))
	claim := claimTx("bob-seed", 127, commitment)
	raw := settleTx("bob-seed", 127, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, _, err := tx.Parse(raw)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	evil := proto.Clone(st).(*tx.SignPaymentTx)
	evil.NextTreeRoot = []byte{0xde, 0xad, 0xbe, 0xef} // garbage, not a real next root
	evilRaw, err := tx.EncodeTx(evil)
	if err != nil {
		t.Fatalf("EncodeTx: %v", err)
	}
	if resp := apply(t, app, claim, evilRaw); resp.TxResults[1].Code == 0 {
		t.Fatal("signed tx with tampered NextTreeRoot accepted, want rejection")
	}

	// The account must be untouched (still at seq 127, spendable by its wallet).
	b := accountState(t, app, bob)
	if b.Seq != 127 {
		t.Errorf("bob seq = %d after tampered tx, want 127 (account locked?)", b.Seq)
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

	body := paymentBody("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	commitment := tx.SignDigest(body, nextRootFor("bob-seed", 0))
	claim := claimTx("bob-seed", 0, commitment)
	raw := settleTx("bob-seed", 0, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0)
	st, _, _, err := tx.Parse(raw)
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
	if resp := apply(t, app, claim, evilRaw); resp.TxResults[1].Code == 0 {
		t.Fatal("signed tx with tampered auth path accepted, want rejection")
	}
}

func TestSignPaymentRotatesTreeAtThreshold(t *testing.T) {
	// When the transaction slots of a tree are exhausted, the next settle must
	// carry next_tree_root and the account rotates to a fresh tree.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	carol := addrFor("carol-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Simulate 127 prior sends: the next send (seq 127) is the last
	// transaction slot (leaf 255) of tree 0.
	setSeq(t, app, bob, 127)

	if code := send(t, app, "bob-seed", 127, []*tx.Transfer{{To: []byte(carol), Amount: 10}}, 5); code != 0 {
		t.Fatalf("threshold spend code = %d, want 0", code)
	}

	b := accountState(t, app, bob)
	if b.Seq != 128 {
		t.Errorf("bob seq = %d, want 128", b.Seq)
	}
	// P rotated to tree 1's root; the next send uses tree 1.
	bRoot := treeRoot("bob-seed", 1)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (rotated to tree 1)", b.P, bRoot)
	}

	// Tree 1 is now spendable (seq 128, tree 1).
	if code := send(t, app, "bob-seed", 128, []*tx.Transfer{{To: []byte(carol), Amount: 1}}, 0); code != 0 {
		t.Fatalf("spend in tree 1 rejected: code = %d", code)
	}
}

func TestRotateTreeHappyPath(t *testing.T) {
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	// Bob has completed 100 sends of tree 0 (seq 100); an emergency rotation
	// to tree 1 settles seq 100.
	setSeq(t, app, bob, 100)
	if resp := apply(t, app, rotateSendTxs("bob-seed", 100, 1)...); resp.TxResults[1].Code != 0 {
		t.Fatalf("rotate code = %d, want 0", resp.TxResults[1].Code)
	}

	b := accountState(t, app, bob)
	if b.Seq != 128 {
		t.Errorf("bob seq = %d, want 128 (start of tree 1)", b.Seq)
	}
	bRoot := treeRoot("bob-seed", 1)
	if !bytes.Equal(b.P, bRoot[:]) {
		t.Errorf("bob P = %x, want %x (rotated to tree 1)", b.P, bRoot)
	}

	// Tree 1 is immediately spendable from seq 128.
	if code := send(t, app, "bob-seed", 128, []*tx.Transfer{{To: []byte(addrFor("carol-seed")), Amount: 1}}, 0); code != 0 {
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
	raws := rotateSendTxs("bob-seed", 100, 1)
	if resp := apply(t, app, raws...); resp.TxResults[1].Code != 0 {
		t.Fatalf("first rotate code = %d, want 0", resp.TxResults[1].Code)
	}
	if resp := apply(t, app, raws...); resp.TxResults[1].Code == 0 {
		t.Fatal("replayed rotate tx accepted, want rejection")
	}
}

func TestRotateTreeWrongSignatureRejected(t *testing.T) {
	// A rotation whose settle is signed by the wrong region's key must fail:
	// the claim is in the claim region, the settle must be in the transaction
	// region, so a claim-region signature cannot settle a rotation.
	app := newTestApp(t)
	bob := addrFor("bob-seed")
	initChain(t, app, genesisFor(bob, 100))

	setSeq(t, app, bob, 100)
	params := tx.DefaultParams()
	next := params.WOTSTreeRoot([]byte("bob-seed"), 1)
	body := &tx.RotateTreeBody{From: []byte(bob), Seq: 100, NextTreeRoot: next[:]}
	commitment := tx.RotateDigest(body)
	claim := claimTx("bob-seed", 100, commitment)
	// Sign the rotation with the claim-region key (wrong region) while claiming
	// the transaction region.
	rot := &tx.RotateTreeTx{
		Body:     body,
		Sig:      params.WOTSSign([]byte("bob-seed"), params.ClaimKeyIndex(100), commitment),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte("bob-seed"), 0, params.TxLeaf(100))),
	}
	raw, err := tx.EncodeRotateTree(rot)
	if err != nil {
		t.Fatalf("EncodeRotateTree: %v", err)
	}
	if resp := apply(t, app, claim, raw); resp.TxResults[1].Code == 0 {
		t.Fatal("rotation signed by the wrong region accepted, want rejection")
	}
}

// ---- state root / Info ----

func infoOf(t *testing.T, app *SealStoreApp) *abcitypes.ResponseInfo {
	t.Helper()
	info, err := app.Info(context.Background(), &abcitypes.RequestInfo{})
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	return info
}

// applyAt runs one block at an explicit consensus height (claim expiry is
// measured in heights, so tests must control them).
func applyAt(t *testing.T, app *SealStoreApp, height int64, txs ...[]byte) *abcitypes.ResponseFinalizeBlock {
	t.Helper()
	resp, err := app.FinalizeBlock(context.Background(), &abcitypes.RequestFinalizeBlock{Height: height, Txs: txs})
	if err != nil {
		t.Fatalf("FinalizeBlock at height %d: %v", height, err)
	}
	if _, err := app.Commit(context.Background(), &abcitypes.RequestCommit{}); err != nil {
		t.Fatalf("Commit: %v", err)
	}
	return resp
}

// TestInfoReportsCommittedStateRoot asserts Info stops returning an empty
// response and instead reports a real 32-byte root plus the block height.
func TestInfoReportsCommittedStateRoot(t *testing.T) {
	app := newTestApp(t)
	alice, bob := addrFor("alice-seed"), addrFor("bob-seed")

	if info := infoOf(t, app); len(info.LastBlockAppHash) != 0 || info.LastBlockHeight != 0 {
		t.Errorf("fresh app reports hash=%x height=%d, want empty/0", info.LastBlockAppHash, info.LastBlockHeight)
	}

	initChain(t, app, genesisFor(alice, 1000000, bob, 5))

	info := infoOf(t, app)
	if len(info.LastBlockAppHash) != 32 {
		t.Fatalf("app hash len = %d, want 32", len(info.LastBlockAppHash))
	}
	if info.LastBlockHeight != 1 {
		t.Errorf("height = %d, want 1 after genesis", info.LastBlockHeight)
	}

	// An empty block still advances the height and leaves the root alone.
	apply(t, app)
	if info := infoOf(t, app); info.LastBlockHeight != 2 {
		t.Errorf("height = %d, want 2 after an empty block", info.LastBlockHeight)
	}
}

// TestStateRootIsDeterministic asserts two nodes with identical histories
// compute byte-identical roots -- what CometBFT's AppHash comparison relies on.
func TestStateRootIsDeterministic(t *testing.T) {
	alice, bob := addrFor("alice-seed"), addrFor("bob-seed")
	pay := func() [][]byte {
		return sendTxs("alice-seed", 0, []*tx.Transfer{{To: []byte(bob), Amount: 10}}, 1)
	}

	first := newTestApp(t)
	initChain(t, first, genesisFor(alice, 1000000, bob, 5))
	apply(t, first, pay()...)

	second := newTestApp(t)
	initChain(t, second, genesisFor(alice, 1000000, bob, 5))
	apply(t, second, pay()...)

	x, y := infoOf(t, first), infoOf(t, second)
	if !bytes.Equal(x.LastBlockAppHash, y.LastBlockAppHash) {
		t.Fatalf("identical histories disagree: %x vs %x", x.LastBlockAppHash, y.LastBlockAppHash)
	}
	if x.LastBlockHeight != y.LastBlockHeight {
		t.Fatalf("heights disagree: %d vs %d", x.LastBlockHeight, y.LastBlockHeight)
	}
}

// TestStateRootChangesOnPayment asserts the root tracks state: if moving funds
// left it unchanged, it would prove nothing.
func TestStateRootChangesOnPayment(t *testing.T) {
	app := newTestApp(t)
	alice, bob := addrFor("alice-seed"), addrFor("bob-seed")
	initChain(t, app, genesisFor(alice, 1000000, bob, 5))

	before := infoOf(t, app).LastBlockAppHash
	apply(t, app, sendTxs("alice-seed", 0, []*tx.Transfer{{To: []byte(bob), Amount: 10}}, 1)...)
	after := infoOf(t, app).LastBlockAppHash
	if bytes.Equal(before, after) {
		t.Fatalf("state root unchanged after a payment: %x", after)
	}
}

// ---- claim expiry ----

// TestClaimExpiryUnbricksAccount is the liveness property: a claim that is
// never settled must not lock the account forever. After the TTL the owner can
// re-claim and settle.
func TestClaimExpiryUnbricksAccount(t *testing.T) {
	app := newTestApp(t)
	app.claimTTL = 5
	alice, bob := addrFor("alice-seed"), addrFor("bob-seed")
	initChain(t, app, genesisFor(alice, 1000000, bob, 5))

	transfers := []*tx.Transfer{{To: []byte(bob), Amount: 10}}
	commitment := tx.SignDigest(paymentBody("alice-seed", 0, transfers, 1), nextRootFor("alice-seed", 0))

	// Claim at height 10 -- reservation expires at 15.
	resp := applyAt(t, app, 10, claimTx("alice-seed", 0, commitment))
	if resp.TxResults[0].Code != 0 {
		t.Fatalf("claim rejected at height 10: code %d", resp.TxResults[0].Code)
	}

	// Settling at 16 (past expiry) must be refused.
	resp = applyAt(t, app, 16, settleTx("alice-seed", 0, transfers, 1))
	if resp.TxResults[0].Code == 0 {
		t.Fatal("settle accepted after the claim expired")
	}

	// Re-claim, then settle, in one block: the account is usable again.
	resp = applyAt(t, app, 17,
		claimTx("alice-seed", 0, commitment),
		settleTx("alice-seed", 0, transfers, 1))
	for i, r := range resp.TxResults {
		if r.Code != 0 {
			t.Fatalf("tx %d rejected after re-claim: code %d", i, r.Code)
		}
	}

	if got := accountState(t, app, alice); got.Balance != 1000000-11 {
		t.Errorf("alice balance = %d, want %d", got.Balance, 1000000-11)
	}
	if got := accountState(t, app, bob); got.Balance != 5+10 {
		t.Errorf("bob balance = %d, want %d", got.Balance, 5+10)
	}
}

// TestLiveClaimCannotBeReclaimed asserts expiry did not weaken the original
// rule: while the reservation is live, a second claim is still rejected.
func TestLiveClaimCannotBeReclaimed(t *testing.T) {
	app := newTestApp(t)
	app.claimTTL = 100
	alice, bob := addrFor("alice-seed"), addrFor("bob-seed")
	initChain(t, app, genesisFor(alice, 1000000, bob, 5))

	transfers := []*tx.Transfer{{To: []byte(bob), Amount: 10}}
	commitment := tx.SignDigest(paymentBody("alice-seed", 0, transfers, 1), nextRootFor("alice-seed", 0))

	applyAt(t, app, 10, claimTx("alice-seed", 0, commitment))
	resp := applyAt(t, app, 11, claimTx("alice-seed", 0, commitment))
	if resp.TxResults[0].Code == 0 {
		t.Fatal("a live claim was re-claimed")
	}
}
