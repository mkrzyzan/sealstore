// Command sealstore-demo runs the SealStore state machine end to end, with no
// CometBFT node and no network: it opens a temporary Badger store, hands the
// app a genesis allocation, then sends one WOTS+-signed payment through the
// real ABCI path (InitChain -> FinalizeBlock -> Commit) using the same two-phase
// claim-then-settle protocol the CLI uses against a live chain.
//
// It exists so the repository can be evaluated in about a second: every step is
// the production code path, not a mock. Run it with `make demo`.
package main

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"time"

	"github.com/dgraph-io/badger/v3"
	"google.golang.org/protobuf/proto"

	abcitypes "github.com/cometbft/cometbft/abci/types"

	"github.com/mkrzyzan/sealstore/internal/app"
	"github.com/mkrzyzan/sealstore/internal/tx"
	"github.com/mkrzyzan/sealstore/proto/sealstore"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "demo failed:", err)
		os.Exit(1)
	}
}

func run() error {
	ctx := context.Background()
	params := tx.DefaultParams()

	dir, err := os.MkdirTemp("", "sealstore-demo-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)

	opts := badger.DefaultOptions(dir).WithLogger(nil)
	db, err := badger.Open(opts)
	if err != nil {
		return err
	}
	defer db.Close()

	// Two wallets: each address is the root of that wallet's first WOTS+ tree,
	// so only the seed holder can spend it.
	payerSeed := randomSeed()
	payeeSeed := randomSeed()
	payerRoot := params.WOTSTreeRoot(payerSeed, 0)
	payeeRoot := params.WOTSTreeRoot(payeeSeed, 0)
	payer := hex.EncodeToString(payerRoot[:])
	payee := hex.EncodeToString(payeeRoot[:])

	application := app.SealstoreAbciApp(db)

	// Genesis: pre-credit the payer. The account's auth hash P is seeded from
	// the address itself, which is this wallet's tree-0 root.
	genesis, err := json.Marshal(map[string]any{
		"accounts": []map[string]any{{"address": payer, "balance": 1000}},
	})
	if err != nil {
		return err
	}
	if _, err := application.InitChain(ctx, &abcitypes.RequestInitChain{AppStateBytes: genesis}); err != nil {
		return err
	}

	fmt.Printf("node:   sealstore ABCI app, in-process, temp Badger store\n")
	fmt.Printf("params: %d chains, %d B chains, sig %d B, tree %d leaves, %d/%d claim/tx split\n\n",
		params.NumChains(), params.HashLen, params.SigLen(), params.TreeSize, params.ClaimSize, params.TxSize())
	fmt.Printf("payer:  %s  balance=1000\n", payer)
	fmt.Printf("payee:  %s  balance=0 (account does not exist yet)\n\n", payee)

	// ---- phase 1: claim the sequence ----
	body := &tx.Payment{
		From:      []byte(payer),
		Seq:       0,
		Transfers: []*tx.Transfer{{To: []byte(payee), Amount: 10}},
		Fee:       1,
	}
	commitment := tx.SignDigest(body, nil)

	claimDigest := tx.ClaimDigest([]byte(payer), 0)
	claim := &tx.ClaimSeq{
		From:     []byte(payer),
		Seq:      0,
		Sig:      params.WOTSSign(payerSeed, params.ClaimKeyIndex(0), claimDigest),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath(payerSeed, params.TreeOf(0), params.ClaimLeaf(0))),
	}
	claimRaw, err := tx.EncodeClaimSeq(claim)
	if err != nil {
		return err
	}
	if code, err := submit(ctx, application, claimRaw); err != nil {
		return err
	} else if code != 0 {
		return fmt.Errorf("claim rejected with code %d", code)
	}
	fmt.Printf("claim:  seq=0 reserved, %d B on the wire, key burned at claim leaf %d\n", len(claimRaw), params.ClaimLeaf(0))

	// ---- phase 2: settle with the transaction-region key ----
	start := time.Now()
	sig := params.WOTSSign(payerSeed, params.TxKeyIndex(0), commitment)
	signDur := time.Since(start)

	settle := &tx.SignPaymentTx{
		Body:     body,
		Sig:      sig,
		AuthPath: authPathBytes(params.WOTSTreeAuthPath(payerSeed, params.TreeOf(0), params.TxLeaf(0))),
	}
	settleRaw, err := tx.EncodeTx(settle)
	if err != nil {
		return err
	}
	start = time.Now()
	code, err := submit(ctx, application, settleRaw)
	blockDur := time.Since(start)
	if err != nil {
		return err
	}
	if code != 0 {
		return fmt.Errorf("settle rejected with code %d", code)
	}
	fmt.Printf("settle: 10 to payee + fee 1, %d B on the wire, signed in %v, block applied in %v\n",
		len(settleRaw), signDur.Round(time.Microsecond), blockDur.Round(time.Microsecond))

	// ---- read the committed state back through Query ----
	for _, who := range []struct{ label, addr string }{{"payer", payer}, {"payee", payee}} {
		st, err := account(ctx, application, who.addr)
		if err != nil {
			return err
		}
		if st == nil {
			fmt.Printf("%s:  account absent\n", who.label)
			continue
		}
		fmt.Printf("%s:  balance=%d seq=%d tree=%d leaf=%d P=%x...\n",
			who.label, st.Balance, st.Seq, st.Seq/uint64(params.ClaimSize), st.Seq%uint64(params.ClaimSize), st.P[:4])
	}

	// ---- replay the claim: the spent sequence must be refused ----
	code, err = submit(ctx, application, claimRaw)
	if err != nil {
		return err
	}
	if code == 0 {
		return fmt.Errorf("SECURITY: replayed claim was accepted")
	}
	fmt.Printf("\nreplay: resubmitting the reserved claim is rejected (code %d) — sequence already spent\n", code)
	fmt.Printf("ok: one WOTS+ payment settled through the ABCI path in-process\n")
	return nil
}

// submit runs one transaction through FinalizeBlock and commits the block,
// returning the app-level result code (0 accepted, non-zero rejected).
func submit(ctx context.Context, application *app.SealStoreApp, raw []byte) (uint32, error) {
	resp, err := application.FinalizeBlock(ctx, &abcitypes.RequestFinalizeBlock{Txs: [][]byte{raw}})
	if err != nil {
		return 0, err
	}
	if _, err := application.Commit(ctx, &abcitypes.RequestCommit{}); err != nil {
		return 0, err
	}
	if len(resp.TxResults) != 1 {
		return 0, fmt.Errorf("expected 1 tx result, got %d", len(resp.TxResults))
	}
	return resp.TxResults[0].Code, nil
}

// account reads an account record through the app's Query path.
func account(ctx context.Context, application *app.SealStoreApp, addr string) (*sealstore.AccountState, error) {
	resp, err := application.Query(ctx, &abcitypes.RequestQuery{Data: []byte("a/" + addr)})
	if err != nil {
		return nil, err
	}
	if len(resp.Value) == 0 {
		return nil, nil
	}
	var st sealstore.AccountState
	if err := proto.Unmarshal(resp.Value, &st); err != nil {
		return nil, err
	}
	return &st, nil
}

func authPathBytes(path [][32]byte) [][]byte {
	out := make([][]byte, len(path))
	for i, p := range path {
		out[i] = p[:]
	}
	return out
}

func randomSeed() []byte {
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	// Fold through sha256 so the demo seed matches the CLI's 32-byte seed shape.
	h := sha256.Sum256(b)
	return h[:]
}
