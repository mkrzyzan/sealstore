package app

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/dgraph-io/badger/v3"
	"google.golang.org/protobuf/proto"

	"sealstore/internal/tx"
	"sealstore/proto/sealstore"
)

// hash returns the sha256 digest of b — the generic chain primitive.
func hash(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// ---- on-chain account state ----
//
// Account state is stored as a protobuf-encoded AccountState blob, so both the
// ABCI app and the standalone CLI (which shares the proto package) decode it
// with the same generated code.

// AccountState is the mutable on-chain state of one account.
type AccountState = sealstore.AccountState

func marshalAccount(a *AccountState) ([]byte, error) {
	return proto.Marshal(a)
}

func unmarshalAccount(b []byte) (*AccountState, error) {
	var a AccountState
	if err := proto.Unmarshal(b, &a); err != nil {
		return nil, err
	}
	return &a, nil
}

// ---- key namespaces ----

const accountPrefix = "a/"

func accountKey(acct []byte) []byte { return append([]byte(accountPrefix), acct...) }

// ---- reading / writing ----

// getStr reads a value, distinguishing "absent" from "error".
func getStr(txn *badger.Txn, key []byte) (val []byte, ok bool, err error) {
	item, err := txn.Get(key)
	if err != nil {
		if err == badger.ErrKeyNotFound {
			return nil, false, nil
		}
		return nil, false, err
	}
	var got []byte
	if err := item.Value(func(v []byte) error {
		got = append([]byte(nil), v...)
		return nil
	}); err != nil {
		return nil, false, err
	}
	return got, true, nil
}

func loadAccount(txn *badger.Txn, acct []byte) (*AccountState, error) {
	raw, ok, err := getStr(txn, accountKey(acct))
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	return unmarshalAccount(raw)
}

// ---- handlers (called from FinalizeBlock on the shared block txn) ----

// root32 converts a stored 32-byte tree root into a fixed-size array.
func root32(p []byte) ([32]byte, error) {
	var out [32]byte
	if len(p) != 32 {
		return out, errors.New("stored tree root is not 32 bytes")
	}
	copy(out[:], p)
	return out, nil
}

// validateTreeRoot checks a next_tree_root carried in a transaction is exactly
// a 32-byte sha256 digest (a tree root).
func validateTreeRoot(root []byte) error {
	if len(root) != 32 {
		return errors.New("next_tree_root must be 32 bytes")
	}
	return nil
}

// credit adds amount to the account at address addr, creating the account on
// its first credit: keyed by the address itself, with the auth hash P seeded
// from the address bytes (the account's first WOTS+ tree root). This is the
// only way accounts come into existence besides the genesis pre-credit.
func credit(txn *badger.Txn, addr []byte, amount uint64) error {
	a, err := loadAccount(txn, addr)
	if err != nil {
		return err
	}
	if a == nil {
		p, err := tx.ParseAddress(addr)
		if err != nil {
			return err
		}
		a = &AccountState{Balance: amount, Seq: 0, P: p[:]}
	} else {
		a.Balance += amount
	}
	val, err := marshalAccount(a)
	if err != nil {
		return err
	}
	return txn.Set(accountKey(addr), val)
}

// genesisAccounts is the app_state schema of the cometbft genesis file:
//
//	{"accounts": [{"address": "<64 hex>", "balance": 1000000}, ...]}
type genesisAccounts struct {
	Accounts []struct {
		Address string `json:"address"`
		Balance uint64 `json:"balance"`
	} `json:"accounts"`
}

// applyGenesis pre-credits the genesis accounts. It runs once from InitChain
// on a fresh chain; each account is keyed by its address with P seeded from
// the address itself, so whoever's wallet derives that address (its first WOTS+
// tree root) can spend the balance. An empty or absent app_state is a no-op.
func (m *SealStoreApp) applyGenesis(appState []byte) error {
	if len(appState) == 0 {
		return nil
	}
	var g genesisAccounts
	if err := json.Unmarshal(appState, &g); err != nil {
		return fmt.Errorf("genesis: malformed app_state: %w", err)
	}
	if len(g.Accounts) == 0 {
		return nil
	}
	txn := m.db.NewTransaction(true)
	defer txn.Discard()
	for i, acc := range g.Accounts {
		if _, err := tx.ParseAddress([]byte(acc.Address)); err != nil {
			return fmt.Errorf("genesis: account %d: %w", i, err)
		}
		if err := credit(txn, []byte(acc.Address), acc.Balance); err != nil {
			return fmt.Errorf("genesis: account %d: %w", i, err)
		}
	}
	return txn.Commit()
}

// processSignPayment authorises and applies a WOTS+-signed payment. It verifies
// the signature against the account's current auth hash P (the root of a
// Merkle tree of WOTS+ keys), proving the spent leaf is committed to by that
// root, applies the transfers, then advances the leaf. When the current tree's
// payment slots are exhausted (leaf == TreeThreshold-1) the transaction must
// carry next_tree_root and P rotates to a fresh tree, so spent keys are never
// reused.
func (m *SealStoreApp) processSignPayment(s *tx.SignPaymentTx) error {
	acct := s.Body.From
	if _, err := tx.ParseAddress(acct); err != nil {
		return err
	}
	for _, tr := range s.Body.Transfers {
		if _, err := tx.ParseAddress(tr.To); err != nil {
			return err
		}
	}
	state, err := loadAccount(m.onGoingBlock, acct)
	if err != nil {
		return err
	}
	if state == nil {
		return errors.New("sign: account does not exist")
	}

	// Replay / ordering: the sequence must be exactly one past the stored one.
	if s.Body.Seq != state.Seq+1 {
		return errors.New("sign: sequence out of order or replay")
	}

	params := tx.DefaultParams()
	leaf := int(state.Seq % uint64(params.TreeThreshold))

	// Rotation rule: at the last payment leaf the tx must carry a fresh tree
	// root; below it next_tree_root must be absent.
	atThreshold := leaf == params.TreeThreshold-1
	if atThreshold {
		if err := validateTreeRoot(s.NextTreeRoot); err != nil {
			return err
		}
	} else if len(s.NextTreeRoot) != 0 {
		return errors.New("sign: next_tree_root only allowed at the rotation threshold")
	}

	// Authorisation: the WOTS+ signature reconstructs the spent leaf's root,
	// whose Merkle auth path must lead to the stored tree root P. The digest
	// signs the body and the rotation target together, so a substituted
	// next_tree_root (that could otherwise lock the account) also fails.
	digest := tx.SignDigest(s.Body, s.NextTreeRoot)
	start := time.Now()
	leafRoot, ok := params.WOTSPublicKey(digest, s.Sig)
	if !ok {
		return errors.New("sign: WOTS+ signature has wrong length")
	}
	root, err := root32(state.P)
	if err != nil {
		return err
	}
	if !tx.MerkleVerify(root, leafRoot[:], leaf, params.TreeSize, s.AuthPath) {
		return errors.New("sign: WOTS+ signature does not verify against the tree root")
	}
	log.Printf("SignPaymentTx: WOTS+ signature verified in %v", time.Since(start))

	// Balance check.
	var total uint64
	for _, tr := range s.Body.Transfers {
		total += tr.Amount
	}
	total += s.Body.Fee
	if state.Balance < total {
		return errors.New("sign: insufficient balance")
	}

	// Debit the payer (transfers + fee).
	state.Balance -= total

	// Credit each payee; a payee receiving for the first time has its account
	// created (keyed by address, P seeded from the address itself).
	for _, tr := range s.Body.Transfers {
		if err := credit(m.onGoingBlock, tr.To, tr.Amount); err != nil {
			return err
		}
	}

	// Rotate to a fresh tree when the payment slots are exhausted; otherwise
	// just advance the leaf within the current tree. The spent one-time key is
	// burned either way.
	if atThreshold {
		state.P = s.NextTreeRoot
	}
	state.Seq += 1
	val, err := marshalAccount(state)
	if err != nil {
		return err
	}
	return m.onGoingBlock.Set(accountKey(acct), val)
}

// processRotateTree authorises and applies an emergency tree rotation. It moves
// no funds: the wallet signs with any unused reserve leaf of the current tree
// (payments never touch leaves [TreeThreshold, TreeSize)), so an attacker who
// has learned some spent payment leaves still cannot forge a rotation. On
// success P becomes next_tree_root and seq jumps to the start of the next
// tree, discarding the old tree — a rotated tree's auth paths can never verify
// again, which also makes the message replay-safe.
func (m *SealStoreApp) processRotateTree(r *tx.RotateTreeTx) error {
	acct := r.Body.From
	if _, err := tx.ParseAddress(acct); err != nil {
		return err
	}
	state, err := loadAccount(m.onGoingBlock, acct)
	if err != nil {
		return err
	}
	if state == nil {
		return errors.New("rotate: account does not exist")
	}

	params := tx.DefaultParams()
	// Only reserve leaves can authorise a rotation; payments never use them, so
	// the leaf is guaranteed unused without tracking a spent-leaf bitmap.
	if r.Body.Leaf < uint64(params.TreeThreshold) || r.Body.Leaf >= uint64(params.TreeSize) {
		return errors.New("rotate: leaf must be in the emergency reserve")
	}
	if err := validateTreeRoot(r.Body.NextTreeRoot); err != nil {
		return err
	}

	// Authorisation: the signature reconstructs the reserve leaf's root, whose
	// auth path must lead to the stored tree root P. The digest binds the
	// account, the leaf and the rotation target together.
	digest := tx.RotateDigest(r.Body)
	start := time.Now()
	leafRoot, ok := params.WOTSPublicKey(digest, r.Sig)
	if !ok {
		return errors.New("rotate: WOTS+ signature has wrong length")
	}
	root, err := root32(state.P)
	if err != nil {
		return err
	}
	if !tx.MerkleVerify(root, leafRoot[:], int(r.Body.Leaf), params.TreeSize, r.AuthPath) {
		return errors.New("rotate: WOTS+ signature does not verify against the tree root")
	}
	log.Printf("RotateTreeTx: WOTS+ signature verified in %v", time.Since(start))

	// Rotate to the next tree: P becomes the new root and seq jumps to the
	// start of the next tree (tree = seq/T and leaf = seq%T stay derived).
	state.P = r.Body.NextTreeRoot
	state.Seq = (state.Seq/uint64(params.TreeThreshold)+1)*uint64(params.TreeThreshold)
	val, err := marshalAccount(state)
	if err != nil {
		return err
	}
	return m.onGoingBlock.Set(accountKey(acct), val)
}
