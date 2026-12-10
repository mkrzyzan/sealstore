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

	"github.com/mkrzyzan/sealstore/internal/tx"
	"github.com/mkrzyzan/sealstore/proto/sealstore"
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

// processClaimSeq reserves the next WOTS+ sequence for a follow-up settle
// (SignPaymentTx or RotateTreeTx). It is the first half of a two-phase send.
//
// A claim is "relaxed": a forged or colliding claim is harmless because it can
// at most reserve the sequence, and the rightful owner re-claims it next. But
// claims are still authenticated by a WOTS+ key in the claim region
// [0, ClaimSize), so an attacker who does not hold the wallet seed cannot forge
// one, which prevents spam and DoS. The chain grants each sequence to exactly
// one claim: it requires seq == state.Seq and no outstanding reservation, then
// records Pending{seq}.
//
// The claim signs (account, sequence) only, never the settle message. Two
// concurrent senders sharing a seed therefore produce byte-identical claim
// signatures — nothing to cross-reference, so the claim key cannot be recovered
// (tx.ClaimDigest). The chain still applies exactly one settle per sequence,
// and the settle's own signature is what authorises the funds.
func (m *SealStoreApp) processClaimSeq(c *tx.ClaimSeq) error {
	acct := c.From
	if _, err := tx.ParseAddress(acct); err != nil {
		return err
	}
	state, err := loadAccount(m.onGoingBlock, acct)
	if err != nil {
		return err
	}
	if state == nil {
		return errors.New("claim: account does not exist")
	}
	if c.Seq != state.Seq {
		return errors.New("claim: sequence out of order or replay")
	}
	// A reservation lapses after claimTTL blocks, so an abandoned claim can no
	// longer brick the account. Re-claiming is safe precisely because the claim
	// signature covers only (account, seq): the owner re-issues a byte-identical
	// signature and reveals nothing new, and only the settle key can move funds.
	if state.Pending != nil && !m.claimExpired(state.Pending) {
		return errors.New("claim: sequence already reserved")
	}

	// Authorisation: the WOTS+ signature reconstructs the claim leaf's root,
	// whose Merkle auth path must lead to the stored tree root P. The digest
	// covers only (account, sequence) — see tx.ClaimDigest for why binding the
	// settle message here would leak the claim key to a concurrent sender.
	params := tx.DefaultParams()
	digest := tx.ClaimDigest(acct, c.Seq)
	leafRoot, ok := params.WOTSPublicKey(digest, c.Sig)
	if !ok {
		return errors.New("claim: WOTS+ signature has wrong length")
	}
	root, err := root32(state.P)
	if err != nil {
		return err
	}
	if !tx.MerkleVerify(root, leafRoot[:], params.ClaimLeaf(c.Seq), params.TreeSize, c.AuthPath) {
		return errors.New("claim: WOTS+ signature does not verify against the tree root")
	}

	state.Pending = &sealstore.Reservation{
		Seq:          c.Seq,
		ExpiryHeight: uint64(m.height) + uint64(m.claimTTL),
	}
	val, err := marshalAccount(state)
	if err != nil {
		return err
	}
	return m.onGoingBlock.Set(accountKey(acct), val)
}

// processSignPayment authorises and applies a WOTS+-signed payment, settling a
// previously-claimed sequence. It is a "critical" message: its WOTS+ key is in
// the transaction region [ClaimSize, TreeSize) and is used exactly once, so the
// chain only accepts it for a sequence that was first claimed (the claim's
// commitment must match the signed digest). It verifies the signature against
// the account's current auth hash P, applies the transfers, then advances the
// sequence. When the current tree's transaction slots are exhausted
// (AtRotationBound) the transaction must carry next_tree_root and P rotates to
// a fresh tree, so spent keys are never reused.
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

	// A critical tx must settle an outstanding claim for exactly its seq. The
	// claim reserves the sequence; the WOTS+ signature below is the
	// authorisation, so nothing else needs to bind the two messages together.
	if state.Pending == nil {
		return errors.New("sign: no outstanding claim for this sequence")
	}
	if state.Pending.Seq != s.Body.Seq {
		return errors.New("sign: sequence was not claimed, or out of order")
	}
	if m.claimExpired(state.Pending) {
		return errors.New("sign: claim has expired; re-claim the sequence")
	}

	params := tx.DefaultParams()

	// Rotation rule: at the last transaction leaf the tx must carry a fresh
	// tree root; below it next_tree_root must be absent.
	atThreshold := params.AtRotationBound(s.Body.Seq)
	if atThreshold {
		if err := validateTreeRoot(s.NextTreeRoot); err != nil {
			return err
		}
	} else if len(s.NextTreeRoot) != 0 {
		return errors.New("sign: next_tree_root only allowed at the rotation threshold")
	}

	// Authorisation: the WOTS+ signature reconstructs the spent tx leaf's root,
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
	if !tx.MerkleVerify(root, leafRoot[:], params.TxLeaf(s.Body.Seq), params.TreeSize, s.AuthPath) {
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

	// Rotate to a fresh tree when the transaction slots are exhausted;
	// otherwise just advance the sequence within the current tree. The spent
	// one-time key is burned either way.
	if atThreshold {
		state.P = s.NextTreeRoot
	}
	state.Seq += 1
	state.Pending = nil
	val, err := marshalAccount(state)
	if err != nil {
		return err
	}
	return m.onGoingBlock.Set(accountKey(acct), val)
}

// processRotateTree authorises and applies an emergency tree rotation, settling
// a previously-claimed sequence. It moves no funds: like a payment it is a
// "critical" message signed by the transaction-region key for the claimed
// sequence, so its WOTS+ key is used exactly once. On success P becomes
// next_tree_root and seq jumps to the start of the next tree, discarding the
// old tree — a rotated tree's auth paths can never verify again, which also
// makes the message replay-safe.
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

	// A critical tx must settle an outstanding claim for exactly its seq.
	if state.Pending == nil {
		return errors.New("rotate: no outstanding claim for this sequence")
	}
	if state.Pending.Seq != r.Body.Seq {
		return errors.New("rotate: sequence was not claimed, or out of order")
	}
	if m.claimExpired(state.Pending) {
		return errors.New("rotate: claim has expired; re-claim the sequence")
	}
	if err := validateTreeRoot(r.Body.NextTreeRoot); err != nil {
		return err
	}

	// Authorisation: the signature reconstructs the tx leaf's root, whose auth
	// path must lead to the stored tree root P. The digest binds the account,
	// the sequence and the rotation target together.
	params := tx.DefaultParams()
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
	if !tx.MerkleVerify(root, leafRoot[:], params.TxLeaf(r.Body.Seq), params.TreeSize, r.AuthPath) {
		return errors.New("rotate: WOTS+ signature does not verify against the tree root")
	}
	log.Printf("RotateTreeTx: WOTS+ signature verified in %v", time.Since(start))

	// Rotate to the next tree: P becomes the new root and seq jumps to the
	// start of the next tree (tree = seq/ClaimSize and leaf = seq%ClaimSize
	// stay derived).
	state.P = r.Body.NextTreeRoot
	state.Seq = (state.Seq/uint64(params.ClaimSize) + 1) * uint64(params.ClaimSize)
	state.Pending = nil
	val, err := marshalAccount(state)
	if err != nil {
		return err
	}
	return m.onGoingBlock.Set(accountKey(acct), val)
}
