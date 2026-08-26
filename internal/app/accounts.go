package app

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"

	"github.com/dgraph-io/badger/v3"

	"sealstore/internal/tx"
)

// hash returns the sha256 digest of b — the generic chain primitive.
func hash(b []byte) []byte {
	h := sha256.Sum256(b)
	return h[:]
}

// ---- on-chain account state ----
//
// Account state is stored as a small text blob ("<balance>|<seq>|<hex P>") so
// both the ABCI app and the standalone CLI (which keeps its own decoder, to stay
// independent of the app package and its Badger dependency) can decode it with
// plain string splitting.

// AccountState is the mutable on-chain state of one account.
type AccountState struct {
	Balance uint64
	Seq     uint64 // monotonically increasing; anti-replay and ordering
	P       [32]byte
}

func (a *AccountState) fromString(s string) error {
	parts := strings.Split(s, "|")
	if len(parts) != 3 {
		return fmt.Errorf("account: malformed state %q", s)
	}
	var err error
	a.Balance, err = strconv.ParseUint(parts[0], 10, 64)
	if err != nil {
		return fmt.Errorf("account: bad balance %q", parts[0])
	}
	a.Seq, err = strconv.ParseUint(parts[1], 10, 64)
	if err != nil {
		return fmt.Errorf("account: bad seq %q", parts[1])
	}
	if len(parts[2]) != 64 {
		return fmt.Errorf("account: bad P %q", parts[2])
	}
	p, err := hex.DecodeString(parts[2])
	if err != nil || len(p) != 32 {
		return fmt.Errorf("account: bad P %q", parts[2])
	}
	copy(a.P[:], p)
	return nil
}

func (a *AccountState) toString() string {
	return fmt.Sprintf("%d|%d|%s", a.Balance, a.Seq, hex.EncodeToString(a.P[:]))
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
	var a AccountState
	if err := a.fromString(string(raw)); err != nil {
		return nil, err
	}
	return &a, nil
}

// ---- handlers (called from FinalizeBlock on the shared block txn) ----

// credit adds amount to the account at address addr, creating the account on
// its first credit: keyed by the address itself, with the auth hash P seeded
// from the address bytes (the account's first WOTS root). This is the only way
// accounts come into existence besides the genesis pre-credit.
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
		a = &AccountState{Balance: amount, Seq: 0, P: p}
	} else {
		a.Balance += amount
	}
	return txn.Set(accountKey(addr), []byte(a.toString()))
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
// the address itself, so whoever's wallet derives that address (its first WOTS
// root) can spend the balance. An empty or absent app_state is a no-op.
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

// processSignPayment authorises and applies a WOTS-signed payment. It verifies
// the signature against the account's current auth hash P (which is the current
// WOTS root), applies the transfers, then rotates P to the NextRoot carried in
// the transaction so the spent one-time key cannot be reused.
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

	// Authorisation: the WOTS signature must verify under the stored root. It
	// signs the body and the NextRoot together, so a substituted NextRoot (that
	// could otherwise lock the account) also fails.
	if !tx.DefaultParams().WOTSVerify(state.P, tx.SignDigest(s.Body, s.NextRoot), s.Sig) {
		return errors.New("sign: WOTS signature does not verify")
	}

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

	// Rotate to the next WOTS root and advance the sequence counter; the spent
	// one-time key is now burned.
	state.P = s.NextRoot
	state.Seq += 1
	return m.onGoingBlock.Set(accountKey(acct), []byte(state.toString()))
}