package app

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"log"

	abcitypes "github.com/cometbft/cometbft/abci/types"
	"github.com/dgraph-io/badger/v3"

	"github.com/mkrzyzan/sealstore/internal/tx"
	"github.com/mkrzyzan/sealstore/proto/sealstore"
)

type SealStoreApp struct {
	// BaseApplication provides no-op defaults for mempool-connection ABCI
	// methods (InsertTx, ReapTxs) that this app doesn't customise.
	abcitypes.BaseApplication

	db           *badger.DB
	onGoingBlock *badger.Txn

	// height is the block being finalized (or the last one committed). Claim
	// expiry is measured in consensus blocks, never in wall-clock time, so
	// every node agrees.
	height int64
	// claimTTL is how many blocks a reservation stays live before it lapses.
	claimTTL int64
	// appHash is the state root of the last committed block.
	appHash []byte
}

// Info reports the state root and height of the last committed block. CometBFT
// compares LastBlockAppHash between nodes; returning an empty struct, as this
// app used to, meant a node could never tell that its state had diverged from
// the rest of the network.
func (m *SealStoreApp) Info(ctx context.Context, info *abcitypes.RequestInfo) (*abcitypes.ResponseInfo, error) {
	var sum []byte
	var height int64
	err := m.db.View(func(txn *badger.Txn) error {
		raw, ok, err := getStr(txn, []byte(appHashKey))
		if err != nil {
			return err
		}
		if ok {
			sum = raw
		}
		hraw, ok, err := getStr(txn, []byte(heightKey))
		if err != nil {
			return err
		}
		if ok && len(hraw) == 8 {
			height = int64(binary.BigEndian.Uint64(hraw))
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return &abcitypes.ResponseInfo{LastBlockAppHash: sum, LastBlockHeight: height}, nil
}

func (m *SealStoreApp) Query(ctx context.Context, query *abcitypes.RequestQuery) (*abcitypes.ResponseQuery, error) {
	resp := abcitypes.ResponseQuery{Key: query.Data}

	dbErr := m.db.View(func(txn *badger.Txn) error {
		item, err := txn.Get(query.Data)
		if err != nil {
			if err != badger.ErrKeyNotFound {
				return err
			}
			resp.Log = "key does not exist"
			return nil
		}

		return item.Value(func(val []byte) error {
			resp.Log = "exists"
			resp.Value = val
			return nil
		})
	})

	if dbErr != nil {
		log.Panicf("Error reading databse, unable to execute query: %v", dbErr)
	}
	return &resp, nil
}

func (m *SealStoreApp) CheckTx(ctx context.Context, tx *abcitypes.RequestCheckTx) (*abcitypes.ResponseCheckTx, error) {
	code := m.isValid(tx.Tx)
	return &abcitypes.ResponseCheckTx{Code: code}, nil
}

func (m *SealStoreApp) InitChain(ctx context.Context, chain *abcitypes.RequestInitChain) (*abcitypes.ResponseInitChain, error) {
	// Pre-credit the accounts named in the cometbft genesis app_state. Runs
	// once on a fresh chain; an absent app_state is a no-op.
	if err := m.applyGenesis(chain.AppStateBytes); err != nil {
		return nil, err
	}
	// The genesis block is height 1 and its state root is whatever the
	// pre-credited accounts hash to.
	m.height = 1
	if err := m.persistStateRoot(); err != nil {
		return nil, err
	}
	return &abcitypes.ResponseInitChain{}, nil
}

func (m *SealStoreApp) PrepareProposal(ctx context.Context, proposal *abcitypes.RequestPrepareProposal) (*abcitypes.ResponsePrepareProposal, error) {
	//TODO implement me
	return &abcitypes.ResponsePrepareProposal{Txs: proposal.Txs}, nil
}

func (m *SealStoreApp) ProcessProposal(ctx context.Context, proposal *abcitypes.RequestProcessProposal) (*abcitypes.ResponseProcessProposal, error) {
	//TODO implement me
	return &abcitypes.ResponseProcessProposal{Status: abcitypes.ResponseProcessProposal_ACCEPT}, nil
}

func (m *SealStoreApp) FinalizeBlock(ctx context.Context, block *abcitypes.RequestFinalizeBlock) (*abcitypes.ResponseFinalizeBlock, error) {
	// Consensus height, from which claim expiry is derived. CometBFT always
	// supplies it; the increment keeps direct callers (tests) sane.
	if block.Height > 0 {
		m.height = block.Height
	} else {
		m.height++
	}
	var tsx = make([]*abcitypes.ExecTxResult, len(block.Txs))

	m.onGoingBlock = m.db.NewTransaction(true)

	for i, rawTx := range block.Txs {
		msg, rot, claim, perr := tx.Parse(rawTx)
		var err error
		if perr != nil {
			err = perr
		} else if msg != nil {
			log.Printf("SignPaymentTx: payment from account (%s)", msg.Body.From)
			err = m.processSignPayment(msg)
		} else if rot != nil {
			log.Printf("RotateTreeTx: tree rotation for account (%s)", rot.Body.From)
			err = m.processRotateTree(rot)
		} else if claim != nil {
			log.Printf("ClaimSeq: claim on account (%s)", claim.From)
			err = m.processClaimSeq(claim)
		} else {
			err = errors.New("unknown or empty transaction")
		}
		if err != nil {
			log.Printf("Error: invalid transaction index %v: %v", i, err)
			tsx[i] = &abcitypes.ExecTxResult{Code: 1}
			continue
		}

		log.Printf("Accepted transaction index %v", i)
		tsx[i] = &abcitypes.ExecTxResult{Info: "accepted"}
	}

	return &abcitypes.ResponseFinalizeBlock{TxResults: tsx}, nil
}

func (m *SealStoreApp) ExtendVote(ctx context.Context, vote *abcitypes.RequestExtendVote) (*abcitypes.ResponseExtendVote, error) {
	//TODO implement me
	return &abcitypes.ResponseExtendVote{}, nil
}

func (m *SealStoreApp) VerifyVoteExtension(ctx context.Context, extension *abcitypes.RequestVerifyVoteExtension) (*abcitypes.ResponseVerifyVoteExtension, error) {
	//TODO implement me
	return &abcitypes.ResponseVerifyVoteExtension{}, nil
}

// Commit flushes the block's writes, then recomputes and persists the state
// root together with the height it belongs to.
//
// The root is sha256 over len(key)||key||len(value)||value for every account in
// ascending key order. Lengths are hashed so one account's key cannot be
// mistaken for another's value, and ordering makes the digest independent of
// iteration order. The scan is O(accounts) per block: acceptable for a
// prototype, and the obvious thing to replace with an incremental tree.
func (m *SealStoreApp) Commit(ctx context.Context, commit *abcitypes.RequestCommit) (*abcitypes.ResponseCommit, error) {
	if m.onGoingBlock != nil {
		if err := m.onGoingBlock.Commit(); err != nil {
			m.onGoingBlock = nil
			return nil, err
		}
		m.onGoingBlock = nil
	}
	if err := m.persistStateRoot(); err != nil {
		return nil, err
	}
	return &abcitypes.ResponseCommit{}, nil
}

// persistStateRoot recomputes the account-set digest and stores it with the
// current height under the meta namespace, so both survive a restart.
func (m *SealStoreApp) persistStateRoot() error {
	sum, err := m.stateHash()
	if err != nil {
		return err
	}
	txn := m.db.NewTransaction(true)
	defer txn.Discard()
	if err := txn.Set([]byte(appHashKey), sum); err != nil {
		return err
	}
	var b [8]byte
	binary.BigEndian.PutUint64(b[:], uint64(m.height))
	if err := txn.Set([]byte(heightKey), b[:]); err != nil {
		return err
	}
	if err := txn.Commit(); err != nil {
		return err
	}
	m.appHash = sum
	return nil
}

// stateHash digests the whole account set in key order.
func (m *SealStoreApp) stateHash() ([]byte, error) {
	h := sha256.New()
	prefix := []byte(accountPrefix)
	var buf [8]byte
	err := m.db.View(func(txn *badger.Txn) error {
		it := txn.NewIterator(badger.DefaultIteratorOptions)
		defer it.Close()
		for it.Seek(prefix); it.ValidForPrefix(prefix); it.Next() {
			item := it.Item()
			key := item.Key()
			var val []byte
			if err := item.Value(func(v []byte) error {
				val = append([]byte(nil), v...)
				return nil
			}); err != nil {
				return err
			}
			binary.BigEndian.PutUint64(buf[:], uint64(len(key)))
			h.Write(buf[:])
			h.Write(key)
			binary.BigEndian.PutUint64(buf[:], uint64(len(val)))
			h.Write(buf[:])
			h.Write(val)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return h.Sum(nil), nil
}

func (m *SealStoreApp) ListSnapshots(ctx context.Context, snapshots *abcitypes.RequestListSnapshots) (*abcitypes.ResponseListSnapshots, error) {
	//TODO implement me
	return &abcitypes.ResponseListSnapshots{}, nil
}

func (m *SealStoreApp) OfferSnapshot(ctx context.Context, snapshot *abcitypes.RequestOfferSnapshot) (*abcitypes.ResponseOfferSnapshot, error) {
	//TODO implement me
	return &abcitypes.ResponseOfferSnapshot{}, nil
}

func (m *SealStoreApp) LoadSnapshotChunk(ctx context.Context, chunk *abcitypes.RequestLoadSnapshotChunk) (*abcitypes.ResponseLoadSnapshotChunk, error) {
	//TODO implement me
	return &abcitypes.ResponseLoadSnapshotChunk{}, nil
}

func (m *SealStoreApp) ApplySnapshotChunk(ctx context.Context, chunk *abcitypes.RequestApplySnapshotChunk) (*abcitypes.ResponseApplySnapshotChunk, error) {
	return &abcitypes.ResponseApplySnapshotChunk{Result: abcitypes.ResponseApplySnapshotChunk_ACCEPT}, nil
}

var _ abcitypes.Application = (*SealStoreApp)(nil)

func SealstoreAbciApp(db *badger.DB) *SealStoreApp {
	return &SealStoreApp{
		db:           db,
		onGoingBlock: nil,
		claimTTL:     DefaultClaimTTL,
	}
}

// meta keys: the persisted state root and the height it belongs to.
const (
	appHashKey = "meta/apphash"
	heightKey  = "meta/height"
)

// DefaultClaimTTL is how many blocks a claim stays live. A claim that is never
// settled stops blocking the account once this elapses.
const DefaultClaimTTL int64 = 100

// claimExpired reports whether a reservation has lapsed at the current height.
// An unset expiry (0) is treated as already lapsed: new claims always set one,
// so a zero can only come from pre-expiry state, and letting the owner re-claim
// is the safe direction -- only the key holder can settle.
func (m *SealStoreApp) claimExpired(r *sealstore.Reservation) bool {
	return uint64(m.height) > r.ExpiryHeight
}

func (m *SealStoreApp) isValid(rawTx []byte) uint32 {
	if _, _, _, err := tx.Parse(rawTx); err != nil {
		return 1
	}
	return 0
}
