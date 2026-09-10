// Command sealstore-cli is a tiny command-line client for the sealstore
// WOTS+-signed-payments ABCI app. It talks to the running CometBFT node via
// the official RPC client.
//
// Usage:
//
//	cli                       # interactive REPL (up/down arrow recall)
//	cli health                # one-shot command
//	cli history
//
// WOTS+ payment scheme:
//
//	cli wallet [seed|-]                                 # create a wallet
//	cli wallets                                         # list wallets
//	cli transfer <from-address> <to-address> <amount> <fee>
//	                                                    # a single WOTS+-signed payment
//	cli rotate <address>                                # emergency tree rotation
//	cli account <address>                               # inspect an account
package main

import (
	"bufio"
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/chzyer/readline"
	cmtbytes "github.com/cometbft/cometbft/libs/bytes"
	cmtclient "github.com/cometbft/cometbft/rpc/client"
	rpchttp "github.com/cometbft/cometbft/rpc/client/http"
	"github.com/cometbft/cometbft/types"
	"google.golang.org/protobuf/proto"

	"sealstore/internal/tx"
	"sealstore/proto/sealstore"
)

func main() {
	if err := Run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// DefaultRPCAddr is the CometBFT RPC endpoint the client talks to.
const DefaultRPCAddr = "http://localhost:26657"

var errExit = errors.New("exit")

// Cli is the command-line client.
type Cli struct {
	rpcAddr string
	history string // path to the history file
	rpc     cmtclient.Client
}

// New builds a client. rpcAddr may be "", in which case it falls back to the
// DefaultRPCAddr or the MYSTORE_RPC_ADDR env var.
func New(rpcAddr string) (*Cli, error) {
	if rpcAddr == "" {
		rpcAddr = os.Getenv("MYSTORE_RPC_ADDR")
	}
	if rpcAddr == "" {
		rpcAddr = DefaultRPCAddr
	}

	rpc, err := rpchttp.New(rpcAddr, "/websocket")
	if err != nil {
		return nil, fmt.Errorf("creating rpc client: %w", err)
	}

	return &Cli{
		rpcAddr: rpcAddr,
		history: historyPath(),
		rpc:     rpc,
	}, nil
}

// Run is the entry point. With no arguments it starts an interactive REPL;
// with arguments it runs those commands once (e.g. "wallet", "transfer a b 10 1",
// "health", "history").
func Run(args []string) error {
	c, err := New("")
	if err != nil {
		return err
	}
	if len(args) == 0 {
		return c.repl()
	}
	if err := c.handle(strings.Join(args, " ")); err != nil && err != errExit {
		return err
	}
	return nil
}

// ---- commands ----

func (c *Cli) handle(line string) error {
	c.record(line)

	fields := strings.Fields(line)
	if len(fields) == 0 {
		return nil
	}

	switch fields[0] {
	case "exit", "quit":
		return errExit
	case "help":
		printHelp()
	case "history":
		return c.printHistory()
	case "health":
		if err := c.Health(); err != nil {
			return err
		}
		fmt.Println("ok")
	case "wallet":
		if len(fields) > 2 {
			return fmt.Errorf("usage: wallet [seed|-]")
		}
		return c.Wallet(optArg(fields, 1))
	case "wallets":
		return c.Wallets()
	case "transfer":
		if len(fields) != 5 {
			return fmt.Errorf("usage: transfer <from-address> <to-address> <amount> <fee>")
		}
		return c.Transfer(fields[1], fields[2], fields[3], fields[4])
	case "rotate":
		if len(fields) != 2 {
			return fmt.Errorf("usage: rotate <address>")
		}
		return c.Rotate(fields[1])
	case "account":
		if len(fields) != 2 {
			return fmt.Errorf("usage: account <address>")
		}
		return c.Account(fields[1])
	default:
		return fmt.Errorf("unknown command %q (try \"help\")", fields[0])
	}
	return nil
}

// optArg returns fields[i] when present, else "".
func optArg(fields []string, i int) string {
	if i < len(fields) {
		return fields[i]
	}
	return ""
}

// ---- WOTS payment scheme ----

// accountInfo is the decoded on-chain account state.
type accountInfo = sealstore.AccountState

// queryRaw fetches a raw stored value, reporting whether it exists.
func (c *Cli) queryRaw(key string) ([]byte, bool, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := c.rpc.ABCIQuery(ctx, "", cmtbytes.HexBytes([]byte(key)))
	if err != nil {
		return nil, false, err
	}
	if res.Response.Log != "exists" {
		return nil, false, nil
	}
	return res.Response.Value, true, nil
}

// getAccount loads an account's state, returning an error for a missing account.
func (c *Cli) getAccount(addr string) (*accountInfo, error) {
	val, ok, err := c.queryRaw("a/" + addr)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("account %q does not exist", addr)
	}
	var a accountInfo
	if err := proto.Unmarshal(val, &a); err != nil {
		return nil, fmt.Errorf("malformed account state: %w", err)
	}
	return &a, nil
}

// parseUint parses a decimal uint64 argument.
func parseUint(s string) (uint64, error) {
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("bad number %q", s)
	}
	return v, nil
}

// ---- wallets ----

// wallet is a local, client-side wallet. Only the seed is stored (it never
// leaves this file); every WOTS key pair is derived deterministically from it
// on demand, so the wallet keeps no secret material on disk beyond the seed.
type wallet struct {
	Seed string `json:"seed"`
}

// address returns the public receiving address: the Merkle root of the first
// WOTS+ tree derived from the seed. It is its own on-chain account key and
// seeds the account's auth hash P at first credit; the wallet holds the seed.
func (w *wallet) address() string {
	r := tx.DefaultParams().WOTSTreeRoot([]byte(w.Seed), 0)
	return hex.EncodeToString(r[:])
}

func walletDir() string {
	if p := os.Getenv("MYSTORE_CLI_WALLETS"); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".sealstore-cli", "wallets")
	}
	return ".sealstore-cli-wallets"
}

func walletPath(addr string) string { return filepath.Join(walletDir(), addr+".json") }

func loadWallet(addr string) (*wallet, error) {
	b, err := os.ReadFile(walletPath(addr))
	if err != nil {
		return nil, fmt.Errorf("wallet %q not found (create it with: wallet [seed|-])", addr)
	}
	var w wallet
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, fmt.Errorf("wallet %q is corrupt: %w", addr, err)
	}
	return &w, nil
}

func saveWallet(w *wallet) error {
	if err := os.MkdirAll(walletDir(), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(w, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(walletPath(w.address()), b, 0o600)
}

// Wallet creates a wallet from an optional seed (random when omitted or "-")
// and prints its public address. The wallet file is named by the address, so
// re-creating the same seed is refused as a duplicate.
func (c *Cli) Wallet(seed string) error {
	if seed == "-" {
		seed = ""
	}
	if seed == "" {
		secret := make([]byte, 32)
		if _, err := rand.Read(secret); err != nil {
			return fmt.Errorf("generating seed: %w", err)
		}
		seed = hex.EncodeToString(secret)
	}
	w := &wallet{Seed: seed}
	if _, err := os.Stat(walletPath(w.address())); err == nil {
		return fmt.Errorf("wallet for address %s already exists", w.address())
	}
	if err := saveWallet(w); err != nil {
		return err
	}
	fmt.Printf("wallet created\naddress: %s\n", w.address())
	return nil
}

// Wallets lists the local wallets.
func (c *Cli) Wallets() error {
	entries, err := os.ReadDir(walletDir())
	if err != nil {
		fmt.Println("(no wallets yet)")
		return nil
	}
	any := false
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		w, err := loadWallet(strings.TrimSuffix(e.Name(), ".json"))
		if err != nil {
			continue
		}
		fmt.Println(w.address())
		any = true
	}
	if !any {
		fmt.Println("(no wallets yet)")
	}
	return nil
}

// Transfer signs and submits a single WOTS+-signed payment from the wallet at
// `fromAddr`. It derives the key at the account's current leaf (whose WOTS+
// root is committed to by the stored tree root P), signs the payment body, and
// carries the Merkle auth path proving that leaf belongs to the tree. When the
// current tree's payment slots are exhausted it also carries the next tree
// root to rotate to.
func (c *Cli) Transfer(fromAddr, toAddr, amountStr, feeStr string) error {
	w, err := loadWallet(fromAddr)
	if err != nil {
		return err
	}
	if _, err := tx.ParseAddress([]byte(toAddr)); err != nil {
		return fmt.Errorf("payee must be a 64 hex char address: %w", err)
	}
	amount, err := parseUint(amountStr)
	if err != nil {
		return err
	}
	fee, err := parseUint(feeStr)
	if err != nil {
		return err
	}
	a, err := c.getAccount(w.address())
	if err != nil {
		return err
	}
	body := &tx.Payment{
		From:      []byte(w.address()),
		Seq:       a.Seq + 1,
		Transfers: []*tx.Transfer{{To: []byte(toAddr), Amount: amount}},
		Fee:       fee,
	}
	params := tx.DefaultParams()
	tree := a.Seq / uint64(params.TreeThreshold)
	leaf := int(a.Seq % uint64(params.TreeThreshold))
	keyIndex := tree*uint64(params.TreeSize) + uint64(leaf)

	// At the last payment slot the tx must carry the next tree root; below it
	// the rotation target is empty.
	var nextTreeRoot []byte
	if leaf == params.TreeThreshold-1 {
		next := params.WOTSTreeRoot([]byte(w.Seed), tree+1)
		nextTreeRoot = next[:]
	}
	msg := &tx.SignPaymentTx{
		Body:         body,
		Sig:          params.WOTSSign([]byte(w.Seed), keyIndex, tx.SignDigest(body, nextTreeRoot)),
		AuthPath:     authPathBytes(params.WOTSTreeAuthPath([]byte(w.Seed), tree, leaf)),
		NextTreeRoot: nextTreeRoot,
	}
	raw, err := tx.EncodeTx(msg)
	if err != nil {
		return fmt.Errorf("transfer: marshal: %w", err)
	}
	if err := c.broadcast(types.Tx(raw)); err != nil {
		return fmt.Errorf("transfer: %w", err)
	}
	fmt.Printf("payment sent: %d to %s (seq=%d, fee=%d)\n", amount, toAddr, body.Seq, fee)
	return nil
}

// Rotate submits an emergency tree rotation for the wallet at `fromAddr`. It
// moves no funds: the wallet picks a random unused reserve leaf of the current
// tree and signs the rotation with it, carrying the next tree root. On success
// the account's auth hash becomes the new tree root and the old tree (whose
// leaves may be compromised) is discarded.
func (c *Cli) Rotate(fromAddr string) error {
	w, err := loadWallet(fromAddr)
	if err != nil {
		return err
	}
	a, err := c.getAccount(w.address())
	if err != nil {
		return err
	}
	params := tx.DefaultParams()
	tree := a.Seq / uint64(params.TreeThreshold)

	leaf, err := randomReserveLeaf(params)
	if err != nil {
		return fmt.Errorf("rotate: picking reserve leaf: %w", err)
	}
	keyIndex := tree*uint64(params.TreeSize) + uint64(leaf)
	next := params.WOTSTreeRoot([]byte(w.Seed), tree+1)
	body := &tx.RotateTreeBody{
		From:         []byte(w.address()),
		Leaf:         uint64(leaf),
		NextTreeRoot: next[:],
	}
	msg := &tx.RotateTreeTx{
		Body:     body,
		Sig:      params.WOTSSign([]byte(w.Seed), keyIndex, tx.RotateDigest(body)),
		AuthPath: authPathBytes(params.WOTSTreeAuthPath([]byte(w.Seed), tree, leaf)),
	}
	raw, err := tx.EncodeRotateTree(msg)
	if err != nil {
		return fmt.Errorf("rotate: marshal: %w", err)
	}
	if err := c.broadcast(types.Tx(raw)); err != nil {
		return fmt.Errorf("rotate: %w", err)
	}
	fmt.Printf("tree rotated for %s (leaf=%d, now in tree %d)\n", w.address(), leaf, tree+1)
	return nil
}

// randomReserveLeaf picks a uniformly random leaf in the emergency reserve
// [TreeThreshold, TreeSize), which payments never touch.
func randomReserveLeaf(params tx.Params) (int, error) {
	n := big.NewInt(int64(params.TreeSize - params.TreeThreshold))
	r, err := rand.Int(rand.Reader, n)
	if err != nil {
		return 0, err
	}
	return params.TreeThreshold + int(r.Int64()), nil
}

// authPathBytes converts a fixed-size Merkle auth path into the wire form.
func authPathBytes(path [][32]byte) [][]byte {
	out := make([][]byte, len(path))
	for i, p := range path {
		out[i] = p[:]
	}
	return out
}

// Account prints an account's balance, seq, derived tree/leaf and current tree
// root P.
func (c *Cli) Account(addr string) error {
	a, err := c.getAccount(addr)
	if err != nil {
		return err
	}
	params := tx.DefaultParams()
	tree := a.Seq / uint64(params.TreeThreshold)
	leaf := a.Seq % uint64(params.TreeThreshold)
	fmt.Printf("account %s: balance=%d seq=%d tree=%d leaf=%d P=%s\n", addr, a.Balance, a.Seq, tree, leaf, hex.EncodeToString(a.P))
	return nil
}

// Health checks that the node RPC is reachable.
func (c *Cli) Health() error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	_, err := c.rpc.Health(ctx)
	return err
}

// broadcast submits a tx to broadcast_tx_commit and reports whether the node
// accepted it (both CheckTx and the finalize/exec result must succeed).
func (c *Cli) broadcast(tx types.Tx) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()

	res, err := c.rpc.BroadcastTxCommit(ctx, tx)
	if err != nil {
		return err
	}
	if res.CheckTx.Code != 0 {
		return fmt.Errorf("check_tx rejected (code %d): %s", res.CheckTx.Code, res.CheckTx.Log)
	}
	if res.TxResult.Code != 0 {
		return fmt.Errorf("tx rejected (code %d): %s", res.TxResult.Code, res.TxResult.Log)
	}
	return nil
}

// ---- REPL ----

// repl starts the interactive loop. When stdin/stdout are real terminals it
// uses readline (up/down arrow history recall); otherwise it falls back to a
// plain line-by-line reader (e.g. when input is piped).
func (c *Cli) repl() error {
	if isTerminal(os.Stdin) && isTerminal(os.Stdout) {
		return c.readlineRepl()
	}
	return c.plainRepl()
}

// readlineRepl offers a line editor with persistent history (up-arrow recall).
func (c *Cli) readlineRepl() error {
	rl, err := readline.NewEx(&readline.Config{Prompt: "> "})
	if err != nil {
		return err
	}
	defer rl.Close()

	// Seed the editor's in-memory history from the history file.
	for _, l := range c.loadHistory() {
		rl.SaveHistory(l)
	}

	fmt.Printf("sealstore cli (rpc: %s). Commands: wallet, wallets, transfer, account, health, history, help, exit.\n", c.rpcAddr)
	for {
		line, err := rl.Readline()
		if err == io.EOF {
			fmt.Println()
			return nil
		}
		if err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		rl.SaveHistory(line) // up-arrow recall within this session
		if err := c.handle(line); err != nil {
			if err == errExit {
				return nil
			}
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
	}
}

// plainRepl reads commands line-by-line without editing (used when input is
// piped, e.g. in tests or scripts).
func (c *Cli) plainRepl() error {
	fmt.Printf("sealstore cli (rpc: %s). Commands: wallet, wallets, transfer, account, health, history, help, exit.\n", c.rpcAddr)
	reader := bufio.NewReader(os.Stdin)
	for {
		fmt.Print("> ")
		line, err := reader.ReadString('\n')
		if err == io.EOF {
			fmt.Println()
			return nil
		}
		if err != nil {
			return err
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if err := c.handle(line); err != nil {
			if err == errExit {
				return nil
			}
			fmt.Fprintf(os.Stderr, "error: %v\n", err)
		}
	}
}

// isTerminal reports whether f is an interactive device (char device).
func isTerminal(f *os.File) bool {
	info, err := f.Stat()
	if err != nil {
		return false
	}
	return info.Mode()&os.ModeCharDevice != 0
}

// ---- history ----

func historyPath() string {
	if p := os.Getenv("MYSTORE_CLI_HISTORY"); p != "" {
		return p
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		return filepath.Join(home, ".sealstore-cli", "history")
	}
	return ".sealstore-cli-history"
}

// record appends a command line to the history file.
func (c *Cli) record(line string) {
	f, err := os.OpenFile(c.history, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	fmt.Fprintln(f, line)
}

// loadHistory returns the previously recorded command lines.
func (c *Cli) loadHistory() []string {
	b, err := os.ReadFile(c.history)
	if err != nil {
		return nil
	}
	var lines []string
	for _, line := range strings.Split(string(b), "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// printHistory shows previously recorded commands, numbered.
func (c *Cli) printHistory() error {
	lines := c.loadHistory()
	if len(lines) == 0 {
		fmt.Println("(no history yet)")
		return nil
	}
	for i, line := range lines {
		fmt.Printf("%4d  %s\n", i+1, line)
	}
	return nil
}

func printHelp() {
	fmt.Println("commands:")
	fmt.Println("  wallet [seed|-]        create a wallet (random seed when omitted),")
	fmt.Println("                        print its address (64 hex chars)")
	fmt.Println("  wallets               list local wallets")
	fmt.Println("  transfer <from-address> <to-address> <amount> <fee>")
	fmt.Println("                        send a single WOTS+-signed payment")
	fmt.Println("  rotate <address>      emergency tree rotation (no funds moved)")
	fmt.Println("  account <address>     show balance, seq, tree/leaf and the current tree root P")
	fmt.Println("  health                check the node RPC is responsive")
	fmt.Println("  history               show previous commands")
	fmt.Println("  help                  this help")
	fmt.Println("  exit                  leave the REPL")
}
