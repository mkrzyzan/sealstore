package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// The wallet is a stateful signer: a WOTS+ key may sign exactly one message.
// Signing a second, different message with the same key reveals different
// points on the same hash chains, which is enough to forge. Nothing on-chain can
// prevent that, because a signature that is rejected (or never broadcast) is
// invisible to consensus -- so the guard has to live at the signer.
//
// Two mechanisms, both local:
//
//   - lockWallet (see lock_unix.go): an exclusive lock, so a second process
//     cannot open the same wallet and sign concurrently.
//   - recordSettle: a ledger of which digest was signed for which sequence, so
//     a retry with a different body is refused rather than signed.
//
// Together they turn "two signers leak the key" into "the second signer refuses
// to start". They cannot stop a copy of the seed file used on another machine;
// that is a structural matter -- one account (and so one signer) per device.

// signLedgerPath is the per-wallet record of signed settle digests.
func signLedgerPath(addr string) string {
	return filepath.Join(walletDir(), addr+".signed")
}

// ensureWalletDir creates the wallet directory if the CLI is signing before any
// wallet has been written (tests, or a restored directory).
func ensureWalletDir() error {
	return os.MkdirAll(walletDir(), 0o700)
}

// recordSettle refuses to sign a second, different body for a sequence.
//
// Signing the same body twice is fine and is not rewritten: the signature is
// deterministic in (seed, key index, digest), so a retry produces identical
// bytes and reveals nothing new.
func recordSettle(addr string, seq uint64, digest [32]byte) error {
	if err := ensureWalletDir(); err != nil {
		return err
	}
	path := signLedgerPath(addr)

	previous := make(map[uint64]string)
	if b, err := os.ReadFile(path); err == nil {
		sc := bufio.NewScanner(bytes.NewReader(b))
		for sc.Scan() {
			fields := strings.Fields(sc.Text())
			if len(fields) != 2 {
				continue
			}
			n, perr := strconv.ParseUint(fields[0], 10, 64)
			if perr != nil {
				continue
			}
			previous[n] = fields[1]
		}
	} else if !os.IsNotExist(err) {
		return err
	}

	cur := hex.EncodeToString(digest[:])
	if old, ok := previous[seq]; ok {
		if old == cur {
			return nil // same body: identical signature, nothing revealed
		}
		return fmt.Errorf(
			"refusing to sign seq %d twice: already signed a different body (%s…, now %s…); "+
				"a second signature under the same one-time key would leak it",
			seq, old[:8], cur[:8])
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if _, err := fmt.Fprintf(f, "%d %s\n", seq, cur); err != nil {
		return err
	}
	return nil
}
