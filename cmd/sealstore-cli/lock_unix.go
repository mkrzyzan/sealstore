//go:build unix

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// lockWallet takes an exclusive, non-blocking lock on the wallet's lock file
// and returns the release function.
//
// This is the first half of the one-signer guarantee: a second process opening
// the same wallet fails here instead of signing with the same seed. It is
// advisory (flock), so it protects against two of *our* processes, not against
// a different program copying the file -- that is a machine-boundary problem,
// handled by one account per device.
func lockWallet(addr string) (func(), error) {
	if err := ensureWalletDir(); err != nil {
		return nil, err
	}
	path := filepath.Join(walletDir(), addr+".lock")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf(
			"wallet %s is locked by another process; refusing to sign "+
				"(two signers sharing one seed leak its one-time keys)", addr)
	}
	return func() {
		_ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		_ = f.Close()
	}, nil
}
