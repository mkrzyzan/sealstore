package main

import (
	"strings"
	"testing"
)

// TestRecordSettleRefusesSecondBody is the whole point of the ledger: signing
// a different message with the same one-time key leaks it, so the second
// signature must not happen.
func TestRecordSettleRefusesSecondBody(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	addr := "aaaa"

	bodyA := [32]byte{1, 2, 3}
	bodyB := [32]byte{9, 9, 9}

	if err := recordSettle(addr, 0, bodyA); err != nil {
		t.Fatalf("first sign refused: %v", err)
	}
	// Retrying the identical body is legitimate: the signature is
	// deterministic, so it is the same bytes and reveals nothing new.
	if err := recordSettle(addr, 0, bodyA); err != nil {
		t.Fatalf("identical retry refused: %v", err)
	}
	// A different body for the same key must be refused.
	err := recordSettle(addr, 0, bodyB)
	if err == nil {
		t.Fatal("recordSettle accepted a second, different body for one key")
	}
	if !strings.Contains(err.Error(), "would leak it") {
		t.Errorf("error should explain the leak, got: %v", err)
	}

	// A different sequence is unaffected.
	if err := recordSettle(addr, 1, bodyB); err != nil {
		t.Fatalf("next sequence refused: %v", err)
	}
}

// TestLockWalletIsExclusive asserts a second signer on the same wallet fails
// while the first holds the lock, and succeeds once released.
func TestLockWalletIsExclusive(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	addr := "bbbb"

	release, err := lockWallet(addr)
	if err != nil {
		t.Fatalf("first lock failed: %v", err)
	}
	if _, err := lockWallet(addr); err == nil {
		t.Fatal("second lock succeeded; two signers would share one seed")
	}
	release()
	if release2, err := lockWallet(addr); err != nil {
		t.Fatalf("lock after release failed: %v", err)
	} else {
		release2()
	}
}
