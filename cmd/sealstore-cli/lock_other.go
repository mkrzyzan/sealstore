//go:build !unix

package main

// lockWallet is a no-op where flock is unavailable. The sign ledger in guard.go
// still refuses a second, different body for a sequence, but concurrent
// signers are not prevented on these platforms -- run one wallet per machine.
func lockWallet(addr string) (func(), error) {
	return func() {}, nil
}
