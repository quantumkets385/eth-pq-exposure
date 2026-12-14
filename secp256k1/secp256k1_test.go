package secp256k1

import (
	"encoding/hex"
	"errors"
	"math/big"
	"testing"

	"github.com/quantumkets385/eth-pq-exposure/keccak"
)

func TestGeneratorAndRecover(t *testing.T) {
	sk := big.NewInt(1)
	pk := ScalarBaseMult(sk)
	u, c, err := EncodePubKey(pk)
	if err != nil {
		t.Fatalf("EncodePubKey: %v", err)
	}
	if got := hex.EncodeToString(c[:]); got != "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798" {
		t.Fatalf("G compressed mismatch: %s", got)
	}
	addr := AddressFromPubKey(u)
	if got := keccak.ChecksumAddress(addr); got != "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf" {
		t.Fatalf("sk=1 address mismatch: %s", got)
	}

	msgHash := keccak.Sum256([]byte("eth-pq-exposure-vector"))
	rid, r, s, err := SignDeterministic(msgHash, sk)
	if err != nil {
		t.Fatalf("SignDeterministic: %v", err)
	}
	ru, rc, err := RecoverPubKey(msgHash, rid, r, s)
	if err != nil {
		t.Fatalf("RecoverPubKey: %v", err)
	}
	if ru != u || rc != c {
		t.Fatalf("recovered pubkey mismatch")
	}
}

func TestRecoverRejectsInvalid(t *testing.T) {
	var h [32]byte
	if _, _, err := RecoverPubKey(h, 4, big.NewInt(1), big.NewInt(1)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for recID=4, got %v", err)
	}
	if _, _, err := RecoverPubKey(h, 0, big.NewInt(0), big.NewInt(1)); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for r=0, got %v", err)
	}
	if _, _, err := RecoverPubKey(h, 0, big.NewInt(1), N); !errors.Is(err, ErrInvalidSignature) {
		t.Fatalf("expected ErrInvalidSignature for s=N, got %v", err)
	}
}
