package tx

import (
	"bytes"
	"errors"
	"math/big"
	"testing"

	"github.com/quantumkets385/eth-pq-exposure/keccak"
	"github.com/quantumkets385/eth-pq-exposure/rlp"
	"github.com/quantumkets385/eth-pq-exposure/secp256k1"
)

func bigBytesTrimmed(v *big.Int) []byte {
	return v.Bytes()
}

func signTyped(t *testing.T, kind byte, unsigned []rlp.Item, sk *big.Int) []byte {
	t.Helper()
	enc := rlp.Encode(rlp.ListItem(unsigned...))
	pre := append([]byte{kind}, enc...)
	dig := keccak.Sum256(pre)
	rid, r, s, err := secp256k1.SignDeterministic(dig, sk)
	if err != nil {
		t.Fatalf("SignDeterministic: %v", err)
	}
	signed := append(append([]rlp.Item(nil), unsigned...),
		rlp.Uint64Item(uint64(rid)),
		rlp.BytesItem(bigBytesTrimmed(r)),
		rlp.BytesItem(bigBytesTrimmed(s)),
	)
	return append([]byte{kind}, rlp.Encode(rlp.ListItem(signed...))...)
}

func TestRecoverAllEnvelopes(t *testing.T) {
	sk, _ := new(big.Int).SetString("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318", 16)
	pk := secp256k1.ScalarBaseMult(sk)
	wantU, wantC, err := secp256k1.EncodePubKey(pk)
	if err != nil {
		t.Fatal(err)
	}
	wantAddr := keccak.ChecksumAddress(secp256k1.AddressFromPubKey(wantU))
	toAddr := bytes.Repeat([]byte{0x11}, 20)
	emptyAL := rlp.ListItem()

	// Legacy pre-EIP-155
	legacyBase := []rlp.Item{
		rlp.Uint64Item(0),
		rlp.Uint64Item(20_000_000_000),
		rlp.Uint64Item(21_000),
		rlp.BytesItem(toAddr),
		rlp.Uint64Item(1_000),
		rlp.BytesItem(nil),
	}
	legDig := keccak.Sum256(rlp.Encode(rlp.ListItem(legacyBase...)))
	rid, r, s, err := secp256k1.SignDeterministic(legDig, sk)
	if err != nil {
		t.Fatal(err)
	}
	legWire := rlp.Encode(rlp.ListItem(append(append([]rlp.Item(nil), legacyBase...),
		rlp.Uint64Item(uint64(27+rid)),
		rlp.BytesItem(bigBytesTrimmed(r)),
		rlp.BytesItem(bigBytesTrimmed(s)),
	)...))

	// EIP-155 (chainId = 1)
	eip155Unsigned := append(append([]rlp.Item(nil), legacyBase...),
		rlp.Uint64Item(1),
		rlp.BytesItem(nil),
		rlp.BytesItem(nil),
	)
	e155Dig := keccak.Sum256(rlp.Encode(rlp.ListItem(eip155Unsigned...)))
	rid155, r155, s155, err := secp256k1.SignDeterministic(e155Dig, sk)
	if err != nil {
		t.Fatal(err)
	}
	e155Wire := rlp.Encode(rlp.ListItem(append(append([]rlp.Item(nil), legacyBase...),
		rlp.Uint64Item(35+2*1+uint64(rid155)),
		rlp.BytesItem(bigBytesTrimmed(r155)),
		rlp.BytesItem(bigBytesTrimmed(s155)),
	)...))

	// Type 1 (EIP-2930)
	t1Wire := signTyped(t, 0x01, []rlp.Item{
		rlp.Uint64Item(1), rlp.Uint64Item(10), rlp.Uint64Item(25_000_000_000),
		rlp.Uint64Item(30_000), rlp.BytesItem(toAddr), rlp.Uint64Item(500),
		rlp.BytesItem([]byte{0x01, 0x02}), emptyAL,
	}, sk)

	// Type 2 (EIP-1559)
	t2Wire := signTyped(t, 0x02, []rlp.Item{
		rlp.Uint64Item(1), rlp.Uint64Item(11), rlp.Uint64Item(1_500_000_000),
		rlp.Uint64Item(30_000_000_000), rlp.Uint64Item(50_000), rlp.BytesItem(toAddr),
		rlp.Uint64Item(12345), rlp.BytesItem([]byte{0xaa, 0xbb}), emptyAL,
	}, sk)

	// Type 3 (EIP-4844)
	blob := bytes.Repeat([]byte{0xab}, 32)
	blob[0] = 0x01
	t3Wire := signTyped(t, 0x03, []rlp.Item{
		rlp.Uint64Item(1), rlp.Uint64Item(12), rlp.Uint64Item(1_000_000_000),
		rlp.Uint64Item(40_000_000_000), rlp.Uint64Item(21_000), rlp.BytesItem(toAddr),
		rlp.Uint64Item(0), rlp.BytesItem(nil), emptyAL, rlp.Uint64Item(1_000_000_000),
		rlp.ListItem(rlp.BytesItem(blob)),
	}, sk)

	// Type 4 (EIP-7702)
	t4Wire := signTyped(t, 0x04, []rlp.Item{
		rlp.Uint64Item(1), rlp.Uint64Item(13), rlp.Uint64Item(1_000_000_000),
		rlp.Uint64Item(30_000_000_000), rlp.Uint64Item(46_000), rlp.BytesItem(toAddr),
		rlp.Uint64Item(0), rlp.BytesItem(nil), emptyAL, rlp.ListItem(),
	}, sk)

	tests := []struct {
		name     string
		wire     []byte
		wantType string
		hasCID   bool
	}{
		{"legacy", legWire, "legacy_pre_eip155", false},
		{"eip155", e155Wire, "legacy_eip155", true},
		{"eip2930", t1Wire, "eip2930_type1", true},
		{"eip1559", t2Wire, "eip1559_type2", true},
		{"eip4844", t3Wire, "eip4844_type3", true},
		{"eip7702", t4Wire, "eip7702_type4", true},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			rec, err := RecoverRaw(tc.wire)
			if err != nil {
				t.Fatalf("RecoverRaw: %v", err)
			}
			if rec.TxType != tc.wantType {
				t.Fatalf("type: got %s want %s", rec.TxType, tc.wantType)
			}
			if rec.ChecksumAddress != wantAddr {
				t.Fatalf("addr: got %s want %s", rec.ChecksumAddress, wantAddr)
			}
			if rec.PubKeyUncomp != wantU || rec.PubKeyComp != wantC {
				t.Fatalf("pubkey mismatch")
			}
			if tc.hasCID && (rec.ChainID == nil || *rec.ChainID != 1) {
				t.Fatalf("expected chain_id=1, got %v", rec.ChainID)
			}
		})
	}
}

func TestRecoverErrors(t *testing.T) {
	if _, err := RecoverRaw(nil); !errors.Is(err, ErrEmptyTx) {
		t.Fatalf("expected ErrEmptyTx, got %v", err)
	}
	if _, err := RecoverRaw([]byte{0x7e, 0xc0}); !errors.Is(err, ErrUnsupportedTx) {
		t.Fatalf("expected ErrUnsupportedTx, got %v", err)
	}
}
