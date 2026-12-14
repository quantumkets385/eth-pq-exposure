package keccak

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestSum256(t *testing.T) {
	tests := []struct {
		name string
		in   []byte
		want string
	}{
		{
			name: "empty",
			in:   nil,
			want: "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
		},
		{
			name: "abc",
			in:   []byte("abc"),
			want: "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
		},
		{
			name: "two_blocks_exact",
			in:   bytes.Repeat([]byte{0x61}, 136),
			want: "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := Sum256(tc.in)
			if gotHex := hex.EncodeToString(got[:]); gotHex != tc.want {
				t.Fatalf("got %s want %s", gotHex, tc.want)
			}
		})
	}
}

func TestChecksumAddress(t *testing.T) {
	raw, err := hex.DecodeString("d8da6bf26964af9d7eed9e03e53415d37aa96045")
	if err != nil {
		t.Fatal(err)
	}
	var a [20]byte
	copy(a[:], raw)
	want := "0xd8dA6BF26964aF9D7eEd9e03E53415D37aA96045"
	if got := ChecksumAddress(a); got != want {
		t.Fatalf("got %s want %s", got, want)
	}
}
