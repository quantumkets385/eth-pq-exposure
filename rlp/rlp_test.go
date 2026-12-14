package rlp

import (
	"bytes"
	"encoding/hex"
	"errors"
	"testing"
)

func TestRoundTrip(t *testing.T) {
	tests := []struct {
		name    string
		item    Item
		wantHex string
	}{
		{
			name:    "empty_bytes",
			item:    BytesItem(nil),
			wantHex: "80",
		},
		{
			name:    "single_low_byte",
			item:    BytesItem([]byte{0x7f}),
			wantHex: "7f",
		},
		{
			name:    "dog",
			item:    BytesItem([]byte("dog")),
			wantHex: "83646f67",
		},
		{
			name:    "list_cat_dog",
			item:    ListItem(BytesItem([]byte("cat")), BytesItem([]byte("dog"))),
			wantHex: "c88363617483646f67",
		},
		{
			name:    "long_string_56",
			item:    BytesItem(bytes.Repeat([]byte{'a'}, 56)),
			wantHex: "b838" + hex.EncodeToString(bytes.Repeat([]byte{'a'}, 56)),
		},
		{
			name:    "uint64_1024",
			item:    Uint64Item(1024),
			wantHex: "820400",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			enc := Encode(tc.item)
			if gotHex := hex.EncodeToString(enc); gotHex != tc.wantHex {
				t.Fatalf("encode: got %s want %s", gotHex, tc.wantHex)
			}
			dec, err := Decode(enc)
			if err != nil {
				t.Fatalf("decode: %v", err)
			}
			if !bytes.Equal(Encode(dec), enc) {
				t.Fatalf("re-encode mismatch")
			}
		})
	}
}

func TestDecodeErrors(t *testing.T) {
	tests := []struct {
		name    string
		hexIn   string
		wantErr error
	}{
		{
			name:    "non_canonical_single_byte",
			hexIn:   "8105",
			wantErr: ErrNonCanonical,
		},
		{
			name:    "non_canonical_short_long_prefix",
			hexIn:   "b8020004",
			wantErr: ErrNonCanonical,
		},
		{
			name:    "trailing_data",
			hexIn:   "8080",
			wantErr: ErrTrailingData,
		},
		{
			name:    "truncated",
			hexIn:   "83646f",
			wantErr: ErrTruncated,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			b, err := hex.DecodeString(tc.hexIn)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := Decode(b); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v want %v", err, tc.wantErr)
			}
		})
	}
}
