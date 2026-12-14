package rlp

import (
	"encoding/binary"
	"errors"
	"fmt"
)

var (
	ErrTruncated    = errors.New("rlp input truncated")
	ErrNonCanonical = errors.New("non-canonical rlp encoding")
	ErrTrailingData = errors.New("trailing bytes after rlp item")
	ErrInvalidInt   = errors.New("invalid rlp integer")
)

type Item struct {
	IsList bool
	Bytes  []byte
	List   []Item
}

func BytesItem(b []byte) Item {
	return Item{Bytes: b}
}

func ListItem(items ...Item) Item {
	return Item{IsList: true, List: items}
}

func Uint64Item(v uint64) Item {
	if v == 0 {
		return Item{Bytes: nil}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], v)
	off := 0
	for off < 8 && buf[off] == 0 {
		off++
	}
	out := make([]byte, 8-off)
	copy(out, buf[off:])
	return Item{Bytes: out}
}

func (it Item) Uint64() (uint64, error) {
	if it.IsList || len(it.Bytes) > 8 {
		return 0, ErrInvalidInt
	}
	if len(it.Bytes) > 0 && it.Bytes[0] == 0 {
		return 0, ErrNonCanonical
	}
	var v uint64
	for _, b := range it.Bytes {
		v = (v << 8) | uint64(b)
	}
	return v, nil
}

func Decode(in []byte) (Item, error) {
	it, n, err := decodeAt(in, 0)
	if err != nil {
		return Item{}, err
	}
	if n != len(in) {
		return Item{}, ErrTrailingData
	}
	return it, nil
}

func decodeAt(in []byte, off int) (Item, int, error) {
	if off >= len(in) {
		return Item{}, 0, ErrTruncated
	}
	p := in[off]
	switch {
	case p < 0x80:
		return Item{Bytes: []byte{p}}, off + 1, nil
	case p <= 0xb7:
		n := int(p - 0x80)
		start := off + 1
		end := start + n
		if end > len(in) {
			return Item{}, 0, ErrTruncated
		}
		if n == 1 && in[start] < 0x80 {
			return Item{}, 0, ErrNonCanonical
		}
		out := append([]byte(nil), in[start:end]...)
		return Item{Bytes: out}, end, nil
	case p <= 0xbf:
		lenBytes := int(p - 0xb7)
		n, start, err := readLength(in, off+1, lenBytes)
		if err != nil {
			return Item{}, 0, err
		}
		end := start + n
		if end > len(in) {
			return Item{}, 0, ErrTruncated
		}
		out := append([]byte(nil), in[start:end]...)
		return Item{Bytes: out}, end, nil
	case p <= 0xf7:
		n := int(p - 0xc0)
		start := off + 1
		end := start + n
		if end > len(in) {
			return Item{}, 0, ErrTruncated
		}
		items, err := decodeList(in, start, end)
		if err != nil {
			return Item{}, 0, err
		}
		return Item{IsList: true, List: items}, end, nil
	default:
		lenBytes := int(p - 0xf7)
		n, start, err := readLength(in, off+1, lenBytes)
		if err != nil {
			return Item{}, 0, err
		}
		end := start + n
		if end > len(in) {
			return Item{}, 0, ErrTruncated
		}
		items, err := decodeList(in, start, end)
		if err != nil {
			return Item{}, 0, err
		}
		return Item{IsList: true, List: items}, end, nil
	}
}

func readLength(in []byte, off, lenBytes int) (int, int, error) {
	if off+lenBytes > len(in) {
		return 0, 0, ErrTruncated
	}
	if in[off] == 0 {
		return 0, 0, ErrNonCanonical
	}
	if lenBytes > 4 {
		return 0, 0, fmt.Errorf("%w: length prefix too large", ErrNonCanonical)
	}
	n := 0
	for i := 0; i < lenBytes; i++ {
		n = (n << 8) | int(in[off+i])
	}
	if n < 56 {
		return 0, 0, ErrNonCanonical
	}
	return n, off + lenBytes, nil
}

func decodeList(in []byte, start, end int) ([]Item, error) {
	items := make([]Item, 0)
	cur := start
	for cur < end {
		it, next, err := decodeAt(in, cur)
		if err != nil {
			return nil, err
		}
		if next > end {
			return nil, ErrTruncated
		}
		items = append(items, it)
		cur = next
	}
	return items, nil
}

func Encode(it Item) []byte {
	if !it.IsList {
		b := it.Bytes
		if len(b) == 1 && b[0] < 0x80 {
			return []byte{b[0]}
		}
		return append(encodeLen(len(b), 0x80), b...)
	}
	var payload []byte
	for _, sub := range it.List {
		payload = append(payload, Encode(sub)...)
	}
	return append(encodeLen(len(payload), 0xc0), payload...)
}

func encodeLen(n int, offset byte) []byte {
	if n < 56 {
		return []byte{offset + byte(n)}
	}
	var buf [8]byte
	binary.BigEndian.PutUint64(buf[:], uint64(n))
	off := 0
	for off < 8 && buf[off] == 0 {
		off++
	}
	lenBytes := 8 - off
	out := make([]byte, 1+lenBytes)
	out[0] = offset + 55 + byte(lenBytes)
	copy(out[1:], buf[off:])
	return out
}
