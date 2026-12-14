package keccak

import (
	"encoding/binary"
	"encoding/hex"
	"math/bits"
)

const rate256 = 136

var rc = [24]uint64{
	0x0000000000000001, 0x0000000000008082, 0x800000000000808a, 0x8000000080008000,
	0x000000000000808b, 0x0000000080000001, 0x8000000080008081, 0x8000000000008009,
	0x000000000000008a, 0x0000000000000088, 0x0000000080008009, 0x000000008000000a,
	0x000000008000808b, 0x800000000000008b, 0x8000000000008089, 0x8000000000008003,
	0x8000000000008002, 0x8000000000000080, 0x000000000000800a, 0x800000008000000a,
	0x8000000080008081, 0x8000000000008080, 0x0000000080000001, 0x8000000080008008,
}

var piIdx = [24]int{
	10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4,
	15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
}

var rhoOff = [24]int{
	1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14,
	27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
}

func permute(st *[25]uint64) {
	var c, d [5]uint64
	for r := 0; r < 24; r++ {
		for x := 0; x < 5; x++ {
			c[x] = st[x] ^ st[x+5] ^ st[x+10] ^ st[x+15] ^ st[x+20]
		}
		for x := 0; x < 5; x++ {
			d[x] = c[(x+4)%5] ^ bits.RotateLeft64(c[(x+1)%5], 1)
			for y := 0; y < 25; y += 5 {
				st[x+y] ^= d[x]
			}
		}

		cur := st[1]
		for i := 0; i < 24; i++ {
			j := piIdx[i]
			tmp := st[j]
			st[j] = bits.RotateLeft64(cur, rhoOff[i])
			cur = tmp
		}

		for y := 0; y < 25; y += 5 {
			t0, t1, t2, t3, t4 := st[y], st[y+1], st[y+2], st[y+3], st[y+4]
			st[y] = t0 ^ (^t1 & t2)
			st[y+1] = t1 ^ (^t2 & t3)
			st[y+2] = t2 ^ (^t3 & t4)
			st[y+3] = t3 ^ (^t4 & t0)
			st[y+4] = t4 ^ (^t0 & t1)
		}

		st[0] ^= rc[r]
	}
}

// Sum256 computes Ethereum Keccak-256 using 0x01 domain padding (not NIST 0x06).
func Sum256(data []byte) [32]byte {
	var st [25]uint64
	off := 0
	for len(data)-off >= rate256 {
		for i := 0; i < rate256/8; i++ {
			st[i] ^= binary.LittleEndian.Uint64(data[off+i*8:])
		}
		permute(&st)
		off += rate256
	}

	var buf [rate256]byte
	rem := copy(buf[:], data[off:])
	buf[rem] ^= 0x01
	buf[rate256-1] ^= 0x80
	for i := 0; i < rate256/8; i++ {
		st[i] ^= binary.LittleEndian.Uint64(buf[i*8:])
	}
	permute(&st)

	var out [32]byte
	for i := 0; i < 4; i++ {
		binary.LittleEndian.PutUint64(out[i*8:], st[i])
	}
	return out
}

// ChecksumAddress formats a 20-byte address with EIP-55 mixed-case checksum.
func ChecksumAddress(addr [20]byte) string {
	low := hex.EncodeToString(addr[:])
	dig := Sum256([]byte(low))
	out := make([]byte, 42)
	out[0] = '0'
	out[1] = 'x'
	for i := 0; i < 40; i++ {
		c := low[i]
		nib := dig[i/2]
		if i%2 == 0 {
			nib >>= 4
		} else {
			nib &= 0x0f
		}
		if c >= 'a' && c <= 'f' && nib >= 8 {
			c -= 'a' - 'A'
		}
		out[2+i] = c
	}
	return string(out)
}
