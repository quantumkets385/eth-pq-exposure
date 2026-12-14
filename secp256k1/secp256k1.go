package secp256k1

import (
	"errors"
	"math/big"

	"github.com/quantumkets385/eth-pq-exposure/keccak"
)

var (
	P, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F", 16)
	N, _  = new(big.Int).SetString("FFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141", 16)
	Gx, _ = new(big.Int).SetString("79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798", 16)
	Gy, _ = new(big.Int).SetString("483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8", 16)

	// secp256k1 has p = 3 (mod 4), so sqrt(a) = a^((p+1)/4) mod p.
	sqrtExp = new(big.Int).Rsh(new(big.Int).Add(P, big.NewInt(1)), 2)
	big3    = big.NewInt(3)
	big7    = big.NewInt(7)
	halfN   = new(big.Int).Rsh(new(big.Int).Set(N), 1)

	ErrInvalidSignature = errors.New("invalid secp256k1 signature")
	ErrPointNotOnCurve  = errors.New("point not on secp256k1 curve")
	ErrInvalidScalar    = errors.New("invalid scalar")
)

type Point struct {
	X *big.Int
	Y *big.Int
}

func (pt Point) IsInfinity() bool {
	return pt.X == nil || pt.Y == nil
}

func modP(v *big.Int) *big.Int {
	r := new(big.Int).Mod(v, P)
	if r.Sign() < 0 {
		r.Add(r, P)
	}
	return r
}

func modN(v *big.Int) *big.Int {
	r := new(big.Int).Mod(v, N)
	if r.Sign() < 0 {
		r.Add(r, N)
	}
	return r
}

func Add(a, b Point) Point {
	if a.IsInfinity() {
		return b
	}
	if b.IsInfinity() {
		return a
	}
	if a.X.Cmp(b.X) == 0 {
		if a.Y.Cmp(b.Y) == 0 {
			return Double(a)
		}
		return Point{}
	}

	dy := modP(new(big.Int).Sub(b.Y, a.Y))
	dx := modP(new(big.Int).Sub(b.X, a.X))
	dxInv := new(big.Int).ModInverse(dx, P)
	if dxInv == nil {
		return Point{}
	}
	lam := modP(new(big.Int).Mul(dy, dxInv))

	x3 := modP(new(big.Int).Sub(new(big.Int).Sub(new(big.Int).Mul(lam, lam), a.X), b.X))
	y3 := modP(new(big.Int).Sub(new(big.Int).Mul(lam, new(big.Int).Sub(a.X, x3)), a.Y))
	return Point{X: x3, Y: y3}
}

func Double(a Point) Point {
	if a.IsInfinity() || a.Y.Sign() == 0 {
		return Point{}
	}
	num := modP(new(big.Int).Mul(big3, new(big.Int).Mul(a.X, a.X)))
	den := modP(new(big.Int).Lsh(a.Y, 1))
	denInv := new(big.Int).ModInverse(den, P)
	if denInv == nil {
		return Point{}
	}
	lam := modP(new(big.Int).Mul(num, denInv))

	x3 := modP(new(big.Int).Sub(new(big.Int).Mul(lam, lam), new(big.Int).Lsh(a.X, 1)))
	y3 := modP(new(big.Int).Sub(new(big.Int).Mul(lam, new(big.Int).Sub(a.X, x3)), a.Y))
	return Point{X: x3, Y: y3}
}

func ScalarMult(pt Point, k *big.Int) Point {
	if pt.IsInfinity() || k == nil || k.Sign() == 0 {
		return Point{}
	}
	sc := modN(k)
	var acc Point
	cur := pt
	for i := 0; i < sc.BitLen(); i++ {
		if sc.Bit(i) == 1 {
			acc = Add(acc, cur)
		}
		cur = Double(cur)
	}
	return acc
}

func ScalarBaseMult(k *big.Int) Point {
	return ScalarMult(Point{X: new(big.Int).Set(Gx), Y: new(big.Int).Set(Gy)}, k)
}

func EncodePubKey(pt Point) ([65]byte, [33]byte, error) {
	var uncomp [65]byte
	var comp [33]byte
	if pt.IsInfinity() {
		return uncomp, comp, ErrPointNotOnCurve
	}
	uncomp[0] = 0x04
	pt.X.FillBytes(uncomp[1:33])
	pt.Y.FillBytes(uncomp[33:65])
	if pt.Y.Bit(0) == 0 {
		comp[0] = 0x02
	} else {
		comp[0] = 0x03
	}
	copy(comp[1:33], uncomp[1:33])
	return uncomp, comp, nil
}

func AddressFromPubKey(uncomp [65]byte) [20]byte {
	dig := keccak.Sum256(uncomp[1:])
	var out [20]byte
	copy(out[:], dig[12:32])
	return out
}

func RecoverPubKey(hash [32]byte, recID byte, r, s *big.Int) ([65]byte, [33]byte, error) {
	var zeroU [65]byte
	var zeroC [33]byte
	if recID > 3 || r == nil || s == nil {
		return zeroU, zeroC, ErrInvalidSignature
	}
	if r.Sign() <= 0 || r.Cmp(N) >= 0 || s.Sign() <= 0 || s.Cmp(N) >= 0 {
		return zeroU, zeroC, ErrInvalidSignature
	}

	x := new(big.Int).Set(r)
	if recID >= 2 {
		x.Add(x, N)
	}
	if x.Cmp(P) >= 0 {
		return zeroU, zeroC, ErrPointNotOnCurve
	}

	y2 := modP(new(big.Int).Add(new(big.Int).Exp(x, big3, P), big7))
	y := new(big.Int).Exp(y2, sqrtExp, P)
	if modP(new(big.Int).Mul(y, y)).Cmp(y2) != 0 {
		return zeroU, zeroC, ErrPointNotOnCurve
	}
	if y.Bit(0) != uint(recID&1) {
		y.Sub(P, y)
	}

	rPt := Point{X: x, Y: y}
	rInv := new(big.Int).ModInverse(r, N)
	if rInv == nil {
		return zeroU, zeroC, ErrInvalidSignature
	}

	z := modN(new(big.Int).SetBytes(hash[:]))
	negZ := modN(new(big.Int).Neg(z))
	u1 := modN(new(big.Int).Mul(negZ, rInv))
	u2 := modN(new(big.Int).Mul(s, rInv))

	q := Add(ScalarBaseMult(u1), ScalarMult(rPt, u2))
	if q.IsInfinity() {
		return zeroU, zeroC, ErrPointNotOnCurve
	}
	return EncodePubKey(q)
}

// SignDeterministic produces a low-s ECDSA signature for offline test vector verification.
func SignDeterministic(hash [32]byte, sk *big.Int) (byte, *big.Int, *big.Int, error) {
	if sk == nil || sk.Sign() <= 0 || sk.Cmp(N) >= 0 {
		return 0, nil, nil, ErrInvalidScalar
	}
	var skBuf [32]byte
	sk.FillBytes(skBuf[:])
	z := modN(new(big.Int).SetBytes(hash[:]))

	var seed [65]byte
	copy(seed[:32], skBuf[:])
	copy(seed[32:64], hash[:])

	for ctr := byte(0); ctr < 255; ctr++ {
		seed[64] = ctr
		kd := keccak.Sum256(seed[:])
		k := new(big.Int).SetBytes(kd[:])
		if k.Sign() <= 0 || k.Cmp(N) >= 0 {
			continue
		}
		rPt := ScalarBaseMult(k)
		if rPt.IsInfinity() {
			continue
		}
		r := modN(rPt.X)
		if r.Sign() == 0 {
			continue
		}
		recID := byte(rPt.Y.Bit(0))
		if rPt.X.Cmp(N) >= 0 {
			recID |= 2
		}
		kInv := new(big.Int).ModInverse(k, N)
		s := modN(new(big.Int).Mul(kInv, new(big.Int).Add(z, new(big.Int).Mul(r, sk))))
		if s.Sign() == 0 {
			continue
		}
		// eip2: normalize to low-s.
		if s.Cmp(halfN) > 0 {
			s.Sub(N, s)
			recID ^= 1
		}
		return recID, r, s, nil
	}
	return 0, nil, nil, ErrInvalidSignature
}
