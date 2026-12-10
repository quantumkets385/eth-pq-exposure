use crate::keccak::{keccak256, Addr, Hash};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct U256(pub [u64; 4]);

// secp256k1 field prime p = 2^256 - 2^32 - 977
pub const P: U256 = U256([
    0xfffffffefffffc2f,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
]);

const P_MINUS_2: U256 = U256([
    0xfffffffefffffc2d,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0xffffffffffffffff,
]);

const P_PLUS_1_DIV_4: U256 = U256([
    0xffffffffbfffff0c,
    0xffffffffffffffff,
    0xffffffffffffffff,
    0x3fffffffffffffff,
]);

// secp256k1 group order n
pub const N: U256 = U256([
    0xbfd25e8cd0364141,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
]);

const N_MINUS_2: U256 = U256([
    0xbfd25e8cd036413f,
    0xbaaedce6af48a03b,
    0xfffffffffffffffe,
    0xffffffffffffffff,
]);

const N_HALF: U256 = U256([
    0xdfe92f46681b20a0,
    0x5d576e7357a4501d,
    0xffffffffffffffff,
    0x7fffffffffffffff,
]);

pub const GX: U256 = U256([
    0x59f2815b16f81798,
    0x029bfcdb2dce28d9,
    0x55a06295ce870b07,
    0x79be667ef9dcbbac,
]);

pub const GY: U256 = U256([
    0x9c47d08ffb10d4b8,
    0xfd17b448a6855419,
    0x5da4fbfc0e1108a8,
    0x483ada7726a3c465,
]);

pub const ZERO: U256 = U256([0, 0, 0, 0]);
pub const ONE: U256 = U256([1, 0, 0, 0]);
const SEVEN: U256 = U256([7, 0, 0, 0]);
const C_P: u128 = 0x1000003d1;

impl U256 {
    pub fn from_be(buf: &[u8; 32]) -> Self {
        let mut limbs = [0u64; 4];
        for i in 0..4 {
            let mut w = [0u8; 8];
            w.copy_from_slice(&buf[8 * (3 - i)..8 * (4 - i)]);
            limbs[i] = u64::from_be_bytes(w);
        }
        U256(limbs)
    }

    pub fn to_be(self) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..4 {
            out[8 * (3 - i)..8 * (4 - i)].copy_from_slice(&self.0[i].to_be_bytes());
        }
        out
    }

    pub fn is_zero(self) -> bool {
        self.0 == [0, 0, 0, 0]
    }

    pub fn is_odd(self) -> bool {
        (self.0[0] & 1) == 1
    }

    pub fn bit(self, idx: usize) -> bool {
        ((self.0[idx / 64] >> (idx % 64)) & 1) == 1
    }

    pub fn ge(self, rhs: U256) -> bool {
        for i in (0..4).rev() {
            if self.0[i] != rhs.0[i] {
                return self.0[i] > rhs.0[i];
            }
        }
        true
    }
}

fn adc_u256(a: U256, b: U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut c = 0u128;
    for i in 0..4 {
        let s = (a.0[i] as u128) + (b.0[i] as u128) + c;
        out[i] = s as u64;
        c = s >> 64;
    }
    (U256(out), c as u64)
}

fn sbb_u256(a: U256, b: U256) -> (U256, u64) {
    let mut out = [0u64; 4];
    let mut br = 0u128;
    for i in 0..4 {
        let ai = a.0[i] as u128;
        let bi = (b.0[i] as u128) + br;
        if ai >= bi {
            out[i] = (ai - bi) as u64;
            br = 0;
        } else {
            out[i] = ((1u128 << 64) + ai - bi) as u64;
            br = 1;
        }
    }
    (U256(out), br as u64)
}

fn add_mod(a: U256, b: U256, m: U256) -> U256 {
    let (sum, carry) = adc_u256(a, b);
    if carry != 0 || sum.ge(m) {
        sbb_u256(sum, m).0
    } else {
        sum
    }
}

fn sub_mod(a: U256, b: U256, m: U256) -> U256 {
    let (diff, borrow) = sbb_u256(a, b);
    if borrow != 0 {
        adc_u256(diff, m).0
    } else {
        diff
    }
}

fn neg_mod(a: U256, m: U256) -> U256 {
    if a.is_zero() {
        ZERO
    } else {
        sbb_u256(m, a).0
    }
}

// fold 512-bit product using 2^256 == 2^32 + 977 (mod p)
fn mul_p(a: U256, b: U256) -> U256 {
    let mut t = [0u64; 8];
    for i in 0..4 {
        let mut c = 0u128;
        for j in 0..4 {
            let p = (a.0[i] as u128) * (b.0[j] as u128) + (t[i + j] as u128) + c;
            t[i + j] = p as u64;
            c = p >> 64;
        }
        t[i + 4] = c as u64;
    }

    let mut s = [0u64; 5];
    let mut c = 0u128;
    for i in 0..4 {
        let v = (t[i] as u128) + (t[i + 4] as u128) * C_P + c;
        s[i] = v as u64;
        c = v >> 64;
    }
    s[4] = c as u64;

    let mut r = [0u64; 4];
    let mut c2 = (s[4] as u128) * C_P;
    for i in 0..4 {
        let v = (s[i] as u128) + c2;
        r[i] = v as u64;
        c2 = v >> 64;
    }
    let mut out = U256(r);
    if c2 != 0 {
        out = sbb_u256(out, P).0;
    }
    if out.ge(P) {
        out = sbb_u256(out, P).0;
    }
    out
}

fn sqr_p(a: U256) -> U256 {
    mul_p(a, a)
}

fn pow_p(mut base: U256, exp: U256) -> U256 {
    let mut acc = ONE;
    for i in 0..256 {
        if exp.bit(i) {
            acc = mul_p(acc, base);
        }
        base = sqr_p(base);
    }
    acc
}

fn inv_p(a: U256) -> U256 {
    pow_p(a, P_MINUS_2)
}

fn mul_n(a: U256, b: U256) -> U256 {
    let mut acc = ZERO;
    let mut cur = if a.ge(N) { sbb_u256(a, N).0 } else { a };
    for i in 0..256 {
        if b.bit(i) {
            acc = add_mod(acc, cur, N);
        }
        cur = add_mod(cur, cur, N);
    }
    acc
}

fn inv_n(mut base: U256) -> U256 {
    let mut acc = ONE;
    for i in 0..256 {
        if N_MINUS_2.bit(i) {
            acc = mul_n(acc, base);
        }
        base = mul_n(base, base);
    }
    acc
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Point {
    pub x: U256,
    pub y: U256,
}

#[derive(Clone, Copy)]
struct Jac {
    x: U256,
    y: U256,
    z: U256,
}

impl Jac {
    fn inf() -> Self {
        Jac {
            x: ZERO,
            y: ONE,
            z: ZERO,
        }
    }

    fn from_affine(p: Point) -> Self {
        Jac {
            x: p.x,
            y: p.y,
            z: ONE,
        }
    }

    fn is_inf(self) -> bool {
        self.z.is_zero()
    }

    fn to_affine(self) -> Option<Point> {
        if self.is_inf() {
            return None;
        }
        let zi = inv_p(self.z);
        let zi2 = sqr_p(zi);
        let zi3 = mul_p(zi2, zi);
        Some(Point {
            x: mul_p(self.x, zi2),
            y: mul_p(self.y, zi3),
        })
    }
}

// jacobian doubling for short weierstrass y^2 = x^3 + 7 (a = 0)
fn jac_double(p: Jac) -> Jac {
    if p.is_inf() || p.y.is_zero() {
        return Jac::inf();
    }
    let y2 = sqr_p(p.y);
    let y4 = sqr_p(y2);
    let xy2 = mul_p(p.x, y2);
    let s = add_mod(add_mod(xy2, xy2, P), add_mod(xy2, xy2, P), P);
    let x2 = sqr_p(p.x);
    let m = add_mod(add_mod(x2, x2, P), x2, P);
    let x3 = sub_mod(sqr_p(m), add_mod(s, s, P), P);
    let eight_y4 = add_mod(
        add_mod(add_mod(y4, y4, P), add_mod(y4, y4, P), P),
        add_mod(add_mod(y4, y4, P), add_mod(y4, y4, P), P),
        P,
    );
    let y3 = sub_mod(mul_p(m, sub_mod(s, x3, P)), eight_y4, P);
    let yz = mul_p(p.y, p.z);
    let z3 = add_mod(yz, yz, P);
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn jac_add(p: Jac, q: Jac) -> Jac {
    if p.is_inf() {
        return q;
    }
    if q.is_inf() {
        return p;
    }
    let z1z1 = sqr_p(p.z);
    let z2z2 = sqr_p(q.z);
    let u1 = mul_p(p.x, z2z2);
    let u2 = mul_p(q.x, z1z1);
    let s1 = mul_p(p.y, mul_p(q.z, z2z2));
    let s2 = mul_p(q.y, mul_p(p.z, z1z1));
    let h = sub_mod(u2, u1, P);
    let r = sub_mod(s2, s1, P);
    if h.is_zero() {
        if r.is_zero() {
            return jac_double(p);
        }
        return Jac::inf();
    }
    let hh = sqr_p(h);
    let hhh = mul_p(h, hh);
    let v = mul_p(u1, hh);
    let x3 = sub_mod(sub_mod(sqr_p(r), hhh, P), add_mod(v, v, P), P);
    let y3 = sub_mod(mul_p(r, sub_mod(v, x3, P)), mul_p(s1, hhh), P);
    let z3 = mul_p(mul_p(p.z, q.z), h);
    Jac {
        x: x3,
        y: y3,
        z: z3,
    }
}

fn jac_mul(k: U256, base: Point) -> Jac {
    let mut acc = Jac::inf();
    let mut cur = Jac::from_affine(base);
    for i in 0..256 {
        if k.bit(i) {
            acc = jac_add(acc, cur);
        }
        cur = jac_double(cur);
    }
    acc
}

pub fn is_on_curve(pt: Point) -> bool {
    if pt.x.ge(P) || pt.y.ge(P) {
        return false;
    }
    let lhs = sqr_p(pt.y);
    let rhs = add_mod(mul_p(sqr_p(pt.x), pt.x), SEVEN, P);
    lhs == rhs
}

pub fn pubkey_from_sk(sk: U256) -> Result<Point, String> {
    if sk.is_zero() || sk.ge(N) {
        return Err("private key out of secp256k1 order range".to_string());
    }
    jac_mul(sk, Point { x: GX, y: GY })
        .to_affine()
        .ok_or_else(|| "invalid generator product".to_string())
}

pub fn pubkey_uncompressed(pt: Point) -> [u8; 65] {
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(&pt.x.to_be());
    out[33..65].copy_from_slice(&pt.y.to_be());
    out
}

pub fn pubkey_compressed(pt: Point) -> [u8; 33] {
    let mut out = [0u8; 33];
    out[0] = if pt.y.is_odd() { 0x03 } else { 0x02 };
    out[1..33].copy_from_slice(&pt.x.to_be());
    out
}

pub fn pubkey_to_addr(pt: Point) -> Addr {
    let mut raw = [0u8; 64];
    raw[0..32].copy_from_slice(&pt.x.to_be());
    raw[32..64].copy_from_slice(&pt.y.to_be());
    let dig = keccak256(&raw);
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&dig[12..32]);
    addr
}

pub fn ecrecover(msg: &Hash, recid: u8, r_be: &[u8; 32], s_be: &[u8; 32]) -> Result<Point, String> {
    if recid > 1 {
        return Err(format!("invalid recovery id: {}", recid));
    }
    let r = U256::from_be(r_be);
    let s = U256::from_be(s_be);
    if r.is_zero() || r.ge(N) || s.is_zero() || s.ge(N) {
        return Err("signature (r, s) out of secp256k1 order range".to_string());
    }
    if r.ge(P) {
        return Err("signature r exceeds field prime".to_string());
    }
    let y2 = add_mod(mul_p(sqr_p(r), r), SEVEN, P);
    let mut y = pow_p(y2, P_PLUS_1_DIV_4);
    if sqr_p(y) != y2 {
        return Err("no curve point for signature r".to_string());
    }
    if (y.is_odd() as u8) != recid {
        y = neg_mod(y, P);
    }
    let big_r = Point { x: r, y };
    let z_raw = U256::from_be(msg);
    let z = if z_raw.ge(N) {
        sbb_u256(z_raw, N).0
    } else {
        z_raw
    };
    let r_inv = inv_n(r);
    let u1 = mul_n(neg_mod(z, N), r_inv);
    let u2 = mul_n(s, r_inv);

    let g = Point { x: GX, y: GY };
    let q = jac_add(jac_mul(u1, g), jac_mul(u2, big_r))
        .to_affine()
        .ok_or_else(|| "recovered point at infinity".to_string())?;
    if !is_on_curve(q) {
        return Err("recovered point off curve".to_string());
    }
    Ok(q)
}

// deterministic low-s signer used only by offline self-tests
pub fn sign_deterministic(msg: &Hash, sk: U256) -> Result<(u8, [u8; 32], [u8; 32]), String> {
    if sk.is_zero() || sk.ge(N) {
        return Err("private key out of range".to_string());
    }
    let z_raw = U256::from_be(msg);
    let z = if z_raw.ge(N) {
        sbb_u256(z_raw, N).0
    } else {
        z_raw
    };
    let sk_be = sk.to_be();
    let mut ctr = 0u64;
    loop {
        let mut seed = [0u8; 72];
        seed[0..32].copy_from_slice(&sk_be);
        seed[32..64].copy_from_slice(msg);
        seed[64..72].copy_from_slice(&ctr.to_be_bytes());
        ctr += 1;
        let k = U256::from_be(&keccak256(&seed));
        if k.is_zero() || k.ge(N) {
            continue;
        }
        let pt = match jac_mul(k, Point { x: GX, y: GY }).to_affine() {
            Some(p) => p,
            None => continue,
        };
        let r = if pt.x.ge(N) {
            sbb_u256(pt.x, N).0
        } else {
            pt.x
        };
        if r.is_zero() {
            continue;
        }
        let mut s = mul_n(inv_n(k), add_mod(z, mul_n(r, sk), N));
        if s.is_zero() {
            continue;
        }
        let mut recid = pt.y.is_odd() as u8;
        if s.ge(add_mod(N_HALF, ONE, N)) {
            s = neg_mod(s, N);
            recid ^= 1;
        }
        return Ok((recid, r.to_be(), s.to_be()));
    }
}
