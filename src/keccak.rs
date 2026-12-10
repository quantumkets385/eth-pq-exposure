pub type Hash = [u8; 32];
pub type Addr = [u8; 20];

const RC: [u64; 24] = [
    0x0000000000000001,
    0x0000000000008082,
    0x800000000000808a,
    0x8000000080008000,
    0x000000000000808b,
    0x0000000080000001,
    0x8000000080008081,
    0x8000000000008009,
    0x000000000000008a,
    0x0000000000000088,
    0x0000000080008009,
    0x000000008000000a,
    0x000000008000808b,
    0x800000000000008b,
    0x8000000000008089,
    0x8000000000008003,
    0x8000000000008002,
    0x8000000000000080,
    0x000000000000800a,
    0x800000008000000a,
    0x8000000080008081,
    0x8000000000008080,
    0x0000000080000001,
    0x8000000080008008,
];

const ROT: [u32; 24] = [
    1, 3, 6, 10, 15, 21, 28, 36, 45, 55, 2, 14, 27, 41, 56, 8, 25, 43, 62, 18, 39, 61, 20, 44,
];

const PI: [usize; 24] = [
    10, 7, 11, 17, 18, 3, 5, 16, 8, 21, 24, 4, 15, 23, 19, 13, 12, 2, 20, 14, 22, 9, 6, 1,
];

fn keccak_f1600(st: &mut [u64; 25]) {
    for &rc in &RC {
        let mut c = [0u64; 5];
        for x in 0..5 {
            c[x] = st[x] ^ st[x + 5] ^ st[x + 10] ^ st[x + 15] ^ st[x + 20];
        }
        for x in 0..5 {
            let d = c[(x + 4) % 5] ^ c[(x + 1) % 5].rotate_left(1);
            for y in (0..25).step_by(5) {
                st[y + x] ^= d;
            }
        }
        let mut cur = st[1];
        for i in 0..24 {
            let j = PI[i];
            let nxt = st[j];
            st[j] = cur.rotate_left(ROT[i]);
            cur = nxt;
        }
        for y in (0..25).step_by(5) {
            let row = [st[y], st[y + 1], st[y + 2], st[y + 3], st[y + 4]];
            for x in 0..5 {
                st[y + x] ^= (!row[(x + 1) % 5]) & row[(x + 2) % 5];
            }
        }
        st[0] ^= rc;
    }
}

// ethereum keccak256 uses 0x01 pad, not fips 202 0x06
pub fn keccak256(msg: &[u8]) -> Hash {
    const RATE: usize = 136;
    let mut st = [0u64; 25];
    let mut off = 0;
    while msg.len() - off >= RATE {
        absorb(&mut st, &msg[off..off + RATE]);
        keccak_f1600(&mut st);
        off += RATE;
    }
    let mut tail = [0u8; RATE];
    let rem = msg.len() - off;
    tail[..rem].copy_from_slice(&msg[off..]);
    tail[rem] ^= 0x01;
    tail[RATE - 1] ^= 0x80;
    absorb(&mut st, &tail);
    keccak_f1600(&mut st);

    let mut out = [0u8; 32];
    for i in 0..4 {
        out[8 * i..8 * (i + 1)].copy_from_slice(&st[i].to_le_bytes());
    }
    out
}

fn absorb(st: &mut [u64; 25], blk: &[u8]) {
    for i in 0..17 {
        let mut w = [0u8; 8];
        w.copy_from_slice(&blk[8 * i..8 * (i + 1)]);
        st[i] ^= u64::from_le_bytes(w);
    }
}

pub fn to_checksum(addr: &Addr) -> String {
    let low = hex_encode(addr);
    let dig = hex_encode(&keccak256(low.as_bytes()));
    let mut out = String::with_capacity(42);
    out.push_str("0x");
    for (ch, h) in low.bytes().zip(dig.bytes()) {
        let hi = match h {
            b'8'..=b'9' | b'a'..=b'f' => true,
            _ => false,
        };
        if ch.is_ascii_lowercase() && hi {
            out.push((ch - 32) as char);
        } else {
            out.push(ch as char);
        }
    }
    out
}

pub fn hex_encode(buf: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(buf.len() * 2);
    for &b in buf {
        out.push(DIGITS[(b >> 4) as usize] as char);
        out.push(DIGITS[(b & 0x0f) as usize] as char);
    }
    out
}

pub fn hex_decode(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    let raw = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
        .unwrap_or(trimmed);
    if raw.len() % 2 != 0 {
        return Err(format!("odd hex length: {}", raw.len()));
    }
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.chunks_exact(2) {
        let hi = nibble(pair[0])?;
        let lo = nibble(pair[1])?;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

pub fn hex_decode_32(s: &str) -> Result<Hash, String> {
    let buf = hex_decode(s)?;
    if buf.len() != 32 {
        return Err(format!("expected 32 bytes, got {}", buf.len()));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&buf);
    Ok(out)
}

fn nibble(b: u8) -> Result<u8, String> {
    match b {
        b'0'..=b'9' => Ok(b - b'0'),
        b'a'..=b'f' => Ok(b - b'a' + 10),
        b'A'..=b'F' => Ok(b - b'A' + 10),
        _ => Err(format!("invalid hex byte: 0x{:02x}", b)),
    }
}
