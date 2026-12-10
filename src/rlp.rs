#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Rlp {
    Bytes(Vec<u8>),
    List(Vec<Rlp>),
}

impl Rlp {
    pub fn as_bytes(&self) -> Result<&[u8], String> {
        match self {
            Rlp::Bytes(b) => Ok(b),
            Rlp::List(_) => Err("expected rlp bytes".to_string()),
        }
    }

    pub fn as_list(&self) -> Result<&[Rlp], String> {
        match self {
            Rlp::List(items) => Ok(items),
            Rlp::Bytes(_) => Err("expected rlp list".to_string()),
        }
    }
}

pub fn u64_bytes(n: u64) -> Vec<u8> {
    if n == 0 {
        return Vec::new();
    }
    let be = n.to_be_bytes();
    let start = be.iter().position(|&b| b != 0).unwrap_or(8);
    be[start..].to_vec()
}

pub fn be_bytes_trimmed(raw: &[u8]) -> Vec<u8> {
    let start = raw.iter().position(|&b| b != 0).unwrap_or(raw.len());
    raw[start..].to_vec()
}

pub fn bytes_to_u64(buf: &[u8]) -> Result<u64, String> {
    if !buf.is_empty() && buf[0] == 0 {
        return Err("non-canonical rlp integer".to_string());
    }
    if buf.len() > 8 {
        return Err(format!("rlp integer overflows u64 ({} bytes)", buf.len()));
    }
    let mut out = 0u64;
    for &b in buf {
        out = (out << 8) | (b as u64);
    }
    Ok(out)
}

pub fn bytes_to_32(buf: &[u8]) -> Result<[u8; 32], String> {
    if !buf.is_empty() && buf[0] == 0 {
        return Err("non-canonical rlp 256-bit integer".to_string());
    }
    if buf.len() > 32 {
        return Err(format!("rlp integer overflows 32 bytes ({})", buf.len()));
    }
    let mut out = [0u8; 32];
    out[32 - buf.len()..].copy_from_slice(buf);
    Ok(out)
}

fn push_len(out: &mut Vec<u8>, len: usize, base: u8) {
    if len < 56 {
        out.push(base + (len as u8));
    } else {
        let lb = u64_bytes(len as u64);
        out.push(base + 55 + (lb.len() as u8));
        out.extend_from_slice(&lb);
    }
}

pub fn encode(item: &Rlp) -> Vec<u8> {
    let mut out = Vec::new();
    encode_into(item, &mut out);
    out
}

fn encode_into(item: &Rlp, out: &mut Vec<u8>) {
    match item {
        Rlp::Bytes(b) => {
            if b.len() == 1 && b[0] < 0x80 {
                out.push(b[0]);
            } else {
                push_len(out, b.len(), 0x80);
                out.extend_from_slice(b);
            }
        }
        Rlp::List(items) => {
            let mut body = Vec::new();
            for sub in items {
                encode_into(sub, &mut body);
            }
            push_len(out, body.len(), 0xc0);
            out.extend_from_slice(&body);
        }
    }
}

pub fn decode(buf: &[u8]) -> Result<Rlp, String> {
    let (item, end) = decode_at(buf, 0)?;
    if end != buf.len() {
        return Err("trailing bytes after rlp item".to_string());
    }
    Ok(item)
}

fn decode_at(buf: &[u8], off: usize) -> Result<(Rlp, usize), String> {
    let p = *buf
        .get(off)
        .ok_or_else(|| "unexpected end of rlp".to_string())?;
    if p < 0x80 {
        return Ok((Rlp::Bytes(vec![p]), off + 1));
    }
    if p <= 0xb7 {
        let len = (p - 0x80) as usize;
        let start = off + 1;
        let end = start + len;
        if end > buf.len() {
            return Err("truncated rlp short string".to_string());
        }
        if len == 1 && buf[start] < 0x80 {
            return Err("non-canonical single-byte rlp string".to_string());
        }
        return Ok((Rlp::Bytes(buf[start..end].to_vec()), end));
    }
    if p <= 0xbf {
        let ll = (p - 0xb7) as usize;
        let end_l = off + 1 + ll;
        if end_l > buf.len() {
            return Err("truncated rlp long string length".to_string());
        }
        let len = bytes_to_u64(&buf[off + 1..end_l])? as usize;
        if len < 56 {
            return Err("non-canonical rlp long string length".to_string());
        }
        let end = end_l
            .checked_add(len)
            .ok_or_else(|| "rlp length overflow".to_string())?;
        if end > buf.len() {
            return Err("truncated rlp long string payload".to_string());
        }
        return Ok((Rlp::Bytes(buf[end_l..end].to_vec()), end));
    }
    let (start, end) = if p <= 0xf7 {
        let len = (p - 0xc0) as usize;
        let start = off + 1;
        let end = start + len;
        if end > buf.len() {
            return Err("truncated rlp short list".to_string());
        }
        (start, end)
    } else {
        let ll = (p - 0xf7) as usize;
        let end_l = off + 1 + ll;
        if end_l > buf.len() {
            return Err("truncated rlp long list length".to_string());
        }
        let len = bytes_to_u64(&buf[off + 1..end_l])? as usize;
        if len < 56 {
            return Err("non-canonical rlp long list length".to_string());
        }
        let end = end_l
            .checked_add(len)
            .ok_or_else(|| "rlp list length overflow".to_string())?;
        if end > buf.len() {
            return Err("truncated rlp long list payload".to_string());
        }
        (end_l, end)
    };
    let mut items = Vec::new();
    let mut cur = start;
    while cur < end {
        let (sub, nxt) = decode_at(buf, cur)?;
        items.push(sub);
        cur = nxt;
    }
    Ok((Rlp::List(items), end))
}
