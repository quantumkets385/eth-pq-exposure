use crate::keccak::{hex_encode, keccak256, to_checksum, Hash};
use crate::rlp::{bytes_to_32, bytes_to_u64, decode, encode, u64_bytes, Rlp};
use crate::secp256k1::{ecrecover, pubkey_compressed, pubkey_to_addr, pubkey_uncompressed};

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Recovery {
    pub tx_type: &'static str,
    pub chain_id: Option<u64>,
    pub tx_hash: Hash,
    pub sig_hash: Hash,
    pub pk_uncompressed: [u8; 65],
    pub pk_compressed: [u8; 33],
    pub address: String,
}

impl Recovery {
    pub fn to_json(&self) -> String {
        let cid = match self.chain_id {
            Some(c) => c.to_string(),
            None => "null".to_string(),
        };
        format!(
            "{{\n  \"tx_type\": \"{}\",\n  \"chain_id\": {},\n  \"tx_hash\": \"0x{}\",\n  \"signing_hash\": \"0x{}\",\n  \"pubkey_uncompressed\": \"0x{}\",\n  \"pubkey_compressed\": \"0x{}\",\n  \"address\": \"{}\"\n}}",
            self.tx_type,
            cid,
            hex_encode(&self.tx_hash),
            hex_encode(&self.sig_hash),
            hex_encode(&self.pk_uncompressed),
            hex_encode(&self.pk_compressed),
            self.address
        )
    }
}

pub fn recover_raw_tx(wire: &[u8]) -> Result<Recovery, String> {
    let &first = wire.first().ok_or_else(|| "empty raw tx".to_string())?;
    let (tx_type, chain_id, sig_hash, recid, r, s) = if first >= 0xc0 {
        decode_legacy(wire)?
    } else {
        decode_typed(first, &wire[1..])?
    };

    let pt = ecrecover(&sig_hash, recid, &r, &s)?;
    let addr = to_checksum(&pubkey_to_addr(pt));
    Ok(Recovery {
        tx_type,
        chain_id,
        tx_hash: keccak256(wire),
        sig_hash,
        pk_uncompressed: pubkey_uncompressed(pt),
        pk_compressed: pubkey_compressed(pt),
        address: addr,
    })
}

fn decode_legacy(
    wire: &[u8],
) -> Result<(&'static str, Option<u64>, Hash, u8, [u8; 32], [u8; 32]), String> {
    let root = decode(wire)?;
    let items = root.as_list()?;
    if items.len() != 9 {
        return Err(format!(
            "legacy tx expects 9 rlp fields, got {}",
            items.len()
        ));
    }
    let v = bytes_to_u64(items[6].as_bytes()?)?;
    let r = bytes_to_32(items[7].as_bytes()?)?;
    let s = bytes_to_32(items[8].as_bytes()?)?;

    let (tx_type, chain_id, recid, mut unsigned) = if v == 27 || v == 28 {
        (
            "legacy_pre_eip155",
            None,
            (v - 27) as u8,
            items[..6].to_vec(),
        )
    } else if v >= 35 {
        let cid = (v - 35) / 2;
        let rid = ((v - 35) % 2) as u8;
        ("legacy_eip155", Some(cid), rid, items[..6].to_vec())
    } else {
        return Err(format!("unsupported legacy v value: {}", v));
    };

    if let Some(cid) = chain_id {
        unsigned.push(Rlp::Bytes(u64_bytes(cid)));
        unsigned.push(Rlp::Bytes(Vec::new()));
        unsigned.push(Rlp::Bytes(Vec::new()));
    }
    let sig_hash = keccak256(&encode(&Rlp::List(unsigned)));
    Ok((tx_type, chain_id, sig_hash, recid, r, s))
}

fn decode_typed(
    kind: u8,
    payload: &[u8],
) -> Result<(&'static str, Option<u64>, Hash, u8, [u8; 32], [u8; 32]), String> {
    let (tx_type, want_len) = match kind {
        1 => ("eip2930_type1", 11usize),
        2 => ("eip1559_type2", 12usize),
        3 => ("eip4844_type3", 14usize),
        _ => return Err(format!("unsupported tx type: 0x{:02x}", kind)),
    };
    let root = decode(payload)?;
    let items = root.as_list()?;
    if items.len() != want_len {
        return Err(format!(
            "{} expects {} rlp fields, got {}",
            tx_type,
            want_len,
            items.len()
        ));
    }
    let cid = bytes_to_u64(items[0].as_bytes()?)?;
    let y_parity = bytes_to_u64(items[want_len - 3].as_bytes()?)?;
    if y_parity > 1 {
        return Err(format!("invalid yParity: {}", y_parity));
    }
    let r = bytes_to_32(items[want_len - 2].as_bytes()?)?;
    let s = bytes_to_32(items[want_len - 1].as_bytes()?)?;

    let unsigned = encode(&Rlp::List(items[..want_len - 3].to_vec()));
    let mut pre = Vec::with_capacity(1 + unsigned.len());
    pre.push(kind);
    pre.extend_from_slice(&unsigned);
    let sig_hash = keccak256(&pre);
    Ok((tx_type, Some(cid), sig_hash, y_parity as u8, r, s))
}

pub fn parse_v_to_recid(v: u64) -> Result<u8, String> {
    match v {
        0 | 1 => Ok(v as u8),
        27 | 28 => Ok((v - 27) as u8),
        x if x >= 35 => Ok(((x - 35) % 2) as u8),
        _ => Err(format!("unsupported v value: {}", v)),
    }
}
