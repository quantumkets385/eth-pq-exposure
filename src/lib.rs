pub mod keccak;
pub mod rlp;
pub mod secp256k1;
pub mod tx;

use crate::keccak::{hex_decode, hex_decode_32, hex_encode, keccak256, to_checksum};
use crate::rlp::{be_bytes_trimmed, decode, encode, u64_bytes, Rlp};
use crate::secp256k1::{
    ecrecover, pubkey_compressed, pubkey_from_sk, pubkey_to_addr, pubkey_uncompressed,
    sign_deterministic, Point, GX, GY, ONE, U256,
};
use crate::tx::recover_raw_tx;

fn eq<T: PartialEq + std::fmt::Debug>(label: &str, got: T, want: T) -> Result<(), String> {
    if got != want {
        return Err(format!("{}: want {:?}, got {:?}", label, want, got));
    }
    Ok(())
}

fn rlp_u64(n: u64) -> Rlp {
    Rlp::Bytes(u64_bytes(n))
}

pub fn run_self_test() -> Result<usize, String> {
    let mut checks = 0usize;

    // keccak256 test vectors (including 135/136/137-byte sponge rate boundaries)
    eq(
        "keccak(empty)",
        hex_encode(&keccak256(b"")).as_str(),
        "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
    )?;
    eq(
        "keccak(abc)",
        hex_encode(&keccak256(b"abc")).as_str(),
        "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
    )?;
    eq(
        "keccak(a*135)",
        hex_encode(&keccak256(&vec![b'a'; 135])).as_str(),
        "34367dc248bbd832f4e3e69dfaac2f92638bd0bbd18f2912ba4ef454919cf446",
    )?;
    eq(
        "keccak(a*136)",
        hex_encode(&keccak256(&vec![b'a'; 136])).as_str(),
        "a6c4d403279fe3e0af03729caada8374b5ca54d8065329a3ebcaeb4b60aa386e",
    )?;
    eq(
        "keccak(a*137)",
        hex_encode(&keccak256(&vec![b'a'; 137])).as_str(),
        "d869f639c7046b4929fc92a4d988a8b22c55fbadb802c0c66ebcd484f1915f39",
    )?;
    checks += 5;

    // canonical rlp round-trips
    let rlp_cases = vec![
        Rlp::Bytes(vec![]),
        Rlp::Bytes(vec![0x00]),
        Rlp::Bytes(vec![0x7f]),
        Rlp::Bytes(vec![0x80]),
        Rlp::Bytes(b"dog".to_vec()),
        Rlp::Bytes(vec![b'x'; 55]),
        Rlp::Bytes(vec![b'x'; 56]),
        Rlp::List(vec![]),
        Rlp::List(vec![
            Rlp::Bytes(b"cat".to_vec()),
            Rlp::Bytes(b"dog".to_vec()),
        ]),
        Rlp::List(vec![
            Rlp::Bytes(vec![b'y'; 60]),
            Rlp::List(vec![Rlp::Bytes(vec![b'z'; 20])]),
        ]),
    ];
    for (i, item) in rlp_cases.iter().enumerate() {
        eq(&format!("rlp[{}]", i), &decode(&encode(item))?, item)?;
        checks += 1;
    }

    // sk = 1 maps to generator G and known ethereum address
    let pt1 = pubkey_from_sk(ONE)?;
    eq("sk1.pt", pt1, Point { x: GX, y: GY })?;
    eq(
        "sk1.addr",
        to_checksum(&pubkey_to_addr(pt1)).as_str(),
        "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf",
    )?;
    eq(
        "sk1.pk_comp",
        hex_encode(&pubkey_compressed(pt1)).as_str(),
        "0279be667ef9dcbbac55a06295ce870b07029bfcdb2dce28d959f2815b16f81798",
    )?;
    checks += 3;

    // official eip-155 specification signing hash vector
    let to_addr = hex_decode("3535353535353535353535353535353535353535")?;
    let eip155_unsigned = vec![
        rlp_u64(9),
        rlp_u64(20_000_000_000),
        rlp_u64(21_000),
        Rlp::Bytes(to_addr.clone()),
        rlp_u64(1_000_000_000_000_000_000),
        Rlp::Bytes(vec![]),
        rlp_u64(1),
        rlp_u64(0),
        rlp_u64(0),
    ];
    let eip155_hash = keccak256(&encode(&Rlp::List(eip155_unsigned.clone())));
    eq(
        "eip155.sig_hash",
        hex_encode(&eip155_hash).as_str(),
        "daf5a779ae972f972197303d7b574746c7ef83eadac0f2791ad23db92e4c8e53",
    )?;
    checks += 1;

    // end-to-end sign, raw encode, decode, and ecrecover for all 5 tx types
    let sk_bytes =
        hex_decode_32("4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318")?;
    let sk = U256::from_be(&sk_bytes);
    let pt = pubkey_from_sk(sk)?;
    let want_addr = to_checksum(&pubkey_to_addr(pt));
    let want_uncomp = pubkey_uncompressed(pt);
    let want_comp = pubkey_compressed(pt);
    let slot = hex_decode("0000000000000000000000000000000000000000000000000000000000000001")?;
    let al = Rlp::List(vec![Rlp::List(vec![
        Rlp::Bytes(to_addr.clone()),
        Rlp::List(vec![Rlp::Bytes(slot)]),
    ])]);

    // legacy pre-eip-155
    let u_leg = vec![
        rlp_u64(0),
        rlp_u64(20_000_000_000),
        rlp_u64(21_000),
        Rlp::Bytes(to_addr.clone()),
        rlp_u64(100_000_000_000_000_000),
        Rlp::Bytes(vec![0xde, 0xad]),
    ];
    let h_leg = keccak256(&encode(&Rlp::List(u_leg.clone())));
    let (rid, r, s) = sign_deterministic(&h_leg, sk)?;
    eq("direct.ecrecover", ecrecover(&h_leg, rid, &r, &s)?, pt)?;
    let mut s_leg = u_leg;
    s_leg.push(rlp_u64(27 + (rid as u64)));
    s_leg.push(Rlp::Bytes(be_bytes_trimmed(&r)));
    s_leg.push(Rlp::Bytes(be_bytes_trimmed(&s)));
    let rec_leg = recover_raw_tx(&encode(&Rlp::List(s_leg)))?;
    eq("legacy.type", rec_leg.tx_type, "legacy_pre_eip155")?;
    eq("legacy.addr", rec_leg.address.as_str(), want_addr.as_str())?;
    eq("legacy.pk", rec_leg.pk_uncompressed, want_uncomp)?;
    eq("legacy.pk_c", rec_leg.pk_compressed, want_comp)?;
    checks += 5;

    // legacy eip-155
    let (rid, r, s) = sign_deterministic(&eip155_hash, sk)?;
    let mut s_155 = eip155_unsigned[..6].to_vec();
    s_155.push(rlp_u64(35 + 2 + (rid as u64)));
    s_155.push(Rlp::Bytes(be_bytes_trimmed(&r)));
    s_155.push(Rlp::Bytes(be_bytes_trimmed(&s)));
    let rec_155 = recover_raw_tx(&encode(&Rlp::List(s_155)))?;
    eq("eip155.type", rec_155.tx_type, "legacy_eip155")?;
    eq("eip155.cid", rec_155.chain_id, Some(1))?;
    eq("eip155.addr", rec_155.address.as_str(), want_addr.as_str())?;
    eq("eip155.pk", rec_155.pk_uncompressed, want_uncomp)?;
    checks += 4;

    // eip-2930 type 1
    let u_2930 = vec![
        rlp_u64(1),
        rlp_u64(10),
        rlp_u64(25_000_000_000),
        rlp_u64(30_000),
        Rlp::Bytes(to_addr.clone()),
        rlp_u64(500),
        Rlp::Bytes(vec![0x01, 0x02]),
        al.clone(),
    ];
    let rec_2930 = sign_and_recover_typed(1, u_2930, sk)?;
    eq("2930.type", rec_2930.tx_type, "eip2930_type1")?;
    eq("2930.addr", rec_2930.address.as_str(), want_addr.as_str())?;
    eq("2930.pk", rec_2930.pk_uncompressed, want_uncomp)?;
    checks += 3;

    // eip-1559 type 2
    let u_1559 = vec![
        rlp_u64(1),
        rlp_u64(11),
        rlp_u64(1_500_000_000),
        rlp_u64(30_000_000_000),
        rlp_u64(50_000),
        Rlp::Bytes(to_addr.clone()),
        rlp_u64(12345),
        Rlp::Bytes(vec![0xaa, 0xbb]),
        al.clone(),
    ];
    let rec_1559 = sign_and_recover_typed(2, u_1559, sk)?;
    eq("1559.type", rec_1559.tx_type, "eip1559_type2")?;
    eq("1559.addr", rec_1559.address.as_str(), want_addr.as_str())?;
    eq("1559.pk_c", rec_1559.pk_compressed, want_comp)?;
    checks += 3;

    // eip-4844 type 3
    let mut blob = [0xabu8; 32];
    blob[0] = 0x01;
    let u_4844 = vec![
        rlp_u64(1),
        rlp_u64(12),
        rlp_u64(1_000_000_000),
        rlp_u64(40_000_000_000),
        rlp_u64(21_000),
        Rlp::Bytes(to_addr),
        rlp_u64(0),
        Rlp::Bytes(vec![]),
        al,
        rlp_u64(1_000_000_000),
        Rlp::List(vec![Rlp::Bytes(blob.to_vec())]),
    ];
    let rec_4844 = sign_and_recover_typed(3, u_4844, sk)?;
    eq("4844.type", rec_4844.tx_type, "eip4844_type3")?;
    eq("4844.addr", rec_4844.address.as_str(), want_addr.as_str())?;
    eq("4844.pk", rec_4844.pk_uncompressed, want_uncomp)?;
    checks += 3;

    Ok(checks)
}

fn sign_and_recover_typed(
    kind: u8,
    mut unsigned: Vec<Rlp>,
    sk: U256,
) -> Result<tx::Recovery, String> {
    let enc = encode(&Rlp::List(unsigned.clone()));
    let mut pre = Vec::with_capacity(1 + enc.len());
    pre.push(kind);
    pre.extend_from_slice(&enc);
    let dig = keccak256(&pre);
    let (rid, r, s) = sign_deterministic(&dig, sk)?;
    unsigned.push(rlp_u64(rid as u64));
    unsigned.push(Rlp::Bytes(be_bytes_trimmed(&r)));
    unsigned.push(Rlp::Bytes(be_bytes_trimmed(&s)));
    let body = encode(&Rlp::List(unsigned));
    let mut wire = Vec::with_capacity(1 + body.len());
    wire.push(kind);
    wire.extend_from_slice(&body);
    recover_raw_tx(&wire)
}

#[cfg(test)]
mod tests {
    use super::run_self_test;

    #[test]
    fn self_test_passes() {
        let checks = run_self_test().expect("self-test failed");
        assert_eq!(checks, 37);
    }
}
