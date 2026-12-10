use std::env;
use std::io::{self, Read};
use std::process;

use eth_pq_exposure::keccak::{hex_decode, hex_decode_32, hex_encode, to_checksum};
use eth_pq_exposure::secp256k1::{
    ecrecover, pubkey_compressed, pubkey_to_addr, pubkey_uncompressed,
};
use eth_pq_exposure::tx::{parse_v_to_recid, recover_raw_tx};

fn usage() -> &'static str {
    "usage:\n  eth-pq-exposure --self-test\n  eth-pq-exposure --raw-tx <0x... | ->\n  eth-pq-exposure --ecrecover <hash32> <v> <r32> <s32>"
}

fn parse_u64_arg(s: &str) -> Result<u64, String> {
    if let Some(hex) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).map_err(|_| format!("invalid hex integer: {}", s))
    } else {
        s.parse::<u64>()
            .map_err(|_| format!("invalid integer: {}", s))
    }
}

fn run() -> Result<(), String> {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--self-test" => {
            let n = eth_pq_exposure::run_self_test()?;
            println!("ok: {} self-test checks passed", n);
            Ok(())
        }
        [flag, hex_arg] if flag == "--raw-tx" => {
            let raw_str = if hex_arg == "-" {
                let mut s = String::new();
                io::stdin()
                    .read_to_string(&mut s)
                    .map_err(|e| format!("stdin read failed: {}", e))?;
                s
            } else {
                hex_arg.clone()
            };
            let wire = hex_decode(&raw_str)?;
            let rec = recover_raw_tx(&wire)?;
            println!("{}", rec.to_json());
            Ok(())
        }
        [flag, h_arg, v_arg, r_arg, s_arg] if flag == "--ecrecover" => {
            let msg = hex_decode_32(h_arg)?;
            let recid = parse_v_to_recid(parse_u64_arg(v_arg)?)?;
            let r = hex_decode_32(r_arg)?;
            let s = hex_decode_32(s_arg)?;
            let pt = ecrecover(&msg, recid, &r, &s)?;
            let addr = to_checksum(&pubkey_to_addr(pt));
            println!(
                "{{\n  \"signing_hash\": \"0x{}\",\n  \"recid\": {},\n  \"pubkey_uncompressed\": \"0x{}\",\n  \"pubkey_compressed\": \"0x{}\",\n  \"address\": \"{}\"\n}}",
                hex_encode(&msg),
                recid,
                hex_encode(&pubkey_uncompressed(pt)),
                hex_encode(&pubkey_compressed(pt)),
                addr
            );
            Ok(())
        }
        _ => Err(usage().to_string()),
    }
}

fn main() {
    if let Err(err) = run() {
        eprintln!("error: {}", err);
        process::exit(1);
    }
}
