# eth-pq-exposure

One outgoing transaction exposes your Ethereum public key on-chain forever. At block `26,594,305`, `123,315,684` active Ethereum EOAs (`27.25M ETH`) have already exposed their raw secp256k1 public keys.

Aggregate Ethereum mainnet ECDSA public-key exposure measurements at block
`26594305` and a zero-dependency Go CLI for recovering exposed secp256k1 public
keys from signed Ethereum transactions offline.

An Ethereum address is the last 20 bytes of `keccak256(pubkey)`. Once an EOA
broadcasts a single outgoing transaction (`nonce >= 1`), its raw 64-byte
secp256k1 public key is permanently recoverable from the on-chain `(v, r, s)`
signature via `ecrecover`.

## Methodology

- **Exposure criterion**: Any Ethereum mainnet account that originated at least
  one on-chain transaction (`nonce >= 1`) during the 18-month observation window
  (`2025-06-09 00:00:00 UTC` through `2026-12-09 18:00:00 UTC`, snapshot block
  `26594305`).
- **Contract exclusion**: Under EIP-3607, deployed smart contract accounts
  cannot originate transactions (`0` overlap with deployed contract addresses
  and `0` overlap with zero, precompile, or system addresses).
- **EIP-7702 delegated EOAs**: Type 4 (`EIP-7702`) senders (`0.61%` of active
  senders) remain controlled by their underlying secp256k1 private key and are
  therefore still ECDSA-exposed.
- **Active funded everyday EOA cohort**: Block `26594305` filtered to
  `3 <= nonce < 50,000`, active within 18 months, `balance >= 0.01 ETH`, `0`
  smart contracts, excluding `1,523` public exchange/custody/miner/MEV labels
  and automated accounts, and capping individual balances at `< 1,000 ETH`.

## Mainnet Snapshot (Block 26594305)

Structured outputs are in `results/2026-12-09-mainnet-summary.json` and
`results/2026-12-12-contract-and-tier-audit.json`.

| Cohort | Addresses | Address Share | ETH Held | ETH Share |
| --- | ---: | ---: | ---: | ---: |
| Active exposed EOAs (18m, `>= 1` outgoing tx, 2026-12-12 state) | `123,315,684` | `100.00%` | `27,252,143.39` | `100.00%` |
| Everyday EOAs (`< 1,000 ETH`) | `123,313,389` | `99.998%` | `6,586,888.54` | `24.17%` |
| Exchanges, custodians, and whales (`>= 1,000 ETH`) | `2,295` | `0.002%` | `20,665,254.85` | `75.83%` |
| Active funded everyday EOAs (`nonce >= 3`, `0.01 - 1,000 ETH`) | `2,970,034` | `100.00%` | `5,412,501.77` | `100.00%` |

### Active Funded Everyday EOA Distribution (`2,970,034` Addresses / `5.41M ETH`)

Mean `1.8224 ETH`, median `0.0293 ETH`, `P90 = 1.0155 ETH`, median `13`
lifetime transactions.

| Balance Bucket (ETH) | Addresses | Share | ETH Held | ETH Share |
| --- | ---: | ---: | ---: | ---: |
| `0.01 - 0.1` | `2,185,887` | `73.60%` | `61,010.89` | `1.13%` |
| `0.1 - 1` | `477,827` | `16.09%` | `160,824.32` | `2.97%` |
| `1 - 10` | `231,080` | `7.78%` | `729,622.81` | `13.48%` |
| `10 - 100` | `65,193` | `2.19%` | `1,831,496.77` | `33.84%` |
| `100 - 1,000` | `10,047` | `0.34%` | `2,629,546.97` | `48.58%` |

This repository publishes aggregate statistics and an offline cryptographic
verifier only. It contains no plaintext address lists.

## Verifier CLI

`eth-pq-exposure` uses the Go standard library only (`go.mod` has zero external
dependencies). It implements Ethereum Keccak-256 (`0x01` pad), canonical RLP
encoding/decoding, secp256k1 `ecrecover`, EIP-55 checksums, and envelope
decoding for Legacy, EIP-155, EIP-2930 (type 1), EIP-1559 (type 2), EIP-4844
(type 3), and EIP-7702 (type 4) transactions.

```sh
go test -race ./...
go run ./cmd/eth-pq-exposure -self-test
go run ./cmd/eth-pq-exposure -raw-tx 0x...
go run ./cmd/eth-pq-exposure -ecrecover -hash 0x<hash32> -v <0|1|27|28> -r 0x<r32> -s 0x<s32>
```

## Security & AI Audit Checklist

Point your local AI (Claude, GPT, Cursor) or read the source directly to verify:

- **Zero external dependencies**: `go.mod` uses the Go standard library only (no third-party crypto or network packages).
- **Zero private key access**: The CLI never reads keystores, seed phrases, environment secrets, or wallet files.
- **100% offline execution**: Verification runs completely offline against raw signed transaction bytes or `(hash, v, r, s)` tuples with zero outbound HTTP or RPC calls.
- **No plaintext address lists**: Published data contains aggregate cohort statistics and deterministic cryptographic code only.

## Ongoing Notes

Live field notes, updated chain measurements, and follow-up post-quantum cryptography experiments are posted first on X at [@quantum_ket](https://x.com/quantum_ket) and [kets.gg](https://kets.gg).

Star this repo to track updated Ethereum post-quantum exposure snapshots ahead of Hegotá (EIP-8141).

## License

MIT.
