# eth-pq-exposure

Aggregate Ethereum mainnet ECDSA public-key exposure measurements, protocol
methodology, and a zero-dependency offline Rust CLI for recovering exposed
secp256k1 public keys from signed Ethereum transactions.

An Ethereum address is the last 20 bytes of `keccak256(pubkey)`. Once an EOA
broadcasts a single outgoing transaction (`nonce >= 1`), its raw 64-byte
secp256k1 public key is permanently recoverable from the on-chain `(v, r, s)`
signature via `ecrecover`. Exposure is binary: 1 outgoing transaction reveals
the same secp256k1 key as 1,000.

## Methodology

- **Exposure criterion**: Any Ethereum mainnet account that originated at least
  one on-chain transaction (`nonce >= 1`) during the 18-month observation window
  (`2025-06-09 00:00:00 UTC` through `2026-12-09 18:00:00 UTC`, snapshot block
  `26594305`).
- **Contract exclusion**: Under EIP-3607, deployed smart contract accounts
  cannot originate transactions, giving `0` overlap with deployed contract
  addresses and `0` overlap with zero, precompile, or system addresses.
- **EIP-7702 delegated EOAs**: Type 4 (`EIP-7702`) senders (`0.61%` of active
  senders) remain controlled by their underlying secp256k1 private key and are
  therefore still ECDSA-exposed.
- **Active funded everyday EOA cohort**: To exclude empty/dust wallets,
  exchange hot/cold wallets, custodians, and automated infrastructure, the block
  `26594305` snapshot is filtered to `3 <= nonce < 50,000`, active within 18
  months, `balance >= 0.01 ETH`, `0` smart contracts, excluding `1,523` public
  CEX/custody/miner/MEV labels and automated accounts, and capping individual
  balances at `< 1,000 ETH`.

## Mainnet Snapshot (2026-12-09)

Measured on Ethereum mainnet across `2025-06-09 00:00:00 UTC` through
`2026-12-09 18:00:00 UTC` (snapshot block `26594305`, `2026-12-09 18:06:23 UTC`).
Structured output is in `results/2026-12-09-mainnet-summary.json`.

| Metric | Value |
| --- | ---: |
| Active exposed EOAs (18m, `>= 1` outgoing tx) | `123,315,684` |
| Active exposed EOAs with `nonce >= 3` | `44,154,272` |
| Active exposed EOAs with `nonce >= 10` | `14,501,987` |
| Active exposed EOAs with `nonce >= 100` | `1,885,257` |
| Active exposed EOAs with balance `>= 0.005 ETH` | `6,018,651` |
| Active exposed EOAs with `nonce >= 3` and balance `>= 0.01 ETH` | `2,983,327` |
| Total ETH held by active exposed EOAs (18m) | `27,327,264.73 ETH` |

## Contract Exclusion and Balance Tiers (2026-12-12)

Because large exchange cold/hot wallets and custodians are also EOAs, total ETH
held by exposed EOAs is heavily top-heavy. Auditing the fixed `123,315,684`
active sender set against deployed contracts and mainnet state balances on
`2026-12-12` (total `27,252,143.39 ETH`; structured output in
`results/2026-12-12-contract-and-tier-audit.json`) yields:

| Segment | Addresses | Address Share | ETH Held | ETH Share |
| --- | ---: | ---: | ---: | ---: |
| Overlap with deployed smart contracts | `0` | `0.000%` | `0.00 ETH` | `0.00%` |
| Everyday EOAs (`< 1,000 ETH`) | `123,313,389` | `99.998%` | `6,586,888.54 ETH` | `24.17%` |
| Exchanges, custodians, and whales (`>= 1,000 ETH`) | `2,295` | `0.002%` | `20,665,254.85 ETH` | `75.83%` |
| Sub-10k EOAs (`< 10,000 ETH`) | `123,315,377` | `99.9998%` | `12,145,249.04 ETH` | `44.57%` |
| Mega-wallets (`>= 10,000 ETH`) | `307` | `0.0002%` | `15,106,894.35 ETH` | `55.43%` |
| EIP-7702 (`type = 4`) senders (subset of total) | `754,707` | `0.61%` | `193,718.10 ETH` | `0.71%` |

Even excluding all `2,295` wallets holding `>= 1,000 ETH`, `123,313,389`
everyday EOAs still hold `6,586,888.54 ETH` on permanently exposed keys.

### Active Funded Everyday EOAs (`nonce >= 3`, `0.01 <= balance < 1,000 ETH`)

Applying the everyday EOA filter at block `26594305` (`3 <= nonce < 50,000`,
active within 18 months, `balance >= 0.01 ETH`, `0` smart contracts, excluding
`1,523` public CEX/custody/miner/MEV labels and high-frequency bots) yields
`2,971,724` EOAs holding `15,702,566.97 ETH`. Removing the remaining `1,690`
wallets holding `>= 1,000 ETH` (`10,290,065.20 ETH`) leaves **`2,970,034`
active funded everyday EOAs** holding **`5,412,501.77 ETH`** (mean `1.8224 ETH`,
median `0.0293 ETH`, `P90 = 1.0155 ETH`, median `13` lifetime transactions):

| Balance Bucket (ETH) | Addresses | Share of Everyday Set | ETH Held | Share of Everyday ETH |
| --- | ---: | ---: | ---: | ---: |
| `0.01 - 0.1` | `2,185,887` | `73.60%` | `61,010.89 ETH` | `1.13%` |
| `0.1 - 1` | `477,827` | `16.09%` | `160,824.32 ETH` | `2.97%` |
| `1 - 10` | `231,080` | `7.78%` | `729,622.81 ETH` | `13.48%` |
| `10 - 100` | `65,193` | `2.19%` | `1,831,496.77 ETH` | `33.84%` |
| `100 - 1,000` | `10,047` | `0.34%` | `2,629,546.97 ETH` | `48.58%` |
| **Total (`0.01 - 1,000`)** | **`2,970,034`** | **`100.00%`** | **`5,412,501.77 ETH`** | **`100.00%`** |

This repository publishes only aggregate statistics and an offline cryptographic
verifier. It contains no plaintext address lists.

## Verifier CLI

Anyone can independently verify ECDSA public-key exposure for any signed
Ethereum mainnet transaction hash completely offline using this CLI.

`eth-pq-exposure` has no external crate dependencies (`[dependencies]` is
empty). It implements Ethereum Keccak-256 (`0x01` pad), canonical RLP
encoding/decoding, 256-bit secp256k1 arithmetic and `ecrecover`, EIP-55
checksums, and envelope decoding for Legacy, EIP-155, EIP-2930 (type 1),
EIP-1559 (type 2), and EIP-4844 (type 3) transactions.

Run the offline test suite:

```sh
cargo test --release
cargo run --release -- --self-test
```

Recover the exposed secp256k1 public key from a raw signed transaction:

```sh
cargo run --release -- --raw-tx 0x...
```

Pipe any live mainnet transaction directly from Foundry `cast` or JSON-RPC
`curl` without adding any HTTP client dependency:

```sh
cast tx <tx_hash> --raw --rpc-url https://ethereum-rpc.publicnode.com \
  | cargo run --release -- --raw-tx -

curl -s https://ethereum-rpc.publicnode.com \
  -H 'content-type: application/json' \
  -d '{"jsonrpc":"2.0","id":1,"method":"eth_getRawTransactionByHash","params":["<tx_hash>"]}' \
  | jq -r .result \
  | cargo run --release -- --raw-tx -
```

Run raw `ecrecover` directly on `(hash32, v, r32, s32)`:

```sh
cargo run --release -- --ecrecover 0x<hash32> <v> 0x<r32> 0x<s32>
```

## License

MIT.
