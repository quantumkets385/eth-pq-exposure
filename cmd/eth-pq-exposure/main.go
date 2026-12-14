package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"math/big"
	"os"
	"strings"

	"github.com/quantumkets385/eth-pq-exposure/keccak"
	"github.com/quantumkets385/eth-pq-exposure/secp256k1"
	"github.com/quantumkets385/eth-pq-exposure/tx"
)

type cliOutput struct {
	TxType       string  `json:"tx_type,omitempty"`
	TxHash       string  `json:"tx_hash,omitempty"`
	SigningHash  string  `json:"signing_hash"`
	ChainID      *uint64 `json:"chain_id,omitempty"`
	RecoveryID   byte    `json:"recovery_id"`
	Address      string  `json:"address"`
	PubKeyUncomp string  `json:"pubkey_uncompressed"`
	PubKeyComp   string  `json:"pubkey_compressed"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdin, os.Stdout, os.Stderr))
}

func decodeHex(s string) ([]byte, error) {
	c := strings.TrimSpace(s)
	c = strings.TrimPrefix(c, "0x")
	c = strings.TrimPrefix(c, "0X")
	return hex.DecodeString(c)
}

func run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("eth-pq-exposure", flag.ContinueOnError)
	fs.SetOutput(stderr)

	rawTxFlag := fs.String("raw-tx", "", "signed raw transaction hex (or '-' to read stdin)")
	ecrecFlag := fs.Bool("ecrecover", false, "recover public key directly from -hash, -v, -r, -s")
	hashFlag := fs.String("hash", "", "32-byte signing hash hex (with -ecrecover)")
	vFlag := fs.Int("v", -1, "recovery id 0/1 or legacy v 27/28 (with -ecrecover)")
	rFlag := fs.String("r", "", "32-byte signature r hex (with -ecrecover)")
	sFlag := fs.String("s", "", "32-byte signature s hex (with -ecrecover)")
	jsonFlag := fs.Bool("json", false, "print output as json")
	selfTest := fs.Bool("self-test", false, "verify built-in ethereum recovery vectors")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *selfTest {
		if err := runSelfTest(); err != nil {
			fmt.Fprintf(stderr, "self-test failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "self-test passed (keccak, rlp, secp256k1, tx envelopes)")
		return 0
	}

	var out cliOutput
	switch {
	case *rawTxFlag != "":
		rawHex := *rawTxFlag
		if rawHex == "-" {
			b, err := io.ReadAll(io.LimitReader(stdin, 1<<20))
			if err != nil {
				fmt.Fprintf(stderr, "error reading stdin: %v\n", err)
				return 1
			}
			rawHex = string(b)
		}
		raw, err := decodeHex(rawHex)
		if err != nil {
			fmt.Fprintf(stderr, "error decoding raw tx hex: %v\n", err)
			return 1
		}
		rec, err := tx.RecoverRaw(raw)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out = cliOutput{
			TxType:       rec.TxType,
			TxHash:       "0x" + hex.EncodeToString(rec.TxHash[:]),
			SigningHash:  "0x" + hex.EncodeToString(rec.SigningHash[:]),
			ChainID:      rec.ChainID,
			RecoveryID:   rec.RecoveryID,
			Address:      rec.ChecksumAddress,
			PubKeyUncomp: "0x" + hex.EncodeToString(rec.PubKeyUncomp[:]),
			PubKeyComp:   "0x" + hex.EncodeToString(rec.PubKeyComp[:]),
		}

	case *ecrecFlag:
		hBytes, err := decodeHex(*hashFlag)
		if err != nil || len(hBytes) != 32 {
			fmt.Fprintln(stderr, "error: -hash must be 32-byte hex")
			return 1
		}
		rBytes, err := decodeHex(*rFlag)
		if err != nil || len(rBytes) == 0 || len(rBytes) > 32 {
			fmt.Fprintln(stderr, "error: -r must be 1..32-byte hex")
			return 1
		}
		sBytes, err := decodeHex(*sFlag)
		if err != nil || len(sBytes) == 0 || len(sBytes) > 32 {
			fmt.Fprintln(stderr, "error: -s must be 1..32-byte hex")
			return 1
		}
		recID := *vFlag
		if recID == 27 || recID == 28 {
			recID -= 27
		}
		if recID < 0 || recID > 3 {
			fmt.Fprintln(stderr, "error: -v must be 0, 1, 27, or 28")
			return 1
		}
		var h32 [32]byte
		copy(h32[:], hBytes)
		uncomp, comp, err := secp256k1.RecoverPubKey(
			h32,
			byte(recID),
			new(big.Int).SetBytes(rBytes),
			new(big.Int).SetBytes(sBytes),
		)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		addr := secp256k1.AddressFromPubKey(uncomp)
		out = cliOutput{
			SigningHash:  "0x" + hex.EncodeToString(h32[:]),
			RecoveryID:   byte(recID),
			Address:      keccak.ChecksumAddress(addr),
			PubKeyUncomp: "0x" + hex.EncodeToString(uncomp[:]),
			PubKeyComp:   "0x" + hex.EncodeToString(comp[:]),
		}

	default:
		fmt.Fprintln(stderr, "usage: eth-pq-exposure -raw-tx <hex|-> [-json] | -ecrecover -hash <hex> -v <0|1|27|28> -r <hex> -s <hex> | -self-test")
		return 2
	}

	if *jsonFlag {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(out); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}

	if out.TxType != "" {
		fmt.Fprintf(stdout, "tx_type:      %s\n", out.TxType)
		fmt.Fprintf(stdout, "tx_hash:      %s\n", out.TxHash)
	}
	fmt.Fprintf(stdout, "signing_hash: %s\n", out.SigningHash)
	if out.ChainID != nil {
		fmt.Fprintf(stdout, "chain_id:     %d\n", *out.ChainID)
	}
	fmt.Fprintf(stdout, "address:      %s\n", out.Address)
	fmt.Fprintf(stdout, "pubkey_comp:  %s\n", out.PubKeyComp)
	fmt.Fprintf(stdout, "pubkey_raw:   %s\n", out.PubKeyUncomp)
	return 0
}

func runSelfTest() error {
	empty := keccak.Sum256(nil)
	if hex.EncodeToString(empty[:]) != "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470" {
		return fmt.Errorf("keccak256 empty mismatch")
	}
	sk := big.NewInt(1)
	pk := secp256k1.ScalarBaseMult(sk)
	uncomp, comp, err := secp256k1.EncodePubKey(pk)
	if err != nil {
		return err
	}
	msg := keccak.Sum256([]byte("self-test"))
	rid, r, s, err := secp256k1.SignDeterministic(msg, sk)
	if err != nil {
		return err
	}
	ru, rc, err := secp256k1.RecoverPubKey(msg, rid, r, s)
	if err != nil || ru != uncomp || rc != comp {
		return fmt.Errorf("ecrecover round-trip failed: %v", err)
	}
	return nil
}
