package main

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"math/big"
	"strings"
	"testing"

	"github.com/quantumkets385/eth-pq-exposure/keccak"
	"github.com/quantumkets385/eth-pq-exposure/secp256k1"
)

func TestCLISelfTestAndEcrecover(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"-self-test"}, strings.NewReader(""), &out, &errBuf); code != 0 {
		t.Fatalf("self-test exit=%d stderr=%s", code, errBuf.String())
	}

	sk := big.NewInt(1)
	h := keccak.Sum256([]byte("cli-vector"))
	rid, r, s, err := secp256k1.SignDeterministic(h, sk)
	if err != nil {
		t.Fatal(err)
	}
	var rb, sb [32]byte
	r.FillBytes(rb[:])
	s.FillBytes(sb[:])

	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"-ecrecover",
		"-hash", "0x" + hex.EncodeToString(h[:]),
		"-v", string(rune('0' + rid)),
		"-r", "0x" + hex.EncodeToString(rb[:]),
		"-s", "0x" + hex.EncodeToString(sb[:]),
		"-json",
	}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("ecrecover exit=%d stderr=%s", code, errBuf.String())
	}

	var parsed cliOutput
	if err := json.Unmarshal(out.Bytes(), &parsed); err != nil {
		t.Fatalf("json decode: %v", err)
	}
	if parsed.Address != "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf" {
		t.Fatalf("unexpected address: %s", parsed.Address)
	}
}
