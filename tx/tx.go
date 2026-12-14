package tx

import (
	"errors"
	"fmt"
	"math/big"

	"github.com/quantumkets385/eth-pq-exposure/keccak"
	"github.com/quantumkets385/eth-pq-exposure/rlp"
	"github.com/quantumkets385/eth-pq-exposure/secp256k1"
)

var (
	ErrEmptyTx        = errors.New("empty raw transaction")
	ErrUnsupportedTx  = errors.New("unsupported transaction envelope")
	ErrMalformedTx    = errors.New("malformed transaction rlp")
	ErrInvalidV       = errors.New("invalid signature v value")
	ErrNonCanonicalRS = errors.New("non-canonical signature scalar")
)

type Recovery struct {
	TxType          string
	TxHash          [32]byte
	SigningHash     [32]byte
	ChainID         *uint64
	RecoveryID      byte
	PubKeyUncomp    [65]byte
	PubKeyComp      [33]byte
	AddressBytes    [20]byte
	ChecksumAddress string
}

func RecoverRaw(raw []byte) (Recovery, error) {
	if len(raw) == 0 {
		return Recovery{}, ErrEmptyTx
	}

	var (
		txType  string
		chainID *uint64
		recID   byte
		rVal    *big.Int
		sVal    *big.Int
		sigHash [32]byte
		err     error
	)

	if raw[0] >= 0xc0 {
		txType, chainID, recID, rVal, sVal, sigHash, err = parseLegacy(raw)
	} else {
		txType, chainID, recID, rVal, sVal, sigHash, err = parseTyped(raw)
	}
	if err != nil {
		return Recovery{}, err
	}

	uncomp, comp, err := secp256k1.RecoverPubKey(sigHash, recID, rVal, sVal)
	if err != nil {
		return Recovery{}, fmt.Errorf("ecrecover: %w", err)
	}
	addr := secp256k1.AddressFromPubKey(uncomp)
	return Recovery{
		TxType:          txType,
		TxHash:          keccak.Sum256(raw),
		SigningHash:     sigHash,
		ChainID:         chainID,
		RecoveryID:      recID,
		PubKeyUncomp:    uncomp,
		PubKeyComp:      comp,
		AddressBytes:    addr,
		ChecksumAddress: keccak.ChecksumAddress(addr),
	}, nil
}

func parseScalar(it rlp.Item) (*big.Int, error) {
	if it.IsList || len(it.Bytes) == 0 || len(it.Bytes) > 32 {
		return nil, ErrNonCanonicalRS
	}
	if it.Bytes[0] == 0 {
		return nil, ErrNonCanonicalRS
	}
	return new(big.Int).SetBytes(it.Bytes), nil
}

func parseLegacy(raw []byte) (string, *uint64, byte, *big.Int, *big.Int, [32]byte, error) {
	var zero [32]byte
	it, err := rlp.Decode(raw)
	if err != nil || !it.IsList || len(it.List) != 9 {
		return "", nil, 0, nil, nil, zero, ErrMalformedTx
	}

	v, err := it.List[6].Uint64()
	if err != nil {
		return "", nil, 0, nil, nil, zero, ErrInvalidV
	}
	rVal, err := parseScalar(it.List[7])
	if err != nil {
		return "", nil, 0, nil, nil, zero, err
	}
	sVal, err := parseScalar(it.List[8])
	if err != nil {
		return "", nil, 0, nil, nil, zero, err
	}

	if v == 27 || v == 28 {
		pre := rlp.Encode(rlp.ListItem(it.List[:6]...))
		return "legacy_pre_eip155", nil, byte(v - 27), rVal, sVal, keccak.Sum256(pre), nil
	}
	if v >= 35 {
		cid := (v - 35) / 2
		recID := byte((v - 35) % 2)
		unsigned := make([]rlp.Item, 0, 9)
		unsigned = append(unsigned, it.List[:6]...)
		unsigned = append(unsigned, rlp.Uint64Item(cid), rlp.BytesItem(nil), rlp.BytesItem(nil))
		pre := rlp.Encode(rlp.ListItem(unsigned...))
		return "legacy_eip155", &cid, recID, rVal, sVal, keccak.Sum256(pre), nil
	}
	return "", nil, 0, nil, nil, zero, ErrInvalidV
}

func parseTyped(raw []byte) (string, *uint64, byte, *big.Int, *big.Int, [32]byte, error) {
	var zero [32]byte
	if len(raw) < 2 {
		return "", nil, 0, nil, nil, zero, ErrMalformedTx
	}
	kind := raw[0]
	var wantFields int
	var name string
	switch kind {
	case 0x01:
		wantFields = 11
		name = "eip2930_type1"
	case 0x02:
		wantFields = 12
		name = "eip1559_type2"
	case 0x03:
		wantFields = 14
		name = "eip4844_type3"
	case 0x04:
		wantFields = 13
		name = "eip7702_type4"
	default:
		return "", nil, 0, nil, nil, zero, ErrUnsupportedTx
	}

	it, err := rlp.Decode(raw[1:])
	if err != nil || !it.IsList || len(it.List) != wantFields {
		return "", nil, 0, nil, nil, zero, ErrMalformedTx
	}

	cid, err := it.List[0].Uint64()
	if err != nil {
		return "", nil, 0, nil, nil, zero, ErrMalformedTx
	}
	yParity, err := it.List[wantFields-3].Uint64()
	if err != nil || yParity > 1 {
		return "", nil, 0, nil, nil, zero, ErrInvalidV
	}
	rVal, err := parseScalar(it.List[wantFields-2])
	if err != nil {
		return "", nil, 0, nil, nil, zero, err
	}
	sVal, err := parseScalar(it.List[wantFields-1])
	if err != nil {
		return "", nil, 0, nil, nil, zero, err
	}

	enc := rlp.Encode(rlp.ListItem(it.List[:wantFields-3]...))
	pre := make([]byte, 1+len(enc))
	pre[0] = kind
	copy(pre[1:], enc)
	return name, &cid, byte(yParity), rVal, sVal, keccak.Sum256(pre), nil
}
