package bech32m

import (
	"errors"
	"strings"
)

const (
	charset      = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
	bech32mConst = 0x2bc830a3
	p2mrVersion  = 2
	p2mrProgLen  = 32
)

var (
	ErrInvalidEncoding = errors.New("invalid bech32m encoding")
	ErrInvalidChecksum = errors.New("invalid bech32m checksum")
	ErrMixedCase       = errors.New("mixed case in bech32m address")
	ErrNotP2MR         = errors.New("address is not witness v2 32-byte p2mr")
	ErrInvalidHRP      = errors.New("unsupported hrp")

	charIdx [128]int8
	gen     = [5]uint32{0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3}
)

func init() {
	for i := range charIdx {
		charIdx[i] = -1
	}
	for i := 0; i < len(charset); i++ {
		charIdx[charset[i]] = int8(i)
	}
}

func polymod(vals []byte) uint32 {
	chk := uint32(1)
	for _, v := range vals {
		top := chk >> 25
		chk = (chk&0x1ffffff)<<5 ^ uint32(v)
		for i := 0; i < 5; i++ {
			if (top>>uint(i))&1 == 1 {
				chk ^= gen[i]
			}
		}
	}
	return chk
}

func hrpExpand(hrp string) []byte {
	out := make([]byte, len(hrp)*2+1)
	for i := 0; i < len(hrp); i++ {
		out[i] = hrp[i] >> 5
		out[len(hrp)+1+i] = hrp[i] & 0x1f
	}
	return out
}

func convertBits(in []byte, fromBits, toBits uint, pad bool) ([]byte, error) {
	acc := 0
	bits := uint(0)
	maxv := (1 << toBits) - 1
	out := make([]byte, 0, len(in)*int(fromBits)/int(toBits)+1)
	for _, v := range in {
		if int(v)>>fromBits != 0 {
			return nil, ErrInvalidEncoding
		}
		acc = (acc << fromBits) | int(v)
		bits += fromBits
		for bits >= toBits {
			bits -= toBits
			out = append(out, byte((acc>>bits)&maxv))
		}
	}
	if pad {
		if bits > 0 {
			out = append(out, byte((acc<<(toBits-bits))&maxv))
		}
	} else if bits >= fromBits || ((acc<<(toBits-bits))&maxv) != 0 {
		return nil, ErrInvalidEncoding
	}
	return out, nil
}

// EncodeP2MR encodes a 32-byte Merkle root as a BIP-360 witness v2 Bech32m address.
func EncodeP2MR(hrp string, root [32]byte) (string, error) {
	h := strings.ToLower(hrp)
	if h != "bc" && h != "tb" && h != "bcrt" {
		return "", ErrInvalidHRP
	}
	five, err := convertBits(root[:], 8, 5, true)
	if err != nil {
		return "", err
	}
	data := make([]byte, 1+len(five)+6)
	data[0] = p2mrVersion
	copy(data[1:], five)

	pm := polymod(append(hrpExpand(h), data...)) ^ bech32mConst
	for i := 0; i < 6; i++ {
		data[1+len(five)+i] = byte((pm >> uint(5*(5-i))) & 31)
	}

	var b strings.Builder
	b.Grow(len(h) + 1 + len(data))
	b.WriteString(h)
	b.WriteByte('1')
	for _, v := range data {
		b.WriteByte(charset[v])
	}
	return b.String(), nil
}

// DecodeP2MR decodes a BIP-360 witness v2 Bech32m address into its HRP and 32-byte Merkle root.
func DecodeP2MR(s string) (string, [32]byte, error) {
	var zero [32]byte
	if len(s) < 8 || len(s) > 90 {
		return "", zero, ErrInvalidEncoding
	}
	var hasLower, hasUpper bool
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c < 33 || c > 126 {
			return "", zero, ErrInvalidEncoding
		}
		if c >= 'a' && c <= 'z' {
			hasLower = true
		} else if c >= 'A' && c <= 'Z' {
			hasUpper = true
		}
	}
	if hasLower && hasUpper {
		return "", zero, ErrMixedCase
	}

	low := strings.ToLower(s)
	sep := strings.LastIndexByte(low, '1')
	if sep < 1 || sep+7 > len(low) {
		return "", zero, ErrInvalidEncoding
	}
	hrp := low[:sep]
	if hrp != "bc" && hrp != "tb" && hrp != "bcrt" {
		return "", zero, ErrInvalidHRP
	}

	payload := low[sep+1:]
	vals := make([]byte, len(payload))
	for i := 0; i < len(payload); i++ {
		c := payload[i]
		if c >= 128 || charIdx[c] < 0 {
			return "", zero, ErrInvalidEncoding
		}
		vals[i] = byte(charIdx[c])
	}

	// bip350: witness v2 strictly requires bech32m constant 0x2bc830a3.
	if polymod(append(hrpExpand(hrp), vals...)) != bech32mConst {
		return "", zero, ErrInvalidChecksum
	}
	data := vals[:len(vals)-6]
	if len(data) < 1 || data[0] != p2mrVersion {
		return "", zero, ErrNotP2MR
	}
	prog, err := convertBits(data[1:], 5, 8, false)
	if err != nil {
		return "", zero, err
	}
	if len(prog) != p2mrProgLen {
		return "", zero, ErrNotP2MR
	}
	var root [32]byte
	copy(root[:], prog)
	return hrp, root, nil
}
