package bech32m

import (
	"encoding/hex"
	"errors"
	"testing"
)

func TestEncodeDecodeP2MR(t *testing.T) {
	tests := []struct {
		name    string
		hrp     string
		rootHex string
		addr    string
	}{
		{
			name:    "bip360_spec_single_leaf",
			hrp:     "bc",
			rootHex: "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
			addr:    "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k",
		},
		{
			name:    "bip360_spec_different_versions",
			hrp:     "bc",
			rootHex: "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
			addr:    "bc1zdskuzp4ts94h87ws0c7drmev3sf9dagewj8qsylyahfyqhf800hsam4d6e",
		},
		{
			name:    "bip360_spec_three_leaf",
			hrp:     "bc",
			rootHex: "ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
			addr:    "bc1zej7kd3hhar76k3an5jr0t8fgyc47s4lnp4rh8uk4afrlwasuur3qzgewqq",
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			raw, err := hex.DecodeString(tc.rootHex)
			if err != nil {
				t.Fatal(err)
			}
			var root [32]byte
			copy(root[:], raw)

			gotAddr, err := EncodeP2MR(tc.hrp, root)
			if err != nil {
				t.Fatalf("EncodeP2MR: %v", err)
			}
			if gotAddr != tc.addr {
				t.Fatalf("addr: got %s want %s", gotAddr, tc.addr)
			}

			gotHrp, gotRoot, err := DecodeP2MR(tc.addr)
			if err != nil {
				t.Fatalf("DecodeP2MR: %v", err)
			}
			if gotHrp != tc.hrp || gotRoot != root {
				t.Fatalf("round-trip mismatch: hrp=%s root=%x", gotHrp, gotRoot)
			}
		})
	}
}

func TestDecodeP2MRErrors(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		wantErr error
	}{
		{
			name:    "p2tr_v1_rejected",
			in:      "bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0",
			wantErr: ErrNotP2MR,
		},
		{
			name:    "v2_wrong_prog_len_16b",
			in:      "bc1zw508d6qejxtdg4y5r3zarvaryvaxxpcs",
			wantErr: ErrNotP2MR,
		},
		{
			name:    "mixed_case",
			in:      "bc1Zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k",
			wantErr: ErrMixedCase,
		},
		{
			name:    "corrupted_checksum",
			in:      "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9q",
			wantErr: ErrInvalidChecksum,
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, _, err := DecodeP2MR(tc.in); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v want %v", err, tc.wantErr)
			}
		})
	}
}
