package p2mr

import (
	"encoding/hex"
	"errors"
	"testing"
)

func mustDecodeHex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatalf("hex %q: %v", s, err)
	}
	return b
}

func TestOfficialBIP360ConstructionVectors(t *testing.T) {
	tests := []struct {
		name         string
		tree         *Node
		wantRoot     string
		wantSpk      string
		wantAddr     string
		wantControls []string
	}{
		{
			name:     "single_leaf_depth_zero",
			tree:     NewLeaf(0xc0, mustDecodeHex(t, "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac")),
			wantRoot: "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
			wantSpk:  "5220c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
			wantAddr: "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k",
			wantControls: []string{
				"c1",
			},
		},
		{
			name: "different_leaf_versions_c0_and_fa",
			tree: NewBranch(
				NewLeaf(0xc0, mustDecodeHex(t, "20387671353e273264c495656e27e39ba899ea8fee3bb69fb2a680e22093447d48ac")),
				NewLeaf(0xfa, mustDecodeHex(t, "06424950333431")),
			),
			wantRoot: "6c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
			wantSpk:  "52206c2dc106ab816b73f9d07e3cd1ef2c8c1256f519748e0813e4edd2405d277bef",
			wantAddr: "bc1zdskuzp4ts94h87ws0c7drmev3sf9dagewj8qsylyahfyqhf800hsam4d6e",
			wantControls: []string{
				"c1f224a923cd0021ab202ab139cc56802ddb92dcfc172b9212261a539df79a112a",
				"fb8ad69ec7cf41c2a4001fd1f738bf1e505ce2277acdcaa63fe4765192497f47a7",
			},
		},
		{
			name: "two_leaf_htlc_paths",
			tree: NewBranch(
				NewLeaf(0xc0, mustDecodeHex(t, "029000b275209997a497d964fc1a62885b05a51166a65a90df00492c8d7cf61d6accf54803beac")),
				NewLeaf(0xc0, mustDecodeHex(t, "a8206c60f404f8167a38fc70eaf8aa17ac351023bef86bcb9d1086a19afe95bd533388204edfcf9dfe6c0b5c83d1ab3f78d1b39a46ebac6798e08e19761f5ed89ec83c10ac")),
			),
			wantRoot: "41646f8c1fe2a96ddad7f5471bc4fee7da98794ef8c45a4f4fc6a559d60c9f6b",
			wantSpk:  "522041646f8c1fe2a96ddad7f5471bc4fee7da98794ef8c45a4f4fc6a559d60c9f6b",
			wantAddr: "bc1zg9jxlrqlu25kmkkh74r3h387uldfs72wlrz95n60c6j4n4svna4s4lhfhe",
			wantControls: []string{
				"c1632c8632b4f29c6291416e23135cf78ecb82e525788ea5ed6483e3c6ce943b42",
				"c1c81451874bd9ebd4b6fd4bba1f84cdfb533c532365d22a0a702205ff658b17c9",
			},
		},
		{
			name: "two_leaf_same_version",
			tree: NewBranch(
				NewLeaf(0xc0, mustDecodeHex(t, "2044b178d64c32c4a05cc4f4d1407268f764c940d20ce97abfd44db5c3592b72fdac")),
				NewLeaf(0xc0, mustDecodeHex(t, "07546170726f6f74")),
			),
			wantRoot: "ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc",
			wantSpk:  "5220ab179431c28d3b68fb798957faf5497d69c883c6fb1e1cd9f81483d87bac90cc",
			wantAddr: "bc1z4vtegvwz35ak37me39tl4a2f045u3q7xlv0pek0czjpas7avjrxqz20g2y",
			wantControls: []string{
				"c12cb2b90daa543b544161530c925f285b06196940d6085ca9474d41dc3822c5cb",
				"c164512fecdb5afa04f98839b50e6f0cb7b1e539bf6f205f67934083cdcc3c8d89",
			},
		},
		{
			name: "three_leaf_complex",
			tree: NewBranch(
				NewLeaf(0xc0, mustDecodeHex(t, "2072ea6adcf1d371dea8fba1035a09f3d24ed5a059799bae114084130ee5898e69ac")),
				NewBranch(
					NewLeaf(0xc0, mustDecodeHex(t, "202352d137f2f3ab38d1eaa976758873377fa5ebb817372c71e2c542313d4abda8ac")),
					NewLeaf(0xc0, mustDecodeHex(t, "207337c0dd4253cb86f2c43a2351aadd82cccb12a172cd120452b9bb8324f2186aac")),
				),
			),
			wantRoot: "ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
			wantSpk:  "5220ccbd66c6f7e8fdab47b3a486f59d28262be857f30d4773f2d5ea47f7761ce0e2",
			wantAddr: "bc1zej7kd3hhar76k3an5jr0t8fgyc47s4lnp4rh8uk4afrlwasuur3qzgewqq",
			wantControls: []string{
				"c1ffe578e9ea769027e4f5a3de40732f75a88a6353a09d767ddeb66accef85e553",
				"c19e31407bffa15fefbf5090b149d53959ecdf3f62b1246780238c24501d5ceaf62645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817",
				"c1ba982a91d4fc552163cb1c0da03676102d5b7a014304c01f0c77b2b8e888de1c2645a02e0aac1fe69d69755733a9b7621b694bb5b5cde2bbfc94066ed62b9817",
			},
		},
		{
			name: "three_leaf_duplicate_scripts",
			tree: NewBranch(
				NewLeaf(0xc0, mustDecodeHex(t, "2071981521ad9fc9036687364118fb6ccd2035b96a423c59c5430e98310a11abe2ac")),
				NewBranch(
					NewLeaf(0xc0, mustDecodeHex(t, "20d5094d2dbe9b76e2c245a2b89b6006888952e2faa6a149ae318d69e520617748ac")),
					NewLeaf(0xc0, mustDecodeHex(t, "2071981521ad9fc9036687364118fb6ccd2035b96a423c59c5430e98310a11abe2ac")),
				),
			),
			wantRoot: "3ab4f80153012398a7df2df273b0bd3cdb839883320ff06d62e8cc1ecb351ba7",
			wantSpk:  "52203ab4f80153012398a7df2df273b0bd3cdb839883320ff06d62e8cc1ecb351ba7",
			wantAddr: "bc1z8260sq2nqy3e3f7l9he88v9a8ndc8xyrxg8lqmtzarxpaje4rwnsxxww7h",
			wantControls: []string{
				"c13a9adbb72f00022f76909e0f4bbab37dacafadb59618a4a13a123e13cb6f3019",
				"c1f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9df154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d",
				"c1737ed1fe30bc42b8022d717b44f0d93516617af64a64753b7a06bf16b26cd711f154e8e8e17c31d3462d7132589ed29353c6fafdb884c5a6e04ea938834f0d9d",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			sum, err := BuildTree(tc.tree)
			if err != nil {
				t.Fatalf("BuildTree: %v", err)
			}
			if got := hex.EncodeToString(sum.MerkleRoot[:]); got != tc.wantRoot {
				t.Fatalf("root: got %s want %s", got, tc.wantRoot)
			}
			if got := hex.EncodeToString(sum.ScriptPubKey[:]); got != tc.wantSpk {
				t.Fatalf("spk: got %s want %s", got, tc.wantSpk)
			}
			addr, err := sum.Address("bc")
			if err != nil {
				t.Fatalf("Address: %v", err)
			}
			if addr != tc.wantAddr {
				t.Fatalf("addr: got %s want %s", addr, tc.wantAddr)
			}
			if len(sum.Proofs) != len(tc.wantControls) {
				t.Fatalf("proof count: got %d want %d", len(sum.Proofs), len(tc.wantControls))
			}
			for i, p := range sum.Proofs {
				if gotCB := hex.EncodeToString(p.ControlBlock); gotCB != tc.wantControls[i] {
					t.Fatalf("control[%d]: got %s want %s", i, gotCB, tc.wantControls[i])
				}
				vr, err := VerifyWitness(sum.MerkleRoot, [][]byte{p.Leaf.Script, p.ControlBlock})
				if err != nil {
					t.Fatalf("VerifyWitness[%d]: %v", i, err)
				}
				if vr.Depth != p.Depth || vr.LeafVersion != p.Leaf.Version {
					t.Fatalf("verify meta mismatch: %+v", vr)
				}
				wantExec := p.Leaf.Version == BaseLeafVersion
				if vr.ExecuteLeaf != wantExec {
					t.Fatalf("ExecuteLeaf[%d]: got %v want %v", i, vr.ExecuteLeaf, wantExec)
				}
			}
		})
	}
}

func TestWitnessBoundariesV013(t *testing.T) {
	script := mustDecodeHex(t, "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac")
	sum, err := BuildTree(NewLeaf(0xc0, script))
	if err != nil {
		t.Fatal(err)
	}
	cb := sum.Proofs[0].ControlBlock

	// v0.13.0: depth-zero executes normally (ExecuteLeaf = true).
	vr, err := VerifyWitness(sum.MerkleRoot, [][]byte{[]byte("sig"), script, cb})
	if err != nil {
		t.Fatalf("depth-zero valid spend failed: %v", err)
	}
	if vr.Depth != 0 || !vr.ExecuteLeaf || vr.HasAnnex || len(vr.InitialStack) != 1 {
		t.Fatalf("unexpected depth-zero verify result: %+v", vr)
	}

	// Valid witness with annex (3+ elements, last starts with 0x50).
	vrAnnex, err := VerifyWitness(sum.MerkleRoot, [][]byte{script, cb, {0x50, 0x01, 0x02}})
	if err != nil {
		t.Fatalf("annex witness failed: %v", err)
	}
	if !vrAnnex.HasAnnex || vrAnnex.Depth != 0 {
		t.Fatalf("expected HasAnnex=true, got %+v", vrAnnex)
	}

	// Negative boundary vectors.
	badParity := []byte{0xc0} // low bit 0 violates BIP-360
	badLen := []byte{0xc1, 0xaa, 0xbb}
	tooDeep := make([]byte, 1+32*(MaxMerkleDepth+1))
	tooDeep[0] = 0xc1
	wrongRoot := sum.MerkleRoot
	wrongRoot[0] ^= 0xff

	neg := []struct {
		name    string
		prog    [32]byte
		witness [][]byte
		wantErr error
	}{
		{"empty_witness", sum.MerkleRoot, nil, ErrWitnessTooSmall},
		{"single_element_no_keypath", sum.MerkleRoot, [][]byte{[]byte("sig")}, ErrWitnessTooSmall},
		{"two_elements_with_annex", sum.MerkleRoot, [][]byte{script, {0x50, 0x00}}, ErrAnnexOnlyWitness},
		{"parity_bit_zero_rejected", sum.MerkleRoot, [][]byte{script, badParity}, ErrInvalidParityBit},
		{"control_block_bad_len", sum.MerkleRoot, [][]byte{script, badLen}, ErrControlBlockSize},
		{"control_block_depth_129", sum.MerkleRoot, [][]byte{script, tooDeep}, ErrControlBlockSize},
		{"merkle_root_mismatch", wrongRoot, [][]byte{script, cb}, ErrMerkleMismatch},
	}

	for _, tc := range neg {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyWitness(tc.prog, tc.witness); !errors.Is(err, tc.wantErr) {
				t.Fatalf("got %v want %v", err, tc.wantErr)
			}
		})
	}

	if _, err := BuildTree(nil); !errors.Is(err, ErrEmptyTree) {
		t.Fatalf("expected ErrEmptyTree, got %v", err)
	}
	if _, err := LeafHash(0xc1, script); !errors.Is(err, ErrInvalidLeafVersion) {
		t.Fatalf("expected ErrInvalidLeafVersion, got %v", err)
	}
}
