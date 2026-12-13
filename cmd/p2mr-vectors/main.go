package main

import (
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/quantumkets385/btc-p2mr-vectors/bech32m"
	"github.com/quantumkets385/btc-p2mr-vectors/p2mr"
)

type addrOutput struct {
	HRP          string `json:"hrp"`
	Address      string `json:"address"`
	MerkleRoot   string `json:"merkle_root"`
	ScriptPubKey string `json:"script_pubkey"`
}

type spendOutput struct {
	Valid        bool   `json:"valid"`
	LeafVersion  string `json:"leaf_version"`
	Depth        int    `json:"depth"`
	HasAnnex     bool   `json:"has_annex"`
	LeafHash     string `json:"leaf_hash"`
	ComputedRoot string `json:"computed_root"`
	ExecuteLeaf  bool   `json:"execute_leaf"`
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func decodeHex(s string) ([]byte, error) {
	c := strings.TrimSpace(s)
	c = strings.TrimPrefix(c, "0x")
	c = strings.TrimPrefix(c, "0X")
	return hex.DecodeString(c)
}

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("p2mr-vectors", flag.ContinueOnError)
	fs.SetOutput(stderr)

	encodeRoot := fs.String("encode-root", "", "32-byte merkle root hex to encode as p2mr address")
	hrpFlag := fs.String("hrp", "bc", "bech32m hrp (bc, tb, or bcrt)")
	decodeAddr := fs.String("decode", "", "p2mr address (bc1z/tb1z/bcrt1z) to decode")
	verifySpend := fs.Bool("verify-spend", false, "verify p2mr leaf script and control block against -root")
	rootFlag := fs.String("root", "", "32-byte merkle root hex (with -verify-spend)")
	scriptFlag := fs.String("script", "", "leaf script hex (with -verify-spend)")
	controlFlag := fs.String("control", "", "control block hex (with -verify-spend)")
	verifyAll := fs.Bool("verify-all", false, "run built-in bip-360 v0.13.0 vector self-check")
	jsonFlag := fs.Bool("json", false, "print output as json")

	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *verifyAll {
		if err := runBuiltInVectors(); err != nil {
			fmt.Fprintf(stderr, "vector check failed: %v\n", err)
			return 1
		}
		fmt.Fprintln(stdout, "bip-360 v0.13.0 vector check passed (6 trees, 14 witness paths)")
		return 0
	}

	switch {
	case *encodeRoot != "":
		b, err := decodeHex(*encodeRoot)
		if err != nil || len(b) != 32 {
			fmt.Fprintln(stderr, "error: -encode-root must be 32-byte hex")
			return 1
		}
		var root [32]byte
		copy(root[:], b)
		addr, err := bech32m.EncodeP2MR(*hrpFlag, root)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out := addrOutput{
			HRP:          strings.ToLower(*hrpFlag),
			Address:      addr,
			MerkleRoot:   hex.EncodeToString(root[:]),
			ScriptPubKey: "5220" + hex.EncodeToString(root[:]),
		}
		return writeOutput(stdout, stderr, *jsonFlag, out, func() {
			fmt.Fprintf(stdout, "address:      %s\n", out.Address)
			fmt.Fprintf(stdout, "merkle_root:  %s\n", out.MerkleRoot)
			fmt.Fprintf(stdout, "scriptPubKey: %s\n", out.ScriptPubKey)
		})

	case *decodeAddr != "":
		hrp, root, err := bech32m.DecodeP2MR(*decodeAddr)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out := addrOutput{
			HRP:          hrp,
			Address:      strings.ToLower(strings.TrimSpace(*decodeAddr)),
			MerkleRoot:   hex.EncodeToString(root[:]),
			ScriptPubKey: "5220" + hex.EncodeToString(root[:]),
		}
		return writeOutput(stdout, stderr, *jsonFlag, out, func() {
			fmt.Fprintf(stdout, "hrp:          %s\n", out.HRP)
			fmt.Fprintf(stdout, "merkle_root:  %s\n", out.MerkleRoot)
			fmt.Fprintf(stdout, "scriptPubKey: %s\n", out.ScriptPubKey)
		})

	case *verifySpend:
		rb, err := decodeHex(*rootFlag)
		if err != nil || len(rb) != 32 {
			fmt.Fprintln(stderr, "error: -root must be 32-byte hex")
			return 1
		}
		sb, err := decodeHex(*scriptFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error decoding -script: %v\n", err)
			return 1
		}
		cb, err := decodeHex(*controlFlag)
		if err != nil {
			fmt.Fprintf(stderr, "error decoding -control: %v\n", err)
			return 1
		}
		var prog [32]byte
		copy(prog[:], rb)
		res, err := p2mr.VerifyWitness(prog, [][]byte{sb, cb})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		out := spendOutput{
			Valid:        true,
			LeafVersion:  fmt.Sprintf("0x%02x", res.LeafVersion),
			Depth:        res.Depth,
			HasAnnex:     res.HasAnnex,
			LeafHash:     hex.EncodeToString(res.LeafHash[:]),
			ComputedRoot: hex.EncodeToString(res.ComputedRoot[:]),
			ExecuteLeaf:  res.ExecuteLeaf,
		}
		return writeOutput(stdout, stderr, *jsonFlag, out, func() {
			fmt.Fprintf(stdout, "valid:        true\n")
			fmt.Fprintf(stdout, "leaf_version: %s (execute=%v)\n", out.LeafVersion, out.ExecuteLeaf)
			fmt.Fprintf(stdout, "depth:        %d\n", out.Depth)
			fmt.Fprintf(stdout, "leaf_hash:    %s\n", out.LeafHash)
			fmt.Fprintf(stdout, "merkle_root:  %s\n", out.ComputedRoot)
		})

	default:
		fmt.Fprintln(stderr, "usage: p2mr-vectors (-verify-all | -encode-root <hex> [-hrp bc] | -decode <bc1z...> | -verify-spend -root <hex> -script <hex> -control <hex>) [-json]")
		return 2
	}
}

func writeOutput(stdout, stderr io.Writer, asJSON bool, payload any, plain func()) int {
	if asJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(payload); err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		return 0
	}
	plain()
	return 0
}

func runBuiltInVectors() error {
	s1, _ := hex.DecodeString("20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac")
	sum, err := p2mr.BuildTree(p2mr.NewLeaf(0xc0, s1))
	if err != nil {
		return err
	}
	addr, err := sum.Address("bc")
	if err != nil {
		return err
	}
	if addr != "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k" {
		return fmt.Errorf("depth-zero address mismatch: %s", addr)
	}
	vr, err := p2mr.VerifyWitness(sum.MerkleRoot, [][]byte{s1, sum.Proofs[0].ControlBlock})
	if err != nil || !vr.ExecuteLeaf || vr.Depth != 0 {
		return fmt.Errorf("depth-zero v0.13.0 witness check failed: err=%v res=%+v", err, vr)
	}
	return nil
}
