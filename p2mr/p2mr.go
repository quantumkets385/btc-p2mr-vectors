package p2mr

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"

	"github.com/quantumkets385/btc-p2mr-vectors/bech32m"
)

const (
	BaseLeafVersion = byte(0xc0)
	AnnexTag        = byte(0x50)
	MaxMerkleDepth  = 128
)

var (
	ErrEmptyTree          = errors.New("p2mr requires at least one script leaf")
	ErrInvalidLeafVersion = errors.New("leaf version must be even")
	ErrWitnessTooSmall    = errors.New("p2mr witness requires at least two elements")
	ErrAnnexOnlyWitness   = errors.New("p2mr witness has annex without script and control block")
	ErrControlBlockSize   = errors.New("control block length must be 1 + 32*m with 0 <= m <= 128")
	ErrInvalidParityBit   = errors.New("bip360 requires control byte parity bit to be 1")
	ErrMerkleMismatch     = errors.New("computed merkle root does not match witness program")
)

// TaggedHash computes BIP-340/341 SHA256(SHA256(tag) || SHA256(tag) || msg).
func TaggedHash(tag string, msg []byte) [32]byte {
	tagSum := sha256.Sum256([]byte(tag))
	h := sha256.New()
	h.Write(tagSum[:])
	h.Write(tagSum[:])
	h.Write(msg)
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

// CompactSize encodes a non-negative integer using Bitcoin CompactSize format.
func CompactSize(n uint64) []byte {
	switch {
	case n < 0xfd:
		return []byte{byte(n)}
	case n <= 0xffff:
		var b [3]byte
		b[0] = 0xfd
		binary.LittleEndian.PutUint16(b[1:], uint16(n))
		return b[:]
	case n <= 0xffffffff:
		var b [5]byte
		b[0] = 0xfe
		binary.LittleEndian.PutUint32(b[1:], uint32(n))
		return b[:]
	default:
		var b [9]byte
		b[0] = 0xff
		binary.LittleEndian.PutUint64(b[1:], n)
		return b[:]
	}
}

// LeafHash computes BIP-341 TapLeaf hash for an even leaf version and script.
func LeafHash(version byte, script []byte) ([32]byte, error) {
	var zero [32]byte
	if version&1 != 0 {
		return zero, ErrInvalidLeafVersion
	}
	cs := CompactSize(uint64(len(script)))
	buf := make([]byte, 1+len(cs)+len(script))
	buf[0] = version
	copy(buf[1:], cs)
	copy(buf[1+len(cs):], script)
	return TaggedHash("TapLeaf", buf), nil
}

// BranchHash computes BIP-341 TapBranch hash over lexicographically ordered children.
func BranchHash(a, b [32]byte) [32]byte {
	var buf [64]byte
	if bytes.Compare(a[:], b[:]) <= 0 {
		copy(buf[:32], a[:])
		copy(buf[32:], b[:])
	} else {
		copy(buf[:32], b[:])
		copy(buf[32:], a[:])
	}
	return TaggedHash("TapBranch", buf[:])
}

type Leaf struct {
	Version byte
	Script  []byte
}

type Node struct {
	Leaf  *Leaf
	Left  *Node
	Right *Node
}

func NewLeaf(version byte, script []byte) *Node {
	return &Node{
		Leaf: &Leaf{
			Version: version,
			Script:  append([]byte(nil), script...),
		},
	}
}

func NewBranch(left, right *Node) *Node {
	return &Node{Left: left, Right: right}
}

type LeafProof struct {
	Leaf         Leaf
	LeafHash     [32]byte
	ControlBlock []byte
	Depth        int
}

type TreeSummary struct {
	MerkleRoot   [32]byte
	ScriptPubKey [34]byte
	Proofs       []LeafProof
}

func BuildTree(root *Node) (TreeSummary, error) {
	if root == nil {
		return TreeSummary{}, ErrEmptyTree
	}
	h, leaves, err := evalNode(root)
	if err != nil {
		return TreeSummary{}, err
	}
	var spk [34]byte
	spk[0] = 0x52 // OP_2 (SegWit v2)
	spk[1] = 0x20 // OP_PUSHBYTES_32
	copy(spk[2:], h[:])

	proofs := make([]LeafProof, len(leaves))
	for i, lf := range leaves {
		cb := make([]byte, 1+32*len(lf.path))
		// bip360: low parity bit of control byte is always 1.
		cb[0] = lf.leaf.Version | 0x01
		for j, sib := range lf.path {
			copy(cb[1+32*j:33+32*j], sib[:])
		}
		proofs[i] = LeafProof{
			Leaf:         lf.leaf,
			LeafHash:     lf.hash,
			ControlBlock: cb,
			Depth:        len(lf.path),
		}
	}

	return TreeSummary{
		MerkleRoot:   h,
		ScriptPubKey: spk,
		Proofs:       proofs,
	}, nil
}

func (s TreeSummary) Address(hrp string) (string, error) {
	return bech32m.EncodeP2MR(hrp, s.MerkleRoot)
}

type leafPath struct {
	leaf Leaf
	hash [32]byte
	path [][32]byte
}

func evalNode(n *Node) ([32]byte, []leafPath, error) {
	var zero [32]byte
	if n == nil {
		return zero, nil, ErrEmptyTree
	}
	if n.Leaf != nil {
		lh, err := LeafHash(n.Leaf.Version, n.Leaf.Script)
		if err != nil {
			return zero, nil, err
		}
		return lh, []leafPath{{leaf: *n.Leaf, hash: lh}}, nil
	}
	if n.Left == nil || n.Right == nil {
		return zero, nil, ErrEmptyTree
	}
	lh, lLeaves, err := evalNode(n.Left)
	if err != nil {
		return zero, nil, err
	}
	rh, rLeaves, err := evalNode(n.Right)
	if err != nil {
		return zero, nil, err
	}
	bh := BranchHash(lh, rh)

	out := make([]leafPath, 0, len(lLeaves)+len(rLeaves))
	for _, lf := range lLeaves {
		p := append(append([][32]byte(nil), lf.path...), rh)
		out = append(out, leafPath{leaf: lf.leaf, hash: lf.hash, path: p})
	}
	for _, lf := range rLeaves {
		p := append(append([][32]byte(nil), lf.path...), lh)
		out = append(out, leafPath{leaf: lf.leaf, hash: lf.hash, path: p})
	}
	return bh, out, nil
}

type ControlBlock struct {
	ControlByte byte
	LeafVersion byte
	Path        [][32]byte
}

func ParseControlBlock(raw []byte) (ControlBlock, error) {
	if len(raw) < 1 || (len(raw)-1)%32 != 0 {
		return ControlBlock{}, ErrControlBlockSize
	}
	depth := (len(raw) - 1) / 32
	if depth > MaxMerkleDepth {
		return ControlBlock{}, ErrControlBlockSize
	}
	if raw[0]&0x01 != 1 {
		return ControlBlock{}, ErrInvalidParityBit
	}
	path := make([][32]byte, depth)
	for i := 0; i < depth; i++ {
		copy(path[i][:], raw[1+32*i:33+32*i])
	}
	return ControlBlock{
		ControlByte: raw[0],
		LeafVersion: raw[0] & 0xfe,
		Path:        path,
	}, nil
}

type VerifyResult struct {
	LeafVersion  byte
	Depth        int
	HasAnnex     bool
	LeafHash     [32]byte
	ComputedRoot [32]byte
	InitialStack [][]byte
	ExecuteLeaf  bool
}

// VerifyWitness checks a P2MR witness commitment according to BIP-360 v0.13.0.
// Depth-zero trees execute normally when LeafVersion == 0xc0; unknown even leaf
// versions succeed unconditionally per BIP-342 upgrade rules.
func VerifyWitness(program [32]byte, witness [][]byte) (VerifyResult, error) {
	if len(witness) < 2 {
		return VerifyResult{}, ErrWitnessTooSmall
	}

	stack := witness
	hasAnnex := false
	last := stack[len(stack)-1]
	if len(last) > 0 && last[0] == AnnexTag {
		if len(stack) == 2 {
			return VerifyResult{}, ErrAnnexOnlyWitness
		}
		hasAnnex = true
		stack = stack[:len(stack)-1]
	}

	cbRaw := stack[len(stack)-1]
	leafScript := stack[len(stack)-2]
	initStack := stack[:len(stack)-2]

	cb, err := ParseControlBlock(cbRaw)
	if err != nil {
		return VerifyResult{}, err
	}

	k, err := LeafHash(cb.LeafVersion, leafScript)
	if err != nil {
		return VerifyResult{}, err
	}
	leafHash := k
	for _, sib := range cb.Path {
		k = BranchHash(k, sib)
	}
	if k != program {
		return VerifyResult{}, ErrMerkleMismatch
	}

	return VerifyResult{
		LeafVersion:  cb.LeafVersion,
		Depth:        len(cb.Path),
		HasAnnex:     hasAnnex,
		LeafHash:     leafHash,
		ComputedRoot: k,
		InitialStack: initStack,
		ExecuteLeaf:  cb.LeafVersion == BaseLeafVersion,
	}, nil
}
