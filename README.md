# btc-p2mr-vectors

Zero-dependency Go implementation and offline test-vector verifier for Bitcoin
BIP-360 (`Pay-to-Merkle-Root`, `P2MR`, specification version `0.13.0`).

A P2MR output is a SegWit version 2 output (`OP_2 OP_PUSHBYTES_32 <merkle_root>`,
Bech32m prefix `bc1z`) that commits directly to a BIP-341 script-tree Merkle
root without an internal elliptic-curve public key or key-path spend. Every
spend reveals a leaf script and a `1 + 32 * m` byte control block (`0 <= m <= 128`)
whose control byte always sets its least-significant parity bit to `1`.

## Verified Scope (BIP-360 v0.13.0)

| Component | Verified Rules |
| --- | --- |
| Bech32m (`bech32m/`) | Witness v2 (`bc1z` / `tb1z` / `bcrt1z`), 32-byte program, constant `0x2bc830a3`, mixed-case and padding rejection |
| Merkle tree (`p2mr/`) | BIP-341 `TapLeaf` / sorted `TapBranch` tagged hashes, CompactSize length prefix, 6 official construction trees |
| Control block (`p2mr/`) | `1 + 32*m` sizing (`0 <= m <= 128`), mandatory low parity bit (`c[0] & 1 == 1`), even leaf versions (`0xc0`, `0xfa`) |
| Witness validation (`p2mr/`) | Minimum 2 elements, `0x50` annex handling (rejects 2-element annex-only), v0.13.0 depth-zero (`m = 0`) normal script execution |

## Usage

`btc-p2mr-vectors` uses the Go standard library only (`go.mod` has zero external
dependencies).

```sh
go test -race ./...
go run ./cmd/p2mr-vectors -verify-all
go run ./cmd/p2mr-vectors -decode bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k
go run ./cmd/p2mr-vectors -encode-root c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b -hrp bc
go run ./cmd/p2mr-vectors -verify-spend \
  -root c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b \
  -script 20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac \
  -control c1
```

## Ongoing Notes

Live field notes, BIP-360/BIP-363 vector updates, and follow-up Bitcoin post-quantum experiments are posted first on X at [@quantum_ket](https://x.com/quantum_ket).

## License

MIT.
