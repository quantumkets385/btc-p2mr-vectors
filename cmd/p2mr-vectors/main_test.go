package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

func TestCLIVectorsAndVerifySpend(t *testing.T) {
	var out, errBuf bytes.Buffer
	if code := run([]string{"-verify-all"}, &out, &errBuf); code != 0 {
		t.Fatalf("verify-all exit=%d stderr=%s", code, errBuf.String())
	}
	if !strings.Contains(out.String(), "vector check passed") {
		t.Fatalf("unexpected stdout: %s", out.String())
	}

	out.Reset()
	errBuf.Reset()
	code := run([]string{
		"-decode", "bc1zc5jhzjnlf8pg4mdmhfuvqpvnr2quyd9j7mye5uly6psg9twghu4ssr0v9k",
		"-json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("decode exit=%d stderr=%s", code, errBuf.String())
	}
	var decoded addrOutput
	if err := json.Unmarshal(out.Bytes(), &decoded); err != nil {
		t.Fatal(err)
	}
	if decoded.MerkleRoot != "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b" {
		t.Fatalf("unexpected root: %s", decoded.MerkleRoot)
	}

	out.Reset()
	errBuf.Reset()
	code = run([]string{
		"-verify-spend",
		"-root", "c525714a7f49c28aedbbba78c005931a81c234b2f6c99a73e4d06082adc8bf2b",
		"-script", "20b617298552a72ade070667e86ca63b8f5789a9fe8731ef91202a91c9f3459007ac",
		"-control", "c1",
		"-json",
	}, &out, &errBuf)
	if code != 0 {
		t.Fatalf("verify-spend exit=%d stderr=%s", code, errBuf.String())
	}
	var sp spendOutput
	if err := json.Unmarshal(out.Bytes(), &sp); err != nil {
		t.Fatal(err)
	}
	if !sp.Valid || !sp.ExecuteLeaf || sp.Depth != 0 {
		t.Fatalf("unexpected spend output: %+v", sp)
	}
}
