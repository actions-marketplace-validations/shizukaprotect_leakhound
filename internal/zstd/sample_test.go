package zstd

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"io"
	"strings"
	"testing"
)

// sample is 400 lines, "line 1 of a file" and so on, compressed at level 9 with a checksum. The
// package itself is tested in the Go tree.
const sample = `
KLUv/WREHC0LAJYcOxPAJcMBzdC1+DdVSilTSolVcTg3OgAzADMAUUUjd7mgopG7XEzRyF0upGjkLhcvGrnLhYtG7nLRopG7
XLBo5C4XKxq5SwBBgTAYAobBwLBBIEAoBCN3uaiikbtcUNHIXS6maOQuF1I0cpeLF43c5cJFI3e5aNHIXS5YNHKXixWN3OWC
Ru5yAdGikbtcVNHIXS6oaOQuF1M0cpcLKRq5y8WLRu5y4aKRu1y0aOQuFywaucvFikbuchEsChEuGrnLRRWN3OWCikbucjFF
I3e5kKKRu1y8aOQuFy4auctFi0bucsGikbtcrGjkLhcBgZCoIeBnvwPxS7sBESQEJwRDSP6LoMy69+7euevu3X3n1t27925h
UmC4e3ffuXX33r1z6967e7cwUyDcfXfv3Lr37t656+7dfUBTpeLKFFbL7GJ6HNb4VhWrY76YHoe1fKvK6pgvpsfDGs4vayws
FlawZwLUKsQtCPs=`

func TestSample(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(sample, "\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	got, err := io.ReadAll(NewReader(bytes.NewReader(raw)))
	sum := sha256.Sum256(got)
	if err != nil || base64.StdEncoding.EncodeToString(sum[:]) != "opZ0JjN4lGfbV9Jpe9s+UNkmvbFORocPGNF7prYjQl4=" {
		t.Errorf("%d bytes, %v", len(got), err)
	}
	raw[len(raw)/2] ^= 1
	if _, err := io.ReadAll(NewReader(bytes.NewReader(raw))); err == nil {
		t.Error("damaged data gave no error")
	}
}
