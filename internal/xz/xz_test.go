package xz

import (
	"bytes"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"io"
	"math/rand"
	"os/exec"
	"strings"
	"testing"
	"time"
)

// words returns n bytes that compress: words, numbers and repeats at all distances.
func words(seed int64, n int) []byte {
	r := rand.New(rand.NewSource(seed))
	var b []byte
	for len(b) < n {
		switch k := r.Intn(10); {
		case k < 5:
			b = append(b, []string{"alpha ", "beta", "gamma\n", "{\"id\": ", "}, "}[r.Intn(5)]...)
		case k < 8 && len(b) > 0:
			at := r.Intn(len(b))
			b = append(b, b[at:min(len(b), at+1+r.Intn(400))]...)
		default:
			for i := r.Intn(40); i >= 0; i-- {
				b = append(b, byte(r.Intn(256)))
			}
		}
	}
	return b[:n]
}

func compress(t *testing.T, data []byte, args ...string) []byte {
	t.Helper()
	bin, err := exec.LookPath("xz")
	if err != nil {
		t.Skip("xz is not installed")
	}
	cmd := exec.Command(bin, append([]string{"-c"}, args...)...)
	cmd.Stdin = bytes.NewReader(data)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func unpack(b []byte) ([]byte, error) {
	r, err := NewReader(bytes.NewReader(b))
	if err != nil {
		return nil, err
	}
	return io.ReadAll(r)
}

func TestAgainstTheTool(t *testing.T) {
	random := make([]byte, 300_000)
	rand.New(rand.NewSource(1)).Read(random)
	for name, data := range map[string][]byte{
		"empty": nil, "one byte": {'x'}, "short": []byte("hello, hello, hello\n"), "random": random,
		"zeros": make([]byte, 5_000_000), "words": words(2, 3_000_000), "mixed": append(words(3, 200_000), random...),
	} {
		for _, args := range [][]string{
			{"-6"}, {"-0"}, {"-9e"}, {"--check=crc32"}, {"--check=sha256"}, {"--check=none"}, {"--block-size=100000"},
			{"--lzma2=dict=4KiB"}, {"--lzma2=lc=0,lp=2,pb=0"}, {"--lzma2=lc=4,lp=0,pb=4"}, {"-T2", "--block-size=1MiB"},
		} {
			got, err := unpack(compress(t, data, args...))
			if err != nil || !bytes.Equal(got, data) {
				t.Errorf("%s %v: %d bytes of %d, %v", name, args, len(got), len(data), err)
			}
		}
	}
	a, b := words(4, 5000), words(5, 70000)
	two := append(append(compress(t, a), 0, 0, 0, 0), compress(t, b, "--check=crc32")...)
	if got, err := unpack(two); err != nil || !bytes.Equal(got, append(a, b...)) {
		t.Errorf("two streams: %d bytes, %v", len(got), err)
	}
	for _, args := range [][]string{{"--x86", "--lzma2"}, {"--lzma2=dict=128MiB"}} {
		if _, err := unpack(compress(t, a, args...)); !errors.Is(err, ErrUnsupported) {
			t.Errorf("%v: %v", args, err)
		}
	}
}

// Damaged files must give an error, not wrong data, a panic or an endless loop.
func TestDamaged(t *testing.T) {
	data := words(6, 60_000)
	whole := compress(t, data, "--block-size=20000")
	r := rand.New(rand.NewSource(7))
	start := time.Now()
	for i := 0; i < 3000 && time.Since(start) < 20*time.Second; i++ {
		b := bytes.Clone(whole)
		if i%3 == 0 {
			b = b[:r.Intn(len(b))]
		} else {
			b[r.Intn(len(b))] ^= byte(1 + r.Intn(255))
		}
		if _, err := unpack(b); err == nil {
			t.Fatalf("round %d: no error", i)
		}
	}
}

// sample is `for i in $(seq 400); do echo "line $i of a file"; done | xz -9 | base64`, for machines without xz.
const sample = `
/Td6WFoAAATm1rRGAgAhARwAAAAQz1jM4B1DAZJdADYaSh8IoCuxbQad7+2JIfzFkuvtiPgjDDpIJcgS+HtDEECws0q0u9FN
12l9f5Q6VMoQnCqAJQmRJTeE5+OA4/4sp0U6rKWVa1TP1wY0i5WUfdK3i4j4xGx7G/cs2XN/hJ1/FZ61ONz0lgQL4YxdRPR2
0Pi0cs0A50EDRJwPrPr/eCOKmkbTuhFaSZWcYM9/tFD+UBmppq3lDOF4F4D4f7FX/8MHockPzZ6i9zla9o9zQPKOE0Gg55SZ
Upg/j33fpwDGP6dojCqw0tkhdIxBim2xaiBqHWRQZ61gW6QSjGNl9cCUbbYsqbxoK4ocpFc6/5Fi3CTejKX8p6s8CZBhbeoQ
N4DrEzXzDDqtz9SvUC5zvJ0sF6yx5bKIOJNczq1z3mommN2eAMwxUA7ZlRISHLjnaWsvGHgmzlpNSHDLdx0AlMbJ8dL+bbQe
ucMky9xxOaCjriRDIf0KPy3cOZfGO8RuW5gX6LbQ4YL6RX/KHG4floiJtLfBi6Bouv6Ypx8k99y2rNe89WOcCRUOQcV9s9DF
yAAAAJtc+tJGxBCuAAGuA8Q6AACExzB3scRn+wIAAAAABFla`

func TestSample(t *testing.T) {
	raw, err := base64.StdEncoding.DecodeString(strings.ReplaceAll(sample, "\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	got, err := unpack(raw)
	const want = "opZ0JjN4lGfbV9Jpe9s+UNkmvbFORocPGNF7prYjQl4="
	if err != nil || base64.StdEncoding.EncodeToString(sum(got)) != want {
		t.Errorf("%d bytes, %v", len(got), err)
	}
}

func sum(b []byte) []byte { s := sha256.Sum256(b); return s[:] }

func FuzzReader(f *testing.F) {
	raw, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(sample, "\n", ""))
	f.Add(raw)
	f.Fuzz(func(t *testing.T, b []byte) {
		r, err := NewReader(bytes.NewReader(b))
		if err == nil {
			_, _ = io.Copy(io.Discard, io.LimitReader(r, 1<<24))
		}
	})
}

func BenchmarkReader(b *testing.B) {
	raw, _ := base64.StdEncoding.DecodeString(strings.ReplaceAll(sample, "\n", ""))
	for i := 0; i < b.N; i++ {
		_, _ = unpack(raw)
	}
}
