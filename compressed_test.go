package main

import (
	"bytes"
	"encoding/binary"
	"hash/crc32"
	"os/exec"
	"strings"
	"testing"
)

// zstdOf stores content in a zstd frame without compressing it.
func zstdOf(content string) string {
	b := []byte("\x28\xb5\x2f\xfd\x00\x58") // no size, no checksum, a window of 2 MB
	for {
		n := min(len(content), 100_000)
		last := 0
		if n == len(content) {
			last = 1
		}
		h := n<<3 | last
		b = append(b, byte(h), byte(h>>8), byte(h>>16))
		b = append(b, content[:n]...)
		if content = content[n:]; last == 1 {
			return string(b)
		}
	}
}

// xzOf stores content in an xz file without compressing it.
func xzOf(content string) string {
	crc := func(b []byte) []byte { return binary.LittleEndian.AppendUint32(nil, crc32.ChecksumIEEE(b)) }
	varint := func(n int) []byte { return binary.AppendUvarint(nil, uint64(n)) }
	pad := func(b []byte) []byte { return append(b, make([]byte, -len(b)&3)...) }
	flags := []byte{0, 1}
	head := []byte{2, 0, 0x21, 1, 22, 0, 0, 0}
	var data []byte
	for i, rest := 0, []byte(content); len(rest) > 0; i++ {
		n := min(len(rest), 1<<16)
		data = append(data, byte(min(i, 1)+1), byte((n-1)>>8), byte(n-1))
		data, rest = append(data, rest[:n]...), rest[n:]
	}
	data = append(data, 0)
	index := pad(append(append([]byte{0, 1}, varint(len(head)+4+len(data)+4)...), varint(len(content))...))
	index = append(index, crc(index)...)
	foot := append(binary.LittleEndian.AppendUint32(nil, uint32(len(index)/4-1)), flags...)
	return string(bytes.Join([][]byte{[]byte("\xfd7zXZ\x00"), flags, crc(flags), head, crc(head), pad(data), crc([]byte(content)), index, crc(foot), foot, []byte("YZ")}, nil))
}

func bzip2Of(t *testing.T, content string) string {
	t.Helper()
	bin, err := exec.LookPath("bzip2")
	if err != nil {
		t.Skip("bzip2 is not installed")
	}
	cmd := exec.Command(bin, "-c")
	cmd.Stdin = strings.NewReader(content)
	out, err := cmd.Output()
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

func TestCompressedFilesAreOpened(t *testing.T) {
	long := strings.Repeat("a line of a log\n", 20_000)
	for kind, pack := range map[string]func(string) string{
		"xz": xzOf, "zst": zstdOf, "bz2": func(s string) string { return bzip2Of(t, s) },
	} {
		t.Run(kind, func(t *testing.T) {
			for name, c := range map[string]struct{ content, place string }{
				"one file":  {pack(tokenLine(600)), "f.py." + kind + "!f.py:1:6"},
				"long file": {pack(long + tokenLine(601)), "f.py." + kind + "!f.py:20001:6"},
				"tar":       {pack(tarOf(t, long+tokenLine(602))), "f.py." + kind + "!a.py:20001:6"},
				"in a tar":  {tarOf(t, pack(tokenLine(603))), "!a.py:1:6"},
				"in a gzip": {gzipOf(pack(tokenLine(604))), ":1:6"},
			} {
				dir := t.TempDir()
				put(t, c.content, dir, "f.py."+kind)
				if code, out, errs := runCLI("scan", dir); code != exitFindings || errs != "" || !strings.Contains(out, c.place) {
					t.Errorf("%s: exit %d\n%s%s", name, code, out, errs)
				}
				if code, _, _ := runCLI("scan", "--no-archives", dir); name == "tar" && kind == "bz2" && code != exitClean {
					t.Errorf("%s: --no-archives opened it", name)
				}
			}
			whole := pack(long + tokenLine(605))
			dir := t.TempDir()
			put(t, whole[:len(whole)/2], dir, "cut."+kind)
			if _, _, errs := runCLI("scan", dir); !strings.Contains(errs, "warning: cut."+kind) {
				t.Errorf("a cut file is not mentioned: %q", errs)
			}
		})
	}
}
