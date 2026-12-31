// Package xz reads .xz files. It supports what the xz tool writes by default: LZMA2 without
// another filter in front of it. The format is described in
// https://tukaani.org/xz/xz-file-format.txt.
package xz

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"hash/crc32"
	"hash/crc64"
	"io"
)

var (
	// ErrHeader means that the data is not an xz file.
	ErrHeader = errors.New("xz: invalid header")
	// ErrUnsupported means that the file is one this package cannot read.
	ErrUnsupported = errors.New("xz: unsupported filter or dictionary size")
	errCorrupt     = errors.New("xz: corrupt data")
)

// maxDict is the largest dictionary accepted: that of xz -9. It bounds the memory used.
const maxDict = 64 << 20

// maxBlocks bounds the list of blocks, which is kept to be compared with the index. xz starts a new
// one every few megabytes at most.
const maxBlocks = 1 << 20

const (
	magic       = "\xfd7zXZ\x00"
	footerMagic = "YZ"
)

// Reader decompresses an xz file, all of its streams.
type Reader struct {
	in      *counter
	check   byte // the kind of checksum after each block
	sum     hash.Hash
	size    uint64 // of the current block, decompressed
	block   blockHeader
	start   int64 // where the current block's data starts
	records []record
	lz      *lzma2 // nil between blocks
	decoder lzma2
	pending []byte
	err     error
}

type record struct{ unpadded, size uint64 }

type blockHeader struct {
	length             int64
	packed, unpacked   uint64
	hasPacked, hasSize bool
}

// NewReader reads the header of the first stream.
func NewReader(r io.Reader) (*Reader, error) {
	x := &Reader{in: &counter{r: bufio.NewReader(r)}}
	var head [12]byte
	if _, err := io.ReadFull(x.in, head[:]); err != nil {
		return nil, unexpected(err)
	}
	return x, x.streamHeader(head[:])
}

func (x *Reader) streamHeader(h []byte) error {
	if string(h[:6]) != magic || binary.LittleEndian.Uint32(h[8:]) != crc32.ChecksumIEEE(h[6:8]) {
		return ErrHeader
	}
	if h[6] != 0 || h[7] > 15 {
		return ErrUnsupported
	}
	x.check = h[7]
	x.records = x.records[:0]
	return nil
}

func (x *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	for len(x.pending) == 0 {
		if x.err != nil {
			return 0, x.err
		}
		x.err = x.next()
	}
	n := copy(p, x.pending)
	x.pending = x.pending[n:]
	return n, nil
}

// next decodes the next chunk of data, or what lies between two blocks.
func (x *Reader) next() error {
	if x.lz == nil {
		return x.nextBlock()
	}
	out, done, err := x.lz.chunk(x.in)
	if err != nil {
		return unexpected(err)
	}
	if !done {
		x.size += uint64(len(out))
		if x.sum != nil {
			_, _ = x.sum.Write(out)
		}
		x.pending = out
		return nil
	}
	return x.endBlock()
}

func (x *Reader) nextBlock() error {
	first, err := x.in.ReadByte()
	if err != nil {
		return unexpected(err)
	}
	if first == 0 {
		return x.index()
	}
	h := make([]byte, (int(first)+1)*4)
	h[0] = first
	if _, err := io.ReadFull(x.in, h[1:]); err != nil {
		return unexpected(err)
	}
	body := h[:len(h)-4]
	if crc32.ChecksumIEEE(body) != binary.LittleEndian.Uint32(h[len(body):]) {
		return errCorrupt
	}
	flags := body[1]
	if flags&0x3c != 0 || flags&3 != 0 { // more than one filter
		return ErrUnsupported
	}
	b := blockHeader{length: int64(len(h)), hasPacked: flags&0x40 != 0, hasSize: flags&0x80 != 0}
	r := bytes.NewReader(body[2:])
	if b.hasPacked {
		if b.packed, err = varint(r); err != nil {
			return errCorrupt
		}
	}
	if b.hasSize {
		if b.unpacked, err = varint(r); err != nil {
			return errCorrupt
		}
	}
	filter, err := varint(r)
	if err != nil {
		return errCorrupt
	}
	if filter != 0x21 { // LZMA2
		return ErrUnsupported
	}
	if n, err := varint(r); err != nil || n != 1 {
		return errCorrupt
	}
	dict, err := r.ReadByte()
	if err != nil || dict > 40 {
		return errCorrupt
	}
	size := uint64(1<<32 - 1)
	if dict < 40 {
		size = uint64(2|dict&1) << (dict/2 + 11)
	}
	if size > maxDict {
		return fmt.Errorf("%w: %d MB", ErrUnsupported, size>>20)
	}
	x.block, x.start, x.size = b, x.in.n, 0
	x.lz = &x.decoder
	x.lz.begin(int(size))
	switch x.check {
	case 1:
		x.sum = crc32.NewIEEE()
	case 4:
		x.sum = crc64.New(crcTable)
	case 10:
		x.sum = sha256.New()
	default:
		x.sum = nil // none, or one this package does not know
	}
	return nil
}

var crcTable = crc64.MakeTable(crc64.ECMA)

// checkSizes is how many bytes each kind of checksum has.
var checkSizes = [16]int{0, 4, 4, 4, 8, 8, 8, 16, 16, 16, 32, 32, 32, 64, 64, 64}

func (x *Reader) endBlock() error {
	packed := uint64(x.in.n - x.start)
	if x.block.hasPacked && x.block.packed != packed || x.block.hasSize && x.block.unpacked != x.size {
		return errCorrupt
	}
	if err := x.zeros(int(-packed & 3)); err != nil {
		return err
	}
	want := make([]byte, checkSizes[x.check])
	if _, err := io.ReadFull(x.in, want); err != nil {
		return unexpected(err)
	}
	if x.sum != nil {
		got := x.sum.Sum(nil)
		if x.check != 10 { // the CRCs are little-endian
			for i, j := 0, len(got)-1; i < j; i, j = i+1, j-1 {
				got[i], got[j] = got[j], got[i]
			}
		}
		if !bytes.Equal(got, want) {
			return errors.New("xz: wrong checksum")
		}
	}
	if len(x.records) == maxBlocks {
		return fmt.Errorf("%w: too many blocks", ErrUnsupported)
	}
	x.records = append(x.records, record{uint64(x.block.length) + packed + uint64(len(want)), x.size})
	x.lz = nil
	return nil
}

// index reads the list of blocks at the end of a stream, which must match the blocks that were
// there, then the footer and the header of the next stream, if there is one.
func (x *Reader) index() error {
	start := x.in.n - 1
	x.in.crc = crc32.NewIEEE()
	_, _ = x.in.crc.Write([]byte{0})
	n, err := varint(x.in)
	if err != nil {
		return unexpected(err)
	}
	if n != uint64(len(x.records)) {
		return errCorrupt
	}
	for _, r := range x.records {
		a, err := varint(x.in)
		if err != nil {
			return unexpected(err)
		}
		b, err := varint(x.in)
		if err != nil {
			return unexpected(err)
		}
		if a != r.unpadded || b != r.size {
			return errCorrupt
		}
	}
	if err := x.zeros(int(-(x.in.n - start) & 3)); err != nil {
		return err
	}
	sum := x.in.crc.Sum32()
	x.in.crc = nil
	var end [16]byte // the checksum of the index, then the footer
	if _, err := io.ReadFull(x.in, end[:]); err != nil {
		return unexpected(err)
	}
	foot := end[4:]
	size := x.in.n - 12 - start
	if binary.LittleEndian.Uint32(end[:]) != sum || string(foot[10:]) != footerMagic ||
		binary.LittleEndian.Uint32(foot) != crc32.ChecksumIEEE(foot[4:10]) || foot[8] != 0 || foot[9] != x.check ||
		(int64(binary.LittleEndian.Uint32(foot[4:]))+1)*4 != size {
		return errCorrupt
	}
	// zeros in groups of four may follow, and further streams
	for {
		var head [12]byte
		if n, err := io.ReadFull(x.in, head[:4]); err == io.EOF {
			return io.EOF
		} else if err != nil {
			_ = n
			return errCorrupt
		}
		if head[0] == 0 {
			if head != [12]byte{} {
				return errCorrupt
			}
			continue
		}
		if _, err := io.ReadFull(x.in, head[4:]); err != nil {
			return unexpected(err)
		}
		if err := x.streamHeader(head[:]); err != nil {
			return errCorrupt
		}
		return nil
	}
}

// zeros reads n bytes of padding.
func (x *Reader) zeros(n int) error {
	for ; n > 0; n-- {
		if b, err := x.in.ReadByte(); err != nil {
			return unexpected(err)
		} else if b != 0 {
			return errCorrupt
		}
	}
	return nil
}

func varint(r io.ByteReader) (uint64, error) {
	var v uint64
	for i := 0; i < 9; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		v |= uint64(b&0x7f) << (7 * i)
		if b < 0x80 {
			if b == 0 && i > 0 {
				return 0, errCorrupt
			}
			return v, nil
		}
	}
	return 0, errCorrupt
}

func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}

// counter counts the bytes read, and adds them to a checksum while there is one.
type counter struct {
	r   *bufio.Reader
	n   int64
	crc hash.Hash32
}

func (c *counter) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	c.n += int64(n)
	if c.crc != nil {
		_, _ = c.crc.Write(p[:n])
	}
	return n, err
}

func (c *counter) ReadByte() (byte, error) {
	b, err := c.r.ReadByte()
	if err == nil {
		c.n++
		if c.crc != nil {
			_, _ = c.crc.Write([]byte{b})
		}
	}
	return b, err
}
