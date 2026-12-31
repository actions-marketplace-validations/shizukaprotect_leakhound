package xz

import (
	"encoding/binary"
	"io"
)

// lzma2 decodes the chunks of one block. A chunk holds at most 2 MiB of data, in at most 64 KiB.
type lzma2 struct {
	dict int
	// buf is the data decoded since the last dictionary reset, or the end of it: enough for
	// every distance the dictionary allows
	buf  []byte
	pos  int // bytes since the last dictionary reset
	in   []byte
	rc   rangeDecoder
	st   lzmaState
	need int // what the next chunk has to reset: needDict, needProps, needState or nothing
}

const (
	needNothing = iota
	needState
	needProps
	needDict
)

func (z *lzma2) begin(dict int) {
	z.dict, z.need = dict, needDict
	z.buf, z.pos = z.buf[:0], 0
}

// chunk decodes the next chunk. The result is valid until the next call.
func (z *lzma2) chunk(r *counter) (out []byte, done bool, err error) {
	control, err := r.ReadByte()
	if err != nil {
		return nil, false, err
	}
	if control == 0 {
		return nil, true, nil
	}
	if control == 1 || control >= 0xe0 { // forget what came before
		z.buf, z.pos = z.buf[:0], 0
		if z.need == needDict {
			z.need = needProps
		}
	} else if z.need == needDict {
		return nil, false, errCorrupt
	}
	if len(z.buf) > z.dict+z.dict/2+1<<20 {
		z.buf = z.buf[:copy(z.buf, z.buf[len(z.buf)-z.dict:])]
	}
	start := len(z.buf)
	if control < 0x80 { // not compressed
		if control > 2 {
			return nil, false, errCorrupt
		}
		var h [2]byte
		if _, err := io.ReadFull(r, h[:]); err != nil {
			return nil, false, err
		}
		n := int(binary.BigEndian.Uint16(h[:])) + 1
		z.buf = append(z.buf, make([]byte, n)...)
		if _, err := io.ReadFull(r, z.buf[start:]); err != nil {
			return nil, false, err
		}
		z.pos += n
		return z.buf[start:], false, nil
	}
	var h [4]byte
	if _, err := io.ReadFull(r, h[:]); err != nil {
		return nil, false, err
	}
	size := int(control&0x1f)<<16 + int(binary.BigEndian.Uint16(h[:])) + 1
	packed := int(binary.BigEndian.Uint16(h[2:])) + 1
	switch reset := control >> 5 & 3; {
	case reset >= 2:
		p, err := r.ReadByte()
		if err != nil {
			return nil, false, err
		}
		if p >= 9*5*5 {
			return nil, false, errCorrupt
		}
		lc, lp, pb := int(p%9), int(p/9%5), int(p/45)
		if lc+lp > 4 {
			return nil, false, errCorrupt
		}
		z.st.reset(lc, lp, pb)
	case z.need >= needProps:
		return nil, false, errCorrupt
	case reset == 1:
		z.st.reset(z.st.lc, z.st.lp, z.st.pb)
	case z.need == needState:
		return nil, false, errCorrupt
	}
	z.need = needNothing
	if cap(z.in) < packed {
		z.in = make([]byte, 1<<16)
	}
	z.in = z.in[:packed]
	if _, err := io.ReadFull(r, z.in); err != nil {
		return nil, false, err
	}
	if !z.rc.start(z.in) {
		return nil, false, errCorrupt
	}
	if !z.decode(size) || !z.rc.finished() {
		return nil, false, errCorrupt
	}
	return z.buf[start:], false, nil
}

// rangeDecoder reads bits whose probabilities adapt.
type rangeDecoder struct {
	in        []byte
	at        int
	rng, code uint32
	short     bool
}

func (d *rangeDecoder) start(in []byte) bool {
	if len(in) < 5 || in[0] != 0 {
		return false
	}
	*d = rangeDecoder{in: in, at: 5, rng: 1<<32 - 1, code: binary.BigEndian.Uint32(in[1:])}
	return true
}

func (d *rangeDecoder) finished() bool {
	d.normalize()
	return d.code == 0 && d.at == len(d.in) && !d.short
}

func (d *rangeDecoder) normalize() {
	if d.rng < 1<<24 {
		d.rng <<= 8
		var b byte
		if d.at < len(d.in) {
			b = d.in[d.at]
			d.at++
		} else {
			d.short = true
		}
		d.code = d.code<<8 | uint32(b)
	}
}

type prob = uint16

const probInit = 1 << 10

func (d *rangeDecoder) bit(p *prob) int {
	d.normalize()
	bound := d.rng >> 11 * uint32(*p)
	if d.code < bound {
		d.rng = bound
		*p += (1<<11 - *p) >> 5
		return 0
	}
	d.rng -= bound
	d.code -= bound
	*p -= *p >> 5
	return 1
}

func (d *rangeDecoder) direct(n int) int {
	v := 0
	for ; n > 0; n-- {
		d.normalize()
		d.rng >>= 1
		b := 0
		if d.code >= d.rng {
			d.code -= d.rng
			b = 1
		}
		v = v<<1 | b
	}
	return v
}

// tree reads n bits, the highest first.
func (d *rangeDecoder) tree(p []prob, n int) int {
	m := 1
	for i := 0; i < n; i++ {
		m = m<<1 | d.bit(&p[m])
	}
	return m - 1<<n
}

// reverse reads n bits, the lowest first.
func (d *rangeDecoder) reverse(p []prob, n int) int {
	m, v := 1, 0
	for i := 0; i < n; i++ {
		b := d.bit(&p[m])
		m = m<<1 | b
		v |= b << i
	}
	return v
}

type lengthDecoder struct {
	choice, choice2 prob
	low, mid        [16][8]prob
	high            [256]prob
}

func (l *lengthDecoder) read(d *rangeDecoder, posState int) int {
	if d.bit(&l.choice) == 0 {
		return d.tree(l.low[posState][:], 3)
	}
	if d.bit(&l.choice2) == 0 {
		return 8 + d.tree(l.mid[posState][:], 3)
	}
	return 16 + d.tree(l.high[:], 8)
}

func (l *lengthDecoder) reset() {
	l.choice, l.choice2 = probInit, probInit
	for i := range l.low {
		fill(l.low[i][:])
		fill(l.mid[i][:])
	}
	fill(l.high[:])
}

func fill(p []prob) {
	for i := range p {
		p[i] = probInit
	}
}

type lzmaState struct {
	lc, lp, pb int
	state      int
	rep        [4]int // the last four distances, less one
	isMatch    [12][16]prob
	isRep      [12]prob
	isRepG0    [12]prob
	isRepG1    [12]prob
	isRepG2    [12]prob
	isRep0Long [12][16]prob
	posSlot    [4][64]prob
	posSpecial [14][64]prob // for slots 4 to 13, by slot
	align      [16]prob
	length     lengthDecoder
	repLength  lengthDecoder
	literal    [0x300 << 4]prob
}

func (s *lzmaState) reset(lc, lp, pb int) {
	s.lc, s.lp, s.pb = lc, lp, pb
	s.state, s.rep = 0, [4]int{}
	for i := range s.isMatch {
		fill(s.isMatch[i][:])
		fill(s.isRep0Long[i][:])
	}
	for _, p := range [][]prob{s.isRep[:], s.isRepG0[:], s.isRepG1[:], s.isRepG2[:], s.align[:], s.literal[:]} {
		fill(p)
	}
	for i := range s.posSlot {
		fill(s.posSlot[i][:])
	}
	for i := range s.posSpecial {
		fill(s.posSpecial[i][:])
	}
	s.length.reset()
	s.repLength.reset()
}

// decode appends n bytes to z.buf.
func (z *lzma2) decode(n int) bool {
	s, d := &z.st, &z.rc
	end := len(z.buf) + n
	for len(z.buf) < end {
		if d.short {
			return false
		}
		posState := z.pos & (1<<s.pb - 1)
		if d.bit(&s.isMatch[s.state][posState]) == 0 {
			z.literal()
			continue
		}
		var length int
		if d.bit(&s.isRep[s.state]) == 0 {
			s.rep[3], s.rep[2], s.rep[1] = s.rep[2], s.rep[1], s.rep[0]
			length = s.length.read(d, posState)
			s.rep[0] = z.distance(length)
			if s.state < 7 {
				s.state = 7
			} else {
				s.state = 10
			}
		} else {
			if d.bit(&s.isRepG0[s.state]) == 0 {
				if d.bit(&s.isRep0Long[s.state][posState]) == 0 {
					if s.state < 7 {
						s.state = 9
					} else {
						s.state = 11
					}
					if !z.copy(1, end) {
						return false
					}
					continue
				}
			} else {
				var dist int
				if d.bit(&s.isRepG1[s.state]) == 0 {
					dist = s.rep[1]
				} else {
					if d.bit(&s.isRepG2[s.state]) == 0 {
						dist = s.rep[2]
					} else {
						dist = s.rep[3]
						s.rep[3] = s.rep[2]
					}
					s.rep[2] = s.rep[1]
				}
				s.rep[1] = s.rep[0]
				s.rep[0] = dist
			}
			length = s.repLength.read(d, posState)
			if s.state < 7 {
				s.state = 8
			} else {
				s.state = 11
			}
		}
		if !z.copy(length+2, end) {
			return false
		}
	}
	return true
}

func (z *lzma2) literal() {
	s, d := &z.st, &z.rc
	prev := 0
	if len(z.buf) > 0 {
		prev = int(z.buf[len(z.buf)-1])
	}
	ctx := (z.pos&(1<<s.lp-1))<<s.lc | prev>>(8-s.lc)
	p := s.literal[0x300*ctx : 0x300*(ctx+1)]
	sym := 1
	if s.state >= 7 { // after a match, the byte that would have followed it is a hint
		match := 0
		if at := len(z.buf) - s.rep[0] - 1; at >= 0 {
			match = int(z.buf[at])
		}
		for sym < 0x100 {
			hint := match >> 7 & 1
			match <<= 1
			b := d.bit(&p[(1+hint)<<8+sym])
			sym = sym<<1 | b
			if b != hint {
				break
			}
		}
	}
	for sym < 0x100 {
		sym = sym<<1 | d.bit(&p[sym])
	}
	z.buf = append(z.buf, byte(sym))
	z.pos++
	switch {
	case s.state < 4:
		s.state = 0
	case s.state < 10:
		s.state -= 3
	default:
		s.state -= 6
	}
}

func (z *lzma2) distance(length int) int {
	s, d := &z.st, &z.rc
	slot := d.tree(s.posSlot[min(length, 3)][:], 6)
	if slot < 4 {
		return slot
	}
	bits := slot>>1 - 1
	dist := (2 | slot&1) << bits
	if slot < 14 {
		return dist + d.reverse(s.posSpecial[slot][:], bits)
	}
	return dist + d.direct(bits-4)<<4 + d.reverse(s.align[:], 4)
}

// copy repeats n bytes from the last distance back.
func (z *lzma2) copy(n, end int) bool {
	back := z.st.rep[0] + 1
	if back <= 0 || back > len(z.buf) || back > z.dict || n > end-len(z.buf) {
		return false
	}
	z.pos += n
	for n > 0 { // a run may repeat what it has just written
		k := min(n, back)
		at := len(z.buf) - back
		z.buf = append(z.buf, z.buf[at:at+k]...)
		n -= k
	}
	return true
}
