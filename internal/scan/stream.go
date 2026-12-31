package scan

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
)

// maxStreamLine is how much of one line of a stream is scanned at once. A stream has no size to look
// at first, and one without line ends must not end up in memory whole.
const maxStreamLine = 4 << 20

// ScanStream scans what r yields, such as the output of another command, line by line and without a
// limit on its length. An archive (docker save image | hushhound scan -) is copied to a temporary
// file first, since a zip has its directory at the end. warnings say what was not scanned; err means
// that reading failed, so that the rest is unknown.
func (s *Scanner) ScanStream(r io.Reader, display string) (found []Finding, warnings []error, err error) {
	br := bufio.NewReaderSize(r, 8192)
	head, err := br.Peek(8192)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, nil, err
	}
	if kind := sniff(head); kind != notArchive && !s.NoArchives && (kind == zipArchive || opens(kind, head)) {
		return s.scanSpooled(br, display)
	}
	if packed(head) {
		s.packed.Add(1)
	} else if utf16Order(head) == nil && bytes.IndexByte(head, 0) >= 0 {
		return nil, []error{fmt.Errorf("%s: binary data, not scanned", display)}, nil
	}
	if utf16Order(head) != nil {
		// decoded as a whole, up to MaxFileSize, as a file is
		limited := &io.LimitedReader{R: br, N: s.MaxFileSize}
		found, err = s.ScanReader(display, limited)
		if n, _ := io.ReadFull(br, make([]byte, 1)); n > 0 {
			s.tooLarge.Add(1)
		}
		return found, nil, err
	}
	lines := &lineCutter{br: br}
	found, err = s.ScanReader(display, lines)
	if lines.cut > 0 {
		warnings = append(warnings, fmt.Errorf("%s: %d line(s) longer than %d MB were scanned in pieces; a secret at a cut can be missed", display, lines.cut, maxStreamLine>>20))
	}
	return found, warnings, err
}

// scanSpooled scans an archive that arrives as a stream.
func (s *Scanner) scanSpooled(r io.Reader, display string) ([]Finding, []error, error) {
	tmp, err := os.CreateTemp("", "hushhound-*")
	if err != nil {
		return nil, nil, err
	}
	defer os.Remove(tmp.Name())
	defer tmp.Close()
	n, err := io.Copy(tmp, io.LimitReader(r, MaxArchiveSize+1))
	if err != nil {
		return nil, nil, err
	}
	if n > MaxArchiveSize {
		return nil, nil, fmt.Errorf("%s: archives larger than %d MB are not scanned", display, MaxArchiveSize>>20)
	}
	found, err := s.ScanFile(tmp.Name(), display)
	if unread := (*os.PathError)(nil); errors.As(err, &unread) {
		return found, nil, err
	} else if err != nil {
		return found, []error{err}, nil
	}
	return found, nil, nil
}

// lineCutter passes a stream on and ends lines that go on for longer than maxStreamLine.
type lineCutter struct {
	br    *bufio.Reader
	run   int  // bytes since the last line end
	split bool // the current line was cut already
	cut   int  // lines that were
}

func (l *lineCutter) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if l.run >= maxStreamLine {
		if !l.split {
			l.cut++
		}
		l.run, l.split = 0, true
		p[0] = '\n'
		return 1, nil
	}
	n, err := l.br.Read(p[:min(len(p), maxStreamLine-l.run)])
	if i := bytes.LastIndexByte(p[:n], '\n'); i >= 0 {
		l.run, l.split = n-i-1, false
	} else {
		l.run += n
	}
	return n, err
}
