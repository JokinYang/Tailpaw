package tasks

import (
	"os"
	"sync"
)

// stream is one captured output stream.
//
// The last ringMax bytes stay in memory. When a spill file is in use,
// everything is also written through to it, up to fileMax bytes, so that
// older output can still be read back by offset.
type stream struct {
	mu      sync.Mutex
	buf     []byte // the retained window
	start   int64  // absolute offset of buf[0]
	end     int64  // absolute offset just past the last byte written
	ringMax int64

	file    *os.File
	fileEnd int64 // bytes durably in the spill file: it holds [0, fileEnd)
	fileMax int64

	eof    bool
	notify chan struct{} // replaced, and closed, on every change
}

func newStream(path string, ringMax, fileMax int64) *stream {
	s := &stream{ringMax: ringMax, fileMax: fileMax, notify: make(chan struct{})}
	if path != "" && fileMax > 0 {
		// Read-write: the file is written as output arrives and read
		// back when a reader asks for what the ring no longer holds.
		if f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600); err == nil {
			s.file = f
		}
		// Without a file the stream still works; it just forgets what
		// the ring lets go of.
	}
	return s
}

func (s *stream) write(p []byte) {
	if len(p) == 0 {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.buf = append(s.buf, p...)
	s.end += int64(len(p))
	// Trim only once the window is twice its size, so that copying is
	// amortized over as many bytes.
	if int64(len(s.buf)) > 2*s.ringMax {
		s.buf = append([]byte(nil), s.buf[int64(len(s.buf))-s.ringMax:]...)
	}
	s.start = s.end - int64(len(s.buf))
	if s.file != nil && s.fileEnd < s.fileMax {
		n := int64(len(p))
		if n > s.fileMax-s.fileEnd {
			n = s.fileMax - s.fileEnd
		}
		written, _ := s.file.Write(p[:n])
		s.fileEnd += int64(written)
	}
	s.wakeLocked()
}

// read returns what is held from offset on, at most max bytes (all of it
// when max is not positive).
func (s *stream) read(offset int64, max int) Chunk {
	s.mu.Lock()
	defer s.mu.Unlock()
	if offset < 0 {
		offset = 0
	}
	if offset >= s.end {
		return Chunk{Start: s.end, Next: s.end, EOF: s.eof}
	}
	// What is still available: the ring's window, plus everything from
	// the start when a spill file is in use. Between the end of what the
	// file took and the start of the ring there is a gap once the file
	// stopped taking writes.
	reset := false
	if offset < s.start && (s.file == nil || offset >= s.fileEnd) {
		offset, reset = s.start, true
	}
	var data []byte
	fresh := false // whether data is already a copy
	if offset >= s.start {
		data = s.buf[offset-s.start:]
	} else {
		// Below the ring: served from the spill file, up to the ring.
		n := min(s.start, s.fileEnd) - offset
		if max > 0 && int64(max) < n {
			n = int64(max)
		}
		data = make([]byte, n)
		if n > 0 {
			if _, err := s.file.ReadAt(data, offset); err != nil {
				data = data[:0]
			}
		}
		fresh = true
	}
	if max > 0 && len(data) > max {
		data = data[:max]
	}
	if !fresh {
		data = append([]byte(nil), data...) // leave the ring's memory behind
	}
	next := offset + int64(len(data))
	return Chunk{Data: data, Start: offset, Next: next, Reset: reset, EOF: s.eof && next >= s.end}
}

// length is how many bytes the stream has received.
func (s *stream) length() int64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.end
}

// changed returns a channel that is closed at the next write or at the
// end of the stream.
func (s *stream) changed() chan struct{} {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.notify
}

func (s *stream) wakeLocked() {
	close(s.notify)
	s.notify = make(chan struct{})
}

// close marks the stream complete. The spill file stays open, and
// readable, until the task is released.
func (s *stream) close() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.eof = true
	s.wakeLocked()
}

// release closes the spill file, just before the task's files are deleted.
// An open file cannot be deleted on Windows.
func (s *stream) release() {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.file != nil {
		s.file.Close()
		s.file = nil
	}
	s.eof = true
	s.buf = nil
	s.start, s.end = 0, 0 // nothing is held any more
	s.wakeLocked()
}
