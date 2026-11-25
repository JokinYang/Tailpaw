package sftpwire

import (
	"bytes"
	"encoding/binary"
	"io"
	"slices"
	"testing"
	"testing/iotest"
)

// TestReadAsTheServerReads reads the way the server does: a request's
// length first, and then the rest of it. Nothing which was read whole may
// be held back behind what is still in the stream, or a request arrives
// with its type at the end of it.
func TestReadAsTheServerReads(t *testing.T) {
	data := bytes.Repeat([]byte{7}, 3000)
	sent := slices.Concat(
		request([]byte{1}, uint32be(3)),
		request([]byte{6}, uint32be(2), stringField("h"), uint64be(0), data),
		request([]byte{fxpOpen}, uint32be(1), stringField("C:/x"), uint32be(0x0a)),
		request([]byte{6}, uint32be(2), stringField("h"), uint64be(3000), data[:5]),
		request([]byte{fxpStat}, uint32be(3), stringField(`D:\y`)),
	)
	want := slices.Concat(
		request([]byte{1}, uint32be(3)),
		request([]byte{6}, uint32be(2), stringField("h"), uint64be(0), data),
		request([]byte{fxpOpen}, uint32be(1), stringField("/C:/x"), uint32be(0x0a)),
		request([]byte{6}, uint32be(2), stringField("h"), uint64be(3000), data[:5]),
		request([]byte{fxpStat}, uint32be(3), stringField(`/D:\y`)),
	)
	for _, underneath := range []func(*bytes.Reader) io.Reader{
		func(r *bytes.Reader) io.Reader { return r },
		func(r *bytes.Reader) io.Reader { return iotest.OneByteReader(r) },
		func(r *bytes.Reader) io.Reader { return iotest.DataErrReader(r) },
	} {
		rr := NewReader(underneath(bytes.NewReader(sent)))
		var got []byte
		for len(got) < len(want) {
			var head [4]byte
			if _, err := io.ReadFull(rr, head[:]); err != nil {
				t.Fatalf("after %d bytes, reading a length: %v", len(got), err)
			}
			body := make([]byte, binary.BigEndian.Uint32(head[:]))
			if _, err := io.ReadFull(rr, body); err != nil {
				t.Fatalf("after %d bytes, reading a request of %d bytes: %v", len(got), len(body), err)
			}
			got = slices.Concat(got, head[:], body)
		}
		if !bytes.Equal(got, want) {
			at := 0
			for at < len(got) && got[at] == want[at] {
				at++
			}
			t.Errorf("the stream is not what was sent past byte %d: got % x…, want % x…", at, got[at:min(at+12, len(got))], want[at:min(at+12, len(want))])
		}
	}
}
