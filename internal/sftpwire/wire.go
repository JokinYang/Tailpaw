// Package sftpwire stands between an SFTP client and the SFTP server of
// github.com/pkg/sftp, and changes one thing about what the client asks.
//
// On Windows that server takes a path which starts with a slash as
// absolute and anything else as relative to its working directory: it
// decides the Unix way. "C:/x" does not start with a slash, so it is
// joined onto the working directory, and what reaches the file system is
// "C:\Users\x\C:\x", which is not a path at all. Tailpaw's own client
// writes "/C:/x" for that reason, and OpenSSH's sftp on Windows does the
// same before sending. But scp from OpenSSH 9 on speaks SFTP and sends
// the path it was given as it was written, and so does any other SFTP
// client handed "C:/x": against them `scp file host:C:/x` failed with
// "dest open: Failure", and nothing said why.
//
// So a request on its way in which names a path starting with a drive,
// "C:/x" or "C:\x", goes on as "/C:/x". Nothing else is touched: the
// other requests, every reply, and everything after a path in a request
// are passed on byte for byte.
//
// This reaches no file that was out of reach before. "/C:/x" was always
// accepted; "C:/x" named a path that does not exist.
package sftpwire

import (
	"encoding/binary"
	"io"
	"slices"
)

// The SFTP version 3 request types which name a path.
const (
	fxpOpen     = 3
	fxpLstat    = 7
	fxpSetstat  = 9
	fxpOpendir  = 11
	fxpRemove   = 13
	fxpMkdir    = 14
	fxpRmdir    = 15
	fxpRealpath = 16
	fxpStat     = 17
	fxpRename   = 18
	fxpReadlink = 19
	fxpSymlink  = 20
	fxpExtended = 200
)

// shape says where the paths of a request are: after the request's id
// come skip strings which are not paths, then paths of them.
type shape struct{ skip, paths int }

var shapes = map[byte]shape{
	fxpOpen:     {0, 1}, // filename
	fxpLstat:    {0, 1},
	fxpSetstat:  {0, 1},
	fxpOpendir:  {0, 1},
	fxpRemove:   {0, 1}, // filename
	fxpMkdir:    {0, 1},
	fxpRmdir:    {0, 1},
	fxpRealpath: {0, 1},
	fxpStat:     {0, 1},
	fxpRename:   {0, 2}, // oldpath, newpath
	fxpReadlink: {0, 1},
	fxpSymlink:  {0, 2}, // targetpath, linkpath
}

// The extended requests of OpenSSH which name a path. The first string
// of an extended request is its name, which is not one.
var extendedShapes = map[string]shape{
	"posix-rename@openssh.com": {1, 2},
	"hardlink@openssh.com":     {1, 2},
	"statvfs@openssh.com":      {1, 1},
}

// hasDrive reports whether p starts with a drive: a letter and a colon
// followed by the end, a slash or a backslash. "C:x" is not one; Windows
// takes it for a path relative to the current directory of that drive.
// No file can be named that way on Windows, so there is nothing else
// such a path could have meant.
func hasDrive(p []byte) bool {
	if len(p) < 2 || p[1] != ':' || !isLetter(p[0]) {
		return false
	}
	return len(p) == 2 || p[2] == '/' || p[2] == '\\'
}

func isLetter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// rewrite gives every path of the request body which starts with a drive
// a slash in front. A request it does not know, or whose shape does not
// add up, is returned as it is: nothing here may corrupt the stream.
func rewrite(body []byte) []byte {
	if len(body) == 0 {
		return body
	}
	s, known := shapes[body[0]]
	if !known && body[0] == fxpExtended {
		c := newCursor(body)
		c.uint32() // the id
		if _, _, name := c.string(); name != nil {
			s, known = extendedShapes[string(name)]
		}
	}
	if !known {
		return body
	}

	c := newCursor(body)
	c.uint32() // the id
	for range s.skip {
		c.string()
	}
	var edits []edit
	for range s.paths {
		start, end, p := c.string()
		if p == nil {
			return body // truncated or malformed
		}
		if hasDrive(p) {
			edits = append(edits, edit{start: start, end: end, text: append([]byte("/"), p...)})
		}
	}
	for i := len(edits) - 1; i >= 0; i-- { // back to front keeps the offsets good
		e := edits[i]
		var size [4]byte
		binary.BigEndian.PutUint32(size[:], uint32(len(e.text)))
		body = slices.Concat(body[:e.start], size[:], e.text, body[e.end:])
	}
	return body
}

// edit replaces body[start:end], a string with its length in front, with
// text.
type edit struct {
	start, end int
	text       []byte
}

// cursor walks the fields of a request body, which starts with the type.
// Once a field does not fit, it reports nothing but failure.
type cursor struct {
	b  []byte
	at int
	ok bool
}

func newCursor(body []byte) cursor {
	return cursor{b: body, at: 1, ok: true}
}

func (c *cursor) take(n int) bool {
	if !c.ok || n < 0 || len(c.b)-c.at < n {
		c.ok = false
		return false
	}
	return true
}

func (c *cursor) uint32() {
	if c.take(4) {
		c.at += 4
	}
}

// string returns the bytes of the string field at the cursor and where it
// lies in the body, length included, or nil when there is none.
func (c *cursor) string() (start, end int, s []byte) {
	if !c.take(4) {
		return 0, 0, nil
	}
	n := int(binary.BigEndian.Uint32(c.b[c.at:]))
	c.at += 4
	if !c.take(n) {
		return 0, 0, nil
	}
	start, end = c.at-4, c.at+n // the field, its length in front
	c.at += n
	return start, end, c.b[end-n : end]
}

// maxBuffered bounds the request which is read whole to be looked at. A
// request which names a path is a few dozen bytes; the large ones carry
// file data and name no path, and go through without being read into one.
const maxBuffered = 64 << 10

// Reader reads SFTP requests from an SFTP client and hands them on with
// their paths rewritten. It is the client's side of the server's stream.
type Reader struct {
	r io.Reader
	// pending is what is ready to be handed out.
	pending []byte
	// rest is how much of a request passed on unread is still to come.
	rest int64
}

// NewReader wraps r.
func NewReader(r io.Reader) *Reader {
	return &Reader{r: r}
}

func (rr *Reader) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	// What was read whole goes out before anything still in the stream:
	// it is the start of a request, and the stream holds the rest of it.
	if n := copy(p, rr.pending); n > 0 {
		rr.pending = rr.pending[n:]
		return n, nil
	}
	if rr.rest > 0 {
		if int64(len(p)) > rr.rest {
			p = p[:rr.rest]
		}
		n, err := rr.r.Read(p)
		rr.rest -= int64(n)
		return n, err
	}

	var head [4]byte
	if _, err := io.ReadFull(rr.r, head[:]); err != nil {
		return 0, err // io.EOF between requests is the client going away
	}
	size := uint64(binary.BigEndian.Uint32(head[:]))
	if size == 0 {
		// Not a request at all; the server says so. Nothing was read past
		// its length.
		rr.pending = append(rr.pending[:0], head[:]...)
		n := copy(p, rr.pending)
		rr.pending = rr.pending[n:]
		return n, nil
	}
	var first [1]byte
	if _, err := io.ReadFull(rr.r, first[:]); err != nil {
		return 0, unexpected(err) // a request began; this is not its end
	}
	// A request which may name a path is read whole and looked at, when
	// it is small enough to be one; anything else goes through unread.
	_, namesPaths := shapes[first[0]]
	if (namesPaths || first[0] == fxpExtended) && size <= maxBuffered {
		body := make([]byte, size)
		body[0] = first[0]
		if _, err := io.ReadFull(rr.r, body[1:]); err != nil {
			return 0, unexpected(err)
		}
		body = rewrite(body)
		rr.pending = make([]byte, 4+len(body))
		binary.BigEndian.PutUint32(rr.pending, uint32(len(body)))
		copy(rr.pending[4:], body)
	} else {
		rr.pending = append(rr.pending[:0], head[:]...)
		rr.pending = append(rr.pending, first[0])
		rr.rest = int64(size) - 1
	}
	n := copy(p, rr.pending)
	rr.pending = rr.pending[n:]
	return n, nil
}

// unexpected turns the clean end of a stream into the error it is once
// the start of a request was read from it.
func unexpected(err error) error {
	if err == io.EOF {
		return io.ErrUnexpectedEOF
	}
	return err
}
