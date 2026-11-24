package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
)

// defaultMaxFrameBytes caps one frame, the newline excluded. It is far
// above any request and leaves room for a page of base64 output.
const defaultMaxFrameBytes = 1 << 20

// frameBufBytes is the frameReader's buffer. It is larger than bufio's
// default because every read on an SSH channel is a lock and a copy, and a
// page of output is tens of kilobytes.
const frameBufBytes = 64 << 10

// errOversized marks a frame longer than the limit.
var errOversized = errors.New("protocol: frame longer than the limit")

// frameReader splits a stream into frames at newlines. JSON escapes the
// newlines inside strings, so a raw one can only be the delimiter.
type frameReader struct {
	r   *bufio.Reader
	max int
}

// readLine returns the next frame without its newline. A last frame
// without a newline counts too, and a carriage return in front of the
// newline is dropped, so a peer that ends lines with CRLF works. The frame
// may be the reader's own buffer, good only until the next call.
//
// A frame longer than max bytes is reported as errOversized: none of it is
// returned, and the rest of it is skipped up to its newline, so the frames
// after it are read normally.
func (r *frameReader) readLine() ([]byte, error) {
	var line []byte
	for {
		frag, err := r.r.ReadSlice('\n')
		switch err {
		case nil, io.EOF:
			// io.EOF comes with whatever was read before it, if anything.
			if len(line) == 0 {
				if err != nil && len(frag) == 0 {
					return nil, io.EOF
				}
				line = trimEOL(frag)
			} else {
				line = trimEOL(append(line, frag...))
			}
			if len(line) > r.max {
				return nil, errOversized
			}
			return line, nil
		case bufio.ErrBufferFull:
			line = append(line, frag...)
		default:
			return nil, err
		}
		if len(line) > r.max {
			return nil, r.skipLine()
		}
	}
}

// skipLine discards what is left of an oversized frame, up to and including
// its newline.
func (r *frameReader) skipLine() error {
	for {
		_, err := r.r.ReadSlice('\n')
		switch err {
		case nil, io.EOF:
			return errOversized
		case bufio.ErrBufferFull:
		default:
			return err
		}
	}
}

// trimEOL drops the newline a complete frame ends with, and the carriage
// return a CRLF peer puts in front of it. A frame without a newline is
// returned as it is.
func trimEOL(line []byte) []byte {
	if len(line) > 0 && line[len(line)-1] == '\n' {
		line = line[:len(line)-1]
		if len(line) > 0 && line[len(line)-1] == '\r' {
			line = line[:len(line)-1]
		}
	}
	return line
}

// wireOut is a message as this package sends it: a request, or a response
// with either a result or an error. Encode it with encodeFrame, which adds
// the version.
type wireOut struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      *int64          `json:"id"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *Error          `json:"error,omitempty"`
}

// jsonrpcVersion is the one version both ends of the wire speak.
const jsonrpcVersion = "2.0"

// encodeFrame serializes out as one line, newline included, and stamps it
// with the version, so that no sender can leave it out.
func encodeFrame(out *wireOut) ([]byte, error) {
	out.JSONRPC = jsonrpcVersion
	var buf bytes.Buffer
	if err := json.NewEncoder(&buf).Encode(out); err != nil {
		return nil, fmt.Errorf("protocol: encoding a frame: %w", err)
	}
	return buf.Bytes(), nil
}

// wireIn takes every member of an incoming message raw, so that a message
// with a malformed member can still be answered with the id beside it.
type wireIn struct {
	JSONRPC json.RawMessage `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Method  json.RawMessage `json:"method"`
	Params  json.RawMessage `json:"params"`
	Result  json.RawMessage `json:"result"`
	Error   json.RawMessage `json:"error"`
}

// frame is a decoded incoming message. Method is non-empty for a request
// or a notification, otherwise Resp is set for a response.
type frame struct {
	id     int64 // meaningful only when hasID
	hasID  bool
	method string
	params json.RawMessage
	resp   bool
	result json.RawMessage // nil for an error response
	rpcErr *Error          // the error of an error response
}

// decodeFrame parses one incoming message and checks it against the
// protocol. An invalid one comes back with the error to answer it with,
// and its id when there was a well-formed one. A response that turns out
// invalid is not answered but matched to its call with that error.
func decodeFrame(line []byte) (frame, *Error) {
	var fr frame
	invalid := func(format string, args ...any) (frame, *Error) {
		return fr, NewError(CodeInvalidRequest, "invalid request: "+format, args...)
	}

	text := bytes.TrimSpace(line)
	if len(text) == 0 || text[0] != '{' {
		return fr, NewError(CodeParseError, "parse error: not a JSON object")
	}
	var w wireIn
	if err := json.Unmarshal(text, &w); err != nil {
		return fr, NewError(CodeParseError, "parse error: %v", err)
	}
	// What looks like a response is never answered, only matched to its
	// call, whatever else is wrong with it.
	fr.resp = !isSet(w.Method) && (len(w.Result) > 0 || isSet(w.Error))
	// Only an integer can be answered: a null one is no better than a
	// malformed one, and neither says whether an answer was expected.
	if len(w.ID) > 0 {
		if isNull(w.ID) || json.Unmarshal(w.ID, &fr.id) != nil {
			return fr, NewError(CodeInvalidRequest, "invalid request: id must be an integer")
		}
		fr.hasID = true
	}
	if !bytes.Equal(w.JSONRPC, []byte(`"2.0"`)) {
		return invalid(`jsonrpc must be "2.0"`)
	}
	switch {
	case isSet(w.Method):
		if err := json.Unmarshal(w.Method, &fr.method); err != nil || fr.method == "" {
			return invalid("method must be a non-empty string")
		}
		if isSet(w.Result) || isSet(w.Error) {
			return invalid("a request carries neither result nor error")
		}
		if isSet(w.Params) {
			fr.params = w.Params
		}
	case fr.resp:
		if len(w.Result) > 0 && isSet(w.Error) {
			return invalid("a response carries either result or error")
		}
		if !fr.hasID {
			return invalid("a response needs an integer id")
		}
		if isSet(w.Error) {
			var e Error
			if err := json.Unmarshal(w.Error, &e); err != nil {
				return invalid("error is malformed: %v", err)
			}
			fr.rpcErr = &e
		} else {
			fr.result = w.Result
		}
	default:
		return invalid("neither a request nor a response")
	}
	return fr, nil
}

// isNull and isSet tell a JSON null from an absent member, which
// json.RawMessage leaves nil.
func isNull(raw json.RawMessage) bool { return bytes.Equal(raw, []byte("null")) }

func isSet(raw json.RawMessage) bool { return len(raw) > 0 && !isNull(raw) }
