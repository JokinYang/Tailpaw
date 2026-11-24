package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"testing"
)

// FuzzDecodeRequest gives the frame decoder arbitrary lines. Nothing may
// panic, an accepted frame must be exactly what our own encoding of it
// decodes to again, and the frame must not depend on the buffer it was
// read from: the read loop hands out its buffer and overwrites it with the
// next frame.
func FuzzDecodeRequest(f *testing.F) {
	for _, seed := range []string{
		`{"jsonrpc":"2.0","id":1,"method":"task.start","params":{"command":"echo hi","wait_s":1}}`,
		`{"jsonrpc":"2.0","id":2,"method":"ping"}`,
		`{"jsonrpc":"2.0","method":"ping"}`,
		`{"jsonrpc":"2.0","id":1,"result":{"a":[1,2,null],"b":false}}`,
		`{"jsonrpc":"2.0","id":1,"result":null}`,
		`{"jsonrpc":"2.0","id":1,"error":{"code":1001,"message":"gone","data":{"id":"t9"}}}`,
		`{"jsonrpc":"1.0","id":1,"method":"ping"}`,
		`{"jsonrpc":"2.0","id":"a","method":"x"}`,
		`{"jsonrpc":"2.0","id":1,"method":5,"params":[]}`,
		`{"jsonrpc":"2.0","id":1,"result":1,"error":{"code":1,"message":"m"}}`,
		`[1,2]`,
		`null`,
		`{"jsonrpc":"2.0","id":7,`,
		`not json`,
		`{"jsonrpc":"2.0"}`,
		``,
	} {
		f.Add([]byte(seed))
	}
	f.Fuzz(func(t *testing.T, line []byte) {
		saved := append([]byte(nil), line...)
		buf := append([]byte(nil), line...)
		first, bad := decodeFrame(buf)
		for i := range buf {
			buf[i] = 0
		}
		if again, _ := decodeFrame(saved); !sameFrame(first, again) {
			t.Fatalf("the frame depends on its buffer:\n%+v\n%+v", first, again)
		}

		if bad != nil {
			if bad.Code != CodeParseError && bad.Code != CodeInvalidRequest {
				t.Fatalf("an invalid frame would be answered with code %d", bad.Code)
			}
			return
		}
		if (first.method != "") == first.resp {
			t.Fatalf("the frame is both or neither a request and a response: %+v", first)
		}

		var out []byte
		switch {
		case first.method != "" && first.hasID:
			out = mustEncode(t, &wireOut{ID: &first.id, Method: first.method, Params: first.params})
		case first.method != "":
			// A notification has no id member, which wireOut cannot spell
			// because this package never sends one.
			out = mustMarshal(t, notification{JSONRPC: jsonrpcVersion, Method: first.method, Params: first.params})
		default:
			out = mustEncode(t, &wireOut{ID: &first.id, Result: first.result, Error: first.rpcErr})
		}
		second, bad := decodeFrame(out)
		if bad != nil {
			t.Fatalf("our own encoding is not accepted back: %v\n%s", bad, out)
		}
		if !sameFrame(first, second) {
			t.Fatalf("the frame changed through our encoding:\n%+v\n%+v\n%s", first, second, out)
		}
	})
}

// notification is a request without an id.
type notification struct {
	JSONRPC string          `json:"jsonrpc"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

func mustMarshal(t *testing.T, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("encoding %+v: %v", v, err)
	}
	return b
}

func mustEncode(t *testing.T, out *wireOut) []byte {
	t.Helper()
	line, err := encodeFrame(out)
	if err != nil {
		t.Fatalf("encoding %+v: %v", out, err)
	}
	return line
}

func sameFrame(a, b frame) bool {
	if a.hasID != b.hasID || a.id != b.id || a.method != b.method || a.resp != b.resp {
		return false
	}
	if (a.rpcErr == nil) != (b.rpcErr == nil) || !reflect.DeepEqual(a.rpcErr, b.rpcErr) {
		return false
	}
	return sameJSON(a.params, b.params) && sameJSON(a.result, b.result)
}

// sameJSON compares two JSON values as this package relays them: their
// whitespace does not matter, anything else does. No bytes is a missing
// member.
func sameJSON(a, b json.RawMessage) bool {
	if len(a) == 0 || len(b) == 0 {
		return len(a) == 0 && len(b) == 0
	}
	var ca, cb bytes.Buffer
	if json.Compact(&ca, a) != nil || json.Compact(&cb, b) != nil {
		return false
	}
	return bytes.Equal(ca.Bytes(), cb.Bytes())
}

// FuzzReadFrame gives the frame reader arbitrary streams and limits. The
// frames must come back as the newline-separated pieces of the input, each
// no longer than the limit, with an oversized one reported and the rest of
// it skipped; then the reader must report io.EOF and nothing else.
func FuzzReadFrame(f *testing.F) {
	f.Add([]byte("a\nbb\n\nccc"), uint16(4))
	f.Add([]byte(strings.Repeat("x", 100)+"\nok\n"), uint16(16))
	f.Add([]byte("no newline"), uint16(4))
	f.Add([]byte("a\r\nb\r"), uint16(8))
	f.Add([]byte("\n\n\n"), uint16(0))
	f.Fuzz(func(t *testing.T, data []byte, max uint16) {
		r := &frameReader{r: bufio.NewReaderSize(bytes.NewReader(data), 16), max: int(max)}

		text := string(data)
		pieces := strings.Split(text, "\n")
		switch {
		case text == "":
			pieces = nil
		case strings.HasSuffix(text, "\n"):
			pieces = pieces[:len(pieces)-1]
		}
		for i, piece := range pieces {
			if i < len(pieces)-1 || strings.HasSuffix(text, "\n") {
				piece = strings.TrimSuffix(piece, "\r") // a frame ended by CRLF
			}
			line, err := r.readLine()
			switch {
			case len(piece) > int(max):
				if !errors.Is(err, errOversized) {
					t.Fatalf("piece %d = (%q, %v), want errOversized", i, line, err)
				}
			case err != nil || string(line) != piece:
				t.Fatalf("piece %d = (%q, %v), want %q", i, line, err, piece)
			}
		}
		if _, err := r.readLine(); err != io.EOF {
			t.Fatalf("after the last piece = %v, want io.EOF", err)
		}
	})
}
