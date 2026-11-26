package protocol

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestErrorTextAndJSON(t *testing.T) {
	e := NewError(CodeTaskNotFound, "task %s not found", "t9")
	if got, want := e.Error(), "rpc error 1001: task t9 not found"; got != want {
		t.Errorf("Error() = %q, want %q", got, want)
	}
	e.Data = map[string]any{"id": "t9"}
	if got, want := mustJSON(t, e), `{"code":1001,"message":"task t9 not found","data":{"id":"t9"}}`; got != want {
		t.Errorf("on the wire = %s, want %s", got, want)
	}
	// Data is left out when there is none.
	if got, want := mustJSON(t, NewError(CodeForbidden, "no")), `{"code":1003,"message":"no"}`; got != want {
		t.Errorf("on the wire = %s, want %s", got, want)
	}
}

type decodeTarget struct {
	ID    string            `json:"id"`
	WaitS float64           `json:"wait_s"`
	Env   map[string]string `json:"env"`
	Stdin bool              `json:"stdin"`
}

func TestDecodeParams(t *testing.T) {
	cases := []struct {
		name  string
		raw   string
		want  decodeTarget
		fails bool
	}{
		{"full", `{"id":"t1","wait_s":2.5,"env":{"A":"1"},"stdin":true}`, decodeTarget{"t1", 2.5, map[string]string{"A": "1"}, true}, false},
		{"empty object", `{}`, decodeTarget{}, false},
		{"unknown fields are ignored", `{"id":"t1","future":{"x":1}}`, decodeTarget{ID: "t1"}, false},
		{"wrong type", `{"id":5}`, decodeTarget{}, true},
		{"wrong type one level down", `{"env":{"A":5}}`, decodeTarget{}, true},
		{"bool for number", `{"wait_s":true}`, decodeTarget{}, true},
		{"string for number", `{"wait_s":"5"}`, decodeTarget{}, true},
		{"number for bool", `{"stdin":1}`, decodeTarget{}, true},
		{"invalid JSON", `{"id":`, decodeTarget{}, true},
		{"array", `[]`, decodeTarget{}, true},
		{"string", `"t1"`, decodeTarget{}, true},
		{"number", `5`, decodeTarget{}, true},
	}
	for _, c := range cases {
		var got decodeTarget
		err := DecodeParams(json.RawMessage(c.raw), &got)
		if c.fails {
			var e *Error
			if !errors.As(err, &e) || e.Code != CodeInvalidParams {
				t.Errorf("%s: DecodeParams(%s) = %v, want *Error with CodeInvalidParams", c.name, c.raw, err)
			}
			continue
		}
		if err != nil {
			t.Errorf("%s: DecodeParams(%s): %v", c.name, c.raw, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s: got %+v, want %+v", c.name, got, c.want)
		}
	}
}

func TestDecodeParamsAbsentIsNullAndLeavesTheTargetAlone(t *testing.T) {
	before := decodeTarget{ID: "kept", WaitS: 3, Env: map[string]string{"K": "V"}, Stdin: true}
	for _, raw := range []json.RawMessage{nil, {}, []byte("null"), []byte(" \t")} {
		got := before
		if err := DecodeParams(raw, &got); err != nil {
			t.Errorf("DecodeParams(%q): %v", raw, err)
		}
		if !reflect.DeepEqual(got, before) {
			t.Errorf("DecodeParams(%q) changed the target: %+v", raw, got)
		}
	}
}

func TestDecodeParamsNeedsAPointer(t *testing.T) {
	raw := json.RawMessage(`{"id":"t1"}`)
	var p *decodeTarget
	for _, v := range []any{nil, decodeTarget{}, p} {
		err := DecodeParams(raw, v)
		var e *Error
		switch {
		case err == nil:
			t.Errorf("DecodeParams into %v succeeded", v)
		case errors.As(err, &e):
			// It is the handler's bug, not the caller's; as an *Error it
			// would be sent to the other end as their fault.
			t.Errorf("DecodeParams into %v = %v, want a plain error", v, err)
		}
	}
}

func TestFrameReader(t *testing.T) {
	type step struct {
		line string
		err  error
	}
	ok := func(line string) step { return step{line: line} }
	cases := []struct {
		name string
		in   string
		max  int
		want []step
	}{
		{"empty stream", "", 16, nil},
		{"one newline", "\n", 16, []step{ok("")}},
		{"lines", "a\nbb\n\nccc", 16, []step{ok("a"), ok("bb"), ok(""), ok("ccc")}},
		{"trailing newline", "a\n", 16, []step{ok("a")}},
		{"CRLF", "a\r\nb\r\n\n", 16, []step{ok("a"), ok("b"), ok("")}},
		{"carriage return kept without a newline", "a\nb\r", 16, []step{ok("a"), ok("b\r")}},
		{"exactly the limit", "abc\n", 3, []step{ok("abc")}},
		{"one over the limit", "abcd\n", 3, []step{{err: errOversized}}},
		{"oversized frame is skipped", "a\n" + strings.Repeat("x", 100) + "\nb\n", 16, []step{ok("a"), {err: errOversized}, ok("b")}},
		{"oversized last frame without newline", "a\n" + strings.Repeat("x", 100), 16, []step{ok("a"), {err: errOversized}}},
		{"oversized frame at the buffer size", strings.Repeat("x", 100) + "\n", 16, []step{{err: errOversized}}},
	}
	for _, c := range cases {
		r := &frameReader{r: bufio.NewReaderSize(strings.NewReader(c.in), 16), max: c.max}
		for i, want := range c.want {
			line, err := r.readLine()
			if !errors.Is(err, want.err) || (err == nil) != (want.err == nil) || string(line) != want.line {
				t.Errorf("%s: step %d = (%q, %v), want (%q, %v)", c.name, i, line, err, want.line, want.err)
			}
		}
		if _, err := r.readLine(); err != io.EOF {
			t.Errorf("%s: after the last frame = %v, want io.EOF", c.name, err)
		}
	}
}

// wireTypes lists every type on the wire with the members its JSON has.
// The names are the contract with the other end; a typo in a tag fails here
// instead of silently on a device.
var wireTypes = []struct {
	typ  reflect.Type
	keys []string
}{
	{reflect.TypeOf(PingRequest{}), nil},
	{reflect.TypeOf(PingResult{}), []string{"server_time", "version", "protocol"}},
	{reflect.TypeOf(DeviceInfoRequest{}), nil},
	{reflect.TypeOf(DeviceInfo{}), []string{
		"name", "id", "host_key", "os", "arch", "version", "user", "home", "hostname",
		"shells", "code_page", "lan", "tunnel", "forwarding", "paired_as", "limits",
	}},
	{reflect.TypeOf(ShellInfo{}), []string{"default", "available"}},
	{reflect.TypeOf(CodePage{}), []string{"oem", "ansi"}},
	{reflect.TypeOf(ForwardingInfo{}), []string{"loopback_only", "note"}},
	{reflect.TypeOf(LANInfo{}), []string{"ips", "ssh_port", "derp_port", "stun_port", "lan_mode"}},
	{reflect.TypeOf(TunnelInfo{}), []string{"wan_addr", "lan_addr", "wan_ready", "lan_ready", "derp_cert", "wan_error"}},
	{reflect.TypeOf(TaskLimits{}), []string{
		"max_running", "default_timeout_s", "max_timeout_s", "ring_bytes", "spill_bytes", "max_inline_bytes",
	}},
	{reflect.TypeOf(DeviceEnrollRequest{}), []string{"name", "public_key"}},
	{reflect.TypeOf(DeviceEnrollResult{}), []string{"name", "host_key", "tunnel"}},
	{reflect.TypeOf(PairOpenRequest{}), []string{"minutes"}},
	{reflect.TypeOf(PairOpenResult{}), []string{"expires_at"}},
	{reflect.TypeOf(TaskStartRequest{}), []string{
		"command", "shell", "dir", "env", "encoding", "stdin", "tty", "cols", "rows",
		"timeout_s", "wait_s", "inline_bytes",
	}},
	{reflect.TypeOf(TaskStartResult{}), []string{"task", "output"}},
	{reflect.TypeOf(InlineOutput{}), []string{"stdout", "stderr"}},
	{reflect.TypeOf(Truncated{}), []string{"data", "truncated", "total"}},
	{reflect.TypeOf(TaskListRequest{}), nil},
	{reflect.TypeOf(TaskListResult{}), []string{"tasks"}},
	{reflect.TypeOf(TaskGetRequest{}), []string{"id", "wait_s"}},
	{reflect.TypeOf(TaskOutputRequest{}), []string{"id", "stream", "offset", "max_bytes", "wait_s"}},
	{reflect.TypeOf(TaskOutputResult{}), []string{"data", "start", "next", "reset", "eof"}},
	{reflect.TypeOf(TaskWriteRequest{}), []string{"id", "data"}},
	{reflect.TypeOf(TaskWriteResult{}), []string{"written"}},
	{reflect.TypeOf(TaskResizeRequest{}), []string{"id", "cols", "rows"}},
	{reflect.TypeOf(TaskKillRequest{}), []string{"id"}},
	{reflect.TypeOf(TaskRemoveRequest{}), []string{"id"}},
	{reflect.TypeOf(TaskCloseInputRequest{}), []string{"id"}},
	{reflect.TypeOf(PtyOpenRequest{}), []string{
		"command", "shell", "dir", "env", "encoding", "cols", "rows", "timeout_s",
	}},
	{reflect.TypeOf(PtyReadRequest{}), []string{"id", "offset", "max_bytes", "wait_s"}},
	{reflect.TypeOf(TaskInfo{}), []string{
		"id", "status", "outcome", "exit_code", "command", "shell", "dir", "started_at", "finished_at",
		"timed_out", "tty", "stdout_bytes", "stderr_bytes", "error",
	}},
}

func TestWireTypesRoundTrip(t *testing.T) {
	for _, w := range wireTypes {
		v := sample(t, w.typ).Interface()
		data, err := json.Marshal(v)
		if err != nil {
			t.Errorf("%s:Marshal: %v", w.typ, err)
			continue
		}
		var object map[string]json.RawMessage
		if err := json.Unmarshal(data, &object); err != nil {
			t.Errorf("%s: not a JSON object: %v", w.typ, err)
			continue
		}
		keys := make([]string, 0, len(object))
		for k := range object {
			keys = append(keys, k)
		}
		slices.Sort(keys)
		want := slices.Clone(w.keys)
		slices.Sort(want)
		if !slices.Equal(keys, want) {
			t.Errorf("%s: JSON members = %v, want %v", w.typ, keys, want)
		}

		into := reflect.New(w.typ).Interface()
		if err := json.Unmarshal(data, into); err != nil {
			t.Errorf("%s:Unmarshal: %v", w.typ, err)
			continue
		}
		if got := reflect.ValueOf(into).Elem().Interface(); !reflect.DeepEqual(got, v) {
			t.Errorf("%s: round trip = %+v, want %+v", w.typ, got, v)
		}
	}
}

// sample builds a value of typ with every field set, so that a round trip
// has to carry all of them.
func sample(t *testing.T, typ reflect.Type) reflect.Value {
	t.Helper()
	if typ == reflect.TypeOf(time.Time{}) {
		return reflect.ValueOf(time.Date(2026, 11, 24, 12, 34, 56, 0, time.UTC))
	}
	switch typ.Kind() {
	case reflect.String:
		return reflect.ValueOf("s")
	case reflect.Bool:
		return reflect.ValueOf(true)
	case reflect.Int, reflect.Int64:
		v := reflect.New(typ).Elem()
		v.SetInt(7)
		return v
	case reflect.Float64:
		v := reflect.New(typ).Elem()
		v.SetFloat(1.5)
		return v
	case reflect.Slice:
		if typ.Elem().Kind() == reflect.Uint8 {
			return reflect.ValueOf([]byte("data"))
		}
		s := reflect.MakeSlice(typ, 1, 1)
		s.Index(0).Set(sample(t, typ.Elem()))
		return s
	case reflect.Map:
		m := reflect.MakeMap(typ)
		m.SetMapIndex(sample(t, typ.Key()), sample(t, typ.Elem()))
		return m
	case reflect.Pointer:
		p := reflect.New(typ.Elem())
		p.Elem().Set(sample(t, typ.Elem()))
		return p
	case reflect.Struct:
		v := reflect.New(typ).Elem()
		for i := range typ.NumField() {
			v.Field(i).Set(sample(t, typ.Field(i).Type))
		}
		return v
	}
	t.Fatalf("sample: unsupported type %s", typ)
	return reflect.Value{}
}

func TestWireTypesDecodeWhatTheOtherEndSends(t *testing.T) {
	var info DeviceInfo
	if err := json.Unmarshal([]byte(`{
		"name": "desk", "id": "nodekey:ab12", "host_key": "SHA256:x", "os": "windows",
		"arch": "amd64", "version": "0.1.0", "user": "u", "home": "C:\\Users\\u", "hostname": "PC",
		"shells": {"default": "powershell", "available": ["pwsh", "cmd"]},
		"code_page": {"oem": 936, "ansi": 936},
		"lan": {"ips": ["10.0.0.5"], "ssh_port": 47474, "derp_port": 47475, "stun_port": 47475, "lan_mode": "both"},
		"tunnel": {"wan_addr": "tcwan", "lan_addr": "tclan", "wan_ready": true, "lan_ready": false, "derp_cert": "ff", "wan_error": "why"},
		"paired_as": "laptop",
		"limits": {"max_running": 4, "default_timeout_s": 3600, "max_timeout_s": 604800, "ring_bytes": 1048576,
			"spill_bytes": 67108864, "max_inline_bytes": 65536}
	}`), &info); err != nil {
		t.Fatalf("DeviceInfo: %v", err)
	}
	want := DeviceInfo{
		Name: "desk", ID: "nodekey:ab12", HostKey: "SHA256:x", OS: "windows", Arch: "amd64", Version: "0.1.0",
		User: "u", Home: `C:\Users\u`, Hostname: "PC",
		Shells:   ShellInfo{Default: "powershell", Available: []string{"pwsh", "cmd"}},
		CodePage: CodePage{OEM: 936, ANSI: 936},
		LAN:      LANInfo{IPs: []string{"10.0.0.5"}, SSHPort: 47474, DERPPort: 47475, STUNPort: 47475, LANMode: LANModeBoth},
		Tunnel:   TunnelInfo{WANAddr: "tcwan", LANAddr: "tclan", WANReady: true, DERPCert: "ff", WANError: "why"},
		PairedAs: "laptop",
		Limits: TaskLimits{
			MaxRunning: 4, DefaultTimeoutS: 3600, MaxTimeoutS: 604800, RingBytes: 1048576, SpillBytes: 67108864,
			MaxInlineBytes: 65536,
		},
	}
	if !reflect.DeepEqual(info, want) {
		t.Errorf("DeviceInfo = %+v\nwant %+v", info, want)
	}

	var task TaskInfo
	if err := json.Unmarshal([]byte(`{
		"id": "t1", "status": "finished", "outcome": "error", "exit_code": 3, "command": "x", "shell": "pwsh",
		"dir": "C:\\", "started_at": "2026-11-24T12:00:00Z", "finished_at": "2026-11-24T12:00:02.5Z",
		"timed_out": false, "tty": false, "stdout_bytes": 5, "stderr_bytes": 0, "error": ""
	}`), &task); err != nil {
		t.Fatalf("TaskInfo: %v", err)
	}
	if task.ExitCode == nil || *task.ExitCode != 3 || !task.FinishedAt.Equal(task.StartedAt.Add(2500*time.Millisecond)) {
		t.Errorf("TaskInfo = %+v", task)
	}

	// A task still running has no finished_at to send, and no exit code.
	running := mustJSON(t, TaskInfo{ID: "t2", Status: StatusRunning})
	if strings.Contains(running, `"finished_at"`) {
		t.Errorf("a running task carries finished_at: %s", running)
	}
	if !strings.Contains(running, `"exit_code":null`) || !strings.Contains(running, `"error":""`) {
		t.Errorf("TaskInfo on the wire = %s", running)
	}

	var out TaskOutputResult
	if err := json.Unmarshal([]byte(`{"data":"aGk=","start":5,"next":7,"reset":true,"eof":false}`), &out); err != nil {
		t.Fatalf("TaskOutputResult: %v", err)
	}
	if string(out.Data) != "hi" || out.Start != 5 || out.Next != 7 || !out.Reset || out.EOF {
		t.Errorf("TaskOutputResult = %+v", out)
	}
	// Raw bytes go out base64, whatever their encoding.
	if got := mustJSON(t, Truncated{Data: []byte("hi\x00\xd6\xd0"), Total: 5}); got != `{"data":"aGkA1tA=","truncated":false,"total":5}` {
		t.Errorf("Truncated on the wire = %s", got)
	}

	// Inline output is left out unless the task finished in time.
	if got := mustJSON(t, TaskStartResult{Task: TaskInfo{ID: "t1"}}); strings.Contains(got, `"output"`) {
		t.Errorf("TaskStartResult without output carries it: %s", got)
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatalf("marshaling %T: %v", v, err)
	}
	var compact bytes.Buffer
	if err := json.Compact(&compact, b); err != nil {
		t.Fatalf("compacting: %v", err)
	}
	return compact.String()
}
