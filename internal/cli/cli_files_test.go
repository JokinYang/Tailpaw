package cli

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"tailpaw/internal/client"
	"tailpaw/internal/testutil"
)

// deviceHome is the device user's home directory, as the device writes it.
func (h *harness) deviceHome(t *testing.T) string {
	t.Helper()
	r := h.run(forCmd(`echo %USERPROFILE%`, `echo "$HOME"`).exec()...)
	if home := strings.TrimSpace(r.out); r.exit == 0 && home != "" {
		return home
	}
	t.Fatalf("the device's home directory: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	return ""
}

// TestFilesThroughTheCommands moves files both ways with the paths a
// person writes on the device: a Windows path with backslashes and a
// space in it on Windows.
func TestFilesThroughTheCommands(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	h.pairLAN(device)
	home := h.deviceHome(t)
	// The test's files are in the device user's real home directory, which
	// is this computer's: they are removed before and after, so that a run
	// that was cut short leaves nothing behind, and finds nothing in the
	// way the next time.
	remove := forCmd(
		`del /q "%USERPROFILE%\tailpaw-in-home.txt" & rmdir /s /q "%USERPROFILE%\tailpaw-test"`,
		`rm -rf "$HOME/tailpaw-in-home.txt" "$HOME/tailpaw-test"`)
	h.run(remove.exec()...)
	t.Cleanup(func() { h.run(remove.exec()...) })

	content := "uploaded by tailpaw\n"
	local := filepath.Join(t.TempDir(), "local file.txt")
	if err := os.WriteFile(local, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	remote := filepath.Join(home, "tailpaw-test", "a remote file.txt")

	// The directory does not exist yet, and is made on the way.
	var up client.TransferResult
	h.json("put", "bench-01", local, remote).into(t, &up)
	if up.Bytes != int64(len(content)) || len(up.SHA256) != 64 || up.Path != remote {
		t.Errorf("put = %+v", up)
	}
	// Without --overwrite a file that is there is left alone.
	e := h.json("put", "bench-01", local, remote).fails(t, client.ErrFile)
	if !strings.Contains(e.Message, "already exists") {
		t.Errorf("put twice = %+v", e)
	}
	h.json("put", "--overwrite", "bench-01", local, remote).into(t, &client.TransferResult{})

	// Read back as text, and listed.
	if r := h.run("cat", "bench-01", remote); r.exit != 0 || lines(r.out) != content {
		t.Errorf("cat: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	if r := h.run("cat", "bench-01", remote, "--max-size", "8"); r.exit != 0 || r.out != content[:8] {
		t.Errorf("cat --max-size: exit %d, stdout %q", r.exit, r.out)
	}
	var cat struct {
		Path      string `json:"path"`
		Bytes     int    `json:"bytes"`
		Truncated bool   `json:"truncated"`
		Text      string `json:"text"`
	}
	h.json("cat", "bench-01", remote).into(t, &cat)
	if cat.Path != remote || cat.Bytes != len(content) || cat.Truncated || lines(cat.Text) != content {
		t.Errorf("cat --json = %+v", cat)
	}
	var entries []fileEntry
	h.json("ls", "bench-01", filepath.Dir(remote)).into(t, &entries)
	if len(entries) != 1 || entries[0].Name != "a remote file.txt" || entries[0].Size != int64(len(content)) || entries[0].IsDir {
		t.Errorf("ls --json = %+v", entries)
	}
	if r := h.run("ls", "bench-01", filepath.Dir(remote)); r.exit != 0 || !strings.Contains(r.out, "a remote file.txt") {
		t.Errorf("ls: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	if r := h.run("ls", "bench-01", home); r.exit != 0 || !strings.Contains(r.out, "tailpaw-test") {
		t.Errorf("ls of the home directory: exit %d, stdout %q", r.exit, r.out)
	}

	// Fetched, into a file of the local file system's own spelling.
	down := filepath.Join(t.TempDir(), "downloaded file.txt")
	var get client.TransferResult
	h.json("get", "bench-01", remote, down).into(t, &get)
	if get.SHA256 != up.SHA256 || get.Path != down || get.Bytes != up.Bytes {
		t.Errorf("get = %+v, want the file put: %+v", get, up)
	}
	if data, err := os.ReadFile(down); err != nil || string(data) != content {
		t.Errorf("the downloaded file = %q, %v", data, err)
	}
	// A download with no local name keeps the remote file's name, in the
	// directory this tool runs in.
	kept := "a remote file.txt"
	if _, err := os.Stat(kept); err == nil {
		t.Fatalf("%s is in the way; it is not this test's", kept)
	}
	t.Cleanup(func() { os.Remove(kept) }) //nolint:errcheck // this test's own file
	h.json("get", "bench-01", remote).into(t, &get)
	if data, err := os.ReadFile(kept); err != nil || string(data) != content {
		t.Errorf("the download with the remote name = %q, %v", data, err)
	}
	// Only the device is named: the path is the one argument.
	h.json("cat", remote).into(t, &cat)

	// A relative path is against the device user's home directory.
	inHome := "tailpaw-in-home.txt"
	h.json("put", "bench-01", local, inHome).into(t, &client.TransferResult{})
	if r := h.run("cat", "bench-01", inHome); r.exit != 0 || lines(r.out) != content {
		t.Errorf("cat of a relative path: exit %d, stdout %q, stderr %q", r.exit, r.out, r.errOut)
	}
	if r := h.run("get", "bench-01", inHome, filepath.Join(t.TempDir(), "from-home.txt")); r.exit != 0 {
		t.Errorf("get of a relative path: exit %d, stderr %q", r.exit, r.errOut)
	}

	// What is not there is said to be not there.
	for _, args := range [][]string{
		{"cat", "bench-01", filepath.Join(home, "tailpaw-nosuch.txt")},
		{"get", "bench-01", filepath.Join(home, "tailpaw-nosuch.txt"), filepath.Join(t.TempDir(), "x")},
		{"put", "bench-01", filepath.Join(t.TempDir(), "not-here.txt"), remote},
		{"ls", "bench-01", filepath.Join(home, "tailpaw-nosuch")},
	} {
		e := h.json(args...).fails(t, client.ErrFile)
		if strings.Contains(e.Message, "not-here.txt") && args[0] == "put" {
			continue // the local file is the one missing
		}
		if !strings.Contains(e.Message, "no such file") {
			t.Errorf("%q = %+v", strings.Join(args, " "), e)
		}
	}
}

// TestForwardForwards is `tailpaw forward` end to end: a local port that
// leads to a port on the device, here the device's own SSH port, which
// answers with its banner.
func TestForwardForwards(t *testing.T) {
	device := lanDevice(t)
	h := newHarness(t, device)
	h.pairLAN(device)
	_, remotePort, err := net.SplitHostPort(device.SSHAddr())
	if err != nil {
		t.Fatal(err)
	}
	fw := h.start("forward", "bench-01", "0:"+remotePort) // a free local port for it
	out := fw.waitForOutput(t, "forwarding ", 10*time.Second)
	line, _, _ := strings.Cut(out, "\n")
	local, _, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "forwarding "), " -> ")
	_, localPort, err := net.SplitHostPort(local)
	if err != nil || !strings.HasPrefix(local, "127.0.0.1:") || localPort == remotePort {
		t.Fatalf("the forward's line is %q", line)
	}
	conn, err := net.DialTimeout("tcp", local, 5*time.Second)
	if err != nil {
		t.Fatalf("connecting to the forward: %v (line %q)", err, line)
	}
	conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck // a test
	banner, err := bufio.NewReader(conn).ReadString('\n')
	conn.Close() //nolint:errcheck // a test
	if err != nil || !strings.HasPrefix(banner, "SSH-2.0-Tailpaw") {
		t.Errorf("through the forward: %q, %v", banner, err)
	}
	if err := fw.stop(); err != nil {
		t.Errorf("forward returned %v when stopped", err)
	}
	// The local port is gone with the forward.
	if c, derr := net.DialTimeout("tcp", local, 2*time.Second); derr == nil {
		c.Close()
		t.Error("the forward's port still answers after the forward was stopped")
	}
}

// TestParseForward is the "[local:]remote" form on its own: the device's
// port alone, a named local port, and what is not a port mapping.
func TestParseForward(t *testing.T) {
	for _, tc := range []struct {
		spec       string
		local      int
		remote     int
		wantNotOne bool
	}{
		{spec: "8080", local: 8080, remote: 8080},
		{spec: "3000:8080", local: 3000, remote: 8080},
		{spec: "0:8080", local: 0, remote: 8080},
		{spec: ":8080", wantNotOne: true},
		{spec: "8080:", wantNotOne: true},
		{spec: "eighty", wantNotOne: true},
		{spec: "1:99999", wantNotOne: true},
		{spec: "a:b", wantNotOne: true},
	} {
		local, remote, err := parseForward(tc.spec)
		if tc.wantNotOne {
			var ue usageError
			if err == nil || !errors.As(err, &ue) {
				t.Errorf("%q parsed as %d:%d with %v, want a usage error", tc.spec, local, remote, err)
			}
			continue
		}
		if err != nil || local != tc.local || remote != tc.remote {
			t.Errorf("%q = %d:%d, %v; want %d:%d", tc.spec, local, remote, err, tc.local, tc.remote)
		}
	}
	if device, specs := forwardArgs(nil, nil, []string{"bench-01", "8080", "3000:8080"}, ""); device != "bench-01" || len(specs) != 2 {
		t.Errorf("forwardArgs = %q, %q", device, specs)
	}
}

// TestRoutesAreHonoured is --path and --offline: each route by name, and
// every route ruled out.
func TestRoutesAreHonoured(t *testing.T) {
	device := testutil.StartDevice(t, testutil.Options{Name: "bench-01", SSH: true, Relay: true, WANRelay: true, Discovery: true})
	h := newHarness(t, device)
	var added reach
	h.json("add", device.PairingString()).into(t, &added)
	if added.Route != "tunnel-wan" {
		t.Fatalf("add with the pairing string = %+v", added)
	}
	// The device is found on its LAN, so that every route is a candidate.
	h.json("discover").into(t, &[]client.Discovered{})

	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"--path", "tunnel-lan", "ping", "bench-01"}, "tunnel-lan"},
		{[]string{"--path", "tunnel-wan", "ping", "bench-01"}, "tunnel-wan"},
		{[]string{"--path", "wan", "ping", "bench-01"}, "tunnel-wan"},
		{[]string{"--offline", "ping", "bench-01"}, "lan-direct"},
		{[]string{"--path", "lan-direct", "ping", "bench-01"}, "lan-direct"},
		{[]string{"--path", "lan", "--offline", "ping", "bench-01"}, "lan-direct"},
		{[]string{"--no-discover", "ping", "bench-01"}, "lan-direct"},
		{[]string{"ping", "bench-01"}, "lan-direct"}, // the LAN wins at home
	} {
		var ping pingResult
		h.json(tc.args...).into(t, &ping)
		if ping.Route != tc.want {
			t.Errorf("%q went over %s, want %s", strings.Join(tc.args, " "), ping.Route, tc.want)
		}
	}
	// The route that worked last is remembered, and shown.
	var devices []client.DeviceView
	h.json("devices").into(t, &devices)
	if len(devices) != 1 || devices[0].LastPath != "lan-direct" || !devices[0].PublicRelay || !devices[0].LANRelay {
		t.Errorf("devices = %+v", devices)
	}
	// Every route ruled out is said at once, with the code for it.
	h.json("--offline", "--path", "tunnel-wan", "ping", "bench-01").fails(t, client.ErrUnreachable)
	h.json("--path", "undersea", "ping", "bench-01").fails(t, client.ErrInvalid)

	// A device reached only through the public relay, from another
	// network: nothing is known of where it is on its LAN.
	h.json("remove", "bench-01").into(t, &map[string]string{})
	h.json("--no-discover", "add", device.PairingString()).into(t, &added)
	if added.Route != "tunnel-wan" || fmt.Sprint(added.LANIPs) != "[]" {
		t.Errorf("add with the pairing string = %+v", added)
	}
	h.json("--no-discover", "--path", "tunnel-lan", "ping", "bench-01").fails(t, client.ErrUnreachable)
}
