package sftpwire

import (
	"bytes"
	"encoding/binary"
	"io"
	"math/rand/v2"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
	"testing/iotest"

	"github.com/pkg/sftp"
)

func uint32be(n int) []byte {
	b := make([]byte, 4)
	binary.BigEndian.PutUint32(b, uint32(n))
	return b
}

func stringField(s string) []byte {
	return append(uint32be(len(s)), s...)
}

// request makes a request packet of a body.
func request(body ...[]byte) []byte {
	joined := slices.Concat(body...)
	return append(uint32be(len(joined)), joined...)
}

// paths is every spelling of a path, with what it should go on as.
var paths = []struct{ name, given, want string }{
	{"a drive and a slash", "C:/Users/x", "/C:/Users/x"},
	{"a drive and a backslash", `C:\Users\x`, `/C:\Users\x`},
	{"a small letter", "c:/x", "/c:/x"},
	{"a drive alone", "C:", "/C:"},
	{"relative to a drive's directory", "C:x", "C:x"},
	{"relative", "dir/file", "dir/file"},
	{"already absolute", "/C:/x", "/C:/x"},
	{"a network share", `\\server\share\x`, `\\server\share\x`},
	{"two letters and a colon", "CC:/x", "CC:/x"},
	{"a digit and a colon", "1:/x", "1:/x"},
	{"empty", "", ""},
}

func TestRewritePaths(t *testing.T) {
	// What comes after a path, the flags of an open or the attributes of
	// a setstat: bytes this knows nothing of, which must stay as they are.
	after := []byte{0, 0, 0, 8, 0xff, 0x80, 0, 1}
	onePath := []byte{fxpOpen, fxpLstat, fxpSetstat, fxpOpendir, fxpRemove, fxpMkdir, fxpRmdir, fxpRealpath, fxpStat, fxpReadlink}
	for _, p := range paths {
		for _, typ := range onePath {
			body := slices.Concat([]byte{typ}, uint32be(7), stringField(p.given), after)
			want := slices.Concat([]byte{typ}, uint32be(7), stringField(p.want), after)
			if got := rewrite(body); !bytes.Equal(got, want) {
				t.Errorf("%s, type %d: got %x, want %x", p.name, typ, got, want)
			}
		}
	}
	for _, typ := range []byte{fxpRename, fxpSymlink} {
		for _, p := range paths {
			body := slices.Concat([]byte{typ}, uint32be(7), stringField(p.given), stringField("kept/relative"))
			want := slices.Concat([]byte{typ}, uint32be(7), stringField(p.want), stringField("kept/relative"))
			if got := rewrite(body); !bytes.Equal(got, want) {
				t.Errorf("%s, type %d, first of two: got %x, want %x", p.name, typ, got, want)
			}
			body = slices.Concat([]byte{typ}, uint32be(7), stringField("kept/relative"), stringField(p.given))
			want = slices.Concat([]byte{typ}, uint32be(7), stringField("kept/relative"), stringField(p.want))
			if got := rewrite(body); !bytes.Equal(got, want) {
				t.Errorf("%s, type %d, second of two: got %x, want %x", p.name, typ, got, want)
			}
		}
	}
}

func TestRewriteExtendedRequests(t *testing.T) {
	for name, count := range map[string]int{"posix-rename@openssh.com": 2, "hardlink@openssh.com": 2, "statvfs@openssh.com": 1} {
		body := slices.Concat([]byte{fxpExtended}, uint32be(7), stringField(name), stringField("C:/first"), stringField(`D:\second`))
		want := slices.Concat([]byte{fxpExtended}, uint32be(7), stringField(name), stringField("/C:/first"), stringField(`/D:\second`))
		if count == 1 {
			body = body[:len(body)-len(stringField(`D:\second`))]
			want = want[:len(want)-len(stringField(`/D:\second`))]
		}
		if got := rewrite(body); !bytes.Equal(got, want) {
			t.Errorf("%s: got %x, want %x", name, got, want)
		}
	}
	// An extended request this knows nothing of is left alone, whatever
	// its strings look like: fsync names a handle.
	body := slices.Concat([]byte{fxpExtended}, uint32be(7), stringField("fsync@openssh.com"), stringField("C:/not-a-path"))
	if got := rewrite(body); !bytes.Equal(got, body) {
		t.Errorf("fsync: got %x, want it as it was", got)
	}
	body = slices.Concat([]byte{fxpExtended}, uint32be(7), stringField("space@openssh.com"), stringField("C:/x"))
	if got := rewrite(body); !bytes.Equal(got, body) {
		t.Errorf("an unknown extension: got %x, want it as it was", got)
	}
}

func TestRewriteLeavesTheRestAlone(t *testing.T) {
	data := bytes.Repeat([]byte("C:/x\x00"), 2000)
	still := [][]byte{
		{1, 0, 0, 0, 3}, // INIT
		slices.Concat([]byte{6}, uint32be(7), stringField("C:"), uint64be(0), data), // WRITE: a handle, an offset, data
		slices.Concat([]byte{5}, uint32be(7), stringField("C:"), uint32be(4096)),    // READ
		slices.Concat([]byte{4}, uint32be(7), stringField("C:")),                    // CLOSE
		// Shapes which do not add up.
		{fxpOpen},
		slices.Concat([]byte{fxpOpen}, uint32be(7)),
		slices.Concat([]byte{fxpOpen}, uint32be(7), uint32be(100), []byte("C:/x")),
		slices.Concat([]byte{fxpRename}, uint32be(7), stringField("C:/x")),
		slices.Concat([]byte{fxpRename}, uint32be(7), stringField("C:/x"), uint32be(50)),
		{fxpExtended},
		slices.Concat([]byte{fxpExtended}, uint32be(7), uint32be(40)),
		slices.Concat([]byte{fxpExtended}, uint32be(7), stringField("posix-rename@openssh.com"), stringField("C:/x")),
	}
	for _, body := range still {
		if got := rewrite(body); !bytes.Equal(got, body) {
			t.Errorf("% x: got %x, want it as it was", body[:min(len(body), 12)], got)
		}
	}
}

func uint64be(n int) []byte {
	b := make([]byte, 8)
	binary.BigEndian.PutUint64(b, uint64(n))
	return b
}

// TestReaderHandsEverythingOn checks the stream around the one change: a
// client's bytes reach the server as they were, except for the paths.
func TestReaderHandsEverythingOn(t *testing.T) {
	data := make([]byte, 200*1024+3)
	for i := range data {
		data[i] = byte(i)
	}
	tooLongForAPath := make([]byte, maxBuffered+1) // a path-bearing request that cannot be looked at
	opened := request([]byte{fxpOpen}, uint32be(1), stringField("C:/Users/x"), uint32be(0x0a))
	sent := slices.Concat(
		uint32be(0), // a length with no request in it: the server's to judge
		request([]byte{1}, uint32be(3)),
		request([]byte{6}, uint32be(2), stringField("h"), uint64be(0), data),
		opened,
		request([]byte{4}, uint32be(3), stringField("h")),
		request([]byte{fxpStat}, uint32be(4), tooLongForAPath),
		request([]byte{fxpRemove}, uint32be(5), stringField(`C:\temp\x`)),
	)
	want := slices.Concat(
		uint32be(0),
		request([]byte{1}, uint32be(3)),
		request([]byte{6}, uint32be(2), stringField("h"), uint64be(0), data),
		request([]byte{fxpOpen}, uint32be(1), stringField("/C:/Users/x"), uint32be(0x0a)),
		request([]byte{4}, uint32be(3), stringField("h")),
		request([]byte{fxpStat}, uint32be(4), tooLongForAPath),
		request([]byte{fxpRemove}, uint32be(5), stringField(`/C:\temp\x`)),
	)
	if bytes.Equal(sent, want) {
		t.Fatal("the test changes nothing")
	}
	// One byte at a time underneath, and asked for odd sizes on top.
	got, err := io.ReadAll(NewReader(iotest.OneByteReader(bytes.NewReader(sent))))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Errorf("the stream changed beyond the paths: got %d bytes, want %d", len(got), len(want))
	}
	rr := NewReader(bytes.NewReader(sent))
	var buf []byte
	chunk := make([]byte, 7)
	for {
		n, err := rr.Read(chunk)
		buf = append(buf, chunk[:n]...)
		if err != nil {
			if err != io.EOF {
				t.Fatal(err)
			}
			break
		}
	}
	if !bytes.Equal(buf, want) {
		t.Errorf("read in chunks of 7: got %d bytes, want %d", len(buf), len(want))
	}
	// A client that goes away between requests is an end, not an error. The
	// stream starts with the empty length, then INIT, which ends at byte 13.
	if _, err := io.ReadAll(NewReader(bytes.NewReader(nil))); err != nil {
		t.Errorf("nothing at all: %v", err)
	}
	for _, at := range []int{0, 4, 13} {
		if _, err := io.ReadAll(NewReader(bytes.NewReader(sent[:at]))); err != nil {
			t.Errorf("cut off after %d bytes, between requests: %v, want a clean end", at, err)
		}
	}
	// One that goes away inside a request this began to read is an
	// unexpected end.
	openAt := bytes.Index(sent, opened)
	for _, at := range []int{5, 8, openAt + 5, openAt + 8} {
		if _, err := io.ReadAll(NewReader(bytes.NewReader(sent[:at]))); err != io.ErrUnexpectedEOF {
			t.Errorf("cut off after %d bytes, inside a request: %v, want %v", at, err, io.ErrUnexpectedEOF)
		}
	}
	// Inside a request passed on unread, what came is all there is: the
	// server reads the rest of it itself and finds the stream ended.
	for _, at := range []int{10, 40} {
		got, err := io.ReadAll(NewReader(bytes.NewReader(sent[:at])))
		if err != nil || len(got) != at {
			t.Errorf("cut off after %d bytes, inside a request passed on unread: %d bytes, %v", at, len(got), err)
		}
	}
}

// duplex is one side of a connection between an SFTP client and server.
type duplex struct {
	io.Reader
	io.WriteCloser
}

// connection joins an SFTP client to an SFTP server which serves the file
// system from home, with or without the reader in between, and closes
// both when done.
func connection(t *testing.T, home string, through bool) (*sftp.Client, func()) {
	t.Helper()
	toServer, fromClient := io.Pipe()
	toClient, fromServer := io.Pipe()
	var in io.Reader = toServer
	if through {
		in = NewReader(toServer)
	}
	opts := []sftp.ServerOption{sftp.WithServerWorkingDirectory(home)}
	if runtime.GOOS == "windows" {
		opts = append(opts, sftp.WindowsRootEnumeratesDrives())
	}
	srv, err := sftp.NewServer(duplex{in, fromServer}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan struct{})
	go func() {
		srv.Serve() //nolint:errcheck // it ends with the client going away
		close(done)
	}()
	cli, err := sftp.NewClientPipe(toClient, fromClient)
	if err != nil {
		t.Fatal(err)
	}
	return cli, func() {
		// The client's own reader has to be ended first: its Close waits
		// for it, and it is reading what the server would send next.
		toClient.Close()
		cli.Close() //nolint:errcheck // closing
		toServer.Close()
		fromClient.Close()
		fromServer.Close()
		<-done
	}
}

func writeFile(t *testing.T, cli *sftp.Client, path string, content []byte) {
	t.Helper()
	f, err := cli.Create(path)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	if _, err := f.Write(content); err != nil {
		t.Fatalf("write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", path, err)
	}
}

func readFile(t *testing.T, cli *sftp.Client, path string) []byte {
	t.Helper()
	f, err := cli.Open(path)
	if err != nil {
		t.Fatalf("open %s: %v", path, err)
	}
	defer f.Close() //nolint:errcheck // reading
	data, err := io.ReadAll(f)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	return data
}

// TestOrdinaryPathsAreUntouched runs a client's file operations through
// the reader on any system: relative and absolute paths as the server
// always took them, and a file's worth of data both ways.
func TestOrdinaryPathsAreUntouched(t *testing.T) {
	home := t.TempDir()
	content := make([]byte, 300*1024+7)
	for i := range content {
		content[i] = byte(rand.IntN(256))
	}
	for _, through := range []bool{false, true} {
		cli, done := connection(t, home, through)
		if err := cli.Mkdir("made"); err != nil {
			t.Fatalf("through=%v, mkdir: %v", through, err)
		}
		writeFile(t, cli, "made/file.bin", content)
		if err := cli.Rename("made/file.bin", "made/renamed.bin"); err != nil {
			t.Fatalf("through=%v, rename: %v", through, err)
		}
		absolute, err := cli.RealPath("made/renamed.bin")
		if err != nil {
			t.Fatalf("through=%v, realpath: %v", through, err)
		}
		if got := readFile(t, cli, absolute); !bytes.Equal(got, content) {
			t.Errorf("through=%v: read back %d bytes, want the %d written", through, len(got), len(content))
		}
		entries, err := cli.ReadDir("made")
		if err != nil || len(entries) != 1 || entries[0].Name() != "renamed.bin" {
			t.Errorf("through=%v, readdir: %v, %v", through, err, entries)
		}
		if err := cli.Remove(absolute); err != nil {
			t.Fatalf("through=%v, remove: %v", through, err)
		}
		if err := cli.RemoveDirectory("made"); err != nil {
			t.Fatalf("through=%v, rmdir: %v", through, err)
		}
		done()
	}
}

// TestDrivesReachTheirFiles is what this is for, on the system where it
// runs: a client which names files the way a person on Windows writes
// them, "C:/x" and "C:\x", gets at those files. Without the reader the
// server takes such a path for a relative one and finds nothing there.
func TestDrivesReachTheirFiles(t *testing.T) {
	if runtime.GOOS != "windows" {
		t.Skip("a drive is a Windows thing")
	}
	home := filepath.ToSlash(t.TempDir()) // "C:/Users/…", as a client would be given it
	plain, done := connection(t, filepath.FromSlash(home), false)
	if _, err := plain.Stat(home + "/made"); err == nil {
		t.Errorf("without the reader, the server found %s: it is not where that path leads", home+"/made")
	}
	done()

	cli, done := connection(t, filepath.FromSlash(home), true)
	defer done()
	if err := cli.Mkdir(home + "/made"); err != nil {
		t.Fatalf("mkdir %s: %v", home+"/made", err)
	}
	content := []byte("named by its drive\n")
	writeFile(t, cli, home+`/made/first.txt`, content)
	if got := readFile(t, cli, home+`\made\first.txt`); !bytes.Equal(got, content) {
		t.Errorf("read back %q, want %q", got, content)
	}
	for _, path := range []string{home + "/made/first.txt", home + `\made\first.txt`, home} {
		if _, err := cli.Stat(path); err != nil {
			t.Errorf("stat %s: %v", path, err)
		}
	}
	real, err := cli.RealPath(home + "/made")
	if err != nil || real != "/"+home+"/made" {
		t.Errorf("realpath = %q, %v; want it with the slash in front", real, err)
	}
	if err := cli.PosixRename(home+"/made/first.txt", home+`/made/second.txt`); err != nil {
		t.Errorf("posix-rename: %v", err)
	}
	if err := cli.Rename(home+`/made/second.txt`, home+"/made/third.txt"); err != nil {
		t.Errorf("rename: %v", err)
	}
	if err := cli.Link(home+"/made/third.txt", home+"/made/link.txt"); err != nil {
		t.Logf("hard link: %v (the file system may not have them)", err)
	}
	entries, err := cli.ReadDir(home + `/made`)
	if err != nil || len(entries) < 1 {
		t.Errorf("readdir: %v, %v", err, entries)
	}
	// What was written is where a person would look for it.
	onDisk, err := os.ReadFile(filepath.Join(filepath.FromSlash(home), "made", "third.txt"))
	if err != nil || !bytes.Equal(onDisk, content) {
		t.Errorf("on disk: %q, %v; want %q", onDisk, err, content)
	}
	// The home directory holds nothing but what was asked for: no
	// directory was made there for a path taken as relative.
	if left, err := os.ReadDir(home); err != nil || len(left) != 1 || left[0].Name() != "made" {
		t.Errorf("under home: %v, %v; want only \"made\"", left, err)
	}
	for _, name := range []string{"third.txt", "link.txt"} {
		if err := cli.Remove(home + "/made/" + name); err != nil {
			t.Errorf("remove %s: %v", name, err)
		}
	}
	if err := cli.RemoveDirectory(home + "/made"); err != nil {
		t.Errorf("rmdir: %v", err)
	}
	if left, err := os.ReadDir(home); err != nil || len(left) != 0 {
		t.Errorf("under home at the end: %v, %v; want nothing", left, err)
	}
}
