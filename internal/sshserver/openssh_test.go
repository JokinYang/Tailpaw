package sshserver

import (
	"bufio"
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"tailpaw/internal/audit"
)

// The OpenSSH client programs are what a person has on their machine, so they
// are what the server has to work with, whatever the SSH library of the
// other tests does. The tests here run them for real, each with a key of the
// test's own in a file, the host key in a known_hosts file of the test's
// own, and nothing of the person's within reach: no configuration file, no
// other known hosts, no other key. They are told to fail rather than ask.

// The protocols scp has: SFTP, its default since OpenSSH 9, and the old
// one, which runs scp -t and scp -f on the device.
const (
	protocolSFTP   = "sftp"
	protocolLegacy = "legacy"
)

// openSSHClient is one installation of the OpenSSH client programs.
type openSSHClient struct {
	dir     string // where the programs live
	ssh     string
	sftp    string // empty when the installation has none
	scp     string // empty when the installation has none
	version string // what ssh -V calls itself, such as "OpenSSH_for_Windows_9.5p1"
	major   int    // its major version number, 0 when it does not say
	// forWindows tells the build Microsoft ships with Windows, which calls
	// itself "OpenSSH_for_Windows". The other build on Windows is a Cygwin
	// one, as Git for Windows ships with.
	forWindows bool
}

func (c openSSHClient) name() string { return c.version + " in " + c.dir }

// openSSHClients lists the OpenSSH client programs to test with: the ssh on
// the path and, on Windows, the one the system ships with when that is
// another. Git for Windows puts a Cygwin build of its own ahead of it on the
// path of its shell, and people reach Tailpaw from that shell as well.
func openSSHClients(t *testing.T) []openSSHClient {
	t.Helper()
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no OpenSSH ssh client on this machine")
	}
	dirs := []string{filepath.Dir(sshPath)}
	if runtime.GOOS == "windows" {
		root := os.Getenv("SystemRoot")
		if root == "" {
			root = `C:\Windows`
		}
		if builtIn := filepath.Join(root, "System32", "OpenSSH"); !sameDir(builtIn, dirs[0]) {
			dirs = append(dirs, builtIn)
		}
	}
	var clients []openSSHClient
	for i, dir := range dirs {
		c := openSSHClient{dir: dir, ssh: filepath.Join(dir, program("ssh"))}
		if !fileExists(c.ssh) {
			continue
		}
		for name, field := range map[string]*string{"sftp": &c.sftp, "scp": &c.scp} {
			if p := filepath.Join(dir, program(name)); fileExists(p) {
				*field = p
			} else if i == 0 {
				// The ssh on the path need not live where its sftp and
				// scp do; a person typing the name gets them wherever.
				*field, _ = exec.LookPath(name)
			}
		}
		says, _ := runCmd(t, c.ssh, "", "-V")
		c.version, c.major = parseOpenSSHVersion(says)
		c.forWindows = strings.Contains(c.version, "OpenSSH_for_Windows")
		clients = append(clients, c)
	}
	return clients
}

var openSSHVersion = regexp.MustCompile(`OpenSSH(?:_for_Windows)?_(\d+)\.(\d+)p\d+`)

// parseOpenSSHVersion reads what ssh -V says: the name the program gives
// itself, as in "OpenSSH_for_Windows_9.5p1", and its major version, 0 when
// the words are not to be made out.
func parseOpenSSHVersion(says string) (string, int) {
	m := openSSHVersion.FindStringSubmatch(says)
	if m == nil {
		return "", 0
	}
	major, _ := strconv.Atoi(m[1])
	return m[0], major
}

// program is the name of an OpenSSH program as it is installed in a
// directory.
func program(name string) string {
	if runtime.GOOS == "windows" {
		return name + ".exe"
	}
	return name
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// sameDir tells whether two spellings name one directory. Windows does not
// care for the case of them, nor for a slash at the end.
func sameDir(a, b string) bool {
	return strings.EqualFold(filepath.Clean(a), filepath.Clean(b))
}

// openSSHTarget is a test server as one OpenSSH installation sees it: the
// enrolled key in a file for the client to present, the host key pinned in
// a known_hosts file of the test's, and the options every program gets.
type openSSHTarget struct {
	client openSSHClient
	ts     *testServer
	host   string
	port   string
	key    string // the enrolled key, as a file
	dir    string // the test's files. The device is this machine, so they are the device's too.
	common []string
}

func newOpenSSHTarget(t *testing.T, client openSSHClient) *openSSHTarget {
	t.Helper()
	ts := newTestServer(t, OriginLAN, nil)
	dir := t.TempDir()
	key := writeOpenSSHPrivateKey(t, dir, ts.enroll("laptop"))
	host, port, err := net.SplitHostPort(ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	o := &openSSHTarget{client: client, ts: ts, host: host, port: port, key: key, dir: dir}
	o.common = []string{"-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + knownHosts(t, host, port, ts.hostKey),
		"-o", "ConnectTimeout=10", "-i", key}
	return o
}

// user is the account on the device, as the programs name it.
func (o *openSSHTarget) user() string { return "laptop@" + o.host }

// sshArgs are the options ssh takes to reach the device.
func (o *openSSHTarget) sshArgs() []string {
	return append(append([]string{}, o.common...), "-p", o.port)
}

// transferArgs are the options sftp and scp take to reach it.
func (o *openSSHTarget) transferArgs() []string {
	return append(append([]string{}, o.common...), "-P", o.port)
}

// run runs one of the programs and returns its combined output. A program
// that will not use the test's key ends the test as skipped; see
// skipIfKeyIsTooOpen.
func (o *openSSHTarget) run(t *testing.T, bin, stdin string, args ...string) (string, error) {
	t.Helper()
	out, err := runCmd(t, bin, stdin, args...)
	skipIfKeyIsTooOpen(t, out)
	return out, err
}

// usableKey runs one short command, to learn whether the client will use the
// test's key at all. When it will not, the test is skipped here, once for the
// installation, rather than at every command.
func (o *openSSHTarget) usableKey(t *testing.T) {
	t.Helper()
	_, _ = o.run(t, o.client.ssh, "", append(o.sshArgs(), o.user(), script("exit 0", "exit 0"))...)
}

// TestOpenSSHClientInterop drives the server with the system's own ssh and
// sftp, the way a person would.
func TestOpenSSHClientInterop(t *testing.T) {
	clients := openSSHClients(t)
	if clients[0].sftp == "" {
		t.Skip("no OpenSSH sftp client on this machine")
	}
	for _, client := range clients {
		t.Run(client.name(), func(t *testing.T) {
			if client.sftp == "" {
				t.Skip("no OpenSSH sftp client next to " + client.ssh)
			}
			o := newOpenSSHTarget(t, client)

			// A command, with its output and exit status.
			out, err := o.run(t, client.ssh, "", append(o.sshArgs(), o.user(), script("echo interop-ok& exit 5", "echo interop-ok; exit 5"))...)
			var ee *exec.ExitError
			if !errors.As(err, &ee) || ee.ExitCode() != 5 || !strings.Contains(out, "interop-ok") {
				t.Errorf("ssh: %v\n%s", err, out)
			}

			// A host key the client does not expect is a hard failure.
			wrong := knownHosts(t, o.host, o.port, newTestKey(t).PublicKey())
			out, err = o.run(t, client.ssh, "", "-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
				"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+wrong, "-i", o.key, "-p", o.port,
				o.user(), "echo no")
			if err == nil || !strings.Contains(out, "Host key verification failed") {
				t.Errorf("ssh with a wrong host key: %v\n%s", err, out)
			}

			// File transfer through SFTP, to and from an absolute path. The
			// OpenSSH programs take a remote path as absolute only when it
			// starts with a slash, so drive letters get one.
			content := []byte("tailpaw interop payload\n")
			local := filepath.Join(o.dir, "upload.bin")
			if err := os.WriteFile(local, content, 0o600); err != nil {
				t.Fatal(err)
			}
			remote := remotePath(filepath.Join(o.dir, "remote.bin"))
			download := filepath.Join(o.dir, "download.bin")
			batch := filepath.Join(o.dir, "sftp-batch")
			lines := []string{
				"put " + toSFTP(local) + " " + remote,
				"ls -l " + remote,
				"get " + remote + " " + toSFTP(download),
				"bye",
			}
			if err := os.WriteFile(batch, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
				t.Fatal(err)
			}
			out, err = o.run(t, client.sftp, "", append(o.transferArgs(), "-b", batch, o.user()+":")...)
			if err != nil {
				t.Fatalf("sftp: %v\n%s", err, out)
			}
			if !strings.Contains(out, "remote.bin") {
				t.Errorf("sftp output = %q, want it to list the uploaded file", out)
			}
			got, err := os.ReadFile(download)
			if err != nil || !bytes.Equal(got, content) {
				t.Errorf("downloaded %q, %v; want the uploaded content", got, err)
			}

			// Ordinary stdin reaches the command.
			out, err = o.run(t, client.ssh, "from-stdin\n", append(o.sshArgs(), o.user(), script(`findstr /n "^"`, "cat"))...)
			if err != nil || !strings.Contains(out, "from-stdin") {
				t.Errorf("ssh with stdin: %v\n%s", err, out)
			}
		})
	}
}

// scpMode is one way scp can transfer a file: the flags that ask for it and
// the protocol the device is to see.
type scpMode struct {
	name     string
	flags    []string
	protocol string
}

// scpModes lists the ways to transfer with a client of this major version.
// Since OpenSSH 9, scp speaks SFTP by default and its old protocol only when
// asked to with -O; before, it speaks the old protocol and nothing else.
func scpModes(major int) []scpMode {
	if major < 9 {
		return []scpMode{{name: "default", protocol: protocolLegacy}}
	}
	return []scpMode{
		{name: "default", protocol: protocolSFTP},
		{name: "-s", flags: []string{"-s"}, protocol: protocolSFTP},
		{name: "-O", flags: []string{"-O"}, protocol: protocolLegacy},
	}
}

// scpForm is one way of writing the remote path of a transfer.
type scpForm struct {
	name   string
	remote func(path string) string
}

// scpForms lists the ways client can write the remote path of a transfer
// over mode's protocol.
//
// Over SFTP the device's SFTP server reads the path, and on Windows it has
// to reach the file however it is written: "/C:/x", which OpenSSH's sftp
// there sends, and "C:/x" and "C:\x" as a person writes them, which scp
// from OpenSSH 9 on sends as given. The last two are what internal/sftpwire
// is for: taken for paths under the home directory, they failed with "dest
// open: Failure". "C:\x" is tried with the build Microsoft ships with only.
// The Cygwin build Git for Windows ships with writes to such a path, but
// reading one fails with "No such file or directory", where Microsoft's scp
// reads the same file: that is the client's doing, not the server's.
//
// Over the old protocol the device's own scp reads the path off its command
// line, and takes "C:/x" whichever build is installed, while "/C:/x" is a
// path only to the build Microsoft ships with. Elsewhere a path is written
// one way.
func scpForms(client openSSHClient, mode scpMode) []scpForm {
	if runtime.GOOS != "windows" {
		return []scpForm{{name: "absolute", remote: toSFTP}}
	}
	if mode.protocol == protocolLegacy {
		return []scpForm{{name: "drive", remote: toSFTP}}
	}
	forms := []scpForm{{name: "slash", remote: remotePath}, {name: "drive", remote: toSFTP}}
	if client.forWindows {
		forms = append(forms, scpForm{name: "backslash", remote: func(path string) string { return path }})
	}
	return forms
}

// TestOpenSSHClientInteropSCP transfers a file with scp, to the device and
// back, over each protocol the client has and with the remote path written
// each way the device is to take it, and has the audit trail say which
// protocol each transfer took.
func TestOpenSSHClientInteropSCP(t *testing.T) {
	clients := openSSHClients(t)
	if clients[0].scp == "" {
		t.Skip("no OpenSSH scp client on this machine")
	}
	for _, client := range clients {
		t.Run(client.name(), func(t *testing.T) {
			if client.scp == "" {
				t.Skip("no OpenSSH scp client next to " + client.ssh)
			}
			o := newOpenSSHTarget(t, client)
			o.usableKey(t)
			payload := interopPayload()
			for _, mode := range scpModes(client.major) {
				t.Run(mode.name, func(t *testing.T) {
					if mode.protocol == protocolLegacy {
						t.Logf("the device runs %s for scp's old protocol", o.scpOnDevice(t))
					}
					for _, form := range scpForms(client, mode) {
						t.Run(form.name, func(t *testing.T) {
							name := mode.name + "-" + form.name
							local := filepath.Join(o.dir, "upload-"+name+".bin")
							if err := os.WriteFile(local, payload, 0o600); err != nil {
								t.Fatal(err)
							}
							remote := filepath.Join(o.dir, "remote-"+name+".bin")
							download := filepath.Join(o.dir, "download-"+name+".bin")
							source := o.user() + ":" + form.remote(remote)
							args := append(o.transferArgs(), mode.flags...)

							// Up.
							upload := transferRecord(mode, 't')
							before := o.ts.countEvents(t, upload)
							out, err := o.run(t, client.scp, "", append(append([]string{}, args...), toSFTP(local), source)...)
							if err != nil {
								t.Fatalf("scp up with %s to %s: %v\n%s", mode.name, source, err, out)
							}
							o.transferred(t, upload, before, "the upload")
							got, err := os.ReadFile(remote)
							if err != nil || !bytes.Equal(got, payload) {
								t.Errorf("uploaded file = %d bytes, %v; want the %d sent", len(got), err, len(payload))
							}

							// And back.
							down := transferRecord(mode, 'f')
							before = o.ts.countEvents(t, down)
							out, err = o.run(t, client.scp, "", append(append([]string{}, args...), source, toSFTP(download))...)
							if err != nil {
								t.Fatalf("scp down with %s from %s: %v\n%s", mode.name, source, err, out)
							}
							o.transferred(t, down, before, "the download")
							got, err = os.ReadFile(download)
							if err != nil || !bytes.Equal(got, payload) {
								t.Errorf("downloaded %d bytes, %v; want the %d sent", len(got), err, len(payload))
							}
						})
					}
				})
			}
		})
	}
}

// interopPayload is the content of a file to transfer: every byte value in
// an order no text mode would keep, line breaks of both kinds included, and
// more of it than a pipe holds, so that a newline conversion, a change of
// encoding or a truncated write shows.
func interopPayload() []byte {
	data := make([]byte, 200_000)
	x := uint32(1)
	for i := range data {
		x = x*1664525 + 1013904223
		data[i] = byte(x >> 24)
	}
	copy(data, "tailpaw interop payload\r\n\x00\n")
	return data
}

// transferRecord tells an audit event of the device starting the "t" or the
// "f" end of a transfer over mode's protocol: for the old one the session
// that runs "scp -t <path>" or "scp -f <path>", otherwise the session the
// sftp subsystem starts. A session is recorded once more when it ends, with
// its exit status; that record is not this one.
func transferRecord(mode scpMode, end byte) func(audit.Event) bool {
	if mode.protocol == protocolLegacy {
		prefix := "exec scp -" + string(end) + " "
		return func(e audit.Event) bool { return strings.HasPrefix(e.Detail, prefix) }
	}
	return func(e audit.Event) bool { return e.Detail == "subsystem sftp" && e.ExitCode == nil }
}

// transferred checks that exactly one event more than before satisfies
// keep: the device has seen a transfer over the protocol that was asked for.
func (o *openSSHTarget) transferred(t *testing.T, keep func(audit.Event) bool, before int, what string) {
	t.Helper()
	if n := o.ts.countEvents(t, keep); n != before+1 {
		t.Errorf("%s left %d records of the transfer, want 1:\n%s", what, n-before, o.ts.audit)
	}
}

// scpOnDevice names the first scp on the device's path, the one that serves
// its end of scp's old protocol.
func (o *openSSHTarget) scpOnDevice(t *testing.T) string {
	t.Helper()
	out, err := o.run(t, o.client.ssh, "", append(o.sshArgs(), o.user(), script("where scp", "command -v scp"))...)
	if err != nil {
		return "no scp (" + norm(out) + ")"
	}
	return strings.SplitN(norm(out), "\n", 2)[0]
}

// TestOpenSSHClientInteropLocalForward forwards a local port with ssh -L to
// a service on the device's loopback interface, and asks for one to an
// address that is not loopback: refused, where the client can see it.
func TestOpenSSHClientInteropLocalForward(t *testing.T) {
	for _, client := range openSSHClients(t) {
		t.Run(client.name(), func(t *testing.T) {
			o := newOpenSSHTarget(t, client)
			o.usableKey(t)
			echo := startEcho(t)
			_, port, _ := net.SplitHostPort(echo.Addr().String())

			// A service on the device's loopback interface answers.
			t.Run("loopback", func(t *testing.T) {
				conn := o.startForward(t, net.JoinHostPort("127.0.0.1", port)).connect(t)
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
				if _, err := io.WriteString(conn, "ping\n"); err != nil {
					t.Fatal(err)
				}
				line, err := bufio.NewReader(conn).ReadString('\n')
				if err != nil || line != "echo: ping\n" {
					t.Errorf("through the forward: %q, %v; want the echo", line, err)
				}
			})

			// Anywhere else on the device is not forwarded to: the
			// connection is closed without a reply, and ssh says why.
			t.Run("not loopback", func(t *testing.T) {
				target := net.JoinHostPort(o.ts.lanAddress(t), port)
				f := o.startForward(t, target)
				conn := f.connect(t)
				defer conn.Close()
				conn.SetDeadline(time.Now().Add(10 * time.Second)) //nolint:errcheck
				io.WriteString(conn, "ping\n")                     //nolint:errcheck // ssh may have closed the connection already, as it should
				data, err := io.ReadAll(conn)
				if len(data) != 0 || isTimeout(err) {
					t.Errorf("through the forward to %s: read %q, %v; want the connection closed with no reply", target, data, err)
				}
				f.waitStderr(t, "administratively prohibited")
			})
		})
	}
}

func isTimeout(err error) bool {
	var ne net.Error
	return errors.As(err, &ne) && ne.Timeout()
}

// localForward is an ssh -N -L the test has running.
type localForward struct {
	t      *testing.T
	cmd    *exec.Cmd
	stderr *syncBuffer
	addr   string // where the local port listens
	done   chan error
	exited bool
}

// startForward runs the client's ssh with a local port, on the loopback
// interface of course, forwarded to target on the device. The port is one
// found free a moment before. The process is ended when the test is.
func (o *openSSHTarget) startForward(t *testing.T, target string) *localForward {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	ln.Close()
	if err != nil {
		t.Fatal(err)
	}
	f := &localForward{
		t: t,
		cmd: exec.Command(o.client.ssh, append(o.sshArgs(), "-N", "-o", "ExitOnForwardFailure=yes",
			"-L", net.JoinHostPort("127.0.0.1", port)+":"+target, o.user())...),
		stderr: &syncBuffer{},
		addr:   net.JoinHostPort("127.0.0.1", port),
		done:   make(chan error, 1),
	}
	f.cmd.Stderr = f.stderr
	if err := f.cmd.Start(); err != nil {
		t.Fatal(err)
	}
	go func() { f.done <- f.cmd.Wait() }()
	t.Cleanup(f.stop)
	return f
}

// stop ends the ssh of the forward and waits for it, unless it has exited.
func (f *localForward) stop() {
	if f.exited {
		return
	}
	f.cmd.Process.Kill() //nolint:errcheck // it is going away one way or the other
	select {
	case <-f.done:
	case <-time.After(10 * time.Second):
		f.t.Errorf("ssh -N -L (pid %d) did not end after being killed", f.cmd.Process.Pid)
	}
	f.exited = true
}

// connect returns a connection to the forwarded port once ssh listens on
// it. ssh opens the port only after it has logged in, so the first
// connection that succeeds is the test's, not a probe's.
func (f *localForward) connect(t *testing.T) net.Conn {
	t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for {
		conn, err := net.DialTimeout("tcp", f.addr, 300*time.Millisecond)
		if err == nil {
			return conn
		}
		select {
		case err := <-f.done:
			f.exited = true
			skipIfKeyIsTooOpen(t, f.stderr.String())
			t.Fatalf("ssh -N -L ended before it listened on %s: %v\n%s", f.addr, err, f.stderr.String())
		case <-time.After(50 * time.Millisecond):
		}
		if time.Now().After(deadline) {
			t.Fatalf("ssh -N -L does not listen on %s:\n%s", f.addr, f.stderr.String())
		}
	}
}

// waitStderr waits until ssh has written want to its standard error.
func (f *localForward) waitStderr(t *testing.T, want string) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(f.stderr.String(), want) {
		if time.Now().After(deadline) {
			t.Fatalf("ssh -N -L did not say %q:\n%s", want, f.stderr.String())
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// skipIfKeyIsTooOpen ends the test as skipped when out shows an OpenSSH
// program refusing to use the test's key because other accounts can read its
// file. That is the permissions the temporary directory came with, not the
// server; and the key is the test's own, so nothing is being passed over.
func skipIfKeyIsTooOpen(t *testing.T, out string) {
	t.Helper()
	lower := strings.ToLower(out)
	if !strings.Contains(lower, "unprotected private key file") && !strings.Contains(lower, "bad permissions") {
		return
	}
	t.Skipf("the OpenSSH client will not use the key the test wrote, as other accounts can read its file: "+
		"that is the permissions of the temporary directory %s, not the server.\n%s", os.TempDir(), out)
}

// runCmd runs a system command with the given stdin and returns its
// combined output.
func runCmd(t *testing.T, name string, stdin string, args ...string) (string, error) {
	t.Helper()
	cmd := exec.Command(name, args...)
	cmd.Stdin = strings.NewReader(stdin)
	var combined bytes.Buffer
	cmd.Stdout, cmd.Stderr = &combined, &combined
	err := cmd.Run()
	return combined.String(), err
}

// remotePath gives a path for the remote side of an SFTP transfer, in the
// form the OpenSSH client sends: forward slashes, and a leading slash in
// front of a Windows drive letter.
func remotePath(path string) string {
	p := toSFTP(path)
	if runtime.GOOS == "windows" && len(p) > 1 && p[1] == ':' {
		return "/" + p
	}
	return p
}

// knownHosts writes a known_hosts file that pins key for host:port, the
// way OpenSSH records non-default ports.
func knownHosts(t *testing.T, host, port string, key ssh.PublicKey) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "known_hosts")
	line := "[" + host + "]:" + port + " " + strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))) + "\n"
	if err := os.WriteFile(path, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

// writeOpenSSHPrivateKey stores the key where the OpenSSH client can read
// it, in the format it expects.
func writeOpenSSHPrivateKey(t *testing.T, dir string, key testKey) string {
	t.Helper()
	block, err := ssh.MarshalPrivateKey(ed25519.PrivateKey(key.priv), "tailpaw test")
	if err != nil {
		t.Fatalf("MarshalPrivateKey: %v", err)
	}
	path := filepath.Join(dir, "id_ed25519")
	if err := os.WriteFile(path, pem.EncodeToMemory(block), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}
