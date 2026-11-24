package sshserver

import (
	"bytes"
	"crypto/ed25519"
	"encoding/pem"
	"errors"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// TestHostKeyIsStableAcrossLoads checks that the host key survives a
// restart: clients pin it.
func TestHostKeyIsStableAcrossLoads(t *testing.T) {
	path := filepath.Join(t.TempDir(), "hostkey")
	first, err := LoadOrGenerateHostKey(path)
	if err != nil {
		t.Fatalf("first load: %v", err)
	}
	second, err := LoadOrGenerateHostKey(path)
	if err != nil {
		t.Fatalf("second load: %v", err)
	}
	if !sameKey(first.PublicKey(), second.PublicKey()) {
		t.Error("the host key changed between loads")
	}
	if got := HostKeyFingerprint(first.PublicKey()); !strings.HasPrefix(got, "SHA256:") {
		t.Errorf("fingerprint = %q", got)
	}
	data, err := os.ReadFile(path)
	if err != nil || !bytes.HasPrefix(data, []byte("-----BEGIN PRIVATE KEY-----")) {
		t.Errorf("key file = %q, %v; want a PKCS#8 PEM block", data, err)
	}
	if runtime.GOOS != "windows" {
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0o600 {
			t.Errorf("file mode = %v, %v; want 0600", info.Mode().Perm(), err)
		}
	}
	// With no path the key lives only in the process.
	a, _ := LoadOrGenerateHostKey("")
	b, _ := LoadOrGenerateHostKey("")
	if sameKey(a.PublicKey(), b.PublicKey()) {
		t.Error("two ephemeral keys are the same")
	}
}

// sameKey reports whether two public keys are the same key.
func sameKey(a, b ssh.PublicKey) bool {
	return bytes.Equal(a.Marshal(), b.Marshal())
}

// TestOpenSSHClientInterop drives the server with the system's own ssh and
// sftp, the way a person would.
func TestOpenSSHClientInterop(t *testing.T) {
	sshPath, err := exec.LookPath("ssh")
	if err != nil {
		t.Skip("no OpenSSH ssh client on this machine")
	}
	sftpPath, err := exec.LookPath("sftp")
	if err != nil {
		t.Skip("no OpenSSH sftp client on this machine")
	}

	ts := newTestServer(t, OriginLAN, nil)
	key := ts.enroll("laptop")
	dir := t.TempDir()
	keyPath := writeOpenSSHPrivateKey(t, dir, key)
	host, port, err := net.SplitHostPort(ts.addr)
	if err != nil {
		t.Fatal(err)
	}
	pinned := knownHosts(t, host, port, ts.hostKey)
	common := []string{"-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile=" + pinned,
		"-o", "ConnectTimeout=10", "-i", keyPath}
	sshArgs := append(append([]string{}, common...), "-p", port)
	sftpArgs := append(append([]string{}, common...), "-P", port)

	// A command, with its output and exit status.
	out, err := runCmd(t, sshPath, "", append(sshArgs, "laptop@"+host, script("echo interop-ok& exit 5", "echo interop-ok; exit 5"))...)
	var ee *exec.ExitError
	if !errors.As(err, &ee) || ee.ExitCode() != 5 || !strings.Contains(out, "interop-ok") {
		t.Errorf("ssh: %v\n%s", err, out)
	}

	// A host key the client does not expect is a hard failure.
	wrong := knownHosts(t, host, port, newTestKey(t).PublicKey())
	out, err = runCmd(t, sshPath, "", "-F", "none", "-o", "BatchMode=yes", "-o", "IdentitiesOnly=yes",
		"-o", "StrictHostKeyChecking=yes", "-o", "UserKnownHostsFile="+wrong, "-i", keyPath, "-p", port,
		"laptop@"+host, "echo no")
	if err == nil || !strings.Contains(out, "Host key verification failed") {
		t.Errorf("ssh with a wrong host key: %v\n%s", err, out)
	}

	// File transfer through SFTP, to and from an absolute path. The
	// OpenSSH client on Windows only treats a path as absolute when it
	// starts with a slash, so drive letters get one.
	content := []byte("tailpaw interop payload\n")
	local := filepath.Join(dir, "upload.bin")
	if err := os.WriteFile(local, content, 0o600); err != nil {
		t.Fatal(err)
	}
	remote := remotePath(filepath.Join(dir, "remote.bin"))
	download := filepath.Join(dir, "download.bin")
	batch := filepath.Join(dir, "sftp-batch")
	lines := []string{
		"put " + toSFTP(local) + " " + remote,
		"ls -l " + remote,
		"get " + remote + " " + toSFTP(download),
		"bye",
	}
	if err := os.WriteFile(batch, []byte(strings.Join(lines, "\n")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	out, err = runCmd(t, sftpPath, "", append(sftpArgs, "-b", batch, "laptop@"+host+":")...)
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
	out, err = runCmd(t, sshPath, "from-stdin\n", append(sshArgs, "laptop@"+host, script(`findstr /n "^"`, "cat"))...)
	if err != nil || !strings.Contains(out, "from-stdin") {
		t.Errorf("ssh with stdin: %v\n%s", err, out)
	}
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
