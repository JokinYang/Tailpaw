package client

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"strings"

	"github.com/pkg/sftp"
)

// Files are reached through SFTP over the same SSH connection, with the
// device user's own permissions.

// files returns the session's SFTP client, opening it on first use.
func (s *Session) files() (*sftp.Client, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sftp == nil {
		sf, err := sftp.NewClient(s.ssh)
		if err != nil {
			return nil, failWith(err, ErrRemote, "opening SFTP on the device: %v", err)
		}
		s.sftp = sf
	}
	return s.sftp, nil
}

// remoteAbs reports whether p is absolute on the device whatever the
// platform: a slash at the front (Unix, and what an SFTP server on Windows
// answers), or a drive letter.
func remoteAbs(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || len(p) >= 2 && p[1] == ':'
}

// resolve makes a path absolute on the device: relative paths are against
// the SFTP working directory, as with OpenSSH's sftp. It works for a path
// that does not exist yet, so that the error about it names the path.
func (s *Session) resolve(p string) (string, error) {
	if p == "" {
		return "", fail(ErrInvalid, "the path is empty")
	}
	sf, err := s.files()
	if err != nil {
		return "", err
	}
	abs, err := sf.RealPath(p)
	if err == nil {
		return abs, nil
	}
	if remoteAbs(p) {
		return p, nil
	}
	cwd, err := sf.Getwd()
	if err != nil {
		return "", fileErr(err, "resolving %s", p)
	}
	return joinRemote(cwd, p), nil
}

// joinRemote joins a relative path onto cwd, a working directory the device
// reported. One that starts with a drive letter, "C:\Users\x", is Windows
// speaking and gets backslashes; anything else is a slash-separated path,
// which is also what an SFTP server on Windows answers ("/C:/Users/x").
func joinRemote(cwd, p string) string {
	if len(cwd) >= 2 && cwd[1] == ':' {
		p = strings.ReplaceAll(p, "/", `\`)
		return filepath.Join(filepath.FromSlash(cwd), p)
	}
	return path.Join(strings.ReplaceAll(cwd, `\`, "/"), p)
}

// fileErr wraps a file-level failure, naming a missing file as such.
func fileErr(err error, format string, args ...any) error {
	if err == nil {
		return nil
	}
	what := fmt.Sprintf(format, args...)
	if errors.Is(err, os.ErrNotExist) || errors.Is(err, fs.ErrNotExist) {
		return failWith(err, ErrFile, "%s: no such file", what)
	}
	return failWith(err, ErrFile, "%s: %v", what, err)
}

// ListDir lists a directory.
func (s *Session) ListDir(ctx context.Context, dir string) ([]fs.FileInfo, error) {
	p, err := s.resolve(dir)
	if err != nil {
		return nil, err
	}
	sf, err := s.files()
	if err != nil {
		return nil, err
	}
	entries, err := sf.ReadDir(p)
	if err != nil {
		return nil, fileErr(err, "listing %s", p)
	}
	return entries, nil
}

// Stat describes a file.
func (s *Session) Stat(ctx context.Context, p string) (fs.FileInfo, error) {
	abs, err := s.resolve(p)
	if err != nil {
		return nil, err
	}
	sf, err := s.files()
	if err != nil {
		return nil, err
	}
	info, err := sf.Stat(abs)
	if err != nil {
		return nil, fileErr(err, "stat %s", abs)
	}
	return info, nil
}

// ReadFile reads at most max bytes of a file (all of it when max is not
// positive). More is reported, not silently dropped.
func (s *Session) ReadFile(ctx context.Context, p string, max int64) (data []byte, truncated bool, err error) {
	abs, err := s.resolve(p)
	if err != nil {
		return nil, false, err
	}
	sf, err := s.files()
	if err != nil {
		return nil, false, err
	}
	f, err := sf.Open(abs)
	if err != nil {
		return nil, false, fileErr(err, "opening %s", abs)
	}
	defer f.Close() //nolint:errcheck // read-only
	if max > 0 {
		data, err = io.ReadAll(io.LimitReader(f, max+1))
	} else {
		data, err = io.ReadAll(f)
	}
	if err != nil {
		return nil, false, fileErr(err, "reading %s", abs)
	}
	if max > 0 && int64(len(data)) > max {
		return data[:max], true, nil
	}
	return data, false, nil
}

// WriteFile writes a file, creating the directories leading to it, with the
// given permissions when it is new.
func (s *Session) WriteFile(ctx context.Context, p string, data []byte, mode fs.FileMode) error {
	abs, err := s.resolveForWrite(p)
	if err != nil {
		return err
	}
	sf, err := s.files()
	if err != nil {
		return err
	}
	if err := mkdirAll(sf, path.Dir(abs)); err != nil {
		return err
	}
	f, err := sf.OpenFile(abs, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fileErr(err, "writing %s", abs)
	}
	// pkg/sftp takes the permissions as a separate request after the open.
	if err := f.Chmod(mode.Perm()); err != nil {
		f.Close() //nolint:errcheck
		return fileErr(err, "setting the mode of %s", abs)
	}
	if _, err := f.Write(data); err != nil {
		f.Close() //nolint:errcheck
		return fileErr(err, "writing %s", abs)
	}
	if err := f.Close(); err != nil {
		return fileErr(err, "writing %s", abs)
	}
	return nil
}

// resolveForWrite is resolve for a path that may not exist yet.
func (s *Session) resolveForWrite(p string) (string, error) {
	if p == "" {
		return "", fail(ErrInvalid, "the path is empty")
	}
	if remoteAbs(p) {
		return cleanRemote(p), nil
	}
	sf, err := s.files()
	if err != nil {
		return "", err
	}
	cwd, err := sf.Getwd()
	if err != nil {
		return "", fileErr(err, "the working directory")
	}
	return joinRemote(cwd, p), nil
}

// cleanRemote tidies an absolute device path in its own separator:
// backslashes for a drive letter path, slashes otherwise.
func cleanRemote(p string) string {
	if len(p) >= 2 && p[1] == ':' {
		return filepath.Clean(strings.ReplaceAll(p, "/", `\`))
	}
	return path.Clean(strings.ReplaceAll(p, `\`, "/"))
}

// mkdirAll creates a directory and its parents on the device.
func mkdirAll(sf *sftp.Client, dir string) error {
	if dir == "" || dir == "/" || dir == "." {
		return nil
	}
	if info, err := sf.Stat(dir); err == nil {
		if !info.IsDir() {
			return fail(ErrFile, "%s exists and is not a directory", dir)
		}
		return nil
	}
	if err := mkdirAll(sf, path.Dir(dir)); err != nil {
		return err
	}
	if err := sf.Mkdir(dir); err != nil && !errors.Is(err, os.ErrExist) {
		return fileErr(err, "creating directory %s", dir)
	}
	return nil
}

// TransferResult describes a finished transfer.
type TransferResult struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	Path   string `json:"path"`
}

// Upload sends a local file to the device. Without overwrite, an existing
// remote file is an error rather than a silent replacement.
func (s *Session) Upload(ctx context.Context, local, remote string, overwrite bool) (TransferResult, error) {
	src, err := os.Open(local)
	if err != nil {
		return TransferResult{}, failWith(err, ErrFile, "opening %s: %v", local, err)
	}
	defer src.Close() //nolint:errcheck // read-only
	info, err := src.Stat()
	if err != nil || info.IsDir() {
		return TransferResult{}, fail(ErrFile, "%s is not a file", local)
	}
	abs, err := s.resolveForWrite(remote)
	if err != nil {
		return TransferResult{}, err
	}
	sf, err := s.files()
	if err != nil {
		return TransferResult{}, err
	}
	if !overwrite {
		if _, err := sf.Stat(abs); err == nil {
			return TransferResult{}, fail(ErrFile, "%s already exists on the device; pass overwrite", abs)
		}
	}
	if err := mkdirAll(sf, path.Dir(abs)); err != nil {
		return TransferResult{}, err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	if !overwrite {
		flags = os.O_WRONLY | os.O_CREATE | os.O_EXCL
	}
	f, err := sf.OpenFile(abs, flags)
	if err != nil {
		return TransferResult{}, fileErr(err, "writing %s", abs)
	}
	if err := f.Chmod(info.Mode().Perm()); err != nil {
		f.Close() //nolint:errcheck
		return TransferResult{}, fileErr(err, "setting the mode of %s", abs)
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(f, hash), src)
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return TransferResult{}, fileErr(err, "uploading to %s", abs)
	}
	return TransferResult{Bytes: n, SHA256: hex.EncodeToString(hash.Sum(nil)), Path: abs}, nil
}

// Download fetches a remote file, writing it through a temporary file so
// that an interrupted transfer does not leave a half file in its place.
func (s *Session) Download(ctx context.Context, remote, local string) (TransferResult, error) {
	abs, err := s.resolve(remote)
	if err != nil {
		return TransferResult{}, err
	}
	sf, err := s.files()
	if err != nil {
		return TransferResult{}, err
	}
	f, err := sf.Open(abs)
	if err != nil {
		return TransferResult{}, fileErr(err, "opening %s", abs)
	}
	defer f.Close() //nolint:errcheck // read-only
	if dir := filepath.Dir(local); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return TransferResult{}, failWith(err, ErrFile, "creating %s: %v", dir, err)
		}
	}
	tmp := local + ".tailpaw-part"
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return TransferResult{}, failWith(err, ErrFile, "creating %s: %v", tmp, err)
	}
	hash := sha256.New()
	n, err := io.Copy(io.MultiWriter(out, hash), f)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		os.Remove(tmp) //nolint:errcheck // best effort
		return TransferResult{}, failWith(err, ErrFile, "downloading %s: %v", abs, err)
	}
	if err := os.Rename(tmp, local); err != nil {
		os.Remove(tmp) //nolint:errcheck // best effort
		return TransferResult{}, failWith(err, ErrFile, "moving %s to %s: %v", tmp, local, err)
	}
	return TransferResult{Bytes: n, SHA256: hex.EncodeToString(hash.Sum(nil)), Path: local}, nil
}
