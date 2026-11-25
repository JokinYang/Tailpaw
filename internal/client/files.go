package client

import (
	"bytes"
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
//
// A path is written the way one writes it on the device: `C:\log.txt` on
// Windows, `/var/log/syslog` elsewhere, and a relative path is against
// the device user's home directory, as with OpenSSH's sftp. How the
// device's SFTP server spells an absolute path is its own affair, and is
// settled here (see sftpPath).

// fileChunk is how much a transfer moves, or a read reads, before it
// looks at whether it was asked to stop.
const fileChunk = 32 << 10

// partSuffix names the file an upload is written to before it is moved
// into place, so that an interrupted upload leaves no half file behind.
const partSuffix = ".tailpaw-part"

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

// remoteAbs reports whether p is absolute wherever the device runs: it
// starts with a slash or a backslash, or with a drive letter.
func remoteAbs(p string) bool {
	return strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\`) || len(p) >= 2 && p[1] == ':'
}

// hasDrive reports whether p starts with a drive: a letter and a colon
// that is followed by the end, a slash or a backslash. A colon after one
// letter is not rare in a Unix name, "/a:b", and is not a drive.
func hasDrive(p string) bool {
	if len(p) < 2 || p[1] != ':' || !(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z') {
		return false
	}
	return len(p) == 2 || p[2] == '/' || p[2] == '\\'
}

// sftpPath is an absolute path as the device's SFTP server takes it.
//
// On Windows that is a path with a slash in front of the drive,
// "/C:/Users/x". The server works out what a path means the Unix way,
// and that is the spelling it has always taken for an absolute one. It
// gives a "C:/Users/x" the slash itself too since internal/sftpwire, but
// a device may be older than that, and with the slash in front the
// server finds the file either way; it is also how the sftp of OpenSSH
// on Windows spells it. Without either, the path is taken as relative
// and joined onto the working directory, and what reaches the file
// system is "C:\Users\x\C:\Users\x".
//
// A path on a network share, "\\server\share\x", has no such spelling
// that the server gets right, so it is refused here with the reason,
// rather than fail on the device with one that says nothing.
func sftpPath(p string) (string, error) {
	p = strings.ReplaceAll(p, `\`, "/")
	if hasDrive(p) {
		return "/" + path.Clean(p), nil
	}
	if strings.HasPrefix(p, "//") {
		return "", fail(ErrInvalid, "%s is on a network share, which a Windows device's file service does not reach; map the share to a drive letter there, or copy the file with a command", p)
	}
	return path.Clean(p), nil
}

// nativePath is a path the device's SFTP server answered, written the way
// a person on the device would write it: "/C:/Users/x" is "C:\Users\x".
// Anything else is as it was.
func nativePath(p string) string {
	if len(p) >= 3 && p[0] == '/' && hasDrive(p[1:]) {
		return strings.ReplaceAll(p[1:], "/", `\`)
	}
	return p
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
	if !remoteAbs(p) {
		return s.joinWorking(p, sf)
	}
	abs, err := sftpPath(p)
	if err != nil {
		return "", err
	}
	// The device may spell it another way, through a symbolic link or a
	// different case on Windows: its spelling is what is asked for below.
	if real, err := sf.RealPath(abs); err == nil {
		return real, nil
	}
	return abs, nil
}

// joinWorking makes a relative path absolute against the device's working
// directory, as the device reports it.
func (s *Session) joinWorking(p string, sf *sftp.Client) (string, error) {
	cwd, err := sf.Getwd()
	if err != nil {
		return "", fileErr(err, "the working directory")
	}
	return path.Join(strings.ReplaceAll(cwd, `\`, "/"), strings.ReplaceAll(p, `\`, "/")), nil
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
	if errors.Is(err, os.ErrPermission) || errors.Is(err, fs.ErrPermission) {
		return failWith(err, ErrFile, "%s: permission denied", what)
	}
	return failWith(err, ErrFile, "%s: %v", what, err)
}

// ListDir lists a directory.
func (s *Session) ListDir(ctx context.Context, dir string) ([]fs.FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, AsError(err)
	}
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
		return nil, fileErr(err, "listing %s", nativePath(p))
	}
	return entries, nil
}

// Stat describes a file.
func (s *Session) Stat(ctx context.Context, p string) (fs.FileInfo, error) {
	if err := ctx.Err(); err != nil {
		return nil, AsError(err)
	}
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
		return nil, fileErr(err, "stat %s", nativePath(abs))
	}
	return info, nil
}

// ReadFile reads at most max bytes of a file (all of it when max is not
// positive). More is reported, not silently dropped. It ends early, with
// ctx's error, when ctx ends.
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
		return nil, false, fileErr(err, "opening %s", nativePath(abs))
	}
	defer f.Close() //nolint:errcheck // read-only
	limit := max
	if limit <= 0 {
		limit = 1<<62 - 1
	}
	data, err = readChunked(ctx, f, limit+1)
	if err != nil {
		return nil, false, asCanceled(err, fileErr(err, "reading %s", nativePath(abs)))
	}
	if max > 0 && int64(len(data)) > max {
		return data[:max], true, nil
	}
	return data, false, nil
}

// WriteFile writes a file, creating the directories leading to it, with the
// given permissions when it is new. The file is written whole: it is
// moved into place once all of it is on the device, so an interrupted
// write leaves what was there, or nothing.
func (s *Session) WriteFile(ctx context.Context, p string, data []byte, mode fs.FileMode) error {
	_, err := s.upload(ctx, bytes.NewReader(data), p, true, mode.Perm())
	return err
}

// resolveForWrite is resolve for a path that may not exist yet.
func (s *Session) resolveForWrite(p string) (string, error) {
	if p == "" {
		return "", fail(ErrInvalid, "the path is empty")
	}
	sf, err := s.files()
	if err != nil {
		return "", err
	}
	if !remoteAbs(p) {
		return s.joinWorking(p, sf)
	}
	return sftpPath(p)
}

// mkdirAll creates a directory and its parents on the device. The root,
// and the root of a drive ("/C:", as the device spells it), are where the
// recursion stops: they are there, and cannot be made.
func mkdirAll(sf *sftp.Client, dir string) error {
	if dir == "" || dir == "/" || dir == "." || strings.HasSuffix(dir, ":") {
		return nil
	}
	if info, err := sf.Stat(dir); err == nil {
		if !info.IsDir() {
			return fail(ErrFile, "%s exists and is not a directory", nativePath(dir))
		}
		return nil
	}
	if err := mkdirAll(sf, path.Dir(dir)); err != nil {
		return err
	}
	if err := sf.Mkdir(dir); err != nil && !errors.Is(err, os.ErrExist) {
		return fileErr(err, "creating directory %s", nativePath(dir))
	}
	return nil
}

// TransferResult describes a finished transfer.
type TransferResult struct {
	Bytes  int64  `json:"bytes"`
	SHA256 string `json:"sha256"`
	// Path is where the file ended up: the device's path for an upload,
	// the local one for a download.
	Path string `json:"path"`
}

// Upload sends a local file to the device. Without overwrite, an existing
// remote file is an error rather than a silent replacement. The file is
// written under a temporary name and moved into place once it is whole,
// so stopping the upload midway leaves the remote file as it was. It ends
// early, with ctx's error, when ctx ends.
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
	res, err := s.upload(ctx, src, remote, overwrite, info.Mode().Perm())
	if err == nil {
		res.Path = nativePath(res.Path)
	}
	return res, err
}

// upload is Upload for a source that is already open; WriteFile is this
// with a byte slice. A new file gets mode (0644 when that is zero); a
// file that is replaced keeps the permissions it had, as writing into it
// in place would.
func (s *Session) upload(ctx context.Context, src io.Reader, remote string, overwrite bool, mode fs.FileMode) (TransferResult, error) {
	abs, err := s.resolveForWrite(remote)
	if err != nil {
		return TransferResult{}, err
	}
	sf, err := s.files()
	if err != nil {
		return TransferResult{}, err
	}
	if info, serr := sf.Stat(abs); serr == nil {
		if !overwrite {
			return TransferResult{}, fail(ErrFile, "%s already exists on the device; pass overwrite to replace it", nativePath(abs))
		}
		if !info.IsDir() {
			mode = info.Mode().Perm()
		}
	} else if mode == 0 {
		mode = 0o644
	}
	if err := mkdirAll(sf, path.Dir(abs)); err != nil {
		return TransferResult{}, err
	}
	part := abs + partSuffix
	f, err := sf.OpenFile(part, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return TransferResult{}, fileErr(err, "writing %s", nativePath(abs))
	}
	// pkg/sftp takes the permissions as a separate request after the open.
	if mode != 0 {
		if err := f.Chmod(mode); err != nil {
			f.Close()       //nolint:errcheck
			sf.Remove(part) //nolint:errcheck // best effort
			return TransferResult{}, fileErr(err, "setting the mode of %s", nativePath(abs))
		}
	}
	hash := sha256.New()
	n, err := copyChunked(ctx, io.MultiWriter(f, hash), src)
	if err == nil {
		err = f.Close()
	} else {
		f.Close() //nolint:errcheck // already failing
	}
	if err == nil {
		err = sf.PosixRename(part, abs) // it replaces what is there
	}
	if err != nil {
		sf.Remove(part) //nolint:errcheck // best effort; the file in place is untouched
		return TransferResult{}, asCanceled(err, fileErr(err, "uploading to %s", nativePath(abs)))
	}
	return TransferResult{Bytes: n, SHA256: hex.EncodeToString(hash.Sum(nil)), Path: abs}, nil
}

// Download fetches a remote file, writing it through a temporary file so
// that an interrupted transfer does not leave a half file in its place.
// It ends early, with ctx's error, when ctx ends.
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
		return TransferResult{}, fileErr(err, "opening %s", nativePath(abs))
	}
	defer f.Close() //nolint:errcheck // read-only
	if dir := filepath.Dir(local); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return TransferResult{}, failWith(err, ErrFile, "creating %s: %v", dir, err)
		}
	}
	tmp := filepath.Join(filepath.Dir(local), "."+filepath.Base(local)+partSuffix)
	out, err := os.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		return TransferResult{}, failWith(err, ErrFile, "creating %s: %v", tmp, err)
	}
	hash := sha256.New()
	n, err := copyChunked(ctx, io.MultiWriter(out, hash), f)
	if cerr := out.Close(); err == nil {
		err = cerr
	}
	if err == nil {
		err = os.Rename(tmp, local)
	}
	if err != nil {
		os.Remove(tmp) //nolint:errcheck // best effort
		return TransferResult{}, asCanceled(err, fileErr(err, "downloading %s to %s", nativePath(abs), local))
	}
	return TransferResult{Bytes: n, SHA256: hex.EncodeToString(hash.Sum(nil)), Path: local}, nil
}

// readChunked reads r into memory, at most limit bytes, and stops with
// ctx's error when ctx ends.
func readChunked(ctx context.Context, r io.Reader, limit int64) ([]byte, error) {
	var out bytes.Buffer
	err := eachChunk(ctx, func(buf []byte) (int, error) {
		if int64(out.Len()) >= limit {
			return 0, io.EOF
		}
		n, err := r.Read(buf[:min(int64(len(buf)), limit-int64(out.Len()))])
		out.Write(buf[:n])
		return n, err
	})
	return out.Bytes(), err
}

// copyChunked copies src to dst a chunk at a time, and stops with ctx's
// error when ctx ends.
func copyChunked(ctx context.Context, dst io.Writer, src io.Reader) (int64, error) {
	var n int64
	err := eachChunk(ctx, func(buf []byte) (int, error) {
		nr, err := src.Read(buf)
		if nr > 0 {
			nw, werr := dst.Write(buf[:nr])
			n += int64(nw)
			if werr != nil {
				return nw, werr
			}
		}
		return nr, err
	})
	return n, err
}

// eachChunk calls step with a buffer until it is done, looking at ctx
// before each one: a transfer of any length can be stopped, in the time
// one chunk takes.
func eachChunk(ctx context.Context, step func(buf []byte) (int, error)) error {
	buf := make([]byte, fileChunk)
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		_, err := step(buf)
		if err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
	}
}

// asCanceled is wrapped, unless the call was canceled: then it is ctx's
// error, which says so.
func asCanceled(err, wrapped error) error {
	if errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return AsError(err)
	}
	return wrapped
}
