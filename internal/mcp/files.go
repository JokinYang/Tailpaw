package mcp

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"strconv"
	"strings"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
)

// How much read_file returns: the plan's default, and the most it will in
// one call, since all of it lands in a model's context.
const (
	defaultReadFile = 1 << 20
	maxReadFile     = 8 << 20
)

// fileStat is a file or a directory as stat tells of it, and list_dir of
// each entry.
type fileStat struct {
	Name    string    `json:"name"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size" jsonschema:"in bytes; what a directory reports says little"`
	Mode    string    `json:"mode" jsonschema:"type and permissions, as ls -l prints them: drwxr-xr-x or -rw-r--r--"`
	ModTime time.Time `json:"mod_time" jsonschema:"when it was last modified, by the device's clock"`
}

// pathIn names a file on a device.
type pathIn struct {
	deviceArg
	Path string `json:"path" jsonschema:"a path on the device, as its own tools write it: C:\\Users\\x on Windows, /home/x elsewhere. A relative one is against the home directory of the user the agent runs as"`
}

// listDirIn is what list_dir takes.
type listDirIn struct {
	deviceArg
	Path string `json:"path,omitempty" jsonschema:"a directory on the device; empty means the home directory of the user the agent runs as"`
}

// listDirData is what list_dir returns.
type listDirData struct {
	Path    string     `json:"path" jsonschema:"the directory as it was asked for"`
	Entries []fileStat `json:"entries"`
}

// readFileIn is what read_file takes.
type readFileIn struct {
	pathIn
	MaxBytes int64 `json:"max_bytes,omitempty" jsonschema:"read at most this many bytes, from the start (the default is 1 MiB and the most is 8 MiB); beyond it the file is reported as truncated"`
	Raw      bool  `json:"raw,omitempty" jsonschema:"give data_base64, the exact bytes, rather than data as text"`
}

// readFileData is what read_file returns.
type readFileData struct {
	Path  string `json:"path"`
	Bytes int    `json:"bytes" jsonschema:"how many bytes were read"`
	// Truncated says the file goes on beyond what was read.
	Truncated bool `json:"truncated"`
	// Binary says the content holds NUL bytes, so it is not text: data is
	// left out rather than filled with noise.
	Binary   bool   `json:"binary"`
	Encoding string `json:"encoding,omitempty" jsonschema:"how data was decoded: utf-8 or gb18030"`
	Data     string `json:"data,omitempty" jsonschema:"the content as text, from the start"`
	// DataBase64 stands in for data, with raw.
	DataBase64 string `json:"data_base64,omitempty" jsonschema:"the bytes read, in base64; given instead of data when raw was asked for"`
	SHA256     string `json:"sha256" jsonschema:"of the bytes read"`
}

// writeFileIn is what write_file takes.
type writeFileIn struct {
	pathIn
	Data       string `json:"data,omitempty" jsonschema:"the file's content, as text (UTF-8); an existing file is replaced, and missing directories are made"`
	DataBase64 string `json:"data_base64,omitempty" jsonschema:"the content, as base64, when it is not text. Give one of data and data_base64"`
	Mode       string `json:"mode,omitempty" jsonschema:"permissions for a new file, octal as for chmod: \"644\" (the default), \"755\" or \"600\""`
}

// writeFileData is what write_file returns.
type writeFileData struct {
	Path   string `json:"path"`
	Bytes  int    `json:"bytes" jsonschema:"how many bytes were written"`
	SHA256 string `json:"sha256" jsonschema:"of what was written"`
}

// uploadIn is what upload takes.
type uploadIn struct {
	deviceArg
	Local     string `json:"local" jsonschema:"the file on this computer, where this server runs"`
	Remote    string `json:"remote" jsonschema:"where to put it on the device; missing directories are made"`
	Overwrite bool   `json:"overwrite,omitempty" jsonschema:"replace a remote file that is already there. Without it, one is an error rather than a silent replacement"`
}

// downloadIn is what download takes.
type downloadIn struct {
	deviceArg
	Remote string `json:"remote" jsonschema:"the file on the device"`
	Local  string `json:"local" jsonschema:"where to put it on this computer, where this server runs. A file there is replaced, and only once the download is complete"`
}

func addFileTools(srv *mcp.Server, s *server) {
	add(srv, s, tool{
		name:        "list_dir",
		description: "List a directory on a device: each entry's name, type, size, permissions and modification time. The paths are the device's, not this computer's.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in listDirIn) (listDirData, error) {
		dir := in.Path
		if dir == "" {
			dir = "."
		}
		var out listDirData
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			var entries []fs.FileInfo
			entries, err = sess.ListDir(ctx, sftpPath(dir))
			out = listDirData{Path: dir, Entries: []fileStat{}}
			for _, e := range entries {
				out.Entries = append(out.Entries, statOf(e))
			}
			return err
		})
		return out, err
	})

	add(srv, s, tool{
		name:        "read_file",
		description: "Read a file from a device, from the start: as text, decoded with the encoding named, or as base64 with raw. At most max_bytes are read (1 MiB by default), and truncated says whether the file goes on. A file that is not text comes back with binary true and no data: ask for raw, or use download.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in readFileIn) (readFileData, error) {
		if in.MaxBytes < 0 {
			return readFileData{}, refused("leave max_bytes out for the default, or give 0 or more", "max_bytes must not be negative")
		}
		if in.MaxBytes > maxReadFile {
			return readFileData{}, refused("use download for a whole file that large", "max_bytes is over the %d MiB read_file returns", maxReadFile>>20)
		}
		max := in.MaxBytes
		if max == 0 {
			max = defaultReadFile
		}
		var out readFileData
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			var data []byte
			data, out.Truncated, err = sess.ReadFile(ctx, sftpPath(in.Path), max)
			if err != nil {
				return err
			}
			sum := sha256.Sum256(data)
			out.Path, out.Bytes, out.SHA256 = in.Path, len(data), hex.EncodeToString(sum[:])
			// A NUL byte in what was read means no text was meant: the
			// first stretch of the file is enough to tell.
			head := data
			if len(head) > 8192 {
				head = head[:8192]
			}
			out.Binary = bytes.IndexByte(head, 0) >= 0
			switch {
			case in.Raw:
				out.DataBase64 = encodeBase64(data)
			case !out.Binary:
				decoded := client.Decode(data)
				out.Data, out.Encoding = decoded.Text, decoded.Encoding
			}
			return nil
		})
		return out, err
	})

	add(srv, s, tool{
		name:        "write_file",
		description: "Write a file on a device, creating the directories leading to it. An existing file is replaced. The content is data as text, or data_base64; at most 512 KiB in one call, as upload is for whole files. Paths are the device's, not this computer's.",
		destructive: true,
		idempotent:  true,
	}, func(ctx context.Context, s *server, in writeFileIn) (writeFileData, error) {
		data, err := content(in.Data, in.DataBase64)
		if err != nil {
			return writeFileData{}, err
		}
		mode, err := parseMode(in.Mode)
		if err != nil {
			return writeFileData{}, err
		}
		err = s.onDevice(ctx, in.Device, func(sess *client.Session) error {
			return sess.WriteFile(ctx, sftpPath(in.Path), data, mode)
		})
		if err != nil {
			return writeFileData{}, err
		}
		sum := sha256.Sum256(data)
		return writeFileData{Path: in.Path, Bytes: len(data), SHA256: hex.EncodeToString(sum[:])}, nil
	})

	add(srv, s, tool{
		name:        "stat",
		description: "Describe a file or a directory on a device: its name, type, size, permissions and modification time.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in pathIn) (fileStat, error) {
		var out fileStat
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			var info fs.FileInfo
			info, err = sess.Stat(ctx, sftpPath(in.Path))
			if err == nil {
				out = statOf(info)
			}
			return err
		})
		return out, err
	})

	add(srv, s, tool{
		name:        "upload",
		description: "Send a file from this computer, where this server runs, to a device. Returns how many bytes went, their SHA-256 and the path on the device.",
		destructive: true,
	}, func(ctx context.Context, s *server, in uploadIn) (client.TransferResult, error) {
		var out client.TransferResult
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			out, err = sess.Upload(ctx, in.Local, sftpPath(in.Remote), in.Overwrite)
			return err
		})
		return out, err
	})

	add(srv, s, tool{
		name:        "download",
		description: "Fetch a file from a device to this computer, where this server runs. Returns how many bytes came, their SHA-256 and the local path.",
		destructive: true,
		idempotent:  true,
	}, func(ctx context.Context, s *server, in downloadIn) (client.TransferResult, error) {
		var out client.TransferResult
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			out, err = sess.Download(ctx, sftpPath(in.Remote), in.Local)
			return err
		})
		return out, err
	})
}

// statOf is a file's info as the tools tell of it.
func statOf(info fs.FileInfo) fileStat {
	return fileStat{Name: info.Name(), IsDir: info.IsDir(), Size: info.Size(), Mode: info.Mode().String(), ModTime: info.ModTime()}
}

// sftpPath is a path as the device's file service takes it. On a Windows
// device, a drive path is absolute with a slash in front of it,
// "/C:/Users/x", and that is the spelling every device takes. Given
// without the slash, "C:\Users\x", the device gives it one itself since
// internal/sftpwire; an older device takes it for a relative one and
// looks for it under the session's home directory.
func sftpPath(p string) string {
	if len(p) >= 3 && isASCIILetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
		return "/" + strings.ReplaceAll(p, "\\", "/")
	}
	return p
}

func isASCIILetter(c byte) bool {
	return 'a' <= c && c <= 'z' || 'A' <= c && c <= 'Z'
}

// parseMode reads a file's permissions as three octal digits. Empty is what
// a new file gets when nobody says: readable by everyone, writable by its
// owner.
func parseMode(s string) (fs.FileMode, error) {
	if s == "" {
		return 0o644, nil
	}
	n, err := strconv.ParseUint(s, 8, 32)
	if err != nil || n > 0o777 {
		return 0, refused("mode is three octal digits, as in \"755\"", "mode %q is not a permission in octal", s)
	}
	return fs.FileMode(n), nil
}
