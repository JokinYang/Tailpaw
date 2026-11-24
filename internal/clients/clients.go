// Package clients keeps the public keys allowed to log in to the agent, and
// the pairing window through which another one can be added.
//
// An enrolled key is the whole identity on the SSH layer: whoever holds its
// private half gets a session, from wherever they connect. The file is
// written atomically and read back at startup, so a crash cannot leave it
// half-edited.
package clients

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/ssh"
)

// MaxPairingAttempts is how many wrong pairing codes are tolerated before
// the current one stops working, right or wrong.
const MaxPairingAttempts = 5

// ValidName reports whether name can name a client or a device: 1 to 63
// ASCII characters among letters, digits, '-', '_' and '.', starting and
// ending with a letter or a digit. It is also usable as a file name and as
// a command-line argument without quoting.
func ValidName(name string) error {
	if len(name) == 0 || len(name) > 63 {
		return fmt.Errorf("clients: name %q must have 1 to 63 characters", name)
	}
	for i := 0; i < len(name); i++ {
		c := name[i]
		if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.' {
			if i == 0 || i == len(name)-1 {
				if c == '-' || c == '_' || c == '.' {
					return fmt.Errorf("clients: name %q must start and end with a letter or a digit", name)
				}
			}
			continue
		}
		return fmt.Errorf("clients: name %q may only contain letters, digits, '-', '_' and '.'", name)
	}
	return nil
}

// Client is one enrolled public key.
type Client struct {
	Name        string    `json:"name"`
	PublicKey   string    `json:"public_key"`  // OpenSSH authorized_keys format
	Fingerprint string    `json:"fingerprint"` // SHA256:...
	Created     time.Time `json:"created"`
	// Via is how the key was enrolled: "tunnel" or "pairing".
	Via string `json:"via"`
}

type fileFormat struct {
	Version int      `json:"version"`
	Clients []Client `json:"clients"`
}

// Store holds the enrolled keys and the pairing state.
type Store struct {
	mu   sync.Mutex
	path string
	list []Client
	now  func() time.Time

	// windowUntil is when the pairing window closes. The window is the
	// only state that is not persisted: a restart closes it.
	windowUntil time.Time
	codeHash    []byte // SHA-256 of the current pairing code
	codeUntil   time.Time
	codeTries   int
	codeUsed    bool
}

// Open loads the store at path, creating it if absent. An empty path gives
// a store that is never written.
func Open(path string) (*Store, error) {
	s := &Store{path: path, now: time.Now}
	if path == "" {
		return s, nil
	}
	data, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return s, nil
	}
	if err != nil {
		return nil, err
	}
	var f fileFormat
	if len(data) == 0 {
		return s, nil
	}
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("clients: parsing %s: %w", path, err)
	}
	if f.Version != 1 {
		return nil, fmt.Errorf("clients: %s has version %d, want 1", path, f.Version)
	}
	s.list = f.Clients
	return s, nil
}

// List returns the enrolled clients, oldest first.
func (s *Store) List() []Client {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]Client(nil), s.list...)
}

// Count returns how many clients are enrolled.
func (s *Store) Count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.list)
}

// Lookup finds the client enrolled with exactly this key.
func (s *Store) Lookup(key ssh.PublicKey) (Client, bool) {
	return s.byFingerprint(ssh.FingerprintSHA256(key))
}

// ByFingerprint finds a client by its SHA-256 fingerprint.
func (s *Store) ByFingerprint(fingerprint string) (Client, bool) {
	return s.byFingerprint(fingerprint)
}

func (s *Store) byFingerprint(fingerprint string) (Client, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.list {
		if c.Fingerprint == fingerprint {
			return c, true
		}
	}
	return Client{}, false
}

// Add enrolls key under name. A key that is already enrolled keeps its
// record; only the name and the origin are brought up to date. An empty
// name is replaced by one derived from the key.
func (s *Store) Add(key ssh.PublicKey, name, via string) (Client, error) {
	c := Client{
		Name:        name,
		PublicKey:   strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))),
		Fingerprint: ssh.FingerprintSHA256(key),
		Created:     s.now().UTC(),
		Via:         via,
	}
	if c.Name == "" {
		c.Name = "client-" + keyTag(key)
	}
	if err := ValidName(c.Name); err != nil {
		return Client{}, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, existing := range s.list {
		if existing.Fingerprint == c.Fingerprint {
			if name != "" {
				s.list[i].Name = c.Name
			}
			if via != "" {
				s.list[i].Via = via
			}
			return s.list[i], s.saveLocked()
		}
	}
	s.list = append(s.list, c)
	return c, s.saveLocked()
}

// Remove forgets the client with this fingerprint and reports whether there
// was one.
func (s *Store) Remove(fingerprint string) (Client, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range s.list {
		if c.Fingerprint == fingerprint {
			s.list = append(s.list[:i:i], s.list[i+1:]...)
			return c, true, s.saveLocked()
		}
	}
	return Client{}, false, nil
}

func (s *Store) saveLocked() error {
	if s.path == "" {
		return nil
	}
	data, err := json.MarshalIndent(fileFormat{Version: 1, Clients: s.list}, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	tmp, err := os.CreateTemp(filepath.Dir(s.path), filepath.Base(s.path)+".*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // a no-op once the rename below succeeded
	if _, err := tmp.Write(data); err == nil {
		err = tmp.Close()
	} else {
		tmp.Close()
	}
	if err == nil {
		err = os.Chmod(tmpName, 0o600)
	}
	if err == nil {
		err = os.Rename(tmpName, s.path)
	}
	return err
}

// PairingStatus describes the pairing window, for status displays.
type PairingStatus struct {
	WindowOpen    bool      `json:"window_open"`
	WindowUntil   time.Time `json:"window_until"`
	CodeExpires   time.Time `json:"code_expires"`
	AttemptsLeft  int       `json:"attempts_left"`
	CodeAvailable bool      `json:"code_available"`
}

// Unpaired reports whether nobody has enrolled yet. Until someone has, the
// first key that arrives through the tunnel is enrolled without ceremony:
// reaching the tunnel at all requires the pairing string.
func (s *Store) Unpaired() bool {
	return s.Count() == 0
}

// PairingWindowOpen reports whether a pairing window is open.
func (s *Store) PairingWindowOpen() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.now().Before(s.windowUntil)
}

// EnrollmentOpen reports whether an unknown key arriving through the
// tunnel may enroll: nobody has paired yet, or a pairing window is open.
func (s *Store) EnrollmentOpen() bool {
	return s.Unpaired() || s.PairingWindowOpen()
}

// OpenPairing opens a window in which another client can enroll and
// returns the pairing code a client needs when it connects over the LAN.
// The code works once, within codeTTL, and stops working after
// MaxPairingAttempts wrong guesses.
func (s *Store) OpenPairing(window, codeTTL time.Duration) (code string, expires time.Time) {
	var buf [4]byte
	_, _ = rand.Read(buf[:]) // crypto/rand.Read never fails on supported platforms
	code = fmt.Sprintf("%06d", binary.BigEndian.Uint32(buf[:])%1000000)
	sum := sha256.Sum256([]byte(code))
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	s.windowUntil = now.Add(window)
	s.codeHash, s.codeUntil, s.codeTries, s.codeUsed = sum[:], now.Add(codeTTL), 0, false
	return code, s.codeUntil
}

// ClosePairing closes the window and voids the code.
func (s *Store) ClosePairing() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.windowUntil, s.codeUntil, s.codeHash = time.Time{}, time.Time{}, nil
}

// CheckPairingCode reports whether code is the current one. Only its hash
// is stored and the comparison is constant-time, and a wrong guess counts
// against the attempt limit whether or not it is followed by a right one.
func (s *Store) CheckPairingCode(code string) bool {
	sum := sha256.Sum256([]byte(code))
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.codeHash == nil || s.codeUsed || s.codeTries >= MaxPairingAttempts || s.now().After(s.codeUntil) {
		return false
	}
	s.codeTries++
	if subtle.ConstantTimeCompare(sum[:], s.codeHash) != 1 {
		return false
	}
	s.codeUsed = true
	return true
}

// PairingStatus reports the state of the window.
func (s *Store) PairingStatus() PairingStatus {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	st := PairingStatus{
		WindowOpen:    now.Before(s.windowUntil),
		WindowUntil:   s.windowUntil,
		CodeExpires:   s.codeUntil,
		AttemptsLeft:  MaxPairingAttempts - s.codeTries,
		CodeAvailable: s.codeHash != nil && !s.codeUsed && now.Before(s.codeUntil),
	}
	if st.AttemptsLeft < 0 {
		st.AttemptsLeft = 0
	}
	return st
}

// keyTag is a short, name-safe tag for a public key: the first eight hex
// digits of its hash. The fingerprint itself cannot serve, as base64 brings
// "+" and "/" that names may not contain.
func keyTag(key ssh.PublicKey) string {
	sum := sha256.Sum256(key.Marshal())
	return hex.EncodeToString(sum[:])[:8]
}
