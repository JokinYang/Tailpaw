// Package clients keeps the public keys allowed to log in to the agent, and
// the pairing window through which another one can be added.
//
// An enrolled key is the whole identity on the SSH layer: whoever holds its
// private half gets a session, from wherever they connect. The file is
// written atomically and read back at startup, so a crash cannot leave it
// half-edited.
package clients

import (
	"context"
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
	// Paired says a client has enrolled at some time. It outlives the
	// clients: forgetting the last of them does not take the device back
	// to its first day.
	Paired bool `json:"paired,omitempty"`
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
	paired      bool   // a client has enrolled at some time
	codeHash    []byte // SHA-256 of the current pairing code
	codeUntil   time.Time
	codeTries   int
	codeUsed    bool
	// approver decides on keys that present the code; nil means nobody is
	// at the device to confirm them.
	approver EnrollApprover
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
	s.list, s.paired = f.Clients, f.Paired || len(f.Clients) > 0 // a file from before the flag has clients or has none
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

// Enrolled reports whether the client with this key fingerprint is enrolled.
// The fingerprint is the SHA-256 of the public key's wire form, as LAN
// discovery probes carry it.
func (s *Store) Enrolled(fp [32]byte) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, c := range s.list {
		pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(c.PublicKey))
		if err == nil && sha256.Sum256(pub.Marshal()) == fp {
			return true
		}
	}
	return false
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
// name is replaced by one derived from the key. A name another client has
// is made distinct with a number, since commands such as `agent revoke`
// take a name.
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
	s.paired = true
	for i, existing := range s.list {
		if existing.Fingerprint == c.Fingerprint {
			if name != "" {
				s.list[i].Name = s.uniqueNameLocked(c.Name, c.Fingerprint)
			}
			if via != "" {
				s.list[i].Via = via
			}
			return s.list[i], s.saveLocked()
		}
	}
	c.Name = s.uniqueNameLocked(c.Name, c.Fingerprint)
	s.list = append(s.list, c)
	return c, s.saveLocked()
}

// uniqueNameLocked is name, or name with a number on it while another
// client has it: "laptop", "laptop-2", "laptop-3". The client with
// fingerprint keeps its own name. s.mu is held.
func (s *Store) uniqueNameLocked(name, fingerprint string) string {
	if !s.nameTakenLocked(name, fingerprint) {
		return name
	}
	for n := 2; ; n++ {
		candidate := fmt.Sprintf("%s-%d", name, n)
		if ValidName(candidate) == nil && !s.nameTakenLocked(candidate, fingerprint) {
			return candidate
		}
	}
}

// nameTakenLocked reports whether a client other than fingerprint is called name.
func (s *Store) nameTakenLocked(name, fingerprint string) bool {
	for _, c := range s.list {
		if c.Name == name && c.Fingerprint != fingerprint {
			return true
		}
	}
	return false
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
	data, err := json.MarshalIndent(fileFormat{Version: 1, Clients: s.list, Paired: s.paired}, "", "  ")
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
	// AutoApprove says a key that presents the code is enrolled at once.
	// False means someone at the device confirms each key, or would; see
	// Attended.
	AutoApprove bool `json:"auto_approve"`
	// Attended says someone is at the device to confirm keys. A window
	// that is open with neither is a window nobody can get through.
	Attended bool `json:"attended"`
}

// Unpaired reports whether the device is on its first day, with nobody
// enrolled yet. Only then is the first key that arrives through the tunnel
// enrolled without ceremony: reaching the tunnel at all requires the
// pairing string.
//
// It stays false once anyone has enrolled, however many clients are
// removed afterwards. A revoked client still holds the pairing string, so
// a device that went back to "unpaired" when its last client was revoked
// would let that client straight back in; only Reset starts over.
func (s *Store) Unpaired() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return !s.paired
}

// Reset forgets every client, and the device's memory of having been
// paired: the next key to arrive through a tunnel is enrolled as on a
// device's first day. It is for a device whose clients were all lost.
func (s *Store) Reset() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.list, s.paired = nil, false
	return s.saveLocked()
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
	s.approver = nil
}

// ClearApprover forgets a if it is still the one deciding, as when the
// terminal that confirmed keys went away.
func (s *Store) ClearApprover(a EnrollApprover) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.approver == a {
		s.approver = nil
	}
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
	_, st.AutoApprove = s.approver.(ApproveAll)
	st.Attended = s.approver != nil && !st.AutoApprove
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

// EnrollRequest is a key asking to enroll with the pairing code. The code
// proves whoever asks got it from the device's operator; it does not say
// which key that was, so the operator gets to see the key and decide.
type EnrollRequest struct {
	// Name is what the client asked to be called.
	Name string
	// Fingerprint is the key's SHA-256 fingerprint, "SHA256:…", in the form
	// the client prints and `tailpaw agent pair` shows.
	Fingerprint string
	// PublicKey is the key itself.
	PublicKey ssh.PublicKey
	// Remote is where the request came from.
	Remote string
}

// EnrollApprover decides whether a key that presented the pairing code may
// enroll. Approve must answer within ctx; one that does not counts as a
// refusal.
type EnrollApprover interface {
	Approve(ctx context.Context, req EnrollRequest) bool
}

// ApproveAll enrolls every key that presents the code. It is for a device
// whose operator has decided that the code is proof enough, such as one
// with nobody at its console, and for a window that an enrolled client
// opened remotely.
type ApproveAll struct{}

// Approve reports true.
func (ApproveAll) Approve(context.Context, EnrollRequest) bool { return true }

// EnrollDecision is what came of a request to enroll.
type EnrollDecision int

const (
	// EnrollApproved is a yes from the device.
	EnrollApproved EnrollDecision = iota
	// EnrollRefused is a no.
	EnrollRefused
	// EnrollUnattended is nobody to ask: no window is open, or the one
	// that is has nobody at the device confirming keys.
	EnrollUnattended
)

// SetApprover makes a the one who decides on keys that present the
// pairing code. Nil leaves requests unattended, which refuses them.
func (s *Store) SetApprover(a EnrollApprover) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.approver = a
}

// Approver is who decides on enrollment requests now.
func (s *Store) Approver() EnrollApprover {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.approver
}

// DecideEnroll asks the approver about req. It is EnrollUnattended when
// no pairing window is open or nobody is set to approve.
func (s *Store) DecideEnroll(ctx context.Context, req EnrollRequest) EnrollDecision {
	s.mu.Lock()
	open := s.now().Before(s.windowUntil)
	a := s.approver
	s.mu.Unlock()
	if !open || a == nil {
		return EnrollUnattended
	}
	if a.Approve(ctx, req) {
		return EnrollApproved
	}
	return EnrollRefused
}
