package agentinstall

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"runtime"
	"strings"
	"time"
	"unicode/utf8"

	"tailpaw/internal/agent"
	"tailpaw/internal/protocol"
)

// Mode is how the agent is started on the device.
type Mode string

const (
	// ModeUser starts the agent at login, in the logged-in user's session:
	// a Run registry value on Windows, a systemd user unit on Linux, a
	// LaunchAgent on macOS. It needs no administrator, and it is what debugging software with a
	// user interface needs.
	ModeUser Mode = "user"
	// ModeService registers a system service for unattended machines. It
	// needs an administrator on Windows and root elsewhere.
	ModeService Mode = "service"
)

// Names, ports and profiles the installer works with.
const (
	// Name is what the autostart entry, the service, the unit and the
	// firewall rules are called.
	Name = "Tailpaw"
	// ServiceDisplayName is how Windows lists the service.
	ServiceDisplayName = "Tailpaw Agent"

	// DefaultSSHPort and DefaultRelayPort are the ports of an agent
	// started without port flags.
	DefaultSSHPort   = 47474
	DefaultRelayPort = 47475

	// FirewallPrivate is Options.FirewallProfile's default: the rules apply
	// to Private and Domain networks. It is what a home or office network
	// should be set to, and what a direct Ethernet cable or a phone
	// hotspot usually is not.
	FirewallPrivate = "private,domain"
	// FirewallAny makes the rules apply to every network, Public ones
	// included.
	FirewallAny = "any"

	// SeverityOK, SeverityWarn and SeverityError are a Finding's severities.
	SeverityOK    = "ok"
	SeverityWarn  = "warn"
	SeverityError = "error"
)

// Errors a caller can tell apart with errors.Is.
var (
	// ErrNotElevated says a step needs an administrator. What it wraps
	// says which step, and how to run again.
	ErrNotElevated = errors.New("agentinstall: administrator rights are required")
	// ErrUnsupportedPlatform is returned on a platform that is none of
	// Windows, Linux and macOS.
	ErrUnsupportedPlatform = errors.New("agentinstall: unsupported platform, want Windows, Linux or macOS")
)

// Options configure an Installer.
type Options struct {
	// Exe is the absolute path of the tailpaw executable, the one the
	// autostart entry and the firewall rules should name. Empty means the
	// running one.
	Exe string
	// Mode selects user or service mode. Empty means ModeUser.
	Mode Mode
	// SSHPort is the TCP port of direct SSH. Zero means DefaultSSHPort.
	SSHPort int
	// RelayPort is the TCP and UDP port of the embedded relay. Zero means
	// DefaultRelayPort. The firewall rules cover SSHPort..RelayPort, for
	// TCP and for UDP alike: discovery answers on UDP at SSHPort.
	RelayPort int
	// DataDir is where the running agent keeps its data. Doctor reaches
	// the agent's control channel through it. Empty means the agent's
	// default, DefaultDataDir; in service mode, where the agent's own
	// profile is one nobody at the keyboard can easily name, ServiceDataDir.
	DataDir string
	// FirewallProfile is which Windows networks the firewall rules apply
	// to: FirewallPrivate (the default), FirewallAny, or a comma-separated
	// list of public, private and domain. Other platforms ignore it.
	FirewallProfile string
	// ServiceUser is, in service mode on Linux and macOS, the account the
	// agent runs as. Empty means root.
	ServiceUser string
	// DryRun lists everything that would be done without doing any of it.
	DryRun bool
}

// Action is one thing an Installer did or, in a dry run, would have done.
type Action struct {
	// Title says what the step is for.
	Title string `json:"title"`
	// Command is the step's full command line. A step that changes the
	// system through an interface instead, a registry value, a service or
	// a file, shows a command that does the same.
	Command string `json:"command,omitempty"`
	// Output is the head of what the command printed, when it failed.
	Output string `json:"output,omitempty"`
	// Err is why the step failed.
	Err string `json:"error,omitempty"`
	// Skipped is why the step was not done.
	Skipped string `json:"skipped,omitempty"`
}

// Report is what one Installer call did.
type Report struct {
	Platform string   `json:"platform"`
	Mode     Mode     `json:"mode"`
	Actions  []Action `json:"actions"`
	// Notes are the warnings and the follow-ups meant for the person at
	// the keyboard.
	Notes []string `json:"notes,omitempty"`
	// Started says the platform's manager was told to start the agent, and
	// is doing so: nobody else has to.
	Started bool `json:"-"`
}

// Failed returns the actions that failed.
func (r Report) Failed() []Action {
	var failed []Action
	for _, a := range r.Actions {
		if a.Err != "" {
			failed = append(failed, a)
		}
	}
	return failed
}

// Status is what Installed found.
type Status struct {
	// Mode is the mode the agent is installed in: ModeService when a
	// service is registered, else ModeUser when it starts at login, else
	// the mode that was asked for.
	Mode Mode `json:"mode"`
	// Autostart says the agent starts by itself.
	Autostart bool `json:"autostart"`
	// ServiceRunning says the agent is running now: by its service's state
	// in service mode, by the control channel's answer otherwise.
	ServiceRunning bool `json:"service_running"`
	// FirewallRules says nothing known keeps the LAN out: the Tailpaw
	// rules exist on Windows; on Linux it means no firewall manager is
	// active; on macOS, that the firewall is off or lets tailpaw in.
	FirewallRules bool `json:"firewall_rules"`
	// Exe is the executable the autostart entry or the service starts;
	// empty when there is none.
	Exe     string   `json:"exe,omitempty"`
	Details []string `json:"details,omitempty"`
}

// Finding is one thing Doctor found.
type Finding struct {
	// Severity is SeverityOK, SeverityWarn or SeverityError.
	Severity string `json:"severity"`
	// Title names the check, or what is wrong with it.
	Title string `json:"title"`
	// Detail explains the situation in plain words.
	Detail string `json:"detail,omitempty"`
	// Fix is what to do about it, a command where one exists.
	Fix string `json:"fix,omitempty"`
}

// DialControl connects to the control channel of the agent whose data is
// in dir.
type DialControl func(ctx context.Context, dataDir string) (*protocol.Conn, error)

// RunKey is the user's autostart list, the registry key
// HKCU\Software\Microsoft\Windows\CurrentVersion\Run: one command line per
// value. The real one is backed by golang.org/x/sys/windows/registry.
type RunKey interface {
	// Get returns the command line stored under name.
	Get(name string) (command string, exists bool, err error)
	// Set stores, or replaces, the command line under name.
	Set(name, command string) error
	// Delete removes name; removing what is not there is not an error.
	Delete(name string) error
}

// ServiceConfig is how the installer registers a Windows service.
type ServiceConfig struct {
	// DisplayName is how the service lists itself.
	DisplayName string
	// Description is the service's long text.
	Description string
	// DelayedAutoStart starts the service soon after the other automatic
	// ones, which gets the network up first.
	DelayedAutoStart bool
}

// ServiceStatus is a Windows service as its manager reports it.
type ServiceStatus struct {
	// Exists says the service is registered.
	Exists bool
	// Running says the service is running right now.
	Running bool
	// State is the manager's own word for the service's state, such as
	// "RUNNING", "STOPPED" or "START_PENDING".
	State string
	// Command is the service's command line: the program, quoted when it
	// needs it, followed by its arguments.
	Command string
}

// ServiceManager is the part of the Windows service manager the installer
// uses. The real one is golang.org/x/sys/windows/svc/mgr behind a query
// that works without an administrator.
type ServiceManager interface {
	// Status reports the service's state. A service that is not
	// registered is not an error.
	Status(name string) (ServiceStatus, error)
	// Create registers the service. exe and args become its command line,
	// which is also what it runs when it starts by itself.
	Create(name, exe string, args []string, cfg ServiceConfig) error
	// Reconfig makes an existing service match exe, args and cfg.
	Reconfig(name, exe string, args []string, cfg ServiceConfig) error
	Start(name string) error
	// Stop stops the service and returns once it has stopped.
	Stop(name string) error
	Delete(name string) error
}

// Probes are the platform facts an Installer needs. A nil field falls back
// to the real check.
type Probes struct {
	// IsElevated reports whether the process may change the system.
	IsElevated func() (bool, error)
	// ServiceExists and ServiceRunning report a Windows service's state.
	ServiceExists  func(ctx context.Context, name string) (bool, error)
	ServiceRunning func(ctx context.Context, name string) (bool, error)
	// AutostartValue returns the Windows Run value's command line and
	// whether it exists.
	AutostartValue func(ctx context.Context) (string, bool, error)
}

func (p *Probes) merge(q Probes) {
	if q.IsElevated != nil {
		p.IsElevated = q.IsElevated
	}
	if q.ServiceExists != nil {
		p.ServiceExists = q.ServiceExists
	}
	if q.ServiceRunning != nil {
		p.ServiceRunning = q.ServiceRunning
	}
	if q.AutostartValue != nil {
		p.AutostartValue = q.AutostartValue
	}
}

// fsHooks is the slice of the file system the installer writes through.
// Tests replace it with an in-memory one.
type fsHooks struct {
	mkdirAll  func(string, fs.FileMode) error
	writeFile func(string, []byte, fs.FileMode) error
	remove    func(string) error
	readFile  func(string) ([]byte, error)
}

func osFSHooks() fsHooks {
	return fsHooks{os.MkdirAll, os.WriteFile, os.Remove, os.ReadFile}
}

// Installer installs, uninstalls and inspects the agent's autostart and
// firewall setup on one platform. Build it with New. It holds no state
// between calls and is safe for concurrent use.
type Installer struct {
	opts     Options
	goos     string
	runner   Runner
	probes   Probes
	runKey   RunKey
	services ServiceManager
	elevated func() (bool, error)
	homeDir  string
	getenv   func(string) string
	user     string
	uid      int // on macOS, whose desktop session the agent runs in
	dial     DialControl
	// noControl skips the running agent's control channel.
	noControl bool
	fs        fsHooks
	// makeServiceDir makes the directory the service keeps its data in,
	// for the service account and administrators alone: the Windows and
	// macOS backends set it, and nothing else has to.
	makeServiceDir func(string) error
}

// installerOptions is what the options set, before New turns it into an
// Installer.
type installerOptions struct {
	goos      string
	runner    Runner
	probes    Probes
	runKey    RunKey
	services  ServiceManager
	homeDir   string
	getenv    func(string) string
	user      string
	uid       *int
	dial      DialControl
	noControl bool
	fs        *fsHooks
	// makeServiceDir replaces how the service's data directory is made
	// and protected. Tests use it.
	makeServiceDir func(string) error
}

// InstallerOption adds to what New builds. WithRunner and the probes let a
// caller supply its own ways of running commands and of asking the
// system; the rest of the injecting options serve the tests.
type InstallerOption func(*installerOptions)

// WithRunner runs commands through r instead of the real one.
func WithRunner(r Runner) InstallerOption { return func(o *installerOptions) { o.runner = r } }

// WithProbes asks p's questions through p. A nil field keeps the default.
// Options apply in order, so a later one wins.
func WithProbes(p Probes) InstallerOption { return func(o *installerOptions) { o.probes.merge(p) } }

// WithElevated answers "may the process change the system" through f.
func WithElevated(f func() (bool, error)) InstallerOption {
	return func(o *installerOptions) { o.probes.IsElevated = f }
}

// WithHomeDir places the user's systemd unit or LaunchAgent under dir instead of the current
// user's home directory.
func WithHomeDir(dir string) InstallerOption { return func(o *installerOptions) { o.homeDir = dir } }

// WithDialControl reaches the running agent's control channel through f.
// Doctor uses it; the default is the agent's own DialControl.
func WithDialControl(f DialControl) InstallerOption { return func(o *installerOptions) { o.dial = f } }

// WithRunKey stores the Windows autostart entry through k instead of the
// real registry.
func WithRunKey(k RunKey) InstallerOption { return func(o *installerOptions) { o.runKey = k } }

// WithServices manages the Windows service through s instead of the real
// service manager.
func WithServices(s ServiceManager) InstallerOption {
	return func(o *installerOptions) { o.services = s }
}

// WithoutControlChannel keeps Doctor and Installed from talking to the
// running agent, leaving them the ports a process has bound.
func WithoutControlChannel() InstallerOption { return func(o *installerOptions) { o.noControl = true } }

func withGOOS(goos string) InstallerOption { return func(o *installerOptions) { o.goos = goos } }
func withEnv(getenv func(string) string) InstallerOption {
	return func(o *installerOptions) { o.getenv = getenv }
}
func withUser(name string) InstallerOption { return func(o *installerOptions) { o.user = name } }
func withUID(uid int) InstallerOption      { return func(o *installerOptions) { o.uid = &uid } }
func withFiles(h fsHooks) InstallerOption  { return func(o *installerOptions) { o.fs = &h } }
func withMakeServiceDir(f func(string) error) InstallerOption {
	return func(o *installerOptions) { o.makeServiceDir = f }
}

// backendsFor holds, per platform, what only a host of that platform can
// provide natively. Each platform's file registers its own.
var backendsFor = map[string]func(*Installer){}

// New prepares an Installer. It fails on options it cannot make sense of,
// and before anything is done to the system.
func New(opts Options, opts2 ...InstallerOption) (*Installer, error) {
	var o installerOptions
	for _, opt := range opts2 {
		if opt != nil {
			opt(&o)
		}
	}
	goos := o.goos
	if goos == "" {
		goos = runtime.GOOS
	}
	if goos != "windows" && goos != "linux" && goos != "darwin" {
		return nil, fmt.Errorf("%w: %s", ErrUnsupportedPlatform, goos)
	}
	norm, err := opts.normalize(goos)
	if err != nil {
		return nil, err
	}
	in := &Installer{opts: norm, goos: goos}
	if in.goos == runtime.GOOS {
		if native := backendsFor[goos]; native != nil {
			native(in)
		}
	}
	// What was injected wins over what the host provides.
	if o.runner != nil {
		in.runner = o.runner
	}
	in.probes = o.probes
	if o.runKey != nil {
		in.runKey = o.runKey
	}
	if o.services != nil {
		in.services = o.services
	}
	in.homeDir, in.getenv, in.user = o.homeDir, o.getenv, o.user
	if o.uid != nil {
		in.uid = *o.uid
	}
	in.dial, in.noControl = o.dial, o.noControl
	if o.fs != nil {
		in.fs = *o.fs
	}
	if o.makeServiceDir != nil {
		in.makeServiceDir = o.makeServiceDir
	}

	if in.runner == nil {
		in.runner = ExecRunner{}
	}
	if in.getenv == nil {
		in.getenv = os.Getenv
	}
	if in.fs.mkdirAll == nil {
		in.fs = osFSHooks()
	}
	if in.makeServiceDir == nil {
		// Nothing to protect a directory from on this host: the Windows
		// backends do it, where the service account is not the one at the
		// keyboard.
		in.makeServiceDir = func(string) error { return nil }
	}
	if in.dial == nil {
		in.dial = dialAgentControl
	}
	if in.goos != "windows" && in.homeDir == "" {
		// Another host's home directory says nothing about this
		// platform's user.
		if in.goos == runtime.GOOS {
			in.homeDir, _ = os.UserHomeDir()
		}
		if in.homeDir == "" && in.opts.Mode == ModeUser {
			return nil, errors.New("agentinstall: cannot find the home directory for the user's autostart entry; give WithHomeDir")
		}
	}
	if in.user == "" {
		if in.goos == runtime.GOOS {
			if u, userErr := user.Current(); userErr == nil {
				in.user = u.Username
			}
		}
		if in.user == "" {
			// What the person at the keyboard types in a shell.
			in.user = "$USER"
		}
	}
	if in.goos == "windows" && (in.runKey == nil || in.services == nil) {
		return nil, errors.New("agentinstall: this host has no Windows registry or service manager; inject WithRunKey and WithServices")
	}
	return in, nil
}

// normalize fills in the defaults and checks what was given.
func (o Options) normalize(goos string) (Options, error) {
	switch o.Mode {
	case "":
		o.Mode = ModeUser
	case ModeUser, ModeService:
	default:
		return o, fmt.Errorf("agentinstall: mode %q: want %q or %q", o.Mode, ModeUser, ModeService)
	}
	if o.SSHPort == 0 {
		o.SSHPort = DefaultSSHPort
	}
	if o.RelayPort == 0 {
		o.RelayPort = DefaultRelayPort
	}
	for _, p := range []struct {
		name string
		n    int
	}{{"SSH port", o.SSHPort}, {"relay port", o.RelayPort}} {
		if p.n < 1 || p.n > 65535 {
			return o, fmt.Errorf("agentinstall: %s %d: want a value from 1 to 65535", p.name, p.n)
		}
	}
	if o.SSHPort > o.RelayPort {
		return o, fmt.Errorf("agentinstall: SSH port %d is above the relay port %d", o.SSHPort, o.RelayPort)
	}
	profile, err := normalizeProfile(o.FirewallProfile)
	if err != nil {
		return o, err
	}
	o.FirewallProfile = profile
	if goos != "windows" && o.Mode == ModeService && o.ServiceUser != "" &&
		strings.ContainsAny(o.ServiceUser, " \t\r\n#\"'\\") {
		return o, fmt.Errorf("agentinstall: service user %q: want an account name", o.ServiceUser)
	}
	if o.Exe == "" {
		exe, exeErr := os.Executable()
		if exeErr != nil {
			return o, fmt.Errorf("agentinstall: locating the executable: %w", exeErr)
		}
		o.Exe = filepath.Clean(exe)
	}
	if !isAbs(goos, o.Exe) {
		return o, fmt.Errorf("agentinstall: exe %q: want an absolute path", o.Exe)
	}
	return o, nil
}

// normalizeProfile checks a firewall profile and puts it in netsh's terms:
// lower case, no gaps, "any" for the complete list.
func normalizeProfile(profile string) (string, error) {
	profile = strings.ToLower(strings.TrimSpace(profile))
	if profile == "" {
		return FirewallPrivate, nil
	}
	var parts []string
	any := false
	for _, part := range strings.Split(profile, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if part == "any" {
			any = true
			continue
		}
		switch part {
		case "public", "private", "domain":
			if !contains(parts, part) {
				parts = append(parts, part)
			}
		default:
			return "", fmt.Errorf("agentinstall: firewall profile %q: want any, or a list of public, private and domain", profile)
		}
	}
	if any && len(parts) > 0 {
		return "", fmt.Errorf("agentinstall: firewall profile %q: any goes alone", profile)
	}
	if any || len(parts) == 3 {
		return FirewallAny, nil
	}
	if len(parts) == 0 {
		return "", fmt.Errorf("agentinstall: firewall profile %q: nothing in it", profile)
	}
	return strings.Join(parts, ","), nil
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// ports is the port range the firewall rules cover.
func (o Options) ports() string {
	if o.SSHPort == o.RelayPort {
		return fmt.Sprint(o.SSHPort)
	}
	return fmt.Sprintf("%d-%d", o.SSHPort, o.RelayPort)
}

// portList is the ports the agent listens on.
func (o Options) portList() []int {
	if o.SSHPort == o.RelayPort {
		return []int{o.SSHPort}
	}
	return []int{o.SSHPort, o.RelayPort}
}

// ufwPorts is the port range the way ufw spells it.
func (o Options) ufwPorts() string {
	if o.SSHPort == o.RelayPort {
		return fmt.Sprint(o.SSHPort)
	}
	return fmt.Sprintf("%d:%d", o.SSHPort, o.RelayPort)
}

// coversProfile reports whether the firewall rules this install makes
// apply on networks of category: public, private or domain.
func (o Options) coversProfile(category string) bool {
	return profilesCover(strings.Split(o.FirewallProfile, ","), category)
}

// Install makes the agent start by itself and, on Windows, lets the LAN
// reach it. The error is set only when something indispensable failed: the
// autostart entry or the service. Firewall rules that could not be created
// are a failed action and a note, because the agent runs without them,
// just unreachable.
func (i *Installer) Install(ctx context.Context) (Report, error) {
	s := i.session(ctx)
	switch i.goos {
	case "windows":
		return s.installWindows()
	case "darwin":
		return s.installDarwin()
	}
	return s.installLinux()
}

// Uninstall removes everything Install may have set up: the autostart
// entry, the service, the unit and the firewall rules. The agent's data
// is left alone: the device's identity and its enrolled clients live
// there. The error is set when something that starts the agent is still
// in place afterwards.
func (i *Installer) Uninstall(ctx context.Context) (Report, error) {
	s := i.session(ctx)
	s.note("The agent's data in %s is left alone: the device's identity and its enrolled clients stay there.", s.dataDir())
	switch i.goos {
	case "windows":
		return s.uninstallWindows()
	case "darwin":
		return s.uninstallDarwin()
	}
	return s.uninstallLinux()
}

// Installed reports what is set up right now. It changes nothing, and it
// needs no administrator.
func (i *Installer) Installed(ctx context.Context) (Status, error) {
	s := i.session(ctx)
	switch i.goos {
	case "windows":
		return s.installedWindows()
	case "darwin":
		return s.installedDarwin()
	}
	return s.installedLinux()
}

// Firewall makes, or with remove undoes, the firewall rules that let the
// LAN reach the agent, and nothing else: Install makes them along with
// everything else, and this is for a device whose agent is started by
// hand, or whose rules were lost when Windows asked and was answered
// Cancel. The report says what was done and, where it needed an
// administrator and had none, what to do instead. On Linux there are no
// rules to make: a firewall there is administered as a system, and the
// report says which manager is active. On macOS it is this program's entry
// in the application firewall.
func (i *Installer) Firewall(ctx context.Context, remove bool) (Report, error) {
	s := i.session(ctx)
	switch i.goos {
	case "darwin":
		s.firewallDarwin(remove)
		return s.rep, nil
	case "linux":
		s.note("There are no firewall rules to make here: on Linux a firewall is administered as a system, not per program.")
		s.note("`tailpaw agent doctor` says whether ufw or firewalld is active, and what would let the ports through.")
		return s.rep, nil
	}
	if remove {
		s.removeFirewall()
	} else {
		s.installFirewall()
	}
	return s.rep, nil
}

// AutostartCommand is the command line that starts the agent at login in
// user mode on Windows, the Run value's. It is empty in every other case.
func (i *Installer) AutostartCommand() string {
	if i.goos != "windows" || i.opts.Mode != ModeUser {
		return ""
	}
	return windowsAutostart(i.opts.Exe, quotedArgs(i.runArgs()))
}

// runArgs is what starts the agent for this install; see runArgsFor.
func (i *Installer) runArgs() []string { return runArgsFor(i.opts, i.goos) }

// runArgsFor is what starts the agent after its program's name, in the
// autostart entry, the service, the systemd unit and the launchd job: agent run, and the
// data directory unless it is the agent's default. Told another directory,
// the agent would start on its default and find neither its identity nor
// its clients there; and a system service must be told, since its default
// is the service account's, which is nowhere useful: see ServiceDataDir.
func runArgsFor(o Options, goos string) []string {
	args := []string{"agent", "run"}
	if dir := o.explicitDataDir(goos); dir != "" {
		args = append(args, "--data-dir", dir)
	}
	return args
}

// explicitDataDir is where the agent starts, when that is not the default
// it would start on by itself.
func (o Options) explicitDataDir(goos string) string {
	dir := o.serviceDataDir(goos)
	if dir == "" || samePath(goos, dir, DefaultDataDir()) {
		return ""
	}
	return dir
}

// givenDataDir is Options.DataDir when one was given that is not the
// agent's default: what a command that repeats this install has to name.
// The service mode's own default need not be named.
func (o Options) givenDataDir(goos string) string {
	if o.DataDir == "" || samePath(goos, o.DataDir, DefaultDataDir()) {
		return ""
	}
	return o.DataDir
}

// quotedArgs is args for a command line that the registry, or a person,
// reads: an argument with a space in it is put in quotes, as the command
// line of a process would have it.
func quotedArgs(args []string) []string {
	out := make([]string, len(args))
	for i, a := range args {
		if strings.ContainsAny(a, " \t") {
			a = `"` + a + `"`
		}
		out[i] = a
	}
	return out
}

// Doctor checks the agent's setup on this device and explains, in plain
// words, everything that keeps it from starting by itself or from being
// reached on the LAN. The error is set only when the check could not be
// built; what it finds is in the findings.
func Doctor(ctx context.Context, opts Options, opts2 ...InstallerOption) ([]Finding, error) {
	in, err := New(opts, opts2...)
	if err != nil {
		return nil, err
	}
	return in.session(ctx).doctor()
}

// DefaultDataDir is where the agent keeps its data when nothing else is
// said, the same default as the command line's.
func DefaultDataDir() string {
	dir, err := os.UserConfigDir()
	if err != nil {
		return ""
	}
	return filepath.Join(dir, "tailpaw", "agent")
}

// ServiceDataDir is where the agent keeps its data as a system service when
// nobody said: a directory of its own, not the service account's. That
// account's is one an administrator can hardly name (on Windows, under the
// SYSTEM profile), and on Linux a system service has no HOME to find one
// under at all: told nothing, the agent started by the system's unit would
// have nowhere to keep its identity, and would not start.
func ServiceDataDir(goos string) string {
	switch goos {
	case "darwin":
		return darwinServiceDataDir
	case "windows":
		root := os.Getenv("ProgramData")
		if root == "" {
			// Not in this process's environment, as on a machine that
			// is not Windows: the one every Windows has.
			root = `C:\ProgramData`
		}
		return pathFor(goos, root, "tailpaw", "agent")
	}
	return linuxServiceDataDir
}

// linuxServiceDataDir is ServiceDataDir on Linux, in systemd's own terms:
// the unit's StateDirectory= makes /var/lib/tailpaw with it.
const linuxServiceDataDir = "/var/lib/tailpaw"

// serviceDataDir is Options.DataDir with service mode's default filled in.
func (o Options) serviceDataDir(goos string) string {
	if o.DataDir != "" || o.Mode != ModeService {
		return o.DataDir
	}
	return ServiceDataDir(goos)
}

// dataDir is where the agent under examination keeps its data.
func (i *Installer) dataDir() string {
	if dir := i.opts.serviceDataDir(i.goos); dir != "" {
		return dir
	}
	return DefaultDataDir()
}

// dataDir says where the agent keeps its data, or that this host cannot
// tell.
func (s *session) dataDir() string {
	if dir := s.inst.dataDir(); dir != "" {
		return dir
	}
	return "its data directory"
}

// agentLogFile is where an agent that the Windows service manager started
// reports, in its data directory: it has no terminal. An agent systemd
// started writes to its standard error, and the journal keeps it.
const agentLogFile = "agent.log"

// serviceDataNote says where the service keeps its data and what it
// reports, and how to reach the agent there. None of that is where the
// commands of this account would look by default.
func (s *session) serviceDataNote() {
	goos := s.inst.goos
	dir := s.inst.opts.serviceDataDir(goos)
	if dir == "" {
		return
	}
	if goos == "windows" {
		s.note("The service keeps its data in %s, where only SYSTEM and administrators can read, and reports to %s. "+
			"To pair a client, see its status or stop it, name that directory from an administrator window: "+
			"tailpaw agent pair --data-dir \"%s\". To start it again: Start-Service %s.", dir, pathFor(goos, dir, agentLogFile), dir, Name)
		return
	}
	if goos == "darwin" {
		s.note("The service keeps its data in %s, and reports to %s. To pair a client, see its status or stop it: "+
			"sudo tailpaw agent pair --data-dir %s. To start it again: sudo launchctl kickstart %s.",
			dir, s.inst.darwinLog(ModeService), dir, s.inst.launchdTarget(ModeService))
		return
	}
	// Linux's agent has no log of its own: what it reports is on its
	// standard error, which systemd keeps in the journal.
	s.note("The service keeps its data in %s. To pair a client, see its status or stop it: "+
		"sudo tailpaw agent pair --data-dir %s. To start it again: sudo systemctl start %s. "+
		"What the agent reports is in the journal: sudo journalctl -u %s.",
		dir, dir, unitName, unitName)
}

// ServiceRegistered reports whether the agent is registered as a system
// service on this machine: the Windows service, on Linux the system unit,
// or on macOS the LaunchDaemon. It changes nothing and needs no administrator. `tailpaw agent
// start` asks, since a service is started through its manager and not as
// one more process.
func ServiceRegistered() bool {
	switch runtime.GOOS {
	case "windows":
		return serviceRegistered != nil && serviceRegistered()
	case "linux":
		_, err := os.Stat(path.Join(systemUnitDir, unitFile))
		return err == nil
	case "darwin":
		_, err := os.Stat(path.Join(systemPlistDir, plistFile))
		return err == nil
	}
	return false
}

// serviceRegistered asks the service manager, on Windows; nil elsewhere.
var serviceRegistered func() bool

// session is one Install, Uninstall, Installed or Doctor call: the
// installer plus everything the call records.
type session struct {
	inst *Installer
	ctx  context.Context
	rep  Report
	// nets is what the machine is connected to, asked of the system at
	// most once per call.
	nets *netInfo
	// dialErr is why the agent's control channel could not be reached, the
	// last time it was asked.
	dialErr error
}

func (i *Installer) session(ctx context.Context) *session {
	return &session{inst: i, ctx: ctx, rep: Report{Platform: i.goos, Mode: i.opts.Mode, Actions: []Action{}}}
}

func (s *session) dryRun() bool { return s.inst.opts.DryRun }

// step does one thing unless this is a dry run, and records it either way.
// doIt may fill in what the step printed.
func (s *session) step(title, command string, doIt func(*Action) error) error {
	a := Action{Title: title, Command: command}
	var err error
	if !s.dryRun() {
		err = doIt(&a)
		if err != nil {
			a.Err = err.Error()
		}
	}
	s.rep.Actions = append(s.rep.Actions, a)
	return err
}

// run executes a command and records it. A dry run only records.
func (s *session) run(title, name string, args ...string) (string, error) {
	var out string
	err := s.step(title, CommandLine(name, args...), func(a *Action) error {
		var runErr error
		out, runErr = s.inst.runner.Run(s.ctx, name, args...)
		if runErr != nil {
			a.Output = truncateOutput(out)
		}
		return runErr
	})
	return out, err
}

// skip records a step that was not done, and why.
func (s *session) skip(title, command, why string) {
	s.rep.Actions = append(s.rep.Actions, Action{Title: title, Command: command, Skipped: why})
}

// note adds a warning or a follow-up to the report.
func (s *session) note(format string, args ...any) {
	s.rep.Notes = append(s.rep.Notes, fmt.Sprintf(format, args...))
}

// elevated reports whether the process may change the system.
func (s *session) elevated() (bool, error) {
	if p := s.inst.probes.IsElevated; p != nil {
		return p()
	}
	if s.inst.elevated == nil {
		return false, errors.New("agentinstall: this host cannot tell whether the process is elevated; give WithElevated")
	}
	return s.inst.elevated()
}

// requireElevation is what a step that cannot do without an administrator
// starts with. A dry run only notes it: the point is to see the whole plan.
func (s *session) requireElevation(what string) error {
	if s.dryRun() {
		s.note("%s needs an administrator prompt.", strings.ToUpper(what[:1])+what[1:])
		return nil
	}
	ok, err := s.elevated()
	if err != nil {
		return fmt.Errorf("agentinstall: checking for administrator rights: %w", err)
	}
	if !ok {
		return fmt.Errorf("%w: %s; rerun \"tailpaw agent install\" %s", ErrNotElevated, what, s.inst.adminHint())
	}
	return nil
}

// adminHint says, for the platform, how to run with the rights needed.
func (i *Installer) adminHint() string {
	if i.goos == "windows" {
		return "as administrator (from an elevated prompt)"
	}
	return "with sudo"
}

// truncateOutput keeps a failed step's output to what a person reads: the
// head of it, cut between characters.
func truncateOutput(out string) string {
	out = strings.TrimSpace(stripANSI(out))
	const limit = 2000
	if len(out) > limit {
		out = strings.ToValidUTF8(out[:limit], string(utf8.RuneError)) + " …"
	}
	return out
}

// agentStatus asks the running agent how it is. ok is false when the
// control channel is turned off, unknown, or nobody answers, which on its
// own says only that this process cannot reach the agent.
func (s *session) agentStatus() (st agent.ControlStatus, ok bool) {
	if s.inst.noControl {
		return st, false
	}
	dir := s.inst.dataDir()
	if dir == "" {
		return st, false
	}
	ctx, cancel := context.WithTimeout(s.ctx, 10*time.Second)
	defer cancel()
	conn, err := s.inst.dial(ctx, dir)
	if err != nil {
		s.dialErr = err
		return st, false
	}
	defer conn.Close() //nolint:errcheck // done with it
	if err := conn.Call(ctx, agent.MethodAgentStatus, protocol.PingRequest{}, &st); err != nil {
		return st, false
	}
	return st, true
}

// controlDenied says that the control channel was not this process's to
// reach, the last time it was asked: the agent's data directory is not
// this account's to read. That is so for a service, whose data belongs to
// the account it runs as and the administrators.
func (s *session) controlDenied() bool { return errors.Is(s.dialErr, fs.ErrPermission) }

// deniedFix is how to run doctor again with the rights to read the agent's
// data directory, when controlDenied.
func (s *session) deniedFix() string {
	o := s.inst.opts
	switch {
	case o.Mode == ModeService && s.inst.goos == "windows":
		return "Run this again from an administrator window: tailpaw agent doctor --mode service"
	case o.Mode == ModeService:
		return "Run this again as root, the account the service runs as: sudo tailpaw agent doctor --mode service"
	case o.DataDir != "":
		return fmt.Sprintf("Run this again as the account the agent runs as: tailpaw agent doctor --data-dir %q", o.DataDir)
	}
	return "Run this again as the account the agent runs as"
}

// dialAgentControl is the default DialControl: the agent's own, which has
// no context of its own, ended by ctx all the same.
func dialAgentControl(ctx context.Context, dataDir string) (*protocol.Conn, error) {
	type result struct {
		conn *protocol.Conn
		err  error
	}
	done := make(chan result, 1)
	go func() {
		conn, err := agent.DialControl(dataDir)
		done <- result{conn, err}
	}()
	select {
	case r := <-done:
		return r.conn, r.err
	case <-ctx.Done():
		// A connection that still comes is nobody's: close it.
		go func() {
			if r := <-done; r.conn != nil {
				r.conn.Close() //nolint:errcheck
			}
		}()
		return nil, ctx.Err()
	}
}

// isAbs says whether p is an absolute path on goos. The target decides,
// not the host: the tests of one platform run on the other.
func isAbs(goos, p string) bool {
	if goos != "windows" {
		return strings.HasPrefix(p, "/")
	}
	p = strings.ReplaceAll(p, "/", `\`)
	if strings.HasPrefix(p, `\\`) {
		return len(p) > 2
	}
	if len(p) < 3 || p[1] != ':' || p[2] != '\\' {
		return false
	}
	return (p[0] >= 'a' && p[0] <= 'z') || (p[0] >= 'A' && p[0] <= 'Z')
}

// pathFor joins the elements into one path of goos, which need not be the
// system this runs on: the Windows installer is examined from Linux too,
// where filepath.Join would write its separators into a Windows path.
func pathFor(goos string, elem ...string) string {
	if goos != "windows" {
		return path.Join(elem...)
	}
	for i := 0; i+1 < len(elem); i++ {
		elem[i] = strings.TrimRight(elem[i], `\/`)
	}
	return strings.Join(elem, `\`)
}

// samePath compares two paths of goos. Windows paths name the same file
// whatever their case.
func samePath(goos, a, b string) bool {
	if goos == "windows" {
		norm := func(p string) string { return strings.ToLower(strings.ReplaceAll(p, "/", `\`)) }
		return norm(a) == norm(b)
	}
	return a == b
}

// splitCommandLine splits a command line into its arguments the simple
// Windows way: double quotes group, and nothing else is special. It is for
// the lines this package writes and the ones the service manager reports.
func splitCommandLine(line string) []string {
	var args []string
	var cur strings.Builder
	quoted := false
	flush := func() {
		if cur.Len() > 0 {
			args = append(args, cur.String())
			cur.Reset()
		}
	}
	for i := 0; i < len(line); i++ {
		c := line[i]
		switch {
		case c == '"':
			quoted = !quoted
		case (c == ' ' || c == '\t') && !quoted:
			flush()
		default:
			cur.WriteByte(c)
		}
	}
	flush()
	return args
}

// exeOfCommandLine is the program a command line starts: the one behind
// conhost's options when conhost launches it, else the first argument.
func exeOfCommandLine(line string) string {
	args := splitCommandLine(line)
	i := 0
	if i < len(args) && (strings.EqualFold(args[i], "conhost.exe") || strings.EqualFold(args[i], "conhost")) {
		for i++; i < len(args) && (strings.HasPrefix(args[i], "-") || strings.HasPrefix(args[i], "/")); i++ {
		}
	}
	if i >= len(args) {
		return ""
	}
	return args[i]
}
