package agentinstall

import (
	"errors"
	"fmt"
	"os"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

// The Windows backends: what only this host can provide. Everything above
// them is plain logic that the tests run on any platform.

func init() {
	backendsFor["windows"] = func(in *Installer) {
		in.elevated = tokenElevated
		in.runKey = regRunKey{}
		in.services = scmServices{}
		in.makeServiceDir = makeServiceDir
	}
	serviceRegistered = func() bool {
		st, err := (scmServices{}).Status(Name)
		return err == nil && st.Exists
	}
}

// makeServiceDir makes dir when it is not there yet, for SYSTEM and the
// Administrators alone and with nothing inherited from the directories
// above it. A directory that is there is somebody's, and is left as they
// made it.
//
// It has to be made with care. ProgramData, under which the service's data
// goes (ServiceDataDir), lets every user read what is below it, and the
// agent's own 0600 is only the read-only attribute on Windows: inherited
// rights are the protection, and these are set here, before anything is
// written into it.
func makeServiceDir(dir string) error {
	if info, err := os.Stat(dir); err == nil {
		if !info.IsDir() {
			return fmt.Errorf("%s is a file, not a directory", dir)
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return protectDir(dir)
}

// protectDir gives dir to SYSTEM and the Administrators, fully and for
// what is put into it, and to nobody else: the access list is replaced and
// marked protected, so that nothing is inherited from above.
func protectDir(dir string) error {
	// No gaps between the parts: the string is read as it is spelled.
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// tokenElevated reads TokenElevation off the process token. It is what
// UAC means by elevated: yes for an administrator who approved the prompt,
// no for a standard user and for an administrator's filtered token alike.
func tokenElevated() (bool, error) {
	var elevated, n uint32
	err := windows.GetTokenInformation(windows.GetCurrentProcessToken(), windows.TokenElevation,
		(*byte)(unsafe.Pointer(&elevated)), uint32(unsafe.Sizeof(elevated)), &n)
	if err != nil {
		return false, fmt.Errorf("TokenElevation: %w", err)
	}
	return elevated != 0, nil
}

// runKeyRegPath is runKeyPath as the registry API spells it: relative to
// the predefined HKCU key.
const runKeyRegPath = `Software\Microsoft\Windows\CurrentVersion\Run`

// regRunKey is the current user's Run key.
type regRunKey struct{}

// Get implements RunKey.
func (regRunKey) Get(name string) (string, bool, error) {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyRegPath, registry.QUERY_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	defer k.Close()
	v, _, err := k.GetStringValue(name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return v, true, nil
}

// Set implements RunKey. The key exists on every Windows, but a profile
// can lose it.
func (regRunKey) Set(name, command string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyRegPath, registry.SET_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		k, _, err = registry.CreateKey(registry.CURRENT_USER, runKeyRegPath, registry.SET_VALUE)
	}
	if err != nil {
		return err
	}
	defer k.Close()
	return k.SetStringValue(name, command)
}

// Delete implements RunKey.
func (regRunKey) Delete(name string) error {
	k, err := registry.OpenKey(registry.CURRENT_USER, runKeyRegPath, registry.SET_VALUE)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	defer k.Close()
	err = k.DeleteValue(name)
	if errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return nil
	}
	return err
}

// scmServices is the service manager. Reading opens the service with the
// least access that answers the question, so a standard user can ask;
// writing needs an administrator and fails with access denied otherwise.
type scmServices struct{}

// openService opens the manager and the service with access.
func openService(name string, access uint32) (m, s windows.Handle, err error) {
	m, err = windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return 0, 0, err
	}
	s, err = windows.OpenService(m, windows.StringToUTF16Ptr(name), access)
	if err != nil {
		windows.CloseServiceHandle(m) //nolint:errcheck
		return 0, 0, err
	}
	return m, s, nil
}

// Status implements ServiceManager.
func (scmServices) Status(name string) (ServiceStatus, error) {
	m, s, err := openService(name, windows.SERVICE_QUERY_STATUS|windows.SERVICE_QUERY_CONFIG)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ServiceStatus{}, nil
	}
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		// A service with a restrictive descriptor still answers a plain
		// status query.
		if m, s, err = openService(name, windows.SERVICE_QUERY_STATUS); err != nil {
			return ServiceStatus{}, statusErr(err)
		}
	} else if err != nil {
		return ServiceStatus{}, statusErr(err)
	}
	defer windows.CloseServiceHandle(s) //nolint:errcheck
	defer windows.CloseServiceHandle(m) //nolint:errcheck
	var st windows.SERVICE_STATUS
	if err := windows.QueryServiceStatus(s, &st); err != nil {
		return ServiceStatus{}, err
	}
	out := ServiceStatus{
		Exists:  true,
		Running: st.CurrentState == windows.SERVICE_RUNNING,
		State:   svcStateName(st.CurrentState),
	}
	out.Command, err = serviceCommand(s)
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		err = nil
	}
	return out, err
}

// statusErr keeps a missing service from being an error.
func statusErr(err error) error {
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return nil
	}
	return err
}

// serviceCommand is the service's command line as it was registered.
func serviceCommand(s windows.Handle) (string, error) {
	var needed uint32
	_ = windows.QueryServiceConfig(s, nil, 0, &needed)
	if needed == 0 {
		return "", nil
	}
	buf := make([]byte, needed)
	if err := windows.QueryServiceConfig(s, (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0])), needed, &needed); err != nil {
		return "", err
	}
	cfg := (*windows.QUERY_SERVICE_CONFIG)(unsafe.Pointer(&buf[0]))
	if cfg.BinaryPathName == nil {
		return "", nil
	}
	return windows.UTF16PtrToString(cfg.BinaryPathName), nil
}

// svcStateName spells a service state the way the books do.
func svcStateName(state uint32) string {
	switch state {
	case windows.SERVICE_STOPPED:
		return "STOPPED"
	case windows.SERVICE_START_PENDING:
		return "START_PENDING"
	case windows.SERVICE_STOP_PENDING:
		return "STOP_PENDING"
	case windows.SERVICE_RUNNING:
		return "RUNNING"
	case windows.SERVICE_CONTINUE_PENDING:
		return "CONTINUE_PENDING"
	case windows.SERVICE_PAUSE_PENDING:
		return "PAUSE_PENDING"
	case windows.SERVICE_PAUSED:
		return "PAUSED"
	}
	return fmt.Sprintf("state %d", state)
}

// connect opens the service manager for changes, which is what needs the
// administrator.
func connect() (*mgr.Mgr, error) {
	m, err := mgr.Connect()
	if errors.Is(err, windows.ERROR_ACCESS_DENIED) {
		return nil, errors.New("the service manager refused: changing services needs an administrator")
	}
	return m, err
}

// mgrConfig is how the service is registered, in mgr's terms.
func mgrConfig(c ServiceConfig) mgr.Config {
	return mgr.Config{
		ServiceType:      windows.SERVICE_WIN32_OWN_PROCESS,
		StartType:        mgr.StartAutomatic,
		ErrorControl:     mgr.ErrorNormal,
		DisplayName:      c.DisplayName,
		Description:      c.Description,
		DelayedAutoStart: c.DelayedAutoStart,
	}
}

// Create implements ServiceManager. mgr quotes exe and args into the
// service's command line, `"<exe>" agent run`.
func (scmServices) Create(name, exe string, args []string, cfg ServiceConfig) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck
	s, err := m.CreateService(name, exe, mgrConfig(cfg), args...)
	if err != nil {
		return err
	}
	return s.Close()
}

// Reconfig implements ServiceManager.
func (scmServices) Reconfig(name, exe string, args []string, cfg ServiceConfig) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck
	// UpdateConfig hands the binary path to the system as it is, unlike
	// CreateService, and an empty account or group would be written as
	// empty: the current ones are read back first.
	cur, err := s.Config()
	if err != nil {
		return err
	}
	c := mgrConfig(cfg)
	c.BinaryPathName, c.LoadOrderGroup, c.Dependencies, c.ServiceStartName = commandLine(exe, args), cur.LoadOrderGroup, cur.Dependencies, cur.ServiceStartName
	return s.UpdateConfig(c)
}

// commandLine is exe and args as one Windows command line.
func commandLine(exe string, args []string) string {
	line := syscall.EscapeArg(exe)
	for _, a := range args {
		line += " " + syscall.EscapeArg(a)
	}
	return line
}

// Start implements ServiceManager. A service that runs already is no
// error: the goal is that it runs.
func (scmServices) Start(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck
	err = s.Start()
	if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
		return nil
	}
	return err
}

// Stop implements ServiceManager. It returns once the service reports
// stopped, because a stopped service cannot be deleted until then.
func (scmServices) Stop(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	defer s.Close() //nolint:errcheck
	if _, err := s.Control(svc.Stop); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return nil
		}
		return err
	}
	deadline := time.Now().Add(serviceStopWait)
	for {
		st, err := s.Query()
		if err != nil {
			return err
		}
		if st.State == svc.Stopped {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the service is still %s after %s", svcStateName(uint32(st.State)), serviceStopWait)
		}
		time.Sleep(250 * time.Millisecond)
	}
}

// serviceStopWait bounds Stop's wait.
const serviceStopWait = 30 * time.Second

// Delete implements ServiceManager. A service marked for deletion is as
// good as deleted: it goes once its last handle closes.
func (scmServices) Delete(name string) error {
	m, err := connect()
	if err != nil {
		return err
	}
	defer m.Disconnect() //nolint:errcheck
	s, err := m.OpenService(name)
	if err != nil {
		return err
	}
	err = s.Delete()
	if errors.Is(err, windows.ERROR_SERVICE_MARKED_FOR_DELETE) {
		err = nil
	}
	if closeErr := s.Close(); err == nil {
		err = closeErr
	}
	return err
}
