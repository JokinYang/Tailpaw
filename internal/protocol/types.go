package protocol

import "time"

// Method names as they appear on the wire.
const (
	// MethodPing checks that the device answers and learns its versions.
	MethodPing = "ping"
	// MethodDeviceInfo describes the device: platform, shells, limits and
	// addresses.
	MethodDeviceInfo = "device.info"
	// MethodDeviceEnroll enrolls the caller's SSH public key. Only a
	// pairing-code session may call it; a handler answers anything else
	// with CodeForbidden.
	MethodDeviceEnroll = "device.enroll"
	// MethodDevicePairOpen opens a pairing window from an enrolled client.
	MethodDevicePairOpen = "device.pair_open"

	MethodTaskStart  = "task.start"
	MethodTaskList   = "task.list"
	MethodTaskGet    = "task.get"
	MethodTaskOutput = "task.output"
	MethodTaskWrite  = "task.write"
	MethodTaskResize = "task.resize"
	MethodTaskKill   = "task.kill"
	MethodTaskRemove = "task.remove"
	// MethodTaskCloseInput gives a task EOF on its stdin.
	MethodTaskCloseInput = "task.close_input"
)

// A terminal is a task on a pseudo-terminal: task.start with "tty": true.
// The pty methods are the same calls under the names of a terminal, for a
// client that thinks in terminals rather than tasks; the agent answers
// both, and nothing differs but the names and the parameters.
const (
	MethodPtyOpen   = "pty.open"
	MethodPtyRead   = "pty.read"
	MethodPtyWrite  = "pty.write"
	MethodPtyResize = "pty.resize"
	MethodPtyClose  = "pty.close"
)

// Times are time.Time, which encoding/json writes as RFC3339. []byte
// fields are base64 on the wire, and every offset into output is a byte
// offset into the decoded stream.

// PingRequest is the params of ping. It has no fields, so params may be
// missing.
type PingRequest struct{}

// PingResult is what ping returns.
type PingResult struct {
	// ServerTime is the device's clock.
	ServerTime time.Time `json:"server_time"`
	// Version is the agent's version string.
	Version string `json:"version"`
	// Protocol is the wire protocol version the agent speaks, to compare
	// with Version.
	Protocol int `json:"protocol"`
}

// DeviceInfoRequest is the params of device.info. It has no fields, so
// params may be missing.
type DeviceInfoRequest struct{}

// DeviceInfo describes the device an agent runs on.
type DeviceInfo struct {
	// Name is what the device is called.
	Name string `json:"name"`
	// ID is the device's node public key, "nodekey:<hex>".
	ID string `json:"id"`
	// HostKey is the fingerprint of the SSH host key, "SHA256:...".
	HostKey string `json:"host_key"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	User    string `json:"user"`
	Home    string `json:"home"`
	// Hostname is the machine's own name.
	Hostname string     `json:"hostname"`
	Shells   ShellInfo  `json:"shells"`
	CodePage CodePage   `json:"code_page"`
	LAN      LANInfo    `json:"lan"`
	Tunnel   TunnelInfo `json:"tunnel"`
	// Forwarding says what a forwarded port can reach on the device.
	Forwarding ForwardingInfo `json:"forwarding"`
	// PairedAs is the name of the enrolled client this session is
	// authenticated as. It is empty for a restricted session.
	PairedAs string     `json:"paired_as"`
	Limits   TaskLimits `json:"limits"`
}

// ShellInfo is what shells the device offers for running commands.
type ShellInfo struct {
	// Default is the shell used when TaskStartRequest.Shell is empty.
	Default string `json:"default"`
	// Available lists every shell a request may name.
	Available []string `json:"available"`
}

// CodePage is a Windows console's code pages, which decide what the bytes
// of a command's output mean. Both are zero elsewhere.
type CodePage struct {
	OEM  int `json:"oem"`
	ANSI int `json:"ansi"`
}

// ForwardingInfo is what a forwarded port reaches on the device. Every
// agent forwards to its own loopback services only, so there is one answer
// and the agent reports it with LoopbackForwarding.
type ForwardingInfo struct {
	// LoopbackOnly is true: a forward reaches services on the device's
	// own loopback address, and nothing else.
	LoopbackOnly bool `json:"loopback_only"`
	// Note says what that leaves out, for whoever would forward to
	// something on the device's LAN address.
	Note string `json:"note"`
}

// LoopbackForwarding is what every agent answers to device.info's
// forwarding: a development server that listens on a LAN address of the
// device, and not on 0.0.0.0, cannot be forwarded to.
func LoopbackForwarding() ForwardingInfo {
	return ForwardingInfo{
		LoopbackOnly: true,
		Note: "A forwarded port reaches services on the device's own loopback address (127.0.0.1, ::1). " +
			"One that listens on a LAN address of the device only is out of reach: have it listen on 0.0.0.0, " +
			"or reach it at the device's LAN address from this LAN.",
	}
}

// LANInfo is how the device can be reached on its own network.
type LANInfo struct {
	IPs      []string `json:"ips"`
	SSHPort  int      `json:"ssh_port"`
	DERPPort int      `json:"derp_port"`
	STUNPort int      `json:"stun_port"`
	// LANMode is one of the LANMode constants.
	LANMode string `json:"lan_mode"`
}

// Values of LANInfo.LANMode: which of the two LAN paths the agent serves.
const (
	LANModeBoth   = "both"
	LANModeTunnel = "tunnel"
	LANModeDirect = "direct"
	LANModeOff    = "off"
)

// TunnelInfo is the device's tunnel, through which it is reachable from
// wherever its relay is: from other networks through the public relay,
// and from its own LAN through the relay it embeds.
type TunnelInfo struct {
	// WANAddr is the tailcat address through the public relay, empty if
	// the device has picked no public relay yet. It holds the device's
	// pre-shared key: a credential, to be kept as one.
	WANAddr string `json:"wan_addr"`
	// LANAddr is the tailcat address through the device's embedded relay,
	// empty if the device runs none. It carries the same keys as WANAddr
	// and differs only in the relay, which a client re-points at the
	// device's LAN address.
	LANAddr string `json:"lan_addr"`
	// WANReady and LANReady report whether the device is registered with
	// each relay: the public one and the embedded one. For the public
	// one that is all the device can see: whether it is reachable from
	// another network is proven only by a connection.
	WANReady bool `json:"wan_ready"`
	LANReady bool `json:"lan_ready"`
	// DERPCert pins the certificate of the embedded relay: the hex
	// SHA-256 of it.
	DERPCert string `json:"derp_cert"`
	// WANError says why the device serves no public relay, when it does
	// not.
	WANError string `json:"wan_error,omitempty"`
}

// TaskLimits are the limits the agent enforces on tasks, so that a client
// can shape its requests instead of learning them from errors.
type TaskLimits struct {
	// MaxRunning is how many tasks may run at once, terminals included.
	MaxRunning int `json:"max_running"`
	// DefaultTimeoutS is applied when TaskStartRequest.TimeoutS is zero;
	// MaxTimeoutS caps it.
	DefaultTimeoutS float64 `json:"default_timeout_s"`
	MaxTimeoutS     float64 `json:"max_timeout_s"`
	// RingBytes is how much of each stream's output is kept in memory
	// before only the tail is kept; SpillBytes caps the copy on disk.
	RingBytes  int64 `json:"ring_bytes"`
	SpillBytes int64 `json:"spill_bytes"`
	// MaxInlineBytes is the most each stream contributes to an inline
	// result, taken from its head and tail.
	MaxInlineBytes int `json:"max_inline_bytes"`
}

// DeviceEnrollRequest is the params of device.enroll.
type DeviceEnrollRequest struct {
	// Name is what the device calls the client from then on.
	Name string `json:"name"`
	// PublicKey is the client's SSH public key in OpenSSH authorized_keys
	// format, one key.
	PublicKey string `json:"public_key"`
}

// DeviceEnrollResult is what device.enroll returns: what a pairing string
// is built from.
type DeviceEnrollResult struct {
	// Name is what the device calls the client from then on: the name it
	// asked for, unless another client has it.
	Name    string     `json:"name"`
	HostKey string     `json:"host_key"`
	Tunnel  TunnelInfo `json:"tunnel"`
}

// PairOpenRequest is the params of device.pair_open.
type PairOpenRequest struct {
	// Minutes is how long the window stays open.
	Minutes int `json:"minutes"`
}

// PairOpenResult is what device.pair_open returns.
type PairOpenResult struct {
	// ExpiresAt is when the pairing code stops working. It is not when
	// the window closes: that is agent.pair's window_until.
	ExpiresAt time.Time `json:"expires_at"`
}

// Values of TaskStartRequest.Encoding.
const (
	// EncodingSystem leaves the device's code page alone, so native tools
	// speak the user's language, in whatever encoding that comes with.
	EncodingSystem = "system"
	// EncodingUTF8 makes the shell and its tools emit UTF-8, at the price
	// of native tools on Windows switching to English.
	EncodingUTF8 = "utf8"
)

// TaskStartRequest is the params of task.start. Every command is a task,
// whether it is meant to finish now or to keep running in the background.
type TaskStartRequest struct {
	// Command is what the shell is given to run.
	Command string `json:"command"`
	// Shell is one of ShellInfo.Available. Empty means ShellInfo.Default.
	Shell string `json:"shell"`
	// Dir is the working directory. Empty means the agent's.
	Dir string `json:"dir"`
	// Env is added to the agent's environment.
	Env map[string]string `json:"env"`
	// Encoding is one of the Encoding constants; empty means
	// EncodingSystem.
	Encoding string `json:"encoding"`
	// Stdin asks for a stdin the client can write to with task.write.
	// Without it the task reads EOF at once.
	Stdin bool `json:"stdin"`
	// TTY runs the task on a pseudo-terminal instead of pipes.
	TTY  bool `json:"tty"`
	Cols int  `json:"cols"`
	Rows int  `json:"rows"`
	// TimeoutS ends the task with OutcomeTimeout once it has run this
	// long. Zero means TaskLimits.DefaultTimeoutS.
	TimeoutS float64 `json:"timeout_s"`
	// WaitS is how long to wait for the task to finish before answering.
	// Zero or less answers at once, and a task still running when the wait
	// is over keeps running unattended: it comes back with StatusRunning.
	WaitS float64 `json:"wait_s"`
	// InlineBytes is how much of each stream comes back inline, head and
	// tail. Zero or less means 64 KiB.
	InlineBytes int `json:"inline_bytes"`
}

// TaskStartResult is what task.start returns. Output is set only if the
// task finished within TaskStartRequest.WaitS.
type TaskStartResult struct {
	Task   TaskInfo      `json:"task"`
	Output *InlineOutput `json:"output,omitempty"`
}

// InlineOutput is the output of a finished task, as far as it was asked
// for.
type InlineOutput struct {
	Stdout Truncated `json:"stdout"`
	Stderr Truncated `json:"stderr"`
}

// Truncated is a piece of a stream's output.
type Truncated struct {
	// Data is base64 on the wire: the bytes the process wrote, in the
	// device's encoding. A stream that produced nothing has none, which is
	// JSON null rather than "".
	Data []byte `json:"data"`
	// Truncated says Data is not the whole stream: a middle part was
	// dropped, and only the head and the tail were kept.
	Truncated bool `json:"truncated"`
	// Total is how many bytes the stream held in all.
	Total int64 `json:"total"`
}

// TaskListRequest is the params of task.list. It has no fields, so params
// may be missing.
type TaskListRequest struct{}

// TaskListResult is what task.list returns.
type TaskListResult struct {
	Tasks []TaskInfo `json:"tasks"`
}

// TaskGetRequest is the params of task.get.
type TaskGetRequest struct {
	ID string `json:"id"`
	// WaitS is how long to wait for the task to finish before answering
	// with it as StatusRunning. Zero or less answers at once.
	WaitS float64 `json:"wait_s"`
}

// TaskOutputRequest is the params of task.output.
type TaskOutputRequest struct {
	ID string `json:"id"`
	// Stream is one of the Stream constants.
	Stream string `json:"stream"`
	// Offset is the byte offset to read from, as given by a previous
	// TaskOutputResult.Next.
	Offset int64 `json:"offset"`
	// MaxBytes caps the data returned. Zero or less means 64 KiB.
	MaxBytes int `json:"max_bytes"`
	// WaitS is how long to wait for output when there is none at Offset.
	// Zero or less answers at once.
	WaitS float64 `json:"wait_s"`
}

// Streams a TaskOutputRequest may read.
const (
	StreamStdout = "stdout"
	StreamStderr = "stderr"
	StreamTTY    = "tty"
)

// TaskOutputResult is what task.output returns.
type TaskOutputResult struct {
	// Data is base64 on the wire.
	Data []byte `json:"data"`
	// Start is the offset Data begins at, Offset unless Reset. Next is the
	// offset after Data, where the next read continues.
	Start int64 `json:"start"`
	Next  int64 `json:"next"`
	// Reset says the output at Offset is no longer held, overwritten in the
	// ring buffer: Data begins at Start, the oldest byte still held, and
	// what came before it is lost.
	Reset bool `json:"reset"`
	// EOF says the task has finished and nothing comes after Next.
	EOF bool `json:"eof"`
}

// TaskWriteRequest is the params of task.write.
type TaskWriteRequest struct {
	ID string `json:"id"`
	// Data is base64 on the wire.
	Data []byte `json:"data"`
}

// TaskWriteResult is what task.write returns.
type TaskWriteResult struct {
	Written int `json:"written"`
}

// TaskResizeRequest is the params of task.resize.
type TaskResizeRequest struct {
	ID   string `json:"id"`
	Cols int    `json:"cols"`
	Rows int    `json:"rows"`
}

// TaskKillRequest is the params of task.kill.
type TaskKillRequest struct {
	ID string `json:"id"`
}

// TaskRemoveRequest is the params of task.remove.
type TaskRemoveRequest struct {
	ID string `json:"id"`
}

// TaskCloseInputRequest is the params of task.close_input.
type TaskCloseInputRequest struct {
	ID string `json:"id"`
}

// PtyOpenRequest is the params of pty.open: a terminal to open. Command,
// Shell, Dir, Env, Encoding, Cols, Rows and TimeoutS are what they are for
// TaskStartRequest, and the terminal is the task that comes back.
type PtyOpenRequest struct {
	Command  string            `json:"command"`
	Shell    string            `json:"shell"`
	Dir      string            `json:"dir"`
	Env      map[string]string `json:"env"`
	Encoding string            `json:"encoding"`
	Cols     int               `json:"cols"`
	Rows     int               `json:"rows"`
	TimeoutS float64           `json:"timeout_s"`
}

// PtyReadRequest is the params of pty.read: Offset, MaxBytes and WaitS are
// what they are for TaskOutputRequest, on the terminal's one stream.
type PtyReadRequest struct {
	ID       string  `json:"id"`
	Offset   int64   `json:"offset"`
	MaxBytes int     `json:"max_bytes"`
	WaitS    float64 `json:"wait_s"`
}

// TaskInfo is the state of a task, returned by itself or in a list.
type TaskInfo struct {
	ID string `json:"id"`
	// Status is one of the Status constants.
	Status string `json:"status"`
	// Outcome is one of the Outcome constants, empty until the task has
	// finished.
	Outcome string `json:"outcome"`
	// ExitCode is the main process's exit code, nil until it has exited.
	ExitCode *int `json:"exit_code"`
	// Command, Shell and Dir are what the task was started with.
	Command string `json:"command"`
	Shell   string `json:"shell"`
	Dir     string `json:"dir"`
	// StartedAt is when the task was created. FinishedAt is left out
	// until the task has finished.
	StartedAt  time.Time `json:"started_at"`
	FinishedAt time.Time `json:"finished_at,omitzero"`
	// TimedOut says the task was ended by its timeout.
	TimedOut bool `json:"timed_out"`
	TTY      bool `json:"tty"`
	// StdoutBytes and StderrBytes count what each stream has produced.
	StdoutBytes int64 `json:"stdout_bytes"`
	StderrBytes int64 `json:"stderr_bytes"`
	// Error says why a task that could not run failed, such as why it
	// could not be started.
	Error string `json:"error"`
}

// Values of TaskInfo.Status.
const (
	StatusQueued   = "queued"
	StatusRunning  = "running"
	StatusFinished = "finished"
)

// Values of TaskInfo.Outcome.
const (
	OutcomeSuccess = "success"
	OutcomeError   = "error"
	OutcomeTimeout = "timeout"
	OutcomeKilled  = "killed"
)
