package client

import (
	"time"

	"tailpaw/internal/protocol"
	"tailpaw/internal/registry"
)

// Two things the local tool knows about a device are credentials: the
// tailcat addresses through its relays. Each embeds the device's
// pre-shared key, so whoever reads one can reach the device, and an
// enrolled key is all that stands between them and a session. They stay
// in devices.json. What a command prints, or an MCP tool returns, goes
// through this file first.

// DeviceView is a paired device as a person or a program may see it: what
// the registry knows, with the relay addresses reduced to whether there
// are any.
type DeviceView struct {
	Name     string `json:"name"`
	ID       string `json:"id"`
	HostKey  string `json:"host_key"`
	Hostname string `json:"hostname,omitempty"`
	// PublicRelay says the device has an address through the public relay,
	// by which it is reached from other networks.
	PublicRelay bool `json:"public_relay"`
	// LANRelay says the device embeds a relay, by which it is reached on
	// its own LAN without serving SSH on the wire.
	LANRelay bool          `json:"lan_relay"`
	SSHPort  int           `json:"ssh_port"`
	DERPPort int           `json:"derp_port,omitempty"`
	STUNPort int           `json:"stun_port,omitempty"`
	LANIPs   []string      `json:"lan_ips,omitempty"`
	LastPath registry.Path `json:"last_path,omitempty"`
	RTTMS    int64         `json:"rtt_ms,omitempty"`
	PairedAt time.Time     `json:"paired_at"`
	LastOK   time.Time     `json:"last_ok,omitzero"`
}

// View is d without its credentials.
func View(d registry.Device) DeviceView {
	return DeviceView{
		Name: d.Name, ID: d.ID, HostKey: d.HostKey, Hostname: d.Hostname,
		PublicRelay: d.WANAddr != "", LANRelay: d.LANAddr != "",
		SSHPort: d.SSHPort, DERPPort: d.DERPPort, STUNPort: d.STUNPort,
		LANIPs: d.LANIPs, LastPath: d.LastPath, RTTMS: d.RTTMS,
		PairedAt: d.PairedAt, LastOK: d.LastOK,
	}
}

// DeviceViews lists the paired devices as they may be shown.
func (c *Client) DeviceViews() []DeviceView {
	ds := c.Devices()
	out := make([]DeviceView, 0, len(ds))
	for _, d := range ds {
		out = append(out, View(d))
	}
	return out
}

// WithoutSecrets is what the device said about itself, with the relay
// addresses left out. The rest says all a caller needs about them: that
// there is one, and whether the device is registered with its relay.
func WithoutSecrets(info protocol.DeviceInfo) protocol.DeviceInfo {
	info.Tunnel.WANAddr, info.Tunnel.LANAddr = "", ""
	return info
}
