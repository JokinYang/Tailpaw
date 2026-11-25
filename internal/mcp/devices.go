package mcp

import (
	"context"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"tailpaw/internal/client"
	"tailpaw/internal/protocol"
)

// deviceView is a paired device as an agent may see it. The registry knows
// two more things about a device, its tailcat addresses through the public
// relay and through its own. Each holds the device's pre-shared key, so of
// those only whether there is one is told.
type deviceView struct {
	Name     string `json:"name"`
	ID       string `json:"id" jsonschema:"the device's node key: what identifies it"`
	HostKey  string `json:"host_key" jsonschema:"fingerprint of the device's SSH host key, as ssh-keygen prints it"`
	Hostname string `json:"hostname,omitempty"`
	SSHPort  int    `json:"ssh_port" jsonschema:"the port SSH is served on, on the device's LAN"`
	// DERPPort and STUNPort are the ports of the relay the device embeds;
	// both are absent when it runs none.
	DERPPort int       `json:"derp_port,omitempty"`
	STUNPort int       `json:"stun_port,omitempty"`
	LANIPs   []string  `json:"lan_ips,omitempty" jsonschema:"addresses the device was reached or heard at on its LAN, the most recent first"`
	LastPath string    `json:"last_path,omitempty" jsonschema:"the route that reached it last: lan-direct, tunnel-lan or tunnel-wan"`
	RTTMS    int64     `json:"rtt_ms,omitempty" jsonschema:"how long the last connection took, its first round trip included"`
	PairedAt time.Time `json:"paired_at"`
	LastOK   time.Time `json:"last_ok,omitzero" jsonschema:"when the device was last reached; absent if it never was"`
	// HasPublicRelay says the device may be reachable from other networks;
	// HasLANRelay, that it can be reached on its LAN without serving SSH.
	HasPublicRelay bool `json:"has_public_relay"`
	HasLANRelay    bool `json:"has_lan_relay"`
}

// discoveredView is a device as it announced itself on the LAN: once, with
// every address it answered from. A device answers from each of its
// addresses, and listed once per address, one with several network
// connections looked like as many devices as it has connections.
type discoveredView struct {
	Name    string `json:"name"`
	ID      string `json:"id"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	Version string `json:"version"`
	HostKey string `json:"host_key"`
	SSHPort int    `json:"ssh_port"`
	// DERPPort and STUNPort are the ports of the relay the device embeds;
	// both are absent when it runs none.
	DERPPort int    `json:"derp_port,omitempty"`
	STUNPort int    `json:"stun_port,omitempty"`
	LANMode  string `json:"lan_mode" jsonschema:"which LAN paths the agent serves: both, tunnel, direct or off"`
	// AcceptingPairing says a pairing window is open on the device; Enrolled,
	// that this tool's key is on it.
	AcceptingPairing bool   `json:"accepting_pairing"`
	Enrolled         bool   `json:"enrolled"`
	PairedAs         string `json:"paired_as,omitempty" jsonschema:"the name this tool is enrolled under, when it is"`
	// Addresses is where the device answered from, the fastest first: the
	// first is where it is, and the rest where else.
	Addresses []heardView `json:"addresses" jsonschema:"where the device answered from, the fastest first: one for each of its addresses on this network"`
}

// heardView is one address a device answered from.
type heardView struct {
	Source string `json:"source" jsonschema:"where the announce came from, as \"address:port\""`
	Via    string `json:"via,omitempty" jsonschema:"how it was reached: by broadcast, or through a remembered address or host name"`
	RTTMS  int64  `json:"rtt_ms"`
}

func addDeviceTools(srv *mcp.Server, s *server) {
	add(srv, s, tool{
		name:        "list_devices",
		description: "List the devices paired with this tool, with what is known about reaching each: its LAN addresses, its SSH port and the route that worked last. Call this first.",
		readOnly:    true,
	}, func(_ context.Context, s *server, _ struct{}) ([]deviceView, error) {
		devices := s.client.Devices()
		out := make([]deviceView, 0, len(devices))
		for _, d := range devices {
			out = append(out, deviceView{
				Name: d.Name, ID: d.ID, HostKey: d.HostKey, Hostname: d.Hostname, SSHPort: d.SSHPort,
				DERPPort: d.DERPPort, STUNPort: d.STUNPort, LANIPs: d.LANIPs, LastPath: string(d.LastPath), RTTMS: d.RTTMS,
				PairedAt: d.PairedAt, LastOK: d.LastOK,
				HasPublicRelay: d.WANAddr != "", HasLANRelay: d.LANAddr != "",
			})
		}
		return out, nil
	})

	add(srv, s, tool{
		name:        "discover_devices",
		description: "Look for agents on this LAN and tell which of them this tool is paired with. It takes about a second and a half. There is one entry for each device; one with several network connections answers from several addresses, which are its addresses. Pairing is not a tool: a person runs `tailpaw agent pair` on the device and `tailpaw add --lan` here.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, _ struct{}) ([]discoveredView, error) {
		heard, err := s.client.DiscoverHeard(ctx)
		if err != nil {
			return nil, err
		}
		out := make([]discoveredView, 0, len(heard))
		for _, h := range heard {
			d := h.Device
			v := discoveredView{
				Name: d.Name, ID: d.ID, OS: d.OS, Arch: d.Arch, Version: d.Ver, HostKey: d.HK, SSHPort: d.SSH,
				DERPPort: d.DERP, STUNPort: d.STUN, LANMode: d.LANMode,
				AcceptingPairing: d.Pairing, Enrolled: d.Known, PairedAs: h.PairedAs,
				Addresses: make([]heardView, 0, len(h.Answers)),
			}
			for _, a := range h.Answers {
				v.Addresses = append(v.Addresses, heardView{Source: a.Source.String(), Via: a.Via, RTTMS: a.RTT.Milliseconds()})
			}
			out = append(out, v)
		}
		return out, nil
	})

	add(srv, s, tool{
		name:        "device_info",
		description: "Describe a device as it is now: its platform, the shells it offers and the default one, the user it runs as, the code page, the limits on its tasks, and how it can be reached. Call it before writing any command, as command syntax differs by shell.",
		readOnly:    true,
	}, func(ctx context.Context, s *server, in deviceArg) (protocol.DeviceInfo, error) {
		var info protocol.DeviceInfo
		err := s.onDevice(ctx, in.Device, func(sess *client.Session) (err error) {
			info, err = sess.Info(ctx)
			return err
		})
		if err != nil {
			return protocol.DeviceInfo{}, err
		}
		// Both addresses are credentials: they carry the device's
		// pre-shared key, and whatever a tool returns is read by a model.
		// What they stood for is still told, by WANReady and LANReady.
		info.Tunnel.WANAddr, info.Tunnel.LANAddr = "", ""
		return info, nil
	})
}
