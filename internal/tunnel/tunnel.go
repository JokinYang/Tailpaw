// Package tunnel is Tailpaw's only import of github.com/tailscale/tailcat.
//
// tailcat makes no API stability promises (types, functions and the wire
// format may all change), so everything that touches it lives in this
// package; the rest of Tailpaw only sees Tailpaw's own types.
package tunnel

// Version is the Tailpaw version reported by binaries and device.info.
const Version = "0.1.0-m0"
