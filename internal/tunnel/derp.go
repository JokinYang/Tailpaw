package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"sync"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/derp/derpserver"
	"tailscale.com/net/stun"
	"tailscale.com/tailcfg"
	"tailscale.com/types/key"
	"tailscale.com/types/logger"
)

// Tailscale reserves DERP region IDs 900-999 for self-hosted relays.
const (
	DefaultLANRegionID   = 901
	DefaultLANRegionCode = "tailpaw"
	DefaultDERPHostName  = "tailpaw-derp"
)

// DERPCert is the self-signed certificate of an embedded relay.
//
// Clients pin the SHA-256 of the leaf certificate through the DERP node's
// CertName ("sha256-raw:<hex>"), and that pin travels inside the pairing
// string, so the certificate must stay stable for as long as paired clients
// keep it: generate it once, persist it, and reload it on every start.
//
// The pin check requires the server to present exactly one certificate, so
// this is a bare self-signed leaf, not a chain.
type DERPCert struct {
	CertPEM []byte
	KeyPEM  []byte
}

// GenerateDERPCert creates a self-signed certificate valid for hostName.
// The node's HostName must equal hostName: the DERP client verifies the
// certificate against it in addition to the hash.
func GenerateDERPCert(hostName string) (*DERPCert, error) {
	if hostName == "" {
		return nil, errors.New("derp cert: empty host name")
	}
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("derp cert: generating key: %w", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, fmt.Errorf("derp cert: generating serial: %w", err)
	}
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: hostName},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.AddDate(10, 0, 0),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{hostName},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return nil, fmt.Errorf("derp cert: creating certificate: %w", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		return nil, fmt.Errorf("derp cert: marshaling key: %w", err)
	}
	return &DERPCert{
		CertPEM: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		KeyPEM:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}, nil
}

// ParseDERPCert loads a persisted certificate and checks that it is usable.
func ParseDERPCert(certPEM, keyPEM []byte) (*DERPCert, error) {
	c := &DERPCert{CertPEM: certPEM, KeyPEM: keyPEM}
	if _, err := c.tlsCertificate(); err != nil {
		return nil, err
	}
	return c, nil
}

func (c *DERPCert) tlsCertificate() (tls.Certificate, error) {
	pair, err := tls.X509KeyPair(c.CertPEM, c.KeyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("derp cert: %w", err)
	}
	if len(pair.Certificate) != 1 {
		return tls.Certificate{}, fmt.Errorf("derp cert: want exactly one certificate, got %d", len(pair.Certificate))
	}
	return pair, nil
}

// Hash returns the hex SHA-256 of the leaf certificate, the form the DERP
// client compares against CertName.
func (c *DERPCert) Hash() (string, error) {
	pair, err := c.tlsCertificate()
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(pair.Certificate[0])
	return hex.EncodeToString(sum[:]), nil
}

// DERPConfig configures an embedded relay.
type DERPConfig struct {
	// DERPAddr is the TCP listen address of the relay ("0.0.0.0:47475").
	DERPAddr string
	// STUNAddr is the UDP listen address of the STUN responder. It lets
	// both sides learn their LAN endpoint so tailcat can upgrade the
	// tunnel from relayed to direct.
	STUNAddr string
	// HostName is the relay node's HostName and the certificate's DNS
	// name. Empty means DefaultDERPHostName, which is also the name
	// Identity.EnsureDERPCert puts on the certificate.
	HostName string
	// Cert is the relay's certificate. Nil generates an ephemeral one,
	// which is fine for tests only: its pin could not be persisted.
	Cert *DERPCert
	Logf logger.Logf
}

// EmbeddedDERP is a running DERP relay with a STUN responder.
//
// tailcat can only rendezvous through a relay, so on a LAN without internet
// the agent hosts its own. Everything the relay carries is already encrypted
// end to end by WireGuard with the pairing pre-shared key; a hostile relay
// can disrupt a tunnel but cannot join one.
type EmbeddedDERP struct {
	cfg       DERPConfig
	cert      *DERPCert
	certHash  string
	serverKey key.NodePrivate
	srv       *derpserver.Server
	derpLn    net.Listener
	stunLn    *net.UDPConn
	httpSrv   *http.Server
	stunDone  chan struct{}
	closeOnce sync.Once
}

// StartEmbeddedDERP starts a relay. Close it with Close.
func StartEmbeddedDERP(ctx context.Context, cfg DERPConfig) (*EmbeddedDERP, error) {
	if cfg.DERPAddr == "" || cfg.STUNAddr == "" {
		return nil, errors.New("embedded derp: DERPAddr and STUNAddr are required")
	}
	if cfg.HostName == "" {
		cfg.HostName = DefaultDERPHostName
	}
	if cfg.Logf == nil {
		cfg.Logf = logger.Discard
	}
	cert := cfg.Cert
	if cert == nil {
		var err error
		if cert, err = GenerateDERPCert(cfg.HostName); err != nil {
			return nil, err
		}
	}
	hash, err := cert.Hash()
	if err != nil {
		return nil, err
	}
	pair, err := cert.tlsCertificate()
	if err != nil {
		return nil, err
	}

	d := &EmbeddedDERP{
		cfg:       cfg,
		cert:      cert,
		certHash:  hash,
		serverKey: key.NewNode(),
		stunDone:  make(chan struct{}),
	}
	d.srv = derpserver.New(d.serverKey, logger.WithPrefix(cfg.Logf, "derp: "))

	stunAddr, err := net.ResolveUDPAddr("udp4", cfg.STUNAddr)
	if err != nil {
		return nil, fmt.Errorf("embedded derp: STUN address: %w", err)
	}
	if d.stunLn, err = net.ListenUDP("udp4", stunAddr); err != nil {
		return nil, fmt.Errorf("embedded derp: STUN listen: %w", err)
	}
	go d.serveSTUN()

	if d.derpLn, err = net.Listen("tcp", cfg.DERPAddr); err != nil {
		d.stunLn.Close()
		return nil, fmt.Errorf("embedded derp: DERP listen: %w", err)
	}
	// HTTP/2 is disabled because the DERP protocol is an HTTP/1.1 upgrade.
	d.httpSrv = &http.Server{
		Handler: derpserver.Handler(d.srv),
		TLSConfig: &tls.Config{
			Certificates: []tls.Certificate{pair},
			MinVersion:   tls.VersionTLS12,
		},
		TLSNextProto: map[string]func(*http.Server, *tls.Conn, http.Handler){},
		// Rejected handshakes are routine (a client with a stale pin), so
		// they go through our logger rather than the default stderr one.
		ErrorLog: logger.StdLogger(logger.WithPrefix(cfg.Logf, "derp http: ")),
	}
	go func() {
		if err := d.httpSrv.ServeTLS(d.derpLn, "", ""); err != nil && !errors.Is(err, http.ErrServerClosed) {
			cfg.Logf("embedded derp: serve: %v", err)
		}
	}()
	return d, nil
}

// serveSTUN answers STUN Binding requests with the requester's own address.
// Without a STUN server, netcheck spends about three seconds timing out on
// every report, which delays the relay connection.
//
// The loop is adapted from tailcat's cmd/tailcat (runDevDERP).
// Copyright (c) Tailscale Inc & contributors, BSD-3-Clause.
func (d *EmbeddedDERP) serveSTUN() {
	defer close(d.stunDone)
	buf := make([]byte, 1500)
	for {
		n, src, err := d.stunLn.ReadFromUDPAddrPort(buf)
		if err != nil {
			return
		}
		if !stun.Is(buf[:n]) {
			continue
		}
		txid, err := stun.ParseBindingRequest(buf[:n])
		if err != nil {
			continue
		}
		d.stunLn.WriteToUDPAddrPort(stun.Response(txid, src), src)
	}
}

// DERPPort is the TCP port the relay listens on.
func (d *EmbeddedDERP) DERPPort() int { return d.derpLn.Addr().(*net.TCPAddr).Port }

// STUNPort is the UDP port the STUN responder listens on.
func (d *EmbeddedDERP) STUNPort() int { return d.stunLn.LocalAddr().(*net.UDPAddr).Port }

// CertHash is the hex SHA-256 pinned by clients.
func (d *EmbeddedDERP) CertHash() string { return d.certHash }

// Cert is the relay's certificate, to persist alongside the identity.
func (d *EmbeddedDERP) Cert() *DERPCert { return d.cert }

// Region returns the DERP region describing this relay as seen from ip.
//
// The agent passes ip=127.0.0.1 to its own tailcat server, which then reaches
// the relay over loopback whatever the LAN address turns out to be. Clients
// use the LAN address instead, in an address synthesized from this region.
func (d *EmbeddedDERP) Region(ip netip.Addr) *tailcfg.DERPRegion {
	return LANRegion(ip, d.DERPPort(), d.STUNPort(), d.certHash)
}

// LANRegion is the DERP region describing a device's embedded relay as it
// is reached at ip. derpPort and stunPort are the relay's ports and
// certHash the hex SHA-256 of its certificate.
//
// The node's HostName is the name on that certificate, since the relay's
// client checks the certificate against it, on top of the hash.
func LANRegion(ip netip.Addr, derpPort, stunPort int, certHash string) *tailcfg.DERPRegion {
	return &tailcfg.DERPRegion{
		RegionID:   DefaultLANRegionID,
		RegionCode: DefaultLANRegionCode,
		Nodes: []*tailcfg.DERPNode{{
			Name:     DefaultDERPHostName,
			RegionID: DefaultLANRegionID,
			HostName: DefaultDERPHostName,
			IPv4:     ip.String(),
			// "none" is netcheck's "no IPv6 probes" value; anything else
			// leaves a doomed probe running until its timeout.
			IPv6:     "none",
			STUNPort: stunPort,
			DERPPort: derpPort,
			CertName: "sha256-raw:" + certHash,
		}},
	}
}

// IsEmbeddedRelay reports whether region is one of Tailpaw's own embedded
// relays rather than a public one: the two are told apart by the region
// code, which every embedded relay has the same of.
func IsEmbeddedRelay(region *tailcfg.DERPRegion) bool {
	return region != nil && region.RegionCode == DefaultLANRegionCode
}

// RelayAddr is the tailcat address that reaches a device through its
// embedded LAN relay at ip. base is any address of the device, such as the
// one in its pairing string: what it carries, the device's keys and the
// pre-shared key, is carried over unchanged, and only the relay changes.
//
// The result embeds the whole region, so a client using it fetches no
// relay map and needs no internet access.
func RelayAddr(base string, ip netip.Addr, derpPort, stunPort int, certHash string) (string, error) {
	ci, err := tailcat.ParseAddr(tailcat.Addr(base))
	if err != nil {
		return "", fmt.Errorf("tunnel: device address: %w", err)
	}
	if derpPort < 1 || derpPort > 65535 || stunPort < 1 || stunPort > 65535 {
		return "", fmt.Errorf("tunnel: relay ports %d and %d are not ports", derpPort, stunPort)
	}
	if len(certHash) != 64 {
		return "", errors.New("tunnel: the relay certificate pin is not a SHA-256 hex hash")
	}
	return string(SynthesizeAddr(ci, LANRegion(ip, derpPort, stunPort, certHash))), nil
}

// WaitConnected blocks until the node with public key k has registered with
// the relay, or ctx ends. It reports ctx.Err() in the latter case.
func (d *EmbeddedDERP) WaitConnected(ctx context.Context, k key.NodePublic) error {
	tick := time.NewTicker(2 * time.Millisecond)
	defer tick.Stop()
	for {
		if d.srv.IsClientConnectedForTest(k) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-tick.C:
		}
	}
}

// Close stops the relay and the STUN responder. It is idempotent.
func (d *EmbeddedDERP) Close() error {
	var err error
	d.closeOnce.Do(func() {
		if d.httpSrv != nil {
			d.httpSrv.Close()
		}
		if d.derpLn != nil {
			d.derpLn.Close()
		}
		if d.stunLn != nil {
			d.stunLn.Close()
			<-d.stunDone
		}
		if d.srv != nil {
			err = d.srv.Close()
		}
	})
	return err
}
