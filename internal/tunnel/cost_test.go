package tunnel

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime/pprof"
	"testing"
	"time"

	"github.com/tailscale/tailcat"
	"tailscale.com/health"
	"tailscale.com/net/netmon"
	"tailscale.com/net/netns"
	"tailscale.com/net/tsdial"
	"tailscale.com/tailcfg"
	"tailscale.com/tsd"
	"tailscale.com/types/key"
	"tailscale.com/util/eventbus"
	"tailscale.com/wgengine"
	"tailscale.com/wgengine/netstack"
)

// profile runs f under the CPU profiler and logs `go tool pprof`'s top
// functions by cumulative time, which is enough to see which call owns a
// slow block. It needs `go` on PATH.
func profile(f func(), name string, t *testing.T) {
	if testing.Short() {
		return
	}
	fpath := filepath.Join(t.TempDir(), name+".pprof")
	fi, err := os.Create(fpath)
	if err != nil {
		t.Logf("%s: profile file: %v", name, err)
		return
	}
	if err := pprof.StartCPUProfile(fi); err != nil {
		fi.Close()
		t.Logf("%s: profile: %v", name, err)
		return
	}
	f()
	pprof.StopCPUProfile()
	fi.Close()
	out, err := exec.Command("go", "tool", "pprof", "-top", "-cum", "-nodecount=30", os.Args[0], fpath).CombinedOutput()
	if err != nil {
		t.Logf("%s: pprof: %v\n%s", name, err, out)
		return
	}
	t.Logf("--- %s: top by cumulative ---\n%s", name, out)
}

// TestStartCost logs where the time goes when a tailcat server or client
// starts, one measurement per building block. On Windows a fresh client paid
// about 200ms more than on Linux for the same work; this pins down which
// block owns it. It asserts nothing.
func TestStartCost(t *testing.T) {
	logf := testLogf(t, "start-cost")
	timeit := func(name string, n int, f func() error) {
		var ds []time.Duration
		var err error
		for range n {
			t0 := time.Now()
			err = f()
			ds = append(ds, time.Since(t0))
		}
		if err != nil {
			t.Logf("%-34s FAILED: %v", name, err)
			return
		}
		t.Logf("%-34s %s", name, summarize(ds))
	}

	timeit("x509.SystemCertPool", 3, func() error {
		_, err := x509.SystemCertPool()
		return err
	})

	timeit("UDP listen (loopback)", 3, func() error {
		c, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err == nil {
			c.Close()
		}
		return err
	})

	timeit("UDP loopback round trip", 3, func() error {
		srv, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer srv.Close()
		cli, err := net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return err
		}
		defer cli.Close()
		if _, err := cli.WriteTo([]byte("x"), srv.LocalAddr()); err != nil {
			return err
		}
		buf := make([]byte, 16)
		srv.SetReadDeadline(time.Now().Add(5 * time.Second))
		if _, _, err := srv.ReadFrom(buf); err != nil {
			return err
		}
		return nil
	})

	// A loopback TLS handshake against a self-signed server, as the DERP
	// client performs for every relay connection.
	srvKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "spike"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		DNSNames:     []string{"spike"},
	}
	der, _ := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &srvKey.PublicKey, srvKey)
	ln, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: srvKey}},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatalf("tls listen: %v", err)
	}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) { c.(*tls.Conn).Handshake(); c.Close() }(c)
		}
	}()
	defer ln.Close()
	timeit("TLS handshake (loopback)", 3, func() error {
		c, err := tls.Dial("tcp", ln.Addr().String(), &tls.Config{InsecureSkipVerify: true})
		if err != nil {
			return err
		}
		return c.Close()
	})

	// The pieces of tailcat's createEngine/newNetstack, timed one by one.
	profile(func() {
		for range 3 {
			bus := eventbus.New()
			if nm, err := netmon.New(bus, logf); err == nil {
				nm.Close()
			}
		}
	}, "netmon.New", t)
	timeit("netmon.New + Start", 3, func() error {
		bus := eventbus.New()
		nm, err := netmon.New(bus, logf)
		if err != nil {
			return err
		}
		t0 := time.Now()
		nm.Start()
		t.Logf("%-34s %v", "  └ netmon.Start", time.Since(t0))
		nm.Close()
		return nil
	})

	netns.SetEnabled(false)
	timeit("wgengine.NewUserspaceEngine", 3, func() error {
		bus := eventbus.New()
		sys := &tsd.System{}
		sys.Set(bus)
		sys.Set(health.NewTracker(bus))
		nm, err := netmon.New(bus, logf)
		if err != nil {
			return err
		}
		dialer := &tsdial.Dialer{Logf: logf}
		sys.Set(dialer)
		e, err := wgengine.NewUserspaceEngine(logf, wgengine.Config{
			ListenPort:    0,
			NetMon:        nm,
			Dialer:        dialer,
			SetSubsystem:  sys.Set,
			Metrics:       sys.UserMetricsRegistry(),
			HealthTracker: sys.HealthTracker.Get(),
			EventBus:      sys.Bus.Get(),
			OnDERPRecv:    func(tailcfg.DERPRegionID, key.NodePublic, []byte) bool { return false },
			DERPAppName:   "tailpaw-spike",
			ForceDiscoKey: key.NewDisco(),
		})
		if err != nil {
			return err
		}
		sys.Set(e) // as tailcat's createEngine does; SetSubsystem only covers what the engine creates
		t0 := time.Now()
		ns, err := netstack.Create(logf, sys.Tun.Get(), sys.Engine.Get(), sys.MagicSock.Get(), sys.Dialer.Get(), sys.DNSManager.Get(), sys.ProxyMapper())
		t.Logf("%-34s %v", "  └ netstack.Create", time.Since(t0))
		if err != nil {
			return err
		}
		ns.Close()
		nm.Close()
		e.Close()
		return nil
	})

	// The real thing, for comparison.
	derp := startDERP(t)
	priv := tailcat.NewPrivateKey()
	timeit("tailcat.Server.Start", 3, func() error {
		s := &tailcat.Server{Key: priv.Private, PresharedKey: priv.Public.PresharedKey, Region: derp.Region(loopback), Logf: logf}
		if err := s.Start(); err != nil {
			return err
		}
		return s.Close()
	})
	var addr tailcat.Addr
	timeit("tailcat.Server.Start + Listen", 1, func() error {
		s := &tailcat.Server{Key: priv.Private, PresharedKey: priv.Public.PresharedKey, Region: derp.Region(loopback), Logf: logf}
		if err := s.Start(); err != nil {
			return err
		}
		ln, err := s.Listen(context.Background(), "tcp", fmt.Sprintf(":%d", echoPort))
		if err != nil {
			return err
		}
		addr = s.TailcatAddr()
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					return
				}
				c.Close()
			}
		}()
		t.Cleanup(func() { ln.Close(); s.Close() })
		return nil
	})
	timeit("tailcat.Client.Ping (fresh client)", 3, func() error {
		c := &tailcat.Client{Server: addr, Logf: logf}
		defer closeClient(c)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		_, err := c.Ping(ctx)
		return err
	})
}
