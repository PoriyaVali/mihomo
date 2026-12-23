package inbound_test

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/metacubex/mihomo/adapter"
	"github.com/metacubex/mihomo/adapter/outbound"
	C "github.com/metacubex/mihomo/constant"
	"github.com/metacubex/mihomo/listener/inbound"

	"github.com/metacubex/http"
	"github.com/stretchr/testify/require"
)

// droppingWire is the network in front of a server. The first connections that
// send something are met with silence or a reset, the others pass.
type droppingWire struct {
	listener net.Listener
	server   string
	drop     int
	reset    bool

	mu   sync.Mutex
	seen int
	held []net.Conn
}

func newDroppingWire(t *testing.T, server string, drop int, reset bool) *droppingWire {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	w := &droppingWire{listener: listener, server: server, drop: drop, reset: reset}
	t.Cleanup(func() {
		_ = listener.Close()
		w.mu.Lock()
		defer w.mu.Unlock()
		for _, conn := range w.held {
			_ = conn.Close()
		}
	})
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go w.handle(conn)
		}
	}()
	return w
}

func (w *droppingWire) handle(conn net.Conn) {
	head := make([]byte, 1)
	if _, err := io.ReadFull(conn, head); err != nil {
		_ = conn.Close()
		return
	}
	w.mu.Lock()
	w.seen++
	dropped := w.seen <= w.drop
	if dropped && !w.reset {
		w.held = append(w.held, conn)
	}
	w.mu.Unlock()
	if dropped {
		if w.reset {
			_ = conn.(*net.TCPConn).SetLinger(0)
			_ = conn.Close()
		}
		return
	}
	defer conn.Close()
	server, err := net.Dial("tcp", w.server)
	if err != nil {
		return
	}
	defer server.Close()
	_, _ = server.Write(head)
	go func() {
		_, _ = io.Copy(server, conn)
		_ = server.(*net.TCPConn).CloseWrite()
	}()
	_, _ = io.Copy(conn, server)
}

func (w *droppingWire) connections() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.seen
}

type mirageServer interface {
	Listen(tunnel C.Tunnel) error
	Close() error
	Address() string
}

// startMirageServer runs in and returns the wire in front of it and the basic
// options for reaching it.
func startMirageServer(t *testing.T, in mirageServer, err error, drop int, reset bool) (*droppingWire, outbound.BasicOption, string, int) {
	t.Helper()
	require.NoError(t, err)
	tunnel := NewHttpTestTunnel()
	require.NoError(t, in.Listen(tunnel))
	t.Cleanup(func() {
		_ = in.Close()
		_ = tunnel.Close()
	})
	wire := newDroppingWire(t, in.Address(), drop, reset)
	address, err := netip.ParseAddrPort(wire.listener.Addr().String())
	require.NoError(t, err)
	return wire, outbound.BasicOption{DialerForAPI: tunnel.NewDialer(), TunnelForAPI: tunnel}, address.Addr().String(), int(address.Port())
}

type mirageCase struct {
	name string
	// lazy transports return from the dial before their handshake, so the first
	// request pays for the dropped hello and the next one goes through.
	lazy bool
	new  func(t *testing.T, drop int, reset bool) (*droppingWire, outbound.ProxyAdapter)
}

var mirageBase = inbound.BaseOption{NameStr: "mirage", Listen: "127.0.0.1", Port: "0"}

func mirageCases() []mirageCase {
	reality := inbound.RealityConfig{
		Dest:        net.JoinHostPort(realityDest, "443"),
		PrivateKey:  realityPrivateKey,
		ShortID:     []string{realityShortid},
		ServerNames: []string{realityDest},
	}
	vless := func(in inbound.VlessOption, out outbound.VlessOption) func(*testing.T, int, bool) (*droppingWire, outbound.ProxyAdapter) {
		return func(t *testing.T, drop int, reset bool) (*droppingWire, outbound.ProxyAdapter) {
			in, out := in, out
			in.BaseOption = mirageBase
			in.Users = []inbound.VlessUser{{Username: "test", UUID: userUUID, Flow: out.Flow}}
			server, err := inbound.NewVless(&in)
			var wire *droppingWire
			wire, out.BasicOption, out.Server, out.Port = startMirageServer(t, server, err, drop, reset)
			out.Name, out.UUID, out.TLS = "vless", userUUID, true
			proxy, err := outbound.NewVless(out)
			require.NoError(t, err)
			return wire, proxy
		}
	}
	trojan := func(in inbound.TrojanOption, out outbound.TrojanOption) func(*testing.T, int, bool) (*droppingWire, outbound.ProxyAdapter) {
		return func(t *testing.T, drop int, reset bool) (*droppingWire, outbound.ProxyAdapter) {
			in, out := in, out
			in.BaseOption = mirageBase
			in.Users = []inbound.TrojanUser{{Username: "test", Password: userUUID}}
			in.Certificate, in.PrivateKey = tlsCertificate, tlsPrivateKey
			server, err := inbound.NewTrojan(&in)
			var wire *droppingWire
			wire, out.BasicOption, out.Server, out.Port = startMirageServer(t, server, err, drop, reset)
			out.Name, out.Password, out.Fingerprint, out.SNI = "trojan", userUUID, tlsFingerprint, "www.example.com"
			proxy, err := outbound.NewTrojan(out)
			require.NoError(t, err)
			return wire, proxy
		}
	}
	certificate := inbound.VlessOption{Certificate: tlsCertificate, PrivateKey: tlsPrivateKey}
	webSocket := certificate
	webSocket.WsPath = "/ws"
	realityOut := outbound.VlessOption{
		ServerName:        realityDest,
		RealityOpts:       outbound.RealityOptions{PublicKey: realityPublickey, ShortID: realityShortid},
		ClientFingerprint: "chrome",
	}
	realityVision := realityOut
	realityVision.Flow = "xtls-rprx-vision"
	return []mirageCase{
		{name: "vless tls", new: vless(certificate, outbound.VlessOption{Fingerprint: tlsFingerprint, ServerName: "www.example.com"})},
		{name: "vless utls", new: vless(certificate, outbound.VlessOption{Fingerprint: tlsFingerprint, ServerName: "www.example.com", ClientFingerprint: "chrome"})},
		{name: "vless reality", new: vless(inbound.VlessOption{RealityConfig: reality}, realityOut)},
		{name: "vless reality vision", new: vless(inbound.VlessOption{RealityConfig: reality}, realityVision)},
		{name: "vless ws", new: vless(webSocket, outbound.VlessOption{Fingerprint: tlsFingerprint, ServerName: "www.example.com", Network: "ws", WSOpts: outbound.WSOptions{Path: "/ws"}})},
		{name: "vless ws utls", new: vless(webSocket, outbound.VlessOption{Fingerprint: tlsFingerprint, ServerName: "www.example.com", ClientFingerprint: "chrome", Network: "ws", WSOpts: outbound.WSOptions{Path: "/ws"}})},
		{name: "vless httpupgrade", new: vless(webSocket, outbound.VlessOption{Fingerprint: tlsFingerprint, ServerName: "www.example.com", Network: "ws", WSOpts: outbound.WSOptions{Path: "/ws", V2rayHttpUpgrade: true}})},
		{name: "vless tls mux", new: func(t *testing.T, drop int, reset bool) (*droppingWire, outbound.ProxyAdapter) {
			wire, proxy := vless(certificate, outbound.VlessOption{Fingerprint: tlsFingerprint, ServerName: "www.example.com"})(t, drop, reset)
			proxy, err := outbound.NewSingMux(outbound.SingMuxOption{Enabled: true, Protocol: "h2mux"}, proxy)
			require.NoError(t, err)
			return wire, proxy
		}},
		{name: "trojan tls", new: trojan(inbound.TrojanOption{}, outbound.TrojanOption{})},
		{name: "trojan ws", new: trojan(inbound.TrojanOption{WsPath: "/ws"}, outbound.TrojanOption{Network: "ws", WSOpts: outbound.WSOptions{Path: "/ws"}})},
		{name: "trojan grpc", lazy: true, new: trojan(inbound.TrojanOption{GrpcServiceName: "GunService"}, outbound.TrojanOption{Network: "grpc", GrpcOpts: outbound.GrpcOptions{GrpcServiceName: "GunService"}})},
		{name: "vmess tls", new: func(t *testing.T, drop int, reset bool) (*droppingWire, outbound.ProxyAdapter) {
			server, err := inbound.NewVmess(&inbound.VmessOption{
				BaseOption: mirageBase, Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
				Users: []inbound.VmessUser{{Username: "test", UUID: userUUID, AlterID: 0}},
			})
			out := outbound.VmessOption{Name: "vmess", UUID: userUUID, Cipher: "auto", TLS: true, Fingerprint: tlsFingerprint, ServerName: "www.example.com"}
			var wire *droppingWire
			wire, out.BasicOption, out.Server, out.Port = startMirageServer(t, server, err, drop, reset)
			proxy, err := outbound.NewVmess(out)
			require.NoError(t, err)
			return wire, proxy
		}},
		{name: "http proxy", new: func(t *testing.T, drop int, reset bool) (*droppingWire, outbound.ProxyAdapter) {
			server, err := inbound.NewHTTP(&inbound.HTTPOption{
				BaseOption: mirageBase, Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
				Users: inbound.AuthUsers{{Username: "test", Password: userUUID}},
			})
			out := outbound.HttpOption{Name: "http", UserName: "test", Password: userUUID, TLS: true, Fingerprint: tlsFingerprint, SNI: "www.example.com"}
			var wire *droppingWire
			wire, out.BasicOption, out.Server, out.Port = startMirageServer(t, server, err, drop, reset)
			proxy, err := outbound.NewHttp(out)
			require.NoError(t, err)
			return wire, proxy
		}},
		{name: "anytls", new: func(t *testing.T, drop int, reset bool) (*droppingWire, outbound.ProxyAdapter) {
			server, err := inbound.NewAnyTLS(&inbound.AnyTLSOption{
				BaseOption: mirageBase, Certificate: tlsCertificate, PrivateKey: tlsPrivateKey,
				Users: map[string]string{"test": userUUID},
			})
			out := outbound.AnyTLSOption{Name: "anytls", Password: userUUID, Fingerprint: tlsFingerprint, SNI: "www.example.com"}
			var wire *droppingWire
			wire, out.BasicOption, out.Server, out.Port = startMirageServer(t, server, err, drop, reset)
			proxy, err := outbound.NewAnyTLS(out)
			require.NoError(t, err)
			return wire, proxy
		}},
	}
}

// requestLikeTheTunnel dials proxy with the time the tunnel gives a user's
// connection and makes one HTTP request over it.
func requestLikeTheTunnel(proxy C.ProxyAdapter) error {
	ctx, cancel := context.WithTimeout(context.Background(), C.DefaultTCPTimeout)
	defer cancel()
	conn, err := proxy.DialContext(ctx, &C.Metadata{NetWork: C.TCP, DstIP: remoteAddr, DstPort: 80})
	if err != nil {
		return err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(C.DefaultTCPTimeout))
	if _, err = fmt.Fprintf(conn, "POST %s?size=10 HTTP/1.1\r\nHost: %s\r\nContent-Length: 0\r\n\r\n", httpPath, remoteAddr); err != nil {
		return err
	}
	response, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return fmt.Errorf("status %d", response.StatusCode)
	}
	return nil
}

// A censor that swallows the ClientHello of the first connection took the whole
// five seconds of a dial, and nothing was learned from it: the next one went out
// the same way.
func TestMirageDialGetsPastASwallowedHello(t *testing.T) {
	for _, test := range mirageCases() {
		test := test
		t.Run(strings.ReplaceAll(test.name, " ", "_"), func(t *testing.T) {
			t.Parallel()
			wire, out := test.new(t, 1, false)
			proxy := adapter.NewProxy(out)
			defer proxy.Close()
			err := requestLikeTheTunnel(proxy)
			if test.lazy {
				require.Error(t, err)
				err = requestLikeTheTunnel(proxy)
			}
			require.NoError(t, err)
			require.Equal(t, 2, wire.connections())
		})
	}
}

// The tunnel repeats a dial that failed. A URL test did not, and reported a node
// dead for the shape of one ClientHello.
func TestMirageURLTestGetsPastADroppedHello(t *testing.T) {
	for _, reset := range []bool{true, false} {
		for _, test := range mirageCases() {
			test, reset := test, reset
			if test.lazy {
				continue
			}
			t.Run(fmt.Sprintf("%s/reset=%v", strings.ReplaceAll(test.name, " ", "_"), reset), func(t *testing.T) {
				t.Parallel()
				wire, out := test.new(t, 1, reset)
				proxy := adapter.NewProxy(out)
				defer proxy.Close()
				ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				_, err := proxy.URLTest(ctx, fmt.Sprintf("http://%s%s", remoteAddr, httpPath), nil)
				require.NoError(t, err)
				require.Equal(t, 2, wire.connections())
			})
		}
	}
}
