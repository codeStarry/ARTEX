package sandbox

import (
	"bufio"
	"context"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// fakeHop is an in-process SOCKS5 or HTTP CONNECT server used as a chain hop.
// It records the targets it was asked for, authenticates when required, and
// dials a mapped address (or the target itself) before relaying.
type fakeHop struct {
	ln          net.Listener
	kind        string // socks5 | http
	user, pass  string
	rewrite     map[string]string
	atypSeen    []byte
	targetsSeen []string
	mu          sync.Mutex
	closed      atomic.Bool
	accepts     atomic.Int64
}

func startFakeSOCKS5(t *testing.T, user, pass string, rewrite map[string]string) *fakeHop {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeHop{ln: ln, kind: "socks5", user: user, pass: pass, rewrite: rewrite}
	go f.serve()
	t.Cleanup(func() { f.closed.Store(true); _ = ln.Close() })
	return f
}

func startFakeHTTPConnect(t *testing.T, user, pass string, rewrite map[string]string) *fakeHop {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeHop{ln: ln, kind: "http", user: user, pass: pass, rewrite: rewrite}
	go f.serve()
	t.Cleanup(func() { f.closed.Store(true); _ = ln.Close() })
	return f
}

func (f *fakeHop) addr() string { return f.ln.Addr().String() }

func (f *fakeHop) serve() {
	for {
		c, err := f.ln.Accept()
		if err != nil {
			return
		}
		f.accepts.Add(1)
		go func() {
			defer c.Close()
			if f.kind == "socks5" {
				f.handleSocks(c)
			} else {
				f.handleHTTP(c)
			}
		}()
	}
}

func (f *fakeHop) record(atyp byte, target string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.atypSeen = append(f.atypSeen, atyp)
	f.targetsSeen = append(f.targetsSeen, target)
}

func (f *fakeHop) handleSocks(c net.Conn) {
	br := bufio.NewReader(c)
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 5 {
		return
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(br, methods); err != nil {
		return
	}
	requireAuth := f.user != "" || f.pass != ""
	if requireAuth {
		offered := false
		for _, m := range methods {
			if m == 0x02 {
				offered = true
			}
		}
		if !offered {
			_, _ = c.Write([]byte{5, 0xff})
			return
		}
		_, _ = c.Write([]byte{5, 0x02})
		if _, err := io.ReadFull(br, hdr); err != nil || hdr[0] != 1 {
			return
		}
		u := make([]byte, int(hdr[1]))
		if _, err := io.ReadFull(br, u); err != nil {
			return
		}
		pl, err := br.ReadByte()
		if err != nil {
			return
		}
		p := make([]byte, int(pl))
		if _, err := io.ReadFull(br, p); err != nil {
			return
		}
		if string(u) != f.user || string(p) != f.pass {
			_, _ = c.Write([]byte{1, 1})
			return
		}
		_, _ = c.Write([]byte{1, 0})
	} else {
		_, _ = c.Write([]byte{5, 0x00})
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(br, req); err != nil || req[0] != 5 || req[1] != 1 {
		return
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 3:
		l, err := br.ReadByte()
		if err != nil {
			return
		}
		b := make([]byte, int(l))
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = string(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(br, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	portBytes := make([]byte, 2)
	if _, err := io.ReadFull(br, portBytes); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(portBytes))))
	f.record(req[3], target)
	up, err := net.DialTimeout("tcp", f.dialTarget(target), 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
	relay(br, c, up)
}

func (f *fakeHop) handleHTTP(c net.Conn) {
	br := bufio.NewReader(c)
	req, err := http.ReadRequest(br)
	if err != nil || req.Method != http.MethodConnect {
		return
	}
	if f.user != "" || f.pass != "" {
		want := "Basic " + basic64(f.user+":"+f.pass)
		if req.Header.Get("Proxy-Authorization") != want {
			_, _ = io.WriteString(c, "HTTP/1.1 407 Proxy Authentication Required\r\nContent-Length: 0\r\n\r\n")
			return
		}
	}
	target := req.Host
	f.record(0x00, target)
	up, err := net.DialTimeout("tcp", f.dialTarget(target), 3*time.Second)
	if err != nil {
		_, _ = io.WriteString(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
		return
	}
	defer up.Close()
	_, _ = io.WriteString(c, "HTTP/1.1 200 Connection Established\r\n\r\n")
	relay(br, c, up)
}

func basic64(s string) string {
	return base64.StdEncoding.EncodeToString([]byte(s))
}

// relay copies both ways until either side closes.
func relay(br *bufio.Reader, client, upstream net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(upstream, br)
		if tcp, ok := upstream.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(client, upstream)
		if tcp, ok := client.(*net.TCPConn); ok {
			_ = tcp.CloseWrite()
		}
	}()
	wg.Wait()
}

func (f *fakeHop) dialTarget(target string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	if to, ok := f.rewrite[target]; ok {
		return to
	}
	return target
}

func (f *fakeHop) targets() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.targetsSeen...)
}

func (f *fakeHop) atyps() []byte {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]byte(nil), f.atypSeen...)
}

// startEchoServer starts a TCP echo server and returns its address and an
// accepted-connection counter. The counter proves whether a failed chain ever
// fell back to a direct target connection.
func startEchoServer(t *testing.T) (string, *atomic.Int64) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var accepts atomic.Int64
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			accepts.Add(1)
			go func() {
				defer c.Close()
				_, _ = io.Copy(c, c)
			}()
		}
	}()
	t.Cleanup(func() { _ = ln.Close() })
	return ln.Addr().String(), &accepts
}

func TestChainDialerSingleSOCKS5RemoteDNS(t *testing.T) {
	echoAddr, _ := startEchoServer(t)
	hop := startFakeSOCKS5(t, "", "", map[string]string{"echo.invalid:8080": echoAddr})
	hopAddr, port, _ := net.SplitHostPort(hop.addr())
	chain := EgressChain{
		Hops:        []EgressChainHop{{Type: EgressHopSOCKS5, Addr: hop.addr()}},
		ResolveMode: EgressResolveRemote,
	}
	d, err := NewChainDialer(chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := d.DialContext(ctx, "tcp", "echo.invalid:8080")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("ping")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 4)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "ping" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if atyps := hop.atyps(); len(atyps) != 1 || atyps[0] != 0x03 {
		t.Fatalf("expected a domain CONNECT, got %v", atyps)
	}
	if targets := hop.targets(); len(targets) != 1 || targets[0] != "echo.invalid:8080" {
		t.Fatalf("targets = %v", targets)
	}
	_ = hopAddr
	_ = port
}

func TestChainDialerMultiHopSOCKS5AndHTTPAuth(t *testing.T) {
	echoAddr, _ := startEchoServer(t)
	hop2 := startFakeHTTPConnect(t, "user", "pass", map[string]string{"final.invalid:443": echoAddr})
	hop1 := startFakeSOCKS5(t, "u1", "p1", nil)
	chain := EgressChain{
		Hops: []EgressChainHop{
			{Type: EgressHopSOCKS5, Addr: hop1.addr(), Username: "u1", Password: "p1"},
			{Type: EgressHopHTTP, Addr: hop2.addr(), Username: "user", Password: "pass"},
		},
		ResolveMode: EgressResolveRemote,
	}
	d, err := NewChainDialer(chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "final.invalid:443")
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("hi")); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, 2)
	if _, err := io.ReadFull(conn, got); err != nil || string(got) != "hi" {
		t.Fatalf("echo = %q, %v", got, err)
	}
	if got := hop1.targets(); len(got) != 1 || got[0] != hop2.addr() {
		t.Fatalf("hop1 target = %v, want %s", got, hop2.addr())
	}
	if got := hop2.targets(); len(got) != 1 || got[0] != "final.invalid:443" {
		t.Fatalf("hop2 target = %v", got)
	}
}

func TestChainDialerTorForcesRemoteDNS(t *testing.T) {
	echoAddr, _ := startEchoServer(t)
	hop := startFakeSOCKS5(t, "", "", map[string]string{"tor.invalid:80": echoAddr})
	chain := EgressChain{
		Hops:        []EgressChainHop{{Type: EgressHopTor, Addr: hop.addr()}},
		ResolveMode: EgressResolveLocal, // a tor hop forces remote
	}
	d, err := NewChainDialer(chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := d.chain.ResolveMode; got != EgressResolveRemote {
		t.Fatalf("resolve mode = %q, want remote", got)
	}
	conn, err := d.DialContext(context.Background(), "tcp", "tor.invalid:80")
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if atyps := hop.atyps(); len(atyps) != 1 || atyps[0] != 0x03 {
		t.Fatalf("tor CONNECT must be a domain request, got %v", atyps)
	}
}

func TestChainDialerAuthFailureNeverDirect(t *testing.T) {
	echoAddr, accepts := startEchoServer(t)
	hop := startFakeSOCKS5(t, "right", "secret", nil)
	chain := EgressChain{
		Hops:        []EgressChainHop{{Type: EgressHopSOCKS5, Addr: hop.addr(), Username: "wrong", Password: "credential-should-not-leak"}},
		ResolveMode: EgressResolveRemote,
	}
	d, err := NewChainDialer(chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", echoAddr); err == nil {
		t.Fatal("expected authentication failure")
	} else {
		if !errors.Is(err, ErrEgressChain) {
			t.Fatalf("error is not ErrEgressChain: %v", err)
		}
		if strings.Contains(err.Error(), "credential-should-not-leak") {
			t.Fatalf("error leaked the credential: %v", err)
		}
	}
	if accepts.Load() != 0 {
		t.Fatalf("target was dialled directly %d times", accepts.Load())
	}
}

func TestChainDialerHTTPAuthFailureNeverDirect(t *testing.T) {
	echoAddr, accepts := startEchoServer(t)
	hop := startFakeHTTPConnect(t, "right", "secret", nil)
	chain := EgressChain{
		Hops:        []EgressChainHop{{Type: EgressHopHTTP, Addr: hop.addr(), Username: "wrong", Password: "credential-should-not-leak"}},
		ResolveMode: EgressResolveRemote,
	}
	d, err := NewChainDialer(chain, nil)
	if err != nil {
		t.Fatal(err)
	}
	_, err = d.DialContext(context.Background(), "tcp", echoAddr)
	if err == nil || !errors.Is(err, ErrEgressChain) {
		t.Fatalf("expected chain error, got %v", err)
	}
	if strings.Contains(err.Error(), "credential-should-not-leak") {
		t.Fatalf("error leaked the credential: %v", err)
	}
	if accepts.Load() != 0 {
		t.Fatalf("target was dialled directly %d times", accepts.Load())
	}
}

func TestChainDialerRefusesUDP(t *testing.T) {
	hop := startFakeSOCKS5(t, "", "", nil)
	d, err := NewChainDialer(EgressChain{Hops: []EgressChainHop{{Type: EgressHopSOCKS5, Addr: hop.addr()}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(context.Background(), "udp", "example.invalid:53"); err == nil || !errors.Is(err, ErrEgressChain) {
		t.Fatalf("expected UDP refusal, got %v", err)
	}
}

func TestChainDialerDeadFirstHopNeverDirect(t *testing.T) {
	echoAddr, accepts := startEchoServer(t)
	dead := closedAddr(t)
	d, err := NewChainDialer(EgressChain{Hops: []EgressChainHop{{Type: EgressHopSOCKS5, Addr: dead}}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := d.DialContext(context.Background(), "tcp", echoAddr); err == nil || !errors.Is(err, ErrEgressChain) {
		t.Fatalf("expected chain error, got %v", err)
	}
	if accepts.Load() != 0 {
		t.Fatalf("target was dialled directly %d times", accepts.Load())
	}
}

func closedAddr(t *testing.T) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

func TestNormalizeEgressChain(t *testing.T) {
	good := EgressChain{Hops: []EgressChainHop{{Type: "SOCKS5", Addr: "jump.example:1080"}}}
	if err := NormalizeEgressChain(&good); err != nil {
		t.Fatalf("normalize: %v", err)
	}
	if good.ResolveMode != EgressResolveRemote || good.Hops[0].Type != EgressHopSOCKS5 {
		t.Fatalf("unexpected normalized chain: %+v", good)
	}
	cases := []struct {
		name  string
		chain EgressChain
	}{
		{"empty", EgressChain{}},
		{"too many", EgressChain{Hops: make([]EgressChainHop, MaxEgressChainHops+1)}},
		{"bad type", EgressChain{Hops: []EgressChainHop{{Type: "ftp", Addr: "a:1"}}}},
		{"addr with path", EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "a:1/x"}}}},
		{"addr with userinfo", EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "u:p@a:1"}}}},
		{"addr no port", EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "a"}}}},
		{"tor creds", EgressChain{Hops: []EgressChainHop{{Type: "tor", Addr: "a:1", Username: "u"}}}},
		{"bad resolve mode", EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "a:1"}}, ResolveMode: "sideways"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := NormalizeEgressChain(&tc.chain); err == nil {
				t.Fatal("expected validation error")
			}
		})
	}
	chain := EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "a:1", Username: "u", Password: "very-secret-password"}}}
	if err := NormalizeEgressChain(&chain); err != nil {
		t.Fatal(err)
	}
	if _, err := MarshalEgressChain(chain); err != nil {
		t.Fatal(err)
	}
	// The fingerprint changes when a credential changes and never embeds it.
	fp1, _ := EgressChainFingerprint(&chain)
	chain.Hops[0].Password = "another-secret"
	fp2, _ := EgressChainFingerprint(&chain)
	if fp1 == fp2 {
		t.Fatal("fingerprint did not change with the credential")
	}
	if len(fp1) != 64 {
		t.Fatalf("fingerprint = %q", fp1)
	}
	if strings.Contains(fp1, "very-secret-password") {
		t.Fatal("fingerprint leaked a credential")
	}
}

func TestParseEgressChainEnvRejectsUnknownFields(t *testing.T) {
	if _, err := ParseEgressChainEnv(`{"hops":[],"bogus":true}`); err == nil {
		t.Fatal("expected unknown field to be rejected")
	}
	chain, err := ParseEgressChainEnv(`{"hops":[{"type":"http","addr":"proxy.example:8080"}]}`)
	if err != nil || chain == nil || chain.ResolveMode != EgressResolveRemote {
		t.Fatalf("chain=%+v err=%v", chain, err)
	}
}

func TestValidateExecEgress(t *testing.T) {
	valid := &ExecEgress{
		Chain:           &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}}},
		CheckURLs:       []string{"https://api.ipify.org"},
		ExpectedExitIPs: []string{"203.0.113.10/32"},
		CheckIntervalMS: 60000,
	}
	if err := ValidateExecEgress(valid); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	if valid.Chain.ResolveMode != EgressResolveRemote {
		t.Fatal("chain was not normalized in place")
	}
	bad := []*ExecEgress{
		{Chain: &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "bad addr"}}}},
		{Chain: &EgressChain{Hops: []EgressChainHop{{Type: "tor", Addr: "tor:9050", Password: "x"}}}},
		{CheckURLs: []string{"ftp://example.test"}},
		{CheckURLs: []string{"https://u:p@example.test"}},
		{CheckURLs: nil, ExpectedExitIPs: []string{"203.0.113.10"}},
		{CheckURLs: []string{"https://example.test"}, ExpectedExitIPs: []string{"not-an-ip"}},
		{CheckURLs: []string{"https://example.test"}, CheckIntervalMS: 1000},
	}
	for i, cfg := range bad {
		if err := ValidateExecEgress(cfg); err == nil {
			t.Fatalf("case %d: expected rejection", i)
		}
	}
}

func TestEgressProxyEnvFingerprint(t *testing.T) {
	chainEnv, checkEnv, fp, err := EgressProxyEnv(nil)
	if err != nil || chainEnv != "" || checkEnv != "" || fp != "" {
		t.Fatalf("nil egress = %q %q %q %v", chainEnv, checkEnv, fp, err)
	}
	eg := &ExecEgress{
		Chain:           &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}}},
		CheckURLs:       []string{"https://check.example/ip"},
		ExpectedExitIPs: []string{"203.0.113.10"},
		CheckIntervalMS: 60000,
	}
	chainEnv, checkEnv, fp, err = EgressProxyEnv(eg)
	if err != nil || chainEnv == "" || checkEnv == "" || len(fp) != 64 {
		t.Fatalf("egress env = %q %q %q %v", chainEnv, checkEnv, fp, err)
	}
	if _, _, fp2, _ := EgressProxyEnv(eg); fp2 != fp {
		t.Fatal("fingerprint is not deterministic")
	}
	eg.CheckURLs = []string{"https://other-check.example/ip"}
	if _, _, fp3, _ := EgressProxyEnv(eg); fp3 == fp {
		t.Fatal("fingerprint did not change with the check URL")
	}
}

func TestDockerProxyEgressChainEnvAndRebuild(t *testing.T) {
	f := &captureDocker{imageLabels: map[string]string{LabelEgressChainCapability: "1"}}
	b, _ := newCaptureBackend(t, f, "")
	ctx := context.Background()
	eg := &ExecEgress{
		Chain:           &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}}},
		CheckURLs:       []string{"https://check.example/ip"},
		ExpectedExitIPs: []string{"203.0.113.10"},
		CheckIntervalMS: 60000,
	}
	if _, err := b.ensureTaskCaptureEgress(ctx, "t1", []string{"allowed.example"}, nil, nil, nil, eg); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("proxies = %d, want 1", len(proxies))
	}
	if got := envValue(proxies[0], EnvEgressChain); !strings.Contains(got, "jump.example:1080") || !strings.Contains(got, `"resolve_mode":"remote"`) {
		t.Fatalf("proxy chain env = %q", got)
	}
	if got := envValue(proxies[0], EnvEgressCheck); !strings.Contains(got, "check.example") {
		t.Fatalf("proxy check env = %q", got)
	}
	// The same configuration reuses the proxy.
	egSame := &ExecEgress{
		Chain:           &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}}},
		CheckURLs:       []string{"https://check.example/ip"},
		ExpectedExitIPs: []string{"203.0.113.10"},
		CheckIntervalMS: 60000,
	}
	if _, err := b.ensureTaskCaptureEgress(ctx, "t1", []string{"allowed.example"}, nil, nil, nil, egSame); err != nil {
		t.Fatal(err)
	}
	if proxies, _, _ := f.snapshot(); len(proxies) != 1 {
		t.Fatalf("proxy was rebuilt for an unchanged chain: %d", len(proxies))
	}
	// Changing a hop must replace the proxy, not leave the old route.
	egChanged := &ExecEgress{
		Chain:           &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "jump2.example:1080"}}},
		CheckURLs:       []string{"https://check.example/ip"},
		ExpectedExitIPs: []string{"203.0.113.10"},
		CheckIntervalMS: 60000,
	}
	if _, err := b.ensureTaskCaptureEgress(ctx, "t1", []string{"allowed.example"}, nil, nil, nil, egChanged); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ = f.snapshot()
	if len(proxies) != 2 {
		t.Fatalf("changed chain did not rebuild the proxy: %d", len(proxies))
	}
	if got := envValue(proxies[1], EnvEgressChain); !strings.Contains(got, "jump2.example:1080") {
		t.Fatalf("rebuilt proxy chain env = %q", got)
	}
}

func TestDockerProxyEgressChainRequiresImageCapability(t *testing.T) {
	f := &captureDocker{}
	b, _ := newCaptureBackend(t, f, "")
	eg := &ExecEgress{Chain: &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}}}}
	_, err := b.ensureTaskCaptureEgress(context.Background(), "t1", []string{"allowed.example"}, nil, nil, nil, eg)
	if err == nil || !strings.Contains(err.Error(), LabelEgressChainCapability) {
		t.Fatalf("expected image capability refusal, got %v", err)
	}
	if proxies, _, _ := f.snapshot(); len(proxies) != 0 {
		t.Fatalf("proxy created despite capability refusal: %d", len(proxies))
	}
}

func TestDockerKillSwitchUsesGatewayNetwork(t *testing.T) {
	f := &captureDocker{chainNet: true, imageLabels: map[string]string{
		LabelEgressChainCapability:   "1",
		LabelEgressGatewayCapability: "1",
	}}
	b, _ := newCaptureBackend(t, f, "")
	eg := &ExecEgress{Chain: &EgressChain{
		Hops:        []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}},
		ResolveMode: "remote",
		KillSwitch:  true,
	}}
	if _, err := b.ensureTaskCaptureEgress(context.Background(), "t1", []string{"allowed.example"}, nil, nil, nil, eg); err != nil {
		t.Fatal(err)
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("proxies = %d, want 1", len(proxies))
	}
	proxyChain := envValue(proxies[0], EnvEgressChain)
	if !strings.Contains(proxyChain, ChainGatewayName("t1")) || strings.Contains(proxyChain, "jump.example") {
		t.Fatalf("task proxy must point only at the gateway, got %q", proxyChain)
	}
	// The target-scope never-list covers the internal chain network, so the
	// proxy's policy cannot be asked to reach the gateway/Tor on other ports.
	if never := envValue(proxies[0], "ARTEX_NEVER_CIDRS"); !strings.Contains(never, "172.32.9.0/24") {
		t.Fatalf("never-list %q lacks the chain network", never)
	}
	gateways := f.gatewaySnapshot()
	if len(gateways) != 1 {
		t.Fatalf("gateways = %d, want 1", len(gateways))
	}
	if got := envValue(gateways[0].Env, EnvEgressChain); !strings.Contains(got, "jump.example:1080") {
		t.Fatalf("gateway did not get the configured chain: %q", got)
	}
	if gateways[0].Labels[LabelComponent] != ComponentChainGateway || gateways[0].Labels[LabelTask] != "t1" {
		t.Fatalf("gateway labels = %v, want the task chain gateway labels", gateways[0].Labels)
	}
	if gateways[0].NetworkMode != DefaultChainNet || len(gateways[0].PortBindings) != 0 || gateways[0].PublishAll {
		t.Fatalf("gateway host config = network=%q ports=%v publishAll=%v, want internal chain-net and no host ports",
			gateways[0].NetworkMode, gateways[0].PortBindings, gateways[0].PublishAll)
	}
	// The proxy joins the internal chain network, never the egress network.
	connects := f.networkConnects()
	// Gateway joins egress-net first; the task proxy then joins chain-net only.
	if !slices.Equal(connects, []string{DefaultEgressNet, DefaultChainNet}) {
		t.Fatalf("network connects = %v, want gateway egress then proxy chain", connects)
	}
	if err := b.StopEgress(context.Background(), "t1"); err != nil {
		t.Fatalf("stop egress: %v", err)
	}
	_, workers, removed := f.snapshot()
	if len(workers) != 1 {
		t.Fatalf("worker was removed with the egress: %d", len(workers))
	}
	if !slices.Contains(removed, "proxy-1") || !slices.Contains(removed, "gateway-1") {
		t.Fatalf("removed containers = %v, want proxy and gateway", removed)
	}
	tc := b.tasks["t1"]
	if tc.proxyID != "" || tc.gatewayID != "" {
		t.Fatalf("StopEgress left tracked containers proxy=%q gateway=%q", tc.proxyID, tc.gatewayID)
	}
}

func TestDockerGatewayImageCapabilityRequired(t *testing.T) {
	proxyLabels := map[string]string{LabelEgressChainCapability: "1"}
	gatewayLabels := map[string]string{
		LabelEgressChainCapability:   "1",
		LabelEgressGatewayCapability: "1",
	}
	cases := []struct {
		name  string
		setup func(*captureDocker)
		want  string
	}{
		{
			name: "missing label",
			setup: func(f *captureDocker) {
				f.imageLabelsByName = map[string]map[string]string{
					DefaultProxyImage:   proxyLabels,
					DefaultGatewayImage: {LabelEgressChainCapability: "1"},
				}
			},
			want: "does not advertise " + LabelEgressGatewayCapability + "=1",
		},
		{
			name: "uninspectable image",
			setup: func(f *captureDocker) {
				f.imageLabelsByName = map[string]map[string]string{
					DefaultProxyImage:   proxyLabels,
					DefaultGatewayImage: gatewayLabels,
				}
				f.imageInspectStatus = map[string]int{DefaultGatewayImage: http.StatusNotFound}
			},
			want: "cannot be inspected (HTTP 404)",
		},
		{
			name: "invalid inspect JSON",
			setup: func(f *captureDocker) {
				f.imageLabelsByName = map[string]map[string]string{
					DefaultProxyImage:   proxyLabels,
					DefaultGatewayImage: gatewayLabels,
				}
				f.imageInspectBody = map[string]string{DefaultGatewayImage: "not-json"}
			},
			want: "invalid JSON",
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := &captureDocker{chainNet: true}
			tc.setup(f)
			b, _ := newCaptureBackend(t, f, "")
			const secret = "gateway-capability-secret-0001"
			eg := &ExecEgress{Chain: &EgressChain{
				Hops:        []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080", Username: "u", Password: secret}},
				ResolveMode: "remote",
				KillSwitch:  true,
			}}
			_, err := b.ensureTaskCaptureEgress(context.Background(), "t1", []string{"allowed.example"}, nil, nil, nil, eg)
			if err == nil || !strings.Contains(err.Error(), tc.want) || !strings.Contains(err.Error(), LabelEgressGatewayCapability) {
				t.Fatalf("error = %v, want refusal containing %q and the gateway label", err, tc.want)
			}
			if strings.Contains(err.Error(), secret) {
				t.Fatalf("error leaked the hop credential: %v", err)
			}
			if got := f.gatewaySnapshot(); len(got) != 0 {
				t.Fatalf("gateway created despite failed image capability check: %+v", got)
			}
			if proxies, _, _ := f.snapshot(); len(proxies) != 0 {
				t.Fatalf("proxy created despite failed gateway capability check: %d", len(proxies))
			}
			if connects := f.networkConnects(); len(connects) != 0 {
				t.Fatalf("network connects = %v, want none", connects)
			}
		})
	}
}

func TestDockerKillSwitchProxyFailureRemovesGateway(t *testing.T) {
	f := &captureDocker{
		chainNet: true,
		imageLabels: map[string]string{
			LabelEgressChainCapability:   "1",
			LabelEgressGatewayCapability: "1",
		},
		proxyCreateStatus: http.StatusInternalServerError,
	}
	b, _ := newCaptureBackend(t, f, "")
	eg := &ExecEgress{Chain: &EgressChain{
		Hops:        []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}},
		ResolveMode: "remote",
		KillSwitch:  true,
	}}
	_, err := b.ensureTaskCaptureEgress(context.Background(), "t1", []string{"allowed.example"}, nil, nil, nil, eg)
	if err == nil || !strings.Contains(err.Error(), "HTTP 500") {
		t.Fatalf("error = %v, want the proxy create failure", err)
	}
	if got := f.gatewaySnapshot(); len(got) != 1 {
		t.Fatalf("gateways created = %d, want the gateway attempt before proxy failure", len(got))
	}
	_, _, removed := f.snapshot()
	if !slices.Contains(removed, "gateway-1") || !slices.Contains(removed, ChainGatewayName("t1")) {
		t.Fatalf("removed containers = %v, want the failed task's gateway removed by ID and name", removed)
	}
	if tc := b.tasks["t1"]; tc.gatewayID != "" || tc.proxyID != "" {
		t.Fatalf("failed proxy creation left tracked containers proxy=%q gateway=%q", tc.proxyID, tc.gatewayID)
	}
}

func TestDockerKillSwitchWithADBEndpointsFailsClosed(t *testing.T) {
	f := &captureDocker{
		chainNet: true,
		imageLabels: map[string]string{
			LabelEgressChainCapability:   "1",
			LabelEgressGatewayCapability: "1",
		},
	}
	b, _ := newCaptureBackend(t, f, "")
	b.cfg.ADBAllowEndpoints = []netip.AddrPort{netip.MustParseAddrPort("172.22.0.1:5037")}
	b.cfg.ADBSerial = "emulator-5554"
	const secret = "adb-kill-switch-secret-0001"
	eg := &ExecEgress{Chain: &EgressChain{
		Hops:        []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080", Password: secret}},
		ResolveMode: "remote",
		KillSwitch:  true,
	}}
	_, err := b.ensureTaskCaptureEgress(context.Background(), "t1", []string{"allowed.example"}, nil, nil, nil, eg)
	if err == nil || !strings.Contains(err.Error(), "ADB") || !strings.Contains(err.Error(), "kill_switch") {
		t.Fatalf("error = %v, want an explicit ADB + kill_switch refusal", err)
	}
	if strings.Contains(err.Error(), secret) {
		t.Fatalf("error leaked the hop credential: %v", err)
	}
	if got := f.gatewaySnapshot(); len(got) != 0 {
		t.Fatalf("gateway created despite ADB + kill_switch refusal: %+v", got)
	}
	if proxies, workers, _ := f.snapshot(); len(proxies) != 0 || len(workers) != 0 {
		t.Fatalf("containers created despite refusal: proxies=%d workers=%d", len(proxies), len(workers))
	}
	if connects := f.networkConnects(); len(connects) != 0 {
		t.Fatalf("network connects = %v, want none", connects)
	}
}

func TestDockerInlineChainWithADBEndpointsStillAllowed(t *testing.T) {
	f := &captureDocker{imageLabels: map[string]string{LabelEgressChainCapability: "1"}}
	b, _ := newCaptureBackend(t, f, "")
	b.cfg.ADBAllowEndpoints = []netip.AddrPort{netip.MustParseAddrPort("172.22.0.1:5037")}
	b.cfg.ADBSerial = "emulator-5554"
	eg := &ExecEgress{Chain: &EgressChain{
		Hops:        []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}},
		ResolveMode: "remote",
		KillSwitch:  false,
	}}
	if _, err := b.ensureTaskCaptureEgress(context.Background(), "t1", []string{"allowed.example"}, nil, nil, nil, eg); err != nil {
		t.Fatalf("inline chain with ADB endpoints refused: %v", err)
	}
	proxies, _, _ := f.snapshot()
	if len(proxies) != 1 {
		t.Fatalf("proxies = %d, want 1", len(proxies))
	}
	if got := envValue(proxies[0], EnvADBAllowEndpoints); got != "172.22.0.1:5037" {
		t.Fatalf("%s = %q, want the exact ADB endpoint", EnvADBAllowEndpoints, got)
	}
	if got := envValue(proxies[0], EnvADBSerial); got != "emulator-5554" {
		t.Fatalf("%s = %q, want emulator-5554", EnvADBSerial, got)
	}
	if got := envValue(proxies[0], EnvEgressChain); !strings.Contains(got, "jump.example:1080") {
		t.Fatalf("proxy chain env = %q", got)
	}
	if got := f.gatewaySnapshot(); len(got) != 0 {
		t.Fatalf("inline mode created a gateway: %+v", got)
	}
}

func TestDialTargetADBEndpointBypassesChain(t *testing.T) {
	pol, err := NewEgressPolicy("t1", nil, []string{"203.0.113.0/24"}, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Never = []netip.Prefix{netip.MustParsePrefix("172.22.0.0/16")}
	pol.ADBEndpoints = []netip.AddrPort{netip.MustParseAddrPort("172.22.0.3:5037")}
	pol.ADBSerial = "emulator-5554"
	dead := closedAddr(t)
	pol.Chain = &EgressChain{
		Hops:        []EgressChainHop{{Type: EgressHopSOCKS5, Addr: dead}},
		ResolveMode: EgressResolveRemote,
	}
	var dialed []string
	pol.Dialer = func(_ context.Context, _, addr string) (net.Conn, error) {
		dialed = append(dialed, addr)
		c1, c2 := net.Pipe()
		_ = c2.Close()
		return c1, nil
	}
	conn, addr, err := pol.DialTarget(context.Background(), "172.22.0.3", 5037, "socks5")
	if err != nil {
		t.Fatalf("ADB endpoint through the policy failed: %v", err)
	}
	_ = conn.Close()
	if addr.String() != "172.22.0.3" || !slices.Equal(dialed, []string{"172.22.0.3:5037"}) {
		t.Fatalf("ADB dial addr=%v dialed=%v, want the exact endpoint directly", addr, dialed)
	}
	// A normal target must still go through the chain and never the direct
	// dialer when the hop is unreachable.
	dialed = nil
	if _, _, err := pol.DialTarget(context.Background(), "203.0.113.10", 443, "https-connect"); !errors.Is(err, ErrEgressChain) {
		t.Fatalf("non-ADB target err = %v, want ErrEgressChain", err)
	}
	if len(dialed) != 0 {
		t.Fatalf("non-ADB target fell back to the direct dialer: %v", dialed)
	}
}

func TestDockerCheckTaskEgressProbesProxyContainer(t *testing.T) {
	f := &captureDocker{
		imageLabels: map[string]string{LabelEgressChainCapability: "1"},
		probeStdout: `{"ok":true,"exit_ip":"203.0.113.10","latency_ms":12,"checked_at":"2026-12-25T00:00:00Z"}` + "\n",
	}
	b, _ := newCaptureBackend(t, f, "")
	eg := &ExecEgress{Chain: &EgressChain{Hops: []EgressChainHop{{Type: "socks5", Addr: "jump.example:1080"}}}}
	if _, err := b.ensureTaskCaptureEgress(context.Background(), "t1", []string{"allowed.example"}, nil, nil, nil, eg); err != nil {
		t.Fatal(err)
	}
	res, err := b.CheckTaskEgress(context.Background(), "t1")
	if err != nil {
		t.Fatal(err)
	}
	if !res.OK || res.ExitIP != "203.0.113.10" || res.CheckedAt.IsZero() {
		t.Fatalf("probe result = %+v", res)
	}
}

func TestCheckChainThroughChain(t *testing.T) {
	httpSrv := startFakeCheckServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.10\n")
	})
	hop := startFakeSOCKS5(t, "", "", map[string]string{"check.invalid:80": httpSrv})
	chain := EgressChain{Hops: []EgressChainHop{{Type: EgressHopSOCKS5, Addr: hop.addr()}}}
	res := CheckChain(context.Background(), chain, []string{"http://check.invalid:80"}, 5*time.Second)
	if !res.OK || res.ExitIP != "203.0.113.10" {
		t.Fatalf("result = %+v", res)
	}
	if res.Error != "" {
		t.Fatalf("unexpected error: %s", res.Error)
	}
	matched := CheckChainWithExpectations(context.Background(), chain, []string{"http://check.invalid:80"}, []string{"203.0.113.0/24"}, 5*time.Second)
	if !matched.OK {
		t.Fatalf("matching expectation failed: %+v", matched)
	}
	mismatch := CheckChainWithExpectations(context.Background(), chain, []string{"http://check.invalid:80"}, []string{"198.51.100.1"}, 5*time.Second)
	if mismatch.OK {
		t.Fatalf("mismatching expectation accepted: %+v", mismatch)
	}
	if strings.Contains(mismatch.Error, "198.51.100.1") {
		t.Fatalf("error echoed the expected IP: %s", mismatch.Error)
	}
}

func TestCheckChainNeverFallsBackDirect(t *testing.T) {
	httpSrv := startFakeCheckServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "203.0.113.10")
	})
	dead := closedAddr(t)
	chain := EgressChain{Hops: []EgressChainHop{{Type: EgressHopSOCKS5, Addr: dead}}}
	// The URL host resolves locally to the real check server; a direct
	// fallback would succeed, so failure proves the chain path is mandatory.
	u, _ := url.Parse("http://" + httpSrv)
	res := CheckChain(context.Background(), chain, []string{u.String()}, 3*time.Second)
	if res.OK {
		t.Fatalf("check fell back to a direct connection: %+v", res)
	}
	if res.Error == "" || strings.Contains(res.Error, "127.0.0.1") {
		t.Fatalf("unsafe error: %q", res.Error)
	}
}

func TestCheckChainRejectsRedirectsAndNonIP(t *testing.T) {
	target := startFakeCheckServer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/elsewhere", http.StatusFound)
	})
	hop := startFakeSOCKS5(t, "", "", map[string]string{"redirect.invalid:80": target})
	chain := EgressChain{Hops: []EgressChainHop{{Type: EgressHopSOCKS5, Addr: hop.addr()}}}
	res := CheckChain(context.Background(), chain, []string{"http://redirect.invalid:80"}, 5*time.Second)
	if res.OK {
		t.Fatalf("redirect accepted: %+v", res)
	}
	target2 := startFakeCheckServer(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, strings.Repeat("x", 1024))
	})
	hop2 := startFakeSOCKS5(t, "", "", map[string]string{"body.invalid:80": target2})
	chain2 := EgressChain{Hops: []EgressChainHop{{Type: EgressHopSOCKS5, Addr: hop2.addr()}}}
	res2 := CheckChain(context.Background(), chain2, []string{"http://body.invalid:80"}, 5*time.Second)
	if res2.OK || res2.Error == "" {
		t.Fatalf("oversized non-IP body accepted: %+v", res2)
	}
}

func TestCheckChainSanitizesCredentialsInErrors(t *testing.T) {
	hop := startFakeSOCKS5(t, "user", "top-secret-value", nil)
	chain := EgressChain{Hops: []EgressChainHop{{Type: EgressHopSOCKS5, Addr: hop.addr(), Username: "user", Password: "wrong-top-secret-value"}}}
	res := CheckChain(context.Background(), chain, []string{"http://check.invalid:80"}, 3*time.Second)
	if res.OK || res.Error == "" {
		t.Fatalf("result = %+v", res)
	}
	if strings.Contains(res.Error, "top-secret-value") || strings.Contains(res.Error, "wrong") {
		t.Fatalf("error leaked a credential: %q", res.Error)
	}
}

func startFakeCheckServer(t *testing.T, h http.HandlerFunc) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &http.Server{Handler: h}
	go func() { _ = srv.Serve(ln) }()
	t.Cleanup(func() { _ = srv.Close() })
	return ln.Addr().String()
}
