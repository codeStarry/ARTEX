package server

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/Autumn-27/artex/agent"
	"github.com/Autumn-27/artex/sandbox"
)

// startPanelFakeSOCKS5 is a minimal no-auth SOCKS5 hop that rewrites a target
// host:port to a local test server. It records the requested targets so tests
// can assert the panel dialed the chain instead of resolving/dialing directly.
func startPanelFakeSOCKS5(t *testing.T, rewrite map[string]string) (string, func() []string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var mu sync.Mutex
	var seen []string
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				br := bufio.NewReader(c)
				var head [2]byte
				if _, err := io.ReadFull(br, head[:]); err != nil {
					return
				}
				methods := make([]byte, int(head[1]))
				if _, err := io.ReadFull(br, methods); err != nil {
					return
				}
				if _, err := c.Write([]byte{0x05, 0x00}); err != nil {
					return
				}
				var req [4]byte
				if _, err := io.ReadFull(br, req[:]); err != nil {
					return
				}
				var host string
				switch req[3] {
				case 0x01:
					var b [4]byte
					if _, err := io.ReadFull(br, b[:]); err != nil {
						return
					}
					host = net.IP(b[:]).String()
				case 0x03:
					l, err := br.ReadByte()
					if err != nil {
						return
					}
					b := make([]byte, int(l))
					if _, err := io.ReadFull(br, b); err != nil {
						return
					}
					host = string(b)
				case 0x04:
					var b [16]byte
					if _, err := io.ReadFull(br, b[:]); err != nil {
						return
					}
					host = net.IP(b[:]).String()
				default:
					return
				}
				var pb [2]byte
				if _, err := io.ReadFull(br, pb[:]); err != nil {
					return
				}
				target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb[:]))))
				mu.Lock()
				seen = append(seen, target)
				mu.Unlock()
				dest := rewrite[target]
				if dest == "" {
					_, _ = c.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				up, err := net.Dial("tcp", dest)
				if err != nil {
					_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
					return
				}
				defer up.Close()
				if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
					return
				}
				done := make(chan struct{}, 2)
				go func() {
					_, _ = io.Copy(up, br)
					done <- struct{}{}
				}()
				go func() {
					_, _ = io.Copy(c, up)
					done <- struct{}{}
				}()
				<-done
			}(c)
		}
	}()
	return ln.Addr().String(), func() []string {
		mu.Lock()
		defer mu.Unlock()
		return append([]string(nil), seen...)
	}
}

// The panel HTTP custom tool in ARTEX_SANDBOX=required mode routes its request
// through the task's configured egress chain (remote resolution, no local DNS).
func TestPanelHTTPToolRoutesThroughEgressChain(t *testing.T) {
	sandboxRequired(t)
	srv, hits := canaryServer(t, "127.0.0.1", nil)
	hop, seen := startPanelFakeSOCKS5(t, map[string]string{
		"target.invalid:80": srv.Listener.Addr().String(),
	})
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:       "panel-chain",
		ScopeDomains: []string{"target.invalid"},
		Egress: &sandbox.ExecEgress{Chain: &sandbox.EgressChain{
			Hops:        []sandbox.EgressChainHop{{Type: sandbox.EgressHopSOCKS5, Addr: hop}},
			ResolveMode: sandbox.EgressResolveRemote,
		}},
	})
	res := runHTTPSpec(t, ctx, map[string]any{"method": "GET", "url": "http://target.invalid/"})
	if res.IsError || !strings.Contains(res.Flatten(), "CANARY_BODY") {
		t.Fatalf("chained panel request failed: isError=%v text=%q", res.IsError, res.Flatten())
	}
	if hits.Load() != 1 {
		t.Fatalf("target server hits = %d, want 1 through the chain", hits.Load())
	}
	if got := seen(); len(got) != 1 || got[0] != "target.invalid:80" {
		t.Fatalf("chain saw targets %v, want target.invalid:80", got)
	}
}

// The shared-browser input guard uses the task policy with its chain, so a
// remote-resolution chain does not resolve the target name locally.
func TestSharedBrowserGuardUsesRemoteEgressChain(t *testing.T) {
	ctx := agent.WithSandboxRunInfo(context.Background(), agent.SandboxRunInfo{
		TaskID:       "browser-chain",
		ScopeDomains: []string{"target.invalid"},
		Egress: &sandbox.ExecEgress{Chain: &sandbox.EgressChain{
			Hops:        []sandbox.EgressChainHop{{Type: sandbox.EgressHopSOCKS5, Addr: "127.0.0.1:1"}},
			ResolveMode: sandbox.EgressResolveRemote,
		}},
	})
	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", json.RawMessage(`{"url":"http://target.invalid/"}`)); err != nil {
		t.Fatalf("remote chain browser input refused without local DNS: %v", err)
	}
	if err := sandboxCheckBrowserInput(ctx, "browser_navigate", json.RawMessage(`{"url":"http://outside.invalid/"}`)); err == nil {
		t.Fatal("out-of-scope browser URL accepted under the remote chain")
	}
}
