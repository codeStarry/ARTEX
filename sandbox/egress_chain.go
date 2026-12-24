package sandbox

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// ErrEgressChain marks a failure inside the configured egress chain: the
// first-hop connection, a hop handshake, or the chain configuration itself.
// It is never a refusal of the target destination, and a chain error must
// never be answered by dialling the target directly.
var ErrEgressChain = errors.New("egress chain failed")

// ErrEgressKillSwitch marks a connection refused by the chain health gate.
var ErrEgressKillSwitch = errors.New("egress chain kill switch")

const (
	// MaxEgressChainHops bounds a chain. A chain is ordered nearest hop first.
	MaxEgressChainHops = 8
	// MaxEgressChainEnvBytes bounds the serialized ARTEX_EGRESS_CHAIN entry.
	MaxEgressChainEnvBytes  = 64 << 10
	MaxEgressChainAddrBytes = 512
	MaxEgressChainUserBytes = 256
	MaxEgressChainPassBytes = 512
	// MaxEgressChainCheckURLs bounds the exit-IP check URL list.
	MaxEgressChainCheckURLs     = 8
	MaxEgressChainCheckURLBytes = 2048
	// MaxEgressChainExpectedIPs bounds the expected exit IP/CIDR list.
	MaxEgressChainExpectedIPs = 64
	// EgressChainHopTimeout bounds one hop's TCP connect and handshake.
	EgressChainHopTimeout = 15 * time.Second
)

// EgressChainHopType values.
const (
	EgressHopSOCKS5 = "socks5"
	EgressHopHTTP   = "http"
	EgressHopTor    = "tor"
)

// EgressResolveMode values.
const (
	EgressResolveLocal  = "local"
	EgressResolveRemote = "remote"
)

// EgressResolutionRemote marks an audit entry whose target name was resolved
// by the chain (the last hop) rather than by the policy process.
const EgressResolutionRemote = "remote"

// EgressChainHop is one hop of an egress chain.
type EgressChainHop struct {
	Type     string `json:"type"` // socks5 | http | tor
	Addr     string `json:"addr"` // host:port
	Username string `json:"username,omitempty"`
	Password string `json:"password,omitempty"`
}

// EgressChain is the ordered hop list plus the resolution policy of a chain.
// Hops are ordered nearest the ARTEX process first. The type is shared by the
// panel, runner, egress proxy and gateway and deliberately imports no db code.
type EgressChain struct {
	Hops           []EgressChainHop `json:"hops"`
	ResolveMode    string           `json:"resolve_mode"` // local | remote
	RequireHealthy bool             `json:"require_healthy,omitempty"`
	KillSwitch     bool             `json:"kill_switch,omitempty"`
}

// HasTor reports whether the chain contains a tor hop.
func (c EgressChain) HasTor() bool {
	for _, h := range c.Hops {
		if h.Type == EgressHopTor {
			return true
		}
	}
	return false
}

// ValidateEgressChainAddr checks a bare host:port hop address.
func ValidateEgressChainAddr(raw string) error {
	if raw == "" || len(raw) > MaxEgressChainAddrBytes {
		return fmt.Errorf("hop addr must be 1-%d bytes", MaxEgressChainAddrBytes)
	}
	if strings.ContainsAny(raw, "/?#@\\ \t\r\n") {
		return errors.New("hop addr must be a bare host:port")
	}
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		return errors.New("hop addr must be a bare host:port")
	}
	if host == "" {
		return errors.New("hop addr has an empty host")
	}
	if err := validateHostName(host); err != nil {
		return err
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return errors.New("hop addr has an invalid port")
	}
	return nil
}

func validateHostName(host string) error {
	if host == "" || len(host) > 253 {
		return errors.New("invalid host")
	}
	if _, err := netip.ParseAddr(host); err == nil {
		return nil
	}
	for _, r := range host {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9':
		case r == '-', r == '.', r == '_':
		default:
			return errors.New("invalid host")
		}
	}
	return nil
}

// NormalizeEgressChain validates a chain and returns it in canonical form:
// resolve_mode is filled in, a tor hop forces remote resolution and hop types
// are lower-cased. Error text never includes hop credentials.
func NormalizeEgressChain(chain *EgressChain) error {
	if chain == nil {
		return errors.New("missing egress chain")
	}
	if len(chain.Hops) < 1 || len(chain.Hops) > MaxEgressChainHops {
		return fmt.Errorf("egress chain must have 1-%d hops", MaxEgressChainHops)
	}
	remote := strings.EqualFold(strings.TrimSpace(chain.ResolveMode), EgressResolveRemote)
	mode := strings.ToLower(strings.TrimSpace(chain.ResolveMode))
	if mode == "" {
		mode = EgressResolveRemote
		remote = true
	}
	if mode != EgressResolveLocal && mode != EgressResolveRemote {
		return fmt.Errorf("resolve_mode must be %q or %q", EgressResolveLocal, EgressResolveRemote)
	}
	hops := make([]EgressChainHop, 0, len(chain.Hops))
	for i, raw := range chain.Hops {
		h := EgressChainHop{
			Type:     strings.ToLower(strings.TrimSpace(raw.Type)),
			Addr:     strings.TrimSpace(raw.Addr),
			Username: raw.Username,
			Password: raw.Password,
		}
		switch h.Type {
		case EgressHopSOCKS5, EgressHopHTTP, EgressHopTor:
		default:
			return fmt.Errorf("hop %d has unsupported type (want socks5, http or tor)", i+1)
		}
		if err := ValidateEgressChainAddr(h.Addr); err != nil {
			return fmt.Errorf("hop %d: %w", i+1, err)
		}
		if len(h.Username) > MaxEgressChainUserBytes {
			return fmt.Errorf("hop %d username is too long", i+1)
		}
		if len(h.Password) > MaxEgressChainPassBytes {
			return fmt.Errorf("hop %d password is too long", i+1)
		}
		if strings.ContainsAny(h.Username+h.Password, "\x00\r\n") {
			return fmt.Errorf("hop %d credentials contain a control character", i+1)
		}
		if h.Type == EgressHopTor {
			if h.Username != "" || h.Password != "" {
				return fmt.Errorf("hop %d (tor) must not carry credentials", i+1)
			}
			remote = true
		}
		hops = append(hops, h)
	}
	if remote {
		mode = EgressResolveRemote
	}
	chain.Hops = hops
	chain.ResolveMode = mode
	return nil
}

// ValidateEgressCheckURLs checks the exit-IP check URLs. Only http and https
// without embedded credentials are accepted.
func ValidateEgressCheckURLs(urls []string) error {
	if len(urls) < 1 || len(urls) > MaxEgressChainCheckURLs {
		return fmt.Errorf("check_urls must contain 1-%d URLs", MaxEgressChainCheckURLs)
	}
	for i, raw := range urls {
		raw = strings.TrimSpace(raw)
		if raw == "" || len(raw) > MaxEgressChainCheckURLBytes {
			return fmt.Errorf("check_urls[%d] is empty or too long", i)
		}
		u, err := parseCheckURL(raw)
		if err != nil {
			return fmt.Errorf("check_urls[%d]: %w", i, err)
		}
		if u.User != nil {
			return fmt.Errorf("check_urls[%d] must not contain credentials", i)
		}
	}
	return nil
}

// ValidateEgressExpectedIPs checks exact IP or CIDR strings.
func ValidateEgressExpectedIPs(ips []string) error {
	if len(ips) > MaxEgressChainExpectedIPs {
		return fmt.Errorf("at most %d expected exit IPs are allowed", MaxEgressChainExpectedIPs)
	}
	for i, raw := range ips {
		raw = strings.TrimSpace(raw)
		if raw == "" {
			return fmt.Errorf("expected_exit_ips[%d] is empty", i)
		}
		if strings.Contains(raw, "/") {
			if _, err := netip.ParsePrefix(raw); err != nil {
				return fmt.Errorf("expected_exit_ips[%d] is not an IP or CIDR", i)
			}
			continue
		}
		if _, err := netip.ParseAddr(raw); err != nil {
			return fmt.Errorf("expected_exit_ips[%d] is not an IP or CIDR", i)
		}
	}
	return nil
}

// ParseEgressChainEnv parses the ARTEX_EGRESS_CHAIN environment value.
func ParseEgressChainEnv(raw string) (*EgressChain, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	if len(raw) > MaxEgressChainEnvBytes {
		return nil, fmt.Errorf("ARTEX_EGRESS_CHAIN exceeds %d bytes", MaxEgressChainEnvBytes)
	}
	var chain EgressChain
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&chain); err != nil {
		return nil, errors.New("invalid ARTEX_EGRESS_CHAIN JSON")
	}
	if dec.More() {
		return nil, errors.New("invalid ARTEX_EGRESS_CHAIN JSON")
	}
	if err := NormalizeEgressChain(&chain); err != nil {
		return nil, err
	}
	return &chain, nil
}

// MarshalEgressChain renders the canonical compact JSON used in the proxy
// environment. It returns an error for a chain that does not normalize.
func MarshalEgressChain(chain EgressChain) ([]byte, error) {
	if err := NormalizeEgressChain(&chain); err != nil {
		return nil, err
	}
	raw, err := json.Marshal(chain)
	if err != nil {
		return nil, err
	}
	if len(raw) > MaxEgressChainEnvBytes {
		return nil, fmt.Errorf("egress chain serializes to %d bytes; limit is %d", len(raw), MaxEgressChainEnvBytes)
	}
	return raw, nil
}

// ParseEgressCheckEnv parses the ARTEX_EGRESS_CHECK environment value: the
// exit-IP check part of an ExecEgress. An empty value is nil.
func ParseEgressCheckEnv(raw string) (*ExecEgress, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil, nil
	}
	var cfg ExecEgress
	dec := json.NewDecoder(strings.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return nil, errors.New("invalid ARTEX_EGRESS_CHECK JSON")
	}
	if err := ValidateExecEgress(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

// EgressChainFingerprint hashes the canonical chain JSON. It is part of the
// proxy rebuild key, so any hop or credential change replaces the proxy.
func EgressChainFingerprint(chain *EgressChain) (string, error) {
	if chain == nil {
		return "", nil
	}
	raw, err := MarshalEgressChain(*chain)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// EgressProxyEnv renders the proxy container environment for one egress
// configuration and its rebuild fingerprint:
//
//   - chainJSON is ARTEX_EGRESS_CHAIN (empty when no chain is configured);
//   - checkJSON is ARTEX_EGRESS_CHECK (empty when no check is configured);
//   - fingerprint changes whenever either changes and never embeds them.
//
// A nil egress returns empty values, so the pre-chain environment is
// byte-identical.
func EgressProxyEnv(egress *ExecEgress) (chainJSON, checkJSON, fingerprint string, err error) {
	if egress == nil {
		return "", "", "", nil
	}
	if egress.Chain != nil {
		raw, err := MarshalEgressChain(*egress.Chain)
		if err != nil {
			return "", "", "", err
		}
		chainJSON = string(raw)
	}
	if len(egress.CheckURLs) > 0 || len(egress.ExpectedExitIPs) > 0 || egress.CheckIntervalMS > 0 {
		if len(egress.CheckURLs) == 0 {
			return "", "", "", errors.New("egress check configuration requires check_urls")
		}
		cfg := ExecEgress{
			CheckURLs:       egress.CheckURLs,
			ExpectedExitIPs: egress.ExpectedExitIPs,
			RequireHealthy:  egress.RequireHealthy,
			CheckIntervalMS: egress.CheckIntervalMS,
		}
		raw, err := json.Marshal(cfg)
		if err != nil {
			return "", "", "", err
		}
		if len(raw) > MaxEgressChainEnvBytes {
			return "", "", "", errors.New("egress check configuration is too large")
		}
		checkJSON = string(raw)
	}
	if chainJSON == "" && checkJSON == "" {
		return "", "", "", nil
	}
	h := sha256.New()
	fmt.Fprintf(h, "%d:%s%d:%s", len(chainJSON), chainJSON, len(checkJSON), checkJSON)
	fingerprint = hex.EncodeToString(h.Sum(nil))
	return chainJSON, checkJSON, fingerprint, nil
}

// ChainDialer tunnels a TCP connection through every hop of an egress chain.
// It never falls back to a direct connection and does not consult proxy
// environment variables.
type ChainDialer struct {
	chain EgressChain
	base  *net.Dialer // only used for the first hop
}

// NewChainDialer builds a dialer for chain. A nil base uses the standard
// 15-second hop timeout.
func NewChainDialer(chain EgressChain, base *net.Dialer) (*ChainDialer, error) {
	if err := NormalizeEgressChain(&chain); err != nil {
		return nil, err
	}
	if base == nil {
		base = &net.Dialer{Timeout: EgressChainHopTimeout, KeepAlive: 30 * time.Second}
	}
	return &ChainDialer{chain: chain, base: base}, nil
}

// DialContext opens target through every hop. network must be a TCP network;
// UDP and other transports are refused rather than bypassing the chain.
func (d *ChainDialer) DialContext(ctx context.Context, network, target string) (net.Conn, error) {
	switch strings.ToLower(strings.TrimSpace(network)) {
	case "tcp", "tcp4", "tcp6":
	default:
		return nil, fmt.Errorf("%w: network %q is not supported by the egress chain (TCP only)", ErrEgressChain, network)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if len(d.chain.Hops) == 0 {
		return nil, fmt.Errorf("%w: empty chain", ErrEgressChain)
	}
	host, port, err := splitChainTarget(target)
	if err != nil {
		return nil, fmt.Errorf("%w: invalid target", ErrEgressChain)
	}
	canonicalTarget := net.JoinHostPort(host, port)

	conn, err := d.base.DialContext(ctx, "tcp", d.chain.Hops[0].Addr)
	if err != nil {
		return nil, fmt.Errorf("%w: hop 1 (%s) connect failed: %v", ErrEgressChain, d.chain.Hops[0].Type, err)
	}
	success := false
	defer func() {
		if !success {
			_ = conn.Close()
		}
	}()

	for i, hop := range d.chain.Hops {
		next := canonicalTarget
		if i+1 < len(d.chain.Hops) {
			next = d.chain.Hops[i+1].Addr
		}
		deadline := time.Now().Add(EgressChainHopTimeout)
		if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
			deadline = ctxDeadline
		}
		_ = conn.SetDeadline(deadline)
		nextConn, herr := chainHandshake(conn, hop, next)
		if herr != nil {
			if ctx.Err() != nil {
				return nil, fmt.Errorf("%w: hop %d (%s) handshake cancelled: %v", ErrEgressChain, i+1, hop.Type, ctx.Err())
			}
			return nil, fmt.Errorf("%w: hop %d (%s) handshake failed: %v", ErrEgressChain, i+1, hop.Type, herr)
		}
		conn = nextConn
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		return nil, fmt.Errorf("%w: clear deadline: %v", ErrEgressChain, err)
	}
	success = true
	return conn, nil
}

func splitChainTarget(target string) (string, string, error) {
	host, portStr, err := net.SplitHostPort(target)
	if err != nil || host == "" {
		return "", "", errors.New("invalid host:port")
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port < 1 || port > 65535 {
		return "", "", errors.New("invalid port")
	}
	if err := validateHostName(host); err != nil {
		return "", "", err
	}
	return host, strconv.Itoa(port), nil
}

func socks5Handshake(conn net.Conn, hop EgressChainHop, target string, forceRemoteDNS bool) error {
	host, port, err := splitChainTarget(target)
	if err != nil {
		return errors.New("invalid handshake target")
	}
	useAuth := hop.Username != "" || hop.Password != ""
	if useAuth {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			return errors.New("socks5 greeting write failed")
		}
	} else {
		if _, err := conn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			return errors.New("socks5 greeting write failed")
		}
	}
	var reply [2]byte
	if _, err := io.ReadFull(conn, reply[:]); err != nil {
		return errors.New("socks5 greeting reply failed")
	}
	if reply[0] != 0x05 {
		return errors.New("socks5 greeting reply has the wrong version")
	}
	switch reply[1] {
	case 0x00:
		if useAuth {
			return errors.New("socks5 hop requires authentication but the server chose no-auth")
		}
	case 0x02:
		if !useAuth {
			return errors.New("socks5 hop requires authentication but no credentials are configured")
		}
		if err := socks5UserPassAuth(conn, hop.Username, hop.Password); err != nil {
			return err
		}
	case 0xff:
		return errors.New("socks5 hop offered no acceptable authentication method")
	default:
		return errors.New("socks5 hop chose an unsupported authentication method")
	}

	addr, _ := netip.ParseAddr(host)
	req := []byte{0x05, 0x01, 0x00}
	remoteName := forceRemoteDNS || !addr.IsValid()
	if addr.IsValid() && !remoteName {
		addr = addr.Unmap()
		if addr.Is4() {
			req = append(req, 0x01)
			b := addr.As4()
			req = append(req, b[:]...)
		} else {
			req = append(req, 0x04)
			b := addr.As16()
			req = append(req, b[:]...)
		}
	} else {
		if len(host) > 255 || strings.ContainsRune(host, 0) {
			return errors.New("socks5 target name is invalid")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, host...)
	}
	p, _ := strconv.Atoi(port)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], uint16(p))
	req = append(req, pb[:]...)
	if _, err := conn.Write(req); err != nil {
		return errors.New("socks5 CONNECT write failed")
	}
	var hdr [4]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return errors.New("socks5 CONNECT reply failed")
	}
	if hdr[0] != 0x05 {
		return errors.New("socks5 CONNECT reply has the wrong version")
	}
	if hdr[1] != 0x00 {
		return fmt.Errorf("socks5 CONNECT refused with reply code 0x%02x", hdr[1])
	}
	var addrLen int
	switch hdr[3] {
	case 0x01:
		addrLen = 4
	case 0x03:
		var l [1]byte
		if _, err := io.ReadFull(conn, l[:]); err != nil {
			return errors.New("socks5 CONNECT reply address is truncated")
		}
		addrLen = int(l[0])
	case 0x04:
		addrLen = 16
	default:
		return errors.New("socks5 CONNECT reply has an unknown address type")
	}
	discard := make([]byte, addrLen+2)
	if _, err := io.ReadFull(conn, discard); err != nil {
		return errors.New("socks5 CONNECT reply address is truncated")
	}
	return nil
}

func socks5UserPassAuth(conn net.Conn, user, pass string) error {
	if len(user) > 255 || len(pass) > 255 || strings.ContainsAny(user+pass, "\x00") {
		return errors.New("socks5 credentials are invalid")
	}
	buf := make([]byte, 0, 3+len(user)+len(pass))
	buf = append(buf, 0x01, byte(len(user)))
	buf = append(buf, user...)
	buf = append(buf, byte(len(pass)))
	buf = append(buf, pass...)
	if _, err := conn.Write(buf); err != nil {
		return errors.New("socks5 authentication write failed")
	}
	var r [2]byte
	if _, err := io.ReadFull(conn, r[:]); err != nil {
		return errors.New("socks5 authentication reply failed")
	}
	if r[0] != 0x01 || r[1] != 0x00 {
		return errors.New("socks5 authentication failed")
	}
	return nil
}

// chainHandshake performs the hop handshake, returning a connection wrapper
// when the HTTP CONNECT response reader consumed bytes past the headers.
func chainHandshake(conn net.Conn, hop EgressChainHop, target string) (net.Conn, error) {
	switch hop.Type {
	case EgressHopSOCKS5:
		return conn, socks5Handshake(conn, hop, target, false)
	case EgressHopTor:
		return conn, socks5Handshake(conn, hop, target, true)
	case EgressHopHTTP:
		var b strings.Builder
		fmt.Fprintf(&b, "CONNECT %s HTTP/1.1\r\nHost: %s\r\n", target, target)
		if hop.Username != "" || hop.Password != "" {
			auth := base64.StdEncoding.EncodeToString([]byte(hop.Username + ":" + hop.Password))
			fmt.Fprintf(&b, "Proxy-Authorization: Basic %s\r\n", auth)
		}
		b.WriteString("\r\n")
		if _, err := io.WriteString(conn, b.String()); err != nil {
			return conn, errors.New("http CONNECT write failed")
		}
		br := bufio.NewReader(conn)
		resp, err := http.ReadResponse(br, &http.Request{Method: http.MethodConnect})
		if err != nil {
			return conn, errors.New("http CONNECT reply failed")
		}
		_ = resp.Body.Close()
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			return conn, fmt.Errorf("http CONNECT refused with status %d", resp.StatusCode)
		}
		if br.Buffered() > 0 {
			return &bufferedConn{Conn: conn, r: br}, nil
		}
		return conn, nil
	}
	return conn, errors.New("unsupported hop type")
}
