package sandbox

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"time"
)

// ChainCheckResult is the outcome of one exit-IP self-check.
type ChainCheckResult struct {
	OK        bool      `json:"ok"`
	ExitIP    string    `json:"exit_ip,omitempty"`
	ExitIP6   string    `json:"exit_ip6,omitempty"`
	LatencyMS int64     `json:"latency_ms"`
	CheckedAt time.Time `json:"checked_at"`
	Error     string    `json:"error,omitempty"`
}

const (
	maxCheckBodyBytes   = 256
	defaultCheckTimeout = 20 * time.Second
)

var (
	errCheckBodyNotIP = errors.New("check URL response is not an IP address")
	errCheckStatus    = errors.New("check URL returned a non-2xx status")
)

// parseCheckURL validates one exit-IP check URL: http or https, a host, and
// no embedded credentials. The URL is operator-supplied and never a target
// authorization decision.
func parseCheckURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, errors.New("invalid check URL")
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
	default:
		return nil, errors.New("check URL scheme must be http or https")
	}
	if u.Host == "" || u.Hostname() == "" {
		return nil, errors.New("check URL has no host")
	}
	return u, nil
}

// CheckChain runs the configured exit-IP check requests entirely through the
// chain. It never uses an environment proxy, never follows redirects, and
// never falls back to a direct request. Error text never includes a URL or
// credentials.
func CheckChain(ctx context.Context, chain EgressChain, urls []string, timeout time.Duration) ChainCheckResult {
	res := ChainCheckResult{CheckedAt: time.Now().UTC()}
	if err := NormalizeEgressChain(&chain); err != nil {
		res.Error = "invalid egress chain configuration"
		return res
	}
	if err := ValidateEgressCheckURLs(urls); err != nil {
		res.Error = err.Error()
		return res
	}
	if ctx == nil {
		ctx = context.Background()
	}
	if timeout <= 0 {
		timeout = defaultCheckTimeout
	}
	dialer, err := NewChainDialer(chain, nil)
	if err != nil {
		res.Error = "invalid egress chain configuration"
		return res
	}
	tr := &http.Transport{
		Proxy:             nil, // explicit: no environment proxy
		DialContext:       dialer.DialContext,
		DisableKeepAlives: true,
	}
	defer tr.CloseIdleConnections()
	client := &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	start := time.Now()
	for _, raw := range urls {
		u, err := parseCheckURL(strings.TrimSpace(raw))
		if err != nil {
			res.Error = err.Error()
			return res
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			res.Error = "check request could not be built"
			return res
		}
		resp, err := client.Do(req)
		if err != nil {
			res.Error = safeCheckError(err)
			res.LatencyMS = time.Since(start).Milliseconds()
			return res
		}
		body, readErr := io.ReadAll(io.LimitReader(resp.Body, maxCheckBodyBytes+1))
		_ = resp.Body.Close()
		if readErr != nil {
			res.Error = "check response could not be read"
			res.LatencyMS = time.Since(start).Milliseconds()
			return res
		}
		if resp.StatusCode < 200 || resp.StatusCode > 299 {
			res.Error = fmt.Sprintf("%v (status %d)", errCheckStatus, resp.StatusCode)
			res.LatencyMS = time.Since(start).Milliseconds()
			return res
		}
		if len(body) > maxCheckBodyBytes {
			res.Error = errCheckBodyNotIP.Error()
			res.LatencyMS = time.Since(start).Milliseconds()
			return res
		}
		addr, err := netip.ParseAddr(strings.TrimSpace(string(body)))
		if err != nil {
			res.Error = errCheckBodyNotIP.Error()
			res.LatencyMS = time.Since(start).Milliseconds()
			return res
		}
		addr = addr.Unmap()
		if addr.Is4() {
			if res.ExitIP == "" {
				res.ExitIP = addr.String()
			}
		} else if res.ExitIP6 == "" {
			res.ExitIP6 = addr.String()
		}
	}
	res.LatencyMS = time.Since(start).Milliseconds()
	if res.ExitIP == "" {
		res.Error = "no IPv4 exit IP was observed"
		return res
	}
	res.OK = true
	return res
}

// CheckChainWithExpectations runs CheckChain and additionally requires every
// observed exit IP to match one of the exact IP/CIDR entries. An empty list
// accepts any observed IPv4 exit.
func CheckChainWithExpectations(ctx context.Context, chain EgressChain, urls, expected []string, timeout time.Duration) ChainCheckResult {
	if err := ValidateEgressExpectedIPs(expected); err != nil {
		return ChainCheckResult{CheckedAt: time.Now().UTC(), Error: err.Error()}
	}
	res := CheckChain(ctx, chain, urls, timeout)
	if !res.OK || len(expected) == 0 {
		return res
	}
	observed := []string{res.ExitIP}
	if res.ExitIP6 != "" {
		observed = append(observed, res.ExitIP6)
	}
	for _, raw := range observed {
		addr, err := netip.ParseAddr(raw)
		if err != nil {
			res.OK = false
			res.Error = "observed exit IP is invalid"
			return res
		}
		if !exitIPMatches(addr, expected) {
			res.OK = false
			res.Error = "observed exit IP does not match expected exit IPs"
			return res
		}
	}
	return res
}

func exitIPMatches(addr netip.Addr, expected []string) bool {
	addr = addr.Unmap()
	for _, raw := range expected {
		raw = strings.TrimSpace(raw)
		if strings.Contains(raw, "/") {
			pfx, err := netip.ParsePrefix(raw)
			if err == nil && pfx.Contains(addr) {
				return true
			}
			continue
		}
		exp, err := netip.ParseAddr(raw)
		if err == nil && exp.Unmap() == addr {
			return true
		}
	}
	return false
}

// safeCheckError classifies an error without echoing the request URL (which
// net/http includes, credentials and all) or proxy endpoints.
func safeCheckError(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "exit IP check timed out"
	case errors.Is(err, context.Canceled):
		return "exit IP check cancelled"
	case errors.Is(err, ErrEgressChain):
		return "exit IP check failed in the egress chain"
	case errors.Is(err, ErrEgressKillSwitch):
		return "exit IP check refused by the kill switch"
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return "exit IP check timed out"
	}
	return "exit IP check request failed"
}

// ValidateExecEgress validates and normalizes the chain part of an exec or
// MCP request. Errors never echo hop credentials.
func ValidateExecEgress(e *ExecEgress) error {
	if e == nil {
		return nil
	}
	if e.Chain != nil {
		if err := NormalizeEgressChain(e.Chain); err != nil {
			return fmt.Errorf("%w: egress chain: %v", ErrBadRequest, err)
		}
		raw, err := MarshalEgressChain(*e.Chain)
		if err != nil {
			return fmt.Errorf("%w: egress chain: %v", ErrBadRequest, err)
		}
		if n := len(EnvEgressChain) + 1 + len(raw); n > MaxEgressChainEnvBytes {
			return fmt.Errorf("%w: egress chain serializes to %d bytes; limit is %d", ErrBadRequest, n, MaxEgressChainEnvBytes)
		}
	}
	if len(e.CheckURLs) > 0 || len(e.ExpectedExitIPs) > 0 || e.CheckIntervalMS != 0 {
		if len(e.CheckURLs) == 0 {
			return fmt.Errorf("%w: egress check configuration requires check_urls", ErrBadRequest)
		}
		if err := ValidateEgressCheckURLs(e.CheckURLs); err != nil {
			return fmt.Errorf("%w: egress check: %v", ErrBadRequest, err)
		}
	}
	if len(e.ExpectedExitIPs) > 0 {
		if err := ValidateEgressExpectedIPs(e.ExpectedExitIPs); err != nil {
			return fmt.Errorf("%w: egress check: %v", ErrBadRequest, err)
		}
	}
	if e.CheckIntervalMS != 0 && e.CheckIntervalMS < 30_000 {
		return fmt.Errorf("%w: egress check_interval_ms must be at least 30000", ErrBadRequest)
	}
	return nil
}
