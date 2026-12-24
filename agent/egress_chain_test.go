package agent

import (
	"context"
	"errors"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

type chainTestRunner struct {
	health    *sandbox.HealthResponse
	healthErr error
}

func (r *chainTestRunner) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}
func (r *chainTestRunner) CancelExec(context.Context, string, string) error { return nil }
func (r *chainTestRunner) Health(context.Context) (sandbox.HealthResponse, error) {
	if r.healthErr != nil {
		return sandbox.HealthResponse{}, r.healthErr
	}
	if r.health == nil {
		return sandbox.HealthResponse{}, nil
	}
	return *r.health, nil
}

type chainTestRunnerNoHealth struct{}

func (chainTestRunnerNoHealth) Exec(context.Context, string, sandbox.ExecRequest) (sandbox.ExecResponse, error) {
	return sandbox.ExecResponse{}, nil
}
func (chainTestRunnerNoHealth) CancelExec(context.Context, string, string) error { return nil }

func TestCheckRunnerEgressChainRequiresCapability(t *testing.T) {
	ex := &SandboxExecutor{Mode: sandbox.ModeRequired, Runner: chainTestRunnerNoHealth{}}
	if err := CheckRunnerEgressChain(context.Background(), ex); err == nil {
		t.Fatal("runner without a health report was accepted")
	}
	ex.Runner = &chainTestRunner{health: &sandbox.HealthResponse{OK: true}}
	if err := CheckRunnerEgressChain(context.Background(), ex); err == nil {
		t.Fatal("runner without EgressChain was accepted")
	}
	ex.Runner = &chainTestRunner{health: &sandbox.HealthResponse{OK: true, EgressChain: true}}
	if err := CheckRunnerEgressChain(context.Background(), ex); err != nil {
		t.Fatalf("capable runner rejected: %v", err)
	}
}

func TestSandboxScopeDialContextRefusesChainWithoutPanelSupport(t *testing.T) {
	pol, err := sandbox.NewEgressPolicy("t1", []string{"example.test"}, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	pol.Chain = &sandbox.EgressChain{Hops: []sandbox.EgressChainHop{{Type: "socks5", Addr: "127.0.0.1:1"}}}
	dial := SandboxScopeDialContext("test", pol, nil)
	_, err = dial(context.Background(), "tcp", "example.test:80")
	if err == nil || !errors.Is(err, sandbox.ErrEgressChain) {
		t.Fatalf("expected a chain error with no direct fallback, got %v", err)
	}
}
