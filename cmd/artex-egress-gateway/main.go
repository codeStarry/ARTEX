package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/Autumn-27/artex/sandbox"
)

func envInt(name string, def int) int {
	if v := strings.TrimSpace(os.Getenv(name)); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n > 0 {
			return n
		}
	}
	return def
}

func main() {
	probe := flag.Bool("probe", false, "run the exit-IP self-check from the configured egress chain and exit")
	flag.Parse()
	if *probe {
		os.Exit(runProbe())
	}
	chain, err := sandbox.ParseEgressChainEnv(os.Getenv(sandbox.EnvEgressChain))
	if err != nil {
		log.Fatalf("[egress-gateway] invalid %s: %v", sandbox.EnvEgressChain, err)
	}
	if chain == nil {
		log.Fatalf("[egress-gateway] %s is required: the gateway has no direct fallback", sandbox.EnvEgressChain)
	}
	httpPort := envInt("ARTEX_PROXY_PORT", sandbox.DefaultProxyPort)
	socksPort := envInt("ARTEX_SOCKS_PORT", sandbox.DefaultSocksPort)

	// The gateway is a trusted infrastructure component behind the task
	// egress proxies: it has no task scope allowlist, but every connection
	// goes through the configured chain and a chain failure is final.
	policy, err := sandbox.NewEgressPolicy("", nil, nil, nil)
	if err != nil {
		log.Fatalf("[egress-gateway] policy: %v", err)
	}
	policy.AllowAll = true
	policy.Chain = chain
	proxy := sandbox.NewEgressProxy(policy)

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	httpAddr := fmt.Sprintf(":%d", httpPort)
	socksAddr := fmt.Sprintf(":%d", socksPort)
	log.Printf("[egress-gateway] http=%s socks5=%s chain_hops=%d resolve_mode=%s kill_switch=%t", httpAddr, socksAddr, len(chain.Hops), chain.ResolveMode, chain.KillSwitch)
	if err := proxy.ListenAndServe(ctx, httpAddr, socksAddr); err != nil {
		log.Fatalf("[egress-gateway] failed: %v", err)
	}
}

func runProbe() int {
	writeResult := func(r sandbox.ChainCheckResult) {
		raw, err := json.Marshal(r)
		if err != nil {
			fmt.Println(`{"ok":false,"error":"probe result could not be encoded"}`)
			return
		}
		fmt.Println(string(raw))
	}
	chain, err := sandbox.ParseEgressChainEnv(os.Getenv(sandbox.EnvEgressChain))
	if err != nil || chain == nil {
		writeResult(sandbox.ChainCheckResult{Error: "no valid egress chain is configured"})
		return 1
	}
	cfg, err := sandbox.ParseEgressCheckEnv(os.Getenv(sandbox.EnvEgressCheck))
	if err != nil {
		writeResult(sandbox.ChainCheckResult{Error: err.Error()})
		return 1
	}
	urls := []string{"https://api.ipify.org"}
	var expected []string
	if cfg != nil {
		if len(cfg.CheckURLs) > 0 {
			urls = cfg.CheckURLs
		}
		expected = cfg.ExpectedExitIPs
	}
	res := sandbox.CheckChainWithExpectations(context.Background(), *chain, urls, expected, sandbox.EgressChainHopTimeout*2)
	writeResult(res)
	if !res.OK {
		return 1
	}
	return 0
}
