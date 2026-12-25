package server

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log"
	"net/http"
	"strconv"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

// Egress chains: operator-managed ordered hop profiles for target traffic.
// Hop credentials are write-only; responses only carry masked placeholders and
// *_set flags. Updating with a masked credential keeps the stored value.

type egressChainHopDTO struct {
	Type        string `json:"type"`
	Addr        string `json:"addr"`
	Username    string `json:"username,omitempty"`
	Password    string `json:"password,omitempty"`
	UsernameSet bool   `json:"username_set"`
	PasswordSet bool   `json:"password_set"`
}

type egressChainDTO struct {
	ID                   int64                     `json:"id"`
	Name                 string                    `json:"name"`
	Hops                 []egressChainHopDTO       `json:"hops"`
	ResolveMode          string                    `json:"resolve_mode"`
	CheckURLs            []string                  `json:"check_urls"`
	ExpectedExitIPs      []string                  `json:"expected_exit_ips"`
	CheckIntervalSeconds int                       `json:"check_interval_seconds"`
	RequireHealthy       bool                      `json:"require_healthy"`
	KillSwitch           bool                      `json:"kill_switch"`
	Enabled              bool                      `json:"enabled"`
	Active               bool                      `json:"active"`
	Health               string                    `json:"health"`
	LastCheckAt          *time.Time                `json:"last_check_at"`
	LastCheckOK          *bool                     `json:"last_check_ok"`
	LastExitIP           *string                   `json:"last_exit_ip"`
	LastError            *string                   `json:"last_error"`
	CreatedAt            time.Time                 `json:"created_at"`
	UpdatedAt            time.Time                 `json:"updated_at"`
	Check                *sandbox.ChainCheckResult `json:"check,omitempty"`
}

func egressChainDTOOf(r db.EgressChainRecord, active bool) egressChainDTO {
	hops := make([]egressChainHopDTO, 0, len(r.Hops))
	for _, h := range r.Hops {
		dto := egressChainHopDTO{Type: h.Type, Addr: h.Addr, UsernameSet: h.Username != "", PasswordSet: h.Password != ""}
		if h.Username != "" {
			dto.Username = maskedSecret(h.Username)
		}
		if h.Password != "" {
			dto.Password = maskedSecret(h.Password)
		}
		hops = append(hops, dto)
	}
	return egressChainDTO{
		ID: r.ID, Name: r.Name, Hops: hops, ResolveMode: r.ResolveMode,
		CheckURLs: append([]string(nil), r.CheckURLs...), ExpectedExitIPs: append([]string(nil), r.ExpectedExitIPs...),
		CheckIntervalSeconds: r.CheckIntervalSeconds, RequireHealthy: r.RequireHealthy, KillSwitch: r.KillSwitch,
		Enabled: r.Enabled, Active: active, Health: egressChainHealth(r),
		LastCheckAt: r.LastCheckAt, LastCheckOK: r.LastCheckOK, LastExitIP: r.LastExitIP, LastError: r.LastError,
		CreatedAt: r.CreatedAt, UpdatedAt: r.UpdatedAt,
	}
}

// egressChainHealth derives unknown/healthy/unhealthy/disabled from the last
// check. A result older than two check intervals is stale and unhealthy.
func egressChainHealth(r db.EgressChainRecord) string {
	if !r.Enabled {
		return "disabled"
	}
	if r.LastCheckAt == nil {
		return "unknown"
	}
	if r.LastCheckOK == nil || !*r.LastCheckOK {
		return "unhealthy"
	}
	interval := time.Duration(r.CheckIntervalSeconds) * time.Second
	if interval <= 0 {
		interval = 300 * time.Second
	}
	if time.Since(*r.LastCheckAt) > 2*interval {
		return "unhealthy"
	}
	return "healthy"
}

func egressChainHealthy(r db.EgressChainRecord) bool { return egressChainHealth(r) == "healthy" }

type egressChainWriteReq struct {
	Name                 string                   `json:"name"`
	Hops                 []sandbox.EgressChainHop `json:"hops"`
	ResolveMode          string                   `json:"resolve_mode"`
	CheckURLs            []string                 `json:"check_urls"`
	ExpectedExitIPs      []string                 `json:"expected_exit_ips"`
	CheckIntervalSeconds int                      `json:"check_interval_seconds"`
	RequireHealthy       *bool                    `json:"require_healthy"`
	KillSwitch           *bool                    `json:"kill_switch"`
	Enabled              *bool                    `json:"enabled"`
}

func egressChainWriteErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, sql.ErrNoRows), errors.Is(err, db.ErrEgressChainNotFound):
		writeErr(w, 404, "egress chain not found")
	case errors.Is(err, db.ErrEgressChainInvalid):
		writeErr(w, 400, err.Error())
	case errors.Is(err, db.ErrEgressChainDuplicate):
		writeErr(w, 409, err.Error())
	default:
		writeErr(w, 500, "egress chain store error")
	}
}

func (s *Server) egressChainList(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	recs, err := pg.ListEgressChains()
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	defaultID, _, _ := pg.ActiveEgressChainID()
	out := make([]egressChainDTO, 0, len(recs))
	for _, rec := range recs {
		out = append(out, egressChainDTOOf(rec, rec.ID == defaultID))
	}
	writeJSON(w, 200, map[string]any{"chains": out, "default_id": defaultID})
}

func (s *Server) egressChainGet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad egress chain id")
		return
	}
	rec, err := pg.GetEgressChain(id)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	activeID, _, _ := pg.ActiveEgressChainID()
	writeJSON(w, 200, egressChainDTOOf(rec, rec.ID == activeID))
}

// requireEgressRunnerSupport refuses chain configuration when the configured
// runner does not advertise egress chain support. In sandbox-off mode there is
// no runner to gate.
func (s *Server) requireEgressRunnerSupport(w http.ResponseWriter) bool {
	if s == nil || s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return true
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	h, err := s.sandboxClient.Health(ctx)
	if err != nil {
		writeErr(w, 503, "runner unavailable; cannot verify egress chain support")
		return false
	}
	if !h.EgressChain {
		writeErr(w, 409, "the configured runner does not support egress chains")
		return false
	}
	return true
}

func egressChainInput(req egressChainWriteReq, existing *db.EgressChainRecord) (db.EgressChainInput, error) {
	in := db.EgressChainInput{
		Name: req.Name, Hops: req.Hops, ResolveMode: req.ResolveMode,
		CheckURLs: req.CheckURLs, ExpectedExitIPs: req.ExpectedExitIPs,
		CheckIntervalSeconds: req.CheckIntervalSeconds,
		RequireHealthy:       true, KillSwitch: true, Enabled: true,
	}
	if existing != nil {
		in.RequireHealthy, in.KillSwitch, in.Enabled = existing.RequireHealthy, existing.KillSwitch, existing.Enabled
		// A masked credential keeps the stored value at the same hop index.
		for i := range in.Hops {
			if i >= len(existing.Hops) {
				if isMaskedSecret(in.Hops[i].Username) || isMaskedSecret(in.Hops[i].Password) {
					return in, errors.New("masked credential has no matching stored hop")
				}
				continue
			}
			if isMaskedSecret(in.Hops[i].Username) {
				in.Hops[i].Username = existing.Hops[i].Username
			}
			if isMaskedSecret(in.Hops[i].Password) {
				in.Hops[i].Password = existing.Hops[i].Password
			}
		}
	}
	if req.RequireHealthy != nil {
		in.RequireHealthy = *req.RequireHealthy
	}
	if req.KillSwitch != nil {
		in.KillSwitch = *req.KillSwitch
	}
	if req.Enabled != nil {
		in.Enabled = *req.Enabled
	}
	for i := range in.Hops {
		if isMaskedSecret(in.Hops[i].Username) || isMaskedSecret(in.Hops[i].Password) {
			return in, fmt.Errorf("hop %d sends a masked credential; send the value or leave it empty", i+1)
		}
	}
	return in, nil
}

func (s *Server) egressChainCreate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.requireEgressRunnerSupport(w) {
		return
	}
	var req egressChainWriteReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	in, err := egressChainInput(req, nil)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rec, err := pg.CreateEgressChain(r.Context(), in)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	writeJSON(w, 200, egressChainDTOOf(rec, false))
}

func (s *Server) egressChainUpdate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.requireEgressRunnerSupport(w) {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad egress chain id")
		return
	}
	var req egressChainWriteReq
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	existing, err := pg.GetEgressChain(id)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	in, err := egressChainInput(req, &existing)
	if err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	rec, err := pg.UpdateEgressChain(r.Context(), id, in)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	activeID, _, _ := pg.ActiveEgressChainID()
	writeJSON(w, 200, egressChainDTOOf(rec, rec.ID == activeID))
}

func (s *Server) egressChainDelete(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad egress chain id")
		return
	}
	if err := pg.DeleteEgressChain(r.Context(), id); err != nil {
		egressChainWriteErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{"deleted": true})
}

func (s *Server) egressChainActivate(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	if !s.requireEgressRunnerSupport(w) {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad egress chain id")
		return
	}
	if err := pg.ActivateEgressChain(r.Context(), id); err != nil {
		egressChainWriteErr(w, err)
		return
	}
	rec, err := pg.GetEgressChain(id)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	res, updated, err := s.runEgressChainCheck(r.Context(), pg, rec)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	dto := egressChainDTOOf(updated, true)
	dto.Check = &res
	writeJSON(w, 200, dto)
}

// egressChainCheck runs the exit-IP self-check and persists its result. A
// chain error is still a successful API call carrying ok=false.
func (s *Server) egressChainCheck(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad egress chain id")
		return
	}
	rec, err := pg.GetEgressChain(id)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	res, updated, err := s.runEgressChainCheck(r.Context(), pg, rec)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	activeID, _, _ := pg.ActiveEgressChainID()
	dto := egressChainDTOOf(updated, updated.ID == activeID)
	dto.Check = &res
	writeJSON(w, 200, dto)
}

// runEgressChainCheck performs the self-check and stores its result. In
// required mode the runner runs the check (where the chain hops are reachable);
// otherwise the panel probes directly. The stored result is always for the
// profile as read before the check.
func (s *Server) runEgressChainCheck(ctx context.Context, pg *db.DB, rec db.EgressChainRecord) (sandbox.ChainCheckResult, db.EgressChainRecord, error) {
	chain := rec.RuntimeChain()
	egress := sandbox.ExecEgress{
		Chain:           &chain,
		CheckURLs:       rec.CheckURLs,
		ExpectedExitIPs: rec.ExpectedExitIPs,
		RequireHealthy:  rec.RequireHealthy,
		CheckIntervalMS: rec.CheckIntervalSeconds * 1000,
	}
	var res sandbox.ChainCheckResult
	viaRunner := false
	if s != nil && s.sandboxMode == sandbox.ModeRequired {
		// Prefer probing an actual task proxy: it runs the chain in the
		// container network (including a kill-switch gateway), not on the
		// runner host.
		if taskChecker, ok := s.sandboxClient.(interface {
			CheckTaskEgress(context.Context, string) (sandbox.ChainCheckResult, error)
		}); ok && taskChecker != nil && pg != nil {
			if ids, err := pg.TasksUsingEgressChain(ctx, rec.ID); err == nil {
				for _, tid := range ids {
					tres, terr := taskChecker.CheckTaskEgress(ctx, strconv.FormatInt(tid, 10))
					if terr == nil {
						res = tres
						viaRunner = true
						break
					}
				}
			}
		}
		if checker, ok := s.sandboxClient.(interface {
			CheckEgress(context.Context, sandbox.ExecEgress) (sandbox.ChainCheckResult, error)
		}); !viaRunner && ok && checker != nil {
			viaRunner = true
			var callErr error
			res, callErr = checker.CheckEgress(ctx, egress)
			if callErr != nil {
				res = sandbox.ChainCheckResult{CheckedAt: time.Now().UTC(), Error: "runner egress check failed"}
			}
		}
	}
	if !viaRunner {
		res = sandbox.CheckChainWithExpectations(ctx, chain, rec.CheckURLs, rec.ExpectedExitIPs, 20*time.Second)
	}
	exitIP := res.ExitIP
	if exitIP == "" {
		exitIP = res.ExitIP6
	}
	updated, err := pg.RecordEgressChainCheck(context.Background(), rec.ID, res.OK, exitIP, res.Error)
	if err == nil && !res.OK {
		s.enforceUnhealthyEgressChain(rec.ID)
	}
	return res, updated, err
}

// enforceUnhealthyEgressChain tears down the egress proxy and chain gateway
// of every task using the chain, then pauses those tasks through the existing
// sandbox-failure path. It runs in the background so a check response never
// waits on container cleanup.
func (s *Server) enforceUnhealthyEgressChain(chainID int64) {
	if s == nil || s.m == nil || s.m.pg == nil || s.sandboxMode != sandbox.ModeRequired || s.sandboxClient == nil {
		return
	}
	stopper, ok := s.sandboxClient.(interface {
		StopEgress(context.Context, string) (sandbox.StopEgressResponse, error)
	})
	if !ok {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		defer cancel()
		ids, err := s.m.pg.TasksUsingEgressChain(ctx, chainID)
		if err != nil {
			log.Printf("[egress-chain] %d: list tasks for teardown: %v", chainID, err)
			return
		}
		for _, tid := range ids {
			id := strconv.FormatInt(tid, 10)
			sctx, scancel := context.WithTimeout(ctx, 20*time.Second)
			_, err := stopper.StopEgress(sctx, id)
			scancel()
			if err != nil && !errors.Is(err, sandbox.ErrNotFound) {
				log.Printf("[egress-chain] task %s: stop egress: %v", id, err)
				continue
			}
			s.pauseTaskForSandboxFailure(id, fmt.Errorf("egress chain %d unhealthy", chainID))
		}
	}()
}

func (s *Server) egressHealth(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok, err := pg.ActiveEgressChainID()
	if err != nil {
		writeErr(w, 500, "egress chain store error")
		return
	}
	if !ok {
		writeJSON(w, 200, map[string]any{"chain_id": nil, "health": "disabled"})
		return
	}
	rec, err := pg.GetEgressChain(id)
	if err != nil {
		egressChainWriteErr(w, err)
		return
	}
	writeJSON(w, 200, map[string]any{
		"chain_id": rec.ID, "name": rec.Name, "health": egressChainHealth(rec),
		"last_check_at": rec.LastCheckAt, "last_check_ok": rec.LastCheckOK,
		"last_exit_ip": rec.LastExitIP, "last_error": rec.LastError,
		"require_healthy": rec.RequireHealthy, "kill_switch": rec.KillSwitch,
	})
}

func (s *Server) taskEgressChainSet(w http.ResponseWriter, r *http.Request) {
	pg := s.pg(w)
	if pg == nil {
		return
	}
	id, ok := pathInt(r, "id")
	if !ok {
		writeErr(w, 400, "bad task id")
		return
	}
	var req struct {
		ChainID *int64 `json:"chain_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	if req.ChainID != nil {
		if _, err := pg.GetEgressChain(*req.ChainID); err != nil {
			egressChainWriteErr(w, err)
			return
		}
	}
	if err := pg.SetTaskEgressChain(id, req.ChainID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			writeErr(w, 404, "task not found")
			return
		}
		writeErr(w, 500, "egress chain store error")
		return
	}
	writeJSON(w, 200, map[string]any{"task_id": id, "chain_id": req.ChainID})
}

// startEgressChainHealthLoop periodically checks enabled chains whose last
// result is due. It runs only where the server context is live, and each chain
// has at most one check in flight.
func (s *Server) startEgressChainHealthLoop() {
	if s == nil || s.ctx == nil || s.m == nil || s.m.pg == nil {
		return
	}
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-s.ctx.Done():
				return
			case <-ticker.C:
				s.checkDueEgressChains()
			}
		}
	}()
}

func (s *Server) checkDueEgressChains() {
	if s.m == nil || s.m.pg == nil {
		return
	}
	recs, err := s.m.pg.ListEgressChains()
	if err != nil {
		log.Printf("[egress-chain] list for health check: %v", err)
		return
	}
	now := time.Now()
	for _, rec := range recs {
		if !rec.Enabled {
			continue
		}
		interval := time.Duration(rec.CheckIntervalSeconds) * time.Second
		if interval <= 0 {
			interval = 300 * time.Second
		}
		if rec.LastCheckAt != nil && now.Sub(*rec.LastCheckAt) < interval {
			continue
		}
		if _, busy := s.egressChecks.LoadOrStore(rec.ID, struct{}{}); busy {
			continue
		}
		go func(rec db.EgressChainRecord) {
			defer s.egressChecks.Delete(rec.ID)
			ctx, cancel := context.WithTimeout(context.Background(), 45*time.Second)
			defer cancel()
			if _, _, err := s.runEgressChainCheck(ctx, s.m.pg, rec); err != nil {
				log.Printf("[egress-chain] %d health check failed to record: %v", rec.ID, err)
			}
		}(rec)
	}
}
