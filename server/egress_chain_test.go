package server

import (
	"context"
	"encoding/json"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/sandbox"
)

func decodeEgressChainDTO(t *testing.T, body []byte) egressChainDTO {
	t.Helper()
	var out egressChainDTO
	if err := json.Unmarshal(body, &out); err != nil {
		t.Fatalf("decode %s: %v", body, err)
	}
	return out
}

func TestEgressChainAPIRoundTripMasksCredentials(t *testing.T) {
	s, _, request := trafficEvidenceServer(t)
	pg := s.m.PG()
	clean := func() {
		pg.Exec(`DELETE FROM egress_chains WHERE name LIKE 't-ecapi-%'`)
		pg.Exec(`DELETE FROM settings WHERE key=$1`, db.EgressChainDefaultSetting)
	}
	clean()
	t.Cleanup(clean)

	const secret = "ecapi-plain-password-0001"
	body := `{
		"name":"t-ecapi-one",
		"hops":[{"type":"socks5","addr":"127.0.0.1:1","username":"operator","password":"` + secret + `"}],
		"resolve_mode":"remote",
		"check_urls":["https://check.example/ip"],
		"expected_exit_ips":["203.0.113.10"],
		"check_interval_seconds":60,
		"require_healthy":true,
		"kill_switch":true,
		"enabled":true
	}`
	resp := request("POST", "/api/egress/chains", body)
	if resp.Code != 200 {
		t.Fatalf("create: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if strings.Contains(resp.Body.String(), secret) {
		t.Fatalf("create response leaked the credential: %s", resp.Body.String())
	}
	dto := decodeEgressChainDTO(t, resp.Body.Bytes())
	if dto.ID == 0 || dto.Health != "unknown" || len(dto.Hops) != 1 || !dto.Hops[0].PasswordSet || dto.Hops[0].Password != maskedSecret(secret) {
		t.Fatalf("created DTO = %+v", dto)
	}
	if list := request("GET", "/api/egress/chains", ""); list.Code != 200 || strings.Contains(list.Body.String(), secret) {
		t.Fatalf("list: HTTP %d or leaked credential", list.Code)
	}
	if one := request("GET", "/api/egress/chains/"+strconv.FormatInt(dto.ID, 10), ""); one.Code != 200 || strings.Contains(one.Body.String(), secret) {
		t.Fatalf("get one: HTTP %d or leaked credential: %s", one.Code, one.Body.String())
	}

	// Echoing the masked credential back keeps the stored one.
	update := `{
		"name":"t-ecapi-renamed",
		"hops":[{"type":"socks5","addr":"127.0.0.1:1","username":"operator","password":"` + maskedSecret(secret) + `"}],
		"resolve_mode":"remote",
		"check_urls":["https://check.example/ip"],
		"expected_exit_ips":["203.0.113.10"],
		"check_interval_seconds":60
	}`
	path := "/api/egress/chains/" + strconv.FormatInt(dto.ID, 10)
	if resp := request("PUT", path, update); resp.Code != 200 || strings.Contains(resp.Body.String(), secret) {
		t.Fatalf("update: HTTP %d %s", resp.Code, resp.Body.String())
	}
	rec, err := pg.GetEgressChain(dto.ID)
	if err != nil || rec.Name != "t-ecapi-renamed" || rec.Hops[0].Password != secret {
		t.Fatalf("stored chain after masked update = %+v, %v", rec, err)
	}
	// Invalid hop is rejected without echoing credentials.
	if resp := request("POST", "/api/egress/chains", `{"name":"t-ecapi-bad","hops":[{"type":"socks5","addr":"bad addr","password":"`+secret+`"}]}`); resp.Code != 400 || strings.Contains(resp.Body.String(), secret) {
		t.Fatalf("invalid chain: HTTP %d %s", resp.Code, resp.Body.String())
	}
	// Activating runs the self-check (the hop is closed, so ok=false) and persists it.
	if resp := request("POST", path+"/activate", ""); resp.Code != 200 || strings.Contains(resp.Body.String(), secret) {
		t.Fatalf("activate: HTTP %d %s", resp.Code, resp.Body.String())
	}
	activated := decodeEgressChainDTO(t, request("POST", path+"/activate", "").Body.Bytes())
	if activated.Check == nil || activated.Check.OK || activated.Health == "healthy" {
		t.Fatalf("activation check = %+v health=%s", activated.Check, activated.Health)
	}
	if resp := request("GET", "/api/egress/health", ""); resp.Code != 200 || !strings.Contains(resp.Body.String(), `"unhealthy"`) {
		t.Fatalf("health: HTTP %d %s", resp.Code, resp.Body.String())
	}
	// A task override can be set and cleared.
	task, err := s.m.CreateTask("t-ecapi-task", "goal", nil, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	tid, _ := strconv.ParseInt(task.ID, 10, 64)
	t.Cleanup(func() { pg.DeleteTask(tid) })
	if resp := request("PUT", "/api/tasks/"+task.ID+"/egress-chain", `{"chain_id":`+strconv.FormatInt(dto.ID, 10)+`}`); resp.Code != 200 {
		t.Fatalf("set task chain: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if got, err := pg.TaskEgressChainID(tid); err != nil || got == nil || *got != dto.ID {
		t.Fatalf("task chain = %v, %v", got, err)
	}
	if resp := request("PUT", "/api/tasks/"+task.ID+"/egress-chain", `{"chain_id":null}`); resp.Code != 200 {
		t.Fatalf("clear task chain: HTTP %d %s", resp.Code, resp.Body.String())
	}
	if got, err := pg.TaskEgressChainID(tid); err != nil || got != nil {
		t.Fatalf("task chain after clear = %v, %v", got, err)
	}
	if resp := request("DELETE", path, ""); resp.Code != 200 {
		t.Fatalf("delete: HTTP %d %s", resp.Code, resp.Body.String())
	}
}

// An unhealthy chain tears down the task's egress (proxy and gateway) and
// pauses the task through the sandbox-failure path instead of leaving the old
// route in place.
func TestUnhealthyEgressChainStopsEgressAndPausesTask(t *testing.T) {
	m, s, task := newSandboxPauseTestTask(t)
	pg := m.pg
	rec, err := pg.CreateEgressChain(context.Background(), db.EgressChainInput{
		Name:                 "t-ecapi-health-" + task.ID,
		Hops:                 []sandbox.EgressChainHop{{Type: sandbox.EgressHopSOCKS5, Addr: "127.0.0.1:1"}},
		ResolveMode:          sandbox.EgressResolveRemote,
		CheckURLs:            []string{"https://check.example/ip"},
		CheckIntervalSeconds: 60,
		RequireHealthy:       true,
		KillSwitch:           true,
		Enabled:              true,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pg.Exec(`DELETE FROM egress_chains WHERE id=$1`, rec.ID) })
	tid := mustTaskID(t, task.ID)
	if err := pg.SetTaskEgressChain(tid, &rec.ID); err != nil {
		t.Fatal(err)
	}
	client := &recordingSandboxClient{}
	s.sandboxMode = sandbox.ModeRequired
	s.sandboxClient = client
	s.enforceUnhealthyEgressChain(rec.ID)

	deadline := time.Now().Add(3 * time.Second)
	for {
		stopped := client.stoppedIDs()
		if slices.Contains(stopped, task.ID) && task.lifecycleSnapshot().Paused && s.engine.IsPaused(task.ID) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("health teardown stopped=%v paused=%v enginePaused=%v", stopped, task.lifecycleSnapshot().Paused, s.engine.IsPaused(task.ID))
		}
		time.Sleep(10 * time.Millisecond)
	}
	stored, err := pg.GetTask(tid)
	if err != nil || stored == nil || !stored.Paused {
		t.Fatalf("persisted pause after unhealthy chain = %+v, %v", stored, err)
	}
}
