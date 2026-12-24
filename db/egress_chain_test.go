package db

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/sandbox"
)

func openEgressChains(t *testing.T) *DB {
	t.Helper()
	d, err := Open(testDSN(t))
	if err != nil {
		SkipPGUnavailable(t, err)
	}
	clean := func() {
		d.Exec(`DELETE FROM egress_chains WHERE name LIKE 't-ec-%'`)
		d.Exec(`DELETE FROM settings WHERE key=$1`, EgressChainDefaultSetting)
	}
	clean()
	t.Cleanup(func() { clean(); d.Close() })
	return d
}

func testEgressChainInput(name, password string) EgressChainInput {
	return EgressChainInput{
		Name: name,
		Hops: []sandbox.EgressChainHop{
			{Type: "socks5", Addr: "jump.example:1080", Username: "operator", Password: password},
			{Type: "tor", Addr: "tor:9050"},
		},
		ResolveMode:          "remote",
		CheckURLs:            []string{"https://check.example/ip"},
		ExpectedExitIPs:      []string{"203.0.113.10/32"},
		CheckIntervalSeconds: 60,
		RequireHealthy:       true,
		KillSwitch:           true,
		Enabled:              true,
	}
}

func TestEgressChainCRUDSealed(t *testing.T) {
	d := openEgressChains(t)
	ctx := context.Background()
	const password = "ec-sealed-password-0001"
	in := testEgressChainInput("t-ec-one", password)
	rec, err := d.CreateEgressChain(ctx, in)
	if err != nil {
		t.Fatal(err)
	}
	if rec.ID == 0 || rec.Name != in.Name || rec.ResolveMode != "remote" || !rec.KillSwitch {
		t.Fatalf("created = %+v", rec)
	}
	if len(rec.Hops) != 2 || rec.Hops[0].Password != password || rec.Hops[1].Type != "tor" {
		t.Fatalf("hops not round-tripped: %+v", rec.Hops)
	}
	var raw string
	if err := d.QueryRow(`SELECT hops::text FROM egress_chains WHERE id=$1`, rec.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, password) || !isSealed(colEgressChainHops, raw) {
		t.Fatalf("hops not sealed at rest: %s", raw)
	}
	// The unique name is enforced.
	if _, err := d.CreateEgressChain(ctx, in); !errors.Is(err, ErrEgressChainDuplicate) {
		t.Fatalf("duplicate create = %v", err)
	}
	// Updating with new credentials replaces the sealed hops.
	in.Hops[0].Password = "ec-new-password-0002"
	rec2, err := d.UpdateEgressChain(ctx, rec.ID, in)
	if err != nil || rec2.Hops[0].Password != "ec-new-password-0002" {
		t.Fatalf("update = %+v, %v", rec2, err)
	}
	if err := d.QueryRow(`SELECT hops::text FROM egress_chains WHERE id=$1`, rec.ID).Scan(&raw); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(raw, "ec-new-password-0002") {
		t.Fatalf("updated hops stored in clear: %s", raw)
	}
	list, err := d.ListEgressChains()
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, r := range list {
		if r.ID == rec.ID {
			found = true
		}
	}
	if !found {
		t.Fatal("created chain missing from list")
	}
	// Activate and persist a check result.
	if err := d.ActivateEgressChain(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
	id, ok, err := d.ActiveEgressChainID()
	if err != nil || !ok || id != rec.ID {
		t.Fatalf("active = %d, %v, %v", id, ok, err)
	}
	checked, err := d.RecordEgressChainCheck(ctx, rec.ID, true, "203.0.113.10", "")
	if err != nil {
		t.Fatal(err)
	}
	if checked.LastCheckAt == nil || checked.LastCheckOK == nil || !*checked.LastCheckOK || checked.LastExitIP == nil || *checked.LastExitIP != "203.0.113.10" {
		t.Fatalf("check not recorded: %+v", checked)
	}
	// Deleting the active chain clears the default setting.
	if err := d.DeleteEgressChain(ctx, rec.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := d.ActiveEgressChainID(); err != nil || ok {
		t.Fatalf("default still set after delete: ok=%v err=%v", ok, err)
	}
	if _, err := d.GetEgressChain(rec.ID); !errors.Is(err, ErrEgressChainNotFound) {
		t.Fatalf("get after delete = %v", err)
	}
}

func TestEgressChainRejectsInvalidConfigWithoutLeakingSecrets(t *testing.T) {
	inputs := []EgressChainInput{
		testEgressChainInput("t-ec-bad-type", "x"),
		testEgressChainInput("t-ec-tor-creds", "super-secret-value"),
		testEgressChainInput("t-ec-empty", "x"),
	}
	inputs[0].Hops[0].Type = "smtp"
	inputs[1].Hops[1].Username = "u"
	inputs[2].Hops = nil
	for i, in := range inputs {
		_, err := normalizeEgressChainInput(in)
		if err == nil {
			t.Fatalf("case %d accepted", i)
		}
		if strings.Contains(err.Error(), "super-secret-value") {
			t.Fatalf("case %d leaked the credential: %v", i, err)
		}
	}
}
