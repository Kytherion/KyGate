package control

import (
	"context"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/Kytherion/KyGate/internal/policy"
	"github.com/Kytherion/KyGate/internal/store"
	"github.com/Kytherion/KyGate/internal/store/sqlite"
)

// recordsFail is a database whose audit trail cannot be written while fail
// is set, as when its disk is full.
type recordsFail struct {
	*sqlite.DB
	fail atomic.Bool
}

func (d *recordsFail) RecordAdmin(ctx context.Context, a store.AdminAction) error {
	if d.fail.Load() {
		return errors.New("disk full")
	}
	return d.DB.RecordAdmin(ctx, a)
}

// A change whose record cannot be written is not made: the admin API answers
// 500, and nothing of the change is kept (GV-3).
func TestChangeWithoutRecordIsRefused(t *testing.T) {
	a := newAdminRig(t)
	ctx := context.Background()
	db := &recordsFail{DB: a.db}
	a.console.Config = db
	a.console.Purger = &Purger{DB: db, MasterKey: a.console.MasterKey, OrgID: a.console.OrgID, Logf: t.Logf}
	polPath := filepath.Join(a.dir, "policy.yaml")
	before, err := os.ReadFile(polPath)
	if err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-48 * time.Hour)
	if err := a.db.InsertEvents(ctx, []store.Event{{ID: "e1", Time: old, OrgID: a.console.OrgID, Family: "openai", Endpoint: "chat", Outcome: "ok", Cache: "miss", Mode: "enforce"}}); err != nil {
		t.Fatal(err)
	}

	db.fail.Store(true)
	for _, c := range []struct{ method, path, body string }{
		{"POST", "/api/v1/admin/teams", `{"name":"finance"}`},
		{"POST", "/api/v1/admin/keys", `{"name":"app"}`},
		{"POST", "/api/v1/admin/providers", `{"name":"main","provider":"openai","key":"sk-test-not-a-real-key"}`},
		{"PUT", "/api/v1/admin/policies/org", string(before) + "\n# one more line\n"},
		{"POST", "/api/v1/admin/purge/events", `{"to":"` + time.Now().Add(-time.Hour).Format(time.RFC3339) + `"}`},
		{"POST", "/api/v1/admin/purge/cache", `{"all":true}`},
	} {
		code, body := a.do(c.method, c.path, c.body)
		if code != 500 || !strings.Contains(body, "could not be recorded") {
			t.Errorf("%s %s without its record: %d %s", c.method, c.path, code, body)
		}
	}
	// Nothing was kept.
	if ts, _ := a.db.ListTeams(ctx); len(ts) != 0 {
		t.Errorf("the team was created: %+v", ts)
	}
	ks, _ := a.db.ListKeys(ctx)
	for _, k := range ks {
		if k.Name == "app" {
			t.Error("the key was created")
		}
	}
	if cs, _ := a.db.ListCredentials(ctx); len(cs) != 0 {
		t.Errorf("the provider key was stored: %d", len(cs))
	}
	if after, _ := os.ReadFile(polPath); string(after) != string(before) {
		t.Error("the policy file was written")
	}
	if _, err := os.Stat(polPath + ".bak"); err == nil {
		t.Error("the policy file was moved to .bak")
	}
	if e, err := a.db.GetEvent(ctx, "e1"); err != nil || e == nil {
		t.Errorf("the event was deleted: %v", err)
	}
	if ps, _ := a.db.CachePurgesSince(ctx, 0); len(ps) != 0 {
		t.Errorf("the cache purge was recorded for the other processes: %+v", ps)
	}

	// A sign-in that cannot be recorded is refused: no session, no cookie.
	req, _ := http.NewRequest("POST", a.srv.URL+"/auth/token", strings.NewReader(`{"token":"`+a.token+`"}`))
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 500 || len(resp.Cookies()) != 0 {
		t.Errorf("a sign-in without its record: %d, cookies %v", resp.StatusCode, resp.Cookies())
	}

	// With the trail back, the same change is made and recorded.
	db.fail.Store(false)
	if code, body := a.do("POST", "/api/v1/admin/teams", `{"name":"finance"}`); code != 201 {
		t.Fatalf("%d %s", code, body)
	}
	if as, _ := a.db.ListAdmin(ctx, 10); len(as) == 0 || as[0].Action != "team.create" {
		t.Fatalf("the trail: %+v", as)
	}
}

// Retention deletes nothing it cannot record, and tries again at its next run.
func TestRetentionWithoutRecordDeletesNothing(t *testing.T) {
	a := newAdminRig(t)
	ctx := context.Background()
	db := &recordsFail{DB: a.db}
	now := time.Now()
	if err := a.db.InsertEvents(ctx, []store.Event{{ID: "old", Time: now.Add(-100 * 24 * time.Hour), OrgID: "o", Family: "openai", Endpoint: "chat", Outcome: "ok", Cache: "miss", Mode: "enforce"}}); err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse(policy.Starter(), "")
	if err != nil {
		t.Fatal(err)
	}
	db.fail.Store(true)
	RetainOnce(ctx, db, p, now, t.Logf)
	if e, err := a.db.GetEvent(ctx, "old"); err != nil || e == nil {
		t.Fatalf("an event was deleted without its record: %v", err)
	}
	db.fail.Store(false)
	RetainOnce(ctx, db, p, now, t.Logf)
	if _, err := a.db.GetEvent(ctx, "old"); err == nil {
		t.Fatal("the next run deletes it")
	}
	if as, _ := a.db.ListAdmin(ctx, 10); len(as) != 1 || as[0].Actor != "retention" {
		t.Fatalf("and records it: %+v", as)
	}
}
