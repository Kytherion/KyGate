package storetest

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/Kytherion/KyGate/internal/store"
)

// transactions: an administrator's change and its record are kept together,
// or neither is (GV-3).
func transactions(t *testing.T, db store.Database) {
	now := time.UnixMilli(time.Now().UnixMilli())
	team := func(name string) store.Team {
		return store.Team{ID: "team_" + name, Name: name, OrgID: "org_1", CreatedAt: now}
	}
	has := func(name string) bool {
		t.Helper()
		ts, err := db.ListTeams(ctx)
		if err != nil {
			t.Fatal(err)
		}
		for _, x := range ts {
			if x.Name == name {
				return true
			}
		}
		return false
	}
	recorded := func(target string) bool {
		t.Helper()
		as, err := db.ListAdmin(ctx, 1000)
		if err != nil {
			t.Fatal(err)
		}
		for _, a := range as {
			if a.Target == target {
				return true
			}
		}
		return false
	}
	record := func(ctx context.Context, target string) error {
		return db.RecordAdmin(ctx, store.AdminAction{Time: now, Actor: "a", Action: "team.create", Target: target})
	}

	// Both kept; reads inside see the transaction's own writes.
	err := db.Atomically(ctx, func(ctx context.Context) error {
		if err := db.CreateTeam(ctx, team("kept")); err != nil {
			return err
		}
		ts, err := db.ListTeams(ctx)
		if err != nil || len(ts) != 1 {
			t.Errorf("inside the transaction: %v, %v", ts, err)
		}
		return record(ctx, "kept")
	})
	if err != nil || !has("kept") || !recorded("kept") {
		t.Fatalf("a committed change and its record: %v, team %v, record %v", err, has("kept"), recorded("kept"))
	}

	// The record fails: the change is undone with it.
	failed := errors.New("the record could not be written")
	err = db.Atomically(ctx, func(ctx context.Context) error {
		if err := db.CreateTeam(ctx, team("undone")); err != nil {
			return err
		}
		if err := record(ctx, "undone"); err != nil {
			return err
		}
		return failed
	})
	if !errors.Is(err, failed) || has("undone") || recorded("undone") {
		t.Fatalf("a failed transaction kept something: %v, team %v, record %v", err, has("undone"), recorded("undone"))
	}

	// A method with a transaction of its own joins as a savepoint: when it
	// fails, its own statements are undone and the outer transaction goes on.
	u := store.SCIMResource{ID: "u1", Kind: store.SCIMUser, Name: "ana@example.com", Active: true, Created: now, Updated: now}
	err = db.Atomically(ctx, func(ctx context.Context) error {
		if err := db.CreateSCIM(ctx, u); err != nil {
			return err
		}
		dup := u
		dup.ID = "u2"
		if err := db.CreateSCIM(ctx, dup); !errors.Is(err, store.ErrConflict) {
			t.Errorf("a duplicate inside a transaction: %v, want ErrConflict", err)
		}
		if err := db.CreateTeam(ctx, team("after")); err != nil {
			return err
		}
		return record(ctx, "after")
	})
	if err != nil || !has("after") || !recorded("after") {
		t.Fatalf("the outer transaction after a failed inner one: %v", err)
	}
	if _, err := db.GetSCIM(ctx, store.SCIMUser, "u2"); !errors.Is(err, store.ErrNotFound) {
		t.Fatalf("the failed inner write was kept: %v", err)
	}

	// Nested: the inner one's error undoes the inner part only.
	err = db.Atomically(ctx, func(ctx context.Context) error {
		if err := db.CreateTeam(ctx, team("outer")); err != nil {
			return err
		}
		inner := db.Atomically(ctx, func(ctx context.Context) error {
			if err := db.CreateTeam(ctx, team("inner")); err != nil {
				return err
			}
			return failed
		})
		if !errors.Is(inner, failed) {
			t.Errorf("inner: %v", inner)
		}
		return nil
	})
	if err != nil || !has("outer") || has("inner") {
		t.Fatalf("nested: %v, outer %v, inner %v", err, has("outer"), has("inner"))
	}

	// A change made in a transaction is not seen outside it before the commit.
	release := make(chan struct{})
	inside := make(chan struct{})
	done := make(chan error, 1)
	go func() {
		done <- db.Atomically(ctx, func(ctx context.Context) error {
			if err := db.CreateTeam(ctx, team("pending")); err != nil {
				return err
			}
			close(inside)
			<-release
			return nil
		})
	}()
	<-inside
	if has("pending") {
		t.Error("an uncommitted change is visible outside its transaction")
	}
	close(release)
	if err := <-done; err != nil || !has("pending") {
		t.Fatalf("after the commit: %v", err)
	}
}
