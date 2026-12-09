package schedule

import (
	"errors"
	"fmt"
	"testing"
	"time"
)

func TestLedgerHandoffIncludesEveryClaimAndRollsBack(t *testing.T) {
	s, p, at := fixture(t)
	ctx := t.Context()
	p, err := s.Put(ctx, p, 0, at)
	if err != nil {
		t.Fatal(err)
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		t.Fatal(err)
	}
	for i := range 1003 {
		due := at.Add(time.Duration(i) * time.Second)
		_, err = tx.Exec(`INSERT INTO schedule_claims(id,plan_id,owner,revision,due,state,payload,reference,outcome) VALUES(?,?,?,?,?,'completed',?,?,'completed')`, claimID(p, due), p.ID, ownerKey(p.Owner), p.Revision, due.UnixMilli(), string(p.Payload), fmt.Sprint(i))
		if err != nil {
			t.Fatal(err)
		}
	}
	if err = tx.Commit(); err != nil {
		t.Fatal(err)
	}
	visible, err := s.Claims(ctx, p.Owner, p.ID)
	if err != nil || len(visible) != 1000 {
		t.Fatal(len(visible), err)
	}
	stopped := errors.New("receiver interrupted")
	for _, interrupt := range []bool{true, false} {
		tx, err = s.db.BeginTx(ctx, nil)
		if err != nil {
			t.Fatal(err)
		}
		n := 0
		err = HandoffLedger(ctx, tx, LedgerReceiver{Begin: func() error { _, e := tx.Exec(`CREATE TABLE successor(id TEXT PRIMARY KEY)`); return e }, Plan: func(got Plan) error {
			if got.ID != p.ID || got.Revision != p.Revision || !got.NextAt.Equal(p.NextAt) {
				t.Fatal(got)
			}
			return nil
		}, Claim: func(c Claim) error {
			n++
			if interrupt && n == 1001 {
				return stopped
			}
			if c.Reference == "" || c.State != "completed" || c.Owner != p.Owner {
				t.Fatal(c)
			}
			_, e := tx.Exec(`INSERT INTO successor(id) VALUES(?)`, c.ID)
			return e
		}})
		if interrupt {
			if !errors.Is(err, stopped) {
				t.Fatal(err)
			}
			if err = tx.Rollback(); err != nil {
				t.Fatal(err)
			}
			continue
		}
		if err != nil || n != 1003 {
			t.Fatal(err, n)
		}
		if err = tx.Commit(); err != nil {
			t.Fatal(err)
		}
	}
	var count int
	if e := s.db.QueryRow(`SELECT count(*) FROM successor`).Scan(&count); e != nil || count != 1003 {
		t.Fatal(count, e)
	}
	if e := s.db.QueryRow(`SELECT count(*) FROM sqlite_master WHERE name IN ('schedule_claims','schedule_plans')`).Scan(&count); e != nil || count != 0 {
		t.Fatal(count, e)
	}
}

func TestInspectLedgerRejectsUnreleasedVersion(t *testing.T) {
	s, _, _ := fixture(t)
	tx, e := s.db.BeginTx(t.Context(), nil)
	if e != nil {
		t.Fatal(e)
	}
	defer func() {
		if err := tx.Rollback(); err != nil {
			t.Errorf("roll back test transaction: %v", err)
		}
	}()
	if _, e = tx.Exec(`PRAGMA user_version=99`); e != nil {
		t.Fatal(e)
	}
	if e = InspectLedger(tx); !errors.Is(e, ErrInvalid) {
		t.Fatalf("unrecognized input accepted: %v", e)
	}
}

func TestHandoffInterruptedDispatchAndOwnerValidation(t *testing.T) {
	s, p, now := fixture(t)
	ctx := t.Context()
	p, e := s.Put(ctx, p, 0, now)
	if e != nil {
		t.Fatal(e)
	}
	cs, e := s.Tick(ctx, p.NextAt, false, 1)
	if e != nil || len(cs) != 1 {
		t.Fatal(cs, e)
	}
	for _, drift := range []string{"", `UPDATE schedule_claims SET owner='{}'`, `UPDATE schedule_claims SET state='accepted'`, `UPDATE schedule_claims SET id='different'`} {
		tx, e := s.db.BeginTx(ctx, nil)
		if e != nil {
			t.Fatal(e)
		}
		if drift != "" {
			if _, e = tx.Exec(drift); e != nil {
				t.Fatal(e)
			}
		}
		count := 0
		e = HandoffLedger(ctx, tx, LedgerReceiver{Begin: func() error { return nil }, Plan: func(Plan) error { return nil }, Claim: func(c Claim) error {
			count++
			if c.ID != cs[0].ID || c.State != "unknown" || c.Outcome != "dispatch_interrupted" {
				t.Fatal(c)
			}
			return nil
		}})
		if drift == "" && (e != nil || count != 1) || drift != "" && (!errors.Is(e, ErrInvalid) || count != 0) {
			t.Fatal(drift, count, e)
		}
		if e = tx.Rollback(); e != nil {
			t.Fatal(e)
		}
	}
}
